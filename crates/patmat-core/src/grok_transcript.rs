//! Pure deterministic Grok Build (`grok`) session transcript parser and turn-output matcher
//! (Phase 3 Issue #45; ADR 0007).
//!
//! Real `grok` (`1.0.112`) session storage layout (verified read-only):
//! - `<grokHome>/sessions/<url-encoded-cwd>/<session-id>/`
//!   - `summary.json`: `{ "info": { "id": "<uuid>", "cwd": "/abs/path" }, "session_kind": ..., "chat_format_version": 1 }`
//!   - `chat_history.jsonl`: line-delimited JSON entries (`system`, `user`, `reasoning`,
//!     `assistant`, `tool_result`, `backend_tool_call`, optional `error`)
//!   - `events.jsonl`: lifecycle events (`turn_started` with `session_id`/`turn_number`/
//!     `conversation_message_count`, `loop_started`, `phase_changed`, `tool_started`,
//!     `permission_requested`, `permission_resolved`, `tool_completed`, `turn_ended` with
//!     `outcome`: `"completed" | "error" | "cancelled"`)
//!   - `updates.jsonl`: optional nested task/subagent stream (`subagent_spawned`,
//!     `subagent_finished`, `task_backgrounded`, `task_completed`, `turn_completed`)
//!   - `resume_status.json`: optional `{ "background": [...], "monitors": [...] }`
//!   - `subagents/<subagent-id>/{meta.json,output.json}`: strictly excluded from parent matching.
//!
//! Guarantees:
//! - Zero filesystem/clock/process I/O: callers supply candidate metadata and raw bytes.
//! - Binds strictly by verified `session_id`, `input_marker`, turn boundaries, and
//!   `baseline_offset`; excludes nested subagent sessions/files and adjacent sessions in the same
//!   working directory.
//! - Distinguishes bootstrap context (`<user_info>`, `<system-reminder>`), reasoning,
//!   `backend_tool_call`, `tool_result`, interim narration on `assistant` entries carrying
//!   `tool_calls`, and still-running nested/background delegations from true final assistant text.
//! - Fails closed (`Unmatched`) on file truncation below `baseline_offset`, corrupt middle lines,
//!   duplicate trailing final assistant entries or duplicate `turn_ended`, session mismatches, and
//!   schema/format drift — NEVER backfilling stale text and keeping explicit `patmat reply` open.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::results::{
    AutoResultKind, classify_auto_output_kind, is_plausible_session_id, normalize_cwd_for_match,
    parse_rfc3339_utc_ms,
};

/// Parsed metadata from a Grok Build session directory (`summary.json` + encoded directory name).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrokSessionMeta {
    pub session_id: String,
    pub cwd: Option<String>,
    pub is_subagent_session: bool,
    pub chat_format_version: Option<i64>,
}

/// Candidate Grok Build session descriptor supplied by the daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrokCandidateFile {
    pub session_id: String,
    pub chat_history_path: String,
    pub events_path: Option<String>,
    pub updates_path: Option<String>,
    pub resume_status_path: Option<String>,
    pub meta: GrokSessionMeta,
    pub file_len: u64,
    pub modified_ms: i64,
}

/// Outcome of strictly selecting the Grok session transcript for a target instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrokSessionSelection {
    Matched(GrokCandidateFile),
    NotFound,
    Unmatched { reason: &'static str },
}

/// Structured allowlisted evidence captured from a matched Grok Build turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrokMatchEvidence {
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

/// Result of matching a single work item's `input_marker` against Grok session files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrokMatchOutcome {
    Matched {
        kind: AutoResultKind,
        body: Option<String>,
        evidence: GrokMatchEvidence,
    },
    InProgress {
        turn_id: Option<String>,
        matched_user_offset: u64,
    },
    NotFoundYet,
    Unmatched {
        reason: &'static str,
    },
}

/// Percent-decode a Grok sessions directory name (e.g. `%2FUsers%2Falice%2Frepo` -> `/Users/alice/repo`).
pub fn decode_grok_encoded_cwd(encoded: &str) -> Option<String> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    let norm = normalize_cwd_for_match(&decoded);
    if norm.is_empty() { None } else { Some(norm) }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse Grok's `summary.json` (plus optional fallback cwd decoded from parent dir name).
///
/// Rejects metadata whose `info.id` contradicts `dir_session_id`.
pub fn parse_grok_summary_meta(
    summary_bytes: Option<&[u8]>,
    dir_session_id: &str,
    dir_cwd_hint: Option<&str>,
) -> Option<GrokSessionMeta> {
    if !is_plausible_session_id(dir_session_id) {
        return None;
    }
    let mut cwd = dir_cwd_hint
        .map(normalize_cwd_for_match)
        .filter(|s| !s.is_empty());
    let mut is_subagent_session = false;
    let mut chat_format_version = None;

    if let Some(bytes) = summary_bytes {
        let val: Value = serde_json::from_slice(bytes).ok()?;
        let obj = val.as_object()?;
        if let Some(info) = obj.get("info").and_then(Value::as_object) {
            if let Some(id) = info
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if id != dir_session_id {
                    return None;
                }
            }
            if let Some(c) = info
                .get("cwd")
                .and_then(Value::as_str)
                .map(normalize_cwd_for_match)
                .filter(|s| !s.is_empty())
            {
                cwd = Some(c);
            }
        }
        if let Some(kind) = obj.get("session_kind").and_then(Value::as_str) {
            let lower = kind.to_ascii_lowercase();
            if lower.contains("subagent")
                || lower.contains("child")
                || lower.contains("background")
                || lower.contains("worker")
            {
                is_subagent_session = true;
            }
        }
        if obj
            .get("parent_session_id")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        {
            is_subagent_session = true;
        }
        chat_format_version = obj.get("chat_format_version").and_then(Value::as_i64);
    }

    Some(GrokSessionMeta {
        session_id: dir_session_id.to_string(),
        cwd,
        is_subagent_session,
        chat_format_version,
    })
}

/// Strictly select the Grok session transcript belonging to a verified `session_id`.
///
/// Never guesses an adjacent session by `cwd` alone (`expected_session_id == None` always returns
/// `Unmatched { reason: "session_id_unverified" }`).
pub fn select_verified_grok_session(
    candidates: &[GrokCandidateFile],
    expected_session_id: Option<&str>,
) -> GrokSessionSelection {
    let Some(expected_sid) = expected_session_id.filter(|s| !s.is_empty()) else {
        return GrokSessionSelection::Unmatched {
            reason: "session_id_unverified",
        };
    };
    let mut matches: Vec<&GrokCandidateFile> = candidates
        .iter()
        .filter(|c| !c.meta.is_subagent_session && c.session_id == expected_sid)
        .collect();
    match matches.len() {
        0 => GrokSessionSelection::NotFound,
        1 => GrokSessionSelection::Matched(matches.remove(0).clone()),
        _ => GrokSessionSelection::Unmatched {
            reason: "duplicate_session_files",
        },
    }
}

/// Filter unverified Grok session candidates for an instance lacking a host-reported session ID:
/// - Excludes nested subagent sessions (`is_subagent_session == true`).
/// - Excludes all session IDs owned by other live instances (`excluded_session_ids`).
/// - Filters by modification timestamp floor (`min_modified_ms`).
/// - Requires exact normalized `cwd` match (fails closed if candidate `cwd` is absent).
pub fn filter_unverified_grok_candidates<'a>(
    candidates: &'a [GrokCandidateFile],
    expected_cwd: Option<&str>,
    excluded_session_ids: &[&str],
    min_modified_ms: i64,
) -> Vec<&'a GrokCandidateFile> {
    let Some(want_cwd) = expected_cwd
        .map(normalize_cwd_for_match)
        .filter(|s| !s.is_empty())
    else {
        return Vec::new();
    };
    candidates
        .iter()
        .filter(|c| {
            if c.meta.is_subagent_session {
                return false;
            }
            if excluded_session_ids.iter().any(|ex| *ex == c.session_id) {
                return false;
            }
            if c.modified_ms < min_modified_ms {
                return false;
            }
            match c.meta.cwd.as_deref() {
                Some(have) => normalize_cwd_for_match(have) == want_cwd,
                None => false,
            }
        })
        .collect()
}

/// Match a work item identified by `input_marker` within Grok Build `chat_history.jsonl` bytes
/// (plus optional sibling `events.jsonl`, `updates.jsonl`, and `resume_status.json`), strictly
/// starting at `baseline_offset` (never leaking prior turns).
pub fn match_grok_turn_from_bytes(
    chat_history_bytes: &[u8],
    events_bytes: Option<&[u8]>,
    updates_bytes: Option<&[u8]>,
    resume_status_bytes: Option<&[u8]>,
    session_id: &str,
    input_marker: &str,
    baseline_offset: u64,
) -> GrokMatchOutcome {
    if input_marker.trim().is_empty() {
        return GrokMatchOutcome::Unmatched {
            reason: "empty_input_marker",
        };
    }
    if !is_plausible_session_id(session_id) {
        return GrokMatchOutcome::Unmatched {
            reason: "invalid_session_id",
        };
    }

    let baseline_usize = usize::try_from(baseline_offset).unwrap_or(usize::MAX);
    if baseline_usize > chat_history_bytes.len() {
        return GrokMatchOutcome::Unmatched {
            reason: "transcript_truncated_before_baseline",
        };
    }

    let (prior_msg_count, prior_real_user_turns) = if baseline_usize > 0 {
        count_prior_grok_messages(&chat_history_bytes[..baseline_usize])
    } else {
        (0usize, 0usize)
    };

    let slice = &chat_history_bytes[baseline_usize..];
    if slice.is_empty() {
        return GrokMatchOutcome::NotFoundYet;
    }

    let mut parsed_any_event = false;
    let mut recognized_lines = 0usize;
    let mut unknown_schema_lines = 0usize;
    let mut bad_middle_lines = 0usize;
    let mut saw_partial_trailing_line = false;

    let mut msg_idx = prior_msg_count;
    let mut real_user_turn_idx = prior_real_user_turns;

    let mut matched = false;
    let mut matched_user_msg_idx: usize = 0;
    let mut matched_real_turn_idx: usize = 0;
    let mut next_user_msg_idx: Option<usize> = None;
    let mut matched_user_offset: u64 = 0;
    let mut matched_end_offset: u64 = baseline_offset;

    let mut pending_tool_call_ids: HashSet<String> = HashSet::new();
    let mut final_text_candidate: Option<String> = None;
    let mut saw_explicit_empty_assistant = false;
    let mut duplicate_trailing_entry = false;
    let mut format_drift: Option<&'static str> = None;
    let mut turn_interrupted = false;
    let mut turn_error_detail: Option<String> = None;
    let mut saw_assistant_activity_after_match = false;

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
        let abs_line_start = (baseline_usize + line_start) as u64;
        let abs_line_end = (baseline_usize + next_offset) as u64;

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

        let cur_msg_idx = msg_idx;
        msg_idx += 1;

        let Some(obj) = val.as_object() else {
            unknown_schema_lines += 1;
            if matched && format_drift.is_none() {
                format_drift = Some("format_drift_non_object_entry");
            }
            continue;
        };
        let Some(entry_type) = obj.get("type").and_then(Value::as_str) else {
            unknown_schema_lines += 1;
            if matched && format_drift.is_none() {
                format_drift = Some("format_drift_missing_type");
            }
            continue;
        };

        // Ignore nested subagent/sidechain lines if any ever appear inline.
        if obj.get("is_subagent").and_then(Value::as_bool) == Some(true)
            || obj.get("isSidechain").and_then(Value::as_bool) == Some(true)
            || obj
                .get("subagent_id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        {
            recognized_lines += 1;
            continue;
        }

        match entry_type {
            "system" | "reasoning" | "backend_tool_call" => {
                recognized_lines += 1;
                if matched {
                    matched_end_offset = abs_line_end;
                    if entry_type == "reasoning" || entry_type == "backend_tool_call" {
                        saw_assistant_activity_after_match = true;
                    }
                }
            }
            "user" => {
                recognized_lines += 1;
                let user_text = match extract_grok_user_text(obj) {
                    Ok(t) => t,
                    Err(reason) => {
                        if matched && format_drift.is_none() {
                            format_drift = Some(reason);
                        }
                        continue;
                    }
                };
                let trimmed_start = user_text.trim_start();
                if is_grok_bootstrap_or_system_user_msg(trimmed_start) {
                    if matched && is_grok_wakeup_user_msg(trimmed_start) {
                        // Background subagent/task completion wakeup inside the SAME turn:
                        // clear interim pause text so post-wakeup final output commits cleanly.
                        final_text_candidate = None;
                        saw_explicit_empty_assistant = false;
                        matched_end_offset = abs_line_end;
                    }
                    continue;
                }

                if matched && is_grok_interrupt_text(&user_text) {
                    turn_interrupted = true;
                    matched_end_offset = abs_line_end;
                    break;
                }

                if trimmed_start.is_empty() {
                    continue;
                }

                let this_real_turn = real_user_turn_idx;
                real_user_turn_idx += 1;

                if !matched {
                    if user_text.contains(input_marker) {
                        matched = true;
                        matched_user_msg_idx = cur_msg_idx;
                        matched_real_turn_idx = this_real_turn;
                        matched_user_offset = abs_line_start;
                        matched_end_offset = abs_line_end;
                    }
                } else if user_text.contains(input_marker) {
                    duplicate_trailing_entry = true;
                } else {
                    // Next real user turn -> hard turn boundary!
                    next_user_msg_idx = Some(cur_msg_idx);
                    break;
                }
            }
            "assistant" => {
                recognized_lines += 1;
                if !matched {
                    continue;
                }
                saw_assistant_activity_after_match = true;
                matched_end_offset = abs_line_end;

                let content_str = match obj.get("content") {
                    None | Some(Value::Null) => String::new(),
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => {
                        if format_drift.is_none() {
                            format_drift = Some("format_drift_non_string_assistant_content");
                        }
                        continue;
                    }
                };

                let tool_calls = match obj.get("tool_calls") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(Value::Array(arr)) => arr.clone(),
                    Some(_) => {
                        if format_drift.is_none() {
                            format_drift = Some("format_drift_invalid_tool_calls");
                        }
                        continue;
                    }
                };

                if !tool_calls.is_empty() {
                    // Tool-calling step (even when carrying interim narration text):
                    // NEVER treat as final output!
                    for tc in &tool_calls {
                        if let Some(tid) = tc
                            .get("id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            pending_tool_call_ids.insert(tid.to_string());
                        }
                    }
                    final_text_candidate = None;
                    saw_explicit_empty_assistant = false;
                } else if !content_str.trim().is_empty() {
                    if final_text_candidate.is_some() {
                        // Two tool-free assistant text entries back-to-back in the same turn
                        // with no intervening tool cycle or wakeup -> duplicate trailing entry!
                        duplicate_trailing_entry = true;
                    } else {
                        final_text_candidate = Some(content_str);
                        saw_explicit_empty_assistant = false;
                    }
                } else if final_text_candidate.is_none() {
                    saw_explicit_empty_assistant = true;
                }
            }
            "tool_result" => {
                recognized_lines += 1;
                if !matched {
                    continue;
                }
                saw_assistant_activity_after_match = true;
                matched_end_offset = abs_line_end;
                if let Some(tid) = obj
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    pending_tool_call_ids.remove(tid);
                }
                // Any text before a tool_result was interim narration, never the final answer.
                final_text_candidate = None;
                saw_explicit_empty_assistant = false;
            }
            "error" => {
                recognized_lines += 1;
                if !matched {
                    continue;
                }
                matched_end_offset = abs_line_end;
                let detail = obj
                    .get("message")
                    .or_else(|| obj.get("error"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Grok turn failed with error")
                    .to_string();
                turn_error_detail = Some(detail);
            }
            _ => {
                unknown_schema_lines += 1;
                if matched && format_drift.is_none() {
                    format_drift = Some("format_drift_unknown_entry_type");
                }
            }
        }
    }

    if !parsed_any_event {
        if bad_middle_lines > 0 {
            return GrokMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript",
            };
        }
        return GrokMatchOutcome::NotFoundYet;
    }

    if !matched {
        if bad_middle_lines > 0 {
            return GrokMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript",
            };
        }
        if recognized_lines == 0 && unknown_schema_lines > 0 {
            return GrokMatchOutcome::Unmatched {
                reason: "format_drift_unrecognized_schema",
            };
        }
        return GrokMatchOutcome::NotFoundYet;
    }

    if let Some(reason) = format_drift {
        return GrokMatchOutcome::Unmatched { reason };
    }
    if bad_middle_lines > 0 {
        return GrokMatchOutcome::Unmatched {
            reason: "truncated_or_corrupt_transcript",
        };
    }
    if duplicate_trailing_entry {
        return GrokMatchOutcome::Unmatched {
            reason: "duplicate_trailing_entry",
        };
    }

    // Correlate optional sibling `events.jsonl` for authoritative `turn_ended` outcomes,
    // `duration_ms`, and `turn_number`.
    let event_summary = match events_bytes {
        Some(ev_bytes) => match parse_grok_events_for_turn(
            ev_bytes,
            session_id,
            matched_user_msg_idx,
            matched_real_turn_idx,
            next_user_msg_idx,
        ) {
            Ok(summary) => Some(summary),
            Err(reason) => return GrokMatchOutcome::Unmatched { reason },
        },
        None => None,
    };

    // Check optional nested/background task state (`updates.jsonl` + `resume_status.json`).
    let pending_nested_updates = match updates_bytes {
        Some(up_bytes) => match parse_grok_updates_pending_nested(up_bytes, session_id) {
            Ok(n) => n,
            Err(reason) => return GrokMatchOutcome::Unmatched { reason },
        },
        None => 0,
    };
    let pending_resume_bg = resume_status_bytes
        .and_then(parse_grok_resume_background_count)
        .unwrap_or(0);
    let has_running_nested = pending_nested_updates > 0 || pending_resume_bg > 0;

    let turn_id = event_summary
        .as_ref()
        .and_then(|e| e.turn_id.clone())
        .or_else(|| Some(format!("turn-{matched_real_turn_idx}")));
    let duration_ms = event_summary.as_ref().and_then(|e| e.duration_ms);
    let event_outcome = event_summary.as_ref().and_then(|e| e.outcome.as_deref());
    let has_open_turn_event = event_summary.as_ref().is_some_and(|e| e.has_open_turn);

    if turn_interrupted || event_outcome == Some("cancelled") {
        return GrokMatchOutcome::Matched {
            kind: AutoResultKind::Interrupted,
            body: None,
            evidence: GrokMatchEvidence {
                session_id: session_id.to_string(),
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: if event_outcome == Some("cancelled") {
                    "turn_ended_cancelled".to_string()
                } else {
                    "user_interrupted".to_string()
                },
                source: "grok_chat_history_jsonl".to_string(),
            },
        };
    }

    if let Some(detail) = turn_error_detail {
        return GrokMatchOutcome::Matched {
            kind: AutoResultKind::Failed,
            body: Some(detail),
            evidence: GrokMatchEvidence {
                session_id: session_id.to_string(),
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "chat_error_entry".to_string(),
                source: "grok_chat_history_jsonl".to_string(),
            },
        };
    }

    if event_outcome == Some("error") && final_text_candidate.is_none() {
        return GrokMatchOutcome::Matched {
            kind: AutoResultKind::Failed,
            body: Some("Grok turn ended with error".to_string()),
            evidence: GrokMatchEvidence {
                session_id: session_id.to_string(),
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "turn_ended_error".to_string(),
                source: "grok_chat_history_jsonl".to_string(),
            },
        };
    }

    if saw_partial_trailing_line {
        if event_outcome == Some("completed") {
            return GrokMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript",
            };
        }
        return GrokMatchOutcome::InProgress {
            turn_id,
            matched_user_offset,
        };
    }

    if !pending_tool_call_ids.is_empty() || has_open_turn_event || has_running_nested {
        return GrokMatchOutcome::InProgress {
            turn_id,
            matched_user_offset,
        };
    }

    if let Some(text) = final_text_candidate {
        let kind = classify_auto_output_kind(&text);
        return GrokMatchOutcome::Matched {
            kind,
            body: Some(text),
            evidence: GrokMatchEvidence {
                session_id: session_id.to_string(),
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: if event_outcome == Some("completed") {
                    "turn_ended_completed_assistant".to_string()
                } else {
                    "assistant_final_text".to_string()
                },
                source: "grok_chat_history_jsonl".to_string(),
            },
        };
    }

    if event_outcome == Some("completed") || saw_explicit_empty_assistant {
        return GrokMatchOutcome::Matched {
            kind: AutoResultKind::NoOutput,
            body: None,
            evidence: GrokMatchEvidence {
                session_id: session_id.to_string(),
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: if event_outcome == Some("completed") {
                    "turn_ended_no_output".to_string()
                } else {
                    "assistant_empty_no_output".to_string()
                },
                source: "grok_chat_history_jsonl".to_string(),
            },
        };
    }

    // Matched user prompt exists, no terminal event or final assistant message yet.
    if saw_assistant_activity_after_match || next_user_msg_idx.is_none() {
        return GrokMatchOutcome::InProgress {
            turn_id,
            matched_user_offset,
        };
    }

    GrokMatchOutcome::Unmatched {
        reason: "turn_advanced_without_output",
    }
}

fn count_prior_grok_messages(prefix: &[u8]) -> (usize, usize) {
    let text = String::from_utf8_lossy(prefix);
    let mut total = 0usize;
    let mut real_users = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        total += 1;
        let Some(obj) = val.as_object() else {
            continue;
        };
        if obj.get("type").and_then(Value::as_str) == Some("user") {
            if let Ok(txt) = extract_grok_user_text(obj) {
                let ts = txt.trim_start();
                if !ts.is_empty() && !is_grok_bootstrap_or_system_user_msg(ts) {
                    real_users += 1;
                }
            }
        }
    }
    (total, real_users)
}

fn extract_grok_user_text(obj: &serde_json::Map<String, Value>) -> Result<String, &'static str> {
    match obj.get("content") {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(Value::Array(arr)) => {
            let mut parts = Vec::new();
            for block in arr {
                let Some(bobj) = block.as_object() else {
                    return Err("format_drift_invalid_user_content_block");
                };
                if bobj.get("type").and_then(Value::as_str) == Some("text") {
                    if let Some(t) = bobj.get("text").and_then(Value::as_str) {
                        parts.push(t);
                    }
                }
            }
            Ok(parts.join("\n"))
        }
        _ => Err("format_drift_invalid_user_content"),
    }
}

fn is_grok_bootstrap_or_system_user_msg(trimmed_start: &str) -> bool {
    trimmed_start.starts_with("<user_info>")
        || trimmed_start.starts_with("<system-reminder>")
        || is_grok_wakeup_user_msg(trimmed_start)
}

fn is_grok_wakeup_user_msg(trimmed_start: &str) -> bool {
    trimmed_start.starts_with("<task-notification>")
        || trimmed_start.starts_with("<background_task")
        || trimmed_start.starts_with("<subagent_notification>")
}

fn is_grok_interrupt_text(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed == "[Request interrupted by user]"
        || trimmed == "[Turn cancelled]"
        || trimmed.starts_with("[Request interrupted by user")
}

struct GrokEventTurnSummary {
    turn_id: Option<String>,
    outcome: Option<String>,
    duration_ms: Option<i64>,
    has_open_turn: bool,
}

#[derive(Clone, Debug)]
struct GrokEventSegment {
    turn_number: Option<i64>,
    msg_count: Option<usize>,
    started_ts: Option<i64>,
    ended_ts: Option<i64>,
    outcome: Option<String>,
    end_count: usize,
}

fn parse_grok_events_for_turn(
    events_bytes: &[u8],
    expected_session_id: &str,
    matched_user_msg_idx: usize,
    matched_real_turn_idx: usize,
    next_user_msg_idx: Option<usize>,
) -> Result<GrokEventTurnSummary, &'static str> {
    let mut segments: Vec<GrokEventSegment> = Vec::new();
    let mut rel_offset = 0usize;
    let total_len = events_bytes.len();
    let mut bad_middle_lines = 0usize;

    while rel_offset < total_len {
        let line_start = rel_offset;
        let nl_pos = events_bytes[line_start..].iter().position(|&b| b == b'\n');
        let (line_bytes, next_offset, has_newline) = match nl_pos {
            Some(pos) => (
                &events_bytes[line_start..line_start + pos],
                line_start + pos + 1,
                true,
            ),
            None => (&events_bytes[line_start..], total_len, false),
        };
        rel_offset = next_offset;
        let Ok(line_str) = std::str::from_utf8(line_bytes) else {
            if has_newline {
                bad_middle_lines += 1;
            }
            continue;
        };
        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            if has_newline {
                bad_middle_lines += 1;
            }
            continue;
        };
        let Some(obj) = val.as_object() else {
            bad_middle_lines += 1;
            continue;
        };
        let Some(ev_type) = obj.get("type").and_then(Value::as_str) else {
            continue;
        };
        let ts_ms = obj
            .get("ts")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_utc_ms);

        match ev_type {
            "turn_started" => {
                if let Some(sid) = obj
                    .get("session_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    if sid != expected_session_id {
                        return Err("session_id_mismatch");
                    }
                }
                let turn_number = obj.get("turn_number").and_then(Value::as_i64);
                let msg_count = obj
                    .get("conversation_message_count")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok());
                segments.push(GrokEventSegment {
                    turn_number,
                    msg_count,
                    started_ts: ts_ms,
                    ended_ts: None,
                    outcome: None,
                    end_count: 0,
                });
            }
            "turn_ended" => {
                let outcome = match obj.get("outcome").and_then(Value::as_str) {
                    Some(o @ ("completed" | "error" | "cancelled")) => o.to_string(),
                    _ => return Err("format_drift_unknown_turn_outcome"),
                };
                if let Some(last) = segments.last_mut() {
                    last.end_count += 1;
                    if last.end_count > 1 {
                        return Err("duplicate_trailing_entry");
                    }
                    last.ended_ts = ts_ms;
                    last.outcome = Some(outcome);
                }
            }
            _ => {}
        }
    }

    if bad_middle_lines > 0 {
        return Err("truncated_or_corrupt_events");
    }

    // Locate the primary segment aligned with `matched_user_msg_idx` (or `matched_real_turn_idx`).
    let mut matching_indices: Vec<usize> = Vec::new();
    for (idx, seg) in segments.iter().enumerate() {
        let in_msg_window = match seg.msg_count {
            Some(mc) => {
                let after_start = if matched_real_turn_idx == 0 {
                    mc <= matched_user_msg_idx
                } else {
                    mc >= matched_user_msg_idx.saturating_sub(1)
                };
                let before_next = next_user_msg_idx.is_none_or(|nxt| mc < nxt);
                after_start && before_next
            }
            None => seg.turn_number == i64::try_from(matched_real_turn_idx).ok(),
        };
        if in_msg_window {
            matching_indices.push(idx);
        }
    }

    let Some(&first_idx) = matching_indices.first() else {
        return Ok(GrokEventTurnSummary {
            turn_id: None,
            outcome: None,
            duration_ms: None,
            has_open_turn: false,
        });
    };
    let last_idx = *matching_indices.last().unwrap_or(&first_idx);
    let first_seg = &segments[first_idx];
    let last_seg = &segments[last_idx];
    let duration_ms = first_seg
        .started_ts
        .zip(last_seg.ended_ts)
        .map(|(s, e)| (e - s).max(0));
    let turn_id = last_seg.turn_number.map(|n| format!("turn-{n}"));

    Ok(GrokEventTurnSummary {
        turn_id,
        outcome: last_seg.outcome.clone(),
        duration_ms,
        has_open_turn: last_seg.outcome.is_none(),
    })
}

fn parse_grok_updates_pending_nested(
    updates_bytes: &[u8],
    expected_session_id: &str,
) -> Result<usize, &'static str> {
    let mut pending_subagents = 0usize;
    let mut pending_bg_tasks = 0usize;

    for line in String::from_utf8_lossy(updates_bytes).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(sid) = val
            .pointer("/params/sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if sid != expected_session_id {
                return Err("session_id_mismatch");
            }
        }
        let su = val
            .pointer("/params/update/sessionUpdate")
            .and_then(Value::as_str)
            .unwrap_or("");
        match su {
            "subagent_spawned" => pending_subagents = pending_subagents.saturating_add(1),
            "subagent_finished" => pending_subagents = pending_subagents.saturating_sub(1),
            "task_backgrounded" => pending_bg_tasks = pending_bg_tasks.saturating_add(1),
            "task_completed" => pending_bg_tasks = pending_bg_tasks.saturating_sub(1),
            _ => {}
        }
    }

    Ok(pending_subagents.saturating_add(pending_bg_tasks))
}

fn parse_grok_resume_background_count(resume_bytes: &[u8]) -> Option<usize> {
    let val: Value = serde_json::from_slice(resume_bytes).ok()?;
    let bg = val.get("background").and_then(Value::as_array)?.len();
    Some(bg)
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

    #[test]
    fn grok_input_attribution_tool_output_filtering_and_baseline_exclusion() {
        let sid = "01a26e83-1d29-7713-b99a-513ed1037b80";
        let turn0 = jsonl(&[
            json!({"type": "system", "content": "sys"}),
            json!({"type": "user", "content": [{"type": "text", "text": "<user_info>macOS</user_info>"}]}),
            json!({"type": "user", "content": [{"type": "text", "text": "<system-reminder>rules</system-reminder>"}]}),
            json!({"type": "user", "content": [{"type": "text", "text": "<user_query>\n[pat&mat send mgmt-0001] old\n</user_query>"}]}),
            json!({"type": "assistant", "content": "STALE_TURN_0_ANSWER", "model_id": "grok-code"}),
        ]);
        let baseline = turn0.len() as u64;

        let mut full = turn0;
        full.extend_from_slice(&jsonl(&[
            json!({"type": "user", "content": [{"type": "text", "text": "<user_query>\n[pat&mat send mgmt-0002] inspect repo\n</user_query>"}]}),
            json!({"type": "reasoning", "id": "r1", "summary": [{"type": "summary_text", "text": "thinking..."}], "status": "completed"}),
            json!({
                "type": "assistant",
                "content": "Let me run a tool first (interim narration).",
                "tool_calls": [{"id": "tc-1", "name": "run_terminal_command", "arguments": "{}"}],
                "model_id": "grok-code"
            }),
            json!({"type": "tool_result", "tool_call_id": "tc-1", "content": "TOOL_STDOUT_NOISE"}),
            json!({"type": "backend_tool_call", "kind": {"tool_type": "search", "status": "completed"}}),
            json!({"type": "assistant", "content": "Verified 12 tests passing.", "model_id": "grok-code"}),
        ]));

        let events = jsonl(&[
            json!({"ts": "2026-12-17T10:00:00.000Z", "type": "turn_started", "session_id": sid, "turn_number": 0, "conversation_message_count": 3}),
            json!({"ts": "2026-12-17T10:00:02.000Z", "type": "turn_ended", "outcome": "completed"}),
            json!({"ts": "2026-12-17T10:01:00.000Z", "type": "turn_started", "session_id": sid, "turn_number": 1, "conversation_message_count": 5}),
            json!({"ts": "2026-12-17T10:01:03.250Z", "type": "turn_ended", "outcome": "completed"}),
        ]);

        // Must NOT match stale turn 0 when baseline is after turn 0!
        assert_eq!(
            match_grok_turn_from_bytes(
                &full,
                Some(&events),
                None,
                None,
                sid,
                "[pat&mat send mgmt-0001]",
                baseline
            ),
            GrokMatchOutcome::NotFoundYet
        );

        // Matches turn 1 cleanly, ignoring reasoning, interim tool narration, and tool output!
        match match_grok_turn_from_bytes(
            &full,
            Some(&events),
            None,
            None,
            sid,
            "[pat&mat send mgmt-0002]",
            baseline,
        ) {
            GrokMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Verified 12 tests passing."));
                assert_eq!(evidence.session_id, sid);
                assert_eq!(evidence.turn_id.as_deref(), Some("turn-1"));
                assert_eq!(evidence.duration_ms, Some(3250));
                assert_eq!(evidence.source, "grok_chat_history_jsonl");
            }
            other => panic!("expected Matched FinalAnswer, got {other:?}"),
        }
    }

    #[test]
    fn grok_error_interrupt_no_output_and_clarification() {
        let sid = "01a26e83-1d29-7713-b99a-513ed1037b81";

        // 1. Error via events.jsonl turn_ended outcome=error
        let ch_err = jsonl(&[
            json!({"type": "user", "content": [{"type": "text", "text": "<user_query>[pat&mat send m-err]</user_query>"}]}),
        ]);
        let ev_err = jsonl(&[
            json!({"ts": "2026-12-17T10:00:00.000Z", "type": "turn_started", "session_id": sid, "turn_number": 0, "conversation_message_count": 0}),
            json!({"ts": "2026-12-17T10:00:01.000Z", "type": "turn_ended", "outcome": "error"}),
        ]);
        match match_grok_turn_from_bytes(
            &ch_err,
            Some(&ev_err),
            None,
            None,
            sid,
            "[pat&mat send m-err]",
            0,
        ) {
            GrokMatchOutcome::Matched { kind, .. } => assert_eq!(kind, AutoResultKind::Failed),
            other => panic!("expected Failed, got {other:?}"),
        }

        // 2. Interrupted via events.jsonl turn_ended outcome=cancelled
        let ch_can = jsonl(&[
            json!({"type": "user", "content": [{"type": "text", "text": "<user_query>[pat&mat send m-can]</user_query>"}]}),
        ]);
        let ev_can = jsonl(&[
            json!({"ts": "2026-12-17T10:00:00.000Z", "type": "turn_started", "session_id": sid, "turn_number": 0, "conversation_message_count": 0}),
            json!({"ts": "2026-12-17T10:00:00.500Z", "type": "turn_ended", "outcome": "cancelled"}),
        ]);
        match match_grok_turn_from_bytes(
            &ch_can,
            Some(&ev_can),
            None,
            None,
            sid,
            "[pat&mat send m-can]",
            0,
        ) {
            GrokMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::Interrupted);
                assert!(body.is_none());
            }
            other => panic!("expected Interrupted, got {other:?}"),
        }

        // 3. NoOutput: tool-only turn ended completed without final text
        let ch_no = jsonl(&[
            json!({"type": "user", "content": [{"type": "text", "text": "<user_query>[pat&mat send m-no]</user_query>"}]}),
            json!({"type": "assistant", "content": "", "tool_calls": [{"id": "t1", "name": "bash", "arguments": "{}"}]}),
            json!({"type": "tool_result", "tool_call_id": "t1", "content": "ok"}),
        ]);
        let ev_no = jsonl(&[
            json!({"ts": "2026-12-17T10:00:00.000Z", "type": "turn_started", "session_id": sid, "turn_number": 0, "conversation_message_count": 0}),
            json!({"ts": "2026-12-17T10:00:01.000Z", "type": "turn_ended", "outcome": "completed"}),
        ]);
        match match_grok_turn_from_bytes(
            &ch_no,
            Some(&ev_no),
            None,
            None,
            sid,
            "[pat&mat send m-no]",
            0,
        ) {
            GrokMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::NoOutput);
                assert!(body.is_none());
            }
            other => panic!("expected NoOutput, got {other:?}"),
        }

        // 4. Clarification
        let ch_cl = jsonl(&[
            json!({"type": "user", "content": [{"type": "text", "text": "<user_query>[pat&mat send m-cl]</user_query>"}]}),
            json!({"type": "assistant", "content": "Clarification needed: should I update staging or production?"}),
        ]);
        match match_grok_turn_from_bytes(&ch_cl, None, None, None, sid, "[pat&mat send m-cl]", 0) {
            GrokMatchOutcome::Matched { kind, .. } => {
                assert_eq!(kind, AutoResultKind::Clarification)
            }
            other => panic!("expected Clarification, got {other:?}"),
        }
    }

    #[test]
    fn grok_nested_tasks_stay_in_progress_until_wakeup_and_final_answer() {
        let sid = "01a26e83-1d29-7713-b99a-513ed1037b82";
        let ch_waiting = jsonl(&[
            json!({"type": "user", "content": [{"type": "text", "text": "<user_query>[pat&mat send m-nest]</user_query>"}]}),
            json!({"type": "assistant", "content": "Waiting for nested subagent..."}),
        ]);
        let up_running = jsonl(&[
            json!({"timestamp": 1, "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "subagent_spawned"}}}),
        ]);
        assert!(matches!(
            match_grok_turn_from_bytes(
                &ch_waiting,
                None,
                Some(&up_running),
                None,
                sid,
                "[pat&mat send m-nest]",
                0
            ),
            GrokMatchOutcome::InProgress { .. }
        ));

        // After subagent finishes + wakeup + real final answer -> Matched!
        let mut ch_done = ch_waiting;
        ch_done.extend_from_slice(&jsonl(&[
            json!({"type": "user", "content": [{"type": "text", "text": "<task-notification>subagent done</task-notification>"}]}),
            json!({"type": "assistant", "content": "Nested audit complete: zero issues."}),
        ]));
        let up_done = jsonl(&[
            json!({"timestamp": 1, "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "subagent_spawned"}}}),
            json!({"timestamp": 2, "method": "session/update", "params": {"sessionId": sid, "update": {"sessionUpdate": "subagent_finished"}}}),
        ]);
        match match_grok_turn_from_bytes(
            &ch_done,
            None,
            Some(&up_done),
            None,
            sid,
            "[pat&mat send m-nest]",
            0,
        ) {
            GrokMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Nested audit complete: zero issues."));
            }
            other => panic!("expected Matched after nested wakeup, got {other:?}"),
        }
    }

    #[test]
    fn grok_fail_closed_on_truncation_format_drift_duplicate_tail_and_same_dir_ambiguity() {
        let sid = "01a26e83-1d29-7713-b99a-513ed1037b83";

        // 1. Truncated below baseline
        assert_eq!(
            match_grok_turn_from_bytes(b"short\n", None, None, None, sid, "[pat&mat send m1]", 100),
            GrokMatchOutcome::Unmatched {
                reason: "transcript_truncated_before_baseline"
            }
        );

        // 2. Duplicate trailing final assistant entry
        let dup = jsonl(&[
            json!({"type": "user", "content": [{"type": "text", "text": "[pat&mat send m-dup]"}]}),
            json!({"type": "assistant", "content": "Answer A"}),
            json!({"type": "assistant", "content": "Answer B"}),
        ]);
        assert_eq!(
            match_grok_turn_from_bytes(&dup, None, None, None, sid, "[pat&mat send m-dup]", 0),
            GrokMatchOutcome::Unmatched {
                reason: "duplicate_trailing_entry"
            }
        );

        // 3. Format drift (non-string assistant content)
        let drift = jsonl(&[
            json!({"type": "user", "content": [{"type": "text", "text": "[pat&mat send m-drift]"}]}),
            json!({"type": "assistant", "content": [{"unexpected": true}]}),
        ]);
        assert_eq!(
            match_grok_turn_from_bytes(&drift, None, None, None, sid, "[pat&mat send m-drift]", 0),
            GrokMatchOutcome::Unmatched {
                reason: "format_drift_non_string_assistant_content"
            }
        );

        // 4. Corrupt middle line
        let mut corrupt = jsonl(&[
            json!({"type": "user", "content": [{"type": "text", "text": "[pat&mat send m-cor]"}]}),
        ]);
        corrupt.extend_from_slice(b"{broken-json\n");
        corrupt.extend_from_slice(&jsonl(&[
            json!({"type": "assistant", "content": "Recovered?"}),
        ]));
        assert_eq!(
            match_grok_turn_from_bytes(&corrupt, None, None, None, sid, "[pat&mat send m-cor]", 0),
            GrokMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript"
            }
        );

        // 5. Same-directory multi-instance candidate filtering excludes subagents & other live peers
        let c1 = GrokCandidateFile {
            session_id: "01a26e83-aaaa-7000-8000-000000000001".into(),
            chat_history_path: "/tmp/s1/chat_history.jsonl".into(),
            events_path: None,
            updates_path: None,
            resume_status_path: None,
            meta: GrokSessionMeta {
                session_id: "01a26e83-aaaa-7000-8000-000000000001".into(),
                cwd: Some("/work/repo".into()),
                is_subagent_session: false,
                chat_format_version: Some(1),
            },
            file_len: 100,
            modified_ms: 2000,
        };
        let c2 = GrokCandidateFile {
            session_id: "01a26e83-bbbb-7000-8000-000000000002".into(),
            chat_history_path: "/tmp/s2/chat_history.jsonl".into(),
            events_path: None,
            updates_path: None,
            resume_status_path: None,
            meta: GrokSessionMeta {
                session_id: "01a26e83-bbbb-7000-8000-000000000002".into(),
                cwd: Some("/work/repo".into()),
                is_subagent_session: false,
                chat_format_version: Some(1),
            },
            file_len: 100,
            modified_ms: 2100,
        };
        let sub = GrokCandidateFile {
            session_id: "01a26e83-cccc-7000-8000-000000000003".into(),
            chat_history_path: "/tmp/sub/chat_history.jsonl".into(),
            events_path: None,
            updates_path: None,
            resume_status_path: None,
            meta: GrokSessionMeta {
                session_id: "01a26e83-cccc-7000-8000-000000000003".into(),
                cwd: Some("/work/repo".into()),
                is_subagent_session: true,
                chat_format_version: Some(1),
            },
            file_len: 100,
            modified_ms: 2200,
        };
        let all = [c1, c2, sub];
        let unexcluded = filter_unverified_grok_candidates(&all, Some("/work/repo"), &[], 1500);
        assert_eq!(
            unexcluded.len(),
            2,
            "two live unexcluded sessions -> ambiguous!"
        );
        let excluded_one = filter_unverified_grok_candidates(
            &all,
            Some("/work/repo"),
            &["01a26e83-aaaa-7000-8000-000000000001"],
            1500,
        );
        assert_eq!(excluded_one.len(), 1);
        assert_eq!(
            excluded_one[0].session_id,
            "01a26e83-bbbb-7000-8000-000000000002"
        );
        assert_eq!(
            decode_grok_encoded_cwd("%2FUsers%2Fdev%2Fpat-mat").as_deref(),
            Some("/Users/dev/pat-mat")
        );
    }
}
