//! Pure deterministic Antigravity CLI (`agy`) transcript JSONL parser and turn-output matcher
//! (Phase 3 Issue #44; ADR 0007).
//!
//! Real `agy` (`1.6.0`) transcript layout:
//! - `<appDataDir>/brain/<conversation-id>/.system_generated/logs/transcript_full.jsonl`
//!   (complete untruncated JSONL)
//! - `<appDataDir>/brain/<conversation-id>/.system_generated/logs/transcript.jsonl`
//!   (compact JSONL; long fields carry `"truncated_fields": ["content", ...]`)
//! - Optional metadata: `<appDataDir>/conversation_summaries.db` (`workspace_uris`,
//!   `parent_conversation_id`, `nesting_depth`, `status`, `not_fully_idle`) and
//!   `<appDataDir>/history.jsonl` (`conversationId`, `workspace`).
//!
//! Guarantees:
//! - Zero filesystem/clock/process I/O: callers supply candidate metadata and raw bytes.
//! - Binds strictly by verified `conversation_id`, `input_marker`, turn boundaries, and
//!   `baseline_offset`; excludes nested subagent conversations (`nesting_depth > 0` or
//!   `parent_conversation_id` non-empty) and adjacent conversations in the same directory.
//! - Distinguishes tool outputs (`GENERIC`), system wakeups (`SYSTEM_MESSAGE`), checkpoints,
//!   thinking text, interim narration on `PLANNER_RESPONSE` with `tool_calls`, and still-running
//!   background delegations (`GENERIC` with `status == "RUNNING"`, pending `tool_calls`, or
//!   `CASCADE_RUN_STATUS_RUNNING` / `not_fully_idle`) from true final assistant text.
//! - Fails closed (`Unmatched`) on truncated final entries without full counterpart, corrupt
//!   middle lines, file truncation below `baseline_offset`, duplicate `step_index` / duplicate
//!   trailing final responses, and schema/format drift — keeping explicit `patmat reply` open.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::results::{
    AutoResultKind, classify_auto_output_kind, normalize_cwd_for_match, parse_rfc3339_utc_ms,
};

/// Optional conversation metadata parsed from AGY `conversation_summaries.db` and/or `history.jsonl`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgyConversationMeta {
    pub conversation_id: String,
    pub workspaces: Vec<String>,
    pub is_nested_subagent: bool,
    pub run_status: Option<String>,
    pub not_fully_idle: Option<bool>,
}

/// Candidate AGY conversation transcript descriptor supplied by the daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgyCandidateFile {
    pub conversation_id: String,
    pub transcript_path: String,
    pub full_transcript_path: Option<String>,
    pub is_full_transcript: bool,
    pub meta: AgyConversationMeta,
    pub file_len: u64,
    pub modified_ms: i64,
}

/// Outcome of strictly selecting the AGY conversation transcript for a target instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgySessionSelection {
    Matched(AgyCandidateFile),
    NotFound,
    Unmatched { reason: &'static str },
}

/// Structured allowlisted evidence captured from a matched AGY turn (zero raw screen/draft data).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyMatchEvidence {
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

/// Result of matching a single work item's `input_marker` against an AGY transcript JSONL slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgyMatchOutcome {
    Matched {
        kind: AutoResultKind,
        body: Option<String>,
        evidence: AgyMatchEvidence,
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

/// Parse AGY `conversation_summaries.workspace_uris` JSON array (e.g. `["file:///Users/a/repo"]`)
/// into normalized local filesystem paths.
pub fn parse_agy_workspace_uris(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed) {
        for item in arr {
            if let Some(uri) = item.as_str() {
                if let Some(path) = decode_file_uri_or_path(uri) {
                    if !out.contains(&path) {
                        out.push(path);
                    }
                }
            }
        }
        return out;
    }
    if let Some(path) = decode_file_uri_or_path(trimmed) {
        out.push(path);
    }
    out
}

fn decode_file_uri_or_path(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let path_part = if let Some(rest) = s.strip_prefix("file://localhost/") {
        format!("/{rest}")
    } else if let Some(rest) = s.strip_prefix("file://") {
        rest.to_string()
    } else {
        s.to_string()
    };
    let decoded = percent_decode(&path_part);
    let norm = normalize_cwd_for_match(&decoded);
    if norm.is_empty() { None } else { Some(norm) }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse AGY `history.jsonl` bytes into a mapping of `conversation_id -> normalized workspaces`.
pub fn parse_agy_history_workspaces(bytes: &[u8]) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let text = String::from_utf8_lossy(bytes);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(cid) = val
            .get("conversationId")
            .or_else(|| val.get("conversation_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(ws) = val
            .get("workspace")
            .and_then(Value::as_str)
            .and_then(decode_file_uri_or_path)
        else {
            continue;
        };
        let entry = map.entry(cid.to_string()).or_default();
        if !entry.contains(&ws) {
            entry.push(ws);
        }
    }
    map
}

/// Strictly select the AGY transcript belonging to a verified `conversation_id`.
///
/// Never guesses an adjacent conversation by `cwd` alone (`expected_conversation_id == None`
/// always returns `Unmatched { reason: "session_id_unverified" }`).
pub fn select_verified_agy_session(
    candidates: &[AgyCandidateFile],
    expected_conversation_id: Option<&str>,
) -> AgySessionSelection {
    let Some(expected_cid) = expected_conversation_id.filter(|s| !s.is_empty()) else {
        return AgySessionSelection::Unmatched {
            reason: "session_id_unverified",
        };
    };
    let mut matches: Vec<&AgyCandidateFile> = candidates
        .iter()
        .filter(|c| c.conversation_id == expected_cid)
        .collect();
    match matches.len() {
        0 => AgySessionSelection::NotFound,
        1 => AgySessionSelection::Matched(matches.remove(0).clone()),
        _ => AgySessionSelection::Unmatched {
            reason: "duplicate_session_files",
        },
    }
}

/// Filter unverified AGY candidates for an instance lacking a host-reported conversation ID:
/// - Excludes nested subagent conversations (`is_nested_subagent == true`).
/// - Excludes all conversation IDs belonging to other live instances (`excluded_ids`).
/// - Filters by modification timestamp floor (`min_modified_ms`).
/// - Filters by normalized `cwd` when candidate workspace metadata is known.
pub fn filter_unverified_agy_candidates<'a>(
    candidates: &'a [AgyCandidateFile],
    expected_cwd: Option<&str>,
    excluded_ids: &[&str],
    min_modified_ms: i64,
) -> Vec<&'a AgyCandidateFile> {
    let want_cwd = expected_cwd.map(normalize_cwd_for_match);
    candidates
        .iter()
        .filter(|c| {
            if c.meta.is_nested_subagent {
                return false;
            }
            if excluded_ids.iter().any(|ex| *ex == c.conversation_id) {
                return false;
            }
            if c.modified_ms < min_modified_ms {
                return false;
            }
            if let Some(ref want) = want_cwd {
                if !c.meta.workspaces.is_empty()
                    && !c
                        .meta
                        .workspaces
                        .iter()
                        .any(|w| normalize_cwd_for_match(w) == *want)
                {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Match a work item identified by `input_marker` within raw AGY transcript JSONL bytes,
/// strictly starting at `baseline_offset` (never leaking prior turns).
#[allow(clippy::too_many_arguments)]
pub fn match_agy_turn_from_bytes(
    transcript_bytes: &[u8],
    sibling_full_bytes: Option<&[u8]>,
    conversation_id: &str,
    is_full_transcript: bool,
    run_status: Option<&str>,
    not_fully_idle: Option<bool>,
    input_marker: &str,
    baseline_offset: u64,
) -> AgyMatchOutcome {
    if input_marker.trim().is_empty() {
        return AgyMatchOutcome::Unmatched {
            reason: "empty_input_marker",
        };
    }
    if conversation_id.trim().is_empty() {
        return AgyMatchOutcome::Unmatched {
            reason: "missing_conversation_id",
        };
    }

    let baseline_usize = usize::try_from(baseline_offset).unwrap_or(usize::MAX);
    if baseline_usize > transcript_bytes.len() {
        return AgyMatchOutcome::Unmatched {
            reason: "transcript_truncated_before_baseline",
        };
    }

    let prior_step_indices = if baseline_usize > 0 {
        collect_prior_step_indices(&transcript_bytes[..baseline_usize])
    } else {
        HashSet::new()
    };

    let slice = &transcript_bytes[baseline_usize..];
    if slice.is_empty() {
        return AgyMatchOutcome::NotFoundYet;
    }

    let mut parsed_any_event = false;
    let mut recognized_agy_lines = 0usize;
    let mut unknown_schema_lines = 0usize;
    let mut bad_middle_lines = 0usize;
    let mut saw_partial_trailing_line = false;

    let mut matched = false;
    let mut matched_user_step: Option<i64> = None;
    let mut matched_user_offset: u64 = 0;
    let mut matched_end_offset: u64 = baseline_offset;
    let mut user_created_at_ms: Option<i64> = None;
    let mut end_created_at_ms: Option<i64> = None;

    let mut seen_turn_steps: HashSet<i64> = HashSet::new();
    let mut duplicate_step_in_turn = false;
    let mut duplicate_trailing_final = false;
    let mut truncated_final_content = false;
    let mut used_sibling_full = false;
    let mut format_drift: Option<&'static str> = None;
    let mut unknown_event_in_turn = false;

    let mut planner_in_progress = false;
    let mut pending_tool_calls: usize = 0;
    let mut unresolved_running_generics: usize = 0;
    let mut final_planner_candidate: Option<String> = None;
    let mut final_planner_step: Option<i64> = None;
    let mut saw_explicit_empty_final_planner = false;
    let mut last_event_was_final_planner = false;

    let mut turn_interrupted = false;
    let mut turn_failed_detail: Option<String> = None;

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

        let Some(obj) = val.as_object() else {
            unknown_schema_lines += 1;
            continue;
        };
        let Some(step_type) = obj.get("type").and_then(Value::as_str) else {
            unknown_schema_lines += 1;
            if matched && format_drift.is_none() {
                format_drift = Some("format_drift_missing_type");
            }
            continue;
        };

        let is_known_type = matches!(
            step_type,
            "USER_INPUT"
                | "PLANNER_RESPONSE"
                | "GENERIC"
                | "SYSTEM_MESSAGE"
                | "ERROR_MESSAGE"
                | "CHECKPOINT"
        );
        if is_known_type {
            recognized_agy_lines += 1;
        } else {
            unknown_schema_lines += 1;
            if matched {
                unknown_event_in_turn = true;
            }
            continue;
        }

        let step_index = obj.get("step_index").and_then(Value::as_i64);
        let status = obj.get("status").and_then(Value::as_str);
        let created_at_ms = obj
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_utc_ms);
        let content_truncated = field_is_truncated(obj, "content");

        if !matched {
            if step_type == "USER_INPUT" {
                let Some(content_str) = resolve_agy_string_field(
                    obj,
                    "content",
                    content_truncated,
                    step_index,
                    "USER_INPUT",
                    sibling_full_bytes,
                ) else {
                    if obj
                        .get("content")
                        .is_some_and(|v| !v.is_null() && !v.is_string())
                    {
                        unknown_schema_lines += 1;
                    }
                    continue;
                };
                if content_str.contains(input_marker) {
                    if let Some(si) = step_index {
                        if prior_step_indices.contains(&si) {
                            return AgyMatchOutcome::Unmatched {
                                reason: "duplicate_trailing_entry",
                            };
                        }
                        seen_turn_steps.insert(si);
                    }
                    matched = true;
                    matched_user_step = step_index;
                    matched_user_offset = abs_line_start;
                    matched_end_offset = abs_line_end;
                    user_created_at_ms = created_at_ms;
                }
            }
            continue;
        }

        // Already inside the matched turn.
        if step_type == "USER_INPUT" {
            let content_opt = resolve_agy_string_field(
                obj,
                "content",
                content_truncated,
                step_index,
                "USER_INPUT",
                sibling_full_bytes,
            );
            if content_opt
                .as_deref()
                .is_some_and(|c| c.contains(input_marker))
            {
                if let Some(si) = step_index {
                    if seen_turn_steps.contains(&si) || prior_step_indices.contains(&si) {
                        duplicate_step_in_turn = true;
                    }
                }
                continue;
            }
            // Subsequent user prompt -> hard turn boundary!
            break;
        }

        if let Some(si) = step_index {
            if prior_step_indices.contains(&si) || !seen_turn_steps.insert(si) {
                duplicate_step_in_turn = true;
            }
        }

        match step_type {
            "PLANNER_RESPONSE" => {
                if obj
                    .get("content")
                    .is_some_and(|v| !v.is_null() && !v.is_string())
                {
                    format_drift = Some("format_drift_unexpected_content_shape");
                    continue;
                }
                if obj
                    .get("tool_calls")
                    .is_some_and(|v| !v.is_null() && !v.is_array())
                {
                    format_drift = Some("format_drift_unexpected_tool_calls_shape");
                    continue;
                }
                match status {
                    Some("CANCELED" | "CANCELLED") => {
                        turn_interrupted = true;
                        matched_end_offset = abs_line_end;
                        end_created_at_ms = created_at_ms;
                        break;
                    }
                    Some("ERROR" | "FAILED") => {
                        let detail = obj
                            .get("error")
                            .or_else(|| obj.get("content"))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("AGY planner step failed")
                            .to_string();
                        turn_failed_detail = Some(detail);
                        matched_end_offset = abs_line_end;
                        end_created_at_ms = created_at_ms;
                        break;
                    }
                    Some("RUNNING" | "GENERATING" | "PENDING" | "IN_PROGRESS") => {
                        planner_in_progress = true;
                        last_event_was_final_planner = false;
                        final_planner_candidate = None;
                    }
                    Some("DONE") => {
                        planner_in_progress = false;
                        let tool_calls_len = obj
                            .get("tool_calls")
                            .and_then(Value::as_array)
                            .map(Vec::len)
                            .unwrap_or(0);
                        if tool_calls_len > 0 {
                            // Interim tool-calling planner step (even if it also has narration
                            // `content`) is NEVER final assistant text.
                            pending_tool_calls += tool_calls_len;
                            final_planner_candidate = None;
                            final_planner_step = None;
                            saw_explicit_empty_final_planner = false;
                            last_event_was_final_planner = false;
                            matched_end_offset = abs_line_end;
                        } else {
                            // Tool-free completed PLANNER_RESPONSE!
                            if content_truncated {
                                match lookup_agy_full_content(
                                    sibling_full_bytes,
                                    step_index,
                                    "PLANNER_RESPONSE",
                                ) {
                                    Some(full_text) => {
                                        used_sibling_full = true;
                                        if last_event_was_final_planner
                                            && final_planner_candidate.is_some()
                                        {
                                            duplicate_trailing_final = true;
                                        }
                                        if !full_text.trim().is_empty() {
                                            final_planner_candidate = Some(full_text);
                                            final_planner_step = step_index;
                                            saw_explicit_empty_final_planner = false;
                                        } else {
                                            final_planner_candidate = None;
                                            saw_explicit_empty_final_planner = true;
                                        }
                                        last_event_was_final_planner = true;
                                        matched_end_offset = abs_line_end;
                                        end_created_at_ms = created_at_ms;
                                    }
                                    None => {
                                        truncated_final_content = true;
                                        matched_end_offset = abs_line_end;
                                        end_created_at_ms = created_at_ms;
                                    }
                                }
                            } else {
                                let text = obj
                                    .get("content")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                if last_event_was_final_planner && final_planner_candidate.is_some()
                                {
                                    duplicate_trailing_final = true;
                                }
                                if !text.trim().is_empty() {
                                    final_planner_candidate = Some(text);
                                    final_planner_step = step_index;
                                    saw_explicit_empty_final_planner = false;
                                } else {
                                    final_planner_candidate = None;
                                    saw_explicit_empty_final_planner = true;
                                }
                                last_event_was_final_planner = true;
                                matched_end_offset = abs_line_end;
                                end_created_at_ms = created_at_ms;
                            }
                        }
                    }
                    _ => {
                        format_drift = Some("format_drift_unknown_status");
                    }
                }
            }
            "GENERIC" => {
                // Tool / command / subagent execution record: NEVER final assistant text.
                last_event_was_final_planner = false;
                pending_tool_calls = pending_tool_calls.saturating_sub(1);
                if matches!(status, Some("RUNNING" | "PENDING" | "IN_PROGRESS")) {
                    unresolved_running_generics += 1;
                    final_planner_candidate = None;
                    final_planner_step = None;
                    saw_explicit_empty_final_planner = false;
                }
                matched_end_offset = abs_line_end;
            }
            "SYSTEM_MESSAGE" => {
                // Background task or subagent completion notification wakes the planner for a
                // follow-up step; clear any interim "waiting..." planner text written before wakeup.
                last_event_was_final_planner = false;
                if unresolved_running_generics > 0 {
                    unresolved_running_generics -= 1;
                    final_planner_candidate = None;
                    final_planner_step = None;
                    saw_explicit_empty_final_planner = false;
                }
                matched_end_offset = abs_line_end;
            }
            "ERROR_MESSAGE" => {
                let detail = obj
                    .get("error")
                    .or_else(|| obj.get("content"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("AGY turn failed with ERROR_MESSAGE")
                    .to_string();
                turn_failed_detail = Some(detail);
                matched_end_offset = abs_line_end;
                end_created_at_ms = created_at_ms;
                break;
            }
            "CHECKPOINT" => {
                // Context compaction checkpoint: never assistant output.
            }
            _ => {}
        }
    }

    if !parsed_any_event {
        if bad_middle_lines > 0 {
            return AgyMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript",
            };
        }
        return AgyMatchOutcome::NotFoundYet;
    }

    if !matched {
        if bad_middle_lines > 0 {
            return AgyMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript",
            };
        }
        if recognized_agy_lines == 0 && unknown_schema_lines > 0 {
            return AgyMatchOutcome::Unmatched {
                reason: "format_drift_unrecognized_schema",
            };
        }
        return AgyMatchOutcome::NotFoundYet;
    }

    let turn_id = match (matched_user_step, final_planner_step) {
        (Some(u), Some(f)) => Some(format!("step_{u}_to_{f}")),
        (Some(u), None) => Some(format!("step_{u}")),
        _ => None,
    };
    let duration_ms = user_created_at_ms
        .zip(end_created_at_ms)
        .map(|(u, e)| (e - u).max(0));
    let source = if is_full_transcript || used_sibling_full {
        "agy_transcript_full_jsonl"
    } else {
        "agy_transcript_jsonl"
    };

    if turn_interrupted {
        return AgyMatchOutcome::Matched {
            kind: AutoResultKind::Interrupted,
            body: None,
            evidence: AgyMatchEvidence {
                session_id: conversation_id.to_string(),
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "planner_response_canceled".to_string(),
                source: source.to_string(),
            },
        };
    }

    if let Some(detail) = turn_failed_detail {
        return AgyMatchOutcome::Matched {
            kind: AutoResultKind::Failed,
            body: Some(detail),
            evidence: AgyMatchEvidence {
                session_id: conversation_id.to_string(),
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "error_message".to_string(),
                source: source.to_string(),
            },
        };
    }

    if bad_middle_lines > 0 {
        return AgyMatchOutcome::Unmatched {
            reason: "truncated_or_corrupt_transcript",
        };
    }
    if let Some(reason) = format_drift {
        return AgyMatchOutcome::Unmatched { reason };
    }
    if duplicate_step_in_turn || duplicate_trailing_final {
        return AgyMatchOutcome::Unmatched {
            reason: "duplicate_trailing_entry",
        };
    }
    if truncated_final_content {
        return AgyMatchOutcome::Unmatched {
            reason: "truncated_entry",
        };
    }
    if saw_partial_trailing_line {
        return AgyMatchOutcome::InProgress {
            turn_id,
            matched_user_offset,
        };
    }

    // Still-running tool calls, running delegations (`GENERIC` `RUNNING` without subsequent wakeup),
    // or AGY conversation metadata reporting active execution MUST stay `InProgress`!
    if planner_in_progress
        || pending_tool_calls > 0
        || unresolved_running_generics > 0
        || run_status == Some("CASCADE_RUN_STATUS_RUNNING")
        || not_fully_idle == Some(true)
    {
        return AgyMatchOutcome::InProgress {
            turn_id,
            matched_user_offset,
        };
    }

    if let Some(text) = final_planner_candidate {
        let kind = classify_auto_output_kind(&text);
        return AgyMatchOutcome::Matched {
            kind,
            body: Some(text),
            evidence: AgyMatchEvidence {
                session_id: conversation_id.to_string(),
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "planner_response_final".to_string(),
                source: source.to_string(),
            },
        };
    }

    if saw_explicit_empty_final_planner {
        return AgyMatchOutcome::Matched {
            kind: AutoResultKind::NoOutput,
            body: None,
            evidence: AgyMatchEvidence {
                session_id: conversation_id.to_string(),
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "planner_response_no_output".to_string(),
                source: source.to_string(),
            },
        };
    }

    if unknown_event_in_turn {
        return AgyMatchOutcome::Unmatched {
            reason: "format_drift_unrecognized_event_type",
        };
    }

    AgyMatchOutcome::InProgress {
        turn_id,
        matched_user_offset,
    }
}

fn collect_prior_step_indices(prefix_bytes: &[u8]) -> HashSet<i64> {
    let mut out = HashSet::new();
    let text = String::from_utf8_lossy(prefix_bytes);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(si) = val.get("step_index").and_then(Value::as_i64) {
                out.insert(si);
            }
        }
    }
    out
}

fn field_is_truncated(obj: &serde_json::Map<String, Value>, field: &str) -> bool {
    obj.get("truncated_fields")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(field)))
}

fn resolve_agy_string_field(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    truncated: bool,
    step_index: Option<i64>,
    expected_type: &str,
    sibling_full_bytes: Option<&[u8]>,
) -> Option<String> {
    if truncated {
        if let Some(full) = lookup_agy_full_content(sibling_full_bytes, step_index, expected_type) {
            return Some(full);
        }
    }
    obj.get(field).and_then(Value::as_str).map(str::to_string)
}

fn lookup_agy_full_content(
    sibling_full_bytes: Option<&[u8]>,
    step_index: Option<i64>,
    expected_type: &str,
) -> Option<String> {
    let full_bytes = sibling_full_bytes?;
    let target_step = step_index?;
    let text = String::from_utf8_lossy(full_bytes);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("step_index").and_then(Value::as_i64) == Some(target_step)
            && val.get("type").and_then(Value::as_str) == Some(expected_type)
            && !val
                .as_object()
                .is_some_and(|o| field_is_truncated(o, "content"))
        {
            return val
                .get("content")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CONV_A: &str = "11111111-aaaa-4444-8888-aaaaaaaaaaaa";
    const CONV_B: &str = "22222222-bbbb-4444-8888-bbbbbbbbbbbb";

    fn jsonl(lines: &[Value]) -> Vec<u8> {
        let mut s = String::new();
        for l in lines {
            s.push_str(&l.to_string());
            s.push('\n');
        }
        s.into_bytes()
    }

    #[test]
    fn parses_workspace_uris_and_history_jsonl() {
        let uris = parse_agy_workspace_uris(r#"["file:///Users/dev/my%20repo/"]"#);
        assert_eq!(uris, vec!["/Users/dev/my repo"]);

        let hist = jsonl(&[
            json!({"conversationId": CONV_A, "workspace": "/Users/dev/proj-a/", "timestamp": 1797178000000i64}),
            json!({"conversationId": CONV_B, "workspace": "/Users/dev/proj-b", "timestamp": 1797178001000i64}),
        ]);
        let map = parse_agy_history_workspaces(&hist);
        assert_eq!(
            map.get(CONV_A).unwrap(),
            &vec!["/Users/dev/proj-a".to_string()]
        );
        assert_eq!(
            map.get(CONV_B).unwrap(),
            &vec!["/Users/dev/proj-b".to_string()]
        );
    }

    #[test]
    fn strict_session_selection_and_nested_subagent_exclusion() {
        let cand_a = AgyCandidateFile {
            conversation_id: CONV_A.into(),
            transcript_path: "/tmp/brain/a/transcript_full.jsonl".into(),
            full_transcript_path: None,
            is_full_transcript: true,
            meta: AgyConversationMeta {
                conversation_id: CONV_A.into(),
                workspaces: vec!["/work/shared".into()],
                is_nested_subagent: false,
                run_status: Some("CASCADE_RUN_STATUS_IDLE".into()),
                not_fully_idle: Some(false),
            },
            file_len: 100,
            modified_ms: 2000,
        };
        let cand_b = AgyCandidateFile {
            conversation_id: CONV_B.into(),
            transcript_path: "/tmp/brain/b/transcript_full.jsonl".into(),
            full_transcript_path: None,
            is_full_transcript: true,
            meta: AgyConversationMeta {
                conversation_id: CONV_B.into(),
                workspaces: vec!["/work/shared".into()],
                is_nested_subagent: false,
                run_status: Some("CASCADE_RUN_STATUS_IDLE".into()),
                not_fully_idle: Some(false),
            },
            file_len: 100,
            modified_ms: 2500,
        };
        let nested_sub = AgyCandidateFile {
            conversation_id: "33333333-cccc-4444-8888-cccccccccccc".into(),
            transcript_path: "/tmp/brain/sub/transcript_full.jsonl".into(),
            full_transcript_path: None,
            is_full_transcript: true,
            meta: AgyConversationMeta {
                conversation_id: "33333333-cccc-4444-8888-cccccccccccc".into(),
                workspaces: vec!["/work/shared".into()],
                is_nested_subagent: true,
                run_status: Some("CASCADE_RUN_STATUS_IDLE".into()),
                not_fully_idle: Some(false),
            },
            file_len: 100,
            modified_ms: 3000,
        };
        let list = vec![cand_a.clone(), cand_b.clone(), nested_sub];

        assert_eq!(
            select_verified_agy_session(&list, Some(CONV_A)),
            AgySessionSelection::Matched(cand_a)
        );
        assert_eq!(
            select_verified_agy_session(&list, None),
            AgySessionSelection::Unmatched {
                reason: "session_id_unverified"
            }
        );

        let filtered =
            filter_unverified_agy_candidates(&list, Some("/work/shared"), &[CONV_B], 1000);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].conversation_id, CONV_A);
    }

    #[test]
    fn matches_final_planner_response_ignoring_tools_thinking_narration_and_stale_turns() {
        let turn1 = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "source": "USER_EXPLICIT", "created_at": "2026-12-18T00:00:00.000Z", "content": "old turn 1"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "source": "MODEL", "created_at": "2026-12-18T00:00:02.000Z", "content": "STALE_TURN_1_ANSWER"}),
        ]);
        let baseline = turn1.len() as u64;

        let mut all = turn1;
        all.extend_from_slice(&jsonl(&[
            json!({"step_index": 2, "type": "USER_INPUT", "status": "DONE", "source": "USER_EXPLICIT", "created_at": "2026-12-18T00:01:00.000Z", "content": "[pat&mat send ask_agy_1] Check tests"}),
            // Interim narration + tool call MUST NOT be treated as final output!
            json!({"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "source": "MODEL", "created_at": "2026-12-18T00:01:01.000Z", "thinking": "internal thoughts", "content": "Let me inspect the test files first...", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "cargo test"}}]}),
            // Tool output (`GENERIC`) MUST NOT be treated as final output!
            json!({"step_index": 4, "type": "GENERIC", "status": "DONE", "source": "MODEL", "created_at": "2026-12-18T00:01:03.000Z", "exit_code": 0, "content": "tool stdout noise"}),
            // True final tool-free PLANNER_RESPONSE!
            json!({"step_index": 5, "type": "PLANNER_RESPONSE", "status": "DONE", "source": "MODEL", "created_at": "2026-12-18T00:01:04.250Z", "thinking": "summarizing", "content": "VERIFIED_AGY_FINAL_ANSWER"}),
            // Next turn boundary MUST NOT leak into Turn 2!
            json!({"step_index": 6, "type": "USER_INPUT", "status": "DONE", "source": "USER_EXPLICIT", "created_at": "2026-12-18T00:02:00.000Z", "content": "[pat&mat send ask_agy_2] Next turn"}),
            json!({"step_index": 7, "type": "PLANNER_RESPONSE", "status": "DONE", "source": "MODEL", "created_at": "2026-12-18T00:02:02.000Z", "content": "NEXT_TURN_MUST_NOT_LEAK"}),
        ]));

        let outcome = match_agy_turn_from_bytes(
            &all,
            None,
            CONV_A,
            true,
            Some("CASCADE_RUN_STATUS_IDLE"),
            Some(false),
            "[pat&mat send ask_agy_1]",
            baseline,
        );
        match outcome {
            AgyMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("VERIFIED_AGY_FINAL_ANSWER"));
                assert_eq!(evidence.source, "agy_transcript_full_jsonl");
                assert_eq!(evidence.session_id, CONV_A);
                assert_eq!(evidence.turn_id.as_deref(), Some("step_2_to_5"));
                assert_eq!(evidence.duration_ms, Some(4250));
                assert_eq!(evidence.baseline_offset, baseline);
            }
            other => panic!("expected Matched final answer, got {other:?}"),
        }
    }

    #[test]
    fn still_running_delegation_stays_in_progress_until_wakeup_and_final_response() {
        let mid_delegation = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "source": "USER_EXPLICIT", "created_at": "2026-12-18T00:00:00.000Z", "content": "[pat&mat send ask_del] Delegate check"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "source": "MODEL", "created_at": "2026-12-18T00:00:01.000Z", "tool_calls": [{"name": "invoke_subagent", "args": {"task": "audit"}}]}),
            json!({"step_index": 2, "type": "GENERIC", "status": "RUNNING", "source": "MODEL", "created_at": "2026-12-18T00:00:01.500Z", "content": "subagent started"}),
            // Interim message while waiting for async delegation wakeup MUST NOT finish turn!
            json!({"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "source": "MODEL", "created_at": "2026-12-18T00:00:02.000Z", "content": "Subagent is running, waiting for completion..."}),
        ]);

        let res_mid = match_agy_turn_from_bytes(
            &mid_delegation,
            None,
            CONV_A,
            true,
            None,
            None,
            "[pat&mat send ask_del]",
            0,
        );
        assert!(
            matches!(res_mid, AgyMatchOutcome::InProgress { .. }),
            "running delegation must stay InProgress, got {res_mid:?}"
        );

        // Now SYSTEM_MESSAGE completes the delegation and a new final PLANNER_RESPONSE arrives.
        let mut after = mid_delegation;
        after.extend_from_slice(&jsonl(&[
            json!({"step_index": 4, "type": "SYSTEM_MESSAGE", "status": "DONE", "source": "SYSTEM", "created_at": "2026-12-18T00:00:05.000Z", "content": "Subagent finished with OK"}),
            json!({"step_index": 5, "type": "PLANNER_RESPONSE", "status": "DONE", "source": "MODEL", "created_at": "2026-12-18T00:00:06.000Z", "content": "POST_DELEGATION_FINAL_ANSWER"}),
        ]));
        let res_done = match_agy_turn_from_bytes(
            &after,
            None,
            CONV_A,
            true,
            Some("CASCADE_RUN_STATUS_IDLE"),
            Some(false),
            "[pat&mat send ask_del]",
            0,
        );
        match res_done {
            AgyMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("POST_DELEGATION_FINAL_ANSWER"));
            }
            other => panic!("expected post-delegation final answer, got {other:?}"),
        }
    }

    #[test]
    fn handles_clarification_no_output_failed_and_interrupted() {
        // Clarification
        let clar = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-18T00:00:00.000Z", "content": "[pat&mat send ask_c] Deploy"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-18T00:00:01.000Z", "content": "Before I proceed, should I target staging or production?"}),
        ]);
        match match_agy_turn_from_bytes(
            &clar,
            None,
            CONV_A,
            true,
            None,
            None,
            "[pat&mat send ask_c]",
            0,
        ) {
            AgyMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::Clarification);
                assert!(body.unwrap().contains("staging or production"));
            }
            other => panic!("expected Clarification, got {other:?}"),
        }

        // NoOutput (explicit tool-free DONE planner step with empty content)
        let no_out = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-18T00:00:00.000Z", "content": "[pat&mat send ask_no] Silent"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-18T00:00:01.000Z", "thinking": "nothing to say", "content": ""}),
        ]);
        match match_agy_turn_from_bytes(
            &no_out,
            None,
            CONV_A,
            true,
            None,
            None,
            "[pat&mat send ask_no]",
            0,
        ) {
            AgyMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::NoOutput);
                assert_eq!(body, None);
            }
            other => panic!("expected NoOutput, got {other:?}"),
        }

        // Failed (`ERROR_MESSAGE`)
        let failed = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-18T00:00:00.000Z", "content": "[pat&mat send ask_f] Fail"}),
            json!({"step_index": 1, "type": "ERROR_MESSAGE", "status": "DONE", "created_at": "2026-12-18T00:00:01.500Z", "error": "model quota exceeded"}),
        ]);
        match match_agy_turn_from_bytes(
            &failed,
            None,
            CONV_A,
            true,
            None,
            None,
            "[pat&mat send ask_f]",
            0,
        ) {
            AgyMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::Failed);
                assert_eq!(body.as_deref(), Some("model quota exceeded"));
            }
            other => panic!("expected Failed, got {other:?}"),
        }

        // Interrupted (`PLANNER_RESPONSE` `CANCELED`)
        let canceled = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-18T00:00:00.000Z", "content": "[pat&mat send ask_i] Stop"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "CANCELED", "created_at": "2026-12-18T00:00:01.000Z", "thinking": "aborted"}),
        ]);
        match match_agy_turn_from_bytes(
            &canceled,
            None,
            CONV_A,
            true,
            None,
            None,
            "[pat&mat send ask_i]",
            0,
        ) {
            AgyMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::Interrupted);
                assert_eq!(body, None);
            }
            other => panic!("expected Interrupted, got {other:?}"),
        }
    }

    #[test]
    fn format_specific_failures_truncated_duplicate_trailing_and_format_drift_fail_closed() {
        // 1. Compact `transcript.jsonl` with `truncated_fields: ["content"]` and NO full sibling -> Unmatched!
        let compact_trunc = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "[pat&mat send ask_tr] Big"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Truncated prefix...", "truncated_fields": ["content"]}),
        ]);
        assert_eq!(
            match_agy_turn_from_bytes(
                &compact_trunc,
                None,
                CONV_A,
                false,
                None,
                None,
                "[pat&mat send ask_tr]",
                0
            ),
            AgyMatchOutcome::Unmatched {
                reason: "truncated_entry"
            }
        );

        // 1b. Same compact file WITH full sibling resolves full untruncated content cleanly!
        let full_sibling = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "[pat&mat send ask_tr] Big"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "FULL_UNTRUNCATED_AGY_BODY"}),
        ]);
        match match_agy_turn_from_bytes(
            &compact_trunc,
            Some(&full_sibling),
            CONV_A,
            false,
            None,
            None,
            "[pat&mat send ask_tr]",
            0,
        ) {
            AgyMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("FULL_UNTRUNCATED_AGY_BODY"));
                assert_eq!(evidence.source, "agy_transcript_full_jsonl");
            }
            other => panic!("expected sibling resolution, got {other:?}"),
        }

        // 2. Duplicate trailing entry (same step_index repeated or duplicate trailing PLANNER_RESPONSE) -> Unmatched!
        let dup_step = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "[pat&mat send ask_dup] Hi"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "First answer"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": "Duplicate trailing step"}),
        ]);
        assert_eq!(
            match_agy_turn_from_bytes(
                &dup_step,
                None,
                CONV_A,
                true,
                None,
                None,
                "[pat&mat send ask_dup]",
                0
            ),
            AgyMatchOutcome::Unmatched {
                reason: "duplicate_trailing_entry"
            }
        );

        // 3. Partial trailing JSON write -> InProgress (never returns partial text!)
        let mut partial = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "[pat&mat send ask_p] Stream"}),
        ]);
        partial.extend_from_slice(
            br#"{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","content":"half"#,
        );
        assert!(matches!(
            match_agy_turn_from_bytes(
                &partial,
                None,
                CONV_A,
                true,
                None,
                None,
                "[pat&mat send ask_p]",
                0
            ),
            AgyMatchOutcome::InProgress { .. }
        ));

        // 4. Corrupt middle line -> Unmatched!
        let corrupt_mid = b"{\"step_index\":0,\"type\":\"USER_INPUT\",\"status\":\"DONE\",\"content\":\"[pat&mat send ask_cm] Hi\"}\n{broken json\n{\"step_index\":1,\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"ok\"}\n";
        assert_eq!(
            match_agy_turn_from_bytes(
                corrupt_mid,
                None,
                CONV_A,
                true,
                None,
                None,
                "[pat&mat send ask_cm]",
                0
            ),
            AgyMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript"
            }
        );

        // 5. Format drift: non-string content / unrecognized schema -> Unmatched!
        let drift_content = jsonl(&[
            json!({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "[pat&mat send ask_dr] Drift"}),
            json!({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "content": [{"blocks": "new_v2_schema"}]}),
        ]);
        assert_eq!(
            match_agy_turn_from_bytes(
                &drift_content,
                None,
                CONV_A,
                true,
                None,
                None,
                "[pat&mat send ask_dr]",
                0
            ),
            AgyMatchOutcome::Unmatched {
                reason: "format_drift_unexpected_content_shape"
            }
        );

        let drift_schema = jsonl(&[
            json!({"schema_version": 2, "event": "user_prompt", "text": "[pat&mat send ask_dr2]"}),
            json!({"schema_version": 2, "event": "assistant_reply", "text": "new schema"}),
        ]);
        assert_eq!(
            match_agy_turn_from_bytes(
                &drift_schema,
                None,
                CONV_A,
                true,
                None,
                None,
                "[pat&mat send ask_dr2]",
                0
            ),
            AgyMatchOutcome::Unmatched {
                reason: "format_drift_unrecognized_schema"
            }
        );

        // 6. Truncated below baseline_offset -> Unmatched!
        assert_eq!(
            match_agy_turn_from_bytes(
                b"{}\n",
                None,
                CONV_A,
                true,
                None,
                None,
                "[pat&mat send ask_x]",
                500
            ),
            AgyMatchOutcome::Unmatched {
                reason: "transcript_truncated_before_baseline"
            }
        );
    }
}
