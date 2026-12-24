//! Pure deterministic DeepSeek Harness CLI (`dsh --profile acp`) ACP event-stream parser and
//! turn-output matcher (Phase 3 Issue #45; ADR 0007, ADR 0009).
//!
//! Operates strictly on structured ACP NDJSON turn event streams produced either:
//! - in memory by the live/reattached `AcpClient` (`dsh_acp_events`), or
//! - by sanitized deterministic test fixtures verifying all AC1 outcomes and failure modes.
//!
//! Guarantees:
//! - Zero filesystem/clock/process I/O.
//! - Strict binding by verified `acp_session_id`, `input_marker`, exact `prompt_id`, and
//!   `baseline_offset` (NEVER leaks prior turns or adjacent sessions in the same directory).
//! - Separates `agent_thought_chunk`, `tool_call`/`tool_call_update` outputs, interim narration
//!   before tool calls, pending permission requests, and nested subagent/task updates from final
//!   assistant text emitted before `prompt_completed(stop_reason="end_turn")`.
//! - Fails closed (`Unmatched`) on truncation below `baseline_offset`, `stop_reason="max_tokens"`,
//!   transport close before completion, corrupt middle lines, duplicate `seq` / duplicate trailing
//!   `prompt_completed`, session mismatch, and schema/format drift — NEVER backfilling stale text
//!   and NEVER fabricating explicit `reply`.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Canonical NDJSON encoders shared by `AcpClient` and detached `dsh-bridge` so pre-restart and
/// post-restart event streams maintain byte-identical structure and exact baseline offsets.
pub fn encode_dsh_prompt_submitted(
    seq: u64,
    ts_ms: i64,
    session_id: &str,
    prompt_id: u64,
    text: &str,
) -> Vec<u8> {
    encode_json_line(&json!({
        "seq": seq,
        "ts_ms": ts_ms,
        "event": "prompt_submitted",
        "session_id": session_id,
        "prompt_id": prompt_id,
        "text": text,
    }))
}

pub fn encode_dsh_session_update(
    seq: u64,
    ts_ms: i64,
    session_id: &str,
    prompt_id: Option<u64>,
    update: &Value,
) -> Vec<u8> {
    encode_json_line(&json!({
        "seq": seq,
        "ts_ms": ts_ms,
        "event": "session_update",
        "session_id": session_id,
        "prompt_id": prompt_id,
        "update": update,
    }))
}

pub fn encode_dsh_permission_requested(
    seq: u64,
    ts_ms: i64,
    session_id: &str,
    prompt_id: Option<u64>,
    tool_call_id: &str,
) -> Vec<u8> {
    encode_json_line(&json!({
        "seq": seq,
        "ts_ms": ts_ms,
        "event": "permission_requested",
        "session_id": session_id,
        "prompt_id": prompt_id,
        "tool_call_id": tool_call_id,
    }))
}

pub fn encode_dsh_permission_resolved(
    seq: u64,
    ts_ms: i64,
    session_id: &str,
    prompt_id: Option<u64>,
    tool_call_id: &str,
    outcome: &str,
) -> Vec<u8> {
    encode_json_line(&json!({
        "seq": seq,
        "ts_ms": ts_ms,
        "event": "permission_resolved",
        "session_id": session_id,
        "prompt_id": prompt_id,
        "tool_call_id": tool_call_id,
        "outcome": outcome,
    }))
}

pub fn encode_dsh_prompt_completed(
    seq: u64,
    ts_ms: i64,
    session_id: &str,
    prompt_id: u64,
    stop_reason: Option<&str>,
    error_code: Option<i64>,
    error_message: Option<&str>,
) -> Vec<u8> {
    let mut map = serde_json::Map::new();
    map.insert("seq".into(), json!(seq));
    map.insert("ts_ms".into(), json!(ts_ms));
    map.insert("event".into(), json!("prompt_completed"));
    map.insert("session_id".into(), json!(session_id));
    map.insert("prompt_id".into(), json!(prompt_id));
    if let Some(sr) = stop_reason {
        map.insert("stop_reason".into(), json!(sr));
    }
    if let Some(code) = error_code {
        map.insert("error_code".into(), json!(code));
    }
    if let Some(msg) = error_message {
        map.insert("error_message".into(), json!(msg));
    }
    encode_json_line(&Value::Object(map))
}

pub fn encode_dsh_transport_closed(
    seq: u64,
    ts_ms: i64,
    session_id: &str,
    prompt_id: Option<u64>,
    reason: &str,
) -> Vec<u8> {
    encode_json_line(&json!({
        "seq": seq,
        "ts_ms": ts_ms,
        "event": "transport_closed",
        "session_id": session_id,
        "prompt_id": prompt_id,
        "reason": reason,
    }))
}

fn encode_json_line(v: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(v).unwrap_or_default();
    bytes.push(b'\n');
    bytes
}

use crate::identity::Incarnation;
use crate::results::{
    AutoResultKind, classify_auto_output_kind, is_plausible_session_id, normalize_cwd_for_match,
};

/// Extract the verified `acp_session_id` from a `dsh_acp` [`Incarnation`]
/// (`kind = "dsh_acp"`, `value = "v1:<transport_gen>:<acp_session_id>:<dsh_pid>:<dsh_start_us>"`).
///
/// Always rejects non-`dsh_acp` incarnations (`process`, `host_terminal`, etc.), malformed values,
/// and path-traversal tokens.
pub fn extract_dsh_acp_session_id(inc: &Incarnation) -> Option<String> {
    if inc.kind != "dsh_acp" {
        return None;
    }
    let val = inc.value.trim();
    let mut parts = val.split(':');
    let version = parts.next()?;
    let transport_gen = parts.next()?;
    let sid = parts.next()?.trim();
    let dsh_pid = parts.next()?;
    let dsh_start = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version != "v1"
        || transport_gen.parse::<u64>().is_err()
        || dsh_pid.parse::<u32>().is_err()
        || dsh_start.parse::<u64>().is_err()
    {
        return None;
    }
    if is_plausible_session_id(sid) {
        Some(sid.to_string())
    } else {
        None
    }
}

/// Candidate `dsh` ACP session descriptor (used to prove same-directory multi-instance isolation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DshCandidateSession {
    pub acp_session_id: String,
    pub cwd: Option<String>,
    pub is_nested_child: bool,
    pub event_count: u64,
    pub updated_at_ms: i64,
}

/// Outcome of strictly selecting a `dsh` ACP session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DshSessionSelection {
    Matched(DshCandidateSession),
    NotFound,
    Unmatched { reason: &'static str },
}

/// Structured allowlisted evidence captured from a matched `dsh` ACP turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshMatchEvidence {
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

/// Result of matching a single work item's `input_marker` against a `dsh` ACP NDJSON event stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DshMatchOutcome {
    Matched {
        kind: AutoResultKind,
        body: Option<String>,
        evidence: DshMatchEvidence,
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

/// Strictly select the `dsh` ACP session belonging to a verified `acp_session_id`.
///
/// Never guesses an adjacent session by `cwd` alone (`expected_session_id == None` always returns
/// `Unmatched { reason: "session_id_unverified" }`).
pub fn select_verified_dsh_session(
    candidates: &[DshCandidateSession],
    expected_session_id: Option<&str>,
) -> DshSessionSelection {
    let Some(expected_sid) = expected_session_id.filter(|s| !s.is_empty()) else {
        return DshSessionSelection::Unmatched {
            reason: "session_id_unverified",
        };
    };
    let mut matches: Vec<&DshCandidateSession> = candidates
        .iter()
        .filter(|c| !c.is_nested_child && c.acp_session_id == expected_sid)
        .collect();
    match matches.len() {
        0 => DshSessionSelection::NotFound,
        1 => DshSessionSelection::Matched(matches.remove(0).clone()),
        _ => DshSessionSelection::Unmatched {
            reason: "duplicate_session_id",
        },
    }
}

/// Filter unverified `dsh` candidates (never guesses across multiple same-cwd sessions, excludes
/// nested child sessions and other live sessions).
pub fn filter_unverified_dsh_candidates<'a>(
    candidates: &'a [DshCandidateSession],
    expected_cwd: Option<&str>,
    excluded_session_ids: &[&str],
    min_updated_ms: i64,
) -> Vec<&'a DshCandidateSession> {
    let Some(want_cwd) = expected_cwd
        .map(normalize_cwd_for_match)
        .filter(|s| !s.is_empty())
    else {
        return Vec::new();
    };
    candidates
        .iter()
        .filter(|c| {
            if c.is_nested_child {
                return false;
            }
            if excluded_session_ids
                .iter()
                .any(|ex| *ex == c.acp_session_id)
            {
                return false;
            }
            if c.updated_at_ms < min_updated_ms {
                return false;
            }
            match c.cwd.as_deref() {
                Some(have) => normalize_cwd_for_match(have) == want_cwd,
                None => false,
            }
        })
        .collect()
}

/// Match a work item identified by `input_marker` within a structured `dsh` ACP NDJSON event
/// stream, strictly starting at `baseline_offset` (byte offset or prior-events boundary).
pub fn match_dsh_acp_turn_from_bytes(
    full_bytes: &[u8],
    expected_session_id: Option<&str>,
    input_marker: &str,
    baseline_offset: u64,
) -> DshMatchOutcome {
    if input_marker.trim().is_empty() {
        return DshMatchOutcome::Unmatched {
            reason: "empty_input_marker",
        };
    }
    let baseline_usize = usize::try_from(baseline_offset).unwrap_or(usize::MAX);
    if baseline_usize > full_bytes.len() {
        return DshMatchOutcome::Unmatched {
            reason: "transcript_truncated_before_baseline",
        };
    }

    let prior_seqs = if baseline_usize > 0 {
        collect_prior_dsh_seqs(&full_bytes[..baseline_usize])
    } else {
        HashSet::new()
    };

    let slice = &full_bytes[baseline_usize..];
    if slice.is_empty() {
        return DshMatchOutcome::NotFoundYet;
    }

    let mut parsed_any = false;
    let mut recognized_lines = 0usize;
    let mut unknown_lines = 0usize;
    let mut bad_middle_lines = 0usize;
    let mut saw_partial_trailing_line = false;

    let mut resolved_sid: Option<String> = expected_session_id
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut seen_seqs: HashSet<u64> = HashSet::new();

    let mut matched = false;
    let mut matched_prompt_id: Option<u64> = None;
    let mut matched_user_offset: u64 = 0;
    let mut matched_end_offset: u64 = baseline_offset;
    let mut started_ts_ms: Option<i64> = None;
    let mut ended_ts_ms: Option<i64> = None;

    let mut assistant_buf = String::new();
    let mut pending_tool_ids: HashSet<String> = HashSet::new();
    let mut pending_perm_ids: HashSet<String> = HashSet::new();
    let mut pending_nested: usize = 0;

    let mut completed_count = 0usize;
    let mut completed_stop_reason: Option<String> = None;
    let mut completed_error_detail: Option<String> = None;
    let mut transport_closed_before_complete = false;
    let mut duplicate_trailing_entry = false;
    let mut format_drift: Option<&'static str> = None;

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
        parsed_any = true;

        let Some(obj) = val.as_object() else {
            unknown_lines += 1;
            if matched && format_drift.is_none() {
                format_drift = Some("format_drift_non_object_event");
            }
            continue;
        };

        let Some(ev_kind) = obj.get("event").and_then(Value::as_str) else {
            unknown_lines += 1;
            if matched && format_drift.is_none() {
                format_drift = Some("format_drift_missing_event");
            }
            continue;
        };

        // Ignore explicitly nested sub-session / sidechain events!
        if obj.get("is_nested").and_then(Value::as_bool) == Some(true)
            || obj
                .get("parent_session_id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        {
            recognized_lines += 1;
            continue;
        }

        let seq = obj.get("seq").and_then(Value::as_u64);
        let ts_ms = obj.get("ts_ms").and_then(Value::as_i64);
        let line_sid = obj
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let line_prompt_id = obj.get("prompt_id").and_then(Value::as_u64);

        if let Some(sid) = line_sid {
            if let Some(ref want) = resolved_sid {
                if sid != want {
                    if matched {
                        return DshMatchOutcome::Unmatched {
                            reason: "session_id_mismatch",
                        };
                    }
                    // Unmatched event from another session -> fail closed if verified expected_session_id was given.
                    if expected_session_id.is_some() {
                        return DshMatchOutcome::Unmatched {
                            reason: "session_id_mismatch",
                        };
                    }
                    continue;
                }
            } else if is_plausible_session_id(sid) {
                resolved_sid = Some(sid.to_string());
            }
        }

        if let Some(s) = seq {
            if prior_seqs.contains(&s) || !seen_seqs.insert(s) {
                if matched {
                    duplicate_trailing_entry = true;
                } else {
                    return DshMatchOutcome::Unmatched {
                        reason: "duplicate_trailing_entry",
                    };
                }
            }
        }

        match ev_kind {
            "prompt_submitted" => {
                recognized_lines += 1;
                let Some(text) = obj.get("text").and_then(Value::as_str) else {
                    if matched && format_drift.is_none() {
                        format_drift = Some("format_drift_missing_prompt_text");
                    }
                    continue;
                };
                if !matched {
                    if text.contains(input_marker) {
                        let Some(pid) = line_prompt_id else {
                            return DshMatchOutcome::Unmatched {
                                reason: "format_drift_missing_prompt_id",
                            };
                        };
                        matched = true;
                        matched_prompt_id = Some(pid);
                        matched_user_offset = abs_line_start;
                        matched_end_offset = abs_line_end;
                        started_ts_ms = ts_ms;
                    }
                } else if text.contains(input_marker) {
                    duplicate_trailing_entry = true;
                } else if completed_count > 0 {
                    // Next prompt after our prompt completed -> hard turn boundary.
                    break;
                } else {
                    // Another prompt started before ours completed? Wait: stop scanning our turn
                    // ONLY if it's a different prompt_id (preserving duplicate checks).
                    if line_prompt_id != matched_prompt_id {
                        break;
                    }
                }
            }
            "session_update" => {
                recognized_lines += 1;
                if !matched {
                    continue;
                }
                if line_prompt_id.is_some() && line_prompt_id != matched_prompt_id {
                    continue;
                }
                let Some(update) = obj.get("update").and_then(Value::as_object) else {
                    if format_drift.is_none() {
                        format_drift = Some("format_drift_missing_update");
                    }
                    continue;
                };
                let Some(su) = update.get("sessionUpdate").and_then(Value::as_str) else {
                    if format_drift.is_none() {
                        format_drift = Some("format_drift_missing_session_update_kind");
                    }
                    continue;
                };
                matched_end_offset = abs_line_end;
                match su {
                    "agent_message_chunk" => {
                        match update
                            .get("content")
                            .and_then(|c| c.get("text"))
                            .or_else(|| update.get("text"))
                        {
                            Some(Value::String(txt)) => {
                                if completed_count > 0 {
                                    duplicate_trailing_entry = true;
                                } else {
                                    assistant_buf.push_str(txt);
                                }
                            }
                            _ => {
                                if format_drift.is_none() {
                                    format_drift = Some("format_drift_non_string_chunk_text");
                                }
                            }
                        }
                    }
                    "agent_thought_chunk" => {
                        // Reasoning/thought chunks are NEVER final assistant output.
                    }
                    "tool_call" => {
                        // Tool invocation proves any prior text was interim narration.
                        assistant_buf.clear();
                        if let Some(tid) = update
                            .get("toolCallId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            let status = update
                                .get("status")
                                .and_then(Value::as_str)
                                .unwrap_or("in_progress");
                            if !matches!(status, "completed" | "failed" | "cancelled") {
                                pending_tool_ids.insert(tid.to_string());
                            }
                        }
                    }
                    "tool_call_update" => {
                        // Tool output is NEVER assistant final text.
                        if let Some(tid) = update
                            .get("toolCallId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            let status = update
                                .get("status")
                                .and_then(Value::as_str)
                                .unwrap_or("completed");
                            if matches!(status, "completed" | "failed" | "cancelled") {
                                pending_tool_ids.remove(tid);
                            }
                        }
                    }
                    "subagent_spawned" | "task_backgrounded" => {
                        assistant_buf.clear();
                        pending_nested = pending_nested.saturating_add(1);
                    }
                    "subagent_finished" | "task_completed" => {
                        pending_nested = pending_nested.saturating_sub(1);
                    }
                    "available_commands_update"
                    | "config_option_update"
                    | "plan"
                    | "usage_update"
                    | "current_mode_update" => {}
                    _ => {
                        if format_drift.is_none() {
                            format_drift = Some("format_drift_unknown_session_update");
                        }
                    }
                }
            }
            "permission_requested" => {
                recognized_lines += 1;
                if !matched {
                    continue;
                }
                if line_prompt_id.is_some() && line_prompt_id != matched_prompt_id {
                    continue;
                }
                matched_end_offset = abs_line_end;
                let tid = obj
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .unwrap_or("perm")
                    .to_string();
                pending_perm_ids.insert(tid);
            }
            "permission_resolved" => {
                recognized_lines += 1;
                if !matched {
                    continue;
                }
                if line_prompt_id.is_some() && line_prompt_id != matched_prompt_id {
                    continue;
                }
                matched_end_offset = abs_line_end;
                let tid = obj
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .unwrap_or("perm");
                pending_perm_ids.remove(tid);
                pending_tool_ids.remove(tid);
            }
            "prompt_completed" => {
                recognized_lines += 1;
                if !matched {
                    continue;
                }
                if line_prompt_id != matched_prompt_id {
                    continue;
                }
                matched_end_offset = abs_line_end;
                ended_ts_ms = ts_ms;
                completed_count += 1;
                if completed_count > 1 {
                    duplicate_trailing_entry = true;
                    continue;
                }

                if let Some(err_code) = obj.get("error_code").and_then(Value::as_i64) {
                    let msg = obj
                        .get("error_message")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("dsh ACP RPC error");
                    completed_stop_reason = Some("error".to_string());
                    completed_error_detail = Some(format!("ACP error {err_code}: {msg}"));
                    continue;
                }

                match obj.get("stop_reason").and_then(Value::as_str) {
                    Some(
                        sr @ ("end_turn" | "stop_sequence" | "cancelled" | "max_tokens" | "refusal"
                        | "error"),
                    ) => {
                        completed_stop_reason = Some(sr.to_string());
                        if sr == "error" || sr == "refusal" {
                            let msg = obj
                                .get("error_message")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or(if sr == "refusal" {
                                    "dsh ACP stopped with refusal"
                                } else {
                                    "dsh ACP turn ended with error"
                                });
                            completed_error_detail = Some(msg.to_string());
                        }
                    }
                    _ => {
                        if format_drift.is_none() {
                            format_drift = Some("format_drift_unknown_stop_reason");
                        }
                    }
                }
            }
            "transport_closed" => {
                recognized_lines += 1;
                if matched && completed_count == 0 {
                    transport_closed_before_complete = true;
                    matched_end_offset = abs_line_end;
                }
            }
            _ => {
                unknown_lines += 1;
                if matched && format_drift.is_none() {
                    format_drift = Some("format_drift_unknown_event_kind");
                }
            }
        }
    }

    if !parsed_any {
        if bad_middle_lines > 0 {
            return DshMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript",
            };
        }
        return DshMatchOutcome::NotFoundYet;
    }

    if !matched {
        if bad_middle_lines > 0 {
            return DshMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript",
            };
        }
        if recognized_lines == 0 && unknown_lines > 0 {
            return DshMatchOutcome::Unmatched {
                reason: "format_drift_unrecognized_schema",
            };
        }
        return DshMatchOutcome::NotFoundYet;
    }

    if let Some(reason) = format_drift {
        return DshMatchOutcome::Unmatched { reason };
    }
    if bad_middle_lines > 0 {
        return DshMatchOutcome::Unmatched {
            reason: "truncated_or_corrupt_transcript",
        };
    }
    if duplicate_trailing_entry {
        return DshMatchOutcome::Unmatched {
            reason: "duplicate_trailing_entry",
        };
    }

    let turn_id = matched_prompt_id.map(|p| format!("acp-prompt-{p}"));
    let duration_ms = started_ts_ms.zip(ended_ts_ms).map(|(s, e)| (e - s).max(0));
    let Some(session_id) = resolved_sid else {
        return DshMatchOutcome::Unmatched {
            reason: "session_id_unverified",
        };
    };

    if transport_closed_before_complete {
        return DshMatchOutcome::Unmatched {
            reason: "acp_transport_closed_before_completion",
        };
    }

    if saw_partial_trailing_line {
        if completed_count > 0 {
            return DshMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript",
            };
        }
        return DshMatchOutcome::InProgress {
            turn_id,
            matched_user_offset,
        };
    }

    if completed_count == 0 {
        return DshMatchOutcome::InProgress {
            turn_id,
            matched_user_offset,
        };
    }

    if !pending_perm_ids.is_empty() || pending_nested > 0 {
        return DshMatchOutcome::Unmatched {
            reason: "incomplete_nested_or_permission_on_completion",
        };
    }

    match completed_stop_reason.as_deref() {
        Some("cancelled") => DshMatchOutcome::Matched {
            kind: AutoResultKind::Interrupted,
            body: None,
            evidence: DshMatchEvidence {
                session_id,
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "acp_stop_cancelled".to_string(),
                source: "dsh_acp_events".to_string(),
            },
        },
        Some("refusal") => {
            let trimmed = assistant_buf.trim();
            let body = if !trimmed.is_empty() {
                Some(trimmed.to_string())
            } else {
                completed_error_detail
            };
            DshMatchOutcome::Matched {
                kind: AutoResultKind::Refused,
                body,
                evidence: DshMatchEvidence {
                    session_id,
                    turn_id,
                    baseline_offset,
                    matched_user_offset,
                    end_offset: matched_end_offset,
                    duration_ms,
                    match_kind: "acp_stop_refusal".to_string(),
                    source: "dsh_acp_events".to_string(),
                },
            }
        }
        Some("error") => DshMatchOutcome::Matched {
            kind: AutoResultKind::Failed,
            body: completed_error_detail,
            evidence: DshMatchEvidence {
                session_id,
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "acp_stop_error".to_string(),
                source: "dsh_acp_events".to_string(),
            },
        },
        Some("max_tokens") => DshMatchOutcome::Unmatched {
            reason: "truncated_max_tokens",
        },
        Some("end_turn") | Some("stop_sequence") => {
            if !pending_tool_ids.is_empty() {
                return DshMatchOutcome::Unmatched {
                    reason: "incomplete_tool_call_on_end_turn",
                };
            }
            let trimmed = assistant_buf.trim();
            if trimmed.is_empty() {
                DshMatchOutcome::Matched {
                    kind: AutoResultKind::NoOutput,
                    body: None,
                    evidence: DshMatchEvidence {
                        session_id,
                        turn_id,
                        baseline_offset,
                        matched_user_offset,
                        end_offset: matched_end_offset,
                        duration_ms,
                        match_kind: "acp_end_turn_no_output".to_string(),
                        source: "dsh_acp_events".to_string(),
                    },
                }
            } else {
                let kind = classify_auto_output_kind(trimmed);
                DshMatchOutcome::Matched {
                    kind,
                    body: Some(trimmed.to_string()),
                    evidence: DshMatchEvidence {
                        session_id,
                        turn_id,
                        baseline_offset,
                        matched_user_offset,
                        end_offset: matched_end_offset,
                        duration_ms,
                        match_kind: "acp_end_turn".to_string(),
                        source: "dsh_acp_events".to_string(),
                    },
                }
            }
        }
        _ => DshMatchOutcome::Unmatched {
            reason: "format_drift_unknown_stop_reason",
        },
    }
}

fn collect_prior_dsh_seqs(prefix: &[u8]) -> HashSet<u64> {
    let mut seqs = HashSet::new();
    for line in String::from_utf8_lossy(prefix).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(s) = val.get("seq").and_then(Value::as_u64) {
                seqs.insert(s);
            }
        }
    }
    seqs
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
    fn dsh_input_attribution_tool_output_filtering_and_baseline_exclusion() {
        let sid = "acp-sess-11112222";
        let turn0 = jsonl(&[
            json!({"seq": 1, "event": "prompt_submitted", "session_id": sid, "prompt_id": 4, "ts_ms": 1000, "text": "[pat&mat send m-old] old"}),
            json!({"seq": 2, "event": "session_update", "session_id": sid, "prompt_id": 4, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "STALE_TEXT"}}}),
            json!({"seq": 3, "event": "prompt_completed", "session_id": sid, "prompt_id": 4, "stop_reason": "end_turn", "ts_ms": 1200}),
        ]);
        let baseline = turn0.len() as u64;

        let mut full = turn0;
        full.extend_from_slice(&jsonl(&[
            json!({"seq": 4, "event": "prompt_submitted", "session_id": sid, "prompt_id": 5, "ts_ms": 2000, "text": "[pat&mat send m-new] inspect"}),
            json!({"seq": 5, "event": "session_update", "session_id": sid, "prompt_id": 5, "update": {"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "internal thought"}}}),
            json!({"seq": 6, "event": "session_update", "session_id": sid, "prompt_id": 5, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Calling tool..."}}}),
            json!({"seq": 7, "event": "session_update", "session_id": sid, "prompt_id": 5, "update": {"sessionUpdate": "tool_call", "toolCallId": "tc-1", "status": "in_progress"}}),
            json!({"seq": 8, "event": "session_update", "session_id": sid, "prompt_id": 5, "update": {"sessionUpdate": "tool_call_update", "toolCallId": "tc-1", "status": "completed", "content": [{"type": "content", "content": {"type": "text", "text": "RAW_TOOL_OUTPUT"}}]}}),
            json!({"seq": 9, "event": "session_update", "session_id": sid, "prompt_id": 5, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Final ACP "}}}),
            json!({"seq": 10, "event": "session_update", "session_id": sid, "prompt_id": 5, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "result: PASS"}}}),
            json!({"seq": 11, "event": "prompt_completed", "session_id": sid, "prompt_id": 5, "stop_reason": "end_turn", "ts_ms": 2650}),
        ]));

        // Baseline strictly excludes stale turn 0!
        assert_eq!(
            match_dsh_acp_turn_from_bytes(&full, Some(sid), "[pat&mat send m-old]", baseline),
            DshMatchOutcome::NotFoundYet
        );

        // Matches turn 1 cleanly, discarding thought, pre-tool narration, and tool output!
        match match_dsh_acp_turn_from_bytes(&full, Some(sid), "[pat&mat send m-new]", baseline) {
            DshMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Final ACP result: PASS"));
                assert_eq!(evidence.session_id, sid);
                assert_eq!(evidence.turn_id.as_deref(), Some("acp-prompt-5"));
                assert_eq!(evidence.duration_ms, Some(650));
                assert_eq!(evidence.source, "dsh_acp_events");
            }
            other => panic!("expected Matched FinalAnswer, got {other:?}"),
        }
    }

    #[test]
    fn dsh_error_interrupt_no_output_and_nested_tasks() {
        let sid = "acp-sess-22223333";

        // Error
        let err_ev = jsonl(&[
            json!({"seq": 1, "event": "prompt_submitted", "session_id": sid, "prompt_id": 1, "ts_ms": 100, "text": "[pat&mat send m-err]"}),
            json!({"seq": 2, "event": "prompt_completed", "session_id": sid, "prompt_id": 1, "error_code": -32603, "error_message": "model error", "ts_ms": 200}),
        ]);
        match match_dsh_acp_turn_from_bytes(&err_ev, Some(sid), "[pat&mat send m-err]", 0) {
            DshMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::Failed);
                assert!(body.unwrap().contains("model error"));
            }
            other => panic!("expected Failed, got {other:?}"),
        }

        // Interrupted
        let can_ev = jsonl(&[
            json!({"seq": 1, "event": "prompt_submitted", "session_id": sid, "prompt_id": 2, "ts_ms": 100, "text": "[pat&mat send m-can]"}),
            json!({"seq": 2, "event": "prompt_completed", "session_id": sid, "prompt_id": 2, "stop_reason": "cancelled", "ts_ms": 250}),
        ]);
        match match_dsh_acp_turn_from_bytes(&can_ev, Some(sid), "[pat&mat send m-can]", 0) {
            DshMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::Interrupted);
                assert!(body.is_none());
            }
            other => panic!("expected Interrupted, got {other:?}"),
        }

        // NoOutput (only thought chunk + end_turn)
        let no_ev = jsonl(&[
            json!({"seq": 1, "event": "prompt_submitted", "session_id": sid, "prompt_id": 3, "ts_ms": 100, "text": "[pat&mat send m-no]"}),
            json!({"seq": 2, "event": "session_update", "session_id": sid, "prompt_id": 3, "update": {"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "hmm"}}}),
            json!({"seq": 3, "event": "prompt_completed", "session_id": sid, "prompt_id": 3, "stop_reason": "end_turn", "ts_ms": 250}),
        ]);
        match match_dsh_acp_turn_from_bytes(&no_ev, Some(sid), "[pat&mat send m-no]", 0) {
            DshMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::NoOutput);
                assert!(body.is_none());
            }
            other => panic!("expected NoOutput, got {other:?}"),
        }

        // Nested child events excluded; active nested task keeps InProgress until finished
        let nest_ev = jsonl(&[
            json!({"seq": 1, "event": "prompt_submitted", "session_id": sid, "prompt_id": 4, "ts_ms": 100, "text": "[pat&mat send m-nest]"}),
            json!({"seq": 2, "event": "session_update", "session_id": sid, "prompt_id": 4, "update": {"sessionUpdate": "subagent_spawned"}}),
            json!({"seq": 3, "event": "session_update", "session_id": "nested-child-9999", "parent_session_id": sid, "is_nested": true, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "CHILD_TEXT_MUST_NOT_LEAK"}}}),
            json!({"seq": 4, "event": "session_update", "session_id": sid, "prompt_id": 4, "update": {"sessionUpdate": "subagent_finished"}}),
            json!({"seq": 5, "event": "session_update", "session_id": sid, "prompt_id": 4, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Parent final summary."}}}),
            json!({"seq": 6, "event": "prompt_completed", "session_id": sid, "prompt_id": 4, "stop_reason": "end_turn", "ts_ms": 400}),
        ]);
        match match_dsh_acp_turn_from_bytes(&nest_ev, Some(sid), "[pat&mat send m-nest]", 0) {
            DshMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Parent final summary."));
            }
            other => panic!("expected Matched parent summary, got {other:?}"),
        }
    }

    #[test]
    fn dsh_fail_closed_on_truncation_drift_duplicate_tail_closed_transport_and_same_dir_ambiguity()
    {
        let sid = "acp-sess-33334444";

        // 1. Truncated below baseline
        assert_eq!(
            match_dsh_acp_turn_from_bytes(b"short\n", Some(sid), "[pat&mat send m1]", 200),
            DshMatchOutcome::Unmatched {
                reason: "transcript_truncated_before_baseline"
            }
        );

        // 2. max_tokens truncation fails closed
        let max_tok = jsonl(&[
            json!({"seq": 1, "event": "prompt_submitted", "session_id": sid, "prompt_id": 1, "ts_ms": 100, "text": "[pat&mat send m-max]"}),
            json!({"seq": 2, "event": "session_update", "session_id": sid, "prompt_id": 1, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "partial..."}}}),
            json!({"seq": 3, "event": "prompt_completed", "session_id": sid, "prompt_id": 1, "stop_reason": "max_tokens", "ts_ms": 200}),
        ]);
        assert_eq!(
            match_dsh_acp_turn_from_bytes(&max_tok, Some(sid), "[pat&mat send m-max]", 0),
            DshMatchOutcome::Unmatched {
                reason: "truncated_max_tokens"
            }
        );

        // 3. Transport closed mid-stream NEVER backfills partial text!
        let closed = jsonl(&[
            json!({"seq": 1, "event": "prompt_submitted", "session_id": sid, "prompt_id": 1, "ts_ms": 100, "text": "[pat&mat send m-eof]"}),
            json!({"seq": 2, "event": "session_update", "session_id": sid, "prompt_id": 1, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "half answer"}}}),
            json!({"seq": 3, "event": "transport_closed", "session_id": sid, "reason": "EOF"}),
        ]);
        assert_eq!(
            match_dsh_acp_turn_from_bytes(&closed, Some(sid), "[pat&mat send m-eof]", 0),
            DshMatchOutcome::Unmatched {
                reason: "acp_transport_closed_before_completion"
            }
        );

        // 4. Duplicate trailing completion
        let dup = jsonl(&[
            json!({"seq": 1, "event": "prompt_submitted", "session_id": sid, "prompt_id": 1, "ts_ms": 100, "text": "[pat&mat send m-dup]"}),
            json!({"seq": 2, "event": "session_update", "session_id": sid, "prompt_id": 1, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "ok"}}}),
            json!({"seq": 3, "event": "prompt_completed", "session_id": sid, "prompt_id": 1, "stop_reason": "end_turn", "ts_ms": 200}),
            json!({"seq": 4, "event": "prompt_completed", "session_id": sid, "prompt_id": 1, "stop_reason": "end_turn", "ts_ms": 210}),
        ]);
        assert_eq!(
            match_dsh_acp_turn_from_bytes(&dup, Some(sid), "[pat&mat send m-dup]", 0),
            DshMatchOutcome::Unmatched {
                reason: "duplicate_trailing_entry"
            }
        );

        // 5. Format drift (unknown stop_reason)
        let drift = jsonl(&[
            json!({"seq": 1, "event": "prompt_submitted", "session_id": sid, "prompt_id": 1, "ts_ms": 100, "text": "[pat&mat send m-drift]"}),
            json!({"seq": 2, "event": "prompt_completed", "session_id": sid, "prompt_id": 1, "stop_reason": "new_schema_v9", "ts_ms": 200}),
        ]);
        assert_eq!(
            match_dsh_acp_turn_from_bytes(&drift, Some(sid), "[pat&mat send m-drift]", 0),
            DshMatchOutcome::Unmatched {
                reason: "format_drift_unknown_stop_reason"
            }
        );

        // 6. Same-directory multi-instance ambiguity
        let c1 = DshCandidateSession {
            acp_session_id: "acp-sess-aaaa1111".into(),
            cwd: Some("/work/repo".into()),
            is_nested_child: false,
            event_count: 5,
            updated_at_ms: 2000,
        };
        let c2 = DshCandidateSession {
            acp_session_id: "acp-sess-bbbb2222".into(),
            cwd: Some("/work/repo".into()),
            is_nested_child: false,
            event_count: 5,
            updated_at_ms: 2100,
        };
        assert_eq!(
            select_verified_dsh_session(&[c1.clone(), c2.clone()], None),
            DshSessionSelection::Unmatched {
                reason: "session_id_unverified"
            }
        );
        assert_eq!(
            filter_unverified_dsh_candidates(&[c1, c2], Some("/work/repo"), &[], 1500).len(),
            2
        );
    }

    #[test]
    fn p6_dsh_refusal_maps_to_refused_distinct_from_failed() {
        let sid = "acp-sess-refusal-p6";
        let refusal = jsonl(&[
            json!({"seq": 1, "event": "prompt_submitted", "session_id": sid, "prompt_id": 1, "ts_ms": 100, "text": "[pat&mat send m-ref]"}),
            json!({"seq": 2, "event": "session_update", "session_id": sid, "prompt_id": 1, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Policy refusal explanation"}}}),
            json!({"seq": 3, "event": "prompt_completed", "session_id": sid, "prompt_id": 1, "stop_reason": "refusal", "ts_ms": 200}),
        ]);
        match match_dsh_acp_turn_from_bytes(&refusal, Some(sid), "[pat&mat send m-ref]", 0) {
            DshMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::Refused);
                assert_eq!(body.as_deref(), Some("Policy refusal explanation"));
            }
            other => panic!("expected AutoResultKind::Refused, got {other:?}"),
        }
    }
}
