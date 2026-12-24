//! Pure deterministic Claude Code (`claude`) project JSONL parser and turn-output matcher
//! (Phase 3 Issue #44; ADR 0007).
//!
//! Real `claude` (`2.1.346 (Claude Code)`) transcript layout:
//! - `<claudeConfigDir>/projects/<encoded-cwd>/<session-id>.jsonl`
//!   (nested subagents live under `<session-id>/subagents/*.jsonl` and carry `isSidechain: true`;
//!   both are strictly excluded from parent turn output matching).
//!
//! Guarantees:
//! - Zero filesystem/clock/process I/O: callers supply session metadata and raw bytes.
//! - Binds strictly by verified `sessionId`, `input_marker`, turn boundaries, and
//!   `baseline_offset`; excludes adjacent sessions in the same directory and sidechain/subagent
//!   messages (`isSidechain == true` or non-empty `agentId`).
//! - Distinguishes tool calls (`tool_use`), tool results (`user` entries with `tool_result`
//!   blocks), thinking blocks, interim narration on `stop_reason == "tool_use"` assistant lines,
//!   still-running delegations (`pendingBackgroundAgentCount > 0`, unresolved `tool_use_id`s, or
//!   `stop_hook_summary.preventedContinuation == true`), and system/bookkeeping entries from true
//!   final assistant text (`stop_reason == "end_turn"`).
//! - Fails closed (`Unmatched`) on file truncation below `baseline_offset`, corrupt middle lines,
//!   `stop_reason == "max_tokens"` truncation, duplicate `uuid` / duplicate trailing `end_turn`
//!   entries, and schema/format drift — keeping explicit `patmat reply` open.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::results::{
    AutoResultKind, classify_auto_output_kind, normalize_cwd_for_match, parse_rfc3339_utc_ms,
};

/// Parsed header metadata from a Claude Code project session JSONL file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaudeSessionMeta {
    pub session_id: String,
    pub cwd: Option<String>,
    pub is_sidechain_file: bool,
}

/// Candidate Claude Code project JSONL file descriptor supplied by the daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaudeCandidateFile {
    pub path: String,
    pub meta: ClaudeSessionMeta,
    pub file_len: u64,
    pub modified_ms: i64,
}

/// Outcome of strictly selecting the Claude Code transcript file for a target instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaudeSessionSelection {
    Matched(ClaudeCandidateFile),
    NotFound,
    Unmatched { reason: &'static str },
}

/// Structured allowlisted evidence captured from a matched Claude Code turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeMatchEvidence {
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

/// Result of matching a single work item's `input_marker` against a Claude Code JSONL slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaudeMatchOutcome {
    Matched {
        kind: AutoResultKind,
        body: Option<String>,
        evidence: ClaudeMatchEvidence,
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

/// Parse `sessionId`, `cwd`, and sidechain status from the initial lines of a Claude project JSONL.
pub fn parse_claude_session_meta(header_bytes: &[u8]) -> Option<ClaudeSessionMeta> {
    let text = String::from_utf8_lossy(header_bytes);
    let mut session_id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut saw_any_record = false;
    let mut saw_non_sidechain = false;

    for line in text.lines().take(64) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        if let Some(sid) = obj
            .get("sessionId")
            .or_else(|| obj.get("session_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            saw_any_record = true;
            if session_id.is_none() {
                session_id = Some(sid.to_string());
            }
        }
        if cwd.is_none() {
            if let Some(c) = obj
                .get("cwd")
                .and_then(Value::as_str)
                .map(normalize_cwd_for_match)
                .filter(|s| !s.is_empty())
            {
                cwd = Some(c);
            }
        }
        if obj.get("type").is_some() {
            saw_any_record = true;
            if obj.get("isSidechain").and_then(Value::as_bool) != Some(true) {
                saw_non_sidechain = true;
            }
        }
        if session_id.is_some() && cwd.is_some() && saw_non_sidechain {
            break;
        }
    }

    let session_id = session_id?;
    Some(ClaudeSessionMeta {
        session_id,
        cwd,
        is_sidechain_file: saw_any_record && !saw_non_sidechain,
    })
}

/// Strictly select the Claude session JSONL belonging to a verified `session_id`.
///
/// Never guesses an adjacent session by `cwd` alone (`expected_session_id == None` always returns
/// `Unmatched { reason: "session_id_unverified" }`).
pub fn select_verified_claude_session(
    candidates: &[ClaudeCandidateFile],
    expected_session_id: Option<&str>,
) -> ClaudeSessionSelection {
    let Some(expected_sid) = expected_session_id.filter(|s| !s.is_empty()) else {
        return ClaudeSessionSelection::Unmatched {
            reason: "session_id_unverified",
        };
    };
    let mut matches: Vec<&ClaudeCandidateFile> = candidates
        .iter()
        .filter(|c| !c.meta.is_sidechain_file && c.meta.session_id == expected_sid)
        .collect();
    match matches.len() {
        0 => ClaudeSessionSelection::NotFound,
        1 => ClaudeSessionSelection::Matched(matches.remove(0).clone()),
        _ => ClaudeSessionSelection::Unmatched {
            reason: "duplicate_session_files",
        },
    }
}

/// Filter unverified Claude candidates for an instance lacking a host-reported session ID:
/// - Excludes sidechain/subagent files (`is_sidechain_file == true`).
/// - Excludes all session IDs belonging to other live instances (`excluded_session_ids`).
/// - Filters by modification timestamp floor (`min_modified_ms`).
/// - Filters by exact normalized `cwd` when candidate `cwd` is known.
pub fn filter_unverified_claude_candidates<'a>(
    candidates: &'a [ClaudeCandidateFile],
    expected_cwd: Option<&str>,
    excluded_session_ids: &[&str],
    min_modified_ms: i64,
) -> Vec<&'a ClaudeCandidateFile> {
    let want_cwd = expected_cwd.map(normalize_cwd_for_match);
    candidates
        .iter()
        .filter(|c| {
            if c.meta.is_sidechain_file {
                return false;
            }
            if excluded_session_ids
                .iter()
                .any(|ex| *ex == c.meta.session_id)
            {
                return false;
            }
            if c.modified_ms < min_modified_ms {
                return false;
            }
            if let (Some(want), Some(have)) = (want_cwd.as_deref(), c.meta.cwd.as_deref()) {
                if normalize_cwd_for_match(have) != want {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Match a work item identified by `input_marker` within raw Claude Code project JSONL bytes,
/// strictly starting at `baseline_offset` (never leaking prior turns).
pub fn match_claude_turn_from_bytes(
    full_bytes: &[u8],
    expected_session_id: Option<&str>,
    input_marker: &str,
    baseline_offset: u64,
) -> ClaudeMatchOutcome {
    if input_marker.trim().is_empty() {
        return ClaudeMatchOutcome::Unmatched {
            reason: "empty_input_marker",
        };
    }

    let baseline_usize = usize::try_from(baseline_offset).unwrap_or(usize::MAX);
    if baseline_usize > full_bytes.len() {
        return ClaudeMatchOutcome::Unmatched {
            reason: "transcript_truncated_before_baseline",
        };
    }

    let header_slice = &full_bytes[..full_bytes.len().min(64 * 1024)];
    let Some(meta) = parse_claude_session_meta(header_slice) else {
        // Distinguish unrecognized non-empty schema drift from empty/not-yet-written files.
        let text = String::from_utf8_lossy(header_slice);
        let has_json = text
            .lines()
            .any(|l| !l.trim().is_empty() && serde_json::from_str::<Value>(l.trim()).is_ok());
        if has_json {
            return ClaudeMatchOutcome::Unmatched {
                reason: "format_drift_missing_session_id",
            };
        }
        return ClaudeMatchOutcome::Unmatched {
            reason: "missing_session_meta",
        };
    };
    if meta.is_sidechain_file {
        return ClaudeMatchOutcome::Unmatched {
            reason: "sidechain_subagent_transcript",
        };
    }
    if let Some(expected_sid) = expected_session_id.filter(|s| !s.is_empty()) {
        if meta.session_id != expected_sid {
            return ClaudeMatchOutcome::Unmatched {
                reason: "session_id_mismatch",
            };
        }
    }

    let (prior_uuids, prior_msg_ids) = if baseline_usize > 0 {
        collect_prior_claude_ids(&full_bytes[..baseline_usize])
    } else {
        (HashSet::new(), HashSet::new())
    };

    let slice = &full_bytes[baseline_usize..];
    if slice.is_empty() {
        return ClaudeMatchOutcome::NotFoundYet;
    }

    let mut parsed_any_event = false;
    let mut recognized_claude_lines = 0usize;
    let mut unknown_schema_lines = 0usize;
    let mut bad_middle_lines = 0usize;
    let mut saw_partial_trailing_line = false;

    let mut matched = false;
    let mut matched_turn_id: Option<String> = None;
    let mut matched_user_offset: u64 = 0;
    let mut matched_end_offset: u64 = baseline_offset;
    let mut user_timestamp_ms: Option<i64> = None;
    let mut end_timestamp_ms: Option<i64> = None;

    let mut seen_turn_uuids: HashSet<String> = HashSet::new();
    let mut duplicate_trailing_entry = false;
    let mut format_drift: Option<&'static str> = None;
    let mut unknown_event_in_turn = false;
    let mut truncated_max_tokens = false;

    let mut pending_tool_use_ids: HashSet<String> = HashSet::new();
    let mut tool_use_msg_ids: HashSet<String> = HashSet::new();
    let mut pending_background_agents: u64 = 0;
    let mut launched_background_agents: u64 = 0;
    let mut stop_hook_continuing = false;
    let mut streaming_in_progress = false;

    let mut saw_end_turn = false;
    let mut saw_explicit_empty_end_turn = false;
    let mut saw_turn_duration = false;
    let mut turn_duration_ms: Option<i64> = None;
    let mut final_text_candidate: Option<String> = None;
    let mut final_text_msg_id: Option<String> = None;

    let mut turn_interrupted = false;
    let mut turn_failed_detail: Option<String> = None;
    let mut turn_refused_detail: Option<String> = None;
    let mut pending_system_api_error: Option<String> = None;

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
        let Some(entry_type) = obj.get("type").and_then(Value::as_str) else {
            unknown_schema_lines += 1;
            if matched && format_drift.is_none() {
                format_drift = Some("format_drift_missing_type");
            }
            continue;
        };

        // Ignore nested subagent / sidechain lines everywhere!
        if obj.get("isSidechain").and_then(Value::as_bool) == Some(true)
            || obj
                .get("agentId")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        {
            recognized_claude_lines += 1;
            continue;
        }

        // Verify per-line sessionId if present matches the file's sessionId.
        if let Some(line_sid) = obj
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if line_sid != meta.session_id {
                return ClaudeMatchOutcome::Unmatched {
                    reason: "session_id_mismatch",
                };
            }
        }

        let uuid = obj
            .get("uuid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let ts_ms = obj
            .get("timestamp")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_utc_ms);

        match entry_type {
            "user" => {
                recognized_claude_lines += 1;
                let is_meta = obj.get("isMeta").and_then(Value::as_bool) == Some(true);
                let is_system_prompt =
                    obj.get("promptSource").and_then(Value::as_str) == Some("system");
                let Some(msg) = obj.get("message").and_then(Value::as_object) else {
                    if matched && format_drift.is_none() {
                        format_drift = Some("format_drift_unexpected_message_shape");
                    }
                    continue;
                };
                let (user_text, tool_result_ids, has_tool_result) =
                    extract_claude_user_content(msg);

                // Resolve pending tool_use IDs on tool_result lines.
                if matched && has_tool_result {
                    for tid in tool_result_ids {
                        pending_tool_use_ids.remove(&tid);
                    }
                    matched_end_offset = abs_line_end;
                    if user_text.trim().is_empty() {
                        continue;
                    }
                }

                // Real Claude user interrupt line inside matched turn!
                if matched && is_claude_interrupt_text(&user_text) {
                    turn_interrupted = true;
                    matched_end_offset = abs_line_end;
                    end_timestamp_ms = ts_ms;
                    break;
                }

                // System wakeups (e.g. background Agent completion notifications) do NOT end our
                // matched turn; they wake the assistant to produce the post-delegation answer.
                if matched
                    && (is_system_prompt
                        || is_meta
                        || user_text.trim_start().starts_with("<task-notification>"))
                {
                    if pending_background_agents > 0 || launched_background_agents > 0 {
                        pending_background_agents = pending_background_agents.saturating_sub(1);
                        launched_background_agents = launched_background_agents.saturating_sub(1);
                        final_text_candidate = None;
                        final_text_msg_id = None;
                        saw_end_turn = false;
                        saw_turn_duration = false;
                        turn_duration_ms = None;
                    }
                    matched_end_offset = abs_line_end;
                    continue;
                }

                if is_meta || is_system_prompt || (has_tool_result && user_text.trim().is_empty()) {
                    continue;
                }
                if user_text.trim().is_empty() {
                    continue;
                }

                if !matched {
                    if user_text.contains(input_marker) {
                        if let Some(u) = uuid {
                            if prior_uuids.contains(u) {
                                return ClaudeMatchOutcome::Unmatched {
                                    reason: "duplicate_trailing_entry",
                                };
                            }
                            seen_turn_uuids.insert(u.to_string());
                        }
                        matched = true;
                        matched_turn_id = obj
                            .get("promptId")
                            .and_then(Value::as_str)
                            .or(uuid)
                            .map(str::to_string);
                        matched_user_offset = abs_line_start;
                        matched_end_offset = abs_line_end;
                        user_timestamp_ms = ts_ms;
                    }
                } else if user_text.contains(input_marker) {
                    if let Some(u) = uuid {
                        if prior_uuids.contains(u) || !seen_turn_uuids.insert(u.to_string()) {
                            duplicate_trailing_entry = true;
                        }
                    }
                } else {
                    // Subsequent non-meta user prompt -> hard turn boundary!
                    break;
                }
            }
            "assistant" => {
                recognized_claude_lines += 1;
                if !matched {
                    continue;
                }
                if let Some(u) = uuid {
                    if prior_uuids.contains(u) || !seen_turn_uuids.insert(u.to_string()) {
                        duplicate_trailing_entry = true;
                    }
                }
                let Some(msg) = obj.get("message").and_then(Value::as_object) else {
                    format_drift = Some("format_drift_unexpected_message_shape");
                    continue;
                };
                let msg_id = msg
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if let Some(ref mid) = msg_id {
                    if prior_msg_ids.contains(mid) {
                        duplicate_trailing_entry = true;
                    }
                }

                let stop_reason = match msg.get("stop_reason") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => {
                        if matches!(
                            s.as_str(),
                            "end_turn"
                                | "tool_use"
                                | "stop_sequence"
                                | "refusal"
                                | "max_tokens"
                                | "pause_turn"
                        ) {
                            Some(s.as_str())
                        } else {
                            format_drift = Some("format_drift_unknown_stop_reason");
                            continue;
                        }
                    }
                    Some(_) => {
                        format_drift = Some("format_drift_unknown_stop_reason");
                        continue;
                    }
                };

                let parsed_blocks = match parse_claude_assistant_blocks(msg) {
                    Ok(b) => b,
                    Err(reason) => {
                        format_drift = Some(reason);
                        continue;
                    }
                };
                let is_api_error =
                    obj.get("isApiErrorMessage").and_then(Value::as_bool) == Some(true);

                // Register any tool_use blocks emitted by this assistant line.
                if !parsed_blocks.tool_use_ids.is_empty() {
                    if let Some(ref mid) = msg_id {
                        tool_use_msg_ids.insert(mid.clone());
                    }
                    for tid in parsed_blocks.tool_use_ids {
                        pending_tool_use_ids.insert(tid);
                    }
                }
                if parsed_blocks.background_agent_launches > 0 {
                    launched_background_agents = launched_background_agents
                        .saturating_add(parsed_blocks.background_agent_launches);
                }

                if is_api_error {
                    let err_code = obj.get("error").and_then(Value::as_str).unwrap_or("");
                    let body_txt = parsed_blocks.text.trim();
                    let detail = match (err_code.is_empty(), body_txt.is_empty()) {
                        (false, false) => format!("{err_code}: {body_txt}"),
                        (false, true) => format!("Claude API error ({err_code})"),
                        (true, false) => body_txt.to_string(),
                        (true, true) => "Claude turn failed with API error".to_string(),
                    };
                    turn_failed_detail = Some(detail);
                    matched_end_offset = abs_line_end;
                    end_timestamp_ms = ts_ms;
                    continue;
                }

                match stop_reason {
                    Some("refusal") => {
                        let detail = if !parsed_blocks.text.trim().is_empty() {
                            parsed_blocks.text.trim().to_string()
                        } else {
                            "Claude stopped with refusal".to_string()
                        };
                        turn_refused_detail = Some(detail);
                        matched_end_offset = abs_line_end;
                        end_timestamp_ms = ts_ms;
                    }
                    Some("max_tokens") => {
                        truncated_max_tokens = true;
                        matched_end_offset = abs_line_end;
                        end_timestamp_ms = ts_ms;
                    }
                    Some("tool_use") | Some("pause_turn") => {
                        // Interim tool-use step (may also contain narration text or thinking):
                        // NEVER treat as final assistant output!
                        if let Some(ref mid) = msg_id {
                            tool_use_msg_ids.insert(mid.clone());
                        }
                        streaming_in_progress = false;
                        stop_hook_continuing = false;
                        turn_refused_detail = None;
                        saw_end_turn = false;
                        saw_explicit_empty_end_turn = false;
                        final_text_candidate = None;
                        final_text_msg_id = None;
                        matched_end_offset = abs_line_end;
                    }
                    None => {
                        // Still streaming; do not commit until terminal stop_reason arrives.
                        streaming_in_progress = true;
                        matched_end_offset = abs_line_end;
                    }
                    Some("end_turn") | Some("stop_sequence") => {
                        // If this message ID already carried a tool_use block, it's NOT final text.
                        if msg_id
                            .as_ref()
                            .is_some_and(|mid| tool_use_msg_ids.contains(mid))
                        {
                            continue;
                        }
                        streaming_in_progress = false;
                        stop_hook_continuing = false;
                        truncated_max_tokens = false;
                        turn_failed_detail = None;
                        turn_refused_detail = None;
                        pending_system_api_error = None;
                        saw_end_turn = true;
                        matched_end_offset = abs_line_end;
                        end_timestamp_ms = ts_ms;

                        let trimmed_text = parsed_blocks.text.trim();
                        if !trimmed_text.is_empty() {
                            if final_text_candidate.is_some() {
                                // Two final `end_turn` text emissions in the same turn with no
                                // intervening tool cycle (same or different message.id) ->
                                // duplicate trailing entry!
                                duplicate_trailing_entry = true;
                            } else {
                                final_text_candidate = Some(parsed_blocks.text);
                                final_text_msg_id = msg_id;
                                saw_explicit_empty_end_turn = false;
                            }
                        } else if !parsed_blocks.saw_thinking_only {
                            // Explicitly empty content (`[]` or empty text block) on `end_turn`.
                            if final_text_candidate.is_none() {
                                saw_explicit_empty_end_turn = true;
                            }
                        }
                    }
                    Some(_) => {}
                }
            }
            "system" => {
                recognized_claude_lines += 1;
                if !matched {
                    continue;
                }
                let subtype = obj.get("subtype").and_then(Value::as_str).unwrap_or("");
                match subtype {
                    "turn_duration" => {
                        if let Some(dur) = obj.get("durationMs").and_then(Value::as_i64) {
                            turn_duration_ms = Some(dur.max(0));
                        }
                        let bg_opt = obj
                            .get("pendingBackgroundAgentCount")
                            .and_then(Value::as_u64);
                        let bg = bg_opt.unwrap_or(0);
                        pending_background_agents = bg;
                        if bg > 0 {
                            // Interim pause while background agents are still running: clear any
                            // interim "waiting for background agent..." text and interim pause
                            // duration so the post-wakeup final assistant response is accepted
                            // cleanly with its real post-delegation duration!
                            final_text_candidate = None;
                            final_text_msg_id = None;
                            saw_end_turn = false;
                            saw_turn_duration = false;
                            turn_duration_ms = None;
                        } else {
                            // Explicit `pendingBackgroundAgentCount: 0` (or `turn_duration` after
                            // background agents completed) confirms no background delegation remains.
                            if bg_opt == Some(0) {
                                launched_background_agents = 0;
                            }
                            saw_turn_duration = true;
                            stop_hook_continuing = false;
                        }
                        matched_end_offset = abs_line_end;
                        end_timestamp_ms = ts_ms;
                    }
                    "stop_hook_summary" => {
                        if obj.get("preventedContinuation").and_then(Value::as_bool) == Some(true) {
                            stop_hook_continuing = true;
                            saw_end_turn = false;
                            final_text_candidate = None;
                            final_text_msg_id = None;
                        }
                    }
                    "api_error" => {
                        let attempt = obj.get("retryAttempt").and_then(Value::as_u64);
                        let max_retries = obj.get("maxRetries").and_then(Value::as_u64);
                        let exhausted = match (attempt, max_retries) {
                            (Some(a), Some(m)) => a >= m,
                            _ => true,
                        };
                        if exhausted {
                            let detail = obj
                                .get("error")
                                .and_then(extract_error_summary)
                                .unwrap_or_else(|| "Claude system api_error".to_string());
                            pending_system_api_error = Some(detail);
                            matched_end_offset = abs_line_end;
                            end_timestamp_ms = ts_ms;
                        }
                    }
                    "interrupted" | "turn_aborted" | "aborted" => {
                        turn_interrupted = true;
                        matched_end_offset = abs_line_end;
                        end_timestamp_ms = ts_ms;
                        break;
                    }
                    _ => {}
                }
            }
            "progress"
            | "attachment"
            | "api-request"
            | "api-request-blob"
            | "data-flow-records"
            | "file-history-snapshot"
            | "file-history-delta"
            | "cost-state"
            | "queue-operation"
            | "custom-title"
            | "last-prompt"
            | "tools-used"
            | "permission-mode"
            | "mode"
            | "session-owner"
            | "frame-link"
            | "atis-latch"
            | "ai-title"
            | "continued-in"
            | "derived-from" => {
                recognized_claude_lines += 1;
            }
            _ => {
                unknown_schema_lines += 1;
                if matched {
                    unknown_event_in_turn = true;
                }
            }
        }
    }

    if !parsed_any_event {
        if bad_middle_lines > 0 {
            return ClaudeMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript",
            };
        }
        return ClaudeMatchOutcome::NotFoundYet;
    }

    if !matched {
        if bad_middle_lines > 0 {
            return ClaudeMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript",
            };
        }
        if recognized_claude_lines == 0 && unknown_schema_lines > 0 {
            return ClaudeMatchOutcome::Unmatched {
                reason: "format_drift_unrecognized_schema",
            };
        }
        return ClaudeMatchOutcome::NotFoundYet;
    }

    let duration_ms = turn_duration_ms.or_else(|| {
        user_timestamp_ms
            .zip(end_timestamp_ms)
            .map(|(u, e)| (e - u).max(0))
    });
    let turn_id = final_text_msg_id.or(matched_turn_id);

    if turn_interrupted {
        return ClaudeMatchOutcome::Matched {
            kind: AutoResultKind::Interrupted,
            body: None,
            evidence: ClaudeMatchEvidence {
                session_id: meta.session_id,
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "user_interrupted".to_string(),
                source: "claude_project_jsonl".to_string(),
            },
        };
    }

    if bad_middle_lines > 0 {
        return ClaudeMatchOutcome::Unmatched {
            reason: "truncated_or_corrupt_transcript",
        };
    }
    if let Some(reason) = format_drift {
        return ClaudeMatchOutcome::Unmatched { reason };
    }
    if duplicate_trailing_entry {
        return ClaudeMatchOutcome::Unmatched {
            reason: "duplicate_trailing_entry",
        };
    }
    if truncated_max_tokens {
        return ClaudeMatchOutcome::Unmatched {
            reason: "truncated_max_tokens",
        };
    }
    if saw_partial_trailing_line {
        return ClaudeMatchOutcome::InProgress {
            turn_id,
            matched_user_offset,
        };
    }

    if let Some(detail) = turn_refused_detail {
        return ClaudeMatchOutcome::Matched {
            kind: AutoResultKind::Refused,
            body: Some(detail),
            evidence: ClaudeMatchEvidence {
                session_id: meta.session_id,
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "model_refusal".to_string(),
                source: "claude_project_jsonl".to_string(),
            },
        };
    }

    if let Some(detail) = turn_failed_detail.or(pending_system_api_error) {
        return ClaudeMatchOutcome::Matched {
            kind: AutoResultKind::Failed,
            body: Some(detail),
            evidence: ClaudeMatchEvidence {
                session_id: meta.session_id,
                turn_id,
                baseline_offset,
                matched_user_offset,
                end_offset: matched_end_offset,
                duration_ms,
                match_kind: "api_error".to_string(),
                source: "claude_project_jsonl".to_string(),
            },
        };
    }

    // Still-running delegations, unresolved tool uses, streaming responses, or continuing stop
    // hooks MUST remain `InProgress`!
    if streaming_in_progress
        || !pending_tool_use_ids.is_empty()
        || pending_background_agents > 0
        || launched_background_agents > 0
        || stop_hook_continuing
    {
        return ClaudeMatchOutcome::InProgress {
            turn_id,
            matched_user_offset,
        };
    }

    if saw_end_turn || saw_turn_duration {
        if let Some(text) = final_text_candidate {
            let kind = classify_auto_output_kind(&text);
            let match_kind = if saw_turn_duration {
                "turn_duration_end_turn"
            } else {
                "assistant_end_turn"
            };
            return ClaudeMatchOutcome::Matched {
                kind,
                body: Some(text),
                evidence: ClaudeMatchEvidence {
                    session_id: meta.session_id,
                    turn_id,
                    baseline_offset,
                    matched_user_offset,
                    end_offset: matched_end_offset,
                    duration_ms,
                    match_kind: match_kind.to_string(),
                    source: "claude_project_jsonl".to_string(),
                },
            };
        }
        // Only classify `NoOutput` once `turn_duration` confirmed turn end OR an explicit empty
        // `end_turn` (not a mid-stream thinking-only line waiting for its sibling text line!).
        if saw_turn_duration || saw_explicit_empty_end_turn {
            return ClaudeMatchOutcome::Matched {
                kind: AutoResultKind::NoOutput,
                body: None,
                evidence: ClaudeMatchEvidence {
                    session_id: meta.session_id,
                    turn_id,
                    baseline_offset,
                    matched_user_offset,
                    end_offset: matched_end_offset,
                    duration_ms,
                    match_kind: "turn_completed_no_output".to_string(),
                    source: "claude_project_jsonl".to_string(),
                },
            };
        }
    }

    if unknown_event_in_turn {
        return ClaudeMatchOutcome::Unmatched {
            reason: "format_drift_unrecognized_event_type",
        };
    }

    ClaudeMatchOutcome::InProgress {
        turn_id,
        matched_user_offset,
    }
}

fn collect_prior_claude_ids(prefix_bytes: &[u8]) -> (HashSet<String>, HashSet<String>) {
    let mut uuids = HashSet::new();
    let mut msg_ids = HashSet::new();
    let text = String::from_utf8_lossy(prefix_bytes);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(u) = val
                .get("uuid")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                uuids.insert(u.to_string());
            }
            if let Some(mid) = val
                .get("message")
                .and_then(|m| m.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                msg_ids.insert(mid.to_string());
            }
        }
    }
    (uuids, msg_ids)
}

fn extract_claude_user_content(
    msg: &serde_json::Map<String, Value>,
) -> (String, Vec<String>, bool) {
    let Some(content) = msg.get("content") else {
        return (String::new(), Vec::new(), false);
    };
    if let Some(s) = content.as_str() {
        return (s.to_string(), Vec::new(), false);
    }
    let Some(arr) = content.as_array() else {
        return (String::new(), Vec::new(), false);
    };
    let mut texts = Vec::new();
    let mut tool_result_ids = Vec::new();
    let mut has_tool_result = false;
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        match obj.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = obj.get("text").and_then(Value::as_str) {
                    texts.push(t);
                }
            }
            Some("tool_result") => {
                has_tool_result = true;
                if let Some(tid) = obj
                    .get("tool_use_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    tool_result_ids.push(tid.to_string());
                }
            }
            _ => {}
        }
    }
    (texts.join("\n"), tool_result_ids, has_tool_result)
}

fn is_claude_interrupt_text(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.starts_with("[Request interrupted by user")
}

struct ParsedAssistantBlocks {
    text: String,
    tool_use_ids: Vec<String>,
    background_agent_launches: u64,
    saw_thinking_only: bool,
}

fn parse_claude_assistant_blocks(
    msg: &serde_json::Map<String, Value>,
) -> Result<ParsedAssistantBlocks, &'static str> {
    let Some(content) = msg.get("content") else {
        return Err("format_drift_unexpected_message_shape");
    };
    if let Some(s) = content.as_str() {
        return Ok(ParsedAssistantBlocks {
            text: s.to_string(),
            tool_use_ids: Vec::new(),
            background_agent_launches: 0,
            saw_thinking_only: false,
        });
    }
    let Some(arr) = content.as_array() else {
        return Err("format_drift_unexpected_message_shape");
    };
    let mut text_parts = Vec::new();
    let mut tool_use_ids = Vec::new();
    let mut background_agent_launches = 0u64;
    let mut saw_thinking = false;
    let mut saw_recognized = false;
    let mut saw_unknown = false;

    for item in arr {
        let Some(obj) = item.as_object() else {
            saw_unknown = true;
            continue;
        };
        match obj.get("type").and_then(Value::as_str) {
            Some("text") => {
                saw_recognized = true;
                if let Some(t) = obj.get("text").and_then(Value::as_str) {
                    text_parts.push(t);
                }
            }
            Some("thinking" | "redacted_thinking") => {
                saw_recognized = true;
                saw_thinking = true;
            }
            Some("tool_use" | "server_tool_use") => {
                saw_recognized = true;
                if let Some(id) = obj
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    tool_use_ids.push(id.to_string());
                }
                let is_bg_agent = matches!(
                    obj.get("name").and_then(Value::as_str),
                    Some("Agent" | "Task")
                ) && obj
                    .get("input")
                    .and_then(|i| i.get("run_in_background"))
                    .and_then(Value::as_bool)
                    == Some(true);
                if is_bg_agent {
                    background_agent_launches += 1;
                }
            }
            Some("tool_result" | "web_search_tool_result" | "tool_addition") => {
                saw_recognized = true;
            }
            _ => {
                saw_unknown = true;
            }
        }
    }

    if !arr.is_empty() && !saw_recognized && saw_unknown {
        return Err("format_drift_unexpected_content_block");
    }

    let text = text_parts.join("\n");
    let saw_thinking_only = saw_thinking && text.trim().is_empty() && tool_use_ids.is_empty();
    Ok(ParsedAssistantBlocks {
        text,
        tool_use_ids,
        background_agent_launches,
        saw_thinking_only,
    })
}

fn extract_error_summary(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str().filter(|s| !s.trim().is_empty()) {
        return Some(s.trim().to_string());
    }
    if let Some(obj) = val.as_object() {
        for key in ["message", "type", "code", "error"] {
            if let Some(s) = obj
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                return Some(s.trim().to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CLAUDE_SID_A: &str = "0f37837d-fdd8-4385-b95e-05aa7866c4b4";
    const CLAUDE_SID_B: &str = "323e1f1b-3888-4ff9-9ba6-7d59e1c2c8c6";

    fn jsonl(lines: &[Value]) -> Vec<u8> {
        let mut s = String::new();
        for l in lines {
            s.push_str(&l.to_string());
            s.push('\n');
        }
        s.into_bytes()
    }

    #[test]
    fn strict_session_selection_and_sidechain_exclusion() {
        let hdr = jsonl(&[json!({
            "type": "user",
            "sessionId": CLAUDE_SID_A,
            "cwd": "/work/shared/",
            "isSidechain": false,
            "uuid": "u-0",
            "message": {"role": "user", "content": "hi"}
        })]);
        let meta = parse_claude_session_meta(&hdr).unwrap();
        assert_eq!(meta.session_id, CLAUDE_SID_A);
        assert_eq!(meta.cwd.as_deref(), Some("/work/shared"));
        assert!(!meta.is_sidechain_file);

        let side_hdr = jsonl(&[json!({
            "type": "user",
            "sessionId": CLAUDE_SID_A,
            "cwd": "/work/shared",
            "isSidechain": true,
            "agentId": "agent-123",
            "uuid": "u-sub",
            "message": {"role": "user", "content": "nested"}
        })]);
        let side_meta = parse_claude_session_meta(&side_hdr).unwrap();
        assert!(side_meta.is_sidechain_file);

        let cand_a = ClaudeCandidateFile {
            path: "/tmp/projects/shared/a.jsonl".into(),
            meta,
            file_len: 100,
            modified_ms: 2000,
        };
        let cand_side = ClaudeCandidateFile {
            path: "/tmp/projects/shared/a/subagents/agent-123.jsonl".into(),
            meta: side_meta,
            file_len: 100,
            modified_ms: 2100,
        };
        let cand_b = ClaudeCandidateFile {
            path: "/tmp/projects/shared/b.jsonl".into(),
            meta: ClaudeSessionMeta {
                session_id: CLAUDE_SID_B.into(),
                cwd: Some("/work/shared".into()),
                is_sidechain_file: false,
            },
            file_len: 100,
            modified_ms: 2200,
        };
        let all = vec![cand_a.clone(), cand_side, cand_b];
        assert_eq!(
            select_verified_claude_session(&all, Some(CLAUDE_SID_A)),
            ClaudeSessionSelection::Matched(cand_a)
        );
        assert_eq!(
            select_verified_claude_session(&all, None),
            ClaudeSessionSelection::Unmatched {
                reason: "session_id_unverified"
            }
        );
        let filtered =
            filter_unverified_claude_candidates(&all, Some("/work/shared"), &[CLAUDE_SID_B], 1500);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].meta.session_id, CLAUDE_SID_A);
    }

    #[test]
    fn matches_multiline_claude_turn_ignoring_tools_narration_sidechain_and_stale_turns() {
        let turn1 = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"cwd":"/work/repo","isSidechain":false,"uuid":"u-1","timestamp":"2026-12-18T00:00:00.000Z","message":{"role":"user","content":"old prompt"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"isSidechain":false,"uuid":"a-1","timestamp":"2026-12-18T00:00:02.000Z","message":{"id":"msg_stale","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"STALE_TURN_1_ANSWER"}]}}),
            json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_SID_A,"durationMs":2000,"timestamp":"2026-12-18T00:00:02.100Z"}),
        ]);
        let baseline = turn1.len() as u64;

        let mut all = turn1;
        all.extend_from_slice(&jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"cwd":"/work/repo","isSidechain":false,"uuid":"u-2","promptId":"pr-2","timestamp":"2026-12-18T00:01:00.000Z","message":{"role":"user","content":"[pat&mat send ask_cl_1] Run check"}}),
            // Multi-line tool_use message with thinking + narration text + tool_use block!
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"isSidechain":false,"uuid":"a-2a","timestamp":"2026-12-18T00:01:00.500Z","message":{"id":"msg_tool_1","role":"assistant","stop_reason":"tool_use","content":[{"type":"thinking","thinking":"plan"}]}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"isSidechain":false,"uuid":"a-2b","timestamp":"2026-12-18T00:01:00.600Z","message":{"id":"msg_tool_1","role":"assistant","stop_reason":"tool_use","content":[{"type":"text","text":"INTERIM_TOOL_NARRATION_MUST_NOT_MATCH"}]}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"isSidechain":false,"uuid":"a-2c","timestamp":"2026-12-18T00:01:00.700Z","message":{"id":"msg_tool_1","role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"toolu_01","name":"Bash","input":{"command":"cargo test"}}]}}),
            // Sidechain subagent message MUST be ignored!
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"isSidechain":true,"agentId":"sub-9","uuid":"a-sub","timestamp":"2026-12-18T00:01:01.000Z","message":{"id":"msg_sub","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"SUBAGENT_OUTPUT_MUST_NOT_LEAK"}]}}),
            // Tool result arrives as `type: user` with `tool_result` block (NOT a new turn boundary!)
            json!({"type":"user","sessionId":CLAUDE_SID_A,"isSidechain":false,"uuid":"u-tr-1","timestamp":"2026-12-18T00:01:02.000Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01","content":"test ok"}]}}),
            // Real Claude multi-line final response: thinking line + text line sharing `msg_final`!
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"isSidechain":false,"uuid":"a-3a","timestamp":"2026-12-18T00:01:03.000Z","message":{"id":"msg_final","role":"assistant","stop_reason":"end_turn","content":[{"type":"thinking","thinking":"done"}]}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"isSidechain":false,"uuid":"a-3b","timestamp":"2026-12-18T00:01:03.500Z","message":{"id":"msg_final","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"VERIFIED_CLAUDE_FINAL_ANSWER"}]}}),
            json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_SID_A,"durationMs":3512,"timestamp":"2026-12-18T00:01:03.512Z"}),
            // Next turn MUST NOT leak!
            json!({"type":"user","sessionId":CLAUDE_SID_A,"isSidechain":false,"uuid":"u-3","timestamp":"2026-12-18T00:02:00.000Z","message":{"role":"user","content":"[pat&mat send ask_cl_2] Next"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"isSidechain":false,"uuid":"a-4","timestamp":"2026-12-18T00:02:01.000Z","message":{"id":"msg_next","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"NEXT_TURN_MUST_NOT_LEAK"}]}}),
        ]));

        match match_claude_turn_from_bytes(
            &all,
            Some(CLAUDE_SID_A),
            "[pat&mat send ask_cl_1]",
            baseline,
        ) {
            ClaudeMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("VERIFIED_CLAUDE_FINAL_ANSWER"));
                assert_eq!(evidence.source, "claude_project_jsonl");
                assert_eq!(evidence.session_id, CLAUDE_SID_A);
                assert_eq!(evidence.turn_id.as_deref(), Some("msg_final"));
                assert_eq!(evidence.duration_ms, Some(3512));
                assert_eq!(evidence.baseline_offset, baseline);
            }
            other => panic!("expected Matched Claude final answer, got {other:?}"),
        }
    }

    #[test]
    fn still_running_delegations_and_thinking_only_stream_stay_in_progress() {
        // 1. Unresolved tool_use (`Agent` subagent call with no `tool_result` yet) -> InProgress!
        let pending_tool = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-1","message":{"role":"user","content":"[pat&mat send ask_bg1] Go"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"toolu_agent","name":"Agent","input":{"prompt":"check"}}]}}),
        ]);
        assert!(matches!(
            match_claude_turn_from_bytes(
                &pending_tool,
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_bg1]",
                0
            ),
            ClaudeMatchOutcome::InProgress { .. }
        ));

        // 2. Background subagent launched (`run_in_background: true`) stays InProgress EVEN BEFORE
        //    `turn_duration` (`pendingBackgroundAgentCount: 1`) flushes to disk!
        let mut pending_bg = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-1","message":{"role":"user","content":"[pat&mat send ask_bg2] Background"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-0","message":{"id":"msg_0","role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"toolu_bg","name":"Agent","input":{"prompt":"work","run_in_background":true}}]}}),
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-tr","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_bg","content":"launched"}]}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Waiting for background agent..."}]}}),
        ]);
        assert!(matches!(
            match_claude_turn_from_bytes(
                &pending_bg,
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_bg2]",
                0
            ),
            ClaudeMatchOutcome::InProgress { .. }
        ));
        pending_bg.extend_from_slice(&jsonl(&[
            json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_SID_A,"durationMs":1000,"pendingBackgroundAgentCount":1}),
        ]));
        assert!(matches!(
            match_claude_turn_from_bytes(
                &pending_bg,
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_bg2]",
                0
            ),
            ClaudeMatchOutcome::InProgress { .. }
        ));

        // 2b. Once background agent completes via system wakeup and final answer arrives -> Matched!
        pending_bg.extend_from_slice(&jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-sys","promptSource":"system","message":{"role":"user","content":"<task-notification>subagent completed</task-notification>"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-2","message":{"id":"msg_2","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"POST_BG_FINAL_ANSWER"}]}}),
            json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_SID_A,"durationMs":4200}),
        ]));
        match match_claude_turn_from_bytes(
            &pending_bg,
            Some(CLAUDE_SID_A),
            "[pat&mat send ask_bg2]",
            0,
        ) {
            ClaudeMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("POST_BG_FINAL_ANSWER"));
                assert_eq!(evidence.duration_ms, Some(4200));
            }
            other => panic!("expected post-background-agent Matched, got {other:?}"),
        }

        // 3. Thinking-only `end_turn` line before sibling `text` line flushes -> InProgress (NOT NoOutput!).
        let thinking_only = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-1","message":{"role":"user","content":"[pat&mat send ask_th] Think"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"end_turn","content":[{"type":"thinking","thinking":"still flushing text block"}]}}),
        ]);
        assert!(matches!(
            match_claude_turn_from_bytes(
                &thinking_only,
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_th]",
                0
            ),
            ClaudeMatchOutcome::InProgress { .. }
        ));
    }

    #[test]
    fn handles_clarification_no_output_failed_and_interrupted() {
        // Clarification
        let clar = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-c","timestamp":"2026-12-18T00:00:00.000Z","message":{"role":"user","content":"[pat&mat send ask_c] Update"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-c","timestamp":"2026-12-18T00:00:01.000Z","message":{"id":"msg_c","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Could you clarify whether to update staging or production?"}]}}),
            json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_SID_A,"durationMs":1050}),
        ]);
        match match_claude_turn_from_bytes(&clar, Some(CLAUDE_SID_A), "[pat&mat send ask_c]", 0) {
            ClaudeMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::Clarification);
                assert!(body.unwrap().contains("staging or production"));
                assert_eq!(evidence.duration_ms, Some(1050));
            }
            other => panic!("expected Clarification, got {other:?}"),
        }

        // NoOutput (`turn_duration` with thinking-only / empty text)
        let no_out = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-n","message":{"role":"user","content":"[pat&mat send ask_n] Quiet"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-n","message":{"id":"msg_n","role":"assistant","stop_reason":"end_turn","content":[{"type":"thinking","thinking":"silent"}]}}),
            json!({"type":"system","subtype":"turn_duration","sessionId":CLAUDE_SID_A,"durationMs":400}),
        ]);
        match match_claude_turn_from_bytes(&no_out, Some(CLAUDE_SID_A), "[pat&mat send ask_n]", 0) {
            ClaudeMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::NoOutput);
                assert_eq!(body, None);
            }
            other => panic!("expected NoOutput, got {other:?}"),
        }

        // Failed (`isApiErrorMessage: true`, e.g. billing_error / rate_limit)
        let failed = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-f","message":{"role":"user","content":"[pat&mat send ask_f] Run"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-f","isApiErrorMessage":true,"error":"billing_error","message":{"id":"msg_f","role":"assistant","stop_reason":"stop_sequence","content":[{"type":"text","text":"Payment past due"}]}}),
        ]);
        match match_claude_turn_from_bytes(&failed, Some(CLAUDE_SID_A), "[pat&mat send ask_f]", 0) {
            ClaudeMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::Failed);
                assert!(body.unwrap().contains("billing_error"));
            }
            other => panic!("expected Failed, got {other:?}"),
        }

        // Interrupted (`[Request interrupted by user]`)
        let interrupted = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-i","timestamp":"2026-12-18T00:00:00.000Z","message":{"role":"user","content":"[pat&mat send ask_i] Long task"}}),
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-i2","timestamp":"2026-12-18T00:00:02.000Z","message":{"role":"user","content":[{"type":"text","text":"[Request interrupted by user]"}]}}),
        ]);
        match match_claude_turn_from_bytes(
            &interrupted,
            Some(CLAUDE_SID_A),
            "[pat&mat send ask_i]",
            0,
        ) {
            ClaudeMatchOutcome::Matched {
                kind,
                body,
                evidence,
            } => {
                assert_eq!(kind, AutoResultKind::Interrupted);
                assert_eq!(body, None);
                assert_eq!(evidence.duration_ms, Some(2000));
            }
            other => panic!("expected Interrupted, got {other:?}"),
        }
    }

    #[test]
    fn format_specific_failures_truncated_duplicate_trailing_and_format_drift_fail_closed() {
        // 1. `stop_reason: "max_tokens"` truncation -> Unmatched!
        let max_tok = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-1","message":{"role":"user","content":"[pat&mat send ask_mt] Big"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"max_tokens","content":[{"type":"text","text":"cut off mid sentence"}]}}),
        ]);
        assert_eq!(
            match_claude_turn_from_bytes(&max_tok, Some(CLAUDE_SID_A), "[pat&mat send ask_mt]", 0),
            ClaudeMatchOutcome::Unmatched {
                reason: "truncated_max_tokens"
            }
        );

        // 2. Duplicate trailing `end_turn` entry (same uuid OR two back-to-back final text messages) -> Unmatched!
        let dup_tail = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-1","message":{"role":"user","content":"[pat&mat send ask_dup] Hi"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"First final"}]}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-2","message":{"id":"msg_2","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Duplicate trailing final"}]}}),
        ]);
        assert_eq!(
            match_claude_turn_from_bytes(
                &dup_tail,
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_dup]",
                0
            ),
            ClaudeMatchOutcome::Unmatched {
                reason: "duplicate_trailing_entry"
            }
        );

        // 3. Partial trailing write -> InProgress!
        let mut partial = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-1","message":{"role":"user","content":"[pat&mat send ask_p] Stream"}}),
        ]);
        partial.extend_from_slice(br#"{"type":"assistant","sessionId":"0f37837d-fdd8-4385-b95e-05aa7866c4b4","uuid":"a-1","message":{"id":"msg_1","stop_reason":"end_turn","content":[{"type":"text","text":"half"#);
        assert!(matches!(
            match_claude_turn_from_bytes(&partial, Some(CLAUDE_SID_A), "[pat&mat send ask_p]", 0),
            ClaudeMatchOutcome::InProgress { .. }
        ));

        // 4. Corrupt middle line -> Unmatched!
        let corrupt = format!(
            "{}\n{{corrupt json line\n{}\n",
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-1","message":{"role":"user","content":"[pat&mat send ask_c] Hi"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"ok"}]}}),
        );
        assert_eq!(
            match_claude_turn_from_bytes(
                corrupt.as_bytes(),
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_c]",
                0
            ),
            ClaudeMatchOutcome::Unmatched {
                reason: "truncated_or_corrupt_transcript"
            }
        );

        // 5. Format drift: unknown `stop_reason` / unexpected content block / missing sessionId -> Unmatched!
        let drift_sr = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-1","message":{"role":"user","content":"[pat&mat send ask_sr] Drift"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"v3_structured_finish","content":[{"type":"text","text":"ok"}]}}),
        ]);
        assert_eq!(
            match_claude_turn_from_bytes(&drift_sr, Some(CLAUDE_SID_A), "[pat&mat send ask_sr]", 0),
            ClaudeMatchOutcome::Unmatched {
                reason: "format_drift_unknown_stop_reason"
            }
        );

        let drift_block = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-1","message":{"role":"user","content":"[pat&mat send ask_blk] Drift"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-1","message":{"id":"msg_1","role":"assistant","stop_reason":"end_turn","content":[{"type":"v3_encrypted_blob","payload":"..."}]}}),
        ]);
        assert_eq!(
            match_claude_turn_from_bytes(
                &drift_block,
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_blk]",
                0
            ),
            ClaudeMatchOutcome::Unmatched {
                reason: "format_drift_unexpected_content_block"
            }
        );

        let drift_schema =
            jsonl(&[json!({"schema": "claude-v99", "prompt": "[pat&mat send ask_v99]"})]);
        assert_eq!(
            match_claude_turn_from_bytes(
                &drift_schema,
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_v99]",
                0
            ),
            ClaudeMatchOutcome::Unmatched {
                reason: "format_drift_missing_session_id"
            }
        );

        // 6. Session mismatch -> Unmatched!
        assert_eq!(
            match_claude_turn_from_bytes(
                &clar_sample(CLAUDE_SID_B),
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_x]",
                0
            ),
            ClaudeMatchOutcome::Unmatched {
                reason: "session_id_mismatch"
            }
        );

        // 7. Truncated below baseline_offset -> Unmatched!
        assert_eq!(
            match_claude_turn_from_bytes(
                &clar_sample(CLAUDE_SID_A),
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_x]",
                999_999
            ),
            ClaudeMatchOutcome::Unmatched {
                reason: "transcript_truncated_before_baseline"
            }
        );

        // 8. Replayed prior-turn `message.id` across `baseline_offset` -> Unmatched!
        let prior = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-prev","message":{"role":"user","content":"prev turn"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-prev","message":{"id":"msg_replayed","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"OLD"}]}}),
        ]);
        let base = prior.len() as u64;
        let mut with_replay = prior;
        with_replay.extend_from_slice(&jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-cur","message":{"role":"user","content":"[pat&mat send ask_rep] New"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-cur","message":{"id":"msg_replayed","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"OLD"}]}}),
        ]));
        assert_eq!(
            match_claude_turn_from_bytes(
                &with_replay,
                Some(CLAUDE_SID_A),
                "[pat&mat send ask_rep]",
                base
            ),
            ClaudeMatchOutcome::Unmatched {
                reason: "duplicate_trailing_entry"
            }
        );
    }

    fn clar_sample(sid: &str) -> Vec<u8> {
        jsonl(&[
            json!({"type":"user","sessionId":sid,"uuid":"u-x","message":{"role":"user","content":"[pat&mat send ask_x] Hi"}}),
            json!({"type":"assistant","sessionId":sid,"uuid":"a-x","message":{"id":"msg_x","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Done"}]}}),
        ])
    }

    #[test]
    fn p6_claude_refusal_maps_to_refused_distinct_from_failed() {
        let refusal = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-ref","message":{"role":"user","content":"[pat&mat send ask_ref] Sensitive"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-ref","message":{"id":"msg_ref","role":"assistant","stop_reason":"refusal","content":[{"type":"text","text":"I cannot comply with that request."}]}}),
        ]);
        match match_claude_turn_from_bytes(
            &refusal,
            Some(CLAUDE_SID_A),
            "[pat&mat send ask_ref]",
            0,
        ) {
            ClaudeMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::Refused);
                assert_eq!(body.as_deref(), Some("I cannot comply with that request."));
            }
            other => panic!("expected AutoResultKind::Refused, got {other:?}"),
        }
    }

    #[test]
    fn batch3_p_w10_claude_interim_refusal_recovered_by_same_turn_end_turn_or_tool_use() {
        // 1. Interim refusal followed directly by a normal `end_turn` answer in the same turn.
        let recovered_direct = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-rec1","message":{"role":"user","content":"[pat&mat send ask_rec1] Retry safely"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-ref1","message":{"id":"msg_ref1","role":"assistant","stop_reason":"refusal","content":[{"type":"text","text":"Initial refusal"}]}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-ok1","message":{"id":"msg_ok1","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"Recovered final answer."}]}}),
        ]);
        match match_claude_turn_from_bytes(
            &recovered_direct,
            Some(CLAUDE_SID_A),
            "[pat&mat send ask_rec1]",
            0,
        ) {
            ClaudeMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("Recovered final answer."));
            }
            other => panic!("P-W10: expected FinalAnswer after recovery end_turn, got {other:?}"),
        }

        // 2. Interim refusal followed by `tool_use` (stays InProgress rather than Refused) and
        //    then `end_turn` -> FinalAnswer.
        let mid_tool = jsonl(&[
            json!({"type":"user","sessionId":CLAUDE_SID_A,"uuid":"u-rec2","message":{"role":"user","content":"[pat&mat send ask_rec2] Tool retry"}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-ref2","message":{"id":"msg_ref2","role":"assistant","stop_reason":"refusal","content":[{"type":"text","text":"Temporary refusal"}]}}),
            json!({"type":"assistant","sessionId":CLAUDE_SID_A,"uuid":"a-tu2","message":{"id":"msg_tu2","role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"t1","name":"read","input":{}}]}}),
        ]);
        assert!(
            matches!(
                match_claude_turn_from_bytes(
                    &mid_tool,
                    Some(CLAUDE_SID_A),
                    "[pat&mat send ask_rec2]",
                    0
                ),
                ClaudeMatchOutcome::InProgress { .. }
            ),
            "P-W10: tool_use after interim refusal must clear refusal and stay InProgress"
        );
    }
}
