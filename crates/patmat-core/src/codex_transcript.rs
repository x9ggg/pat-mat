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
                        let tid = payload
                            .get("turn_id")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        if matched {
                            // A NEW task_started with a different turn_id means our matched turn
                            // ended before this next turn began! Stop scanning so Turn N+1 text
                            // NEVER leaks into Turn N.
                            if tid.is_some() && tid != matched_turn_id {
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
                                matched_turn_id = current_task_turn_id.clone();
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
                            let tid = payload
                                .get("turn_id")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                            // Ignore completion of an unrelated turn_id if both are known.
                            if let (Some(m_tid), Some(ev_tid)) =
                                (matched_turn_id.as_deref(), tid.as_deref())
                            {
                                if m_tid != ev_tid {
                                    continue;
                                }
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
                            turn_interrupted = true;
                            matched_end_offset = abs_line_end;
                            break;
                        } else {
                            current_task_turn_id = None;
                        }
                    }
                    "task_failed" | "turn_failed" | "error" if matched => {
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
                                    matched_turn_id = current_task_turn_id.clone();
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
                            let status = payload.get("status").and_then(Value::as_str);
                            let text = extract_message_content_text(payload, "output_text");
                            if phase == Some("commentary") {
                                // Commentary narration is NEVER treated as final output.
                                continue;
                            }
                            if !text.trim().is_empty() {
                                saw_any_assistant_item_in_turn = true;
                                matched_end_offset = abs_line_end;
                                if phase == Some("final_answer") {
                                    turn_final_answer = Some(text);
                                    if status == Some("completed") {
                                        // Strong final-answer signal (still allow scanning up to
                                        // `task_complete` for `duration_ms` / `turn_id`!).
                                    }
                                } else {
                                    turn_unphased_assistant = Some(text);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                // Deliberately ignore: custom_tool_call, custom_tool_call_output,
                // function_call, function_call_output, reasoning, local_shell_call,
                // web_search_call, agent_message (nested/subagent calls).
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

    // If neither `task_complete` nor a finalized `phase=final_answer` has arrived yet,
    // the turn is still in progress (never treat commentary or partial writes as final!).
    if !turn_completed {
        if let Some(final_text) = turn_final_answer.filter(|s| !s.trim().is_empty()) {
            // If there is a partial trailing JSON line being written right now, wait for it to finish.
            if saw_partial_trailing_line {
                return CodexMatchOutcome::InProgress {
                    turn_id: matched_turn_id,
                    matched_user_offset,
                };
            }
            let kind = classify_codex_output_kind(&final_text);
            return CodexMatchOutcome::Matched {
                kind,
                body: Some(final_text),
                evidence: CodexMatchEvidence {
                    session_id: meta.session_id,
                    turn_id: matched_turn_id,
                    baseline_offset,
                    matched_user_offset,
                    end_offset: matched_end_offset,
                    duration_ms: None,
                    match_kind: "response_item_final_answer".to_string(),
                    source: "codex_rollout_jsonl".to_string(),
                },
            };
        }
        return CodexMatchOutcome::InProgress {
            turn_id: matched_turn_id,
            matched_user_offset,
        };
    }

    // Turn completed (`task_complete` seen)!
    // Priority:
    //   1. `response_item` with `phase == "final_answer"` in this turn
    //   2. `task_complete.last_agent_message` (ONLY if not a stale carry-over from before `baseline_offset`!)
    //   3. unphased `response_item` (`role == "assistant"`) in this turn
    //   4. `event_msg` `agent_message` in this turn
    let candidate_text = turn_final_answer
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let tc = task_complete_last_msg
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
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
        .or_else(|| turn_event_agent_msg.filter(|s| !s.trim().is_empty()));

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
}
