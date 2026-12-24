//! Shared turn result semantics, auto-result vs explicit-reply reconciliation,
//! and original-initiator success-notification suppression (Phase 3 Issue #43; ADR 0007).
//!
//! Pure deterministic logic with zero filesystem, clock, or database dependencies.

use serde::{Deserialize, Serialize};

use crate::evidence::{ManagedTurnOutcome, ManagedTurnState, NotificationState, ReplyKind};
use crate::identity::Incarnation;

/// High-level origin and semantic class of a recorded work item (`asks` row).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    PeerAsk,
    ParentSpawnPrompt,
    ParentChildAsk,
    ManagementAsk,
    ManagementSend,
}

impl TaskKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            TaskKind::PeerAsk => "peer_ask",
            TaskKind::ParentSpawnPrompt => "parent_spawn_prompt",
            TaskKind::ParentChildAsk => "parent_child_ask",
            TaskKind::ManagementAsk => "management_ask",
            TaskKind::ManagementSend => "management_send",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "peer_ask" => Some(TaskKind::PeerAsk),
            "parent_spawn_prompt" => Some(TaskKind::ParentSpawnPrompt),
            "parent_child_ask" => Some(TaskKind::ParentChildAsk),
            "management_ask" => Some(TaskKind::ManagementAsk),
            "management_send" => Some(TaskKind::ManagementSend),
            _ => None,
        }
    }

    /// Whether this task kind expects an explicit `reply` or allows reliable auto-result matching.
    pub const fn default_result_mode(self) -> ResultMode {
        match self {
            TaskKind::PeerAsk | TaskKind::ManagementAsk => ResultMode::ExplicitReply,
            TaskKind::ParentSpawnPrompt | TaskKind::ParentChildAsk | TaskKind::ManagementSend => {
                ResultMode::AutoResult
            }
        }
    }

    /// Coarse category used for `list_tasks --kind` filtering (`peer`, `parent_child`, `management`).
    pub const fn category(self) -> &'static str {
        match self {
            TaskKind::PeerAsk => "peer",
            TaskKind::ParentSpawnPrompt | TaskKind::ParentChildAsk => "parent_child",
            TaskKind::ManagementAsk | TaskKind::ManagementSend => "management",
        }
    }
}

/// Whether a work item requires explicit `reply` or supports automatic final-output matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultMode {
    /// Ordinary peer `ask` and management `ask_agent`: MUST wait for explicit `reply`.
    ExplicitReply,
    /// Management `send_message`, parent `spawn` initial prompt, and parent `ask <child>`:
    /// may complete via reliable Codex transcript matching, falling back to explicit `reply`.
    AutoResult,
}

impl ResultMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            ResultMode::ExplicitReply => "explicit_reply",
            ResultMode::AutoResult => "auto_result",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "explicit_reply" => Some(ResultMode::ExplicitReply),
            "auto_result" => Some(ResultMode::AutoResult),
            _ => None,
        }
    }
}

/// Authoritative source of the currently recorded result on a work item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultSource {
    None,
    AutoTranscript,
    ExplicitReply,
    ExplicitReplyCorrected,
}

impl ResultSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            ResultSource::None => "none",
            ResultSource::AutoTranscript => "auto_transcript",
            ResultSource::ExplicitReply => "explicit_reply",
            ResultSource::ExplicitReplyCorrected => "explicit_reply_corrected",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(ResultSource::None),
            "auto_transcript" => Some(ResultSource::AutoTranscript),
            "explicit_reply" => Some(ResultSource::ExplicitReply),
            "explicit_reply_corrected" => Some(ResultSource::ExplicitReplyCorrected),
            _ => None,
        }
    }
}

/// Truthful result availability / outcome state (never equates idle with answered or accepted).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultAvailability {
    Pending,
    Available,
    Clarification,
    NoOutput,
    Unmatched,
    Failed,
    Refused,
    Interrupted,
    Exited,
    Abandoned,
}

impl ResultAvailability {
    pub const fn as_str(self) -> &'static str {
        match self {
            ResultAvailability::Pending => "pending",
            ResultAvailability::Available => "available",
            ResultAvailability::Clarification => "clarification",
            ResultAvailability::NoOutput => "no_output",
            ResultAvailability::Unmatched => "unmatched",
            ResultAvailability::Failed => "failed",
            ResultAvailability::Refused => "refused",
            ResultAvailability::Interrupted => "interrupted",
            ResultAvailability::Exited => "exited",
            ResultAvailability::Abandoned => "abandoned",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(ResultAvailability::Pending),
            "available" => Some(ResultAvailability::Available),
            "clarification" => Some(ResultAvailability::Clarification),
            "no_output" => Some(ResultAvailability::NoOutput),
            "unmatched" => Some(ResultAvailability::Unmatched),
            "failed" => Some(ResultAvailability::Failed),
            "refused" => Some(ResultAvailability::Refused),
            "interrupted" => Some(ResultAvailability::Interrupted),
            "exited" => Some(ResultAvailability::Exited),
            "abandoned" => Some(ResultAvailability::Abandoned),
            _ => None,
        }
    }

    /// True ONLY when this availability represents a positive completed answer (eligible for
    /// original-initiator success-notification suppression). Failures, clarifications, refusals,
    /// interruptions, and missing outputs are NEVER treated as suppressible successes.
    pub const fn is_success_result(self) -> bool {
        matches!(self, ResultAvailability::Available)
    }
}

/// Classification of an automatically matched transcript outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoResultKind {
    FinalAnswer,
    Clarification,
    NoOutput,
    Failed,
    Refused,
    Interrupted,
}

impl AutoResultKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            AutoResultKind::FinalAnswer => "final_answer",
            AutoResultKind::Clarification => "clarification",
            AutoResultKind::NoOutput => "no_output",
            AutoResultKind::Failed => "failed",
            AutoResultKind::Refused => "refused",
            AutoResultKind::Interrupted => "interrupted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "final_answer" => Some(AutoResultKind::FinalAnswer),
            "clarification" => Some(AutoResultKind::Clarification),
            "no_output" => Some(AutoResultKind::NoOutput),
            "failed" => Some(AutoResultKind::Failed),
            "refused" => Some(AutoResultKind::Refused),
            "interrupted" => Some(AutoResultKind::Interrupted),
            _ => None,
        }
    }

    pub const fn availability(self) -> ResultAvailability {
        match self {
            AutoResultKind::FinalAnswer => ResultAvailability::Available,
            AutoResultKind::Clarification => ResultAvailability::Clarification,
            AutoResultKind::NoOutput => ResultAvailability::NoOutput,
            AutoResultKind::Failed => ResultAvailability::Failed,
            AutoResultKind::Refused => ResultAvailability::Refused,
            AutoResultKind::Interrupted => ResultAvailability::Interrupted,
        }
    }
}

/// Normalize answer text for discrepancy comparison without ignoring meaningful wording changes.
pub fn normalize_for_discrepancy(text: &str) -> String {
    let lf = text.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = lf.lines().map(str::trim_end).collect();
    lines.join("\n").trim().to_string()
}

/// Decision produced when an explicit `reply` arrives AFTER an auto-result was already saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExplicitAfterAutoDecision {
    /// Reject: turn already closed with non-auto terminal outcome (`interrupted`/`exited`/`abandoned`).
    RejectTerminalClosed(ManagedTurnOutcome),
    /// Commit explicit reply as authoritative answer (deduplicated; no discrepancy notification).
    AcceptDeduplicated {
        result_source: ResultSource,
        availability: ResultAvailability,
    },
    /// Commit explicit reply as authoritative answer, preserve discrepancy trace, and notify
    /// the original initiator of the correction.
    AcceptCorrected {
        result_source: ResultSource,
        availability: ResultAvailability,
    },
}

/// Reconcile a valid explicit `reply` arriving after an auto-result on the same work item.
///
/// Invariants (ADR 0007 / #43 AC3):
/// - Valid explicit `reply` ALWAYS supersedes an earlier auto-result.
/// - NEVER overrides `interrupted`, `exited`, or `abandoned` turns.
/// - Deduplicates identical `FinalAnswer` + `Answer` content (no redundant notification).
/// - Preserves discrepancy trace and requests correction notification when content/kind differs.
pub fn reconcile_explicit_after_auto(
    existing_turn_state: Option<ManagedTurnState>,
    existing_turn_outcome: Option<ManagedTurnOutcome>,
    existing_auto_kind: Option<AutoResultKind>,
    existing_auto_body: Option<&str>,
    reply_kind: ReplyKind,
    reply_body: &str,
) -> ExplicitAfterAutoDecision {
    if existing_turn_state == Some(ManagedTurnState::Closed) {
        if let Some(outcome) = existing_turn_outcome {
            if matches!(
                outcome,
                ManagedTurnOutcome::Interrupted
                    | ManagedTurnOutcome::Exited
                    | ManagedTurnOutcome::Abandoned
            ) {
                // Only allow explicit reply if `Abandoned` came solely from an auto-transcript `Failed`
                // marker? No: explicit terminal turn closure (`interrupted`/`exited`/`abandoned`)
                // must never be reopened or overwritten by a late reply.
                return ExplicitAfterAutoDecision::RejectTerminalClosed(outcome);
            }
        }
    }

    let availability = match reply_kind {
        ReplyKind::Answer => ResultAvailability::Available,
        ReplyKind::Refusal => ResultAvailability::Refused,
    };

    let same_content = match (existing_auto_kind, existing_auto_body, reply_kind) {
        (Some(AutoResultKind::FinalAnswer), Some(auto_body), ReplyKind::Answer)
        | (Some(AutoResultKind::Refused), Some(auto_body), ReplyKind::Refusal) => {
            normalize_for_discrepancy(auto_body) == normalize_for_discrepancy(reply_body)
        }
        _ => false,
    };

    if same_content {
        ExplicitAfterAutoDecision::AcceptDeduplicated {
            result_source: ResultSource::ExplicitReply,
            availability,
        }
    } else {
        ExplicitAfterAutoDecision::AcceptCorrected {
            result_source: ResultSource::ExplicitReplyCorrected,
            availability,
        }
    }
}

/// Decision produced when an auto-result arrives AFTER an explicit `reply` was already committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoAfterExplicitDecision {
    /// Auto-result matches committed explicit reply: record trace with `discrepancy = false`,
    /// keep explicit reply authoritative, never reopen turn or notify again.
    RecordDeduplicated,
    /// Auto-result differs from committed explicit reply: record discrepancy trace while keeping
    /// the explicit reply authoritative, never reopening turn or overriding refusal/answer.
    RecordDiscrepancy,
}

/// Reconcile a late auto-result arriving after an explicit `reply` is already committed.
pub fn reconcile_auto_after_explicit(
    explicit_kind: ReplyKind,
    explicit_body: &str,
    auto_kind: AutoResultKind,
    auto_body: Option<&str>,
) -> AutoAfterExplicitDecision {
    match (explicit_kind, auto_kind, auto_body) {
        (ReplyKind::Answer, AutoResultKind::FinalAnswer, Some(ab))
        | (ReplyKind::Refusal, AutoResultKind::Refused, Some(ab))
            if normalize_for_discrepancy(explicit_body) == normalize_for_discrepancy(ab) =>
        {
            AutoAfterExplicitDecision::RecordDeduplicated
        }
        _ => AutoAfterExplicitDecision::RecordDiscrepancy,
    }
}

/// Inputs governing whether an unstarted success notification should be suppressed (#43 AC4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuppressionCheck {
    /// True ONLY when the caller IS the original initiator of this ask/task.
    pub is_original_initiator: bool,
    /// True ONLY on active result retrieval (`get_result` / `result` / `--wait`), NEVER `list_tasks`.
    pub is_result_retrieval: bool,
    /// True ONLY when the returned result is a positive success (valid non-empty answer or
    /// `FinalAnswer` auto-result), NEVER failure, refusal, blocked, clarification, or correction.
    pub is_success_result: bool,
    /// True when the result includes an un-notified discrepancy correction (must still notify!).
    pub has_pending_correction: bool,
    /// Current persisted state of the notification row.
    pub notification_state: Option<NotificationState>,
}

/// Returns `true` iff the corresponding unstarted (`pending`) success notification should be
/// atomically suppressed (`pending -> skipped/suppressed_by_initiator_pull`).
pub const fn should_suppress_success_notification(chk: SuppressionCheck) -> bool {
    chk.is_original_initiator
        && chk.is_result_retrieval
        && chk.is_success_result
        && !chk.has_pending_correction
        && matches!(chk.notification_state, Some(NotificationState::Pending))
}

/// Canonical error_code written to `notifications.error_code` when suppressed by original initiator pull.
pub const SUPPRESSED_BY_INITIATOR_PULL: &str = "suppressed_by_initiator_pull";

/// Derive a clear high-level task status string for `list_tasks` summaries.
#[allow(clippy::too_many_arguments)]
pub fn derive_task_summary_status(
    delivery: &str,
    queue_state: Option<&str>,
    execution: &str,
    has_reply: bool,
    reply_kind: Option<ReplyKind>,
    turn_state: Option<ManagedTurnState>,
    terminal_outcome: Option<ManagedTurnOutcome>,
    result_availability: Option<ResultAvailability>,
    auto_result_kind: Option<AutoResultKind>,
) -> &'static str {
    if has_reply {
        return match reply_kind {
            Some(ReplyKind::Refusal) => "refused",
            _ => "completed",
        };
    }
    if let Some(av) = result_availability {
        match av {
            ResultAvailability::Available => return "completed",
            ResultAvailability::Clarification => return "clarification",
            ResultAvailability::NoOutput => return "no_output",
            ResultAvailability::Refused => return "refused",
            ResultAvailability::Failed => return "failed",
            ResultAvailability::Interrupted => return "interrupted",
            ResultAvailability::Exited => return "exited",
            ResultAvailability::Abandoned => return "abandoned",
            ResultAvailability::Pending | ResultAvailability::Unmatched => {}
        }
    }
    if let Some(ak) = auto_result_kind {
        match ak {
            AutoResultKind::FinalAnswer => return "completed",
            AutoResultKind::Clarification => return "clarification",
            AutoResultKind::NoOutput => return "no_output",
            AutoResultKind::Failed => return "failed",
            AutoResultKind::Refused => return "refused",
            AutoResultKind::Interrupted => return "interrupted",
        }
    }
    if delivery == "failed"
        || matches!(
            queue_state,
            Some("failed" | "ended_target_gone" | "cancelled")
        )
    {
        return "failed";
    }
    if turn_state == Some(ManagedTurnState::Closed) {
        return match terminal_outcome {
            Some(ManagedTurnOutcome::Answered) => "completed",
            Some(ManagedTurnOutcome::Refused) => "refused",
            Some(ManagedTurnOutcome::Clarification) => "clarification",
            Some(ManagedTurnOutcome::AutoFailed) => "failed",
            Some(ManagedTurnOutcome::Interrupted) => "interrupted",
            Some(ManagedTurnOutcome::Exited) => "exited",
            Some(ManagedTurnOutcome::Abandoned) => "abandoned",
            None => "completed",
        };
    }
    if delivery == "unknown" || queue_state == Some("delivery_unknown") {
        return "delivery_unknown";
    }
    if delivery == "queued" || queue_state == Some("queued") {
        return "queued";
    }
    if delivery == "sending" || queue_state == Some("sending") {
        return "sending";
    }
    if execution == "blocked" {
        return "blocked";
    }
    if turn_state == Some(ManagedTurnState::Stopping) {
        return "stopping";
    }
    if turn_state == Some(ManagedTurnState::AwaitingReply) {
        return "awaiting_reply";
    }
    "running"
}

/// True if a `list_tasks` status belongs to in-flight (non-terminal) work items.
pub fn is_in_flight_task_status(status: &str) -> bool {
    matches!(
        status,
        "queued"
            | "sending"
            | "running"
            | "awaiting_reply"
            | "blocked"
            | "stopping"
            | "delivery_unknown"
    )
}

/// True if `s` is a plausible CLI session/conversation identifier (UUID or opaque token,
/// 8..=128 ASCII alphanumeric/`-`/`_` chars; never allows path separators or traversal).
pub fn is_plausible_session_id(s: &str) -> bool {
    s.len() >= 8
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Normalize a filesystem working directory path for exact same-directory comparison.
pub fn normalize_cwd_for_match(cwd: &str) -> String {
    let trimmed = cwd.trim();
    if trimmed == "/" {
        return "/".to_string();
    }
    trimmed.trim_end_matches('/').to_string()
}

/// Canonicalize whether a target CLI kind supports automatic transcript result collection.
pub fn supports_auto_result_kind(target_kind: &str) -> bool {
    matches!(target_kind, "codex" | "agy" | "claude" | "grok" | "dsh")
}

/// Extract a verified CLI session/conversation ID from an [`Incarnation`] for any auto-result CLI
/// (`codex`, `agy`, `claude`, `grok`, `dsh`).
///
/// Always returns `None` for terminal-only or process-only incarnations (`host_terminal`,
/// `process`, `terminal`, `herdr:spawn_terminal`, `herdr:terminal_id`), ensuring unverified
/// instances never masquerade as having a verified session ID.
pub fn extract_transcript_session_id(target_kind: &str, inc: &Incarnation) -> Option<String> {
    if target_kind == "codex" {
        return crate::codex_transcript::extract_codex_session_id(inc);
    }
    if target_kind == "dsh" {
        return crate::dsh_transcript::extract_dsh_acp_session_id(inc);
    }
    if !matches!(target_kind, "agy" | "claude" | "grok") {
        return None;
    }
    if matches!(inc.kind.as_str(), "host_terminal" | "process" | "terminal")
        || matches!(
            inc.source.as_str(),
            "herdr:spawn_terminal" | "herdr:terminal_id"
        )
    {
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
    let valid_kind = match target_kind {
        "agy" => matches!(
            inc.kind.as_str(),
            "host_session" | "agy_session" | "conversation_id" | "session_id" | "id"
        ),
        "claude" => matches!(
            inc.kind.as_str(),
            "host_session" | "claude_session" | "session_id" | "id"
        ),
        "grok" => matches!(
            inc.kind.as_str(),
            "host_session" | "grok_session" | "session_id" | "id"
        ),
        _ => false,
    };
    let valid_source = match target_kind {
        "agy" => matches!(
            inc.source.as_str(),
            "herdr:antigravity_cli" | "herdr:agy" | "herdr:antigravity"
        ),
        "claude" => matches!(inc.source.as_str(), "herdr:claude" | "herdr:claude_code"),
        "grok" => matches!(inc.source.as_str(), "herdr:grok" | "herdr:grok_build"),
        _ => false,
    };
    if valid_kind || valid_source {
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

/// Extract a verified CLI session/conversation ID from stored `(incarnation_kind, incarnation_value)`.
pub fn extract_transcript_session_id_from_stored(
    target_kind: &str,
    incarnation_kind: &str,
    incarnation_value: &str,
) -> Option<String> {
    extract_transcript_session_id(
        target_kind,
        &Incarnation {
            kind: incarnation_kind.to_string(),
            value: incarnation_value.to_string(),
            source: String::new(),
        },
    )
}

/// Parse an RFC 3339 / ISO-8601 UTC or offset timestamp string (e.g. `2026-12-17T19:04:13.250Z`
/// or `2026-12-17T19:04:13+08:00`) into UTC epoch milliseconds without external dependencies.
pub fn parse_rfc3339_utc_ms(ts: &str) -> Option<i64> {
    let s = ts.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !(bytes[10] == b'T' || bytes[10] == b't' || bytes[10] == b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u32 = s.get(11..13)?.parse().ok()?;
    let minute: u32 = s.get(14..16)?.parse().ok()?;
    let second: u32 = s.get(17..19)?.parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day > max_day {
        return None;
    }

    let mut idx = 19;
    let mut millis: i64 = 0;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
        let frac = &s[frac_start..idx];
        let mut mul = 100i64;
        for b in frac.bytes().take(3) {
            millis += i64::from(b - b'0') * mul;
            mul /= 10;
        }
    }

    let tz_offset_secs: i64 = match bytes.get(idx) {
        Some(b'Z') | Some(b'z') => {
            if idx + 1 != bytes.len() {
                return None;
            }
            0
        }
        Some(&sign @ (b'+' | b'-')) => {
            let rest = s.get(idx + 1..)?;
            if rest.len() != 5 || rest.as_bytes()[2] != b':' {
                return None;
            }
            let oh: i64 = rest.get(0..2)?.parse().ok()?;
            let om: i64 = rest.get(3..5)?.parse().ok()?;
            if oh > 23 || om > 59 {
                return None;
            }
            let mag = oh * 3600 + om * 60;
            if sign == b'+' { mag } else { -mag }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59)))?
        .checked_sub(tz_offset_secs)?;
    secs.checked_mul(1000)?.checked_add(millis)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Truthfully classify whether a non-empty final assistant response from any CLI (`codex`, `agy`,
/// `claude`) is requesting clarification/confirmation (`AutoResultKind::Clarification`) vs
/// delivering a substantive final answer (`AutoResultKind::FinalAnswer`).
///
/// Deliberately conservative so normal technical answers containing `?` in code/URLs or closing
/// offers ("Let me know if you want me to...") are NOT misclassified as clarifications.
pub fn classify_auto_output_kind(text: &str) -> AutoResultKind {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return AutoResultKind::NoOutput;
    }
    let lower = trimmed.to_ascii_lowercase();
    let ends_with_question = trimmed.ends_with('?') || trimmed.ends_with('？');
    let explicit_clarification_prefix = lower.starts_with("clarification needed")
        || lower.starts_with("need clarification")
        || lower.starts_with("before i proceed")
        || lower.starts_with("before proceeding")
        || lower.starts_with("could you clarify")
        || lower.starts_with("can you clarify")
        || lower.starts_with("please clarify")
        || lower.starts_with("which ")
        || trimmed.starts_with("需要确认")
        || trimmed.starts_with("请确认")
        || trimmed.starts_with("请问")
        || trimmed.starts_with("在继续之前");

    if explicit_clarification_prefix {
        return AutoResultKind::Clarification;
    }

    let is_short = trimmed.len() <= 400 && !trimmed.contains("```");
    if is_short && ends_with_question {
        let clarification_cue = lower.contains("clarify")
            || lower.contains("confirm")
            || lower.contains("which option")
            || lower.contains("which one")
            || lower.contains("should i ")
            || lower.contains("do you want me to ")
            || lower.contains("please specify")
            || trimmed.contains("请确认")
            || trimmed.contains("需要确认")
            || trimmed.contains("哪一个")
            || trimmed.contains("哪种")
            || trimmed.contains("是否需要")
            || trimmed.contains("应该用");
        let is_post_completion_offer = lower.contains("let me know if")
            || lower.contains("would you like me to also")
            || lower.contains("completed")
            || lower.contains("finished");
        if clarification_cue && !is_post_completion_offer {
            return AutoResultKind::Clarification;
        }
    }

    AutoResultKind::FinalAnswer
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_kind_default_result_modes_match_ac2() {
        assert_eq!(
            TaskKind::PeerAsk.default_result_mode(),
            ResultMode::ExplicitReply
        );
        assert_eq!(
            TaskKind::ManagementAsk.default_result_mode(),
            ResultMode::ExplicitReply
        );
        assert_eq!(
            TaskKind::ManagementSend.default_result_mode(),
            ResultMode::AutoResult
        );
        assert_eq!(
            TaskKind::ParentSpawnPrompt.default_result_mode(),
            ResultMode::AutoResult
        );
        assert_eq!(
            TaskKind::ParentChildAsk.default_result_mode(),
            ResultMode::AutoResult
        );
    }

    #[test]
    fn reconcile_both_orders_gives_explicit_reply_precedence_and_preserves_discrepancy() {
        // Order 1: Auto first, then explicit reply with identical normalized content -> dedup.
        assert_eq!(
            reconcile_explicit_after_auto(
                Some(ManagedTurnState::Closed),
                Some(ManagedTurnOutcome::Answered),
                Some(AutoResultKind::FinalAnswer),
                Some("Result: 42  \r\n"),
                ReplyKind::Answer,
                "Result: 42\n",
            ),
            ExplicitAfterAutoDecision::AcceptDeduplicated {
                result_source: ResultSource::ExplicitReply,
                availability: ResultAvailability::Available,
            }
        );

        // Order 1b: Auto first, then explicit reply differs -> corrected + notify.
        assert_eq!(
            reconcile_explicit_after_auto(
                Some(ManagedTurnState::Closed),
                Some(ManagedTurnOutcome::Answered),
                Some(AutoResultKind::FinalAnswer),
                Some("Draft answer 41"),
                ReplyKind::Answer,
                "Final verified answer 42",
            ),
            ExplicitAfterAutoDecision::AcceptCorrected {
                result_source: ResultSource::ExplicitReplyCorrected,
                availability: ResultAvailability::Available,
            }
        );

        // Order 1c: Auto first, then explicit refusal -> corrected + refused.
        assert_eq!(
            reconcile_explicit_after_auto(
                Some(ManagedTurnState::Closed),
                Some(ManagedTurnOutcome::Answered),
                Some(AutoResultKind::FinalAnswer),
                Some("Maybe done"),
                ReplyKind::Refusal,
                "Cannot execute production change without confirmation.",
            ),
            ExplicitAfterAutoDecision::AcceptCorrected {
                result_source: ResultSource::ExplicitReplyCorrected,
                availability: ResultAvailability::Refused,
            }
        );

        // Order 1d: Interrupted / exited / abandoned turns NEVER accept late reply.
        for outcome in [
            ManagedTurnOutcome::Interrupted,
            ManagedTurnOutcome::Exited,
            ManagedTurnOutcome::Abandoned,
        ] {
            assert_eq!(
                reconcile_explicit_after_auto(
                    Some(ManagedTurnState::Closed),
                    Some(outcome),
                    None,
                    None,
                    ReplyKind::Answer,
                    "late",
                ),
                ExplicitAfterAutoDecision::RejectTerminalClosed(outcome)
            );
        }

        // Order 2: Explicit first, then matching auto-result -> dedup.
        assert_eq!(
            reconcile_auto_after_explicit(
                ReplyKind::Answer,
                "All tests pass.",
                AutoResultKind::FinalAnswer,
                Some("All tests pass.  \n"),
            ),
            AutoAfterExplicitDecision::RecordDeduplicated
        );

        // Order 2b: Explicit first, then differing auto-result -> record discrepancy, keep explicit.
        assert_eq!(
            reconcile_auto_after_explicit(
                ReplyKind::Answer,
                "All tests pass.",
                AutoResultKind::FinalAnswer,
                Some("Actually 1 test failed."),
            ),
            AutoAfterExplicitDecision::RecordDiscrepancy
        );
        // Order 2c: Explicit refusal first, then auto-result -> discrepancy recorded, refusal preserved.
        assert_eq!(
            reconcile_auto_after_explicit(
                ReplyKind::Refusal,
                "Refused",
                AutoResultKind::FinalAnswer,
                Some("Done"),
            ),
            AutoAfterExplicitDecision::RecordDiscrepancy
        );
    }

    #[test]
    fn success_notification_suppression_enforces_initiator_only_and_pending_only() {
        let base = SuppressionCheck {
            is_original_initiator: true,
            is_result_retrieval: true,
            is_success_result: true,
            has_pending_correction: false,
            notification_state: Some(NotificationState::Pending),
        };
        assert!(should_suppress_success_notification(base));

        // Bystander query MUST NOT suppress.
        assert!(!should_suppress_success_notification(SuppressionCheck {
            is_original_initiator: false,
            ..base
        }));
        // List browsing MUST NOT suppress.
        assert!(!should_suppress_success_notification(SuppressionCheck {
            is_result_retrieval: false,
            ..base
        }));
        // Failure / refusal / clarification MUST NOT suppress.
        assert!(!should_suppress_success_notification(SuppressionCheck {
            is_success_result: false,
            ..base
        }));
        // Discrepancy correction MUST NOT suppress.
        assert!(!should_suppress_success_notification(SuppressionCheck {
            has_pending_correction: true,
            ..base
        }));
        // Already-started (claimed / delivered / failed / unknown / skipped) MUST NOT be altered.
        for st in [
            NotificationState::Claimed,
            NotificationState::Delivered,
            NotificationState::Failed,
            NotificationState::Unknown,
            NotificationState::Skipped,
        ] {
            assert!(!should_suppress_success_notification(SuppressionCheck {
                notification_state: Some(st),
                ..base
            }));
        }
    }

    #[test]
    fn parses_rfc3339_timestamps_and_computes_elapsed_ms() {
        let t0 = parse_rfc3339_utc_ms("2026-12-17T19:04:13.250Z").unwrap();
        let t1 = parse_rfc3339_utc_ms("2026-12-17T19:04:15.500Z").unwrap();
        assert_eq!(t1 - t0, 2250);

        let utc = parse_rfc3339_utc_ms("2026-12-18T00:00:00Z").unwrap();
        let plus8 = parse_rfc3339_utc_ms("2026-12-18T08:00:00+08:00").unwrap();
        assert_eq!(utc, plus8);

        assert_eq!(parse_rfc3339_utc_ms("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(parse_rfc3339_utc_ms("not-a-timestamp"), None);
        assert_eq!(parse_rfc3339_utc_ms("2026-02-30T00:00:00Z"), None);
    }

    #[test]
    fn extracts_session_ids_for_agy_and_claude_and_rejects_process_or_terminal() {
        let agy_inc = Incarnation {
            kind: "host_session".into(),
            value: "d1a4d9cf-76b9-4198-902f-58b42b389167".into(),
            source: "herdr:antigravity_cli".into(),
        };
        assert_eq!(
            extract_transcript_session_id("agy", &agy_inc).as_deref(),
            Some("d1a4d9cf-76b9-4198-902f-58b42b389167")
        );
        let claude_inc = Incarnation {
            kind: "host_session".into(),
            value: "0f37837d-fdd8-4385-b95e-05aa7866c4b4".into(),
            source: "herdr:claude".into(),
        };
        assert_eq!(
            extract_transcript_session_id("claude", &claude_inc).as_deref(),
            Some("0f37837d-fdd8-4385-b95e-05aa7866c4b4")
        );
        let proc_inc = Incarnation {
            kind: "process".into(),
            value: "12345:987654321".into(),
            source: "hc:foreground_pid".into(),
        };
        assert_eq!(extract_transcript_session_id("agy", &proc_inc), None);
        assert_eq!(extract_transcript_session_id("claude", &proc_inc), None);

        let term_inc = Incarnation {
            kind: "host_terminal".into(),
            value: "term_abc12345".into(),
            source: "herdr:terminal_id".into(),
        };
        assert_eq!(extract_transcript_session_id("agy", &term_inc), None);
        assert_eq!(extract_transcript_session_id("claude", &term_inc), None);

        // Path traversal must be rejected!
        let traversal = Incarnation {
            kind: "host_session".into(),
            value: "../../etc/passwd".into(),
            source: "herdr:antigravity_cli".into(),
        };
        assert_eq!(extract_transcript_session_id("agy", &traversal), None);

        // Grok Build verified session IDs & rejection of process/terminal/traversal
        assert!(supports_auto_result_kind("grok"));
        assert!(supports_auto_result_kind("dsh"));
        let grok_inc = Incarnation {
            kind: "host_session".into(),
            value: "v1:term_grok_1:7c9d4c4a-94a3-4895-8353-02f2b9d7b1e4".into(),
            source: "herdr:grok".into(),
        };
        assert_eq!(
            extract_transcript_session_id("grok", &grok_inc).as_deref(),
            Some("7c9d4c4a-94a3-4895-8353-02f2b9d7b1e4")
        );
        assert_eq!(extract_transcript_session_id("grok", &proc_inc), None);
        assert_eq!(extract_transcript_session_id("grok", &term_inc), None);
        assert_eq!(extract_transcript_session_id("grok", &traversal), None);

        // DeepSeek dsh ACP incarnation extraction
        let dsh_inc = Incarnation {
            kind: "dsh_acp".into(),
            value: "v1:2:acp_sess_0192abcd:45678:1734460000123456".into(),
            source: "daemon:dsh_acp".into(),
        };
        assert_eq!(
            extract_transcript_session_id("dsh", &dsh_inc).as_deref(),
            Some("acp_sess_0192abcd")
        );
        assert_eq!(extract_transcript_session_id("dsh", &proc_inc), None);
        assert_eq!(extract_transcript_session_id("dsh", &term_inc), None);
    }
}
