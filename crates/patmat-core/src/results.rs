//! Shared turn result semantics, auto-result vs explicit-reply reconciliation,
//! and original-initiator success-notification suppression (Phase 3 Issue #43; ADR 0007).
//!
//! Pure deterministic logic with zero filesystem, clock, or database dependencies.

use serde::{Deserialize, Serialize};

use crate::evidence::{ManagedTurnOutcome, ManagedTurnState, NotificationState, ReplyKind};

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
    Interrupted,
}

impl AutoResultKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            AutoResultKind::FinalAnswer => "final_answer",
            AutoResultKind::Clarification => "clarification",
            AutoResultKind::NoOutput => "no_output",
            AutoResultKind::Failed => "failed",
            AutoResultKind::Interrupted => "interrupted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "final_answer" => Some(AutoResultKind::FinalAnswer),
            "clarification" => Some(AutoResultKind::Clarification),
            "no_output" => Some(AutoResultKind::NoOutput),
            "failed" => Some(AutoResultKind::Failed),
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
        (Some(AutoResultKind::FinalAnswer), Some(auto_body), ReplyKind::Answer) => {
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
            AutoResultKind::Interrupted => return "interrupted",
        }
    }
    if delivery == "failed" || matches!(queue_state, Some("failed" | "ended_target_gone" | "cancelled")) {
        return "failed";
    }
    if turn_state == Some(ManagedTurnState::Closed) {
        return match terminal_outcome {
            Some(ManagedTurnOutcome::Answered) => "completed",
            Some(ManagedTurnOutcome::Refused) => "refused",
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
        "queued" | "sending" | "running" | "awaiting_reply" | "blocked" | "stopping" | "delivery_unknown"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_kind_default_result_modes_match_ac2() {
        assert_eq!(TaskKind::PeerAsk.default_result_mode(), ResultMode::ExplicitReply);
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
}
