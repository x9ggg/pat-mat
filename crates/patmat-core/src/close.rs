//! Global close, impact assessment, and child-session cleanup domain model (Phase 3 Issue #38;
//! ADR 0005, ADR 0006, ADR 0007, ADR 0008).
//!
//! Pure deterministic domain logic (zero I/O, zero SQLite, zero draft/screen text retention):
//! - Direct close is allowed ONLY when target is confirmed idle with zero running turns/open asks,
//!   zero pending/unknown queue items, zero unsent draft, and zero working/impacted sub-agents.
//! - Whenever any impact exists OR idle/input state cannot be verified, direct close is forbidden
//!   and callers receive a strictly zero-draft-text impact scope bound to a RAM-only snapshot token.

use serde::{Deserialize, Serialize};

use crate::host::normalize_host_agent_status;
use crate::identity::HostKind;
use crate::screen::{InputState, ScreenAssessment, ScreenPromptKind};

/// High-level status of a `close_agent` invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseStatus {
    /// Target (and all owned sub-agents, if any) closed or confirmed gone cleanly.
    Closed,
    /// Impact exists or idle could not be verified; zero host closes performed. Caller must
    /// review the listed impact scope and explicitly confirm with `force = true` +
    /// `confirm_snapshot_id`.
    ConfirmationRequired,
    /// Target's impact scope, active turns, queue, draft state, or owned sub-agents changed
    /// between preview and force confirmation; zero host closes performed. Caller must re-verify
    /// with the freshly issued `confirm_snapshot_id`.
    ImpactChanged,
    /// At least one targeted agent closed while one or more others failed or ended unknown.
    /// NEVER reported as full success.
    PartialFailure,
    /// Target could not be closed on the host (definitive failure, zero closures succeeded).
    Failed,
    /// Target close outcome on the host could not be confirmed (`operation_unknown`).
    Unknown,
}

impl CloseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CloseStatus::Closed => "closed",
            CloseStatus::ConfirmationRequired => "confirmation_required",
            CloseStatus::ImpactChanged => "impact_changed",
            CloseStatus::PartialFailure => "partial_failure",
            CloseStatus::Failed => "failed",
            CloseStatus::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for CloseStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Specific structured reason why direct close is refused (zero screen/draft prose).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseImpactReason {
    /// Target agent status is `working` or screen shows active/background work.
    TargetWorking,
    /// Target agent status is `blocked` or screen shows an interactive dialog.
    TargetBlocked,
    /// Target idle/input readiness could not be positively verified (`unknown` status/screen/read).
    IdleUnverified,
    /// Target input box contains an unsent user draft (strictly boolean; draft text never exposed).
    UnsentDraft,
    /// Target has an open managed turn (`active`, `awaiting_reply`, or `stopping`).
    OpenTurn,
    /// Target has one or more open delivered asks awaiting a reply or auto-result.
    OpenAsk,
    /// Target has one or more pending (`queued` / `sending`) delivery queue items.
    PendingQueueItems,
    /// Target has one or more unresolved `delivery_unknown` / paused queue items.
    DeliveryUnknownPaused,
    /// Target currently has a stop/interrupt confirmation in progress.
    StoppingInProgress,
    /// Main Agent owns one or more working/blocked/active sub-agents.
    WorkingSubAgents,
    /// Main Agent owns one or more sub-agents with pending queue, unsent draft, or unverified idle.
    ImpactedSubAgents,
    /// Main Agent has one or more in-progress (`reserving`/`creating`/`unverified_identity`)
    /// sub-agent spawn reservations.
    ActiveSpawnReservation,
}

impl CloseImpactReason {
    pub fn as_str(self) -> &'static str {
        match self {
            CloseImpactReason::TargetWorking => "target_working",
            CloseImpactReason::TargetBlocked => "target_blocked",
            CloseImpactReason::IdleUnverified => "idle_unverified",
            CloseImpactReason::UnsentDraft => "unsent_draft",
            CloseImpactReason::OpenTurn => "open_turn",
            CloseImpactReason::OpenAsk => "open_ask",
            CloseImpactReason::PendingQueueItems => "pending_queue_items",
            CloseImpactReason::DeliveryUnknownPaused => "delivery_unknown_paused",
            CloseImpactReason::StoppingInProgress => "stopping_in_progress",
            CloseImpactReason::WorkingSubAgents => "working_subagents",
            CloseImpactReason::ImpactedSubAgents => "impacted_subagents",
            CloseImpactReason::ActiveSpawnReservation => "active_spawn_reservation",
        }
    }

    pub fn human_summary(self) -> &'static str {
        match self {
            CloseImpactReason::TargetWorking => "target is currently working",
            CloseImpactReason::TargetBlocked => "target is at a blocking dialog",
            CloseImpactReason::IdleUnverified => "target idle/input state could not be verified",
            CloseImpactReason::UnsentDraft => "target input box contains an unsent draft",
            CloseImpactReason::OpenTurn => "target has an open managed turn",
            CloseImpactReason::OpenAsk => "target has open delivered request(s) awaiting reply",
            CloseImpactReason::PendingQueueItems => "target has pending queued delivery item(s)",
            CloseImpactReason::DeliveryUnknownPaused => {
                "target has unresolved delivery_unknown item(s)"
            }
            CloseImpactReason::StoppingInProgress => "target has an in-progress turn interruption",
            CloseImpactReason::WorkingSubAgents => {
                "Main Agent owns sub-agent(s) with active work"
            }
            CloseImpactReason::ImpactedSubAgents => {
                "Main Agent owns sub-agent(s) with pending work, unsent draft, or unverified idle"
            }
            CloseImpactReason::ActiveSpawnReservation => {
                "Main Agent has in-progress sub-agent spawn reservation(s)"
            }
        }
    }
}

impl std::fmt::Display for CloseImpactReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-agent actual close outcome (for the primary target and each owned sub-agent).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseItemOutcomeKind {
    /// Confirmed closed on the host and ended in daemon store.
    Closed,
    /// Target was already gone on the host; daemon store finalized cleanly.
    AlreadyGone,
    /// Original instance was replaced on the pane before host close; replacement was NEVER touched
    /// and ONLY the old instance record was finalized.
    ReplacedUntouched,
    /// Host close failed; instance was NOT falsely marked closed.
    Failed,
    /// Host close outcome was uncertain (`operation_unknown`); instance was NOT falsely marked closed.
    Unknown,
    /// Close was skipped (e.g. store persistence error or unverified identity).
    Skipped,
}

impl CloseItemOutcomeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CloseItemOutcomeKind::Closed => "closed",
            CloseItemOutcomeKind::AlreadyGone => "already_gone",
            CloseItemOutcomeKind::ReplacedUntouched => "replaced_untouched",
            CloseItemOutcomeKind::Failed => "failed",
            CloseItemOutcomeKind::Unknown => "unknown",
            CloseItemOutcomeKind::Skipped => "skipped",
        }
    }

    pub fn is_success(self) -> bool {
        matches!(
            self,
            CloseItemOutcomeKind::Closed
                | CloseItemOutcomeKind::AlreadyGone
                | CloseItemOutcomeKind::ReplacedUntouched
        )
    }
}

impl std::fmt::Display for CloseItemOutcomeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-task actual outcome reported to the caller and actual originator after close/exit cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AffectedTaskOutcomeKind {
    /// Open managed turn archived as `closed(exited)` and waiters woken.
    TurnExited,
    /// Open delivered Main Agent ask marked `exited` without reply and waiters woken.
    AskExited,
    /// Unstarted queued item terminated as `ended_target_gone` (`confirmed_not_sent`) and waiters woken.
    QueueEndedTargetGone,
    /// Unresolved `delivery_unknown` item preserved as `unknown` (never falsely claimed unsent);
    /// target closed and waiters woken.
    DeliveryUnknownTargetClosed,
    /// Host close failed for this task's target; task state left unchanged (never falsely claimed ended).
    UnchangedCloseFailed,
}

impl AffectedTaskOutcomeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AffectedTaskOutcomeKind::TurnExited => "turn_exited",
            AffectedTaskOutcomeKind::AskExited => "ask_exited",
            AffectedTaskOutcomeKind::QueueEndedTargetGone => "queue_ended_target_gone",
            AffectedTaskOutcomeKind::DeliveryUnknownTargetClosed => {
                "delivery_unknown_target_closed"
            }
            AffectedTaskOutcomeKind::UnchangedCloseFailed => "unchanged_close_failed",
        }
    }
}

impl std::fmt::Display for AffectedTaskOutcomeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pure inputs for evaluating whether a single live agent instance is strictly confirmed idle with
/// zero unsent draft and zero open/pending work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SingleAgentCloseCheckInput<'a> {
    pub host: HostKind,
    pub is_dsh: bool,
    pub raw_host_status: &'a str,
    pub screen: Option<ScreenAssessment>,
    pub has_open_managed_turn: bool,
    pub open_delivered_ask_count: usize,
    pub is_stopping: bool,
    pub pending_queue_count: usize,
    pub unknown_delivery_count: usize,
    pub queue_paused: bool,
    pub active_spawn_reservation_count: usize,
}

/// Deterministic zero-text idle & impact classification for one live agent instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SingleAgentCloseEvaluation {
    pub normalized_status: &'static str,
    pub idle_verified: bool,
    pub has_unsent_draft: bool,
    pub multiline_draft: bool,
    pub input_state: InputState,
    pub blocking_prompt: ScreenPromptKind,
    pub active_work: bool,
    pub has_impact: bool,
    pub reasons: Vec<CloseImpactReason>,
}

/// Evaluate whether a single live agent instance is positively confirmed idle with zero unsent
/// draft, zero running turns/asks, zero pending queue items, and zero unresolved unknown items.
///
/// Safety invariants (Issue #38 AC1 / ADR 0005 Q21):
/// - `herdr` (`supports_screen_ansi = true`): requires BOTH normalized status `idle`/`done` AND a
///   live screen assessment satisfying `safe_to_submit()` (`recognizable && prompt_kind == None &&
///   !active_work && input_state == Empty`). Any `None`, `NonEmpty`, `Unknown`, blocking dialog,
///   or active work fails closed (direct close refused).
/// - `hc` (`supports_screen_ansi = false`): requires BOTH normalized status `idle`/`done` AND a
///   live screen assessment satisfying EITHER `safe_to_submit()` (literally blank prompt) OR
///   `is_clean_plain_placeholder()` (exact single-line known CLI placeholder with no blocking
///   dialog, no active work, and no multiline draft). Real drafts (`NonEmpty`), blocking dialogs,
///   active work, unreadable screens (`None`), or unrecognizable screens (`Unknown` without clean
///   placeholder) ALL fail closed!
pub fn evaluate_single_agent_close_safety(
    input: SingleAgentCloseCheckInput<'_>,
) -> SingleAgentCloseEvaluation {
    let status = normalize_host_agent_status(Some(input.raw_host_status));
    let mut reasons = Vec::new();
    let mut push_reason = |r: CloseImpactReason| {
        if !reasons.contains(&r) {
            reasons.push(r);
        }
    };

    let status_idle = match status {
        "working" => {
            push_reason(CloseImpactReason::TargetWorking);
            false
        }
        "blocked" => {
            push_reason(CloseImpactReason::TargetBlocked);
            false
        }
        "idle" | "done" => true,
        _ => {
            push_reason(CloseImpactReason::IdleUnverified);
            false
        }
    };

    let (idle_verified, has_unsent_draft, multiline_draft, input_state, blocking_prompt, active_work) =
        if input.is_dsh {
            (
                status_idle,
                false,
                false,
                InputState::Empty,
                ScreenPromptKind::None,
                status == "working",
            )
        } else if let Some(assessment) = input.screen {
            let prompt_kind = assessment.prompt_kind;
            let active = assessment.active_work;
            let draft = assessment.input_state == InputState::NonEmpty;
            let multiline = assessment.multiline_draft;

            if prompt_kind != ScreenPromptKind::None {
                push_reason(CloseImpactReason::TargetBlocked);
            }
            if active {
                push_reason(CloseImpactReason::TargetWorking);
            }
            if draft {
                push_reason(CloseImpactReason::UnsentDraft);
            }

            let screen_confirmed_clean = match input.host {
                HostKind::Herdr => assessment.safe_to_submit(),
                HostKind::Hc => {
                    assessment.safe_to_submit() || assessment.is_clean_plain_placeholder()
                }
            };
            if !screen_confirmed_clean && !draft && prompt_kind == ScreenPromptKind::None && !active
            {
                push_reason(CloseImpactReason::IdleUnverified);
            }

            (
                status_idle && screen_confirmed_clean,
                draft,
                multiline,
                assessment.input_state,
                prompt_kind,
                active,
            )
        } else {
            // Screen read failed / unavailable -> cannot positively confirm idle or zero draft!
            push_reason(CloseImpactReason::IdleUnverified);
            (
                false,
                false,
                false,
                InputState::Unknown,
                ScreenPromptKind::None,
                false,
            )
        };

    if input.is_stopping {
        push_reason(CloseImpactReason::StoppingInProgress);
    }
    if input.has_open_managed_turn {
        push_reason(CloseImpactReason::OpenTurn);
    }
    if input.open_delivered_ask_count > 0 {
        push_reason(CloseImpactReason::OpenAsk);
    }
    if input.pending_queue_count > 0 {
        push_reason(CloseImpactReason::PendingQueueItems);
    }
    if input.unknown_delivery_count > 0 || input.queue_paused {
        push_reason(CloseImpactReason::DeliveryUnknownPaused);
    }
    if input.active_spawn_reservation_count > 0 {
        push_reason(CloseImpactReason::ActiveSpawnReservation);
    }

    let has_impact = !reasons.is_empty() || !idle_verified;
    SingleAgentCloseEvaluation {
        normalized_status: status,
        idle_verified,
        has_unsent_draft,
        multiline_draft,
        input_state,
        blocking_prompt,
        active_work,
        has_impact,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_herdr_screen() -> ScreenAssessment {
        ScreenAssessment {
            input_state: InputState::Empty,
            prompt_kind: ScreenPromptKind::None,
            has_placeholder: true,
            multiline_draft: false,
            recognizable: true,
            active_work: false,
        }
    }

    fn clean_hc_placeholder_screen() -> ScreenAssessment {
        ScreenAssessment {
            input_state: InputState::Unknown,
            prompt_kind: ScreenPromptKind::None,
            has_placeholder: true,
            multiline_draft: false,
            recognizable: true,
            active_work: false,
        }
    }

    #[test]
    fn confirmed_idle_with_zero_work_allows_direct_close_on_herdr_and_hc() {
        let herdr_eval = evaluate_single_agent_close_safety(SingleAgentCloseCheckInput {
            host: HostKind::Herdr,
            is_dsh: false,
            raw_host_status: "idle",
            screen: Some(clean_herdr_screen()),
            has_open_managed_turn: false,
            open_delivered_ask_count: 0,
            is_stopping: false,
            pending_queue_count: 0,
            unknown_delivery_count: 0,
            queue_paused: false,
            active_spawn_reservation_count: 0,
        });
        assert!(herdr_eval.idle_verified);
        assert!(!herdr_eval.has_impact);
        assert!(!herdr_eval.has_unsent_draft);
        assert!(herdr_eval.reasons.is_empty());

        let hc_eval = evaluate_single_agent_close_safety(SingleAgentCloseCheckInput {
            host: HostKind::Hc,
            is_dsh: false,
            raw_host_status: "done",
            screen: Some(clean_hc_placeholder_screen()),
            has_open_managed_turn: false,
            open_delivered_ask_count: 0,
            is_stopping: false,
            pending_queue_count: 0,
            unknown_delivery_count: 0,
            queue_paused: false,
            active_spawn_reservation_count: 0,
        });
        assert!(hc_eval.idle_verified);
        assert!(!hc_eval.has_impact);
        assert!(hc_eval.reasons.is_empty());
    }

    #[test]
    fn fails_closed_on_unverified_idle_unsent_draft_pending_queue_and_open_turns() {
        // Missing screen read -> IdleUnverified (cannot direct close)
        let no_screen = evaluate_single_agent_close_safety(SingleAgentCloseCheckInput {
            host: HostKind::Herdr,
            is_dsh: false,
            raw_host_status: "idle",
            screen: None,
            has_open_managed_turn: false,
            open_delivered_ask_count: 0,
            is_stopping: false,
            pending_queue_count: 0,
            unknown_delivery_count: 0,
            queue_paused: false,
            active_spawn_reservation_count: 0,
        });
        assert!(!no_screen.idle_verified);
        assert!(no_screen.has_impact);
        assert_eq!(no_screen.reasons, vec![CloseImpactReason::IdleUnverified]);

        // Unsent draft on herdr or hc -> UnsentDraft
        let draft_screen = ScreenAssessment {
            input_state: InputState::NonEmpty,
            prompt_kind: ScreenPromptKind::None,
            has_placeholder: false,
            multiline_draft: true,
            recognizable: true,
            active_work: false,
        };
        for host in [HostKind::Herdr, HostKind::Hc] {
            let draft_eval = evaluate_single_agent_close_safety(SingleAgentCloseCheckInput {
                host,
                is_dsh: false,
                raw_host_status: "idle",
                screen: Some(draft_screen),
                has_open_managed_turn: false,
                open_delivered_ask_count: 0,
                is_stopping: false,
                pending_queue_count: 0,
                unknown_delivery_count: 0,
                queue_paused: false,
                active_spawn_reservation_count: 0,
            });
            assert!(!draft_eval.idle_verified);
            assert!(draft_eval.has_unsent_draft);
            assert!(draft_eval.multiline_draft);
            assert!(draft_eval.has_impact);
            assert!(draft_eval.reasons.contains(&CloseImpactReason::UnsentDraft));
        }

        // Herdr with plain-text Unknown placeholder MUST still fail closed as IdleUnverified
        let herdr_unknown = evaluate_single_agent_close_safety(SingleAgentCloseCheckInput {
            host: HostKind::Herdr,
            is_dsh: false,
            raw_host_status: "idle",
            screen: Some(clean_hc_placeholder_screen()),
            has_open_managed_turn: false,
            open_delivered_ask_count: 0,
            is_stopping: false,
            pending_queue_count: 0,
            unknown_delivery_count: 0,
            queue_paused: false,
            active_spawn_reservation_count: 0,
        });
        assert!(!herdr_unknown.idle_verified);
        assert!(herdr_unknown.has_impact);
        assert_eq!(
            herdr_unknown.reasons,
            vec![CloseImpactReason::IdleUnverified]
        );

        // Idle screen but open turn / queue / unknown delivery -> has_impact
        let queued = evaluate_single_agent_close_safety(SingleAgentCloseCheckInput {
            host: HostKind::Herdr,
            is_dsh: false,
            raw_host_status: "idle",
            screen: Some(clean_herdr_screen()),
            has_open_managed_turn: true,
            open_delivered_ask_count: 1,
            is_stopping: true,
            pending_queue_count: 2,
            unknown_delivery_count: 1,
            queue_paused: true,
            active_spawn_reservation_count: 1,
        });
        assert!(queued.idle_verified);
        assert!(queued.has_impact);
        assert!(queued.reasons.contains(&CloseImpactReason::OpenTurn));
        assert!(queued.reasons.contains(&CloseImpactReason::OpenAsk));
        assert!(queued.reasons.contains(&CloseImpactReason::StoppingInProgress));
        assert!(queued.reasons.contains(&CloseImpactReason::PendingQueueItems));
        assert!(queued.reasons.contains(&CloseImpactReason::DeliveryUnknownPaused));
        assert!(queued.reasons.contains(&CloseImpactReason::ActiveSpawnReservation));
    }
}
