//! Per-target durable delivery queue domain model, host-specific input protection policy,
//! and sub-agent busy-reason classification (Phase 3 Issue #39; ADR 0007, ADR 0008).
//!
//! Pure deterministic domain logic (no I/O, no clock, no SQLite):
//! - Separates definite-not-sent (`queued` / `confirmed_not_sent`) from possibly-sent
//!   (`sending` / `uncertain_sent` -> `delivery_unknown`).
//! - Enforces host-specific input protection: `hc` uses native host protection (without failing
//!   closed on plain-text placeholders), whereas `herdr` verifies BOTH real host status AND the
//!   tri-state ANSI screen assessment (`empty` / `nonempty` / `unknown` + blocking dialogs).
//! - NEVER authorizes blind Enter or dialog bypass.
//! - Formats verifiable `ChildWorking` (exit 11) busy reasons when a sub-agent has an open
//!   managed turn, pending queued management tasks, or a paused target queue (#39 AC3 / #43).

use serde::{Deserialize, Serialize};

use crate::error::{DeliveryCertainty, ErrorCode, ErrorRecovery, PatmatError};
use crate::evidence::ManagedTurnState;
use crate::host::normalize_host_agent_status;
use crate::identity::HostKind;
use crate::screen::{InputState, ScreenAssessment, ScreenPromptKind};

/// Durable lifecycle state of one item in `delivery_queue`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueItemState {
    /// Durably enqueued and confirmed NOT yet handed to the host.
    Queued,
    /// Send right claimed in SQLite immediately before host invocation; a crash here is uncertain.
    Sending,
    /// Host confirmed receipt (`receipt = true`).
    Delivered,
    /// Definitive non-delivery failure (permanent rejection or pre-claim failure).
    Failed,
    /// Post-send outcome uncertain (or crash after send claim); pauses this target's queue.
    DeliveryUnknown,
    /// Cancelled before send claim (reserved for #40).
    Cancelled,
    /// Replaced before send claim (reserved for #40).
    Replaced,
    /// Target instance was confirmed exited or replaced before delivery; never redirected.
    EndedTargetGone,
}

impl QueueItemState {
    pub fn as_str(self) -> &'static str {
        match self {
            QueueItemState::Queued => "queued",
            QueueItemState::Sending => "sending",
            QueueItemState::Delivered => "delivered",
            QueueItemState::Failed => "failed",
            QueueItemState::DeliveryUnknown => "delivery_unknown",
            QueueItemState::Cancelled => "cancelled",
            QueueItemState::Replaced => "replaced",
            QueueItemState::EndedTargetGone => "ended_target_gone",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "queued" => Some(QueueItemState::Queued),
            "sending" => Some(QueueItemState::Sending),
            "delivered" => Some(QueueItemState::Delivered),
            "failed" => Some(QueueItemState::Failed),
            "delivery_unknown" => Some(QueueItemState::DeliveryUnknown),
            "cancelled" => Some(QueueItemState::Cancelled),
            "replaced" => Some(QueueItemState::Replaced),
            "ended_target_gone" => Some(QueueItemState::EndedTargetGone),
            _ => None,
        }
    }

    /// True while this item still actively occupies the target's pending queue.
    pub fn is_pending(self) -> bool {
        matches!(self, QueueItemState::Queued | QueueItemState::Sending)
    }

    /// True when the item has reached a final queue state.
    pub fn is_terminal(self) -> bool {
        !self.is_pending()
    }

    /// Project onto the canonical Q17 `DeliveryCertainty` dimension.
    pub fn to_delivery_certainty(self) -> DeliveryCertainty {
        match self {
            QueueItemState::Queued => DeliveryCertainty::Queued,
            QueueItemState::Sending => DeliveryCertainty::Sending,
            QueueItemState::Delivered => DeliveryCertainty::Delivered,
            QueueItemState::Failed
            | QueueItemState::Cancelled
            | QueueItemState::Replaced
            | QueueItemState::EndedTargetGone => DeliveryCertainty::Failed,
            QueueItemState::DeliveryUnknown => DeliveryCertainty::Unknown,
        }
    }
}

impl std::fmt::Display for QueueItemState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Crash-safety send-claim proof distinguishing definite-not-sent from possibly-sent (ADR 0008).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendClaimState {
    /// Never claimed for host dispatch.
    Unclaimed,
    /// Send right claimed in SQLite immediately prior to host call.
    Claimed,
    /// Confirmed NOT sent (never claimed, or host explicitly refused with `receipt = false`).
    ConfirmedNotSent,
    /// Host dispatch began (or crashed while claimed) and receipt was not confirmed.
    UncertainSent,
    /// Host acknowledged delivery (`receipt = true`).
    Sent,
}

impl SendClaimState {
    pub fn as_str(self) -> &'static str {
        match self {
            SendClaimState::Unclaimed => "unclaimed",
            SendClaimState::Claimed => "claimed",
            SendClaimState::ConfirmedNotSent => "confirmed_not_sent",
            SendClaimState::UncertainSent => "uncertain_sent",
            SendClaimState::Sent => "sent",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "unclaimed" => Some(SendClaimState::Unclaimed),
            "claimed" => Some(SendClaimState::Claimed),
            "confirmed_not_sent" => Some(SendClaimState::ConfirmedNotSent),
            "uncertain_sent" => Some(SendClaimState::UncertainSent),
            "sent" => Some(SendClaimState::Sent),
            _ => None,
        }
    }

    /// True ONLY when this item is proven never to have been delivered to the host.
    pub fn is_definitely_not_sent(self) -> bool {
        matches!(
            self,
            SendClaimState::Unclaimed | SendClaimState::ConfirmedNotSent
        )
    }

    /// True when host dispatch may already have happened and automatic resend is forbidden.
    pub fn is_possibly_sent(self) -> bool {
        matches!(self, SendClaimState::Claimed | SendClaimState::UncertainSent)
    }
}

impl std::fmt::Display for SendClaimState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Origin classification preserved per queue item for #40/#41/#43 policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueOriginClass {
    Peer,
    Parent,
    Management,
    System,
}

impl QueueOriginClass {
    pub fn as_str(self) -> &'static str {
        match self {
            QueueOriginClass::Peer => "peer",
            QueueOriginClass::Parent => "parent",
            QueueOriginClass::Management => "management",
            QueueOriginClass::System => "system",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "peer" => Some(QueueOriginClass::Peer),
            "parent" => Some(QueueOriginClass::Parent),
            "management" => Some(QueueOriginClass::Management),
            "system" => Some(QueueOriginClass::System),
            _ => None,
        }
    }
}

impl std::fmt::Display for QueueOriginClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Logical message kind stored in `delivery_queue`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueMessageKind {
    Ask,
    Tell,
    SendMessage,
    ReplyNotification,
}

impl QueueMessageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            QueueMessageKind::Ask => "ask",
            QueueMessageKind::Tell => "tell",
            QueueMessageKind::SendMessage => "send_message",
            QueueMessageKind::ReplyNotification => "reply_notification",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ask" => Some(QueueMessageKind::Ask),
            "tell" => Some(QueueMessageKind::Tell),
            "send_message" => Some(QueueMessageKind::SendMessage),
            "reply_notification" => Some(QueueMessageKind::ReplyNotification),
            _ => None,
        }
    }
}

impl std::fmt::Display for QueueMessageKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical, screen-text-free reason why a queued item is deferred rather than dispatched now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryDeferReason {
    /// Target agent status is `working` or screen shows active/background work.
    TargetWorking,
    /// Target agent status is `blocked` (or `"error"`) or screen shows a confirmation/blocking dialog.
    TargetBlocked,
    /// Target input box contains a user draft (`InputState::NonEmpty`).
    InputNotEmpty,
    /// Target input readiness could not be proven empty (`InputState::Unknown` / unrecognizable).
    InputStateUnknown,
    /// Target host or session is temporarily unreachable; item stays queued for re-verification.
    TargetUnreachable,
    /// Target queue is paused following an uncertain send (`delivery_unknown`); requires resolution.
    TargetPaused,
    /// Earlier queued item(s) for the same target instance must complete first (FIFO).
    QueueAhead,
    /// Sub-agent currently has an active/open managed turn; next management item waits its turn.
    TurnActive,
    /// Item was recovered as confirmed-not-sent after a daemon restart and awaits dispatch.
    RecoveredUnsent,
    /// Host reported transient busy / rate-limit refusal with `receipt = false`.
    HostBusy,
}

impl DeliveryDeferReason {
    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryDeferReason::TargetWorking => "target_working",
            DeliveryDeferReason::TargetBlocked => "target_blocked",
            DeliveryDeferReason::InputNotEmpty => "input_not_empty",
            DeliveryDeferReason::InputStateUnknown => "input_state_unknown",
            DeliveryDeferReason::TargetUnreachable => "target_unreachable",
            DeliveryDeferReason::TargetPaused => "target_paused",
            DeliveryDeferReason::QueueAhead => "queue_ahead",
            DeliveryDeferReason::TurnActive => "turn_active",
            DeliveryDeferReason::RecoveredUnsent => "recovered_unsent",
            DeliveryDeferReason::HostBusy => "host_busy",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "target_working" => Some(DeliveryDeferReason::TargetWorking),
            "target_blocked" => Some(DeliveryDeferReason::TargetBlocked),
            "input_not_empty" => Some(DeliveryDeferReason::InputNotEmpty),
            "input_state_unknown" => Some(DeliveryDeferReason::InputStateUnknown),
            "target_unreachable" => Some(DeliveryDeferReason::TargetUnreachable),
            "target_paused" => Some(DeliveryDeferReason::TargetPaused),
            "queue_ahead" => Some(DeliveryDeferReason::QueueAhead),
            "turn_active" => Some(DeliveryDeferReason::TurnActive),
            "recovered_unsent" => Some(DeliveryDeferReason::RecoveredUnsent),
            "host_busy" => Some(DeliveryDeferReason::HostBusy),
            _ => None,
        }
    }

    pub fn human_summary(self) -> &'static str {
        match self {
            DeliveryDeferReason::TargetWorking => "target is currently working",
            DeliveryDeferReason::TargetBlocked => "target is at a confirmation or blocking prompt",
            DeliveryDeferReason::InputNotEmpty => "target input box contains an unsent draft",
            DeliveryDeferReason::InputStateUnknown => {
                "target input state could not be confirmed empty"
            }
            DeliveryDeferReason::TargetUnreachable => "target is temporarily unreachable",
            DeliveryDeferReason::TargetPaused => {
                "target queue is paused pending uncertain delivery resolution"
            }
            DeliveryDeferReason::QueueAhead => "waiting behind earlier queued items for this target",
            DeliveryDeferReason::TurnActive => {
                "sub-agent has an active managed turn; queued behind it"
            }
            DeliveryDeferReason::RecoveredUnsent => {
                "recovered confirmed-not-sent after restart; awaiting safe idle"
            }
            DeliveryDeferReason::HostBusy => "host temporarily busy; retrying when idle",
        }
    }
}

impl std::fmt::Display for DeliveryDeferReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Decision produced by host-specific pre-send input protection evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputProtectionDecision {
    /// Target is confirmed safe and idle for one send attempt (NEVER uses blind Enter).
    SafeToSend,
    /// Target is NOT safe right now; item must stay durably queued without touching host input.
    Defer(DeliveryDeferReason),
}

/// Evaluate whether a live target instance is safe to receive a queued message right now
/// (Issue #39 AC2).
///
/// - `dsh` targets: ACP-only; never reads or writes terminal pane input.
/// - `hc` targets: relies on `hc` native protection (`hc get` status + `hc send` native check),
///   avoiding `hc read` plain-text placeholder false positives.
/// - `herdr` targets: requires BOTH real normalized host status (`idle`/`done`) AND a real
///   ANSI screen assessment proving `safe_to_submit()` (no blocking dialog, no active work,
///   input box strictly `InputState::Empty`). Fails closed on `None`, `NonEmpty`, `Unknown`,
///   blocking dialogs, or active work.
pub fn evaluate_target_input_protection(
    host: HostKind,
    is_dsh: bool,
    raw_host_status: &str,
    screen: Option<ScreenAssessment>,
) -> InputProtectionDecision {
    let status = normalize_host_agent_status(Some(raw_host_status));
    match status {
        "working" => return InputProtectionDecision::Defer(DeliveryDeferReason::TargetWorking),
        "blocked" => return InputProtectionDecision::Defer(DeliveryDeferReason::TargetBlocked),
        "idle" | "done" => {}
        _ => return InputProtectionDecision::Defer(DeliveryDeferReason::InputStateUnknown),
    }

    if is_dsh {
        return InputProtectionDecision::SafeToSend;
    }

    match host {
        HostKind::Hc => {
            // `hc` uses native protection (`hc get` status + `hc send` native input protection).
            // Do NOT fail closed on plain-text `hc read` placeholders.
            InputProtectionDecision::SafeToSend
        }
        HostKind::Herdr => {
            let Some(assessment) = screen else {
                return InputProtectionDecision::Defer(DeliveryDeferReason::InputStateUnknown);
            };
            if assessment.prompt_kind != ScreenPromptKind::None {
                return InputProtectionDecision::Defer(DeliveryDeferReason::TargetBlocked);
            }
            if assessment.active_work {
                return InputProtectionDecision::Defer(DeliveryDeferReason::TargetWorking);
            }
            match assessment.input_state {
                InputState::Empty if assessment.safe_to_submit() => {
                    InputProtectionDecision::SafeToSend
                }
                InputState::NonEmpty => {
                    InputProtectionDecision::Defer(DeliveryDeferReason::InputNotEmpty)
                }
                _ => InputProtectionDecision::Defer(DeliveryDeferReason::InputStateUnknown),
            }
        }
    }
}

/// Classify an explicit `receipt = false` host rejection code into a transient defer reason
/// when the host refused delivery strictly due to input/status protection (never retrying on
/// `receipt = unknown` or permanent errors).
pub fn classify_deferrable_host_rejection(
    host: HostKind,
    host_code: Option<&str>,
) -> Option<DeliveryDeferReason> {
    let code = host_code
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)?;
    match (host, code.as_str()) {
        (HostKind::Herdr, "agent_blocked" | "blocked" | "agent_not_ready")
        | (HostKind::Hc, "blocked" | "agent_blocked" | "agent_not_ready") => {
            Some(DeliveryDeferReason::TargetBlocked)
        }
        (HostKind::Herdr, "agent_pane_busy" | "pane_busy" | "busy" | "working")
        | (HostKind::Hc, "busy" | "pane_busy" | "working" | "agent_busy") => {
            Some(DeliveryDeferReason::TargetWorking)
        }
        (_, "rate_limited") => Some(DeliveryDeferReason::HostBusy),
        (
            _,
            "input_not_empty" | "draft_present" | "nonempty_input" | "has_input"
            | "composer_not_empty",
        ) => Some(DeliveryDeferReason::InputNotEmpty),
        (_, "input_state_unknown" | "input_unknown") => {
            Some(DeliveryDeferReason::InputStateUnknown)
        }
        _ => None,
    }
}

/// True when an explicit `receipt = false` host code proves the target instance is permanently
/// gone (exited, pane closed, finished, or replaced), so all queued items for this instance
/// must terminate as `ended_target_gone` and never redirect to a same-name replacement.
pub fn is_confirmed_target_gone_code(host_code: Option<&str>) -> bool {
    let Some(code) = host_code
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
    else {
        return false;
    };
    matches!(
        code.as_str(),
        "pane_closed"
            | "agent_exited"
            | "exited"
            | "finished"
            | "not_live"
            | "gone"
            | "target_gone"
            | "not_found"
            | "pane_not_found"
            | "terminal_not_found"
            | "agent_not_found"
            | "stale_instance"
    )
}

/// Verifiable reason why a parent agent cannot currently start a new managed turn on its
/// sub-agent (Issue #39 AC3, consumed by #43).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubagentBusyReason {
    /// Sub-agent already has an open (`active`, `awaiting_reply`, or `stopping`) managed turn.
    OpenTurn {
        ask_id: String,
        turn: i64,
        turn_state: ManagedTurnState,
        initiator_type: String,
        initiator_id: String,
    },
    /// Sub-agent has pending (`queued` or `sending`) management task(s) waiting in `delivery_queue`.
    PendingManagementQueue {
        pending_count: usize,
        head_message_id: String,
        head_operation_id: String,
        initiator_id: String,
        queue_state: QueueItemState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        defer_reason: Option<DeliveryDeferReason>,
    },
    /// Sub-agent's target queue is paused pending resolution of an uncertain delivery (`delivery_unknown`).
    TargetQueuePaused {
        paused_reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paused_item_id: Option<String>,
    },
}

impl SubagentBusyReason {
    /// Convert into the canonical Q20 `ChildWorking` (exit 11) error carrying a clear,
    /// verifiable busy reason and actionable next step.
    pub fn into_error(&self, target_label: &str, host: Option<HostKind>) -> PatmatError {
        let mut err = match self {
            SubagentBusyReason::OpenTurn {
                ask_id,
                turn,
                turn_state,
                initiator_type,
                initiator_id,
            } => PatmatError::new(
                ErrorCode::ChildWorking,
                format!(
                    "sub-agent {target_label} already has an open managed turn (turn {turn}, state {}, ask {ask_id}, initiator {initiator_type}:{initiator_id}); wait for it to finish before starting a new turn.",
                    turn_state.as_str()
                ),
            )
            .with_request_id(ask_id.as_str())
            .with_next_step(format!(
                "Inspect or wait for the current turn with `patmat result {ask_id} --wait 60` before sending a follow-up ask."
            )),
            SubagentBusyReason::PendingManagementQueue {
                pending_count,
                head_message_id,
                head_operation_id,
                initiator_id,
                queue_state,
                defer_reason,
            } => {
                let defer_part = match defer_reason {
                    Some(reason) => format!(", defer_reason {}", reason.as_str()),
                    None => String::new(),
                };
                PatmatError::new(
                    ErrorCode::ChildWorking,
                    format!(
                        "sub-agent {target_label} has {pending_count} pending management task(s) queued (head {head_message_id}, state {}{defer_part}, initiator {initiator_id}); wait until queued management work finishes before starting a new turn.",
                        queue_state.as_str()
                    ),
                )
                .with_request_id(head_message_id.as_str())
                .with_operation_id(head_operation_id.as_str())
                .with_next_step(format!(
                    "Wait for queued management task {head_message_id} on {target_label} to complete before starting a new parent turn."
                ))
            }
            SubagentBusyReason::TargetQueuePaused {
                paused_reason,
                paused_item_id,
            } => {
                let item_part = paused_item_id
                    .as_deref()
                    .map(|id| format!(", item {id}"))
                    .unwrap_or_default();
                let mut e = PatmatError::new(
                    ErrorCode::ChildWorking,
                    format!(
                        "sub-agent {target_label} delivery queue is paused ({paused_reason}{item_part}); resolve the uncertain delivery before starting a new turn."
                    ),
                )
                .with_next_step(format!(
                    "Inspect {target_label} and resolve its paused delivery state before starting a new turn."
                ));
                if let Some(id) = paused_item_id.as_deref() {
                    e = e.with_request_id(id);
                }
                e
            }
        }
        .with_stage("admission")
        .with_target(target_label)
        .with_recovery(ErrorRecovery::Waitable)
        .with_retry_safe(true);

        if let Some(h) = host {
            err = err.with_host(h.as_str());
        }
        err.normalized()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::assess_screen_for_host;

    #[test]
    fn queue_and_claim_states_round_trip_and_separate_certainty() {
        for st in [
            QueueItemState::Queued,
            QueueItemState::Sending,
            QueueItemState::Delivered,
            QueueItemState::Failed,
            QueueItemState::DeliveryUnknown,
            QueueItemState::Cancelled,
            QueueItemState::Replaced,
            QueueItemState::EndedTargetGone,
        ] {
            assert_eq!(QueueItemState::parse(st.as_str()), Some(st));
        }
        assert!(QueueItemState::Queued.is_pending());
        assert!(QueueItemState::Sending.is_pending());
        assert!(!QueueItemState::Delivered.is_pending());
        assert_eq!(
            QueueItemState::EndedTargetGone.to_delivery_certainty(),
            DeliveryCertainty::Failed
        );
        assert_eq!(
            QueueItemState::DeliveryUnknown.to_delivery_certainty(),
            DeliveryCertainty::Unknown
        );

        assert!(SendClaimState::Unclaimed.is_definitely_not_sent());
        assert!(SendClaimState::ConfirmedNotSent.is_definitely_not_sent());
        assert!(!SendClaimState::Claimed.is_definitely_not_sent());
        assert!(SendClaimState::Claimed.is_possibly_sent());
        assert!(SendClaimState::UncertainSent.is_possibly_sent());
        assert!(!SendClaimState::Sent.is_possibly_sent());
    }

    #[test]
    fn hc_uses_native_protection_without_requiring_screen_ansi() {
        assert_eq!(
            evaluate_target_input_protection(HostKind::Hc, false, "idle", None),
            InputProtectionDecision::SafeToSend
        );
        assert_eq!(
            evaluate_target_input_protection(HostKind::Hc, false, "done", None),
            InputProtectionDecision::SafeToSend
        );
        assert_eq!(
            evaluate_target_input_protection(HostKind::Hc, false, "working", None),
            InputProtectionDecision::Defer(DeliveryDeferReason::TargetWorking)
        );
        assert_eq!(
            evaluate_target_input_protection(HostKind::Hc, false, "blocked", None),
            InputProtectionDecision::Defer(DeliveryDeferReason::TargetBlocked)
        );
        // Host `"error"` normalizes to `"blocked"`.
        assert_eq!(
            evaluate_target_input_protection(HostKind::Hc, false, "error", None),
            InputProtectionDecision::Defer(DeliveryDeferReason::TargetBlocked)
        );
        assert_eq!(
            evaluate_target_input_protection(HostKind::Hc, false, "unknown", None),
            InputProtectionDecision::Defer(DeliveryDeferReason::InputStateUnknown)
        );
    }

    #[test]
    fn herdr_requires_both_safe_status_and_safe_empty_screen() {
        let empty_placeholder = assess_screen_for_host(
            "────────────────────────────────────────\n\x1b[1m›\x1b[0m \x1b[2mAsk Codex to do anything\x1b[0m\n────────────────────────────────────────\n  ? for shortcuts\n",
            true,
        );
        assert!(empty_placeholder.safe_to_submit());
        assert_eq!(
            evaluate_target_input_protection(
                HostKind::Herdr,
                false,
                "idle",
                Some(empty_placeholder),
            ),
            InputProtectionDecision::SafeToSend
        );
        // Even with an empty screen, working or blocked host status MUST defer.
        assert_eq!(
            evaluate_target_input_protection(
                HostKind::Herdr,
                false,
                "working",
                Some(empty_placeholder),
            ),
            InputProtectionDecision::Defer(DeliveryDeferReason::TargetWorking)
        );
        assert_eq!(
            evaluate_target_input_protection(
                HostKind::Herdr,
                false,
                "blocked",
                Some(empty_placeholder),
            ),
            InputProtectionDecision::Defer(DeliveryDeferReason::TargetBlocked)
        );
        // Missing screen fails closed on herdr.
        assert_eq!(
            evaluate_target_input_protection(HostKind::Herdr, false, "idle", None),
            InputProtectionDecision::Defer(DeliveryDeferReason::InputStateUnknown)
        );
        // Multiline CJK draft -> defer InputNotEmpty.
        let cjk_draft = assess_screen_for_host(
            "────────────────────────────────────────\n› 请先帮我检查支付接口\n  再确认数据库迁移脚本\n────────────────────────────────────────\n  ? for shortcuts\n",
            true,
        );
        assert_eq!(cjk_draft.input_state, InputState::NonEmpty);
        assert_eq!(
            evaluate_target_input_protection(HostKind::Herdr, false, "idle", Some(cjk_draft)),
            InputProtectionDecision::Defer(DeliveryDeferReason::InputNotEmpty)
        );
        // Confirmation dialog -> defer TargetBlocked (never blind Enter).
        let approval = assess_screen_for_host(
            "Would you like to run the following command?\n  $ cargo test\n› 1. Yes, proceed\n  2. No, cancel\nPress Enter to select\n",
            true,
        );
        assert_eq!(approval.prompt_kind, ScreenPromptKind::Approval);
        assert_eq!(
            evaluate_target_input_protection(HostKind::Herdr, false, "idle", Some(approval)),
            InputProtectionDecision::Defer(DeliveryDeferReason::TargetBlocked)
        );
        // Unrecognizable / empty screen -> defer InputStateUnknown.
        let empty_raw = assess_screen_for_host("", true);
        assert_eq!(
            evaluate_target_input_protection(HostKind::Herdr, false, "idle", Some(empty_raw)),
            InputProtectionDecision::Defer(DeliveryDeferReason::InputStateUnknown)
        );
    }

    #[test]
    fn deferrable_and_target_gone_host_codes_classify_accurately() {
        assert_eq!(
            classify_deferrable_host_rejection(HostKind::Hc, Some("busy")),
            Some(DeliveryDeferReason::TargetWorking)
        );
        assert_eq!(
            classify_deferrable_host_rejection(HostKind::Hc, Some("input_not_empty")),
            Some(DeliveryDeferReason::InputNotEmpty)
        );
        assert_eq!(
            classify_deferrable_host_rejection(HostKind::Hc, Some("blocked")),
            Some(DeliveryDeferReason::TargetBlocked)
        );
        assert_eq!(
            classify_deferrable_host_rejection(HostKind::Herdr, Some("agent_blocked")),
            Some(DeliveryDeferReason::TargetBlocked)
        );
        assert_eq!(
            classify_deferrable_host_rejection(HostKind::Herdr, Some("rejected")),
            None
        );
        assert!(is_confirmed_target_gone_code(Some("pane_closed")));
        assert!(is_confirmed_target_gone_code(Some("finished")));
        assert!(is_confirmed_target_gone_code(Some("not_found")));
        assert!(!is_confirmed_target_gone_code(Some("rejected")));
    }

    #[test]
    fn subagent_busy_reason_formats_verifiable_child_working_errors() {
        let open = SubagentBusyReason::OpenTurn {
            ask_id: "parent-0123456789abcdef0123456789abcdef".into(),
            turn: 2,
            turn_state: ManagedTurnState::Active,
            initiator_type: "management".into(),
            initiator_id: "mgr:desktop".into(),
        };
        let err = open.into_error("worker@w1:p2", Some(HostKind::Herdr));
        assert_eq!(err.code, ErrorCode::ChildWorking);
        assert_eq!(err.exit_code, 11);
        assert_eq!(err.recovery, ErrorRecovery::Waitable);
        assert!(err.retry_safe);
        assert!(err.message.contains("turn 2"));
        assert!(err.message.contains("management:mgr:desktop"));

        let queued = SubagentBusyReason::PendingManagementQueue {
            pending_count: 2,
            head_message_id: "mgr-0123456789abcdef0123456789abcdef".into(),
            head_operation_id: "op_0123456789abcdef0123456789abcdef".into(),
            initiator_id: "mgr:desktop".into(),
            queue_state: QueueItemState::Queued,
            defer_reason: Some(DeliveryDeferReason::TurnActive),
        };
        let qerr = queued.into_error("worker@w1:p2", Some(HostKind::Herdr));
        assert_eq!(qerr.code, ErrorCode::ChildWorking);
        assert_eq!(qerr.exit_code, 11);
        assert!(qerr.message.contains("2 pending management task(s)"));
        assert!(qerr.message.contains("mgr-0123456789abcdef0123456789abcdef"));
        assert!(qerr.message.contains("mgr:desktop"));
        assert_eq!(
            qerr.request_id(),
            Some("mgr-0123456789abcdef0123456789abcdef")
        );
    }
}
