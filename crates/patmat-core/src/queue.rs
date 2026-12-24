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

use crate::envelope::{
    PeerBatchItem, inject_single_envelope_wait_metadata, render_peer_batch_envelope,
};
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
        matches!(
            self,
            SendClaimState::Claimed | SendClaimState::UncertainSent
        )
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
    /// Old queued work is paused by `queue-resume-gate.json` after uninstall/reinstall pending
    /// explicit user confirmation (`patmat daemon resume-queue --confirm`, #46; ADR 0009).
    QueueResumeGatePaused,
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
            DeliveryDeferReason::QueueResumeGatePaused => "queue_resume_gate_paused",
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
            "queue_resume_gate_paused" => Some(DeliveryDeferReason::QueueResumeGatePaused),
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
            DeliveryDeferReason::QueueAhead => {
                "waiting behind earlier queued items for this target"
            }
            DeliveryDeferReason::TurnActive => {
                "sub-agent has an active managed turn; queued behind it"
            }
            DeliveryDeferReason::RecoveredUnsent => {
                "recovered confirmed-not-sent after restart; awaiting safe idle"
            }
            DeliveryDeferReason::HostBusy => "host temporarily busy; retrying when idle",
            DeliveryDeferReason::QueueResumeGatePaused => {
                "old queued work paused after uninstall/reinstall; awaiting explicit user confirmation"
            }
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
    /// Sub-agent has a pending (`queued` or `sending`) parent ask waiting in `delivery_queue`.
    PendingParentQueue {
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
            SubagentBusyReason::PendingParentQueue {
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
                        "sub-agent {target_label} already has a pending parent ask queued ({head_message_id}, state {}{defer_part}, initiator {initiator_id}); wait for or replace it before starting another turn.",
                        queue_state.as_str()
                    ),
                )
                .with_request_id(head_message_id.as_str())
                .with_operation_id(head_operation_id.as_str())
                .with_next_step(format!(
                    "Wait for {head_message_id} on {target_label} (`patmat result {head_message_id}`) or replace/cancel it while still queued."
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

/// True iff a queue item participates in the ordinary single-pending-slot rule between one sender
/// agent instance and one target instance across `ask` and `tell` (Issue #40 AC1; ADR 0008).
///
/// Management instructions (`origin_class == Management`) and system / reply notifications
/// (`origin_class == System` or `message_kind == ReplyNotification`) NEVER occupy or collide
/// with this ordinary pending slot.
pub fn is_ordinary_shared_slot_item(
    from_type: &str,
    origin_class: QueueOriginClass,
    message_kind: QueueMessageKind,
) -> bool {
    from_type == "agent"
        && matches!(
            origin_class,
            QueueOriginClass::Peer | QueueOriginClass::Parent
        )
        && matches!(message_kind, QueueMessageKind::Ask | QueueMessageKind::Tell)
}

/// Format a generation-bound desktop management `auth_scope` tying queued items to one exact
/// `(client_id, paired_at)` pairing authorization (Issue #40 AC3/AC4; ADR 0005 Q14).
pub fn format_management_client_auth_scope(client_id: &str, paired_at: i64) -> String {
    format!("management_client:{client_id}:{paired_at}")
}

/// Parse a desktop management `auth_scope`, supporting both generation-bound
/// `management_client:<client_id>:<paired_at>` and legacy `management_client:<client_id>`.
pub fn parse_management_client_auth_scope(auth_scope: &str) -> Option<(&str, Option<i64>)> {
    let rest = auth_scope.strip_prefix("management_client:")?;
    if rest.is_empty() {
        return None;
    }
    if let Some((cid, gen_raw)) = rest.rsplit_once(':') {
        if !cid.is_empty() {
            if let Ok(paired_at) = gen_raw.parse::<i64>() {
                return Some((cid, Some(paired_at)));
            }
        }
    }
    Some((rest, None))
}

/// True iff `auth_scope` belongs to the desktop management pairing for `client_id`.
pub fn auth_scope_belongs_to_management_client(auth_scope: &str, client_id: &str) -> bool {
    parse_management_client_auth_scope(auth_scope).is_some_and(|(cid, _)| cid == client_id)
}

/// Context for classifying why an existing item can no longer be cancelled or replaced
/// (Issue #40 AC2; ADR 0008).
#[derive(Clone, Debug)]
pub struct CancelRejectionContext<'a> {
    pub message_id: &'a str,
    pub operation_id: &'a str,
    pub target_host: HostKind,
    pub target_address: &'a str,
    pub state: QueueItemState,
    pub claim_state: SendClaimState,
    pub has_reply: bool,
    pub turn_state: Option<ManagedTurnState>,
    pub is_management_caller: bool,
    pub is_parent_target: bool,
    pub is_replace_attempt: bool,
    pub replaced_by: Option<&'a str>,
    pub cancel_reason: Option<&'a str>,
}

/// Build the canonical, truthful [`PatmatError`] when cancel or replace is refused because an
/// item is no longer `queued` (Issue #40 AC2).
///
/// Guarantees:
/// - Once delivery started (`sending`), outcome is unknown (`delivery_unknown`), or the task is
///   running (`delivered` without completion), NEVER claims the item was cancelled/replaced,
///   ALWAYS sets `retry_safe = false` and accurate `delivery`, and guides the caller to interrupt
///   when running.
pub fn classify_non_cancellable_state(ctx: &CancelRejectionContext<'_>) -> PatmatError {
    let action = if ctx.is_replace_attempt {
        "replace"
    } else {
        "cancel"
    };
    let action_past = if ctx.is_replace_attempt {
        "replaced"
    } else {
        "cancelled"
    };

    let (message, delivery, recovery, next_step) = match ctx.state {
        QueueItemState::Sending => {
            let guide = if ctx.is_management_caller {
                format!(
                    "Delivery of {} to {} has already started (state: sending); check status with `patmat manage result {}` and interrupt the target (`interrupt_agent`) if it is running.",
                    ctx.message_id, ctx.target_address, ctx.message_id
                )
            } else if ctx.is_parent_target {
                format!(
                    "Delivery of {} to {} has already started (state: sending); check status with `patmat result {}` and use `patmat stop` if it begins running.",
                    ctx.message_id, ctx.target_address, ctx.message_id
                )
            } else {
                format!(
                    "Delivery of {} to {} has already started (state: sending); check status with `patmat result {}` instead of resending.",
                    ctx.message_id, ctx.target_address, ctx.message_id
                )
            };
            (
                format!(
                    "Cannot {action} {}: delivery to {} has already started (not {action_past}).",
                    ctx.message_id, ctx.target_address
                ),
                DeliveryCertainty::Sending,
                ErrorRecovery::NeedsUser,
                guide,
            )
        }
        QueueItemState::DeliveryUnknown => {
            let guide = if ctx.is_management_caller {
                format!(
                    "Delivery outcome for {} on {} is unknown and the target queue is paused; inspect the target and resolve via `resolve_delivery` before acting.",
                    ctx.message_id, ctx.target_address
                )
            } else {
                format!(
                    "Delivery outcome for {} on {} is unknown and the target queue is paused; inspect with `patmat result {}` and ask a management entry to resolve it.",
                    ctx.message_id, ctx.target_address, ctx.message_id
                )
            };
            (
                format!(
                    "Cannot {action} {}: delivery outcome on {} is unknown (not {action_past}).",
                    ctx.message_id, ctx.target_address
                ),
                DeliveryCertainty::Unknown,
                ErrorRecovery::NeedsUser,
                guide,
            )
        }
        QueueItemState::Delivered => {
            let finished = ctx.has_reply || ctx.turn_state == Some(ManagedTurnState::Closed);
            if finished {
                (
                    format!(
                        "Cannot {action} {}: task on {} was already delivered and completed (not {action_past}).",
                        ctx.message_id, ctx.target_address
                    ),
                    DeliveryCertainty::Delivered,
                    ErrorRecovery::Terminal,
                    format!(
                        "Inspect the completed record with `{}`.",
                        if ctx.is_management_caller {
                            format!("patmat manage result {}", ctx.message_id)
                        } else {
                            format!("patmat result {}", ctx.message_id)
                        }
                    ),
                )
            } else {
                let interrupt_guide = if ctx.is_management_caller {
                    format!(
                        "Task {} on {} is already delivered and running; cannot {action} after delivery. Interrupt the active turn with `interrupt_agent` (or inspect with `patmat manage result {}`).",
                        ctx.message_id, ctx.target_address, ctx.message_id
                    )
                } else if ctx.is_parent_target {
                    format!(
                        "Task {} on {} is already delivered and running; cannot {action} after delivery. Interrupt the sub-agent turn with `patmat stop` (or inspect with `patmat result {}`).",
                        ctx.message_id, ctx.target_address, ctx.message_id
                    )
                } else {
                    format!(
                        "Task {} on {} is already delivered and running; cannot {action} after delivery. Wait for the reply (`patmat result {}`) or interrupt the target via management (`interrupt_agent`).",
                        ctx.message_id, ctx.target_address, ctx.message_id
                    )
                };
                (
                    format!(
                        "Cannot {action} {}: task on {} was already delivered and is running (not {action_past}); interrupt the running turn instead.",
                        ctx.message_id, ctx.target_address
                    ),
                    DeliveryCertainty::Delivered,
                    ErrorRecovery::NeedsUser,
                    interrupt_guide,
                )
            }
        }
        QueueItemState::Cancelled => {
            let reason_part = match ctx.cancel_reason {
                Some("credential_revoked") => " (pairing revoked)",
                Some(r) if !r.is_empty() => r,
                _ => "",
            };
            let suffix = if reason_part.starts_with(' ') || reason_part.is_empty() {
                reason_part.to_string()
            } else {
                format!(" ({reason_part})")
            };
            (
                format!(
                    "Cannot {action} {}: task was already cancelled before delivery{suffix}.",
                    ctx.message_id
                ),
                DeliveryCertainty::Failed,
                ErrorRecovery::Terminal,
                format!(
                    "Original task {} is confirmed not delivered (cancelled).",
                    ctx.message_id
                ),
            )
        }
        QueueItemState::Replaced => {
            let rep_part = ctx
                .replaced_by
                .map(|id| format!(" by {id}"))
                .unwrap_or_default();
            let next = match ctx.replaced_by {
                Some(id) => format!(
                    "Task {} was already replaced by {id}; operate on {id} instead.",
                    ctx.message_id
                ),
                None => format!(
                    "Task {} was already replaced before delivery.",
                    ctx.message_id
                ),
            };
            (
                format!(
                    "Cannot {action} {}: task was already replaced{rep_part} before delivery.",
                    ctx.message_id
                ),
                DeliveryCertainty::Failed,
                ErrorRecovery::Terminal,
                next,
            )
        }
        QueueItemState::Failed | QueueItemState::EndedTargetGone => (
            format!(
                "Cannot {action} {}: task already ended ({}) before delivery.",
                ctx.message_id,
                ctx.state.as_str()
            ),
            DeliveryCertainty::Failed,
            ErrorRecovery::Terminal,
            format!(
                "Task {} already terminated ({}); inspect with `patmat result {}`.",
                ctx.message_id,
                ctx.state.as_str(),
                ctx.message_id
            ),
        ),
        QueueItemState::Queued => (
            format!(
                "Cannot {action} {}: unexpected queued state.",
                ctx.message_id
            ),
            DeliveryCertainty::Queued,
            ErrorRecovery::NeedsUser,
            "Retry the operation.".to_string(),
        ),
    };

    let _ = ctx.claim_state;
    PatmatError::new(ErrorCode::CannotCancel, message)
        .with_stage("queue")
        .with_host(ctx.target_host.as_str())
        .with_target(ctx.target_address)
        .with_request_id(ctx.message_id)
        .with_operation_id(ctx.operation_id)
        .with_delivery(delivery)
        .with_recovery(recovery)
        .with_retry_safe(false)
        .with_next_step(next_step)
        .normalized()
}

/// True when a queued item is eligible to merge with adjacent compatible ordinary peer messages
/// into a single safe host input (Phase 3 Issue #41; ADR 0008).
///
/// Management instructions, parent-to-subagent turns, system notifications, sub-agent targets,
/// and items carrying a pending `first_prompt_prefix` NEVER merge.
pub fn is_peer_batch_merge_eligible(
    origin_class: QueueOriginClass,
    message_kind: QueueMessageKind,
    target_is_subagent: bool,
    has_first_prompt_prefix: bool,
) -> bool {
    !target_is_subagent
        && !has_first_prompt_prefix
        && origin_class == QueueOriginClass::Peer
        && matches!(message_kind, QueueMessageKind::Ask | QueueMessageKind::Tell)
}

/// Active pending queue row view passed to [`plan_compatible_delivery_batch`] at send-claim time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchSelectionCandidate<'a> {
    pub message_id: &'a str,
    pub origin_class: QueueOriginClass,
    pub message_kind: QueueMessageKind,
    pub state: QueueItemState,
    pub created_at: i64,
    pub input_marker: &'a str,
    pub rendered_envelope: &'a str,
}

/// Deterministic batch plan produced at send-claim time from the exact active FIFO prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedDeliveryBatch {
    /// Exact number of leading active items claimed together (`>= 1`).
    pub member_count: usize,
    /// Host delivery marker (`item.input_marker` for single, `[pat&mat batch ...]` for merged).
    pub marker: String,
    /// Final host envelope text (single envelope when `member_count == 1`, merged peer batch when `>= 2`).
    pub rendered_text: String,
    /// True when 2+ adjacent compatible peer items were merged into one safe host input.
    pub merged: bool,
}

/// Select the exact leading compatible FIFO prefix to claim at send-claim time (Phase 3 #41).
///
/// Guarantees:
/// - Never claims when `active_pending` is empty or the head is not `Queued`.
/// - Always takes at least the head item (`member_count >= 1`).
/// - Only merges contiguous `Queued` ordinary peer (`origin_class == Peer`, `Ask | Tell`) items
///   on non-subagent targets without a pending `first_prompt_prefix`.
/// - NEVER crosses a `Management`, `Parent`, or `System` instruction, preserving strict FIFO
///   order before and after management instructions.
/// - Stops cleanly before exceeding `MAX_RENDERED_MESSAGE_BYTES` without skipping over items.
pub fn plan_compatible_delivery_batch(
    active_pending: &[BatchSelectionCandidate<'_>],
    target_is_subagent: bool,
    has_first_prompt_prefix: bool,
    claim_now_ms: i64,
) -> Result<Option<PlannedDeliveryBatch>, PatmatError> {
    let Some(head) = active_pending.first() else {
        return Ok(None);
    };
    if head.state != QueueItemState::Queued {
        return Ok(None);
    }

    let head_wait_ms = claim_now_ms.saturating_sub(head.created_at).max(0);
    if !is_peer_batch_merge_eligible(
        head.origin_class,
        head.message_kind,
        target_is_subagent,
        has_first_prompt_prefix,
    ) {
        return Ok(Some(PlannedDeliveryBatch {
            member_count: 1,
            marker: head.input_marker.to_string(),
            rendered_text: inject_single_envelope_wait_metadata(
                head.rendered_envelope,
                head_wait_ms,
                head.created_at,
            ),
            merged: false,
        }));
    }

    let mut selected: Vec<PeerBatchItem<'_>> = vec![PeerBatchItem {
        message_id: head.message_id,
        kind: head.message_kind,
        wait_ms: head_wait_ms,
        created_at_ms: head.created_at,
        rendered_envelope: head.rendered_envelope,
    }];
    let mut best_merged: Option<(String, String)> = None;

    for cand in &active_pending[1..] {
        if cand.state != QueueItemState::Queued {
            break;
        }
        if !is_peer_batch_merge_eligible(
            cand.origin_class,
            cand.message_kind,
            target_is_subagent,
            has_first_prompt_prefix,
        ) {
            break;
        }
        selected.push(PeerBatchItem {
            message_id: cand.message_id,
            kind: cand.message_kind,
            wait_ms: claim_now_ms.saturating_sub(cand.created_at).max(0),
            created_at_ms: cand.created_at,
            rendered_envelope: cand.rendered_envelope,
        });
        match render_peer_batch_envelope(&selected) {
            Ok(rendered) => {
                best_merged = Some((rendered.marker, rendered.text));
            }
            Err(_) => {
                // Exceeded `MAX_RENDERED_MESSAGE_BYTES` or failed defensive envelope check;
                // stop strictly here to preserve FIFO order without dropping or skipping items.
                selected.pop();
                break;
            }
        }
    }

    if let Some((marker, rendered_text)) = best_merged {
        Ok(Some(PlannedDeliveryBatch {
            member_count: selected.len(),
            marker,
            rendered_text,
            merged: true,
        }))
    } else {
        Ok(Some(PlannedDeliveryBatch {
            member_count: 1,
            marker: head.input_marker.to_string(),
            rendered_text: inject_single_envelope_wait_metadata(
                head.rendered_envelope,
                head_wait_ms,
                head.created_at,
            ),
            merged: false,
        }))
    }
}

/// Human resolution action accepted by `resolve_delivery` (Phase 3 Issue #42; ADR 0008).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolveDeliveryAction {
    /// Confirm original target received the message; keep tracking original task & unpause queue.
    ConfirmReceived,
    /// Abandon this unknown delivery item and continue delivering subsequent queued items.
    Abandon,
    /// After verifying non-receipt AND explicit user confirmation, enqueue a linked NEW message ID
    /// ahead of dependent subsequent queued items while preserving the original unknown record.
    Redispatch,
}

impl ResolveDeliveryAction {
    pub fn as_str(self) -> &'static str {
        match self {
            ResolveDeliveryAction::ConfirmReceived => "confirm_received",
            ResolveDeliveryAction::Abandon => "abandon",
            ResolveDeliveryAction::Redispatch => "redispatch",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "confirm_received" | "confirm-received" => Some(ResolveDeliveryAction::ConfirmReceived),
            "abandon" => Some(ResolveDeliveryAction::Abandon),
            "redispatch" | "re-dispatch" => Some(ResolveDeliveryAction::Redispatch),
            _ => None,
        }
    }
}

impl std::fmt::Display for ResolveDeliveryAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Verdict produced by automatic verification of a `delivery_unknown` item by
/// `(original_instance, input_marker, turn)` before waiting on human decision (Issue #42; ADR 0008).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoVerificationVerdict {
    /// Not yet automatically checked.
    Pending,
    /// Proven received by the original target instance via reply, Codex transcript, or verified
    /// `(original_instance, submitted input_marker, turn/seq progress)`.
    ConfirmedReceived,
    /// Original target is reachable and live, but receipt could not be proven; wait for human decision.
    Inconclusive,
    /// Original target host/session is currently unreachable (transient; NEVER marks exited).
    TargetUnreachable,
    /// Original target instance exited or was replaced; never redirect to a same-name replacement.
    TargetGone,
}

impl AutoVerificationVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            AutoVerificationVerdict::Pending => "pending",
            AutoVerificationVerdict::ConfirmedReceived => "confirmed_received",
            AutoVerificationVerdict::Inconclusive => "inconclusive",
            AutoVerificationVerdict::TargetUnreachable => "target_unreachable",
            AutoVerificationVerdict::TargetGone => "target_gone",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(AutoVerificationVerdict::Pending),
            "confirmed_received" => Some(AutoVerificationVerdict::ConfirmedReceived),
            "inconclusive" => Some(AutoVerificationVerdict::Inconclusive),
            "target_unreachable" => Some(AutoVerificationVerdict::TargetUnreachable),
            "target_gone" => Some(AutoVerificationVerdict::TargetGone),
            _ => None,
        }
    }
}

impl std::fmt::Display for AutoVerificationVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resolution lifecycle of a `delivery_unknown` item, stored strictly separately from original
/// delivery evidence (`deliveries.state` stays `'unknown'` and `receipt` stays `false`, ADR 0008).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionState {
    /// Awaiting automatic confirmation or human management decision; target queue remains paused.
    Pending,
    /// Automatically confirmed received by original instance (reply, Codex transcript, or live check).
    AutoConfirmedReceived,
    /// Human management confirmed original target received it; tracking original task, never forged as host receipt.
    HumanConfirmReceived,
    /// Human management abandoned this item and resumed subsequent queued items.
    HumanAbandoned,
    /// Human management verified non-receipt, explicitly confirmed, and enqueued a linked new ID.
    HumanRedispatched,
}

impl ResolutionState {
    pub fn as_str(self) -> &'static str {
        match self {
            ResolutionState::Pending => "pending",
            ResolutionState::AutoConfirmedReceived => "auto_confirmed_received",
            ResolutionState::HumanConfirmReceived => "human_confirm_received",
            ResolutionState::HumanAbandoned => "human_abandoned",
            ResolutionState::HumanRedispatched => "human_redispatched",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(ResolutionState::Pending),
            "auto_confirmed_received" => Some(ResolutionState::AutoConfirmedReceived),
            "human_confirm_received" => Some(ResolutionState::HumanConfirmReceived),
            "human_abandoned" => Some(ResolutionState::HumanAbandoned),
            "human_redispatched" => Some(ResolutionState::HumanRedispatched),
            _ => None,
        }
    }

    pub fn is_resolved(self) -> bool {
        !matches!(self, ResolutionState::Pending)
    }

    /// True when the original task remains the active tracked work item (confirmed received).
    pub fn tracks_original(self) -> bool {
        matches!(
            self,
            ResolutionState::AutoConfirmedReceived | ResolutionState::HumanConfirmReceived
        )
    }
}

impl std::fmt::Display for ResolutionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Provenance of how a `delivery_unknown` item was resolved (always distinct from host receipt).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionSource {
    AutoVerified,
    LateEvidence,
    HumanManagement,
}

impl ResolutionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ResolutionSource::AutoVerified => "auto_verified",
            ResolutionSource::LateEvidence => "late_evidence",
            ResolutionSource::HumanManagement => "human_management",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "auto_verified" => Some(ResolutionSource::AutoVerified),
            "late_evidence" => Some(ResolutionSource::LateEvidence),
            "human_management" => Some(ResolutionSource::HumanManagement),
            _ => None,
        }
    }
}

impl std::fmt::Display for ResolutionSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pure observational inputs for automatic verification of a `delivery_unknown` item (Issue #42).
/// Contains ONLY scalar/boolean structural facts (zero screen text).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoVerificationInput {
    pub reply_committed: bool,
    pub auto_result_committed: bool,
    pub codex_transcript_matched: bool,
    pub codex_transcript_in_progress: bool,
    pub codex_turn_id: Option<String>,
    pub host_unreachable: bool,
    pub target_confirmed_gone: bool,
    pub original_instance_verified: bool,
    pub marker_on_screen: bool,
    pub marker_submitted: bool,
    pub marker_only_in_draft: bool,
    pub turn_or_seq_advanced: bool,
    pub observed_status: Option<String>,
    pub seq_before: Option<i64>,
    pub seq_after: Option<i64>,
    pub turn_before: Option<i64>,
    pub turn_after: Option<i64>,
}

/// Structured, zero-text automatic verification report stored in `delivery_resolutions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoVerificationReport {
    pub verdict: AutoVerificationVerdict,
    pub basis: String,
    pub original_instance_verified: bool,
    pub input_marker_matched: bool,
    pub input_submitted: bool,
    pub marker_only_in_draft: bool,
    pub turn_or_seq_advanced: bool,
    pub codex_session_matched: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_turn_id: Option<String>,
    pub reply_committed: bool,
    pub auto_result_committed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq_before: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq_after: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_before: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_after: Option<i64>,
}

/// Pure deterministic evaluation of automatic `delivery_unknown` verification (Phase 3 #42; ADR 0008).
///
/// Requires strong proof tied to the original instance, input marker, and turn/evidence before
/// returning `ConfirmedReceived`:
/// 1. Committed explicit `reply` or committed Codex `auto_result` -> `ConfirmedReceived`.
/// 2. Live Codex rollout transcript match (`Matched` or `InProgress`) for the verified session +
///    exact `input_marker` + baseline offset -> `ConfirmedReceived`.
/// 3. Host unreachable -> `TargetUnreachable` (transient; NEVER marks target exited).
/// 4. Confirmed exited or replaced instance -> `TargetGone` (NEVER redirects to same-name replacement).
/// 5. Verified original live instance AND exact `input_marker` submitted in conversation history
///    (NOT merely sitting unsent in the draft box) AND turn/seq progressed -> `ConfirmedReceived`.
/// 6. Anything weaker (seq/turn advance without marker, marker only in draft, marker without turn
///    progress, or unverified instance) fails closed as `Inconclusive`.
pub fn evaluate_auto_verification(input: &AutoVerificationInput) -> AutoVerificationReport {
    let codex_matched = input.codex_transcript_matched || input.codex_transcript_in_progress;
    let (verdict, basis) = if input.reply_committed {
        (
            AutoVerificationVerdict::ConfirmedReceived,
            "reply_committed",
        )
    } else if input.auto_result_committed {
        (
            AutoVerificationVerdict::ConfirmedReceived,
            "auto_result_committed",
        )
    } else if input.codex_transcript_matched {
        (
            AutoVerificationVerdict::ConfirmedReceived,
            "codex_transcript_matched",
        )
    } else if input.codex_transcript_in_progress {
        (
            AutoVerificationVerdict::ConfirmedReceived,
            "codex_transcript_in_progress",
        )
    } else if input.host_unreachable {
        (
            AutoVerificationVerdict::TargetUnreachable,
            "target_unreachable",
        )
    } else if input.target_confirmed_gone {
        (AutoVerificationVerdict::TargetGone, "target_confirmed_gone")
    } else if input.original_instance_verified
        && input.marker_submitted
        && !input.marker_only_in_draft
        && input.turn_or_seq_advanced
    {
        (
            AutoVerificationVerdict::ConfirmedReceived,
            "instance_marker_turn_verified",
        )
    } else if input.marker_only_in_draft {
        (
            AutoVerificationVerdict::Inconclusive,
            "marker_only_in_draft",
        )
    } else if !input.original_instance_verified {
        (
            AutoVerificationVerdict::Inconclusive,
            "original_instance_unverified",
        )
    } else if input.marker_submitted && !input.turn_or_seq_advanced {
        (
            AutoVerificationVerdict::Inconclusive,
            "marker_without_turn_progress",
        )
    } else if !input.marker_submitted && input.turn_or_seq_advanced {
        (
            AutoVerificationVerdict::Inconclusive,
            "turn_advanced_without_marker",
        )
    } else {
        (AutoVerificationVerdict::Inconclusive, "no_receipt_evidence")
    };

    AutoVerificationReport {
        verdict,
        basis: basis.to_string(),
        original_instance_verified: input.original_instance_verified
            || input.reply_committed
            || input.auto_result_committed
            || codex_matched,
        input_marker_matched: input.marker_on_screen || codex_matched,
        input_submitted: input.marker_submitted
            || codex_matched
            || input.reply_committed
            || input.auto_result_committed,
        marker_only_in_draft: input.marker_only_in_draft,
        turn_or_seq_advanced: input.turn_or_seq_advanced || codex_matched,
        codex_session_matched: codex_matched,
        codex_turn_id: input.codex_turn_id.clone(),
        reply_committed: input.reply_committed,
        auto_result_committed: input.auto_result_committed,
        observed_status: input.observed_status.clone(),
        seq_before: input.seq_before,
        seq_after: input.seq_after,
        turn_before: input.turn_before,
        turn_after: input.turn_after,
    }
}

/// Validate a human `resolve_delivery` request against the latest automatic verification report
/// (Phase 3 Issue #42; ADR 0008).
pub fn validate_human_resolve_decision(
    action: ResolveDeliveryAction,
    confirm_not_received: bool,
    user_confirmed: bool,
    auto_report: &AutoVerificationReport,
    message_id: &str,
    target_address: &str,
    target_host: HostKind,
) -> Result<(), PatmatError> {
    if auto_report.verdict == AutoVerificationVerdict::ConfirmedReceived {
        return match action {
            ResolveDeliveryAction::ConfirmReceived => Ok(()),
            ResolveDeliveryAction::Redispatch => Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "Automatic verification already confirmed original target {target_address} received {message_id} ({}); redispatch refused to prevent duplicate delivery.",
                    auto_report.basis
                ),
            )
            .with_stage("resolve")
            .with_host(target_host.as_str())
            .with_target(target_address)
            .with_request_id(message_id)
            .with_delivery(DeliveryCertainty::Unknown)
            .with_recovery(ErrorRecovery::Terminal)
            .with_retry_safe(false)
            .normalized()),
            ResolveDeliveryAction::Abandon => Err(PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "Automatic verification already confirmed original target {target_address} received {message_id} ({}); cannot abandon a confirmed received delivery.",
                    auto_report.basis
                ),
            )
            .with_stage("resolve")
            .with_host(target_host.as_str())
            .with_target(target_address)
            .with_request_id(message_id)
            .with_delivery(DeliveryCertainty::Unknown)
            .with_recovery(ErrorRecovery::Terminal)
            .with_retry_safe(false)
            .normalized()),
        };
    }

    if action == ResolveDeliveryAction::Redispatch {
        if !confirm_not_received || !user_confirmed {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "Redispatching unknown delivery {message_id} requires BOTH verifying the target did not receive it (confirm_not_received=true) AND explicit user confirmation (user_confirmed=true)."
                ),
            )
            .with_stage("input")
            .with_host(target_host.as_str())
            .with_target(target_address)
            .with_request_id(message_id)
            .with_delivery(DeliveryCertainty::Unknown)
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false)
            .with_next_step(format!(
                "Inspect {target_address} first; only after verifying non-receipt and getting explicit user confirmation pass --confirm-not-received --confirm-redispatch (or choose confirm_received / abandon)."
            ))
            .normalized());
        }
        if auto_report.verdict == AutoVerificationVerdict::TargetGone {
            return Err(PatmatError::new(
                ErrorCode::TargetGone,
                format!(
                    "Original target instance for {message_id} ({target_address}) has exited or was replaced; refusing to redispatch to any same-name replacement."
                ),
            )
            .with_stage("resolve")
            .with_host(target_host.as_str())
            .with_target(target_address)
            .with_request_id(message_id)
            .with_delivery(DeliveryCertainty::Unknown)
            .with_recovery(ErrorRecovery::Terminal)
            .with_retry_safe(false)
            .with_next_step(format!(
                "Run `patmat manage resolve-delivery {message_id} --action abandon` to close the unknown delivery, or submit a brand-new task to the new instance."
            ))
            .normalized());
        }
        if auto_report.verdict == AutoVerificationVerdict::TargetUnreachable {
            return Err(PatmatError::new(
                ErrorCode::HostUnavailable,
                format!(
                    "Original target {target_address} for {message_id} is currently unreachable; non-receipt cannot be verified while unreachable, so redispatch is refused."
                ),
            )
            .with_stage("resolve")
            .with_host(target_host.as_str())
            .with_target(target_address)
            .with_request_id(message_id)
            .with_delivery(DeliveryCertainty::Unknown)
            .with_recovery(ErrorRecovery::Waitable)
            .with_retry_safe(false)
            .with_next_step("Wait for the target host/session to become reachable again, or abandon the unknown delivery.")
            .normalized());
        }
        if auto_report.marker_only_in_draft {
            return Err(PatmatError::new(
                ErrorCode::InputNotEmpty,
                format!(
                    "Original message marker for {message_id} is still present in {target_address}'s unsent input draft; clear or inspect the target before redispatching to avoid duplicate submission."
                ),
            )
            .with_stage("resolve")
            .with_host(target_host.as_str())
            .with_target(target_address)
            .with_request_id(message_id)
            .with_delivery(DeliveryCertainty::Unknown)
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false)
            .normalized());
        }
    }

    Ok(())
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
        assert!(
            qerr.message
                .contains("mgr-0123456789abcdef0123456789abcdef")
        );
        assert!(qerr.message.contains("mgr:desktop"));
        assert_eq!(
            qerr.request_id(),
            Some("mgr-0123456789abcdef0123456789abcdef")
        );
    }

    #[test]
    fn ordinary_slot_and_management_auth_scope_helpers_enforce_boundaries() {
        assert!(is_ordinary_shared_slot_item(
            "agent",
            QueueOriginClass::Peer,
            QueueMessageKind::Ask
        ));
        assert!(is_ordinary_shared_slot_item(
            "agent",
            QueueOriginClass::Peer,
            QueueMessageKind::Tell
        ));
        assert!(is_ordinary_shared_slot_item(
            "agent",
            QueueOriginClass::Parent,
            QueueMessageKind::Ask
        ));
        assert!(!is_ordinary_shared_slot_item(
            "management",
            QueueOriginClass::Management,
            QueueMessageKind::Ask
        ));
        assert!(!is_ordinary_shared_slot_item(
            "system",
            QueueOriginClass::System,
            QueueMessageKind::ReplyNotification
        ));

        let scope = format_management_client_auth_scope("claude-desktop", 1_700_000_000_000);
        assert_eq!(scope, "management_client:claude-desktop:1700000000000");
        assert_eq!(
            parse_management_client_auth_scope(&scope),
            Some(("claude-desktop", Some(1_700_000_000_000)))
        );
        assert_eq!(
            parse_management_client_auth_scope("management_client:codex-desktop"),
            Some(("codex-desktop", None))
        );
        assert!(auth_scope_belongs_to_management_client(
            &scope,
            "claude-desktop"
        ));
        assert!(!auth_scope_belongs_to_management_client(
            &scope,
            "codex-desktop"
        ));
        assert!(!auth_scope_belongs_to_management_client(
            "management_cli:mgr:cli:501",
            "claude-desktop"
        ));
    }

    #[test]
    fn non_cancellable_states_never_claim_cancelled_and_guide_interrupt_when_running() {
        let base = CancelRejectionContext {
            message_id: "web-0123456789abcdef0123456789abcdef",
            operation_id: "op_0123456789abcdef0123456789abcdef",
            target_host: HostKind::Herdr,
            target_address: "db@w1:p2",
            state: QueueItemState::Sending,
            claim_state: SendClaimState::Claimed,
            has_reply: false,
            turn_state: None,
            is_management_caller: true,
            is_parent_target: false,
            is_replace_attempt: false,
            replaced_by: None,
            cancel_reason: None,
        };
        let e_send = classify_non_cancellable_state(&base);
        assert_eq!(e_send.code, ErrorCode::CannotCancel);
        assert_eq!(e_send.delivery, Some(DeliveryCertainty::Sending));
        assert!(!e_send.retry_safe);
        assert!(e_send.message.contains("already started"));

        let e_unk = classify_non_cancellable_state(&CancelRejectionContext {
            state: QueueItemState::DeliveryUnknown,
            claim_state: SendClaimState::UncertainSent,
            ..base.clone()
        });
        assert_eq!(e_unk.delivery, Some(DeliveryCertainty::Unknown));
        assert!(!e_unk.retry_safe);
        assert!(
            e_unk
                .next_step
                .as_deref()
                .unwrap()
                .contains("resolve_delivery")
        );

        let e_run = classify_non_cancellable_state(&CancelRejectionContext {
            state: QueueItemState::Delivered,
            claim_state: SendClaimState::Sent,
            ..base.clone()
        });
        assert_eq!(e_run.delivery, Some(DeliveryCertainty::Delivered));
        assert!(e_run.message.contains("interrupt"));
        assert!(
            e_run
                .next_step
                .as_deref()
                .unwrap()
                .contains("interrupt_agent")
        );

        let e_parent_run = classify_non_cancellable_state(&CancelRejectionContext {
            state: QueueItemState::Delivered,
            claim_state: SendClaimState::Sent,
            is_management_caller: false,
            is_parent_target: true,
            ..base
        });
        assert!(
            e_parent_run
                .next_step
                .as_deref()
                .unwrap()
                .contains("patmat stop")
        );
    }

    #[test]
    fn batch_planner_merges_adjacent_peers_never_crosses_management_and_respects_byte_budget() {
        use crate::envelope::{
            MAX_BODY_BYTES, SubjectSource, render_ask_envelope, render_management_ask_envelope,
            render_tell_envelope,
        };

        let p1_env = render_ask_envelope(
            "web-11111111111111111111111111111111",
            "web",
            "claude · ~/web · w1:p1",
            "web@w1:p1",
            "Q1",
            SubjectSource::Explicit,
            "peer ask 1",
        )
        .unwrap();
        let p2_env = render_tell_envelope(
            "api-22222222222222222222222222222222",
            "api",
            "codex · ~/api · w1:p3",
            "peer tell 2",
        )
        .unwrap();
        let m1_env = render_management_ask_envelope(
            "mgr-33333333333333333333333333333333",
            "mgr:cli:501#c_11111111111111111111111111111111",
            "M1",
            SubjectSource::Explicit,
            "management task 1",
        )
        .unwrap();
        let p3_env = render_ask_envelope(
            "web-44444444444444444444444444444444",
            "web",
            "claude · ~/web · w1:p1",
            "web@w1:p1",
            "Q3",
            SubjectSource::Explicit,
            "peer ask 3",
        )
        .unwrap();
        let p4_env = render_tell_envelope(
            "api-55555555555555555555555555555555",
            "api",
            "codex · ~/api · w1:p3",
            "peer tell 4",
        )
        .unwrap();

        let items = [
            BatchSelectionCandidate {
                message_id: "web-11111111111111111111111111111111",
                origin_class: QueueOriginClass::Peer,
                message_kind: QueueMessageKind::Ask,
                state: QueueItemState::Queued,
                created_at: 10_000,
                input_marker: &p1_env.marker,
                rendered_envelope: &p1_env.text,
            },
            BatchSelectionCandidate {
                message_id: "api-22222222222222222222222222222222",
                origin_class: QueueOriginClass::Peer,
                message_kind: QueueMessageKind::Tell,
                state: QueueItemState::Queued,
                created_at: 15_000,
                input_marker: &p2_env.marker,
                rendered_envelope: &p2_env.text,
            },
            BatchSelectionCandidate {
                message_id: "mgr-33333333333333333333333333333333",
                origin_class: QueueOriginClass::Management,
                message_kind: QueueMessageKind::Ask,
                state: QueueItemState::Queued,
                created_at: 16_000,
                input_marker: &m1_env.marker,
                rendered_envelope: &m1_env.text,
            },
            BatchSelectionCandidate {
                message_id: "web-44444444444444444444444444444444",
                origin_class: QueueOriginClass::Peer,
                message_kind: QueueMessageKind::Ask,
                state: QueueItemState::Queued,
                created_at: 17_000,
                input_marker: &p3_env.marker,
                rendered_envelope: &p3_env.text,
            },
            BatchSelectionCandidate {
                message_id: "api-55555555555555555555555555555555",
                origin_class: QueueOriginClass::Peer,
                message_kind: QueueMessageKind::Tell,
                state: QueueItemState::Queued,
                created_at: 19_000,
                input_marker: &p4_env.marker,
                rendered_envelope: &p4_env.text,
            },
        ];

        // Wave 1: merges [p1, p2], stops BEFORE management m1.
        let b1 = plan_compatible_delivery_batch(&items, false, false, 20_000)
            .unwrap()
            .unwrap();
        assert_eq!(b1.member_count, 2);
        assert!(b1.merged);
        assert!(b1.rendered_text.contains("waited=10s"));
        assert!(b1.rendered_text.contains("waited=5s"));
        assert!(!b1.rendered_text.contains("management task 1"));

        // Wave 2: m1 is delivered strictly individually (never merged with p3/p4), preserving its
        // original marker while annotating delayed wait duration & queued_at (Spec #60/#61 M5).
        let b2 = plan_compatible_delivery_batch(&items[2..], false, false, 21_000)
            .unwrap()
            .unwrap();
        assert_eq!(b2.member_count, 1);
        assert!(!b2.merged);
        assert!(b2.rendered_text.starts_with(&m1_env.marker));
        assert!(b2.rendered_text.contains("waited=5s"));
        assert!(b2.rendered_text.contains("queued_at=1970-01-01T00:00:16Z"));
        assert!(b2.rendered_text.contains("management task 1"));

        // Immediate (0ms wait) single delivery keeps the exact rendered envelope unchanged.
        let b2_now = plan_compatible_delivery_batch(&items[2..], false, false, 16_000)
            .unwrap()
            .unwrap();
        assert_eq!(b2_now.member_count, 1);
        assert!(!b2_now.merged);
        assert_eq!(b2_now.rendered_text, m1_env.text);

        // Wave 3: merges [p3, p4] after management instruction.
        let b3 = plan_compatible_delivery_batch(&items[3..], false, false, 22_000)
            .unwrap()
            .unwrap();
        assert_eq!(b3.member_count, 2);
        assert!(b3.merged);
        assert!(b3.rendered_text.contains("peer ask 3"));
        assert!(b3.rendered_text.contains("peer tell 4"));

        // Sub-agent target or pending first_prompt_prefix NEVER merges.
        let sub = plan_compatible_delivery_batch(&items, true, false, 20_000)
            .unwrap()
            .unwrap();
        assert_eq!(sub.member_count, 1);
        assert!(!sub.merged);
        let pref = plan_compatible_delivery_batch(&items, false, true, 20_000)
            .unwrap()
            .unwrap();
        assert_eq!(pref.member_count, 1);
        assert!(!pref.merged);

        // Byte-budget overflow stops strictly FIFO without skipping big2 to pull in small3!
        let big_body = "x".repeat(MAX_BODY_BYTES - 1_000);
        let big1 = render_tell_envelope(
            "web-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "web",
            "claude · ~/web · w1:p1",
            &big_body,
        )
        .unwrap();
        let big2 = render_tell_envelope(
            "api-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "api",
            "codex · ~/api · w1:p3",
            &big_body,
        )
        .unwrap();
        let sized = [
            BatchSelectionCandidate {
                message_id: "web-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                origin_class: QueueOriginClass::Peer,
                message_kind: QueueMessageKind::Tell,
                state: QueueItemState::Queued,
                created_at: 1_000,
                input_marker: &big1.marker,
                rendered_envelope: &big1.text,
            },
            BatchSelectionCandidate {
                message_id: "api-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                origin_class: QueueOriginClass::Peer,
                message_kind: QueueMessageKind::Tell,
                state: QueueItemState::Queued,
                created_at: 2_000,
                input_marker: &big2.marker,
                rendered_envelope: &big2.text,
            },
            items[0],
        ];
        let b_big = plan_compatible_delivery_batch(&sized, false, false, 5_000)
            .unwrap()
            .unwrap();
        assert_eq!(b_big.member_count, 1);
        assert!(!b_big.merged);
    }

    #[test]
    fn auto_verification_requires_original_instance_submitted_marker_and_turn_progress() {
        // 1. Seq/turn advanced WITHOUT submitted marker -> MUST stay Inconclusive!
        let only_seq = evaluate_auto_verification(&AutoVerificationInput {
            original_instance_verified: true,
            turn_or_seq_advanced: true,
            seq_before: Some(4),
            seq_after: Some(5),
            ..Default::default()
        });
        assert_eq!(only_seq.verdict, AutoVerificationVerdict::Inconclusive);
        assert_eq!(only_seq.basis, "turn_advanced_without_marker");

        // 2. Marker stuck ONLY in unsent draft box (even with seq advance) -> MUST stay Inconclusive!
        let draft_only = evaluate_auto_verification(&AutoVerificationInput {
            original_instance_verified: true,
            marker_on_screen: true,
            marker_submitted: false,
            marker_only_in_draft: true,
            turn_or_seq_advanced: true,
            ..Default::default()
        });
        assert_eq!(draft_only.verdict, AutoVerificationVerdict::Inconclusive);
        assert_eq!(draft_only.basis, "marker_only_in_draft");

        // 3. Submitted marker WITHOUT turn/seq progression -> Inconclusive!
        let no_turn = evaluate_auto_verification(&AutoVerificationInput {
            original_instance_verified: true,
            marker_on_screen: true,
            marker_submitted: true,
            turn_or_seq_advanced: false,
            ..Default::default()
        });
        assert_eq!(no_turn.verdict, AutoVerificationVerdict::Inconclusive);
        assert_eq!(no_turn.basis, "marker_without_turn_progress");

        // 4. Verified original instance + submitted marker + turn/seq progress -> ConfirmedReceived!
        let verified = evaluate_auto_verification(&AutoVerificationInput {
            original_instance_verified: true,
            marker_on_screen: true,
            marker_submitted: true,
            turn_or_seq_advanced: true,
            seq_before: Some(10),
            seq_after: Some(11),
            ..Default::default()
        });
        assert_eq!(verified.verdict, AutoVerificationVerdict::ConfirmedReceived);
        assert_eq!(verified.basis, "instance_marker_turn_verified");

        // 5. Codex transcript match or late reply -> ConfirmedReceived!
        let codex = evaluate_auto_verification(&AutoVerificationInput {
            codex_transcript_in_progress: true,
            codex_turn_id: Some("turn-1".into()),
            ..Default::default()
        });
        assert_eq!(codex.verdict, AutoVerificationVerdict::ConfirmedReceived);
        assert_eq!(codex.basis, "codex_transcript_in_progress");

        let reply = evaluate_auto_verification(&AutoVerificationInput {
            reply_committed: true,
            ..Default::default()
        });
        assert_eq!(reply.verdict, AutoVerificationVerdict::ConfirmedReceived);
        assert_eq!(reply.basis, "reply_committed");

        // 6. Host unreachable -> TargetUnreachable (NEVER TargetGone!).
        let unreach = evaluate_auto_verification(&AutoVerificationInput {
            host_unreachable: true,
            ..Default::default()
        });
        assert_eq!(unreach.verdict, AutoVerificationVerdict::TargetUnreachable);

        // 7. Confirmed gone -> TargetGone.
        let gone = evaluate_auto_verification(&AutoVerificationInput {
            target_confirmed_gone: true,
            ..Default::default()
        });
        assert_eq!(gone.verdict, AutoVerificationVerdict::TargetGone);

        // 8. Validate human redispatch guardrails:
        //    - Missing confirm_not_received or user_confirmed -> InvalidArgument.
        let err_missing = validate_human_resolve_decision(
            ResolveDeliveryAction::Redispatch,
            true,
            false,
            &only_seq,
            "web-1",
            "db@w1:p2",
            HostKind::Herdr,
        )
        .unwrap_err();
        assert_eq!(err_missing.code, ErrorCode::InvalidArgument);

        //    - Already confirmed received -> OperationConflict (never duplicates!).
        let err_dup = validate_human_resolve_decision(
            ResolveDeliveryAction::Redispatch,
            true,
            true,
            &verified,
            "web-1",
            "db@w1:p2",
            HostKind::Herdr,
        )
        .unwrap_err();
        assert_eq!(err_dup.code, ErrorCode::OperationConflict);

        //    - TargetGone -> TargetGone (never redirects to same-name replacement!).
        let err_gone = validate_human_resolve_decision(
            ResolveDeliveryAction::Redispatch,
            true,
            true,
            &gone,
            "web-1",
            "db@w1:p2",
            HostKind::Herdr,
        )
        .unwrap_err();
        assert_eq!(err_gone.code, ErrorCode::TargetGone);

        //    - TargetUnreachable -> HostUnavailable (cannot verify non-receipt while unreachable!).
        let err_unreach = validate_human_resolve_decision(
            ResolveDeliveryAction::Redispatch,
            true,
            true,
            &unreach,
            "web-1",
            "db@w1:p2",
            HostKind::Herdr,
        )
        .unwrap_err();
        assert_eq!(err_unreach.code, ErrorCode::HostUnavailable);

        //    - Draft still on screen -> InputNotEmpty!
        let err_draft = validate_human_resolve_decision(
            ResolveDeliveryAction::Redispatch,
            true,
            true,
            &draft_only,
            "web-1",
            "db@w1:p2",
            HostKind::Herdr,
        )
        .unwrap_err();
        assert_eq!(err_draft.code, ErrorCode::InputNotEmpty);

        //    - Abandon allowed even on TargetGone or TargetUnreachable!
        assert!(
            validate_human_resolve_decision(
                ResolveDeliveryAction::Abandon,
                false,
                false,
                &gone,
                "web-1",
                "db@w1:p2",
                HostKind::Herdr,
            )
            .is_ok()
        );
        //    - Valid redispatch passes!
        assert!(
            validate_human_resolve_decision(
                ResolveDeliveryAction::Redispatch,
                true,
                true,
                &only_seq,
                "web-1",
                "db@w1:p2",
                HostKind::Herdr,
            )
            .is_ok()
        );
    }
}
