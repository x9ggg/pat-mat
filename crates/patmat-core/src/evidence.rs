//! Independent delivery and execution evidence classifier (rulings Q17).
//!
//! Delivery certainty (`delivered` vs explicit `failed` vs `unknown`) is strictly separated from
//! execution progress (`unknown`, `started`, `blocked`, `turn_ended`). A sequence advance, turn
//! change, or visible screen marker without a confirmed host receipt is NEVER promoted to
//! `delivered`, and uncertain delivery is never retried automatically.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{DeliveryCertainty, ErrorCode, PatmatError};

/// Persisted delivery state dimension (rulings Q8, Q17) — unified with Q20 `DeliveryCertainty`.
pub type DeliveryState = DeliveryCertainty;

/// Persisted execution state dimension (rulings Q8, Q17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    Unknown,
    Started,
    Blocked,
    TurnEnded,
}

impl ExecutionState {
    pub fn as_str(self) -> &'static str {
        match self {
            ExecutionState::Unknown => "unknown",
            ExecutionState::Started => "started",
            ExecutionState::Blocked => "blocked",
            ExecutionState::TurnEnded => "turn_ended",
        }
    }
}

/// Persisted answer state dimension (rulings Q17). Derived from presence of a unique final reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerState {
    Pending,
    Answered,
}

impl AnswerState {
    pub fn as_str(self) -> &'static str {
        match self {
            AnswerState::Pending => "pending",
            AnswerState::Answered => "answered",
        }
    }
}

/// Persisted acceptance state dimension (rulings Q17). Phase 1 ALWAYS writes `unverified`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceState {
    Unverified,
    Accepted,
    Rejected,
}

impl AcceptanceState {
    pub fn as_str(self) -> &'static str {
        match self {
            AcceptanceState::Unverified => "unverified",
            AcceptanceState::Accepted => "accepted",
            AcceptanceState::Rejected => "rejected",
        }
    }
}

/// Kind of final reply stored in `replies.kind` (rulings Q15). Both close the ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyKind {
    Answer,
    Refusal,
}

impl ReplyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ReplyKind::Answer => "answer",
            ReplyKind::Refusal => "refusal",
        }
    }
}

/// Notification delivery state stored in `notifications.state` (rulings Q17, Q18).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationState {
    Pending,
    Claimed,
    Delivered,
    Failed,
    Unknown,
    Skipped,
}

impl NotificationState {
    pub fn as_str(self) -> &'static str {
        match self {
            NotificationState::Pending => "pending",
            NotificationState::Claimed => "claimed",
            NotificationState::Delivered => "delivered",
            NotificationState::Failed => "failed",
            NotificationState::Unknown => "unknown",
            NotificationState::Skipped => "skipped",
        }
    }
}

/// Lifecycle state of a parent->sub-agent managed turn (Phase 2 Issue #27; ADR 0006).
///
/// Strictly separated from delivery certainty (`delivered`/`failed`/`unknown`), host execution
/// observation, and terminal outcome (`answered`/`refused`/`interrupted`/`exited`/`abandoned`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedTurnState {
    Active,
    AwaitingReply,
    Stopping,
    Closed,
}

impl ManagedTurnState {
    pub fn as_str(self) -> &'static str {
        match self {
            ManagedTurnState::Active => "active",
            ManagedTurnState::AwaitingReply => "awaiting_reply",
            ManagedTurnState::Stopping => "stopping",
            ManagedTurnState::Closed => "closed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "active" => Some(ManagedTurnState::Active),
            "awaiting_reply" => Some(ManagedTurnState::AwaitingReply),
            "stopping" => Some(ManagedTurnState::Stopping),
            "closed" => Some(ManagedTurnState::Closed),
            _ => None,
        }
    }

    /// True while this managed turn occupies the sub-agent's single open turn slot.
    pub fn is_open(self) -> bool {
        self != ManagedTurnState::Closed
    }
}

impl std::fmt::Display for ManagedTurnState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Terminal outcome recorded once a managed turn reaches [`ManagedTurnState::Closed`] (ADR 0006).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedTurnOutcome {
    Answered,
    Refused,
    Clarification,
    AutoFailed,
    Interrupted,
    Exited,
    Abandoned,
}

impl ManagedTurnOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            ManagedTurnOutcome::Answered => "answered",
            ManagedTurnOutcome::Refused => "refused",
            ManagedTurnOutcome::Clarification => "clarification",
            ManagedTurnOutcome::AutoFailed => "auto_failed",
            ManagedTurnOutcome::Interrupted => "interrupted",
            ManagedTurnOutcome::Exited => "exited",
            ManagedTurnOutcome::Abandoned => "abandoned",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "answered" => Some(ManagedTurnOutcome::Answered),
            "refused" => Some(ManagedTurnOutcome::Refused),
            "clarification" => Some(ManagedTurnOutcome::Clarification),
            "auto_failed" => Some(ManagedTurnOutcome::AutoFailed),
            "interrupted" => Some(ManagedTurnOutcome::Interrupted),
            "exited" => Some(ManagedTurnOutcome::Exited),
            "abandoned" => Some(ManagedTurnOutcome::Abandoned),
            _ => None,
        }
    }
}

impl std::fmt::Display for ManagedTurnOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Truthful four-state outcome of a parent -> sub-agent `steer` follow-up instruction (#29).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteerStatus {
    /// Delivered directly into the child's active prompt (`idle`/`done` or explicit host injection).
    Injected,
    /// Accepted by the host/CLI while the child is actively `working` (queued for the active turn).
    Queued,
    /// The host or CLI explicitly does not support live steering in this state.
    Unsupported,
    /// Dispatch started or status was inconclusive; delivery/effect could not be confirmed.
    Unknown,
}

impl SteerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SteerStatus::Injected => "injected",
            SteerStatus::Queued => "queued",
            SteerStatus::Unsupported => "unsupported",
            SteerStatus::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "injected" => Some(SteerStatus::Injected),
            "queued" => Some(SteerStatus::Queued),
            "unsupported" => Some(SteerStatus::Unsupported),
            "unknown" => Some(SteerStatus::Unknown),
            _ => None,
        }
    }
}

impl std::fmt::Display for SteerStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Truthful outcome of a parent -> sub-agent `stop` request (#29; ADR 0006).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopStatus {
    /// Confirmed stopped and atomically archived as `closed(interrupted)`.
    Interrupted,
    /// Explicitly closed as `closed(abandoned)` via `--turn N --abandon` (never fakes `interrupted`).
    Abandoned,
    /// Child exited or disappeared during stop and was archived as `closed(exited)`.
    Exited,
    /// Another concurrent terminal transition (`reply` or `dismiss`) won first; not overwritten.
    AlreadyClosed,
    /// Interrupt was issued and turn remains `stopping` (blocking new turns), but stop was not confirmed.
    Unknown,
}

impl StopStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            StopStatus::Interrupted => "interrupted",
            StopStatus::Abandoned => "abandoned",
            StopStatus::Exited => "exited",
            StopStatus::AlreadyClosed => "already_closed",
            StopStatus::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "interrupted" => Some(StopStatus::Interrupted),
            "abandoned" => Some(StopStatus::Abandoned),
            "exited" => Some(StopStatus::Exited),
            "already_closed" => Some(StopStatus::AlreadyClosed),
            "unknown" => Some(StopStatus::Unknown),
            _ => None,
        }
    }
}

impl std::fmt::Display for StopStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Guidance strings prescribed by rulings Q17.
pub const GUIDANCE_FAILED: &str =
    "The host rejected delivery. Resolve the reported cause before submitting again.";
pub const GUIDANCE_UNKNOWN: &str = "Delivery could not be confirmed. Check the original target and request ID before deciding whether to resend.";
pub const GUIDANCE_DELIVERED: &str = "Delivered means the host acknowledged delivery. Execution and reply remain independently tracked.";

/// Raw host observations captured during one `herdr agent prompt` attempt (plus at most one
/// read-only inspection on inconclusive outcomes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HerdrDeliveryObservation {
    PromptAccepted {
        observed_working: bool,
    },
    ExplicitBlocked {
        message: String,
    },
    StalledOrTimeout {
        host_code: String,
        seq_before: Option<i64>,
        seq_after: Option<i64>,
        observed_status: Option<String>,
        marker_on_screen: Option<bool>,
    },
    TransportLost {
        message: String,
    },
    ExplicitRejected {
        host_code: Option<String>,
        message: String,
    },
}

/// Read-only follow-up observation after `hc send` returned `{"started":false}`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HcFollowupObservation {
    pub live: Option<bool>,
    pub exited_to_shell: bool,
    pub observed_status: Option<String>,
    pub turn_before: Option<i64>,
    pub turn_after: Option<i64>,
    pub marker_on_screen: Option<bool>,
}

/// Raw host observations captured during one `hc send` attempt (plus at most one read-only
/// inspection when `started == Some(false)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HcDeliveryObservation {
    SendAccepted {
        started: Option<bool>,
        followup: Option<HcFollowupObservation>,
    },
    ExplicitBlocked {
        message: String,
    },
    TransportLost {
        message: String,
    },
    ExplicitRejected {
        host_code: Option<String>,
        message: String,
    },
}

/// Classified delivery outcome for storage and client error mapping.
#[derive(Clone, Debug, PartialEq)]
pub struct DeliveryClassification {
    pub delivery: DeliveryState,
    pub execution: ExecutionState,
    pub host_code: Option<String>,
    pub evidence: Value,
    pub error_code: Option<ErrorCode>,
    pub message: String,
    pub next_step: Option<String>,
}

impl DeliveryClassification {
    /// Convert a non-delivered outcome into a Q20 structured `PatmatError`.
    pub fn into_error(
        &self,
        host: &str,
        target: &str,
        request_id: &str,
        operation_id: &str,
    ) -> Option<PatmatError> {
        let code = self.error_code?;
        let mut err = PatmatError::new(code, self.message.clone())
            .with_stage("delivery")
            .with_host(host)
            .with_target(target)
            .with_request_id(request_id)
            .with_operation_id(operation_id)
            .with_delivery(self.delivery);
        if let Some(next) = &self.next_step {
            err = err.with_next_step(next.clone());
        }
        Some(err)
    }
}

/// Classify a `herdr` delivery observation per rulings Q17.
///
/// Crucially: `agent_prompt_stalled` or `timeout` WITHOUT a host receipt is ALWAYS `unknown`,
/// even when `state_change_seq` advanced or the marker is visible on screen.
pub fn classify_herdr_delivery(
    target_label: &str,
    obs: &HerdrDeliveryObservation,
) -> DeliveryClassification {
    match obs {
        HerdrDeliveryObservation::PromptAccepted { observed_working } => DeliveryClassification {
            delivery: DeliveryState::Delivered,
            execution: if *observed_working {
                ExecutionState::Started
            } else {
                ExecutionState::Unknown
            },
            host_code: None,
            evidence: json!({
                "host": "herdr",
                "receipt": true,
                "observed_working": observed_working,
            }),
            error_code: None,
            message: GUIDANCE_DELIVERED.to_string(),
            next_step: None,
        },
        HerdrDeliveryObservation::ExplicitBlocked { message } => DeliveryClassification {
            delivery: DeliveryState::Failed,
            execution: ExecutionState::Blocked,
            host_code: Some("agent_blocked".into()),
            evidence: json!({
                "host": "herdr",
                "receipt": false,
                "host_code": "agent_blocked",
            }),
            error_code: Some(ErrorCode::Blocked),
            message: format!(
                "{target_label} is stopped at a confirmation or question prompt (blocked); the message was not delivered ({message})."
            ),
            next_step: Some(format!(
                "Ask the user to handle that pane, then resend. {GUIDANCE_FAILED}"
            )),
        },
        HerdrDeliveryObservation::StalledOrTimeout {
            host_code,
            seq_before,
            seq_after,
            observed_status,
            marker_on_screen,
        } => {
            let seq_advanced = match (seq_before, seq_after) {
                (Some(b), Some(a)) => a != b,
                _ => false,
            };
            let execution = match observed_status.as_deref() {
                Some("blocked") => ExecutionState::Blocked,
                _ => ExecutionState::Unknown,
            };
            let detail = if *marker_on_screen == Some(true) {
                format!(
                    "The message is on {target_label}'s screen, but host delivery receipt was not confirmed ({host_code})."
                )
            } else if seq_advanced {
                format!(
                    "Delivery to {target_label} timed out without a receipt ({host_code}); state_change_seq changed, which does not confirm delivery."
                )
            } else {
                format!(
                    "Delivery to {target_label} could not be confirmed ({host_code}); no automatic retry was performed."
                )
            };
            DeliveryClassification {
                delivery: DeliveryState::Unknown,
                execution,
                host_code: Some(host_code.clone()),
                evidence: json!({
                    "host": "herdr",
                    "receipt": false,
                    "host_code": host_code,
                    "seq_before": seq_before,
                    "seq_after": seq_after,
                    "seq_advanced": seq_advanced,
                    "observed_status": observed_status,
                    "marker_on_screen": marker_on_screen,
                }),
                error_code: Some(ErrorCode::DeliveryUnknown),
                message: detail,
                next_step: Some(GUIDANCE_UNKNOWN.to_string()),
            }
        }
        HerdrDeliveryObservation::TransportLost { message } => DeliveryClassification {
            delivery: DeliveryState::Unknown,
            execution: ExecutionState::Unknown,
            host_code: Some("transport_lost".into()),
            evidence: json!({
                "host": "herdr",
                "receipt": false,
                "transport_lost": true,
            }),
            error_code: Some(ErrorCode::DeliveryUnknown),
            message: format!(
                "Connection to herdr was lost after dispatch to {target_label} began: {message}"
            ),
            next_step: Some(GUIDANCE_UNKNOWN.to_string()),
        },
        HerdrDeliveryObservation::ExplicitRejected { host_code, message } => {
            DeliveryClassification {
                delivery: DeliveryState::Failed,
                execution: ExecutionState::Unknown,
                host_code: host_code.clone(),
                evidence: json!({
                    "host": "herdr",
                    "receipt": false,
                    "host_code": host_code,
                }),
                error_code: Some(ErrorCode::DeliveryFailed),
                message: format!("Delivery to {target_label} failed: {message}"),
                next_step: Some(GUIDANCE_FAILED.to_string()),
            }
        }
    }
}

/// Classify an `hc` delivery observation per rulings Q17.
pub fn classify_hc_delivery(
    target_label: &str,
    addr: &str,
    obs: &HcDeliveryObservation,
) -> DeliveryClassification {
    match obs {
        HcDeliveryObservation::SendAccepted {
            started: Some(true),
            ..
        } => DeliveryClassification {
            delivery: DeliveryState::Delivered,
            execution: ExecutionState::Started,
            host_code: None,
            evidence: json!({
                "host": "hc",
                "receipt": true,
                "started": true,
            }),
            error_code: None,
            message: GUIDANCE_DELIVERED.to_string(),
            next_step: None,
        },
        HcDeliveryObservation::SendAccepted { started: None, .. } => DeliveryClassification {
            delivery: DeliveryState::Delivered,
            execution: ExecutionState::Unknown,
            host_code: None,
            evidence: json!({
                "host": "hc",
                "receipt": true,
                "started": Value::Null,
            }),
            error_code: None,
            message: GUIDANCE_DELIVERED.to_string(),
            next_step: None,
        },
        HcDeliveryObservation::SendAccepted {
            started: Some(false),
            followup,
        } => {
            let f = followup.clone().unwrap_or_default();
            let turn_advanced = match (f.turn_before, f.turn_after) {
                (Some(b), Some(a)) => a != b,
                _ => false,
            };
            let execution = if f.exited_to_shell || f.live == Some(false) {
                ExecutionState::Unknown
            } else {
                match f.observed_status.as_deref() {
                    Some("blocked") => ExecutionState::Blocked,
                    _ => ExecutionState::Unknown,
                }
            };
            let detail = if f.exited_to_shell || f.live == Some(false) {
                format!(
                    "{target_label} is no longer running an agent (terminal {addr}); delivery outcome is unknown and was not retried."
                )
            } else if f.marker_on_screen == Some(true) {
                format!(
                    "The message is on {target_label}'s screen (terminal {addr}), but hc reported started=false."
                )
            } else {
                format!(
                    "hc send to {target_label} (terminal {addr}) returned started=false; delivery could not be confirmed and was not retried."
                )
            };
            DeliveryClassification {
                delivery: DeliveryState::Unknown,
                execution,
                host_code: Some("not_started".into()),
                evidence: json!({
                    "host": "hc",
                    "receipt": false,
                    "started": false,
                    "live": f.live,
                    "exited_to_shell": f.exited_to_shell,
                    "observed_status": f.observed_status,
                    "turn_before": f.turn_before,
                    "turn_after": f.turn_after,
                    "turn_advanced": turn_advanced,
                    "marker_on_screen": f.marker_on_screen,
                }),
                error_code: Some(ErrorCode::DeliveryUnknown),
                message: detail,
                next_step: Some(GUIDANCE_UNKNOWN.to_string()),
            }
        }
        HcDeliveryObservation::ExplicitBlocked { message } => DeliveryClassification {
            delivery: DeliveryState::Failed,
            execution: ExecutionState::Blocked,
            host_code: Some("blocked".into()),
            evidence: json!({
                "host": "hc",
                "receipt": false,
                "host_code": "blocked",
            }),
            error_code: Some(ErrorCode::Blocked),
            message: format!(
                "{target_label} is stopped at a confirmation or question prompt (blocked); the message was not delivered ({message})."
            ),
            next_step: Some(format!(
                "Ask the user to handle that terminal, then resend. {GUIDANCE_FAILED}"
            )),
        },
        HcDeliveryObservation::TransportLost { message } => DeliveryClassification {
            delivery: DeliveryState::Unknown,
            execution: ExecutionState::Unknown,
            host_code: Some("transport_lost".into()),
            evidence: json!({
                "host": "hc",
                "receipt": false,
                "transport_lost": true,
            }),
            error_code: Some(ErrorCode::DeliveryUnknown),
            message: format!(
                "Connection to herdr-core was lost after dispatch to {target_label} began: {message}"
            ),
            next_step: Some(GUIDANCE_UNKNOWN.to_string()),
        },
        HcDeliveryObservation::ExplicitRejected { host_code, message } => DeliveryClassification {
            delivery: DeliveryState::Failed,
            execution: ExecutionState::Unknown,
            host_code: host_code.clone(),
            evidence: json!({
                "host": "hc",
                "receipt": false,
                "host_code": host_code,
            }),
            error_code: Some(ErrorCode::DeliveryFailed),
            message: format!("Delivery to {target_label} failed: {message}"),
            next_step: Some(GUIDANCE_FAILED.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn herdr_stalled_seq_advance_and_screen_marker_are_always_unknown() {
        let c = classify_herdr_delivery(
            "db",
            &HerdrDeliveryObservation::StalledOrTimeout {
                host_code: "agent_prompt_stalled".into(),
                seq_before: Some(5),
                seq_after: Some(6),
                observed_status: Some("idle".into()),
                marker_on_screen: Some(true),
            },
        );
        assert_eq!(c.delivery, DeliveryState::Unknown);
        assert_eq!(c.error_code, Some(ErrorCode::DeliveryUnknown));
        assert_eq!(c.evidence["seq_advanced"], true);
        assert_eq!(c.evidence["marker_on_screen"], true);
    }

    #[test]
    fn herdr_blocked_is_explicit_failed_with_blocked_execution() {
        let c = classify_herdr_delivery(
            "db",
            &HerdrDeliveryObservation::ExplicitBlocked {
                message: "awaiting approval".into(),
            },
        );
        assert_eq!(c.delivery, DeliveryState::Failed);
        assert_eq!(c.execution, ExecutionState::Blocked);
        assert_eq!(c.error_code, Some(ErrorCode::Blocked));
    }

    #[test]
    fn hc_started_true_and_null_deliver_while_started_false_is_unknown() {
        let ok = classify_hc_delivery(
            "api",
            "t2",
            &HcDeliveryObservation::SendAccepted {
                started: Some(true),
                followup: None,
            },
        );
        assert_eq!(ok.delivery, DeliveryState::Delivered);
        assert_eq!(ok.execution, ExecutionState::Started);
        assert_eq!(ok.error_code, None);

        let null_started = classify_hc_delivery(
            "api",
            "t2",
            &HcDeliveryObservation::SendAccepted {
                started: None,
                followup: None,
            },
        );
        assert_eq!(null_started.delivery, DeliveryState::Delivered);
        assert_eq!(null_started.execution, ExecutionState::Unknown);

        let shell_exit = classify_hc_delivery(
            "api",
            "t2",
            &HcDeliveryObservation::SendAccepted {
                started: Some(false),
                followup: Some(HcFollowupObservation {
                    live: Some(true),
                    exited_to_shell: true,
                    observed_status: None,
                    turn_before: Some(4),
                    turn_after: Some(4),
                    marker_on_screen: None,
                }),
            },
        );
        assert_eq!(shell_exit.delivery, DeliveryState::Unknown);
        assert_eq!(shell_exit.execution, ExecutionState::Unknown);
        assert_eq!(shell_exit.error_code, Some(ErrorCode::DeliveryUnknown));
        assert!(shell_exit.message.contains("no longer running an agent"));

        // MF-13: started=false must NEVER promote uncorrelated "working" to Started, and must
        // keep execution=Unknown when exited_to_shell or live=false even if status says blocked/working.
        let uncorrelated_working = classify_hc_delivery(
            "api",
            "t2",
            &HcDeliveryObservation::SendAccepted {
                started: Some(false),
                followup: Some(HcFollowupObservation {
                    live: Some(true),
                    exited_to_shell: false,
                    observed_status: Some("working".into()),
                    turn_before: Some(4),
                    turn_after: Some(5),
                    marker_on_screen: Some(true),
                }),
            },
        );
        assert_eq!(uncorrelated_working.delivery, DeliveryState::Unknown);
        assert_eq!(uncorrelated_working.execution, ExecutionState::Unknown);

        let shell_exit_with_stale_status = classify_hc_delivery(
            "api",
            "t2",
            &HcDeliveryObservation::SendAccepted {
                started: Some(false),
                followup: Some(HcFollowupObservation {
                    live: Some(false),
                    exited_to_shell: true,
                    observed_status: Some("blocked".into()),
                    turn_before: Some(4),
                    turn_after: Some(4),
                    marker_on_screen: None,
                }),
            },
        );
        assert_eq!(
            shell_exit_with_stale_status.delivery,
            DeliveryState::Unknown
        );
        assert_eq!(
            shell_exit_with_stale_status.execution,
            ExecutionState::Unknown
        );
    }

    #[test]
    fn managed_turn_state_and_outcome_round_trip_and_open_semantics() {
        for (state, expected_open) in [
            (ManagedTurnState::Active, true),
            (ManagedTurnState::AwaitingReply, true),
            (ManagedTurnState::Stopping, true),
            (ManagedTurnState::Closed, false),
        ] {
            assert_eq!(ManagedTurnState::parse(state.as_str()), Some(state));
            assert_eq!(state.is_open(), expected_open);
            let encoded = serde_json::to_string(&state).unwrap();
            let decoded: ManagedTurnState = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, state);
        }
        assert_eq!(ManagedTurnState::parse("bogus"), None);

        for outcome in [
            ManagedTurnOutcome::Answered,
            ManagedTurnOutcome::Refused,
            ManagedTurnOutcome::Clarification,
            ManagedTurnOutcome::AutoFailed,
            ManagedTurnOutcome::Interrupted,
            ManagedTurnOutcome::Exited,
            ManagedTurnOutcome::Abandoned,
        ] {
            assert_eq!(ManagedTurnOutcome::parse(outcome.as_str()), Some(outcome));
            let encoded = serde_json::to_string(&outcome).unwrap();
            let decoded: ManagedTurnOutcome = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, outcome);
        }
        assert_eq!(ManagedTurnOutcome::parse("bogus"), None);

        for status in [
            SteerStatus::Injected,
            SteerStatus::Queued,
            SteerStatus::Unsupported,
            SteerStatus::Unknown,
        ] {
            assert_eq!(SteerStatus::parse(status.as_str()), Some(status));
            let encoded = serde_json::to_string(&status).unwrap();
            let decoded: SteerStatus = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, status);
        }
        assert_eq!(SteerStatus::parse("bogus"), None);

        for status in [
            StopStatus::Interrupted,
            StopStatus::Abandoned,
            StopStatus::Exited,
            StopStatus::AlreadyClosed,
            StopStatus::Unknown,
        ] {
            assert_eq!(StopStatus::parse(status.as_str()), Some(status));
            let encoded = serde_json::to_string(&status).unwrap();
            let decoded: StopStatus = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, status);
        }
        assert_eq!(StopStatus::parse("bogus"), None);
    }
}
