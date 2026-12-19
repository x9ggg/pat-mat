//! Cross-service-switch execution-side reattach contract for Phase 3 (#45, #46, #47; ADR 0009).
//!
//! Separates execution-instance lifecycle (independent terminal agents and detached ACP bridges
//! for `dsh`) from the per-user Rust Daemon scheduler lifecycle:
//! - Manual `daemon stop`, crash, restart, or upgrade detaches independent execution instances
//!   WITHOUT killing them (ephemeral selftest runs still shut down on daemon stop).
//! - On reconnect, the new Daemon verifies ALL four continuity axes:
//!   1. Host (`host`, `endpoint`, `pane_id`, `host_generation`)
//!   2. Process (`exec_pid` + `exec_start_time_us`, optional `wrapper_pid` + `wrapper_start_time_us`)
//!   3. Session (`acp_session_id` unchanged)
//!   4. Turn & event cursor (`active_turn`, `active_request_id`, monotonic `event_seq`)
//! - Enforces single-dispatcher monotonic generation fencing (`new_daemon_generation > last_daemon_generation`).
//! - Never runs a second scheduler on the execution side, never allows pane input for ACP,
//!   never auto-approves dialogs, never synthesizes explicit `reply`, and NEVER masks a continuity
//!   gap with a silent new session or redispatch.

use serde::{Deserialize, Serialize};

use crate::identity::HostKind;

/// Schema version for persisted execution-side reattach descriptors (`exec-handles/<id>.json`).
pub const REATTACH_DESCRIPTOR_SCHEMA_VERSION: u32 = 1;

/// Ownership category determining whether an execution instance survives daemon shutdown/switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOwnerKind {
    /// Independent Main Agent (user-launched or `start_agent`): MUST survive daemon stop/switch.
    IndependentMainAgent,
    /// Parent-owned sub-agent (`spawn`): MUST survive daemon stop/switch so in-flight turns resume.
    ManagedSubAgent,
    /// Ephemeral `patmat selftest` probe instance: cleaned up on daemon stop.
    EphemeralSelftest,
}

impl ExecutionOwnerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ExecutionOwnerKind::IndependentMainAgent => "independent_main_agent",
            ExecutionOwnerKind::ManagedSubAgent => "managed_sub_agent",
            ExecutionOwnerKind::EphemeralSelftest => "ephemeral_selftest",
        }
    }

    /// Whether this execution handle must remain alive across `daemon stop`, restart, and upgrade.
    pub const fn survives_daemon_stop(self) -> bool {
        matches!(
            self,
            ExecutionOwnerKind::IndependentMainAgent | ExecutionOwnerKind::ManagedSubAgent
        )
    }
}

/// Execution-side transport mechanism.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTransportKind {
    /// Standard terminal agent managed via `herdr` or `hc`.
    HostTerminal,
    /// Detached `dsh --profile acp` execution bridge with reattachable private Unix socket (#45).
    DetachedAcpBridge,
}

impl ExecutionTransportKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ExecutionTransportKind::HostTerminal => "host_terminal",
            ExecutionTransportKind::DetachedAcpBridge => "detached_acp_bridge",
        }
    }
}

/// Hard safety invariants enforced on every execution-side handle (ADR 0009, Q6, Q16).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionSideInvariants {
    pub runs_second_scheduler: bool,
    pub pane_input_forbidden_for_acp: bool,
    pub auto_approve_forbidden: bool,
    pub synthetic_reply_forbidden: bool,
    pub silent_redispatch_on_gap_forbidden: bool,
}

impl ExecutionSideInvariants {
    pub const REQUIRED: Self = Self {
        runs_second_scheduler: false,
        pane_input_forbidden_for_acp: true,
        auto_approve_forbidden: true,
        synthetic_reply_forbidden: true,
        silent_redispatch_on_gap_forbidden: true,
    };

    pub const fn is_valid(self) -> bool {
        !self.runs_second_scheduler
            && self.pane_input_forbidden_for_acp
            && self.auto_approve_forbidden
            && self.synthetic_reply_forbidden
            && self.silent_redispatch_on_gap_forbidden
    }
}

/// Persisted execution-side descriptor enabling a newly started or upgraded Daemon to verify and
/// reattach to an in-flight independent agent or ACP bridge without losing results (ADR 0009).
///
/// Strictly metadata ONLY: NEVER stores API keys, tokens, credentials, message bodies, or screen text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReattachDescriptor {
    pub schema_version: u32,
    pub handle_id: String,
    pub instance_id: String,
    pub owner_kind: ExecutionOwnerKind,
    pub transport: ExecutionTransportKind,
    pub host: HostKind,
    pub session_name: String,
    pub endpoint: String,
    pub host_generation: String,
    pub pane_id: String,
    pub agent_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper_start_time_us: Option<i64>,
    pub exec_pid: u32,
    pub exec_start_time_us: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acp_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_request_id: Option<String>,
    /// Private `0600` Unix socket path exposed by a detached ACP bridge for daemon reattach.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reattach_socket: Option<String>,
    /// Monotonic event sequence last acknowledged by the Daemon (for catching up results produced
    /// while the Daemon was stopped or switching).
    pub last_event_seq: u64,
    /// Last Daemon single-dispatcher generation that held control of this execution handle.
    pub last_daemon_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_at_ms: Option<i64>,
    pub updated_at_ms: i64,
    pub invariants: ExecutionSideInvariants,
}

impl ExecutionReattachDescriptor {
    /// Validate basic structural safety of a descriptor before persisting or trusting it.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != REATTACH_DESCRIPTOR_SCHEMA_VERSION {
            return Err(format!(
                "unsupported reattach descriptor schema_version {}",
                self.schema_version
            ));
        }
        if self.handle_id.is_empty()
            || !self
                .handle_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(format!("invalid handle_id '{}'", self.handle_id));
        }
        if self.instance_id.is_empty() || self.pane_id.is_empty() || self.agent_kind.is_empty() {
            return Err(
                "descriptor requires non-empty instance_id, pane_id, and agent_kind".into(),
            );
        }
        if self.exec_pid == 0 {
            return Err("descriptor requires non-zero exec_pid".into());
        }
        if self.transport == ExecutionTransportKind::DetachedAcpBridge {
            if self.acp_session_id.as_deref().unwrap_or("").is_empty() {
                return Err("detached ACP bridge descriptor requires acp_session_id".into());
            }
            if self.reattach_socket.as_deref().unwrap_or("").is_empty() {
                return Err("detached ACP bridge descriptor requires reattach_socket".into());
            }
        }
        if !self.invariants.is_valid() {
            return Err("descriptor violates ADR 0009 execution-side safety invariants".into());
        }
        Ok(())
    }
}

/// Live task status observed on the execution side when the new Daemon reattaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetachedTaskStatus {
    /// Task is still running in the original process & session.
    StillRunning,
    /// Task completed while the Daemon was detached; buffered result is ready to collect.
    CompletedWhileDetached,
    /// Task reached a blocking prompt while the Daemon was detached (never auto-approved).
    BlockedWhileDetached,
    /// Agent is idle with no active turn.
    Idle,
}

/// Live evidence gathered by a platform/ACP verifier (`#45` / `#46`) when attempting to reattach
/// a persisted [`ExecutionReattachDescriptor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReattachObservation {
    pub host: HostKind,
    pub endpoint: String,
    pub host_generation: String,
    pub pane_id: String,
    pub exec_alive: bool,
    pub observed_exec_start_time_us: Option<i64>,
    pub observed_wrapper_alive: Option<bool>,
    pub observed_wrapper_start_time_us: Option<i64>,
    pub observed_acp_session_id: Option<String>,
    pub observed_turn: Option<i64>,
    pub observed_request_id: Option<String>,
    pub bridge_socket_safe: bool,
    pub bridge_reachable: bool,
    pub latest_event_seq: u64,
    pub task_status: DetachedTaskStatus,
}

/// Explicit continuity gap reported whenever the 4 continuity axes or single-dispatcher fencing
/// cannot be proven. Callers MUST surface the gap and NEVER mask it with a new session or redispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinuityGapKind {
    InvalidDescriptor,
    GenerationFencedOut,
    ProcessNotRunning,
    PidReusedOrReplaced,
    WrapperProcessMismatch,
    HostMismatch,
    EndpointMismatch,
    PaneMismatch,
    HostGenerationMismatch,
    AcpSessionMismatch,
    TurnMismatch,
    RequestMismatch,
    EventSeqRegressed,
    BridgeSocketUnsafe,
    BridgeUnreachable,
}

impl ContinuityGapKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ContinuityGapKind::InvalidDescriptor => "invalid_descriptor",
            ContinuityGapKind::GenerationFencedOut => "generation_fenced_out",
            ContinuityGapKind::ProcessNotRunning => "process_not_running",
            ContinuityGapKind::PidReusedOrReplaced => "pid_reused_or_replaced",
            ContinuityGapKind::WrapperProcessMismatch => "wrapper_process_mismatch",
            ContinuityGapKind::HostMismatch => "host_mismatch",
            ContinuityGapKind::EndpointMismatch => "endpoint_mismatch",
            ContinuityGapKind::PaneMismatch => "pane_mismatch",
            ContinuityGapKind::HostGenerationMismatch => "host_generation_mismatch",
            ContinuityGapKind::AcpSessionMismatch => "acp_session_mismatch",
            ContinuityGapKind::TurnMismatch => "turn_mismatch",
            ContinuityGapKind::RequestMismatch => "request_mismatch",
            ContinuityGapKind::EventSeqRegressed => "event_seq_regressed",
            ContinuityGapKind::BridgeSocketUnsafe => "bridge_socket_unsafe",
            ContinuityGapKind::BridgeUnreachable => "bridge_unreachable",
        }
    }
}

/// Result of verifying whether the new Daemon may reattach to an existing execution handle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReattachDecision {
    Reattached {
        handle_id: String,
        instance_id: String,
        new_daemon_generation: u64,
        missed_events: u64,
        latest_event_seq: u64,
        task_status: DetachedTaskStatus,
    },
    ContinuityGap {
        handle_id: String,
        instance_id: String,
        gap: ContinuityGapKind,
        detail: String,
        /// Always `false`: ADR 0009 forbids replacing an unverified continuation with a silent
        /// new session or redispatch.
        allow_silent_redispatch: bool,
    },
}

/// Verify ALL four ADR 0009 continuity axes (host, process, session, turn) plus single-dispatcher
/// monotonic generation fencing before allowing a new Daemon instance to reattach.
pub fn verify_reattach_continuity(
    desc: &ExecutionReattachDescriptor,
    new_daemon_generation: u64,
    obs: &ReattachObservation,
) -> ReattachDecision {
    let gap = |kind: ContinuityGapKind, detail: String| ReattachDecision::ContinuityGap {
        handle_id: desc.handle_id.clone(),
        instance_id: desc.instance_id.clone(),
        gap: kind,
        detail,
        allow_silent_redispatch: false,
    };

    if let Err(msg) = desc.validate() {
        return gap(ContinuityGapKind::InvalidDescriptor, msg);
    }

    // 0. Single-dispatcher monotonic generation fencing: a stale/older daemon generation MUST NOT
    //    reattach over a newer daemon generation.
    if new_daemon_generation <= desc.last_daemon_generation {
        return gap(
            ContinuityGapKind::GenerationFencedOut,
            format!(
                "daemon generation {} is not strictly newer than last owner generation {}",
                new_daemon_generation, desc.last_daemon_generation
            ),
        );
    }

    // 1. Host continuity.
    if obs.host != desc.host {
        return gap(
            ContinuityGapKind::HostMismatch,
            format!(
                "expected host {}, observed {}",
                desc.host.as_str(),
                obs.host.as_str()
            ),
        );
    }
    if obs.endpoint != desc.endpoint {
        return gap(
            ContinuityGapKind::EndpointMismatch,
            format!(
                "expected endpoint '{}', observed '{}'",
                desc.endpoint, obs.endpoint
            ),
        );
    }
    if obs.pane_id != desc.pane_id {
        return gap(
            ContinuityGapKind::PaneMismatch,
            format!(
                "expected pane '{}', observed '{}'",
                desc.pane_id, obs.pane_id
            ),
        );
    }
    if obs.host_generation != desc.host_generation {
        return gap(
            ContinuityGapKind::HostGenerationMismatch,
            format!(
                "expected host_generation '{}', observed '{}'",
                desc.host_generation, obs.host_generation
            ),
        );
    }

    // 2. Process continuity (PID + start time; catches PID reuse and process replacement).
    if !obs.exec_alive {
        return gap(
            ContinuityGapKind::ProcessNotRunning,
            format!("execution pid {} is no longer alive", desc.exec_pid),
        );
    }
    if obs.observed_exec_start_time_us != Some(desc.exec_start_time_us) {
        return gap(
            ContinuityGapKind::PidReusedOrReplaced,
            format!(
                "execution pid {} start time mismatch (expected {}, observed {:?})",
                desc.exec_pid, desc.exec_start_time_us, obs.observed_exec_start_time_us
            ),
        );
    }
    if let (Some(wpid), Some(wstart)) = (desc.wrapper_pid, desc.wrapper_start_time_us) {
        if obs.observed_wrapper_alive != Some(true)
            || obs.observed_wrapper_start_time_us != Some(wstart)
        {
            return gap(
                ContinuityGapKind::WrapperProcessMismatch,
                format!(
                    "wrapper pid {wpid} no longer matches expected start time {wstart} (alive={:?}, observed={:?})",
                    obs.observed_wrapper_alive, obs.observed_wrapper_start_time_us
                ),
            );
        }
    }

    // 3. ACP bridge socket & session continuity.
    if desc.transport == ExecutionTransportKind::DetachedAcpBridge {
        if !obs.bridge_socket_safe {
            return gap(
                ContinuityGapKind::BridgeSocketUnsafe,
                "detached ACP bridge socket failed symlink/ownership/permission safety check"
                    .to_string(),
            );
        }
        if !obs.bridge_reachable {
            return gap(
                ContinuityGapKind::BridgeUnreachable,
                "detached ACP bridge socket did not answer reattach handshake".to_string(),
            );
        }
        if obs.observed_acp_session_id != desc.acp_session_id {
            return gap(
                ContinuityGapKind::AcpSessionMismatch,
                format!(
                    "expected ACP session {:?}, observed {:?}",
                    desc.acp_session_id, obs.observed_acp_session_id
                ),
            );
        }
    }

    // 4. Turn, request, and monotonic event sequence continuity.
    if desc.active_turn.is_some() && obs.observed_turn != desc.active_turn {
        return gap(
            ContinuityGapKind::TurnMismatch,
            format!(
                "expected active turn {:?}, observed {:?}",
                desc.active_turn, obs.observed_turn
            ),
        );
    }
    if desc.active_request_id.is_some() && obs.observed_request_id != desc.active_request_id {
        return gap(
            ContinuityGapKind::RequestMismatch,
            format!(
                "expected active request {:?}, observed {:?}",
                desc.active_request_id, obs.observed_request_id
            ),
        );
    }
    if obs.latest_event_seq < desc.last_event_seq {
        return gap(
            ContinuityGapKind::EventSeqRegressed,
            format!(
                "observed event_seq {} regressed below last acknowledged {}",
                obs.latest_event_seq, desc.last_event_seq
            ),
        );
    }

    ReattachDecision::Reattached {
        handle_id: desc.handle_id.clone(),
        instance_id: desc.instance_id.clone(),
        new_daemon_generation,
        missed_events: obs.latest_event_seq - desc.last_event_seq,
        latest_event_seq: obs.latest_event_seq,
        task_status: obs.task_status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_descriptor() -> ExecutionReattachDescriptor {
        ExecutionReattachDescriptor {
            schema_version: REATTACH_DESCRIPTOR_SCHEMA_VERSION,
            handle_id: "exec_0123456789abcdef".into(),
            instance_id: "i_0123456789abcdef0123456789abcdef".into(),
            owner_kind: ExecutionOwnerKind::IndependentMainAgent,
            transport: ExecutionTransportKind::DetachedAcpBridge,
            host: HostKind::Herdr,
            session_name: "dev".into(),
            endpoint: "/private/tmp/herdr.sock".into(),
            host_generation: "gen-1".into(),
            pane_id: "w1:p2".into(),
            agent_kind: "dsh".into(),
            wrapper_pid: Some(4100),
            wrapper_start_time_us: Some(1_700_000_000_000_000),
            exec_pid: 4101,
            exec_start_time_us: 1_700_000_000_500_000,
            acp_session_id: Some("acp-sess-1".into()),
            active_turn: Some(2),
            active_request_id: Some("lead-0001".into()),
            reattach_socket: Some("/private/tmp/patmat-501/dsh-exec_1.sock".into()),
            last_event_seq: 10,
            last_daemon_generation: 4,
            detached_at_ms: Some(1_700_000_010_000),
            updated_at_ms: 1_700_000_010_000,
            invariants: ExecutionSideInvariants::REQUIRED,
        }
    }

    fn matching_observation(status: DetachedTaskStatus, latest_seq: u64) -> ReattachObservation {
        ReattachObservation {
            host: HostKind::Herdr,
            endpoint: "/private/tmp/herdr.sock".into(),
            host_generation: "gen-1".into(),
            pane_id: "w1:p2".into(),
            exec_alive: true,
            observed_exec_start_time_us: Some(1_700_000_000_500_000),
            observed_wrapper_alive: Some(true),
            observed_wrapper_start_time_us: Some(1_700_000_000_000_000),
            observed_acp_session_id: Some("acp-sess-1".into()),
            observed_turn: Some(2),
            observed_request_id: Some("lead-0001".into()),
            bridge_socket_safe: true,
            bridge_reachable: true,
            latest_event_seq: latest_seq,
            task_status: status,
        }
    }

    #[test]
    fn reattach_succeeds_across_daemon_generation_and_reports_missed_events() {
        let desc = sample_descriptor();
        let obs = matching_observation(DetachedTaskStatus::CompletedWhileDetached, 14);
        assert_eq!(
            verify_reattach_continuity(&desc, 5, &obs),
            ReattachDecision::Reattached {
                handle_id: desc.handle_id.clone(),
                instance_id: desc.instance_id.clone(),
                new_daemon_generation: 5,
                missed_events: 4,
                latest_event_seq: 14,
                task_status: DetachedTaskStatus::CompletedWhileDetached,
            }
        );

        let blocked_obs = matching_observation(DetachedTaskStatus::BlockedWhileDetached, 11);
        assert!(matches!(
            verify_reattach_continuity(&desc, 5, &blocked_obs),
            ReattachDecision::Reattached {
                task_status: DetachedTaskStatus::BlockedWhileDetached,
                missed_events: 1,
                ..
            }
        ));
    }

    #[test]
    fn reattach_rejects_stale_generation_pid_reuse_session_swap_and_never_allows_silent_redispatch()
    {
        let desc = sample_descriptor();

        // Stale generation fenced out.
        let obs = matching_observation(DetachedTaskStatus::StillRunning, 10);
        assert!(matches!(
            verify_reattach_continuity(&desc, 4, &obs),
            ReattachDecision::ContinuityGap {
                gap: ContinuityGapKind::GenerationFencedOut,
                allow_silent_redispatch: false,
                ..
            }
        ));

        // PID reuse (start time changed).
        let mut reused = obs.clone();
        reused.observed_exec_start_time_us = Some(9_999_999);
        assert!(matches!(
            verify_reattach_continuity(&desc, 5, &reused),
            ReattachDecision::ContinuityGap {
                gap: ContinuityGapKind::PidReusedOrReplaced,
                allow_silent_redispatch: false,
                ..
            }
        ));

        // Swapped ACP session ID (must NOT accept a newly created session as continuation).
        let mut swapped = obs.clone();
        swapped.observed_acp_session_id = Some("acp-sess-NEW".into());
        assert!(matches!(
            verify_reattach_continuity(&desc, 5, &swapped),
            ReattachDecision::ContinuityGap {
                gap: ContinuityGapKind::AcpSessionMismatch,
                allow_silent_redispatch: false,
                ..
            }
        ));

        // Host pane mismatch.
        let mut wrong_pane = obs.clone();
        wrong_pane.pane_id = "w1:p9".into();
        assert!(matches!(
            verify_reattach_continuity(&desc, 5, &wrong_pane),
            ReattachDecision::ContinuityGap {
                gap: ContinuityGapKind::PaneMismatch,
                allow_silent_redispatch: false,
                ..
            }
        ));

        // Event sequence regression.
        let mut regressed = obs.clone();
        regressed.latest_event_seq = 9;
        assert!(matches!(
            verify_reattach_continuity(&desc, 5, &regressed),
            ReattachDecision::ContinuityGap {
                gap: ContinuityGapKind::EventSeqRegressed,
                allow_silent_redispatch: false,
                ..
            }
        ));
    }

    #[test]
    fn owner_kind_separates_independent_execution_from_ephemeral_selftest() {
        assert!(ExecutionOwnerKind::IndependentMainAgent.survives_daemon_stop());
        assert!(ExecutionOwnerKind::ManagedSubAgent.survives_daemon_stop());
        assert!(!ExecutionOwnerKind::EphemeralSelftest.survives_daemon_stop());
    }
}
