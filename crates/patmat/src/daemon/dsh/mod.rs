//! Daemon-held `dsh --profile acp` stdio adapter (Issue #15; Codex rulings #83 Part 3 & #99).
//!
//! Public seam consumed by daemon handlers (`who`, `ask`, `reply`, `tell`, `card`, `get_result`,
//! `manage`, `doctor`, and internal `selftest` RPC):
//! - [`augment_roster`]: re-verifies live daemon-held `dsh` bindings and merges them into the
//!   session roster (evicting any exited/shell-returned/stale instances immediately).
//! - [`identify_caller_if_dsh`]: authenticates ordinary callers claiming a bound `dsh` pane using
//!   live process + host + kernel peer ancestry verification (env claims alone never suffice).
//! - [`inspect_if_dsh`]: live re-verification for `inspect` targets on bound `dsh` panes.
//! - [`deliver_or_host`]: HARD SAFETY GATE permanently forbidding pane-input delivery
//!   (`herdr agent prompt`/`send-keys`, `hc send`/`keys`) for `dsh`, routing exclusively to ACP.
//! - [`update_card_if_dsh`]: updates bound `dsh` card metadata without faking `reported=true`.
//! - [`handle_selftest_dsh_rpc`]: internal `Method::Selftest` handler (`ClientKind::Selftest`
//!   only; NEVER exposed as an MCP tool) for `dsh` launch, prompt, event inspection, list, close.

pub mod acp;
pub mod auth;
pub mod binding;
pub mod bridge;
pub mod lifecycle;

use crate::sys::RawIpcHandle;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::evidence::{DeliveryState, SteerStatus};
use patmat_core::identity::{CallerClaims, HostKind};
use patmat_core::ids::validate_opaque_id;
use patmat_core::projection::ExtractedBlockingLocation;
use patmat_core::reattach::ExecutionOwnerKind;
use patmat_core::screen::{InputState, ScreenAssessment, ScreenPromptKind};
use patmat_host::{
    CallerEvidence, CardPatch, CloseEvidence, DeliveryEvidence, DismissSpec, Envelope, HostAdapter,
    HostAddress, HostAgent, HostInterruptOutcome, HostResult, InterruptEvidence, SteerEvidence,
    VerifiedInstance, WorkspaceSession,
};
use patmat_proto::{ClientKind, GetResultResult, RpcError, SessionSummary, WhoResult, rpc_code};
use patmat_store::{InstanceRecord, NotificationJobRecord, SessionRecord};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::daemon::dsh::acp::{AcpPendingPermission, AcpPermissionOutcome, AcpSessionState};

use crate::daemon::dsh::auth::{SelftestOp, SelftestRunBeginRequest, verify_selftest_peer};
use crate::daemon::dsh::binding::{DshHostBinding, normalize_endpoint, verify_caller_provenance};
use crate::daemon::dsh::lifecycle::DshLaunchRequest;
use crate::daemon::handlers::reply::persisted_to_request_record;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, is_peer_disconnected, now_utc_ms};

pub use lifecycle::{DshManager, DshReplyNotifyResult, run_dsh_bridge_cli};

/// Merge live re-verified daemon-held `dsh` bindings for `session` into `host_agents`.
///
/// Any stale, exited, or shell-returned `dsh` binding is evicted immediately. Any raw host entry
/// on the same `pane_id` (such as an unverified `node` or `report-agent` entry) is replaced by
/// the verified `dsh_acp` projection.
pub fn augment_roster(
    state: &DaemonState,
    session: &WorkspaceSession,
    mut host_agents: Vec<HostAgent>,
) -> Vec<HostAgent> {
    state.dsh.try_reattach_deferred_handles();
    let bound = state.dsh.list_for_session(session);
    for sess in bound {
        match state.dsh.verify_live(state, &sess) {
            Ok(binding) => {
                let status = sess.acp.status().roster_status();
                let seq = sess.acp.state_change_seq();
                let projected = binding.to_host_agent(status, seq);
                host_agents.retain(|a| a.pane_id != projected.pane_id);
                host_agents.push(projected);
            }
            Err(_) => {
                // Already evicted by `verify_live`; ensure no stale raw `dsh` entry leaks through.
                let pane = sess.snapshot_binding().pane_id;
                host_agents.retain(|a| !(a.pane_id == pane && a.kind.eq_ignore_ascii_case("dsh")));
            }
        }
    }
    host_agents
}

/// If `claims` refers to a daemon-held `dsh` pane, verify BOTH the live binding AND kernel caller
/// provenance (`peer_pid` descendant of `dsh_pid` for ordinary CLI/MCP callers).
///
/// Returns `None` when the claimed pane is NOT a daemon-held `dsh` binding so normal host caller
/// identification runs unchanged.
pub fn identify_caller_if_dsh(
    state: &DaemonState,
    claims: &CallerClaims,
    peer_pid: Option<u32>,
    client_kind: ClientKind,
) -> Option<HostResult<CallerEvidence>> {
    let host = claims.host?;
    let pane_id = claims.pane_id.as_deref().filter(|s| !s.is_empty())?;
    let claimed_endpoint = match host {
        HostKind::Herdr => claims.socket_path.as_deref().unwrap_or(""),
        HostKind::Hc => claims.hc_terminal_socket.as_deref().unwrap_or("default"),
    };

    // Match exact `(host, canonical_endpoint, pane_id)`, or if endpoint was omitted on herdr,
    // check any live herdr binding on that pane_id (still verified against host below).
    let sess = state
        .dsh
        .get_session(host, claimed_endpoint, pane_id)
        .or_else(|| {
            if claimed_endpoint.is_empty() {
                state.dsh.list_all().into_iter().find(|s| {
                    let b = s.snapshot_binding();
                    b.host == host && b.pane_id == pane_id
                })
            } else {
                None
            }
        })?;

    let binding = match state.dsh.verify_live(state, &sess) {
        Ok(b) => b,
        Err(e) => return Some(Err(e)),
    };

    if let Err(e) = verify_caller_provenance(&binding, claims, peer_pid, client_kind) {
        return Some(Err(e));
    }

    let status = sess.acp.status().roster_status();
    let seq = sess.acp.state_change_seq();
    let agent = binding.to_host_agent(status, seq);
    let session = WorkspaceSession {
        host: binding.host,
        session_name: binding.session_name,
        endpoint: binding.endpoint,
        host_generation: binding.host_generation,
    };
    Some(Ok(CallerEvidence {
        session,
        pane_id: Some(binding.pane_id),
        agent: Some(agent),
    }))
}

/// If `target` points to a daemon-held `dsh` binding, live re-verify and return its [`HostAgent`].
pub fn inspect_if_dsh(state: &DaemonState, target: &HostAddress) -> Option<HostResult<HostAgent>> {
    state.dsh.try_reattach_deferred_handles();
    let sess = state.dsh.get_session(
        target.session.host,
        &target.session.endpoint,
        &target.pane_id,
    )?;
    match state.dsh.verify_live(state, &sess) {
        Ok(binding) => {
            let status = sess.acp.status().roster_status();
            let seq = sess.acp.state_change_seq();
            Some(Ok(binding.to_host_agent(status, seq)))
        }
        Err(_) => Some(Err(PatmatError::new(
            ErrorCode::TargetNotFound,
            format!(
                "dsh instance on {} ({}) is no longer live",
                target.pane_id,
                target.session.host.as_str()
            ),
        )
        .with_stage("host")
        .with_host(target.session.host.as_str()))),
    }
}

/// Returns `true` when `target` is a daemon-held `dsh` ACP instance.
pub fn is_dsh_target(state: &DaemonState, target: &VerifiedInstance) -> bool {
    target.kind.eq_ignore_ascii_case("dsh")
        || target.incarnation.kind == "dsh_acp"
        || state.dsh.has_binding_for(&target.session, &target.pane_id)
        || state.dsh.is_known_dsh_instance(&target.instance_id)
}

/// Single host pane-input delivery boundary (F10a).
///
/// Independently rejects ANY `dsh` target BEFORE `adapter.deliver` can ever execute, recording
/// every intercepted forbidden pane-input attempt against the owning `(run_id, host, instance)`
/// in the daemon's real delivery audit while keeping `pane_input_writes == 0`.
pub fn attempt_host_pane_delivery_checked(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    target: &VerifiedInstance,
    envelope: &Envelope,
) -> HostResult<DeliveryEvidence> {
    if is_dsh_target(state, target) {
        state.dsh.record_forbidden_pane_input_attempt(
            &target.instance_id,
            target.session.host,
            &target.session.endpoint,
            &target.pane_id,
        );
        return Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            format!(
                "forbidden pane-input delivery attempt to dsh target {} ({}) rejected before host execution",
                target.pane_id,
                target.session.host.as_str()
            ),
        )
        .with_stage("delivery")
        .with_host(target.session.host.as_str())
        .with_target(&envelope.target_label));
    }
    adapter.deliver(target, envelope)
}

/// HARD SAFETY GATE (Codex ruling #83 §8.6, F10a):
/// Permanently forbids pane-input delivery (`herdr agent prompt`/`send-keys`, `hc send`/`keys`)
/// for any `dsh` target. Routes `dsh` targets exclusively through the Daemon-held ACP stdio
/// transport; delegates non-`dsh` targets through `attempt_host_pane_delivery_checked`.
pub fn deliver_or_host(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    target: &VerifiedInstance,
    envelope: &Envelope,
) -> HostResult<DeliveryEvidence> {
    if is_dsh_target(state, target) {
        #[cfg(feature = "test-support")]
        if state.paths.test_mode
            && lifecycle::test_fault_force_pane_input_attempt(&state.paths.state_dir)
        {
            return attempt_host_pane_delivery_checked(state, adapter, target, envelope);
        }
        return state.dsh.deliver_acp(state, target, envelope);
    }
    attempt_host_pane_delivery_checked(state, adapter, target, envelope)
}

/// If the original requester is a `dsh` instance, deliver immediately when idle+empty OR enqueue
/// into its bounded per-session FIFO async reply notification queue keyed by exact
/// `NotificationJobCasKey` (FIX-10.5 / #205 B1). Returns `None` for non-`dsh` targets so standard
/// host adapters handle them with host input protection.
pub fn notify_or_enqueue_reply_if_dsh(
    state: &Arc<DaemonState>,
    job: &NotificationJobRecord,
    orig_session: &SessionRecord,
    orig_inst: &InstanceRecord,
    req_ws: &WorkspaceSession,
    req_pane: &str,
    envelope: Envelope,
) -> Option<DshReplyNotifyResult> {
    let is_dsh = orig_inst.kind.eq_ignore_ascii_case("dsh")
        || orig_inst.incarnation_kind == "dsh_acp"
        || state.dsh.has_binding_for(req_ws, req_pane)
        || state.dsh.is_known_dsh_instance(&orig_inst.instance_id)
        || state
            .dsh
            .has_deferred_reattach_for_instance(&orig_inst.instance_id);
    if !is_dsh {
        return None;
    }
    Some(
        state
            .dsh
            .notify_or_enqueue_reply(state, job, orig_session, orig_inst, req_pane, envelope),
    )
}

/// If `target` is a bound `dsh` instance, apply the card patch inside `DshManager` without faking
/// host `reported=true` or writing to host labels.
pub fn update_card_if_dsh(
    state: &DaemonState,
    target: &VerifiedInstance,
    patch: &CardPatch,
) -> Option<HostResult<HostAgent>> {
    let is_dsh = target.kind.eq_ignore_ascii_case("dsh")
        || target.incarnation.kind == "dsh_acp"
        || state.dsh.has_binding_for(&target.session, &target.pane_id);
    if !is_dsh {
        return None;
    }
    Some(state.dsh.update_card(
        state,
        target,
        patch.full_name.as_deref(),
        patch.short.clone(),
        patch.role.clone(),
        patch.doing.clone(),
    ))
}

/// Live ACP-only observation for `peek` / `peek_agent` / `answer` / `answer_dialog` on a `dsh`
/// instance (ZERO `read_screen`, ZERO pane keys, strictly RAM-only).
pub struct DshAcpPeekObservation {
    pub status: String,
    pub host_seq: Option<i64>,
    pub screen: ScreenAssessment,
    pub lines: Vec<String>,
    pub blocking: Option<ExtractedBlockingLocation>,
    pub answerable_meta: Option<(ScreenPromptKind, Vec<String>, String)>,
    pub block_reason: Option<String>,
}

fn acp_permission_allowed_actions(perm: &AcpPendingPermission) -> Vec<String> {
    let mut actions: Vec<String> = Vec::new();
    for idx in 1..=perm.options.len().min(9) {
        actions.push(idx.to_string());
    }
    if perm
        .options
        .iter()
        .any(|o| o.kind == "allow_once" || o.option_id == "allow-once")
    {
        actions.push("yes".to_string());
    }
    if perm
        .options
        .iter()
        .any(|o| o.kind == "allow_always" || o.option_id == "allow-always")
    {
        actions.push("always".to_string());
    }
    if perm
        .options
        .iter()
        .any(|o| o.kind == "reject_once" || o.option_id == "reject-once")
    {
        actions.push("no".to_string());
    }
    actions.push("cancel".to_string());
    actions
}

fn acp_permission_fingerprint(acp_session_id: &str, perm: &AcpPendingPermission) -> String {
    let material = json!({
        "acp_session_id": acp_session_id,
        "request_id": perm.request_id,
        "tool_call_id": perm.tool_call_id,
        "tool_title": perm.tool_title,
        "options": perm.options,
    });
    let bytes = serde_json::to_vec(&material).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut hex_str = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_str, "{b:02x}");
    }
    hex_str
}

fn map_choice_to_acp_permission(
    perm: &AcpPendingPermission,
    canonical_choice: &str,
) -> Result<AcpPermissionOutcome, PatmatError> {
    match canonical_choice {
        "cancel" => Ok(AcpPermissionOutcome::Cancelled),
        "yes" => perm
            .options
            .iter()
            .find(|o| o.kind == "allow_once" || o.option_id == "allow-once")
            .map(|o| AcpPermissionOutcome::Selected {
                option_id: o.option_id.clone(),
            })
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "pending dsh ACP approval does not advertise an allow-once option",
                )
                .with_stage("answer")
            }),
        "always" => perm
            .options
            .iter()
            .find(|o| o.kind == "allow_always" || o.option_id == "allow-always")
            .map(|o| AcpPermissionOutcome::Selected {
                option_id: o.option_id.clone(),
            })
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "pending dsh ACP approval does not advertise an allow-always option",
                )
                .with_stage("answer")
            }),
        "no" => perm
            .options
            .iter()
            .find(|o| o.kind == "reject_once" || o.option_id == "reject-once")
            .map(|o| AcpPermissionOutcome::Selected {
                option_id: o.option_id.clone(),
            })
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "pending dsh ACP approval does not advertise a reject-once option",
                )
                .with_stage("answer")
            }),
        num => {
            let idx = num.parse::<usize>().ok().filter(|&n| n >= 1);
            let opt = idx.and_then(|n| perm.options.get(n - 1));
            opt.map(|o| AcpPermissionOutcome::Selected {
                option_id: o.option_id.clone(),
            })
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "selected option index is out of range for pending dsh ACP approval",
                )
                .with_stage("answer")
            })
        }
    }
}

/// Observe live ACP status and any pending `session/request_permission` prompt for a bound `dsh`
/// instance strictly over ACP (ZERO `read_screen`, ZERO pane keys, NEVER auto-approves).
pub fn observe_acp_blocking(
    state: &DaemonState,
    target: &HostAddress,
) -> Result<DshAcpPeekObservation, PatmatError> {
    let Some(sess) = state.dsh.get_session(
        target.session.host,
        &target.session.endpoint,
        &target.pane_id,
    ) else {
        return Err(PatmatError::new(
            ErrorCode::TargetGone,
            format!(
                "dsh instance on {} ({}) is no longer live",
                target.pane_id,
                target.session.host.as_str()
            ),
        )
        .with_stage("peek")
        .with_host(target.session.host.as_str()));
    };
    let binding = state.dsh.verify_live(state, &sess)?;
    let acp_state = sess.acp.status();
    let status = acp_state.roster_status().to_string();
    let host_seq = i64::try_from(sess.acp.state_change_seq()).ok();
    let pending = sess.acp.pending_permission();

    if let Some(perm) = pending {
        let allowed_actions = acp_permission_allowed_actions(&perm);
        let fp = acp_permission_fingerprint(&binding.acp_session_id, &perm);
        let mut lines = vec![
            format!("dsh ACP approval required: {}", perm.tool_title),
            format!("tool_call_id: {}", perm.tool_call_id),
        ];
        for (i, opt) in perm.options.iter().enumerate() {
            lines.push(format!("{}. {} ({})", i + 1, opt.label, opt.option_id));
        }
        let line_end = lines.len();
        let blocking = ExtractedBlockingLocation {
            kind: ScreenPromptKind::Approval,
            requires_human: false,
            parent_answerable: true,
            line_start: Some(1),
            line_end: Some(line_end),
            location: "acp_permission".to_string(),
        };
        let screen = ScreenAssessment {
            input_state: InputState::Unknown,
            prompt_kind: ScreenPromptKind::Approval,
            has_placeholder: false,
            multiline_draft: false,
            recognizable: true,
            active_work: false,
        };
        Ok(DshAcpPeekObservation {
            status,
            host_seq,
            screen,
            lines,
            blocking: Some(blocking),
            answerable_meta: Some((ScreenPromptKind::Approval, allowed_actions, fp)),
            block_reason: Some("approval".to_string()),
        })
    } else {
        let active_work = status == "working";
        let lines = vec![format!("dsh ACP status: {status}")];
        let screen = ScreenAssessment {
            input_state: if active_work {
                InputState::Unknown
            } else {
                InputState::Empty
            },
            prompt_kind: ScreenPromptKind::None,
            has_placeholder: false,
            multiline_draft: false,
            recognizable: true,
            active_work,
        };
        Ok(DshAcpPeekObservation {
            status,
            host_seq,
            screen,
            lines,
            blocking: None,
            answerable_meta: None,
            block_reason: None,
        })
    }
}

/// Answer a verified live `session/request_permission` prompt on a bound `dsh` instance strictly
/// over ACP JSON-RPC (ZERO pane key injections, NEVER auto-approves).
pub fn respond_permission_acp(
    state: &DaemonState,
    target: &VerifiedInstance,
    expected_fingerprint: &str,
    canonical_choice: &str,
) -> Result<(), PatmatError> {
    let Some(sess) = state.dsh.get_session(
        target.session.host,
        &target.session.endpoint,
        &target.pane_id,
    ) else {
        let code = if state.dsh.is_known_dsh_instance(&target.instance_id) {
            ErrorCode::TargetGone
        } else {
            ErrorCode::ClientUnsupported
        };
        return Err(PatmatError::new(
            code,
            format!(
                "dsh instance on {} has no active ACP session",
                target.pane_id
            ),
        )
        .with_stage("answer")
        .with_host(target.session.host.as_str()));
    };
    let binding = state.dsh.verify_live(state, &sess)?;
    if binding.instance_id != target.instance_id || binding.incarnation != target.incarnation {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "dsh instance on {} changed before ACP permission answer",
                target.pane_id
            ),
        )
        .with_stage("answer")
        .with_host(target.session.host.as_str()));
    }
    let Some(perm) = sess.acp.pending_permission() else {
        return Err(PatmatError::new(
            ErrorCode::OperationConflict,
            "dsh ACP approval prompt is no longer pending",
        )
        .with_stage("answer")
        .with_host(target.session.host.as_str()));
    };
    let live_fp = acp_permission_fingerprint(&binding.acp_session_id, &perm);
    if live_fp != expected_fingerprint {
        return Err(PatmatError::new(
            ErrorCode::OperationConflict,
            "dsh ACP approval prompt changed before answer; inspect again before answering",
        )
        .with_stage("answer")
        .with_host(target.session.host.as_str()));
    }
    let outcome = map_choice_to_acp_permission(&perm, canonical_choice)?;
    sess.acp
        .respond_permission(&perm.request_id, outcome)
        .map_err(|e| {
            e.with_stage("answer")
                .with_host(target.session.host.as_str())
        })
}

/// Interrupt an active or blocked turn on a `dsh` instance strictly via ACP `session/cancel`
/// (ZERO pane `ctrl+c`, keeping the ACP session alive!), or delegate to `adapter.interrupt_turn`.
pub fn interrupt_turn_or_host(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    target: &VerifiedInstance,
) -> HostResult<InterruptEvidence> {
    if !is_dsh_target(state, target) {
        return adapter.interrupt_turn(target);
    }
    let Some(sess) = state.dsh.get_session(
        target.session.host,
        &target.session.endpoint,
        &target.pane_id,
    ) else {
        let code = if state.dsh.is_known_dsh_instance(&target.instance_id) {
            ErrorCode::TargetGone
        } else {
            ErrorCode::ClientUnsupported
        };
        return Err(PatmatError::new(
            code,
            format!(
                "dsh instance on {} ({}) has no active ACP session",
                target.pane_id,
                target.session.host.as_str()
            ),
        )
        .with_stage("interrupt")
        .with_host(target.session.host.as_str()));
    };
    let binding = state.dsh.verify_live(state, &sess)?;
    if binding.instance_id != target.instance_id || binding.incarnation != target.incarnation {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "dsh instance on {} changed before ACP interrupt",
                target.pane_id
            ),
        )
        .with_stage("interrupt")
        .with_host(target.session.host.as_str()));
    }
    match sess.acp.status() {
        AcpSessionState::Idle => Ok(InterruptEvidence {
            outcome: HostInterruptOutcome::Stopped,
            key: Some("acp:session/cancel".to_string()),
        }),
        AcpSessionState::Closed { .. } => Ok(InterruptEvidence {
            outcome: HostInterruptOutcome::Exited,
            key: Some("acp:session/cancel".to_string()),
        }),
        AcpSessionState::Working | AcpSessionState::BlockedApproval { .. } => {
            sess.acp.cancel_turn(&binding.acp_session_id).map_err(|e| {
                e.with_stage("interrupt")
                    .with_host(target.session.host.as_str())
            })?;
            let after = sess
                .acp
                .wait_until_idle_or_closed(Duration::from_millis(50));
            let outcome = match after {
                AcpSessionState::Idle => HostInterruptOutcome::Stopped,
                AcpSessionState::Closed { .. } => HostInterruptOutcome::Exited,
                AcpSessionState::Working | AcpSessionState::BlockedApproval { .. } => {
                    HostInterruptOutcome::SignalSent
                }
            };
            Ok(InterruptEvidence {
                outcome,
                key: Some("acp:session/cancel".to_string()),
            })
        }
    }
}

/// Steer a `dsh` sub-agent strictly over ACP `session/prompt` when idle (`awaiting_reply`), or
/// report truthful ACP single-in-flight `Unsupported` when working (ZERO pane input writes!).
pub fn steer_or_host(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    target: &VerifiedInstance,
    envelope: &Envelope,
    live_status: &str,
) -> HostResult<SteerEvidence> {
    if !is_dsh_target(state, target) {
        return adapter.steer(target, envelope, live_status);
    }
    let Some(sess) = state.dsh.get_session(
        target.session.host,
        &target.session.endpoint,
        &target.pane_id,
    ) else {
        let code = if state.dsh.is_known_dsh_instance(&target.instance_id) {
            ErrorCode::TargetGone
        } else {
            ErrorCode::ClientUnsupported
        };
        return Err(PatmatError::new(
            code,
            format!(
                "dsh instance on {} ({}) has no active ACP session",
                target.pane_id,
                target.session.host.as_str()
            ),
        )
        .with_stage("steer")
        .with_host(target.session.host.as_str()));
    };
    let binding = state.dsh.verify_live(state, &sess)?;
    if binding.instance_id != target.instance_id || binding.incarnation != target.incarnation {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "dsh instance on {} changed before ACP steer",
                target.pane_id
            ),
        )
        .with_stage("steer")
        .with_host(target.session.host.as_str()));
    }
    match sess.acp.status() {
        AcpSessionState::Closed { .. } => Err(PatmatError::new(
            ErrorCode::TargetGone,
            format!("dsh instance on {} exited before steer", target.pane_id),
        )
        .with_stage("steer")
        .with_host(target.session.host.as_str())),
        AcpSessionState::BlockedApproval { .. } => Err(PatmatError::new(
            ErrorCode::Blocked,
            "dsh ACP session is blocked waiting for approval; resolve with `patmat peek` + `patmat answer` before steering.",
        )
        .with_stage("steer")
        .with_host(target.session.host.as_str())),
        AcpSessionState::Working => Ok(SteerEvidence {
            status: SteerStatus::Unsupported,
            host_code: Some("acp_single_inflight".to_string()),
            detail: "dsh ACP supports a single in-flight prompt at a time; wait until awaiting_reply or stop the turn before steering.".to_string(),
            observed_working: true,
        }),
        AcpSessionState::Idle => {
            let ev = state.dsh.deliver_acp(state, target, envelope)?;
            match ev.classification.delivery {
                DeliveryState::Delivered => Ok(SteerEvidence {
                    status: SteerStatus::Injected,
                    host_code: None,
                    detail: "Delivered supplementary steer over dsh ACP session.".to_string(),
                    observed_working: true,
                }),
                DeliveryState::Failed => Err(PatmatError::new(
                    ev.classification
                        .error_code
                        .unwrap_or(ErrorCode::DeliveryFailed),
                    ev.classification.message,
                )
                .with_stage("steer")
                .with_host(target.session.host.as_str())
                .with_delivery(DeliveryCertainty::Failed)),
                DeliveryState::Unknown | DeliveryState::Queued | DeliveryState::Sending => {
                    Ok(SteerEvidence {
                        status: SteerStatus::Unknown,
                        host_code: ev.classification.host_code,
                        detail: ev.classification.message,
                        observed_working: false,
                    })
                }
            }
        }
    }
}

/// Ownership-verified dismissal/close for a formal `dsh` ACP instance (never touches replacement
/// instances!), or delegate to `adapter.dismiss` for non-`dsh` targets.
pub fn close_formal_or_host(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    target: &VerifiedInstance,
    expected_owner_kind: ExecutionOwnerKind,
    spec: &DismissSpec,
) -> HostResult<CloseEvidence> {
    if !is_dsh_target(state, target) {
        return adapter.dismiss(target, spec);
    }
    state.dsh.close_formal_instance_checked(
        state,
        &target.instance_id,
        expected_owner_kind,
        target.session.host,
        &target.session.endpoint,
        &target.session.host_generation,
        &target.pane_id,
        &target.incarnation,
        spec.created_tab_id.as_deref(),
    )
}

/// Ownership-verified dismissal for a `dsh` sub-agent (never touches replacement instances!), or
/// delegate to `adapter.dismiss`.
pub fn dismiss_or_host(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    target: &VerifiedInstance,
    spec: &DismissSpec,
) -> HostResult<CloseEvidence> {
    close_formal_or_host(
        state,
        adapter,
        target,
        ExecutionOwnerKind::ManagedSubAgent,
        spec,
    )
}

/// Internal `Method::Selftest` RPC actions for Daemon-held `dsh` and S4 selftest orchestration.
/// Restricted strictly to kernel-verified `patmat-rs` selftest coordinators holding an active
/// short-lived run authorization (F3; NEVER exposed as an MCP tool).
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::enum_variant_names)]
pub enum SelftestDshAction {
    /// Mint a short-lived selftest run authorization bound to `run_id`, kernel-verified
    /// coordinator process, allowed hosts/ops, and verified isolated workspace root (F3).
    RunBegin(Box<SelftestRunBeginRequest>),
    /// Explicitly revoke a selftest run authorization and close any bindings still owned by it.
    RunEnd {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
    },
    /// Register an isolated host pane/resource created by the coordinator under `run_id`.
    RunRegisterResource {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
        host: HostKind,
        endpoint: String,
        host_generation: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        core_id: Option<String>,
        pane_id: String,
        #[serde(default = "default_resource_kind")]
        kind: String,
    },
    /// Recover full resource ownership and per-run delivery audit for `run_id` (F10b).
    RunResources {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
    },
    DshLaunch(Box<DshLaunchRequest>),
    DshPrompt {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
        host: HostKind,
        endpoint: String,
        pane_id: String,
        prompt: String,
        #[serde(default)]
        wait_complete: bool,
        #[serde(default = "default_prompt_timeout_secs")]
        timeout_secs: u64,
    },
    DshEvents {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
        host: HostKind,
        endpoint: String,
        pane_id: String,
    },
    DshClose {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
        host: HostKind,
        endpoint: String,
        pane_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_instance_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_host_generation: Option<String>,
    },
    DshList {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
    },
    /// Strictly read-only roster observation for a bound `dsh` test pane owned by `run_id` (MF-01, F3).
    DshWho {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
        host: HostKind,
        endpoint: String,
        pane_id: String,
    },
    /// Strictly read-only per-run delivery audit returning real ACP delivery, forbidden
    /// pane-input attempt, and pane-input write counters scoped to `run_id` (F10a).
    DshAudit {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
    },
    /// Strictly read-only request result observation for a bound `dsh` test pane enforcing BOTH
    /// run/instance ownership (F3) AND Q16 participant authorization (MF-01).
    DshGetResult {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
        host: HostKind,
        endpoint: String,
        pane_id: String,
        ask_id: String,
        #[serde(default)]
        wait_seconds: u64,
    },
    /// Strictly read-only per-`ask_id` waiter-count observation for selftest S4 verification
    /// (Codex ruling #221, F3). Enforces run ownership + bound instance + Q16 participant auth.
    AskWaiterCount {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
        ask_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller: Option<CallerClaims>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<HostKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pane_id: Option<String>,
    },
    /// Selftest-only participant-authenticated wait observation for an ask whose host delivery
    /// was `unknown` AFTER attributed receipt was already verified on the responder (Codex ruling
    /// #221, F3). Ordinary `get_result` retains its immediate-return `delivery=unknown` semantics.
    ObservePendingWait {
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
        ask_id: String,
        wait_seconds: u64,
        attributed_receipt_verified: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller: Option<CallerClaims>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<HostKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pane_id: Option<String>,
    },
}

fn default_prompt_timeout_secs() -> u64 {
    60
}

fn default_resource_kind() -> String {
    "ordinary_pane".to_string()
}

impl fmt::Debug for SelftestDshAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SelftestDshAction::RunBegin(req) => f.debug_tuple("RunBegin").field(req).finish(),
            SelftestDshAction::RunEnd { run_id, auth_token } => f
                .debug_struct("RunEnd")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .finish(),
            SelftestDshAction::RunRegisterResource {
                run_id,
                auth_token,
                host,
                endpoint,
                host_generation,
                core_id,
                pane_id,
                kind,
            } => f
                .debug_struct("RunRegisterResource")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .field("host", host)
                .field("endpoint", endpoint)
                .field("host_generation", host_generation)
                .field("core_id", core_id)
                .field("pane_id", pane_id)
                .field("kind", kind)
                .finish(),
            SelftestDshAction::RunResources { run_id, auth_token } => f
                .debug_struct("RunResources")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .finish(),
            SelftestDshAction::DshLaunch(req) => f.debug_tuple("DshLaunch").field(req).finish(),
            SelftestDshAction::DshPrompt {
                run_id,
                auth_token,
                host,
                endpoint,
                pane_id,
                prompt,
                wait_complete,
                timeout_secs,
            } => f
                .debug_struct("DshPrompt")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .field("host", host)
                .field("endpoint", endpoint)
                .field("pane_id", pane_id)
                .field("prompt", prompt)
                .field("wait_complete", wait_complete)
                .field("timeout_secs", timeout_secs)
                .finish(),
            SelftestDshAction::DshEvents {
                run_id,
                auth_token,
                host,
                endpoint,
                pane_id,
            } => f
                .debug_struct("DshEvents")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .field("host", host)
                .field("endpoint", endpoint)
                .field("pane_id", pane_id)
                .finish(),
            SelftestDshAction::DshClose {
                run_id,
                auth_token,
                host,
                endpoint,
                pane_id,
                expected_instance_id,
                expected_host_generation,
            } => f
                .debug_struct("DshClose")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .field("host", host)
                .field("endpoint", endpoint)
                .field("pane_id", pane_id)
                .field("expected_instance_id", expected_instance_id)
                .field("expected_host_generation", expected_host_generation)
                .finish(),
            SelftestDshAction::DshList { run_id, auth_token } => f
                .debug_struct("DshList")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .finish(),
            SelftestDshAction::DshWho {
                run_id,
                auth_token,
                host,
                endpoint,
                pane_id,
            } => f
                .debug_struct("DshWho")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .field("host", host)
                .field("endpoint", endpoint)
                .field("pane_id", pane_id)
                .finish(),
            SelftestDshAction::DshAudit { run_id, auth_token } => f
                .debug_struct("DshAudit")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .finish(),
            SelftestDshAction::DshGetResult {
                run_id,
                auth_token,
                host,
                endpoint,
                pane_id,
                ask_id,
                wait_seconds,
            } => f
                .debug_struct("DshGetResult")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .field("host", host)
                .field("endpoint", endpoint)
                .field("pane_id", pane_id)
                .field("ask_id", ask_id)
                .field("wait_seconds", wait_seconds)
                .finish(),
            SelftestDshAction::AskWaiterCount {
                run_id,
                auth_token,
                ask_id,
                caller,
                host,
                endpoint,
                pane_id,
            } => f
                .debug_struct("AskWaiterCount")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .field("ask_id", ask_id)
                .field("caller", caller)
                .field("host", host)
                .field("endpoint", endpoint)
                .field("pane_id", pane_id)
                .finish(),
            SelftestDshAction::ObservePendingWait {
                run_id,
                auth_token,
                ask_id,
                wait_seconds,
                attributed_receipt_verified,
                caller,
                host,
                endpoint,
                pane_id,
            } => f
                .debug_struct("ObservePendingWait")
                .field("run_id", run_id)
                .field("auth_token", &auth_token.as_ref().map(|_| "<redacted>"))
                .field("ask_id", ask_id)
                .field("wait_seconds", wait_seconds)
                .field("attributed_receipt_verified", attributed_receipt_verified)
                .field("caller", caller)
                .field("host", host)
                .field("endpoint", endpoint)
                .field("pane_id", pane_id)
                .finish(),
        }
    }
}

/// Verify that `run_id` owns the bound `dsh` instance on `(host, endpoint, pane_id)`, that the
/// live session is still the EXACT same bound instance (not replaced), and that the binding passes
/// live kernel/host verification.
fn require_verified_owned_dsh_session(
    state: &DaemonState,
    run_id: &str,
    host: HostKind,
    endpoint: &str,
    pane_id: &str,
    verify_host_live: bool,
) -> Result<(Arc<lifecycle::ManagedDshSession>, DshHostBinding), RpcError> {
    let grant = state
        .dsh
        .require_owned_binding(run_id, host, endpoint, pane_id)
        .map_err(|e| RpcError::application(&e))?;
    let Some(sess) = state.dsh.get_session(host, endpoint, pane_id) else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "no live bound dsh instance on {} ({pane_id})",
                    host.as_str()
                ),
            )
            .with_stage("identity")
            .with_host(host.as_str()),
        ));
    };
    let binding = if verify_host_live {
        state
            .dsh
            .verify_live(state, &sess)
            .map_err(|e| RpcError::application(&e))?
    } else {
        sess.snapshot_binding()
    };
    if !grant.matches_binding(&binding) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "bound dsh instance on {} ({pane_id}) was replaced; run {run_id} is not authorized for the replacement instance",
                    host.as_str()
                ),
            )
            .with_stage("auth")
            .with_host(host.as_str()),
        ));
    }
    Ok((sess, binding))
}

pub fn handle_selftest_dsh_rpc(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    peer_fd: RawIpcHandle,
    params: Value,
) -> Result<Value, RpcError> {
    if client_kind != ClientKind::Selftest {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::AuthDenied,
                "selftest IPC method is restricted to client_kind=selftest",
            )
            .with_stage("auth"),
        ));
    }

    // F3: Verify kernel peer UID + PID + process creation time + trusted `patmat-rs` executable
    // identity BEFORE parsing action parameters or executing ANY selftest operation.
    let verified_peer = verify_selftest_peer(state, peer).map_err(|e| RpcError::application(&e))?;

    let action: SelftestDshAction = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid selftest params: {e}"),
        )
    })?;

    match action {
        SelftestDshAction::RunBegin(req) => {
            let res = state
                .dsh
                .begin_selftest_run(state, verified_peer, *req)
                .map_err(|e| RpcError::application(&e))?;
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::RunEnd { run_id, auth_token } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::RunEnd,
                )
                .map_err(|e| RpcError::application(&e))?;
            let closed_bindings = state.dsh.revoke_selftest_run(state, &authorized_run);
            Ok(json!({
                "revoked": true,
                "run_id": authorized_run,
                "closed_bindings": closed_bindings,
            }))
        }
        SelftestDshAction::RunRegisterResource {
            run_id,
            auth_token,
            host,
            endpoint,
            host_generation,
            core_id,
            pane_id,
            kind,
        } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::RegisterResource,
                )
                .map_err(|e| RpcError::application(&e))?;
            state
                .dsh
                .register_selftest_resource(
                    &authorized_run,
                    host,
                    &endpoint,
                    &host_generation,
                    core_id,
                    &pane_id,
                    &kind,
                )
                .map_err(|e| RpcError::application(&e))?;
            Ok(json!({ "registered": true, "run_id": authorized_run }))
        }
        SelftestDshAction::RunResources { run_id, auth_token } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::RunResources,
                )
                .map_err(|e| RpcError::application(&e))?;
            let res = state.dsh.run_resources(&authorized_run).ok_or_else(|| {
                RpcError::application(
                    &PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!("selftest run {authorized_run} is not active"),
                    )
                    .with_stage("auth"),
                )
            })?;
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::DshLaunch(mut req) => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    req.run_id.as_deref(),
                    req.auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::DshLaunch,
                )
                .map_err(|e| RpcError::application(&e))?;
            // F3: Validate isolated workspace root, host scope, existing-auth permission, and
            // cross-run pane exclusivity BEFORE entering mutation or launching any host command,
            // and propagate the verified canonical paths onto `req` to eliminate check-to-use drift.
            let verified_paths = state
                .dsh
                .verify_launch_scope_for_run(&authorized_run, &req)
                .map_err(|e| RpcError::application(&e))?;
            req.cwd = verified_paths
                .cwd
                .into_os_string()
                .into_string()
                .map_err(|_| {
                    RpcError::application(
                        &PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "verified dsh cwd is not valid UTF-8",
                        )
                        .with_stage("auth")
                        .with_host(req.host.as_str()),
                    )
                })?;
            req.dsh_home = verified_paths
                .dsh_home
                .into_os_string()
                .into_string()
                .map_err(|_| {
                    RpcError::application(
                        &PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "verified dsh_home is not valid UTF-8",
                        )
                        .with_stage("auth")
                        .with_host(req.host.as_str()),
                    )
                })?;
            req.isolated_home = verified_paths
                .isolated_home
                .map(|p| {
                    p.into_os_string().into_string().map_err(|_| {
                        RpcError::application(
                            &PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "verified isolated_home is not valid UTF-8",
                            )
                            .with_stage("auth")
                            .with_host(req.host.as_str()),
                        )
                    })
                })
                .transpose()?;
            req.run_id = Some(authorized_run);
            let _guard = state
                .try_enter_mutation()
                .map_err(|e| RpcError::application(&e))?;
            let summary = state
                .dsh
                .launch_and_bind(state, *req)
                .map_err(|e| RpcError::application(&e))?;
            serde_json::to_value(summary)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::DshPrompt {
            run_id,
            auth_token,
            host,
            endpoint,
            pane_id,
            prompt,
            wait_complete,
            timeout_secs,
        } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::DshPrompt,
                )
                .map_err(|e| RpcError::application(&e))?;
            let _ = require_verified_owned_dsh_session(
                state,
                &authorized_run,
                host,
                &endpoint,
                &pane_id,
                false,
            )?;
            let _guard = state
                .try_enter_mutation()
                .map_err(|e| RpcError::application(&e))?;
            let snap = state
                .dsh
                .send_selftest_prompt(
                    state,
                    host,
                    &endpoint,
                    &pane_id,
                    &prompt,
                    wait_complete,
                    Duration::from_secs(timeout_secs.clamp(1, 300)),
                )
                .map_err(|e| RpcError::application(&e))?;
            serde_json::to_value(snap)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::DshEvents {
            run_id,
            auth_token,
            host,
            endpoint,
            pane_id,
        } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::DshEvents,
                )
                .map_err(|e| RpcError::application(&e))?;
            let (sess, _binding) = require_verified_owned_dsh_session(
                state,
                &authorized_run,
                host,
                &endpoint,
                &pane_id,
                false,
            )?;
            serde_json::to_value(sess.snapshot_with_queue())
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::DshClose {
            run_id,
            auth_token,
            host,
            endpoint,
            pane_id,
            expected_instance_id,
            expected_host_generation,
        } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::DshClose,
                )
                .map_err(|e| RpcError::application(&e))?;
            let _guard = state
                .try_enter_mutation()
                .map_err(|e| RpcError::application(&e))?;
            let outcome = state
                .dsh
                .close_binding_checked(
                    state,
                    &authorized_run,
                    host,
                    &endpoint,
                    &pane_id,
                    expected_instance_id.as_deref(),
                    expected_host_generation.as_deref(),
                )
                .map_err(|e| RpcError::application(&e))?;
            serde_json::to_value(outcome)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::DshList { run_id, auth_token } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::DshList,
                )
                .map_err(|e| RpcError::application(&e))?;
            let mut live = Vec::new();
            for grant in state.dsh.owned_binding_grants(&authorized_run) {
                if let Some(sess) =
                    state
                        .dsh
                        .get_session(grant.host, &grant.endpoint, &grant.pane_id)
                {
                    if let Ok(b) = state.dsh.verify_live(state, &sess) {
                        if grant.matches_binding(&b) {
                            live.push(json!({
                                "run_id": authorized_run,
                                "host": b.host.as_str(),
                                "session_name": b.session_name,
                                "endpoint": normalize_endpoint(&b.endpoint),
                                "pane_id": b.pane_id,
                                "full_name": b.full_name,
                                "instance_id": b.instance_id,
                                "acp_session_id": b.acp_session_id,
                                "dsh_pid": b.dsh_pid,
                                "status": sess.acp.status().roster_status(),
                                "pending_notifications": sess.reply_queue.pending_count(),
                            }));
                        }
                    }
                }
            }
            let audit = state
                .dsh
                .delivery_audit_for_run(&authorized_run)
                .unwrap_or_default();
            Ok(json!({
                "run_id": authorized_run,
                "bindings": live,
                "acp_deliveries": audit.acp_deliveries,
                "pane_input_writes": audit.pane_input_writes,
                "forbidden_pane_input_attempts": audit.forbidden_pane_input_attempts,
            }))
        }
        SelftestDshAction::DshAudit { run_id, auth_token } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::DshAudit,
                )
                .map_err(|e| RpcError::application(&e))?;
            let audit = state
                .dsh
                .delivery_audit_for_run(&authorized_run)
                .unwrap_or_default();
            serde_json::to_value(audit)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        SelftestDshAction::DshWho {
            run_id,
            auth_token,
            host,
            endpoint,
            pane_id,
        } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::DshWho,
                )
                .map_err(|e| RpcError::application(&e))?;
            handle_dsh_who_readonly(state, &authorized_run, host, &endpoint, &pane_id)
        }
        SelftestDshAction::DshGetResult {
            run_id,
            auth_token,
            host,
            endpoint,
            pane_id,
            ask_id,
            wait_seconds,
        } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::DshGetResult,
                )
                .map_err(|e| RpcError::application(&e))?;
            handle_dsh_get_result_readonly(
                state,
                &authorized_run,
                host,
                &endpoint,
                &pane_id,
                &ask_id,
                wait_seconds,
                peer_fd,
            )
        }
        SelftestDshAction::AskWaiterCount {
            run_id,
            auth_token,
            ask_id,
            caller,
            host,
            endpoint,
            pane_id,
        } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::AskWaiterCount,
                )
                .map_err(|e| RpcError::application(&e))?;
            handle_selftest_ask_waiter_count(
                state,
                &authorized_run,
                peer,
                &ask_id,
                caller.as_ref(),
                host,
                endpoint.as_deref(),
                pane_id.as_deref(),
            )
        }
        SelftestDshAction::ObservePendingWait {
            run_id,
            auth_token,
            ask_id,
            wait_seconds,
            attributed_receipt_verified,
            caller,
            host,
            endpoint,
            pane_id,
        } => {
            let authorized_run = state
                .dsh
                .authorize_selftest_op(
                    state,
                    run_id.as_deref(),
                    auth_token.as_deref(),
                    &verified_peer,
                    SelftestOp::ObservePendingWait,
                )
                .map_err(|e| RpcError::application(&e))?;
            handle_selftest_observe_pending_wait(
                state,
                &authorized_run,
                peer,
                peer_fd,
                &ask_id,
                wait_seconds,
                attributed_receipt_verified,
                caller.as_ref(),
                host,
                endpoint.as_deref(),
                pane_id.as_deref(),
            )
        }
    }
}

fn handle_dsh_who_readonly(
    state: &DaemonState,
    run_id: &str,
    host: HostKind,
    endpoint: &str,
    pane_id: &str,
) -> Result<Value, RpcError> {
    let (_sess, binding) =
        require_verified_owned_dsh_session(state, run_id, host, endpoint, pane_id, true)?;
    let ws = WorkspaceSession {
        host: binding.host,
        session_name: binding.session_name.clone(),
        endpoint: binding.endpoint.clone(),
        host_generation: binding.host_generation.clone(),
    };
    let raw_agents = state
        .adapter(binding.host)
        .roster(&ws, now_utc_ms())
        .map_err(|e| RpcError::application(&e))?;
    let merged = augment_roster(state, &ws, raw_agents);
    let agents: Vec<Value> = merged
        .into_iter()
        .filter(|a| a.listed)
        .map(|a| a.raw)
        .collect();
    let res = WhoResult {
        me: Some(binding.pane_id),
        agents,
        session: SessionSummary {
            host: ws.host,
            name: Some(ws.session_name),
            endpoint: Some(ws.endpoint),
        },
        scope: patmat_core::roster::RosterScope::All,
        query: Vec::new(),
        matches: Vec::new(),
        ambiguous: false,
        no_match: None,
        orphans_only: false,
        capacity: None,
        orphan_reservations: Vec::new(),
        warnings: Vec::new(),
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn handle_dsh_get_result_readonly(
    state: &DaemonState,
    run_id: &str,
    host: HostKind,
    endpoint: &str,
    pane_id: &str,
    ask_id: &str,
    wait_seconds: u64,
    peer_fd: RawIpcHandle,
) -> Result<Value, RpcError> {
    validate_opaque_id(ask_id).map_err(|e| RpcError::application(&e))?;
    let (_sess, binding) =
        require_verified_owned_dsh_session(state, run_id, host, endpoint, pane_id, true)?;
    let caller_instance_id = binding.instance_id.clone();

    let initial = {
        let store = state.store();
        match store
            .get_ask_record(ask_id)
            .map_err(|e| RpcError::application(&e))?
        {
            Some(rec) => rec,
            None => {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::UnknownId,
                        format!("ask {ask_id} has no durable request record."),
                    )
                    .with_stage("request")
                    .with_host(host.as_str())
                    .with_request_id(ask_id),
                ));
            }
        }
    };

    // Enforce Q16 participant access control (never leak across requesters!).
    let is_requester = initial.from_type == "agent" && initial.from_id == caller_instance_id;
    let is_recipient = initial.to_instance_id == caller_instance_id;
    if !is_requester && !is_recipient {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                format!("caller is not authorized to query request {}.", initial.id),
            )
            .with_stage("auth")
            .with_host(host.as_str())
            .with_request_id(&initial.id),
        ));
    }

    let capped_wait = wait_seconds.min(30);
    if initial.reply.is_some()
        || initial.delivery == "failed"
        || initial.delivery == "unknown"
        || capped_wait == 0
    {
        let res = GetResultResult {
            record: persisted_to_request_record(&initial),
            error: None,
        };
        return serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }

    let sub = state
        .enter_ask_wait(ask_id)
        .map_err(|e| RpcError::application(&e))?;
    let deadline = Instant::now() + Duration::from_secs(capped_wait);

    loop {
        if state.is_stopping() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DaemonStopping,
                    format!("patmat daemon is shutting down while waiting for {ask_id}"),
                )
                .with_stage("daemon")
                .with_host(host.as_str())
                .with_request_id(ask_id),
            ));
        }

        let seen_epoch = sub.epoch();
        let latest = {
            let store = state.store();
            match store
                .get_ask_record(ask_id)
                .map_err(|e| RpcError::application(&e))?
            {
                Some(rec) => rec,
                None => {
                    return Err(RpcError::application(
                        &PatmatError::new(
                            ErrorCode::UnknownId,
                            format!("ask {ask_id} has no durable request record."),
                        )
                        .with_stage("request")
                        .with_host(host.as_str())
                        .with_request_id(ask_id),
                    ));
                }
            }
        };

        if latest.reply.is_some() || latest.delivery == "failed" || latest.delivery == "unknown" {
            let res = GetResultResult {
                record: persisted_to_request_record(&latest),
                error: None,
            };
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }

        if is_peer_disconnected(peer_fd) {
            // Client disconnected/cancelled: RAII drops `sub` and releases waiter slot cleanly
            // WITHOUT cancelling or modifying the ask (matching `get_result.rs:356`).
            return Err(RpcError::application(
                &PatmatError::new(ErrorCode::IpcError, "client disconnected while waiting")
                    .with_stage("wait")
                    .with_host(host.as_str())
                    .with_request_id(ask_id),
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let mut record = persisted_to_request_record(&latest);
            record.timed_out = true;
            let err = PatmatError::new(
                ErrorCode::WaitTimeout,
                format!("Timed out after {capped_wait}s waiting for a reply to {ask_id}."),
            )
            .with_stage("wait")
            .with_host(latest.to_host.as_str())
            .with_request_id(&latest.id)
            .with_operation_id(&latest.operation_id)
            .with_delivery(DeliveryCertainty::Delivered);
            let res = GetResultResult {
                record,
                error: Some(err),
            };
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }

        let _ = sub.wait_timeout(seen_epoch, remaining.min(Duration::from_millis(50)));
    }
}

/// Resolve an authenticated selftest participant (`instance_id`, `HostKind`) strictly read-only,
/// enforcing BOTH run/resource ownership (F3) AND exact live instance verification.
#[allow(clippy::too_many_arguments)]
fn resolve_selftest_participant_readonly(
    state: &DaemonState,
    run_id: &str,
    peer: PeerCreds,
    caller: Option<&CallerClaims>,
    host: Option<HostKind>,
    endpoint: Option<&str>,
    pane_id: Option<&str>,
) -> Result<(String, HostKind), RpcError> {
    if let (Some(h), Some(ep), Some(pane)) = (host, endpoint, pane_id) {
        let (_sess, binding) =
            require_verified_owned_dsh_session(state, run_id, h, ep, pane, true)?;
        return Ok((binding.instance_id, h));
    }

    let Some(claims) = caller else {
        return Err(RpcError::new(
            rpc_code::INVALID_PARAMS,
            "selftest observation requires either caller claims or (host, endpoint, pane_id)",
        ));
    };
    let Some(host_kind) = claims.host else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotInHost,
                "caller claims missing host for selftest observation",
            )
            .with_stage("identity"),
        ));
    };
    let Some(claimed_pane) = claims.pane_id.as_deref().filter(|s| !s.is_empty()) else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller claims missing pane_id for selftest observation",
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    let claimed_ep = match host_kind {
        HostKind::Herdr => claims.socket_path.as_deref().unwrap_or(""),
        HostKind::Hc => claims.hc_terminal_socket.as_deref().unwrap_or("default"),
    };
    // F3: Verify `run_id` explicitly owns this isolated host pane before querying host/store!
    state
        .dsh
        .require_owned_ordinary_pane(run_id, host_kind, claimed_ep, claimed_pane)
        .map_err(|e| RpcError::application(&e))?;
    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);
    let identified = match identify_caller_if_dsh(state, claims, peer.pid, ClientKind::Selftest) {
        Some(res) => res,
        None => adapter.identify_caller(claims, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;
    let Some(caller_pane) = identified.pane_id.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller pane could not be verified",
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    // Re-verify canonical identified endpoint & pane match run ownership too.
    state
        .dsh
        .require_owned_ordinary_pane(
            run_id,
            identified.session.host,
            &identified.session.endpoint,
            &caller_pane,
        )
        .map_err(|e| RpcError::application(&e))?;
    let Some(caller_agent) = identified.agent.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("no verified agent is running in {caller_pane}"),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    let Some(caller_inc) = caller_agent
        .identity_verified
        .then(|| caller_agent.incarnation.clone())
        .flatten()
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("caller in {caller_pane} lacks verified agent incarnation evidence"),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    let store = state.store();
    let Some(inst) = store
        .find_matching_live_instance(
            identified.session.host,
            &identified.session.session_name,
            &identified.session.endpoint,
            &identified.session.host_generation,
            &caller_pane,
            &caller_agent.kind,
            &caller_inc,
            caller_agent.name.as_deref(),
        )
        .map_err(|e| RpcError::application(&e))?
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                "caller has no live recorded instance for this ask",
            )
            .with_stage("auth")
            .with_host(host_kind.as_str()),
        ));
    };
    Ok((inst.instance_id, host_kind))
}

#[allow(clippy::too_many_arguments)]
fn handle_selftest_ask_waiter_count(
    state: &DaemonState,
    run_id: &str,
    peer: PeerCreds,
    ask_id: &str,
    caller: Option<&CallerClaims>,
    host: Option<HostKind>,
    endpoint: Option<&str>,
    pane_id: Option<&str>,
) -> Result<Value, RpcError> {
    validate_opaque_id(ask_id).map_err(|e| RpcError::application(&e))?;
    let (caller_instance_id, host_kind) = resolve_selftest_participant_readonly(
        state, run_id, peer, caller, host, endpoint, pane_id,
    )?;

    let ask = {
        let store = state.store();
        match store
            .get_ask_record(ask_id)
            .map_err(|e| RpcError::application(&e))?
        {
            Some(rec) => rec,
            None => {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::UnknownId,
                        format!("ask {ask_id} has no durable request record."),
                    )
                    .with_stage("request")
                    .with_host(host_kind.as_str())
                    .with_request_id(ask_id),
                ));
            }
        }
    };

    let is_requester = ask.from_type == "agent" && ask.from_id == caller_instance_id;
    let is_recipient = ask.to_instance_id == caller_instance_id;
    if !is_requester && !is_recipient {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "caller is not authorized to observe waiters for request {}.",
                    ask.id
                ),
            )
            .with_stage("auth")
            .with_host(host_kind.as_str())
            .with_request_id(&ask.id),
        ));
    }

    let ask_waiters = state.waiters.waiter_count(&ask.id);
    let active_waiters = state.active_waiters.load(Ordering::SeqCst);
    let rec = persisted_to_request_record(&ask);
    Ok(json!({
        "ask_id": ask.id,
        "ask_waiters": ask_waiters,
        "active_waiters": active_waiters,
        "answer": rec.answer,
        "delivery": rec.delivery,
        "has_reply": ask.reply.is_some(),
    }))
}

#[allow(clippy::too_many_arguments)]
fn handle_selftest_observe_pending_wait(
    state: &DaemonState,
    run_id: &str,
    peer: PeerCreds,
    peer_fd: RawIpcHandle,
    ask_id: &str,
    wait_seconds: u64,
    attributed_receipt_verified: bool,
    caller: Option<&CallerClaims>,
    host: Option<HostKind>,
    endpoint: Option<&str>,
    pane_id: Option<&str>,
) -> Result<Value, RpcError> {
    validate_opaque_id(ask_id).map_err(|e| RpcError::application(&e))?;
    if !attributed_receipt_verified {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "observe_pending_wait requires attributed_receipt_verified=true before blocking on an ask",
            )
            .with_stage("input")
            .with_request_id(ask_id),
        ));
    }
    if wait_seconds == 0 {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "observe_pending_wait requires wait_seconds > 0",
            )
            .with_stage("input")
            .with_request_id(ask_id),
        ));
    }

    let (caller_instance_id, host_kind) = resolve_selftest_participant_readonly(
        state, run_id, peer, caller, host, endpoint, pane_id,
    )?;

    let initial = {
        let store = state.store();
        match store
            .get_ask_record(ask_id)
            .map_err(|e| RpcError::application(&e))?
        {
            Some(rec) => rec,
            None => {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::UnknownId,
                        format!("ask {ask_id} has no durable request record."),
                    )
                    .with_stage("request")
                    .with_host(host_kind.as_str())
                    .with_request_id(ask_id),
                ));
            }
        }
    };

    let is_requester = initial.from_type == "agent" && initial.from_id == caller_instance_id;
    let is_recipient = initial.to_instance_id == caller_instance_id;
    if !is_requester && !is_recipient {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "caller is not authorized to observe request {}.",
                    initial.id
                ),
            )
            .with_stage("auth")
            .with_host(host_kind.as_str())
            .with_request_id(&initial.id),
        ));
    }

    if initial.reply.is_some() || initial.delivery == "failed" {
        let res = GetResultResult {
            record: persisted_to_request_record(&initial),
            error: None,
        };
        return serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }

    let capped_wait = wait_seconds.min(30);
    let sub = state
        .enter_ask_wait(ask_id)
        .map_err(|e| RpcError::application(&e))?;
    let deadline = Instant::now() + Duration::from_secs(capped_wait);

    loop {
        if state.is_stopping() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DaemonStopping,
                    format!("patmat daemon is shutting down while waiting for {ask_id}"),
                )
                .with_stage("daemon")
                .with_host(host_kind.as_str())
                .with_request_id(ask_id),
            ));
        }

        let seen_epoch = sub.epoch();
        let latest = {
            let store = state.store();
            match store
                .get_ask_record(ask_id)
                .map_err(|e| RpcError::application(&e))?
            {
                Some(rec) => rec,
                None => {
                    return Err(RpcError::application(
                        &PatmatError::new(
                            ErrorCode::UnknownId,
                            format!("ask {ask_id} has no durable request record."),
                        )
                        .with_stage("request")
                        .with_host(host_kind.as_str())
                        .with_request_id(ask_id),
                    ));
                }
            }
        };

        if latest.reply.is_some() || latest.delivery == "failed" {
            let res = GetResultResult {
                record: persisted_to_request_record(&latest),
                error: None,
            };
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }

        if is_peer_disconnected(peer_fd) {
            return Err(RpcError::application(
                &PatmatError::new(ErrorCode::IpcError, "client disconnected while waiting")
                    .with_stage("wait")
                    .with_host(host_kind.as_str())
                    .with_request_id(ask_id),
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let mut record = persisted_to_request_record(&latest);
            record.timed_out = true;
            let err = PatmatError::new(
                ErrorCode::WaitTimeout,
                format!("Timed out after {capped_wait}s waiting for a reply to {ask_id}."),
            )
            .with_stage("wait")
            .with_host(latest.to_host.as_str())
            .with_request_id(&latest.id)
            .with_operation_id(&latest.operation_id)
            .with_delivery(if latest.delivery == "unknown" {
                DeliveryCertainty::Unknown
            } else {
                DeliveryCertainty::Delivered
            });
            let res = GetResultResult {
                record,
                error: Some(err),
            };
            return serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
        }

        let _ = sub.wait_timeout(seen_epoch, remaining.min(Duration::from_millis(50)));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::paths::RuntimePaths;
    use patmat_host::process::HostExecEnv;
    use patmat_store::Store;

    #[test]
    fn dsh_mutation_rpc_rejects_when_daemon_stopping() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let now = now_utc_ms();
        let store = Store::open(&state_dir, now).unwrap();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: runtime_dir.join("d.sock"),
            state_dir,
            runtime_dir,
            test_mode: true,
            uid: unsafe { libc::geteuid() },
        };
        let exec_env = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: None,
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        let state = DaemonState::new("d_guard".into(), now, paths, store, exec_env);
        let peer = PeerCreds {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };
        let begin = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "run_begin",
                "run_id": "st_stopping_guard_test",
                "allowed_hosts": ["herdr"],
                "allowed_ops": ["dsh_close"],
            }),
        )
        .unwrap();
        let auth_token = begin["auth_token"].as_str().unwrap().to_string();
        state.request_stop();

        let err = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "dsh_close",
                "run_id": "st_stopping_guard_test",
                "auth_token": auth_token,
                "host": "herdr",
                "endpoint": "/tmp/s.sock",
                "pane_id": "w1:p1",
            }),
        )
        .unwrap_err();
        assert_eq!(
            err.data
                .as_ref()
                .and_then(|d| d.get("code"))
                .and_then(Value::as_str),
            Some("daemon_stopping")
        );
        assert_eq!(
            state
                .active_mutations
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[test]
    fn f3_production_policy_enforces_workspace_isolation_ttl_and_existing_auth_scope() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        let fake_home = tmp.path().join("real_home");
        let ws_root = tmp.path().join("iso_ws");
        let ws_work = ws_root.join("work");
        let outside = tmp.path().join("outside");
        let loose_ws = tmp.path().join("loose_ws");
        for d in [
            &state_dir,
            &runtime_dir,
            &fake_home,
            &ws_root,
            &ws_work,
            &outside,
            &loose_ws,
        ] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::set_permissions(&loose_ws, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link_ws = tmp.path().join("link_ws");
        std::os::unix::fs::symlink(&ws_root, &link_ws).unwrap();
        let link_escape = ws_root.join("escape_link");
        std::os::unix::fs::symlink(&outside, &link_escape).unwrap();

        let now = now_utc_ms();
        let store = Store::open(&state_dir, now).unwrap();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: runtime_dir.join("d.sock"),
            state_dir,
            runtime_dir,
            test_mode: false, // PRODUCTION MODE!
            uid: unsafe { libc::geteuid() },
        };
        let exec_env = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: Some(fake_home.to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        let state = DaemonState::new("d_prod_f3".into(), now, paths, store, exec_env);
        let peer = PeerCreds {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };

        // 1. Non-selftest ClientKind rejected even before param parsing.
        let wrong_kind = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Cli,
            peer,
            -1,
            json!({ "action": "dsh_list" }),
        )
        .unwrap_err();
        assert_eq!(wrong_kind.data.unwrap()["code"], "auth_denied");

        // 2. Production mode rejects test-only `ttl_ms` override!
        let ttl_err = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "run_begin",
                "run_id": "st_prod_ttl_ms_reject",
                "allowed_hosts": ["herdr"],
                "allowed_ops": ["dsh_list"],
                "ttl_ms": 500,
            }),
        )
        .unwrap_err();
        assert_eq!(ttl_err.data.unwrap()["code"], "invalid_argument");

        // 3. `validate_isolated_workspace_root` rejects symlinks, non-0700 dirs, broad dirs, real HOME, ~/.dsh!
        assert!(
            auth::validate_isolated_workspace_root(&state, &link_ws.to_string_lossy()).is_err()
        );
        assert!(
            auth::validate_isolated_workspace_root(&state, &loose_ws.to_string_lossy()).is_err()
        );
        assert!(auth::validate_isolated_workspace_root(&state, "/tmp").is_err());
        assert!(
            auth::validate_isolated_workspace_root(&state, &fake_home.to_string_lossy()).is_err()
        );
        let user_dsh = fake_home.join(".dsh");
        std::fs::create_dir_all(&user_dsh).unwrap();
        std::fs::set_permissions(&user_dsh, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            auth::validate_isolated_workspace_root(&state, &user_dsh.to_string_lossy()).is_err()
        );
        let canon_ws =
            auth::validate_isolated_workspace_root(&state, &ws_root.to_string_lossy()).unwrap();

        // 4. `verify_path_within_workspace` rejects `..`, symlink escape, and outside paths!
        assert!(
            auth::verify_path_within_workspace(
                &canon_ws,
                &format!("{}/../outside", ws_root.display()),
                "cwd",
                false
            )
            .is_err()
        );
        assert!(
            auth::verify_path_within_workspace(
                &canon_ws,
                &link_escape.to_string_lossy(),
                "cwd",
                false
            )
            .is_err()
        );
        assert!(
            auth::verify_path_within_workspace(&canon_ws, &outside.to_string_lossy(), "cwd", true)
                .is_err()
        );

        // 5. Grant without `allow_existing_auth` rejects `use_existing_auth=true` & unauthorized ops!
        let begin = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "run_begin",
                "run_id": "st_prod_scope_check",
                "allowed_hosts": ["herdr"],
                "allowed_ops": ["dsh_launch", "dsh_audit"],
                "workspace_root": ws_root.to_string_lossy(),
                "allow_existing_auth": false,
            }),
        )
        .unwrap();
        let token = begin["auth_token"].as_str().unwrap().to_string();

        // Wrong token rejected.
        let bad_tok = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "dsh_audit",
                "run_id": "st_prod_scope_check",
                "auth_token": "00000000000000000000000000000000",
            }),
        )
        .unwrap_err();
        assert_eq!(bad_tok.data.unwrap()["code"], "auth_denied");

        // Unlisted op (`dsh_list`) rejected.
        let bad_op = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "dsh_list",
                "run_id": "st_prod_scope_check",
                "auth_token": token,
            }),
        )
        .unwrap_err();
        assert_eq!(bad_op.data.unwrap()["code"], "auth_denied");

        // `use_existing_auth=true` rejected before any credential read or host launch.
        let bad_auth = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "dsh_launch",
                "run_id": "st_prod_scope_check",
                "auth_token": token,
                "host": "herdr",
                "session_name": "patmat-selftest-prod",
                "endpoint": "/tmp/fake.sock",
                "host_generation": "sock:1:1",
                "pane_id": "w1:p1",
                "full_name": "dsh-a",
                "cwd": ws_work.to_string_lossy(),
                "dsh_home": ws_root.join("dsh_home").to_string_lossy(),
                "use_existing_auth": true,
            }),
        )
        .unwrap_err();
        assert_eq!(bad_auth.data.unwrap()["code"], "auth_denied");

        // Host not in `allowed_hosts` (`hc`) rejected before launch.
        let bad_host = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "dsh_launch",
                "run_id": "st_prod_scope_check",
                "auth_token": token,
                "host": "hc",
                "session_name": "patmat-selftest-prod",
                "endpoint": "/tmp/fake-hc.sock",
                "host_generation": "sock:1:1",
                "full_name": "dsh-a",
                "cwd": ws_work.to_string_lossy(),
                "dsh_home": ws_root.join("dsh_home").to_string_lossy(),
            }),
        )
        .unwrap_err();
        assert_eq!(bad_host.data.unwrap()["code"], "auth_denied");
    }

    #[test]
    fn f10a_attempt_host_pane_delivery_checked_blocks_bound_dsh_before_adapter_and_isolates_per_run()
     {
        use patmat_core::identity::Incarnation;
        use patmat_host::{
            CallerEvidence, DeliveryEvidence, Envelope, HostAdapter, HostAddress, HostAgent,
            HostResult, VerifiedInstance, WorkspaceSession,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct SpyAdapter {
            deliver_calls: AtomicUsize,
        }
        impl HostAdapter for SpyAdapter {
            fn host_kind(&self) -> HostKind {
                HostKind::Herdr
            }
            fn discover_sessions(&self) -> HostResult<Vec<WorkspaceSession>> {
                Ok(vec![])
            }
            fn roster(&self, _: &WorkspaceSession, _: i64) -> HostResult<Vec<HostAgent>> {
                Ok(vec![])
            }
            fn inspect(&self, _: &HostAddress, _: i64) -> HostResult<HostAgent> {
                unreachable!()
            }
            fn identify_caller(
                &self,
                _: &CallerClaims,
                _: Option<u32>,
                _: i64,
            ) -> HostResult<CallerEvidence> {
                unreachable!()
            }
            fn deliver(&self, _: &VerifiedInstance, _: &Envelope) -> HostResult<DeliveryEvidence> {
                self.deliver_calls.fetch_add(1, Ordering::SeqCst);
                Err(PatmatError::new(ErrorCode::DeliveryFailed, "spy_invoked"))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let now = now_utc_ms();
        let store = Store::open(&state_dir, now).unwrap();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: runtime_dir.join("d.sock"),
            state_dir,
            runtime_dir,
            test_mode: true,
            uid: unsafe { libc::geteuid() },
        };
        let exec_env = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: None,
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        let state = DaemonState::new("d_f10a".into(), now, paths, store, exec_env);
        let peer = PeerCreds {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };

        // Start two independent runs (`run_1` and `run_2`) to prove strict per-run audit isolation.
        for rid in ["st_f10a_run_1", "st_f10a_run_2"] {
            handle_selftest_dsh_rpc(
                &state,
                ClientKind::Selftest,
                peer,
                -1,
                json!({
                    "action": "run_begin",
                    "run_id": rid,
                    "allowed_hosts": ["herdr"],
                    "allowed_ops": ["dsh_audit"],
                }),
            )
            .unwrap();
        }

        // Register a bound `dsh` instance owned by `st_f10a_run_1`.
        let inc = Incarnation {
            kind: "dsh_acp".into(),
            source: "dsh:acp".into(),
            value: "acp-f10a-1".into(),
        };
        let dsh_binding = DshHostBinding {
            host: HostKind::Herdr,
            session_name: "patmat-selftest-f10a".into(),
            workspace_session_id: "ws_f10a".into(),
            endpoint: "/tmp/f10a.sock".into(),
            host_generation: "sock:1:1".into(),
            pane_id: "w1:p1".into(),
            instance_id: "i_f10a_dsh_target".into(),
            acp_session_id: "acp-f10a-1".into(),
            wrapper_pid: std::process::id(),
            wrapper_start_us: 100,
            dsh_pid: std::process::id(),
            dsh_start_us: 100,
            full_name: "dsh-target".into(),
            short_label: Some("dsh-target".into()),
            role: None,
            doing: None,
            cwd: "/tmp".into(),
            executable: "/usr/local/bin/dsh".into(),
            profile: "acp".into(),
            transport_gen: 1,
            incarnation: inc.clone(),
        };
        state
            .dsh
            .record_bound_instance_for_test("st_f10a_run_1", &dsh_binding);

        let target = VerifiedInstance {
            instance_id: "i_f10a_dsh_target".into(),
            session: WorkspaceSession {
                host: HostKind::Herdr,
                session_name: "patmat-selftest-f10a".into(),
                endpoint: "/tmp/f10a.sock".into(),
                host_generation: "sock:1:1".into(),
            },
            pane_id: "w1:p1".into(),
            kind: "dsh".into(),
            incarnation: inc,
        };
        let env = Envelope {
            marker: "m1".into(),
            text: "hello forbidden".into(),
            seq_before: None,
            target_label: "dsh-target@w1:p1".into(),
        };
        let spy = SpyAdapter {
            deliver_calls: AtomicUsize::new(0),
        };

        // Calling the host pane delivery boundary on a `dsh` target MUST reject BEFORE `adapter.deliver`!
        let err = attempt_host_pane_delivery_checked(&state, &spy, &target, &env).unwrap_err();
        assert_eq!(err.code, ErrorCode::CapabilityUnverified);
        assert_eq!(
            spy.deliver_calls.load(Ordering::SeqCst),
            0,
            "spy adapter must NEVER receive pane-input writes for dsh targets"
        );

        // `st_f10a_run_1` MUST record 1 forbidden attempt, 0 pane writes, 0 ACP deliveries, bound to run/host/instance/channel!
        let audit_1 = state.dsh.delivery_audit_for_run("st_f10a_run_1").unwrap();
        assert_eq!(audit_1.run_id.as_deref(), Some("st_f10a_run_1"));
        assert_eq!(audit_1.forbidden_pane_input_attempts, 1);
        assert_eq!(audit_1.pane_input_writes, 0);
        assert_eq!(audit_1.acp_deliveries, 0);
        assert_eq!(audit_1.records.len(), 1);
        assert_eq!(audit_1.records[0].instance_id, "i_f10a_dsh_target");
        assert_eq!(audit_1.records[0].channel, "pane_input_rejected");
        assert_eq!(audit_1.records[0].outcome, "forbidden_pane_input_rejected");
        assert!(!audit_1.records[0].pane_input_used);

        // `st_f10a_run_2` MUST remain strictly isolated at 0 across all counters!
        let audit_2 = state.dsh.delivery_audit_for_run("st_f10a_run_2").unwrap();
        assert_eq!(audit_2.forbidden_pane_input_attempts, 0);
        assert_eq!(audit_2.pane_input_writes, 0);
        assert_eq!(audit_2.acp_deliveries, 0);

        // Observed SQLite evidence helper reflects actual recorded writes (not hardcoded false!).
        let obs_before = state.dsh.observed_audit_for(Some("st_f10a_run_1"));
        assert_eq!(obs_before.forbidden_pane_input_attempts, 1);
        assert_eq!(obs_before.pane_input_writes, 0);
        state.dsh.record_dsh_pane_input_write(
            Some("st_f10a_run_1"),
            "i_f10a_dsh_target",
            HostKind::Herdr,
            "/tmp/f10a.sock",
            "w1:p1",
        );
        let obs_after = state.dsh.observed_audit_for(Some("st_f10a_run_1"));
        assert_eq!(obs_after.pane_input_writes, 1);
        let audit_1_after = state.dsh.delivery_audit_for_run("st_f10a_run_1").unwrap();
        assert_eq!(audit_1_after.pane_input_writes, 1);
    }

    #[test]
    fn f3_verify_path_within_workspace_and_dir_create_reject_dangling_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::set_permissions(&ws, std::fs::Permissions::from_mode(0o700)).unwrap();
        let canon_ws = std::fs::canonicalize(&ws).unwrap();

        let outside_missing = tmp.path().join("outside_missing_target");
        let outside_existing = tmp.path().join("outside_existing_target");
        std::fs::create_dir_all(&outside_existing).unwrap();

        // 1. Direct dangling symlink inside workspace pointing outside.
        let dangling = ws.join("dsh_home_dangling");
        symlink(&outside_missing, &dangling).unwrap();
        let err_direct = auth::verify_path_within_workspace(
            &canon_ws,
            &dangling.to_string_lossy(),
            "dsh_home",
            false,
        )
        .unwrap_err();
        assert_eq!(
            err_direct.code,
            ErrorCode::AuthDenied,
            "direct dangling symlink MUST fail closed with AuthDenied: {err_direct:?}"
        );

        // 2. Non-existent nested child beneath a dangling symlink inside workspace.
        let nested_under_dangling = dangling.join("nested").join("profile");
        let err_nested = auth::verify_path_within_workspace(
            &canon_ws,
            &nested_under_dangling.to_string_lossy(),
            "isolated_home",
            false,
        )
        .unwrap_err();
        assert_eq!(
            err_nested.code,
            ErrorCode::AuthDenied,
            "nested path beneath dangling symlink MUST fail closed with AuthDenied: {err_nested:?}"
        );

        // 3. Non-existent nested child beneath a live symlink pointing outside.
        let live_link = ws.join("live_escape");
        symlink(&outside_existing, &live_link).unwrap();
        let nested_under_live = live_link.join("sub");
        let err_live_nested = auth::verify_path_within_workspace(
            &canon_ws,
            &nested_under_live.to_string_lossy(),
            "dsh_home",
            false,
        )
        .unwrap_err();
        assert_eq!(err_live_nested.code, ErrorCode::AuthDenied);

        // 4. Non-NotFound IO error (regular file ancestor -> ENOTDIR) fails closed.
        let reg_file = ws.join("not_a_dir");
        std::fs::write(&reg_file, b"hello").unwrap();
        let under_file = reg_file.join("child");
        let err_enotdir = auth::verify_path_within_workspace(
            &canon_ws,
            &under_file.to_string_lossy(),
            "dsh_home",
            false,
        )
        .unwrap_err();
        assert_eq!(err_enotdir.code, ErrorCode::AuthDenied);

        // 5. Valid non-existent subdirectory inside workspace succeeds and resolves inside canon_ws.
        let valid_new = ws.join("clean_dsh_home").join("sub");
        let resolved = auth::verify_path_within_workspace(
            &canon_ws,
            &valid_new.to_string_lossy(),
            "dsh_home",
            false,
        )
        .unwrap();
        assert_eq!(resolved, canon_ws.join("clean_dsh_home").join("sub"));

        // 6. `ensure_private_non_symlink_dir` rejects dangling & live symlinks and regular files,
        //    and creates valid real directories cleanly.
        let uid = unsafe { libc::geteuid() };
        assert_eq!(
            lifecycle::ensure_private_non_symlink_dir(&dangling, "dsh_home", HostKind::Herdr, uid)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        assert_eq!(
            lifecycle::ensure_private_non_symlink_dir(
                &nested_under_dangling,
                "isolated_home",
                HostKind::Herdr,
                uid,
            )
            .unwrap_err()
            .code,
            ErrorCode::AuthDenied
        );
        assert_eq!(
            lifecycle::ensure_private_non_symlink_dir(&live_link, "dsh_home", HostKind::Herdr, uid)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        assert_eq!(
            lifecycle::ensure_private_non_symlink_dir(&reg_file, "dsh_home", HostKind::Herdr, uid)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        lifecycle::ensure_private_non_symlink_dir(&resolved, "dsh_home", HostKind::Herdr, uid)
            .unwrap();
        assert!(resolved.is_dir());
        assert!(
            !std::fs::symlink_metadata(&resolved)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn selftest_auth_debug_redacts_tokens_and_registry_evicts_stale_revoked_runs() {
        let secret = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";
        let res = auth::SelftestRunBeginResult {
            run_id: "st_redact_1".into(),
            auth_token: secret.into(),
            expires_at_ms: 12345,
            daemon_id: "d_1".into(),
            coordinator_pid: 42,
        };
        let dbg_res = format!("{res:?}");
        assert!(
            !dbg_res.contains(secret),
            "SelftestRunBeginResult Debug leaked token: {dbg_res}"
        );
        assert!(dbg_res.contains("<redacted>"));

        let act = SelftestDshAction::DshAudit {
            run_id: Some("st_redact_1".into()),
            auth_token: Some(secret.into()),
        };
        let dbg_act = format!("{act:?}");
        assert!(
            !dbg_act.contains(secret),
            "SelftestDshAction Debug leaked token: {dbg_act}"
        );
        assert!(dbg_act.contains("<redacted>"));

        // Verify bounded memory eviction for revoked/expired runs in SelftestRunRegistry.
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let now = now_utc_ms();
        let store = patmat_store::Store::open(&state_dir, now).unwrap();
        let paths = crate::paths::RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: runtime_dir.join("patmat.sock"),
            state_dir,
            runtime_dir,
            uid: unsafe { libc::geteuid() },
            test_mode: true,
        };
        let exec_env = patmat_host::process::HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: None,
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        let state = DaemonState::new("d_evict".into(), now, paths, store, exec_env);
        let peer_creds = PeerCreds {
            uid: state.paths.uid,
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };
        let verified_peer = auth::verify_selftest_peer(&state, peer_creds).unwrap();
        let mut reg = auth::SelftestRunRegistry::default();

        // Create and revoke 50 sequential runs -> hard cap (32) keeps registry bounded.
        for i in 0..50usize {
            let rid = format!("st_evict_cap_{i:03}");
            reg.begin_run(
                &state,
                verified_peer.clone(),
                SelftestRunBeginRequest {
                    run_id: rid.clone(),
                    allowed_hosts: vec![HostKind::Herdr],
                    allowed_ops: vec![SelftestOp::DshAudit],
                    workspace_root: None,
                    allow_existing_auth: false,
                    ttl_secs: Some(60),
                    ttl_ms: None,
                },
            )
            .unwrap();
            let _ = reg.revoke_run(&rid);
        }
        assert!(
            reg.tracked_run_count() <= 32,
            "revoked run registry must remain bounded, found {}",
            reg.tracked_run_count()
        );

        // Advancing time beyond the 5-minute retention window evicts all revoked tombstones.
        let future_ms = now_utc_ms() + 10 * 60 * 1000;
        let _ = reg.collect_inactive_run_bindings(future_ms);
        assert_eq!(
            reg.tracked_run_count(),
            0,
            "expired/stale revoked runs must be evicted after retention window"
        );
    }

    #[test]
    fn s4_post_eviction_expired_and_revoked_historical_dsh_id_masquerade_blocks_spy_adapter() {
        use patmat_core::identity::Incarnation;
        use patmat_host::{
            CallerEvidence, DeliveryEvidence, Envelope, HostAdapter, HostAddress, HostAgent,
            HostResult, VerifiedInstance, WorkspaceSession,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct SpyAdapter {
            deliver_calls: AtomicUsize,
        }
        impl HostAdapter for SpyAdapter {
            fn host_kind(&self) -> HostKind {
                HostKind::Herdr
            }
            fn discover_sessions(&self) -> HostResult<Vec<WorkspaceSession>> {
                Ok(vec![])
            }
            fn roster(&self, _: &WorkspaceSession, _: i64) -> HostResult<Vec<HostAgent>> {
                Ok(vec![])
            }
            fn inspect(&self, _: &HostAddress, _: i64) -> HostResult<HostAgent> {
                unreachable!()
            }
            fn identify_caller(
                &self,
                _: &CallerClaims,
                _: Option<u32>,
                _: i64,
            ) -> HostResult<CallerEvidence> {
                unreachable!()
            }
            fn deliver(&self, _: &VerifiedInstance, _: &Envelope) -> HostResult<DeliveryEvidence> {
                self.deliver_calls.fetch_add(1, Ordering::SeqCst);
                Err(PatmatError::new(ErrorCode::DeliveryFailed, "spy_invoked"))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let now = now_utc_ms();
        let store = Store::open(&state_dir, now).unwrap();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: runtime_dir.join("d.sock"),
            state_dir,
            runtime_dir,
            test_mode: true,
            uid: unsafe { libc::geteuid() },
        };
        let exec_env = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: None,
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        let state = DaemonState::new("d_s4_post_evict".into(), now, paths, store, exec_env);
        let peer = PeerCreds {
            uid: state.paths.uid,
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };

        // 1. Begin two runs: one will be revoked + overflow-evicted, the other will expire + evict.
        for rid in ["st_s4_revoked_run", "st_s4_expired_run"] {
            handle_selftest_dsh_rpc(
                &state,
                ClientKind::Selftest,
                peer,
                -1,
                json!({
                    "action": "run_begin",
                    "run_id": rid,
                    "allowed_hosts": ["herdr"],
                    "allowed_ops": ["dsh_audit"],
                    "ttl_secs": 1,
                }),
            )
            .unwrap();
        }

        let make_binding = |instance_id: &str, pane_id: &str| DshHostBinding {
            host: HostKind::Herdr,
            session_name: "dev".into(),
            workspace_session_id: "ws_s4".into(),
            endpoint: "/tmp/s4.sock".into(),
            host_generation: "sock:1:1".into(),
            pane_id: pane_id.into(),
            instance_id: instance_id.into(),
            acp_session_id: format!("acp-{instance_id}"),
            wrapper_pid: std::process::id(),
            wrapper_start_us: 100,
            dsh_pid: std::process::id(),
            dsh_start_us: 100,
            full_name: format!("dsh-{instance_id}"),
            short_label: None,
            role: None,
            doing: None,
            cwd: "/tmp".into(),
            executable: "/usr/local/bin/dsh".into(),
            profile: "acp".into(),
            transport_gen: 1,
            incarnation: Incarnation {
                kind: "dsh_acp".into(),
                source: "dsh:acp".into(),
                value: format!("inc-{instance_id}"),
            },
        };

        let revoked_id = "i_s4_hist_revoked";
        let expired_id = "i_s4_hist_expired";
        state.dsh.record_bound_instance_for_test(
            "st_s4_revoked_run",
            &make_binding(revoked_id, "w1:p1"),
        );
        state.dsh.record_bound_instance_for_test(
            "st_s4_expired_run",
            &make_binding(expired_id, "w1:p2"),
        );
        assert_eq!(state.dsh.known_dsh_instance_count(), 2);

        // 2. Revoke `st_s4_revoked_run` and churn 40 extra runs to force LRU/cap tombstone eviction.
        let _ = state.dsh.revoke_selftest_run(&state, "st_s4_revoked_run");
        for idx in 0..40usize {
            let rid = format!("st_s4_churn_{idx:03}");
            handle_selftest_dsh_rpc(
                &state,
                ClientKind::Selftest,
                peer,
                -1,
                json!({
                    "action": "run_begin",
                    "run_id": rid,
                    "allowed_hosts": ["herdr"],
                    "allowed_ops": ["dsh_audit"],
                    "ttl_secs": 1,
                }),
            )
            .unwrap();
            let _ = state.dsh.revoke_selftest_run(&state, &rid);
        }

        // 3. Advance time past TTL to expire & revoke `st_s4_expired_run`, then advance beyond
        //    the 5-minute retention window to evict ALL run tombstones.
        let after_expiry_ms = now_utc_ms() + 10_000;
        let _ = state
            .dsh
            .prune_inactive_runs_at_for_test(&state, after_expiry_ms);
        let after_retention_ms = after_expiry_ms + 10 * 60 * 1000;
        let _ = state
            .dsh
            .prune_inactive_runs_at_for_test(&state, after_retention_ms);
        assert_eq!(
            state.dsh.tracked_run_count_for_test(),
            0,
            "all revoked/expired runs must be evicted"
        );
        assert_eq!(
            state.dsh.known_dsh_instance_count(),
            2,
            "historical dsh IDs must NEVER be evicted on run revocation, expiry, or tombstone eviction"
        );
        assert!(state.dsh.is_known_dsh_instance(revoked_id));
        assert!(state.dsh.is_known_dsh_instance(expired_id));

        // 4. Create a fresh unrelated run to ensure post-eviction rejection is NOT misattributed to it.
        handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "run_begin",
                "run_id": "st_s4_unrelated_new_run",
                "allowed_hosts": ["herdr"],
                "allowed_ops": ["dsh_audit"],
            }),
        )
        .unwrap();

        let spy = SpyAdapter {
            deliver_calls: AtomicUsize::new(0),
        };
        let env = Envelope {
            marker: "m_masquerade".into(),
            text: "attempt pane-input against masquerading historical dsh".into(),
            seq_before: None,
            target_label: "codex@w1:p99".into(),
        };

        // 5. Masquerade BOTH historical `dsh` IDs as ordinary `codex` instances with `pid`
        //    incarnations on an unbound pane -> BOTH delivery gates trigger ZERO spy calls!
        for hist_id in [revoked_id, expired_id] {
            let masquerade_target = VerifiedInstance {
                instance_id: hist_id.into(),
                session: WorkspaceSession {
                    host: HostKind::Herdr,
                    session_name: "dev".into(),
                    endpoint: "/tmp/s4.sock".into(),
                    host_generation: "sock:1:1".into(),
                },
                pane_id: "w1:p99".into(),
                kind: "codex".into(),
                incarnation: Incarnation {
                    kind: "pid".into(),
                    source: "herdr:codex".into(),
                    value: "99999".into(),
                },
            };
            assert!(
                !state
                    .dsh
                    .has_binding_for(&masquerade_target.session, &masquerade_target.pane_id)
            );

            let err_checked =
                attempt_host_pane_delivery_checked(&state, &spy, &masquerade_target, &env)
                    .unwrap_err();
            assert_eq!(err_checked.code, ErrorCode::CapabilityUnverified);

            let err_gate = deliver_or_host(&state, &spy, &masquerade_target, &env).unwrap_err();
            assert_eq!(err_gate.code, ErrorCode::StaleInstance);
        }

        assert_eq!(
            spy.deliver_calls.load(Ordering::SeqCst),
            0,
            "historical dsh ID masquerading as ordinary instance MUST trigger ZERO spy adapter calls"
        );
        let global_obs = state.dsh.observed_audit_for(None);
        assert_eq!(global_obs.forbidden_pane_input_attempts, 2);
        assert_eq!(global_obs.pane_input_writes, 0);
        let unrelated_audit = state
            .dsh
            .delivery_audit_for_run("st_s4_unrelated_new_run")
            .unwrap();
        assert_eq!(unrelated_audit.forbidden_pane_input_attempts, 0);
        assert_eq!(unrelated_audit.pane_input_writes, 0);
    }

    #[test]
    fn s4_when_full_existing_bindings_and_ordinary_ask_reply_tell_work_and_rebuild_resets_capacity()
    {
        use crate::daemon::handlers::{ask, reply, tell};
        use patmat_core::ids::{IdKind, format_id};
        use std::os::unix::fs::PermissionsExt;

        let harness = lifecycle::tests::MockHerdrDshHarness::new();
        let state_1 = Arc::new(harness.build_daemon_state("d_s4_full_1"));
        state_1.dsh.set_known_dsh_instances_cap_for_test(1);

        let peer = PeerCreds {
            uid: state_1.paths.uid,
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };

        // 1. Begin selftest run and launch ONE real `dsh` binding -> registry is now FULL (1/1).
        let begin = handle_selftest_dsh_rpc(
            &state_1,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "run_begin",
                "run_id": "st_s4_full_run_1",
                "allowed_hosts": ["herdr", "hc"],
                "allowed_ops": ["dsh_launch", "dsh_prompt", "dsh_list", "dsh_close"],
                "workspace_root": harness.ws_root.to_string_lossy(),
            }),
        )
        .unwrap();
        let token = begin["auth_token"].as_str().unwrap().to_string();

        let launch_1 = harness.herdr_launch_request(
            Some("st_s4_full_run_1".into()),
            Some(token.clone()),
            "w1:p1",
            "dsh-live",
        );
        let launched = handle_selftest_dsh_rpc(
            &state_1,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "dsh_launch",
                "run_id": launch_1.run_id,
                "auth_token": launch_1.auth_token,
                "host": launch_1.host,
                "session_name": launch_1.session_name,
                "endpoint": launch_1.endpoint,
                "host_generation": launch_1.host_generation,
                "pane_id": launch_1.pane_id,
                "full_name": launch_1.full_name,
                "short_label": launch_1.short_label,
                "cwd": launch_1.cwd,
                "dsh_home": launch_1.dsh_home,
                "isolated_home": launch_1.isolated_home,
                "patmat_bin": launch_1.patmat_bin,
                "dsh_bin_override": launch_1.dsh_bin_override,
            }),
        )
        .unwrap();
        let live_instance_id = launched["instance_id"].as_str().unwrap().to_string();
        assert_eq!(state_1.dsh.known_dsh_instance_count(), 1);
        assert_eq!(state_1.dsh.pending_dsh_reservations(), 0);
        assert_eq!(harness.pane_run_count(), 1);

        // 2. When FULL, rejected `herdr` AND `hc` launches return actionable Busy error and start
        //    ZERO new bridge / terminal / ACP bindings!
        let launch_2 = harness.herdr_launch_request(
            Some("st_s4_full_run_1".into()),
            Some(token.clone()),
            "w1:p2",
            "dsh-rejected-herdr",
        );
        let err_herdr = handle_selftest_dsh_rpc(
            &state_1,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "dsh_launch",
                "run_id": launch_2.run_id,
                "auth_token": launch_2.auth_token,
                "host": launch_2.host,
                "session_name": launch_2.session_name,
                "endpoint": launch_2.endpoint,
                "host_generation": launch_2.host_generation,
                "pane_id": launch_2.pane_id,
                "full_name": launch_2.full_name,
                "cwd": launch_2.cwd,
                "dsh_home": launch_2.dsh_home,
                "isolated_home": launch_2.isolated_home,
                "patmat_bin": launch_2.patmat_bin,
                "dsh_bin_override": launch_2.dsh_bin_override,
            }),
        )
        .unwrap_err();
        let err_herdr_data = err_herdr.data.unwrap();
        assert_eq!(err_herdr_data["code"], "busy");
        assert!(
            err_herdr_data["message"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("restart")
        );

        let hc_dsh_home = harness.ws_root.join("dsh_home_rejected_hc");
        std::fs::create_dir_all(&hc_dsh_home).unwrap();
        std::fs::set_permissions(&hc_dsh_home, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err_hc = handle_selftest_dsh_rpc(
            &state_1,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "dsh_launch",
                "run_id": "st_s4_full_run_1",
                "auth_token": token,
                "host": "hc",
                "session_name": "hc-dev",
                "endpoint": harness.sock_path.to_string_lossy(),
                "host_generation": harness.sock_gen,
                "full_name": "dsh-rejected-hc",
                "cwd": harness.work_dir.to_string_lossy(),
                "dsh_home": hc_dsh_home.to_string_lossy(),
                "patmat_bin": harness.dsh_bin.to_string_lossy(),
                "dsh_bin_override": harness.dsh_bin.to_string_lossy(),
            }),
        )
        .unwrap_err();
        assert_eq!(err_hc.data.unwrap()["code"], "busy");

        assert_eq!(
            harness.pane_run_count(),
            1,
            "rejected herdr launch while full MUST start zero new bridge/terminal/ACP bindings"
        );
        assert_eq!(
            harness.hc_invocation_count(),
            0,
            "rejected hc launch while full MUST execute zero hc host commands"
        );
        assert_eq!(state_1.dsh.known_dsh_instance_count(), 1);
        assert_eq!(state_1.dsh.pending_dsh_reservations(), 0);

        // 3. Existing bound `dsh` session STILL works normally while full (prompt + list).
        let prompt_res = handle_selftest_dsh_rpc(
            &state_1,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "dsh_prompt",
                "run_id": "st_s4_full_run_1",
                "auth_token": token,
                "host": "herdr",
                "endpoint": harness.sock_path.to_string_lossy(),
                "pane_id": "w1:p1",
                "prompt": "ping while full",
                "wait_complete": true,
                "timeout_secs": 5,
            }),
        )
        .unwrap();
        assert_eq!(prompt_res["prompt_count"].as_u64(), Some(1));

        let list_res = handle_selftest_dsh_rpc(
            &state_1,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "dsh_list",
                "run_id": "st_s4_full_run_1",
                "auth_token": token,
            }),
        )
        .unwrap();
        assert_eq!(list_res["bindings"].as_array().unwrap().len(), 1);
        assert_eq!(
            list_res["bindings"][0]["instance_id"].as_str(),
            Some(live_instance_id.as_str())
        );

        // 4. Ordinary `ask`, `reply`, and `tell` between ordinary non-`dsh` agents STILL work
        //    normally while `known_dsh_instances` is FULL!
        let alice_caller = json!({
            "host": "herdr",
            "pane_id": "w1:p10",
            "socket_path": harness.sock_path.to_string_lossy(),
        });
        let bob_caller = json!({
            "host": "herdr",
            "pane_id": "w1:p11",
            "socket_path": harness.sock_path.to_string_lossy(),
        });

        let ask_op = format_id(IdKind::Operation, crate::sys::random_16());
        let ask_res = ask::handle_ask(
            &state_1,
            ClientKind::Cli,
            peer,
            json!({
                "operation_id": ask_op,
                "caller": alice_caller,
                "args": {
                    "to": "bob",
                    "subject": "s4-full-check",
                    "body": "ordinary ask while dsh blocklist is full",
                }
            }),
        )
        .unwrap();
        let ask_id = ask_res["id"].as_str().unwrap().to_string();
        assert_eq!(ask_res["delivery"], "delivered");

        let reply_op = format_id(IdKind::Operation, crate::sys::random_16());
        let reply_res = reply::handle_reply(
            &state_1,
            ClientKind::Cli,
            peer,
            json!({
                "operation_id": reply_op,
                "caller": bob_caller,
                "args": {
                    "re": ask_id,
                    "body": "ordinary reply while dsh blocklist is full",
                }
            }),
        )
        .unwrap();
        assert_eq!(
            reply_res["reply"]["body"],
            "ordinary reply while dsh blocklist is full"
        );
        assert_eq!(reply_res["notification"], "delivered");

        let tell_op = format_id(IdKind::Operation, crate::sys::random_16());
        let tell_res = tell::handle_tell(
            &state_1,
            ClientKind::Cli,
            peer,
            json!({
                "operation_id": tell_op,
                "caller": alice_caller,
                "args": {
                    "to": "bob",
                    "body": "ordinary tell while dsh blocklist is full",
                }
            }),
        )
        .unwrap();
        assert_eq!(tell_res["delivery"], "delivered");
        assert_eq!(state_1.dsh.known_dsh_instance_count(), 1);

        // 5. Historical IDs stay retained until daemon exit; rebuilding the daemon / registry
        //    resets capacity cleanly to zero so new launches succeed again!
        state_1.dsh.shutdown_all(&state_1);
        assert_eq!(
            state_1.dsh.known_dsh_instance_count(),
            1,
            "shutdown_all must not evict historical IDs before daemon exit"
        );
        drop(state_1);

        let state_2 = Arc::new(harness.build_daemon_state("d_s4_rebuilt_2"));
        assert_eq!(
            state_2.dsh.known_dsh_instances_cap(),
            auth::MAX_KNOWN_DSH_INSTANCES
        );
        assert_eq!(state_2.dsh.known_dsh_instance_count(), 0);
        assert_eq!(state_2.dsh.pending_dsh_reservations(), 0);
        assert!(!state_2.dsh.is_known_dsh_instance(&live_instance_id));

        state_2.dsh.set_known_dsh_instances_cap_for_test(1);
        let relaunch = state_2
            .dsh
            .launch_and_bind(
                &state_2,
                harness.herdr_launch_request(None, None, "w1:p3", "dsh-after-restart"),
            )
            .unwrap();
        assert_eq!(state_2.dsh.known_dsh_instance_count(), 1);
        assert_eq!(state_2.dsh.pending_dsh_reservations(), 0);
        assert!(state_2.dsh.is_known_dsh_instance(&relaunch.instance_id));
        state_2.dsh.shutdown_all(&state_2);
    }

    #[test]
    fn r2_verify_launch_scope_returns_canonical_paths_and_rejects_intermediate_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let work = ws.join("work");
        let real_dir = ws.join("real_dir");
        let existing_0700_sub = real_dir.join("existing_0700_sub");
        for d in [&ws, &work, &real_dir, &existing_0700_sub] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sym = ws.join("sym");
        symlink(&real_dir, &sym).unwrap();
        let canon_ws = std::fs::canonicalize(&ws).unwrap();

        // In-workspace intermediate symlink traversal MUST be rejected with AuthDenied.
        let err_existing = auth::verify_path_within_workspace(
            &canon_ws,
            &sym.join("existing_0700_sub").to_string_lossy(),
            "dsh_home",
            false,
        )
        .unwrap_err();
        assert_eq!(err_existing.code, ErrorCode::AuthDenied);
        let err_new = auth::verify_path_within_workspace(
            &canon_ws,
            &sym.join("existing_0700_sub")
                .join("new_dir")
                .to_string_lossy(),
            "isolated_home",
            false,
        )
        .unwrap_err();
        assert_eq!(err_new.code, ErrorCode::AuthDenied);

        // `verify_launch_scope_for_run` MUST return canonical paths matching `canon_ws`.
        let state_dir = tmp.path().join("state");
        let runtime_dir = tmp.path().join("run");
        let fake_home = tmp.path().join("real_home");
        for d in [&state_dir, &runtime_dir, &fake_home] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let now = now_utc_ms();
        let store = Store::open(&state_dir, now).unwrap();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: runtime_dir.join("d.sock"),
            state_dir,
            runtime_dir,
            test_mode: false,
            uid: unsafe { libc::geteuid() },
        };
        let exec_env = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: Some(fake_home.to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        let state = DaemonState::new("d_r2_canon".into(), now, paths, store, exec_env);
        let peer = PeerCreds {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            pid: Some(std::process::id()),
        };
        let begin = handle_selftest_dsh_rpc(
            &state,
            ClientKind::Selftest,
            peer,
            -1,
            json!({
                "action": "run_begin",
                "run_id": "st_r2_canon_paths",
                "allowed_hosts": ["herdr"],
                "allowed_ops": ["dsh_launch"],
                "workspace_root": ws.to_string_lossy(),
            }),
        )
        .unwrap();
        let _token = begin["auth_token"].as_str().unwrap();

        let req = lifecycle::DshLaunchRequest {
            run_id: Some("st_r2_canon_paths".into()),
            auth_token: None,
            host: HostKind::Herdr,
            session_name: "s".into(),
            endpoint: "/tmp/s.sock".into(),
            host_generation: "sock:1:1".into(),
            hc_core_id: None,
            pane_id: Some("w1:p1".into()),
            full_name: "agent".into(),
            short_label: None,
            cwd: work.to_string_lossy().into_owned(),
            dsh_home: ws
                .join("dsh_home")
                .join("agent")
                .to_string_lossy()
                .into_owned(),
            isolated_home: Some(ws.join("home").join("agent").to_string_lossy().into_owned()),
            patmat_bin: None,
            deepseek_api_key: None,
            use_existing_auth: false,
            require_account_model: false,
            existing_auth_source_override: None,
            dsh_bin_override: None,
            hc_session: None,
            hc_xdg_runtime_dir: None,
            hc_xdg_state_home: None,
            hc_xdg_config_home: None,
        };
        let verified = state
            .dsh
            .verify_launch_scope_for_run("st_r2_canon_paths", &req)
            .unwrap();
        assert_eq!(verified.cwd, canon_ws.join("work"));
        assert_eq!(verified.dsh_home, canon_ws.join("dsh_home").join("agent"));
        assert_eq!(
            verified.isolated_home,
            Some(canon_ws.join("home").join("agent"))
        );

        let mut bad_req = req;
        bad_req.dsh_home = sym.join("existing_0700_sub").to_string_lossy().into_owned();
        assert_eq!(
            state
                .dsh
                .verify_launch_scope_for_run("st_r2_canon_paths", &bad_req)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
    }
}
