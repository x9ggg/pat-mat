//! Centralized ADR 0006 single-layer sub-agent isolation and managed-turn result helpers
//! (Phase 2 Issue #27).
//!
//! Enforces:
//! - Sub-agents CANNOT `spawn` further sub-agents (`NotAuthorized`, exit 9).
//! - Sub-agents CANNOT initiate `ask` or `tell` to peers or parent (`NotAuthorized`, exit 9).
//!   Historical legitimate `reply` remains allowed.
//! - Ordinary non-parent peers CANNOT `ask` or `tell` any sub-agent (`NotAuthorized`, exit 9).
//! - Management clients (`patmat-manage` `ask_agent`) CANNOT dispatch requests to any sub-agent
//!   (`NotAuthorized`, exit 9).
//! - Authoritative checks live here (fast pre-delivery gate) AND inside `patmat-store`
//!   `BEGIN IMMEDIATE` admission transactions (TOCTOU guarantee).

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{ManagedTurnOutcome, ManagedTurnState, ReplyKind};
use patmat_core::identity::HostKind;
use patmat_store::{PersistedAskRecord, Store};

/// Reject `spawn` if the caller is already a sub-agent (single-layer isolation, ADR 0006).
pub fn ensure_can_spawn(
    store: &Store,
    caller_instance_id: &str,
    host: HostKind,
) -> Result<(), PatmatError> {
    if store.get_spawn_relation_any(caller_instance_id)?.is_some()
        || store.has_unreleased_subagent_reservation_for_instance(caller_instance_id)?
    {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            "sub-agents cannot spawn further sub-agents (single-layer isolation); ask your parent agent instead.",
        )
        .with_stage("auth")
        .with_host(host.as_str()));
    }
    Ok(())
}

/// Enforce ADR 0006 single-layer isolation for ordinary `ask`:
/// - Caller must NOT be a sub-agent.
/// - If target is a sub-agent, ONLY its original active parent (`spawn_relations.ended_at IS NULL`)
///   may dispatch requests to it.
pub fn ensure_can_ask(
    store: &Store,
    caller_instance_id: &str,
    target_instance_id: &str,
    target_label: &str,
    host: HostKind,
) -> Result<(), PatmatError> {
    if store.get_spawn_relation_any(caller_instance_id)?.is_some()
        || store.has_unreleased_subagent_reservation_for_instance(caller_instance_id)?
    {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            "sub-agents cannot initiate ask requests; report back to your parent using `patmat reply <ask_id>`.",
        )
        .with_stage("auth")
        .with_host(host.as_str()));
    }
    if let Some(rel) = store.get_spawn_relation_any(target_instance_id)? {
        if rel.parent_instance_id != caller_instance_id {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "only the original parent agent can dispatch ask requests to sub-agent {target_label}."
                ),
            )
            .with_stage("auth")
            .with_host(host.as_str())
            .with_target(target_label));
        }
        if rel.ended_at.is_some() {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("sub-agent {target_label} ownership has ended; ask was not delivered."),
            )
            .with_stage("admission")
            .with_host(host.as_str())
            .with_target(target_label));
        }
    } else if store.has_unreleased_subagent_reservation_for_instance(target_instance_id)? {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            format!(
                "target {target_label} is an unbound sub-agent reservation (single-layer isolation); inspect with `patmat who --orphans` and resolve before dispatching ask requests."
            ),
        )
        .with_stage("auth")
        .with_host(host.as_str())
        .with_target(target_label));
    }
    Ok(())
}

/// Enforce ADR 0006 single-layer isolation for ordinary `tell`:
/// - Caller must NOT be a sub-agent.
/// - If target is a sub-agent, ONLY its original active parent may send notices to it.
pub fn ensure_can_tell(
    store: &Store,
    caller_instance_id: &str,
    target_instance_id: &str,
    target_label: &str,
    host: HostKind,
) -> Result<(), PatmatError> {
    if store.get_spawn_relation_any(caller_instance_id)?.is_some()
        || store.has_unreleased_subagent_reservation_for_instance(caller_instance_id)?
    {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            "sub-agents cannot send tell notices to peers; report back to your parent using `patmat reply <ask_id>`.",
        )
        .with_stage("auth")
        .with_host(host.as_str()));
    }
    if let Some(rel) = store.get_spawn_relation_any(target_instance_id)? {
        if rel.parent_instance_id != caller_instance_id {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                format!(
                    "only the original parent agent can send tell notices to sub-agent {target_label}."
                ),
            )
            .with_stage("auth")
            .with_host(host.as_str())
            .with_target(target_label));
        }
        if rel.ended_at.is_some() {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("sub-agent {target_label} ownership has ended; notice was not delivered."),
            )
            .with_stage("admission")
            .with_host(host.as_str())
            .with_target(target_label));
        }
    } else if store.has_unreleased_subagent_reservation_for_instance(target_instance_id)? {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            format!(
                "target {target_label} is an unbound sub-agent reservation (single-layer isolation); inspect with `patmat who --orphans` and resolve before sending tell notices."
            ),
        )
        .with_stage("auth")
        .with_host(host.as_str())
        .with_target(target_label));
    }
    Ok(())
}

/// Enforce ADR 0006 single-layer isolation for management `ask_agent`:
/// management clients MUST NOT bypass the parent agent to dispatch requests to any sub-agent.
pub fn ensure_manage_can_ask_agent(
    store: &Store,
    target_instance_id: &str,
    target_label: &str,
    host: HostKind,
) -> Result<(), PatmatError> {
    if store.get_spawn_relation_any(target_instance_id)?.is_some()
        || store.has_unreleased_subagent_reservation_for_instance(target_instance_id)?
    {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            format!(
                "management clients cannot dispatch requests directly to sub-agent {target_label}; ask the parent agent instead."
            ),
        )
        .with_stage("auth")
        .with_host(host.as_str())
        .with_target(target_label));
    }
    Ok(())
}

/// Derive the canonical fine-grained `result_status` label for a persisted ask record.
pub fn derive_result_status(p: &PersistedAskRecord) -> Option<String> {
    if let Some(ref r) = p.reply {
        if r.body.trim().is_empty() {
            return Some("empty_reply".to_string());
        }
        return match r.kind {
            ReplyKind::Refusal => Some("refused".to_string()),
            ReplyKind::Answer => Some("answered".to_string()),
        };
    }
    if let Some(outcome) = p.terminal_outcome {
        return match outcome {
            ManagedTurnOutcome::Interrupted => Some("interrupted".to_string()),
            ManagedTurnOutcome::Exited | ManagedTurnOutcome::Abandoned => {
                Some("no_reply".to_string())
            }
            ManagedTurnOutcome::Answered => Some("answered".to_string()),
            ManagedTurnOutcome::Refused => Some("refused".to_string()),
        };
    }
    if p.turn_state == Some(ManagedTurnState::AwaitingReply) {
        return Some("no_reply".to_string());
    }
    match p.queue_state.as_deref() {
        Some("replaced") => Some("replaced".to_string()),
        Some("cancelled") => Some("cancelled".to_string()),
        Some("ended_target_gone") => Some("target_gone".to_string()),
        _ => None,
    }
}
