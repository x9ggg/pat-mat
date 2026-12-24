//! Management IPC handlers (`manage_authorize`, `manage_pair`, `manage_connections`,
//! `manage_revoke`, `list_agents`, `ask_agent`, and management `get_result`) per rulings
//! Q5, Q8, Q10, Q11, Q14, Q16, Q17, Q19, Q20, Q21, Q22, Q23.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use patmat::desktop::{
    OriginRequirementRecord, profile_for_client, verify_inspected_bundle,
    verify_stored_origin_record,
};
use patmat_core::address::{
    ManagementCandidate, ManagementTargetQuery, RosterCandidate, TargetQuery, desktop_display_name,
    format_management_address, parse_management_target, parse_target, resolve_management_target,
};
use patmat_core::envelope::{
    derive_stored_subject, normalize_body, render_management_ask_envelope,
    render_management_send_envelope, sanitize_single_line,
};
use patmat_core::error::{DeliveryCertainty, ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::evidence::{
    AcceptanceState, AnswerState, DeliveryState, ExecutionState, GUIDANCE_FAILED, GUIDANCE_UNKNOWN,
    ManagedTurnOutcome, ManagedTurnState, ReplyKind,
};
use patmat_core::identity::{CallerClaims, HostKind};
use patmat_core::ids::{
    IdKind, derive_message_prefix, format_id, format_message_id, hex, is_id, is_legacy_ask_id,
    validate_opaque_id,
};
use patmat_core::projection::WaitingOn;
use patmat_core::queue::{
    AutoVerificationReport, AutoVerificationVerdict, QueueItemState, QueueMessageKind,
    QueueOriginClass, ResolutionState, ResolveDeliveryAction, SendClaimState,
    format_management_client_auth_scope,
};
use patmat_core::results::{
    AutoResultKind, ResultAvailability, ResultMode, ResultSource, TaskKind,
};
use patmat_core::transport::TransportChannel;
use patmat_host::{
    HostAdapter, HostAddress, HostAgent, WorkspaceSession, process::is_process_descendant,
};
use patmat_proto::{
    AgentReachability, AskAgentParams, AskFromInfo, AskResult, AskToInfo, CancelTaskResult,
    CliManagementSessionInfo, ClientKind, DeliveryBatchInfo, GetResultResult, ListAgentsParams,
    ListAgentsResult, ListTasksParams, ListTasksResult, MAX_WAIT_SECONDS, ManageAuthorizeParams,
    ManageAuthorizeResult, ManageCancelTaskParams, ManageCliOperation, ManageConnectionInfo,
    ManageConnectionsParams, ManageConnectionsResult, ManageGetResultParams, ManagePairParams,
    ManagePairResult, ManageResolveDeliveryParams, ManageRevokeParams, ManageRevokeResult,
    ManageUpgradeParams, ManageUpgradeResult, ManagementAgentEntry, ManagementAuth,
    ManagementOperation, ManagementScope, ManagementSessionEntry, RequestRecord,
    ResolveDeliveryResult, RpcError, SendMessageParams, SessionDiscoveryStatus, TaskSummary,
    UnavailableSessionInfo, rpc_code,
};
use patmat_store::{
    AskAdmission, CancelAuthority, CancelSelector, DesktopAdmissionCheck, HumanResolveOutcome,
    InstanceRecord, ManagementClientRecord, NewAskParams, NewTaskMetaParams, PersistedAskRecord,
    QueueEnqueueMeta, RedispatchAuthority, ResolveDeliveryParams, SessionRecord, TaskHistoryFilter,
    constant_time_eq, sha256_bytes, sha256_hex,
};
use serde_json::Value;

use crate::daemon::auto_result;
use crate::daemon::dsh;
use crate::daemon::handlers::get_result::{self, build_queue_tell_result};
use crate::daemon::handlers::isolation;
use crate::daemon::handlers::reply::persisted_to_request_record;
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::queue::{
    DispatchOutcome, defer_unreachable_after_enqueue, try_dispatch_item_now,
};
use crate::daemon::state::{DaemonState, DiscoveryWake, PromptOwner};
use crate::manage::{
    AUTH_TIMEOUT_SECS, CliProcessBinding, PreparedCredentialFile, PreparedCredentialRemoval,
    VerifiedDesktopOrigin, build_registration_guidance, generate_desktop_credential,
    inspect_cli_process_binding, inspect_cli_process_binding_from_kernel,
    inspect_desktop_app_bundle, is_bound_process_alive, is_valid_credential_hex,
    resolve_trusted_patmat_identity, verify_cli_local_auth, verify_desktop_peer_origin_detailed,
    verify_sensitive_operation_local_auth,
};
use crate::sys::{
    PeerCreds, RawIpcHandle, daemon_now_ms, is_peer_disconnected, now_utc_ms, random_16,
};

const WAIT_POLL_SLICE: Duration = Duration::from_millis(100);

/// Idle timeout for a continuous kernel-bound CLI management session (15 minutes; Issue #35 AC3).
pub const CLI_SESSION_IDLE_TIMEOUT_MS: i64 = 15 * 60 * 1000;

/// Maximum exited instances included per session in `list_agents.sessions[*].exited_agents`.
const MAX_EXITED_AGENTS_PER_SESSION: usize = 50;

struct CliGrant {
    ipc_conn_id: u64,
    principal_id: String,
    connection_id: String,
    conversation_id: String,
    verb: String,
    args_sha256: String,
    target_summary: Option<String>,
    expires_at: Instant,
    consumed: bool,
    /// Q21 L1941: An authorized `ask` may reuse the SAME operation authorization once on the SAME
    /// connection to wait for the admitted ask ID.
    allowed_wait_ask_id: Option<String>,
    wait_consumed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BoundHostMainAgent {
    host: HostKind,
    session_id: String,
    instance_id: String,
    pane_id: String,
    incarnation_kind: String,
    incarnation_value: String,
}

#[derive(Clone, Debug)]
struct CliManagementSession {
    session_id: String,
    principal_id: String,
    connection_id: String,
    conversation_id: String,
    binding: CliProcessBinding,
    bound_host: Option<BoundHostMainAgent>,
    created_at_ms: i64,
    last_activity_ms: i64,
}

impl CliManagementSession {
    fn to_info(&self, now_ms: i64) -> CliManagementSessionInfo {
        let expires_at_ms = self
            .last_activity_ms
            .saturating_add(CLI_SESSION_IDLE_TIMEOUT_MS);
        let idle_remaining_ms = (expires_at_ms - now_ms).max(0);
        CliManagementSessionInfo {
            active: true,
            session_id: Some(self.session_id.clone()),
            principal_id: Some(self.principal_id.clone()),
            bound_pid: Some(self.binding.bound_pid),
            bound_executable: Some(self.binding.bound_executable.to_string_lossy().into_owned()),
            bound_tty: self.binding.bound_tty.clone(),
            bound_host_instance_id: self.bound_host.as_ref().map(|h| h.instance_id.clone()),
            created_at_ms: Some(self.created_at_ms),
            last_activity_ms: Some(self.last_activity_ms),
            expires_at_ms: Some(expires_at_ms),
            idle_timeout_ms: CLI_SESSION_IDLE_TIMEOUT_MS,
            idle_remaining_ms: Some(idle_remaining_ms),
            binding_available: true,
            status_reason: Some("active".to_string()),
        }
    }
}

/// In-memory runtime state for management grants, kernel-bound CLI sessions, and IPC-bound
/// desktop connections. CLI management sessions live strictly in RAM (never persisted).
#[derive(Default)]
pub struct ManagementRuntime {
    cli_grants: Mutex<HashMap<String, CliGrant>>,
    /// RAM-only continuous CLI management sessions keyed by `session_id` (Issue #35 AC3).
    cli_sessions: Mutex<HashMap<String, CliManagementSession>>,
    /// Most recent termination reason per `(bound_pid, bound_start_time_us)` for diagnostics.
    cli_session_reasons: Mutex<HashMap<(u32, u64), String>>,
    /// Maps daemon IPC connection ID -> desktop `management_connections.connection_id`.
    desktop_ipc_conns: Mutex<HashMap<u64, String>>,
    /// Per-`client_id` locks serializing `manage pair`, `manage upgrade`, and `manage revoke` (F7).
    client_mutation_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

struct CliSessionValidation<'a> {
    session_id: &'a str,
    caller_binding: &'a CliProcessBinding,
    current_bound_host: Option<&'a BoundHostMainAgent>,
    expected_uid: u32,
    now_ms: i64,
    passive: bool,
}

impl ManagementRuntime {
    pub(crate) fn client_lock_for(&self, client_id: &str) -> Arc<Mutex<()>> {
        let mut map = self
            .client_mutation_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(client_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn bindings_match_kernel(a: &CliProcessBinding, b: &CliProcessBinding) -> bool {
        a.bound_pid == b.bound_pid
            && a.bound_start_time_us == b.bound_start_time_us
            && a.bound_tdev == b.bound_tdev
            && a.bound_executable == b.bound_executable
    }

    fn prune_cli_sessions_locked(
        sessions: &mut HashMap<String, CliManagementSession>,
        reasons: &mut HashMap<(u32, u64), String>,
        expected_uid: u32,
        now_ms: i64,
    ) {
        let mut to_remove: Vec<(String, (u32, u64), &'static str)> = Vec::new();
        for (sid, sess) in sessions.iter() {
            if !is_bound_process_alive(&sess.binding, expected_uid) {
                to_remove.push((
                    sid.clone(),
                    (sess.binding.bound_pid, sess.binding.bound_start_time_us),
                    "instance_exited",
                ));
            } else if now_ms.saturating_sub(sess.last_activity_ms) >= CLI_SESSION_IDLE_TIMEOUT_MS {
                to_remove.push((
                    sid.clone(),
                    (sess.binding.bound_pid, sess.binding.bound_start_time_us),
                    "expired_idle",
                ));
            }
        }
        for (sid, key, reason) in to_remove {
            sessions.remove(&sid);
            reasons.insert(key, reason.to_string());
        }
    }

    fn start_cli_session(
        &self,
        expected_uid: u32,
        now_ms: i64,
        session: CliManagementSession,
    ) -> CliManagementSessionInfo {
        let mut sessions = self.cli_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut reasons = self
            .cli_session_reasons
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::prune_cli_sessions_locked(&mut sessions, &mut reasons, expected_uid, now_ms);
        // Replace any existing session bound to the same invoking CLI instance.
        sessions.retain(|_, existing| {
            !Self::bindings_match_kernel(&existing.binding, &session.binding)
        });
        reasons.remove(&(
            session.binding.bound_pid,
            session.binding.bound_start_time_us,
        ));
        let info = session.to_info(now_ms);
        sessions.insert(session.session_id.clone(), session);
        info
    }

    /// Passive read-only lookup of any active CLI session bound to `binding`.
    /// NEVER extends `last_activity_ms`.
    fn inspect_cli_session(
        &self,
        binding: &CliProcessBinding,
        current_bound_host: Option<&BoundHostMainAgent>,
        expected_uid: u32,
        now_ms: i64,
        verify_host_live: impl Fn(&BoundHostMainAgent) -> bool,
    ) -> CliManagementSessionInfo {
        let mut sessions = self.cli_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut reasons = self
            .cli_session_reasons
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::prune_cli_sessions_locked(&mut sessions, &mut reasons, expected_uid, now_ms);

        let matching_id = sessions
            .iter()
            .find(|(_, s)| Self::bindings_match_kernel(&s.binding, binding))
            .map(|(id, _)| id.clone());
        if let Some(sid) = matching_id {
            let (host_matches, host_still_ok) = match sessions.get(&sid) {
                Some(s) => (
                    s.bound_host.as_ref() == current_bound_host,
                    s.bound_host.as_ref().is_none_or(&verify_host_live),
                ),
                None => (false, false),
            };
            if !host_matches || !host_still_ok {
                if let Some(removed) = sessions.remove(&sid) {
                    let reason = if !host_still_ok {
                        "instance_exited"
                    } else {
                        "binding_mismatch"
                    };
                    reasons.insert(
                        (
                            removed.binding.bound_pid,
                            removed.binding.bound_start_time_us,
                        ),
                        reason.to_string(),
                    );
                }
            } else if let Some(sess) = sessions.get(&sid) {
                return sess.to_info(now_ms);
            }
        }

        let reason = reasons
            .get(&(binding.bound_pid, binding.bound_start_time_us))
            .cloned()
            .unwrap_or_else(|| "inactive".to_string());
        CliManagementSessionInfo {
            active: false,
            bound_pid: Some(binding.bound_pid),
            bound_executable: Some(binding.bound_executable.to_string_lossy().into_owned()),
            bound_tty: binding.bound_tty.clone(),
            idle_timeout_ms: CLI_SESSION_IDLE_TIMEOUT_MS,
            binding_available: true,
            status_reason: Some(reason),
            ..CliManagementSessionInfo::default()
        }
    }

    fn stop_cli_session(
        &self,
        binding: &CliProcessBinding,
        explicit_session_id: Option<&str>,
        expected_uid: u32,
        now_ms: i64,
    ) -> CliManagementSessionInfo {
        let mut sessions = self.cli_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut reasons = self
            .cli_session_reasons
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::prune_cli_sessions_locked(&mut sessions, &mut reasons, expected_uid, now_ms);

        let target_id = if let Some(sid) = explicit_session_id {
            sessions
                .get(sid)
                .filter(|s| Self::bindings_match_kernel(&s.binding, binding))
                .map(|_| sid.to_string())
        } else {
            sessions
                .iter()
                .find(|(_, s)| Self::bindings_match_kernel(&s.binding, binding))
                .map(|(id, _)| id.clone())
        };
        if let Some(sid) = target_id {
            sessions.remove(&sid);
            reasons.insert(
                (binding.bound_pid, binding.bound_start_time_us),
                "logged_out".to_string(),
            );
        }
        CliManagementSessionInfo {
            active: false,
            bound_pid: Some(binding.bound_pid),
            bound_executable: Some(binding.bound_executable.to_string_lossy().into_owned()),
            bound_tty: binding.bound_tty.clone(),
            idle_timeout_ms: CLI_SESSION_IDLE_TIMEOUT_MS,
            binding_available: true,
            status_reason: Some("logged_out".to_string()),
            ..CliManagementSessionInfo::default()
        }
    }

    /// Validate a continuous CLI management session against the invoking peer's kernel binding,
    /// idle timeout, and host Main Agent liveness. Updates `last_activity_ms` ONLY when
    /// `passive == false` (background polling NEVER renews idle expiration).
    fn validate_cli_session(
        &self,
        req: CliSessionValidation<'_>,
        verify_host_live: impl Fn(&BoundHostMainAgent) -> bool,
    ) -> Result<(String, String, String), PatmatError> {
        let CliSessionValidation {
            session_id,
            caller_binding,
            current_bound_host,
            expected_uid,
            now_ms,
            passive,
        } = req;
        let mut sessions = self.cli_sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut reasons = self
            .cli_session_reasons
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::prune_cli_sessions_locked(&mut sessions, &mut reasons, expected_uid, now_ms);

        let Some(sess) = sessions.get_mut(session_id) else {
            let reason_hint = reasons
                .get(&(caller_binding.bound_pid, caller_binding.bound_start_time_us))
                .map(String::as_str)
                .unwrap_or("expired_or_unknown");
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "CLI management session {session_id} is no longer active ({reason_hint}); authenticate again"
                ),
            )
            .with_stage("auth"));
        };

        if !Self::bindings_match_kernel(&sess.binding, caller_binding) {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "CLI management session is bound to a different CLI instance and cannot be inherited by child processes, copied environments, or reopened terminals",
            )
            .with_stage("auth"));
        }

        if sess.bound_host.as_ref() != current_bound_host {
            let key = (sess.binding.bound_pid, sess.binding.bound_start_time_us);
            sessions.remove(session_id);
            reasons.insert(key, "binding_mismatch".to_string());
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "CLI management session host instance binding no longer matches current verified host binding; authenticate again",
            )
            .with_stage("auth"));
        }

        if let Some(ref bh) = sess.bound_host {
            if !verify_host_live(bh) {
                let key = (sess.binding.bound_pid, sess.binding.bound_start_time_us);
                sessions.remove(session_id);
                reasons.insert(key, "instance_exited".to_string());
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "bound host CLI instance exited or changed incarnation; CLI management session invalidated",
                )
                .with_stage("auth"));
            }
        }

        if !passive {
            sess.last_activity_ms = now_ms;
        }
        Ok((
            sess.principal_id.clone(),
            sess.connection_id.clone(),
            sess.conversation_id.clone(),
        ))
    }
    fn insert_cli_grant(&self, grant_id: String, grant: CliGrant) {
        let mut map = self.cli_grants.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, g| g.expires_at > now);
        map.insert(grant_id, grant);
    }

    fn consume_cli_grant(
        &self,
        ipc_conn_id: u64,
        grant_id: &str,
        verb: &str,
        args_sha256: &str,
        expected_target_summary: Option<&str>,
        wait_ask_id: Option<&str>,
    ) -> Result<(String, String, String), PatmatError> {
        let mut map = self.cli_grants.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let Some(grant) = map.get_mut(grant_id) else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "management authorization grant is unknown or expired",
            )
            .with_stage("auth"));
        };
        if grant.ipc_conn_id != ipc_conn_id {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "management authorization grant does not belong to this connection",
            )
            .with_stage("auth"));
        }
        if now > grant.expires_at {
            map.remove(grant_id);
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "management authorization grant expired",
            )
            .with_stage("auth"));
        }

        // Special Q21 L1941 + #36 + #43 allowance: the single bounded wait immediately following an
        // authorized `ask`, `send`, or `start` on the SAME connection for the SAME admitted ask ID.
        if verb == "result"
            && matches!(grant.verb.as_str(), "ask" | "send" | "start")
            && grant.consumed
        {
            if !grant.wait_consumed
                && wait_ask_id.is_some()
                && grant.allowed_wait_ask_id.as_deref() == wait_ask_id
            {
                grant.wait_consumed = true;
                return Ok((
                    grant.principal_id.clone(),
                    grant.connection_id.clone(),
                    grant.conversation_id.clone(),
                ));
            }
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "management authorization grant cannot be reused for a different query",
            )
            .with_stage("auth"));
        }

        if grant.consumed {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "management authorization grant was already consumed (replay rejected)",
            )
            .with_stage("auth"));
        }
        if grant.verb != verb {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "management authorization grant was issued for {}, not {verb}",
                    grant.verb
                ),
            )
            .with_stage("auth"));
        }
        if grant.args_sha256 != args_sha256
            || grant.target_summary.as_deref() != expected_target_summary
        {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "management authorization arguments do not match the authorized operation",
            )
            .with_stage("auth"));
        }
        grant.consumed = true;
        Ok((
            grant.principal_id.clone(),
            grant.connection_id.clone(),
            grant.conversation_id.clone(),
        ))
    }

    pub(super) fn bind_ask_wait_to_grant(&self, grant_id: &str, ask_id: &str) {
        let mut map = self.cli_grants.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(grant) = map.get_mut(grant_id) {
            grant.allowed_wait_ask_id = Some(ask_id.to_string());
        }
    }

    fn register_desktop_ipc(&self, ipc_conn_id: u64, connection_id: String) {
        let mut map = self
            .desktop_ipc_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert(ipc_conn_id, connection_id);
    }

    /// Returns true if `ipc_conn_id` is an active registered Desktop MCP control connection.
    pub fn is_desktop_control_conn(&self, ipc_conn_id: u64) -> bool {
        let conns = self
            .desktop_ipc_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        conns.contains_key(&ipc_conn_id)
    }

    /// Purge all grants and return any desktop `connection_id` owned by a closing IPC connection.
    pub fn on_ipc_disconnect(&self, ipc_conn_id: u64) -> Option<String> {
        {
            let mut grants = self.cli_grants.lock().unwrap_or_else(|e| e.into_inner());
            grants.retain(|_, g| g.ipc_conn_id != ipc_conn_id);
        }
        let mut conns = self
            .desktop_ipc_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        conns.remove(&ipc_conn_id)
    }
}

/// Verified desktop pairing snapshot captured at request authentication time so admission
/// transactions can re-verify generation & active connection atomically (F7).
#[derive(Clone, Debug)]
struct VerifiedDesktopCaller {
    client_id: String,
    credential_hash: Vec<u8>,
    paired_at: i64,
}

/// Verified management caller identity (strictly pane-less per rulings Q23, enriched in #35 with
/// granted [`ManagementScope`] and desktop provenance ambiguity classification).
#[derive(Clone, Debug)]
pub(crate) struct VerifiedManagementCaller {
    pub principal_id: String,
    pub connection_id: String,
    pub conversation_id: String,
    pub address: String,
    pub cli_grant_id: Option<String>,
    pub cli_session_id: Option<String>,
    desktop_client: Option<VerifiedDesktopCaller>,
    pub management_scope: ManagementScope,
    pub provenance_ambiguous: bool,
    pub ambiguity_reason: Option<String>,
}

impl VerifiedManagementCaller {
    /// Derive the caller-specific RAM-only [`PromptOwner`] key for one-shot `prompt_id` binding (#37).
    pub(crate) fn prompt_owner(&self) -> PromptOwner {
        if self.desktop_client.is_some() {
            PromptOwner::ManagementDesktop {
                principal_id: self.principal_id.clone(),
                connection_id: self.connection_id.clone(),
                conversation_id: self.conversation_id.clone(),
            }
        } else if let Some(ref sid) = self.cli_session_id {
            PromptOwner::ManagementCliSession {
                principal_id: self.principal_id.clone(),
                session_id: sid.clone(),
            }
        } else {
            PromptOwner::ManagementCli {
                principal_id: self.principal_id.clone(),
            }
        }
    }

    /// Re-verify under the per-target lock that a desktop pairing/connection was not revoked,
    /// rotated, or disconnected while queued on `target_lock` (F7).
    pub(crate) fn verify_desktop_still_active(
        &self,
        state: &DaemonState,
        op_label: &str,
    ) -> Result<(), PatmatError> {
        let Some(ref d) = self.desktop_client else {
            return Ok(());
        };
        let store = state.store();
        let valid_client = match store.get_management_client(&d.client_id) {
            Ok(Some(rec)) => {
                rec.revoked_at.is_none()
                    && rec.paired_at == d.paired_at
                    && constant_time_eq(&rec.credential_hash, &d.credential_hash)
            }
            _ => false,
        };
        let valid_conn = match store.get_management_connection(&self.connection_id) {
            Ok(Some(c)) => c.client_id == d.client_id && c.disconnected_at.is_none(),
            _ => false,
        };
        if !valid_client || !valid_conn {
            return Err(PatmatError::new(
                ErrorCode::CredentialRevoked,
                format!(
                    "desktop client {} was revoked or re-paired before {op_label}; no host action taken.",
                    d.client_id
                ),
            )
            .with_stage("auth"));
        }
        Ok(())
    }

    pub(super) fn desktop_admission_check(&self) -> Option<DesktopAdmissionCheck<'_>> {
        self.desktop_client.as_ref().map(|d| DesktopAdmissionCheck {
            client_id: &d.client_id,
            expected_credential_hash: &d.credential_hash,
            expected_paired_at: d.paired_at,
            connection_id: &self.connection_id,
        })
    }

    pub(crate) fn desktop_client_id(&self) -> Option<&str> {
        self.desktop_client.as_ref().map(|d| d.client_id.as_str())
    }

    /// Derive the authoritative generation-bound `auth_scope` for this verified management caller.
    pub(crate) fn management_auth_scope(&self) -> String {
        match self.desktop_client.as_ref() {
            Some(d) => format_management_client_auth_scope(&d.client_id, d.paired_at),
            None => format!("management_cli:{}", self.principal_id),
        }
    }
}

/// Shared management authorization request descriptor passed by every management handler (Issue
/// #35 AC2; ADR 0005) so all current and future management operations (`#35`–`#43`) share one
/// authoritative source, session, scope, and ambiguous-provenance confirmation check.
pub(crate) struct ManagementAuthRequest<'a> {
    pub operation: ManagementOperation,
    pub canonical_args: &'a [u8],
    pub expected_target_summary: Option<&'a str>,
    pub wait_ask_id: Option<&'a str>,
    pub targets_subagent: bool,
}

fn cli_verb_for_operation(op: ManagementOperation) -> &'static str {
    match op {
        ManagementOperation::ListAgents => "who",
        ManagementOperation::AskAgent => "ask",
        ManagementOperation::SendMessage => "send",
        ManagementOperation::StartAgent => "start",
        ManagementOperation::RenameAgent => "rename",
        ManagementOperation::CloseAgent => "close",
        ManagementOperation::ListTasks => "tasks",
        ManagementOperation::PeekAgent => "peek",
        ManagementOperation::InterruptAgent => "interrupt",
        ManagementOperation::AnswerDialog => "answer",
        ManagementOperation::GetResult => "result",
        ManagementOperation::Connections => "connections",
        ManagementOperation::Pair => "pair",
        ManagementOperation::Upgrade => "upgrade",
        ManagementOperation::Revoke => "revoke",
        other => other.as_str(),
    }
}

fn subagent_cli_session_err(host: Option<HostKind>) -> PatmatError {
    let mut err = PatmatError::new(
        ErrorCode::NotAuthorized,
        "sub-agents cannot open or inherit a CLI management session (ADR 0005 / ADR 0006)",
    )
    .with_stage("auth");
    if let Some(h) = host {
        err = err.with_host(h.as_str());
    }
    err
}

fn matches_caller_ancestry(peer: PeerCreds, binding: &CliProcessBinding, sub_pid: i32) -> bool {
    if sub_pid <= 1 {
        return false;
    }
    let peer_match = peer
        .pid
        .is_some_and(|p| is_process_descendant(p as i32, sub_pid));
    let parent_match = is_process_descendant(binding.bound_pid as i32, sub_pid);
    peer_match || parent_match
}

fn extract_hc_terminal_live_pids(raw: &Value) -> Vec<i32> {
    let mut pids = Vec::new();
    for cand in [
        raw.get("program")
            .and_then(|p| p.get("pid"))
            .and_then(Value::as_i64),
        raw.get("foreground")
            .and_then(|f| f.get("pid"))
            .and_then(Value::as_i64),
        raw.get("pid").and_then(Value::as_i64),
    ] {
        if let Some(p) = cand.filter(|&v| v > 1 && v <= i64::from(i32::MAX)) {
            let pid = p as i32;
            if !pids.contains(&pid) {
                pids.push(pid);
            }
        }
    }
    pids
}

#[derive(Default, Debug)]
struct SubagentProbeEvidence {
    herdr_unverified: bool,
    hc_unverified: bool,
    unresolved_reservation: bool,
}

impl SubagentProbeEvidence {
    fn any_unverified(&self) -> bool {
        self.herdr_unverified || self.hc_unverified || self.unresolved_reservation
    }
}

#[derive(Default)]
struct SubagentStoreSnapshot {
    herdr_subagent_addrs: Vec<HostAddress>,
    hc_subagent_addrs: Vec<HostAddress>,
    child_instance_ids: HashSet<String>,
    reservation_ids: HashSet<String>,
    evidence: SubagentProbeEvidence,
}

fn push_unique_host_addr(list: &mut Vec<HostAddress>, addr: HostAddress) {
    if !list.iter().any(|a| {
        a.pane_id == addr.pane_id
            && a.session.host == addr.session.host
            && a.session.endpoint == addr.session.endpoint
            && a.session.host_generation == addr.session.host_generation
    }) {
        list.push(addr);
    }
}

fn collect_subagent_store_snapshot(
    store: &patmat_store::Store,
    peer: PeerCreds,
    binding: &CliProcessBinding,
) -> Result<SubagentStoreSnapshot, PatmatError> {
    let mut snap = SubagentStoreSnapshot::default();
    let sessions = store
        .list_workspace_sessions()
        .map_err(|e| e.with_stage("auth"))?;
    for sess in sessions {
        let ws = WorkspaceSession {
            host: sess.host,
            session_name: sess.session_name.clone(),
            endpoint: sess.endpoint.clone(),
            host_generation: sess.host_generation.clone(),
        };
        let rels = store
            .list_active_spawn_relations_in_session(&sess.session_id)
            .map_err(|e| e.with_stage("auth"))?;
        for (_rel, child_inst) in rels {
            snap.child_instance_ids
                .insert(child_inst.instance_id.clone());
            let reliable_pid = extract_pid_from_incarnation(
                &child_inst.incarnation_kind,
                &child_inst.incarnation_value,
            );
            if let Some(sub_pid) = reliable_pid {
                if matches_caller_ancestry(peer, binding, sub_pid) {
                    return Err(subagent_cli_session_err(Some(sess.host)));
                }
            }
            if child_inst.pane_id.trim().is_empty() {
                if reliable_pid.is_none() {
                    snap.evidence.unresolved_reservation = true;
                    match sess.host {
                        HostKind::Herdr => snap.evidence.herdr_unverified = true,
                        HostKind::Hc => snap.evidence.hc_unverified = true,
                    }
                }
                continue;
            }
            let addr = HostAddress {
                session: ws.clone(),
                pane_id: child_inst.pane_id,
            };
            match sess.host {
                HostKind::Herdr => push_unique_host_addr(&mut snap.herdr_subagent_addrs, addr),
                HostKind::Hc => push_unique_host_addr(&mut snap.hc_subagent_addrs, addr),
            }
        }
    }

    let mut stmt = store
        .connection()
        .prepare(
            "SELECT sr.reservation_id, sr.session_id, ws.host, ws.session_name, ws.endpoint,
                    ws.host_generation, sr.pane_id, sr.child_instance_id,
                    i.incarnation_kind, i.incarnation_value
             FROM spawn_reservations sr
             LEFT JOIN workspace_sessions ws
               ON ws.session_id = sr.session_id
             LEFT JOIN instances i
               ON i.instance_id = sr.child_instance_id AND i.ended_at IS NULL
             WHERE sr.released_at IS NULL",
        )
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to prepare spawn_reservations query: {e}"),
            )
            .with_stage("auth")
        })?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
            ))
        })
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to query spawn_reservations: {e}"),
            )
            .with_stage("auth")
        })?;

    for row_res in rows {
        let (
            reservation_id,
            _session_id,
            host_str_opt,
            session_name_opt,
            endpoint_opt,
            host_gen_opt,
            pane_opt,
            child_inst_opt,
            inc_kind_opt,
            inc_val_opt,
        ) = row_res.map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to decode spawn_reservations row: {e}"),
            )
            .with_stage("auth")
        })?;
        snap.reservation_ids.insert(reservation_id);
        if let Some(cid) = child_inst_opt.filter(|s| !s.is_empty()) {
            snap.child_instance_ids.insert(cid);
        }
        let host_opt = host_str_opt.as_deref().and_then(|s| match s {
            "herdr" => Some(HostKind::Herdr),
            "hc" => Some(HostKind::Hc),
            _ => None,
        });
        let reliable_pid = match (inc_kind_opt.as_deref(), inc_val_opt.as_deref()) {
            (Some(k), Some(v)) => extract_pid_from_incarnation(k, v),
            _ => None,
        };
        if let Some(sub_pid) = reliable_pid {
            if matches_caller_ancestry(peer, binding, sub_pid) {
                return Err(subagent_cli_session_err(host_opt));
            }
        }
        let pane_id_opt = pane_opt.filter(|s| !s.trim().is_empty());
        match (
            host_opt,
            session_name_opt,
            endpoint_opt,
            host_gen_opt,
            pane_id_opt,
        ) {
            (
                Some(host),
                Some(session_name),
                Some(endpoint),
                Some(host_generation),
                Some(pane_id),
            ) => {
                let addr = HostAddress {
                    session: WorkspaceSession {
                        host,
                        session_name,
                        endpoint,
                        host_generation,
                    },
                    pane_id,
                };
                match host {
                    HostKind::Herdr => push_unique_host_addr(&mut snap.herdr_subagent_addrs, addr),
                    HostKind::Hc => push_unique_host_addr(&mut snap.hc_subagent_addrs, addr),
                }
            }
            _ => {
                if reliable_pid.is_none() {
                    snap.evidence.unresolved_reservation = true;
                    if let Some(host) = host_opt {
                        match host {
                            HostKind::Herdr => snap.evidence.herdr_unverified = true,
                            HostKind::Hc => snap.evidence.hc_unverified = true,
                        }
                    }
                }
            }
        }
    }
    Ok(snap)
}

fn pane_is_active_subagent_in_store(
    store: &patmat_store::Store,
    session_id: &str,
    pane_id: &str,
) -> Result<bool, PatmatError> {
    if store
        .find_unreleased_subagent_reservation_for_caller(None, Some(session_id), pane_id)
        .map_err(|e| e.with_stage("auth"))?
        .is_some()
    {
        return Ok(true);
    }
    if let Some(inst) = store
        .get_live_instance_on_pane(session_id, pane_id)
        .map_err(|e| e.with_stage("auth"))?
    {
        if store
            .get_spawn_relation_any(&inst.instance_id)
            .map_err(|e| e.with_stage("auth"))?
            .is_some()
            || store
                .has_unreleased_subagent_reservation_for_instance(&inst.instance_id)
                .map_err(|e| e.with_stage("auth"))?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Inspect active sub-agent instances in SQLite plus optional host caller claims to guarantee a
/// sub-agent can NEVER start or inherit a continuous CLI management session (Issue #35 AC3, P2,
/// P-C3), and return the verified live Main Agent instance when running inside `herdr` or `hc`
/// (P9). Never holds the SQLite lock across host probes; fails closed on any SQLite error,
/// empty/failed PID probe, unbound reservation, or post-probe reservation race.
fn verify_cli_not_subagent_and_bind_host(
    state: &DaemonState,
    peer: PeerCreds,
    caller_opt: Option<&CallerClaims>,
    binding: &CliProcessBinding,
    now_ms: i64,
) -> Result<Option<BoundHostMainAgent>, PatmatError> {
    if peer.pid.is_none() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "IPC peer PID evidence is unavailable; cannot issue a continuous CLI management session — fall back to per-operation authentication",
        )
        .with_stage("auth"));
    }

    // 1. Snapshot active sub-agents and unreleased reservations under the store lock (fail-closed
    //    on any SQLite error), then release the lock before executing any host commands.
    let initial = {
        let store = state.store();
        collect_subagent_store_snapshot(&store, peer, binding)?
    };
    let mut evidence = initial.evidence;

    if !initial.herdr_subagent_addrs.is_empty() {
        let herdr_adapter = state.adapter(HostKind::Herdr);
        for addr in &initial.herdr_subagent_addrs {
            match herdr_adapter.pane_live_pids(addr) {
                Ok(Some(live_pids)) => {
                    let valid_pids: Vec<i32> = live_pids.into_iter().filter(|&p| p > 1).collect();
                    if valid_pids.is_empty() {
                        evidence.herdr_unverified = true;
                    } else {
                        for live_pid in valid_pids {
                            if matches_caller_ancestry(peer, binding, live_pid) {
                                return Err(subagent_cli_session_err(Some(HostKind::Herdr)));
                            }
                        }
                    }
                }
                Ok(None) | Err(_) => {
                    evidence.herdr_unverified = true;
                }
            }
        }
    }
    if !initial.hc_subagent_addrs.is_empty() {
        let hc_adapter = state.adapter(HostKind::Hc);
        for addr in &initial.hc_subagent_addrs {
            let mut verified_pids: Vec<i32> = Vec::new();
            if let Ok(Some(live_pids)) = hc_adapter.pane_live_pids(addr) {
                verified_pids = live_pids.into_iter().filter(|&p| p > 1).collect();
            }
            if verified_pids.is_empty() {
                if let Ok(live_term) = hc_adapter.inspect(addr, now_ms) {
                    verified_pids = extract_hc_terminal_live_pids(&live_term.raw);
                }
            }
            if verified_pids.is_empty() {
                evidence.hc_unverified = true;
            } else {
                for live_pid in verified_pids {
                    if matches_caller_ancestry(peer, binding, live_pid) {
                        return Err(subagent_cli_session_err(Some(HostKind::Hc)));
                    }
                }
            }
        }
    }

    // Re-check SQLite after host probing to close any TOCTOU window where a reservation or
    // sub-agent was created while host commands were running.
    if !initial.herdr_subagent_addrs.is_empty() || !initial.hc_subagent_addrs.is_empty() {
        let post = {
            let store = state.store();
            collect_subagent_store_snapshot(&store, peer, binding)?
        };
        if post.evidence.unresolved_reservation
            || post
                .reservation_ids
                .iter()
                .any(|id| !initial.reservation_ids.contains(id))
            || post
                .child_instance_ids
                .iter()
                .any(|id| !initial.child_instance_ids.contains(id))
        {
            evidence.unresolved_reservation = true;
        }
    }

    // 2. When host caller env hints are absent (standalone terminal or env-stripped sub-agent),
    //    we MUST fail closed whenever any active sub-agent or reservation remains unverified
    //    rather than relying on executable basename heuristics.
    let Some((claims, host_kind)) = caller_opt.and_then(|c| c.host.map(|h| (c, h))) else {
        if evidence.any_unverified() {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                "cannot exclude active or reserving sub-agent ancestry while live host PID evidence is unverified; fall back to per-operation authentication",
            )
            .with_stage("auth"));
        }
        return Ok(None);
    };
    let Some(claimed_pane) = claims.pane_id.as_deref().filter(|s| !s.is_empty()) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "incomplete {} host caller environment (missing pane/terminal ID); cannot verify caller is not a sub-agent — fall back to per-operation authentication",
                host_kind.as_str()
            ),
        )
        .with_stage("auth")
        .with_host(host_kind.as_str()));
    };

    let adapter = state.adapter(host_kind);
    let caller_ev = match adapter.identify_caller(claims, peer.pid, now_ms) {
        Ok(ev) => ev,
        Err(e) => {
            let explicit_endpoint = match host_kind {
                HostKind::Herdr => claims.socket_path.as_deref().filter(|s| !s.is_empty()),
                HostKind::Hc => claims
                    .hc_terminal_socket
                    .as_deref()
                    .filter(|s| !s.is_empty()),
            };
            if let Some(ep) = explicit_endpoint {
                let store = state.store();
                if let Ok(sessions) = store.list_workspace_sessions() {
                    let matching: Vec<_> = sessions
                        .into_iter()
                        .filter(|s| s.host == host_kind && s.endpoint == ep)
                        .collect();
                    if matching.len() == 1
                        && matches!(
                            pane_is_active_subagent_in_store(
                                &store,
                                &matching[0].session_id,
                                claimed_pane
                            ),
                            Ok(true)
                        )
                    {
                        return Err(subagent_cli_session_err(Some(host_kind)));
                    }
                }
            }
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "cannot verify {} host caller identity for CLI management session ({}); fall back to per-operation authentication",
                    host_kind.as_str(),
                    e.message
                ),
            )
            .with_stage("auth")
            .with_host(host_kind.as_str()));
        }
    };
    let Some(pane_id) = caller_ev.pane_id.as_deref() else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "host {} did not confirm a caller pane/terminal ID; fall back to per-operation authentication",
                host_kind.as_str()
            ),
        )
        .with_stage("auth")
        .with_host(host_kind.as_str()));
    };
    let Some(agent) = caller_ev.agent.as_ref() else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "cannot bind continuous CLI management session to an unverified {} host instance; fall back to per-operation authentication",
                host_kind.as_str()
            ),
        )
        .with_stage("auth")
        .with_host(host_kind.as_str()));
    };
    let Some(inc) = agent.incarnation.as_ref() else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "host {} caller incarnation is unverified; fall back to per-operation authentication",
                host_kind.as_str()
            ),
        )
        .with_stage("auth")
        .with_host(host_kind.as_str()));
    };

    // P9: If a freshly started Main Agent invokes `manage session start` before any prior `who` or
    // `card`, SQLite may not yet have its workspace session or live instance row. Once live host
    // identity is verified above, reconcile this session via the standard `collect_session_agents`
    // path so legitimate Main Agents are registered cleanly while keeping sub-agent rejection intact.
    let needs_reconcile = {
        let store = state.store();
        let sess_id_opt = store
            .find_workspace_session_id_readonly(
                caller_ev.session.host,
                &caller_ev.session.endpoint,
                &caller_ev.session.host_generation,
            )
            .map_err(|e| e.with_stage("auth"))?;
        if let Some(ref sid) = sess_id_opt {
            if pane_is_active_subagent_in_store(&store, sid, pane_id)? {
                return Err(subagent_cli_session_err(Some(host_kind)));
            }
            store
                .get_live_instance_on_pane(sid, pane_id)
                .map_err(|e| e.with_stage("auth"))?
                .is_none()
        } else {
            true
        }
    };
    if needs_reconcile {
        let _mut_guard = state.try_enter_mutation()?;
        let known_sessions = {
            let store = state.store();
            store
                .list_workspace_sessions()
                .map_err(|e| e.with_stage("auth"))?
        };
        let mut discovered_tmp = Vec::new();
        let mut unavailable_tmp = Vec::new();
        let _ = collect_session_agents(
            state,
            adapter,
            caller_ev.session.clone(),
            &known_sessions,
            now_ms,
            &mut discovered_tmp,
            &mut unavailable_tmp,
        );
    }

    let bound = {
        let store = state.store();
        let sess_id_opt = store
            .find_workspace_session_id_readonly(
                caller_ev.session.host,
                &caller_ev.session.endpoint,
                &caller_ev.session.host_generation,
            )
            .map_err(|e| e.with_stage("auth"))?;
        let Some(session_id) = sess_id_opt else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "cannot bind continuous CLI management session to an unverified {} host instance; fall back to per-operation authentication",
                    host_kind.as_str()
                ),
            )
            .with_stage("auth")
            .with_host(host_kind.as_str()));
        };
        if pane_is_active_subagent_in_store(&store, &session_id, pane_id)? {
            return Err(subagent_cli_session_err(Some(host_kind)));
        }
        let Some(inst) = store
            .get_live_instance_on_pane(&session_id, pane_id)
            .map_err(|e| e.with_stage("auth"))?
        else {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "host {} caller pane {pane_id} is not a verified live instance in store; fall back to per-operation authentication",
                    host_kind.as_str()
                ),
            )
            .with_stage("auth")
            .with_host(host_kind.as_str()));
        };
        if store
            .get_spawn_relation_any(&inst.instance_id)
            .map_err(|e| e.with_stage("auth"))?
            .is_some()
            || store
                .has_unreleased_subagent_reservation_for_instance(&inst.instance_id)
                .map_err(|e| e.with_stage("auth"))?
        {
            return Err(subagent_cli_session_err(Some(host_kind)));
        }
        if inst.incarnation_kind != inc.kind || inst.incarnation_value != inc.value {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "host {} caller incarnation mismatch on pane {pane_id}; fall back to per-operation authentication",
                    host_kind.as_str()
                ),
            )
            .with_stage("auth")
            .with_host(host_kind.as_str()));
        }

        // Re-check reservation/sub-agent snapshot after `identify_caller` and any on-demand
        // reconciliation so a sub-agent created during host calls with a matching reliable PID
        // cannot slip past.
        let _ = collect_subagent_store_snapshot(&store, peer, binding)?;

        BoundHostMainAgent {
            host: host_kind,
            session_id,
            instance_id: inst.instance_id,
            pane_id: pane_id.to_string(),
            incarnation_kind: inc.kind.clone(),
            incarnation_value: inc.value.clone(),
        }
    };

    // P-W2 / P-C3: Unconditionally verify kernel process ancestry against the freshly verified
    // Main Agent pane live PIDs for EVERY bound host Main Agent CLI session — never trust
    // self-reported `HERDR_ENV`/`HERDR_PANE_ID`/`HC_TERMINAL_ID` alone, even when zero sub-agents
    // exist.
    {
        let mut main_live_pids: Vec<i32> = Vec::new();
        if let Some(pid) = extract_pid_from_incarnation(&inc.kind, &inc.value) {
            main_live_pids.push(pid);
        }
        let main_addr = HostAddress {
            session: caller_ev.session.clone(),
            pane_id: pane_id.to_string(),
        };
        if let Ok(Some(live_pids)) = adapter.pane_live_pids(&main_addr) {
            for pid in live_pids.into_iter().filter(|&p| p > 1) {
                if !main_live_pids.contains(&pid) {
                    main_live_pids.push(pid);
                }
            }
        }
        if main_live_pids.is_empty() && host_kind == HostKind::Hc {
            for pid in extract_hc_terminal_live_pids(&agent.raw) {
                if !main_live_pids.contains(&pid) {
                    main_live_pids.push(pid);
                }
            }
        }
        let caller_proven_in_main_pane = main_live_pids
            .into_iter()
            .any(|main_pid| matches_caller_ancestry(peer, binding, main_pid));
        if !caller_proven_in_main_pane {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "cannot prove caller process ancestry belongs to verified {} Main Agent pane {pane_id}; fall back to per-operation authentication",
                    host_kind.as_str()
                ),
            )
            .with_stage("auth")
            .with_host(host_kind.as_str()));
        }
    }

    Ok(Some(bound))
}

fn extract_pid_from_incarnation(kind: &str, value: &str) -> Option<i32> {
    match kind {
        // Real `hc` instances store `incarnation_kind = "process"` (`<pid>:<start_us>` or
        // `<pid>:<created_ms>`) or `"terminal"` (`<pid>:<created_ms>`), alongside explicit PID kinds.
        "process" | "terminal" | "pid" | "process_pid" | "hc:agent_ancestry_pid" | "herdr:pid" => {
            if let Ok(p) = value.parse::<i32>() {
                if p > 1 {
                    return Some(p);
                }
            }
            if let Some(prefix) = value.split(':').next() {
                if let Ok(p) = prefix.parse::<i32>() {
                    if p > 1 {
                        return Some(p);
                    }
                }
            }
            None
        }
        // Detached `dsh_acp` bindings store `v1:<transport_gen>:<acp_session_id>:<dsh_pid>:<dsh_start_us>`.
        "dsh_acp" => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() >= 5 && parts[0] == "v1" {
                if let Ok(p) = parts[parts.len() - 2].parse::<i32>() {
                    if p > 1 {
                        return Some(p);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn verify_bound_host_main_agent_live(state: &DaemonState, bh: &BoundHostMainAgent) -> bool {
    let store = state.store();
    let Ok(Some(inst)) = store.get_instance(&bh.instance_id) else {
        return false;
    };
    if inst.ended_at.is_some() || inst.session_id != bh.session_id || inst.pane_id != bh.pane_id {
        return false;
    }
    if inst.incarnation_kind != bh.incarnation_kind
        || inst.incarnation_value != bh.incarnation_value
    {
        return false;
    }
    match store.get_spawn_relation_any(&bh.instance_id) {
        Ok(None) => {}
        _ => return false,
    }
    match store.has_unreleased_subagent_reservation_for_instance(&bh.instance_id) {
        Ok(false) => {}
        _ => return false,
    }
    matches!(
        pane_is_active_subagent_in_store(&store, &bh.session_id, &bh.pane_id),
        Ok(false)
    )
}

/// Derive the canonical `(verb, args_sha256, target_summary)` tuple directly daemon-side from
/// the structured CLI operation (MF-02, Q21). Prevents any client from spoofing the Touch ID /
/// LocalAuthentication prompt text independently of the authorized arguments.
fn derive_cli_auth_binding(
    op: &ManageCliOperation,
) -> Result<(&'static str, String, Option<String>), PatmatError> {
    let sanitize_non_empty = |raw: &str, label: &str| -> Result<String, PatmatError> {
        let cleaned = sanitize_single_line(raw).map_err(|e| e.with_stage("auth"))?;
        if cleaned.is_empty() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("management authorization requires a non-empty {label}"),
            )
            .with_stage("auth"));
        }
        Ok(cleaned)
    };

    match op {
        ManageCliOperation::Who => Ok(("who", sha256_hex(b"{}"), None)),
        ManageCliOperation::Connections => Ok(("connections", sha256_hex(b"{}"), None)),
        ManageCliOperation::Ask { args } => {
            let summary = sanitize_non_empty(&args.to, "target")?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("ask", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::SendMessage { args } => {
            let summary = sanitize_non_empty(&args.to, "target")?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("send", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::StartAgent { args } => {
            let summary = super::manage_lifecycle::start_agent_auth_summary(args)?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("start", sha256_hex(&canonical), summary))
        }
        ManageCliOperation::RenameAgent { args } => {
            let summary = super::manage_lifecycle::rename_agent_auth_summary(args)?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("rename", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::CloseAgent { args } => {
            // Zero-persistence invariant (#38): target_summary carries ONLY sanitized target
            // address — NEVER snapshot tokens or any screen/draft data.
            let summary = sanitize_non_empty(&args.to, "target")?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("close", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::ListTasks { args } => {
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("tasks", sha256_hex(&canonical), None))
        }
        ManageCliOperation::PeekAgent { args } => {
            let summary = sanitize_non_empty(&args.to, "target")?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("peek", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::InterruptAgent { args } => {
            let summary = sanitize_non_empty(&args.to, "target")?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("interrupt", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::AnswerDialog { args } => {
            // Zero-persistence invariant (#37 / Spec #78): target_summary carries ONLY sanitized
            // target address — NEVER choice/prompt_text input or prompt_id, and canonical_args
            // excludes raw prompt_text so low-entropy text cannot be offline-guessed.
            let summary = sanitize_non_empty(&args.to, "target")?;
            let canonical = args
                .canonical_args_redacted_for_persistence()
                .map_err(|e| {
                    PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
                })?;
            Ok(("answer", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::Result { args } => {
            let id = args.id.as_deref().filter(|s| !s.is_empty());
            let op_id = args.operation_id.as_deref().filter(|s| !s.is_empty());
            let summary = match (id, op_id) {
                (Some(req_id), None) => sanitize_non_empty(req_id, "id")?,
                (None, Some(oid)) => sanitize_non_empty(oid, "operation_id")?,
                (Some(_), Some(_)) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "result authorization accepts either id or operation_id, not both",
                    )
                    .with_stage("auth"));
                }
                (None, None) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "result authorization requires either id or operation_id",
                    )
                    .with_stage("auth"));
                }
            };
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("result", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::Pair { args } => {
            let summary = sanitize_non_empty(&args.client_id, "client_id")?;
            let _ = sanitize_non_empty(&args.app_path, "app_path")?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("pair", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::Upgrade { args } => {
            let summary = sanitize_non_empty(&args.client_id, "client_id")?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("upgrade", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::Revoke { args } => {
            let summary = sanitize_non_empty(&args.client_id, "client_id")?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("revoke", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::CancelTask { args } => {
            let id = args.id.as_deref().filter(|s| !s.is_empty());
            let op_id = args.operation_id.as_deref().filter(|s| !s.is_empty());
            let summary = match (id, op_id) {
                (Some(req_id), None) => sanitize_non_empty(req_id, "id")?,
                (None, Some(oid)) => sanitize_non_empty(oid, "operation_id")?,
                (Some(_), Some(_)) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "cancel_task authorization accepts either id or operation_id, not both",
                    )
                    .with_stage("auth"));
                }
                (None, None) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "cancel_task authorization requires either id or operation_id",
                    )
                    .with_stage("auth"));
                }
            };
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("cancel_task", sha256_hex(&canonical), Some(summary)))
        }
        ManageCliOperation::ResolveDelivery { args } => {
            let id = args.id.as_deref().filter(|s| !s.is_empty());
            let op_id = args.operation_id.as_deref().filter(|s| !s.is_empty());
            let target_ref = match (id, op_id) {
                (Some(req_id), None) => sanitize_non_empty(req_id, "id")?,
                (None, Some(oid)) => sanitize_non_empty(oid, "operation_id")?,
                (Some(_), Some(_)) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "resolve_delivery authorization accepts either id or operation_id, not both",
                    )
                    .with_stage("auth"));
                }
                (None, None) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "resolve_delivery authorization requires either id or operation_id",
                    )
                    .with_stage("auth"));
                }
            };
            let summary = format!("{target_ref} ({})", args.action.as_str());
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("resolve_delivery", sha256_hex(&canonical), Some(summary)))
        }
    }
}

/// Handle `manage_authorize` for explicit CLI (`ManageCli`), continuous bound CLI sessions
/// (`CliSessionStart`/`Status`/`Stop`), Desktop MCP (`ManageMcp`), and shared `OperationCheck`.
pub fn handle_manage_authorize(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    if !transport.allows_management() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "management authorization and management sessions are forbidden over {}; global management requires a direct verifiable local IPC connection.",
                    transport.as_str()
                ),
            )
            .with_stage("auth"),
        ));
    }
    let parsed: ManageAuthorizeParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid manage_authorize parameters: {e}"),
        )
    })?;

    match parsed {
        ManageAuthorizeParams::Cli {
            operation,
            tty_path,
        } => {
            if client_kind != ClientKind::ManageCli {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::AuthDenied,
                        "CLI management authorization requires client_kind=manage_cli",
                    )
                    .with_stage("auth"),
                ));
            }
            let (verb, args_sha256, target_summary) =
                derive_cli_auth_binding(&operation).map_err(|e| RpcError::application(&e))?;

            verify_cli_local_auth(
                &state.paths,
                peer.pid,
                verb,
                target_summary.as_deref(),
                tty_path.as_deref(),
            )
            .map_err(|e| RpcError::application(&e))?;

            let grant_id = format!("g_{}", hex(&random_16()));
            let principal_id = format!("mgr:cli:{}", peer.uid);
            let connection_id = format_id(IdKind::Connection, random_16());
            let conversation_id = format_id(IdKind::Conversation, random_16());

            state.management.insert_cli_grant(
                grant_id.clone(),
                CliGrant {
                    ipc_conn_id,
                    principal_id: principal_id.clone(),
                    connection_id: connection_id.clone(),
                    conversation_id: conversation_id.clone(),
                    verb: verb.to_string(),
                    args_sha256,
                    target_summary,
                    expires_at: Instant::now() + Duration::from_secs(u64::from(AUTH_TIMEOUT_SECS)),
                    consumed: false,
                    allowed_wait_ask_id: None,
                    wait_consumed: false,
                },
            );

            let res = ManageAuthorizeResult {
                grant_id: Some(grant_id),
                principal_id,
                connection_id,
                conversation_id,
                management_scope: ManagementScope::Full,
                provenance_ambiguous: false,
                ambiguity_reason: None,
                cli_session: None,
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        ManageAuthorizeParams::CliSessionStart { tty_path, caller } => {
            if client_kind != ClientKind::ManageCli {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::AuthDenied,
                        "CLI management session requires client_kind=manage_cli",
                    )
                    .with_stage("auth"),
                ));
            }
            let binding =
                inspect_cli_process_binding(peer.pid, peer.uid, tty_path.as_deref()).map_err(
                    |reason| {
                        RpcError::application(
                            &PatmatError::new(
                                ErrorCode::AuthDenied,
                                format!(
                                    "cannot reliably bind continuous CLI management session ({reason}); fall back to per-operation authentication"
                                ),
                            )
                            .with_stage("auth")
                            .with_next_step(
                                "Run `patmat manage ...` interactively for per-operation local user authentication.",
                            ),
                        )
                    },
                )?;
            let now = daemon_now_ms(&state.paths);
            let initial_bound_host =
                verify_cli_not_subagent_and_bind_host(state, peer, caller.as_ref(), &binding, now)
                    .map_err(|e| RpcError::application(&e))?;

            // Require fresh local user authentication to start a continuous CLI session.
            verify_cli_local_auth(
                &state.paths,
                peer.pid,
                "session_start",
                Some(&format!("pid:{}", binding.bound_pid)),
                tty_path.as_deref(),
            )
            .map_err(|e| RpcError::application(&e))?;

            // Re-verify sub-agent / host binding immediately after interactive local auth so a
            // reservation or identity change during the prompt cannot slip into the session table.
            let now_after_auth = daemon_now_ms(&state.paths);
            let bound_host = verify_cli_not_subagent_and_bind_host(
                state,
                peer,
                caller.as_ref(),
                &binding,
                now_after_auth,
            )
            .map_err(|e| RpcError::application(&e))?;
            if bound_host != initial_bound_host {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::AuthDenied,
                        "caller host binding changed during CLI session authentication; retry or authenticate per operation",
                    )
                    .with_stage("auth"),
                ));
            }

            let session_id = format!("ms_{}", hex(&random_16()));
            let principal_id = format!("mgr:cli:{}", peer.uid);
            let connection_id = format_id(IdKind::Connection, random_16());
            let conversation_id = format_id(IdKind::Conversation, random_16());

            let info = state.management.start_cli_session(
                peer.uid,
                now_after_auth,
                CliManagementSession {
                    session_id,
                    principal_id: principal_id.clone(),
                    connection_id: connection_id.clone(),
                    conversation_id: conversation_id.clone(),
                    binding,
                    bound_host,
                    created_at_ms: now_after_auth,
                    last_activity_ms: now_after_auth,
                },
            );

            let res = ManageAuthorizeResult {
                grant_id: None,
                principal_id,
                connection_id,
                conversation_id,
                management_scope: ManagementScope::Full,
                provenance_ambiguous: false,
                ambiguity_reason: None,
                cli_session: Some(info),
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        ManageAuthorizeParams::CliSessionStatus { tty_path, caller } => {
            if client_kind != ClientKind::ManageCli {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::AuthDenied,
                        "CLI management session status requires client_kind=manage_cli",
                    )
                    .with_stage("auth"),
                ));
            }
            let now = daemon_now_ms(&state.paths);
            let principal_id = format!("mgr:cli:{}", peer.uid);
            let info = match inspect_cli_process_binding(peer.pid, peer.uid, tty_path.as_deref()) {
                Err(_) => CliManagementSessionInfo {
                    active: false,
                    idle_timeout_ms: CLI_SESSION_IDLE_TIMEOUT_MS,
                    binding_available: false,
                    status_reason: Some("binding_unavailable".to_string()),
                    ..CliManagementSessionInfo::default()
                },
                Ok(binding) => {
                    match verify_cli_not_subagent_and_bind_host(
                        state,
                        peer,
                        caller.as_ref(),
                        &binding,
                        now,
                    ) {
                        Err(e) => {
                            let reason = if e.code == ErrorCode::NotAuthorized {
                                "subagent_forbidden"
                            } else {
                                "binding_unavailable"
                            };
                            CliManagementSessionInfo {
                                active: false,
                                bound_pid: Some(binding.bound_pid),
                                bound_executable: Some(
                                    binding.bound_executable.to_string_lossy().into_owned(),
                                ),
                                bound_tty: binding.bound_tty,
                                idle_timeout_ms: CLI_SESSION_IDLE_TIMEOUT_MS,
                                binding_available: false,
                                status_reason: Some(reason.to_string()),
                                ..CliManagementSessionInfo::default()
                            }
                        }
                        Ok(current_bound_host) => {
                            // Strictly passive read: NEVER modifies `last_activity_ms`.
                            state.management.inspect_cli_session(
                                &binding,
                                current_bound_host.as_ref(),
                                peer.uid,
                                now,
                                |bh| verify_bound_host_main_agent_live(state, bh),
                            )
                        }
                    }
                }
            };
            let res = ManageAuthorizeResult {
                grant_id: None,
                principal_id,
                connection_id: String::new(),
                conversation_id: String::new(),
                management_scope: ManagementScope::Full,
                provenance_ambiguous: false,
                ambiguity_reason: None,
                cli_session: Some(info),
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        ManageAuthorizeParams::CliSessionStop {
            session_id,
            tty_path,
        } => {
            if client_kind != ClientKind::ManageCli {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::AuthDenied,
                        "CLI management session stop requires client_kind=manage_cli",
                    )
                    .with_stage("auth"),
                ));
            }
            let now = daemon_now_ms(&state.paths);
            let principal_id = format!("mgr:cli:{}", peer.uid);
            let info = match inspect_cli_process_binding(peer.pid, peer.uid, tty_path.as_deref()) {
                Ok(binding) => state.management.stop_cli_session(
                    &binding,
                    session_id.as_deref(),
                    peer.uid,
                    now,
                ),
                Err(_) => CliManagementSessionInfo {
                    active: false,
                    idle_timeout_ms: CLI_SESSION_IDLE_TIMEOUT_MS,
                    binding_available: false,
                    status_reason: Some("binding_unavailable".to_string()),
                    ..CliManagementSessionInfo::default()
                },
            };
            let res = ManageAuthorizeResult {
                grant_id: None,
                principal_id,
                connection_id: String::new(),
                conversation_id: String::new(),
                management_scope: ManagementScope::Full,
                provenance_ambiguous: false,
                ambiguity_reason: None,
                cli_session: Some(info),
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        ManageAuthorizeParams::DesktopSession {
            client_id,
            credential,
        } => {
            if client_kind != ClientKind::ManageMcp {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::AuthDenied,
                        "desktop management session requires client_kind=manage_mcp",
                    )
                    .with_stage("auth"),
                ));
            }
            let (client_rec, origin) =
                verify_desktop_client_and_origin_detailed(state, &client_id, &credential, peer.pid)
                    .map_err(|e| RpcError::application(&e))?;

            #[cfg(feature = "test-support")]
            if state.paths.test_mode
                && state
                    .paths
                    .state_dir
                    .join("test_desktop_handshake_barrier.flag")
                    .exists()
            {
                let entered = state
                    .paths
                    .state_dir
                    .join("test_desktop_handshake_entered.marker");
                let release = state
                    .paths
                    .state_dir
                    .join("test_desktop_handshake_release.marker");
                let _ = std::fs::write(&entered, &client_id);
                let deadline = Instant::now() + Duration::from_secs(5);
                while !release.exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }

            let connection_id = format_id(IdKind::Connection, random_16());
            let conversation_id = format_id(IdKind::Conversation, random_16());
            let principal_id = format!("mgr:{client_id}");
            let now = now_utc_ms();

            {
                let mut store = state.store();
                store
                    .open_management_connection(
                        &connection_id,
                        &client_id,
                        Some(&conversation_id),
                        &client_rec.credential_hash,
                        client_rec.paired_at,
                        now,
                    )
                    .map_err(|e| RpcError::application(&e))?;
            }
            state
                .management
                .register_desktop_ipc(ipc_conn_id, connection_id.clone());

            let res = ManageAuthorizeResult {
                grant_id: None,
                principal_id,
                connection_id,
                conversation_id,
                management_scope: origin.origin_record.management_scope,
                provenance_ambiguous: origin.provenance_ambiguous,
                ambiguity_reason: origin.ambiguity_reason,
                cli_session: None,
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        ManageAuthorizeParams::DesktopCheck {
            client_id,
            credential,
            connection_id,
        } => {
            if client_kind != ClientKind::ManageMcp {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::AuthDenied,
                        "desktop management authorization check requires client_kind=manage_mcp",
                    )
                    .with_stage("auth"),
                ));
            }
            let (_client_rec, origin) =
                verify_desktop_client_and_origin_detailed(state, &client_id, &credential, peer.pid)
                    .map_err(|e| RpcError::application(&e))?;

            if !is_id(IdKind::Connection, &connection_id) {
                return Err(RpcError::application(
                    &PatmatError::new(ErrorCode::AuthDenied, "invalid management connection_id")
                        .with_stage("auth"),
                ));
            }

            // Strictly side-effect-free lookup (no DB mutation, no new connection, no host wake).
            let conn_rec = {
                let store = state.store();
                store
                    .get_management_connection(&connection_id)
                    .map_err(|e| RpcError::application(&e))?
            };
            let Some(conn_rec) = conn_rec else {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::AuthDenied,
                        "unknown management connection_id; reconnect desktop MCP session",
                    )
                    .with_stage("auth"),
                ));
            };
            if conn_rec.client_id != client_id {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::AuthDenied,
                        "management connection_id does not belong to this desktop client",
                    )
                    .with_stage("auth"),
                ));
            }
            if conn_rec.disconnected_at.is_some() {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::CredentialRevoked,
                        "management connection has been disconnected or revoked",
                    )
                    .with_stage("auth"),
                ));
            }

            let res = ManageAuthorizeResult {
                grant_id: None,
                principal_id: format!("mgr:{client_id}"),
                connection_id,
                conversation_id: conn_rec.conversation_id.unwrap_or_default(),
                management_scope: origin.origin_record.management_scope,
                provenance_ambiguous: origin.provenance_ambiguous,
                ambiguity_reason: origin.ambiguity_reason,
                cli_session: None,
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        ManageAuthorizeParams::OperationCheck {
            auth,
            operation,
            target_summary,
            targets_subagent,
        } => {
            let caller = authorize_management_operation(
                state,
                client_kind,
                ipc_conn_id,
                peer,
                transport,
                &auth,
                ManagementAuthRequest {
                    operation,
                    canonical_args: b"{}",
                    expected_target_summary: target_summary.as_deref(),
                    wait_ask_id: None,
                    targets_subagent,
                },
            )
            .map_err(|e| RpcError::application(&e))?;
            let res = ManageAuthorizeResult {
                grant_id: None,
                principal_id: caller.principal_id,
                connection_id: caller.connection_id,
                conversation_id: caller.conversation_id,
                management_scope: caller.management_scope,
                provenance_ambiguous: caller.provenance_ambiguous,
                ambiguity_reason: caller.ambiguity_reason,
                cli_session: None,
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
    }
}

fn verify_desktop_client_and_origin_detailed(
    state: &DaemonState,
    client_id: &str,
    credential: &str,
    peer_pid: Option<u32>,
) -> Result<(ManagementClientRecord, VerifiedDesktopOrigin), PatmatError> {
    if desktop_display_name(client_id).is_none() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("unknown management desktop client: {client_id}"),
        )
        .with_stage("auth"));
    }
    if !is_valid_credential_hex(credential) {
        return Err(
            PatmatError::new(ErrorCode::AuthDenied, "malformed desktop credential")
                .with_stage("auth"),
        );
    }

    let rec = {
        let store = state.store();
        store.get_management_client(client_id)?
    };
    let Some(rec) = rec else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("desktop client {client_id} is not paired"),
        )
        .with_stage("auth"));
    };
    if rec.revoked_at.is_some() {
        return Err(PatmatError::new(
            ErrorCode::CredentialRevoked,
            format!("desktop client {client_id} has been revoked"),
        )
        .with_stage("auth")
        .with_next_step(format!(
            "Run `patmat manage pair {client_id} --app <app-bundle-path>` to pair again."
        )));
    }
    let presented_hash = sha256_bytes(credential.as_bytes());
    if !constant_time_eq(&presented_hash, &rec.credential_hash) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("invalid credential for desktop client {client_id}"),
        )
        .with_stage("auth"));
    }

    let origin = verify_desktop_peer_origin_detailed(
        &state.paths,
        client_id,
        peer_pid,
        &rec.origin_requirement,
    )?;
    Ok((rec, origin))
}

/// Centralized management authorization, provenance, capability-scope, CLI-session, and
/// ambiguous-provenance confirmation gate shared by all management operations (Issue #35 AC2/AC3;
/// ADR 0005 / Q5 / Q22 / Q28 / Q29).
///
/// Downstream Phase 3 tickets (`#36`–`#38`, `#40`, `#42`, `#43`) MUST call this function before
/// performing any read or mutation so source verification, legacy 3-tool boundaries, per-client
/// upgrade gating, CLI continuous-session binding, and ambiguous-origin local confirmation remain
/// enforced in one place.
pub(crate) fn authorize_management_operation(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    auth: &ManagementAuth,
    req: ManagementAuthRequest<'_>,
) -> Result<VerifiedManagementCaller, PatmatError> {
    if !transport.allows_management() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "management operation '{}' is forbidden over {}; global management strictly requires a direct verifiable local IPC connection.",
                req.operation.as_str(),
                transport.as_str()
            ),
        )
        .with_stage("auth"));
    }
    let verb = cli_verb_for_operation(req.operation);
    let cli_only = req.operation.is_cli_only();

    let caller = match auth {
        ManagementAuth::Cli { grant_id } => {
            if client_kind != ClientKind::ManageCli {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "CLI management grant cannot be used on a non-manage_cli connection",
                )
                .with_stage("auth"));
            }
            let digest = sha256_hex(req.canonical_args);
            let (principal_id, connection_id, conversation_id) =
                state.management.consume_cli_grant(
                    ipc_conn_id,
                    grant_id,
                    verb,
                    &digest,
                    req.expected_target_summary,
                    req.wait_ask_id,
                )?;
            let address = format!("{principal_id}#{connection_id}");
            VerifiedManagementCaller {
                principal_id,
                connection_id,
                conversation_id,
                address,
                cli_grant_id: Some(grant_id.clone()),
                cli_session_id: None,
                desktop_client: None,
                management_scope: ManagementScope::Full,
                provenance_ambiguous: false,
                ambiguity_reason: None,
            }
        }
        ManagementAuth::CliSession {
            session_id,
            passive,
            caller,
        } => {
            if client_kind != ClientKind::ManageCli {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "CLI management session cannot be used on a non-manage_cli connection",
                )
                .with_stage("auth"));
            }
            if req.operation.requires_independent_cli_auth() {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "management operation {} always requires independent per-operation local user authentication (CLI management sessions cannot authorize pair, upgrade, or revoke)",
                        req.operation.as_str()
                    ),
                )
                .with_stage("auth"));
            }
            let kernel_binding =
                inspect_cli_process_binding_from_kernel(peer.pid, peer.uid).map_err(|reason| {
                    PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "cannot verify bound CLI instance for management session ({reason}); authenticate per operation"
                        ),
                    )
                    .with_stage("auth")
                })?;
            let now = daemon_now_ms(&state.paths);
            let current_bound_host = verify_cli_not_subagent_and_bind_host(
                state,
                peer,
                caller.as_ref(),
                &kernel_binding,
                now,
            )?;
            let (principal_id, connection_id, conversation_id) =
                state.management.validate_cli_session(
                    CliSessionValidation {
                        session_id,
                        caller_binding: &kernel_binding,
                        current_bound_host: current_bound_host.as_ref(),
                        expected_uid: peer.uid,
                        now_ms: now,
                        passive: *passive,
                    },
                    |bh| verify_bound_host_main_agent_live(state, bh),
                )?;
            let address = format!("{principal_id}#{connection_id}");
            VerifiedManagementCaller {
                principal_id,
                connection_id,
                conversation_id,
                address,
                cli_grant_id: None,
                cli_session_id: Some(session_id.clone()),
                desktop_client: None,
                management_scope: ManagementScope::Full,
                provenance_ambiguous: false,
                ambiguity_reason: None,
            }
        }
        ManagementAuth::Desktop {
            client_id,
            credential,
            connection_id,
            conversation_id,
            client_conversation_key,
        } => {
            if cli_only {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "management operation {verb} is only allowed via explicit management CLI"
                    ),
                )
                .with_stage("auth"));
            }
            if client_kind != ClientKind::ManageMcp {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "desktop management credential cannot be used on a non-manage_mcp connection",
                )
                .with_stage("auth"));
            }
            let (client_rec, origin) =
                verify_desktop_client_and_origin_detailed(state, client_id, credential, peer.pid)?;

            if !is_id(IdKind::Connection, connection_id) {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "invalid management connection_id",
                )
                .with_stage("auth"));
            }

            let conn_rec = {
                let mut store = state.store();
                let conn = store.get_management_connection(connection_id)?;
                if let Some(ref c) = conn {
                    if c.client_id == *client_id && c.disconnected_at.is_none() {
                        let _ = store.touch_management_client_last_used(client_id, now_utc_ms());
                    }
                }
                conn
            };
            let Some(conn_rec) = conn_rec else {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "unknown management connection_id; reconnect desktop MCP session",
                )
                .with_stage("auth"));
            };
            if conn_rec.client_id != *client_id {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "management connection_id does not belong to this desktop client",
                )
                .with_stage("auth"));
            }
            if conn_rec.disconnected_at.is_some() {
                return Err(PatmatError::new(
                    ErrorCode::CredentialRevoked,
                    "management connection has been disconnected or revoked",
                )
                .with_stage("auth"));
            }

            let principal_id = format!("mgr:{client_id}");
            let effective_conv_id = derive_desktop_conversation_id(
                &principal_id,
                &client_rec.credential_hash,
                conn_rec.conversation_id.as_deref(),
                conversation_id.as_deref(),
                client_conversation_key.as_deref(),
            );
            let address = format!("{principal_id}#{connection_id}");
            VerifiedManagementCaller {
                principal_id,
                connection_id: connection_id.clone(),
                conversation_id: effective_conv_id,
                address,
                cli_grant_id: None,
                cli_session_id: None,
                desktop_client: Some(VerifiedDesktopCaller {
                    client_id: client_id.clone(),
                    credential_hash: client_rec.credential_hash,
                    paired_at: client_rec.paired_at,
                }),
                management_scope: origin.origin_record.management_scope,
                provenance_ambiguous: origin.provenance_ambiguous,
                ambiguity_reason: origin.ambiguity_reason,
            }
        }
    };

    // Scope enforcement (AC2 / ADR 0005): legacy pairings retain ONLY legacy 3-tool scope
    // (`list_agents`, `ask_agent` to Main Agents only, `get_result`).
    let required_scope = if req.targets_subagent {
        ManagementScope::Full
    } else {
        req.operation.required_scope()
    };
    if !caller.management_scope.allows(required_scope) {
        let client_hint = caller
            .desktop_client
            .as_ref()
            .map(|d| d.client_id.as_str())
            .unwrap_or("this client");
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            format!(
                "desktop client {client_hint} has legacy_basic pairing scope and is not authorized for {}; existing pairings retain only list_agents, ask_agent (Main Agents only), and get_result until explicitly upgraded",
                req.operation.as_str()
            ),
        )
        .with_stage("auth")
        .with_next_step(format!(
            "Run `patmat manage upgrade {client_hint}` from a terminal to explicitly confirm upgrading this client to Phase 3 scope."
        )));
    }

    // Ambiguous-provenance local user confirmation (AC2 / ADR 0005 Q5/Q29):
    // When a paired desktop client passes a valid launch chain that still cannot distinguish
    // other in-app execution environments, newly added sensitive Phase 3 operations require
    // independent local user confirmation BEFORE any mutation or host call (cancel = zero side effects).
    if let Some(ref desktop) = caller.desktop_client {
        let sensitive = req.operation.is_sensitive_phase3_operation() || req.targets_subagent;
        if caller.provenance_ambiguous && sensitive {
            verify_sensitive_operation_local_auth(
                &state.paths,
                &desktop.client_id,
                req.operation.as_str(),
                req.expected_target_summary,
            )?;
        }
    }

    Ok(caller)
}

/// Derive a locally-scoped `v_<32hex>` conversation ID for a desktop management call (rulings Q23).
///
/// When the desktop supplies a per-call conversation/thread key, hashes it with the client's
/// principal and credential hash so raw client thread IDs are never exposed and two different
/// clients cannot collide; otherwise preserves the connection-local conversation ID.
fn derive_desktop_conversation_id(
    principal_id: &str,
    credential_hash: &[u8],
    conn_conv_id: Option<&str>,
    fallback_conv_id: Option<&str>,
    client_key: Option<&str>,
) -> String {
    if let Some(key) = client_key.filter(|s| !s.is_empty()) {
        let mut buf = Vec::with_capacity(64 + principal_id.len() + key.len());
        buf.extend_from_slice(b"patmat-conv-v1:");
        buf.extend_from_slice(credential_hash);
        buf.push(0);
        buf.extend_from_slice(principal_id.as_bytes());
        buf.push(0);
        buf.extend_from_slice(key.as_bytes());
        let digest = sha256_bytes(&buf);
        let mut id_bytes = [0u8; 16];
        id_bytes.copy_from_slice(&digest[..16]);
        return format_id(IdKind::Conversation, id_bytes);
    }
    if let Some(cid) = conn_conv_id.filter(|s| is_id(IdKind::Conversation, s)) {
        return cid.to_string();
    }
    if let Some(cid) = fallback_conv_id.filter(|s| is_id(IdKind::Conversation, s)) {
        return cid.to_string();
    }
    format_id(IdKind::Conversation, random_16())
}

// ---------------------------------------------------------------------------
// Administration Handlers: pair, connections, revoke (CLI-only, Q22)
// ---------------------------------------------------------------------------

pub fn handle_manage_pair(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: ManagePairParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid manage_pair parameters: {e}"),
        )
    })?;
    if !is_id(IdKind::Operation, &parsed.operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "invalid operation_id")
                .with_stage("admission"),
        ));
    }
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = sanitize_single_line(&parsed.args.client_id)
        .ok()
        .filter(|s| !s.is_empty());
    let _caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::Pair,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    let Some(profile) = profile_for_client(&parsed.args.client_id) else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("unknown desktop client {}", parsed.args.client_id),
            )
            .with_stage("auth"),
        ));
    };
    let display_name = profile.display_name();

    // F7: Serialize pair/upgrade/revoke mutations per `client_id` so concurrent rotations or
    // revocations never race on SQLite rows or credential files.
    let client_lock = state.management.client_lock_for(&parsed.args.client_id);
    let _client_guard = client_lock.lock().unwrap_or_else(|e| e.into_inner());

    // P0-A: Inspect the bundle AND verify expected bundle ID, signing ID, Team ID, and signing
    // policy BEFORE generating or rotating any credential or modifying stored pairing state.
    let expected_identity = profile.expected_identity();
    let inspected =
        inspect_desktop_app_bundle(&state.paths, &parsed.args.app_path, &expected_identity)
            .map_err(|e| RpcError::application(&e))?;
    let mut origin_rec =
        verify_inspected_bundle(profile, &inspected).map_err(|e| RpcError::application(&e))?;
    let now = now_utc_ms();
    origin_rec.management_scope = parsed.args.scope;
    origin_rec.scope_upgraded_at = (parsed.args.scope == ManagementScope::Full).then_some(now);
    let origin_json = serde_json::to_string(&origin_rec)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    // F5: Resolve this Daemon's verified canonical `patmat-rs` binary (reusing F4's trusted
    // executable resolver) and validate the registration plan BEFORE any credential generation or
    // rotation.
    let trusted_identity =
        resolve_trusted_patmat_identity().map_err(|e| RpcError::application(&e))?;
    let (snippet, instructions) = build_registration_guidance(
        &parsed.args.client_id,
        &trusted_identity.canonical_executable,
    )
    .map_err(|e| RpcError::application(&e))?;

    let token_hex = generate_desktop_credential().map_err(|e| RpcError::application(&e))?;
    let cred_hash = sha256_bytes(token_hex.as_bytes());

    // F7 Phase 1: Prepare private 0600 temp file + synced recoverable `.prev` backup BEFORE
    // entering SQLite. Any prepare failure leaves existing pairing & connections untouched.
    let prepared =
        PreparedCredentialFile::prepare(&state.paths, &parsed.args.client_id, &token_hex)
            .map_err(|e| RpcError::application(&e))?;
    let cred_path = prepared.target_path().to_path_buf();
    #[cfg(feature = "test-support")]
    let inject_commit_fault = prepared.should_inject_commit_fault();

    // F7 Phase 2: Short SQLite transaction coordinated with atomic file rename publish.
    // Publish failure rolls back SQLite; commit failure restores the previous credential file.
    let prep_cell = RefCell::new(prepared);
    let (_client_rec, disconnected) = {
        let mut store = state.store();
        #[cfg(feature = "test-support")]
        {
            if inject_commit_fault {
                store.upsert_management_client_coordinated_with_commit_fault(
                    &parsed.args.client_id,
                    "desktop",
                    display_name,
                    &origin_json,
                    &cred_hash,
                    now,
                    || prep_cell.borrow_mut().publish(),
                    || prep_cell.borrow_mut().restore_previous(),
                )
            } else {
                store.upsert_management_client_coordinated(
                    &parsed.args.client_id,
                    "desktop",
                    display_name,
                    &origin_json,
                    &cred_hash,
                    now,
                    || prep_cell.borrow_mut().publish(),
                    || prep_cell.borrow_mut().restore_previous(),
                )
            }
        }
        #[cfg(not(feature = "test-support"))]
        {
            store.upsert_management_client_coordinated(
                &parsed.args.client_id,
                "desktop",
                display_name,
                &origin_json,
                &cred_hash,
                now,
                || prep_cell.borrow_mut().publish(),
                || prep_cell.borrow_mut().restore_previous(),
            )
        }
    }
    .map_err(|e| RpcError::application(&e))?;

    // Commit succeeded: remove recoverable `.prev` backup while still holding per-client lock,
    // then release lock and notify prior waiters ONLY AFTER commit succeeded.
    prep_cell.into_inner().finish_committed();
    drop(_client_guard);
    if disconnected > 0 {
        state.waiters.notify_all();
    }

    let result = ManagePairResult {
        operation_id: parsed.operation_id,
        client_id: parsed.args.client_id,
        display_name: display_name.to_string(),
        app_path: origin_rec.app_path,
        origin_requirement: origin_rec.designated_requirement,
        credential_path: cred_path.to_string_lossy().into_owned(),
        paired_at: now,
        registration_snippet: snippet,
        restart_instructions: instructions,
        management_scope: origin_rec.management_scope,
    };
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

/// Explicitly upgrade ONE paired desktop management client from `legacy_basic` to `full` Phase 3
/// scope (Issue #35 AC2; ADR 0005). Always requires independent per-operation CLI local user auth
/// (never accepted from desktop MCP or continuous CLI management sessions).
pub fn handle_manage_upgrade(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: ManageUpgradeParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid manage_upgrade parameters: {e}"),
        )
    })?;
    if !is_id(IdKind::Operation, &parsed.operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "invalid operation_id")
                .with_stage("admission"),
        ));
    }
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = sanitize_single_line(&parsed.args.client_id)
        .ok()
        .filter(|s| !s.is_empty());
    let _caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::Upgrade,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    let Some(profile) = profile_for_client(&parsed.args.client_id) else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("unknown desktop client {}", parsed.args.client_id),
            )
            .with_stage("auth"),
        ));
    };

    let client_lock = state.management.client_lock_for(&parsed.args.client_id);
    let _client_guard = client_lock.lock().unwrap_or_else(|e| e.into_inner());

    let existing = {
        let store = state.store();
        store
            .get_management_client(&parsed.args.client_id)
            .map_err(|e| RpcError::application(&e))?
    };
    let Some(rec) = existing else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::TargetNotFound,
                format!("management client {} is not paired", parsed.args.client_id),
            )
            .with_stage("auth")
            .with_target(&parsed.args.client_id),
        ));
    };
    if rec.revoked_at.is_some() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::CredentialRevoked,
                format!(
                    "management client {} has been revoked; pair again before upgrading",
                    parsed.args.client_id
                ),
            )
            .with_stage("auth")
            .with_target(&parsed.args.client_id),
        ));
    }

    let mut origin_rec = verify_stored_origin_record(profile, &rec.origin_requirement)
        .map_err(|e| RpcError::application(&e))?;
    let previous_scope = origin_rec.management_scope;
    let now = now_utc_ms();
    origin_rec.management_scope = ManagementScope::Full;
    origin_rec.scope_upgraded_at = Some(now);
    let updated_origin_json = serde_json::to_string(&origin_rec)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    let (_updated, disconnected) = {
        let mut store = state.store();
        store
            .upgrade_management_client_origin(
                &parsed.args.client_id,
                rec.paired_at,
                &updated_origin_json,
                now,
            )
            .map_err(|e| RpcError::application(&e))?
    };
    drop(_client_guard);
    if disconnected > 0 {
        state.waiters.notify_all();
    }

    let res = ManageUpgradeResult {
        operation_id: parsed.operation_id,
        client_id: parsed.args.client_id,
        display_name: profile.display_name().to_string(),
        previous_scope,
        management_scope: ManagementScope::Full,
        upgraded_at: now,
        disconnected_connections: disconnected,
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

pub fn handle_manage_connections(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: ManageConnectionsParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid manage_connections parameters: {e}"),
        )
    })?;
    let _caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::Connections,
            canonical_args: b"{}",
            expected_target_summary: None,
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    let rows = {
        let store = state.store();
        store
            .list_management_clients_with_active_counts()
            .map_err(|e| RpcError::application(&e))?
    };

    let clients = rows
        .into_iter()
        .map(|(rec, active_connections)| {
            let parsed_origin =
                serde_json::from_str::<OriginRequirementRecord>(&rec.origin_requirement).ok();
            let app_path = parsed_origin
                .as_ref()
                .map(|o| o.app_path.clone())
                .or_else(|| {
                    serde_json::from_str::<Value>(&rec.origin_requirement)
                        .ok()
                        .and_then(|v| {
                            v.get("app_path")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        })
                });
            let management_scope = parsed_origin
                .as_ref()
                .map(|o| o.management_scope)
                .unwrap_or(ManagementScope::LegacyBasic);
            let scope_upgraded_at = parsed_origin.and_then(|o| o.scope_upgraded_at);
            ManageConnectionInfo {
                client_id: rec.client_id,
                client_type: rec.client_type,
                display_name: rec.display_name,
                app_path,
                paired_at: rec.paired_at,
                revoked_at: rec.revoked_at,
                last_used_at: rec.last_used_at,
                active_connections,
                management_scope,
                scope_upgraded_at,
            }
        })
        .collect();

    serde_json::to_value(ManageConnectionsResult { clients })
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

pub fn handle_manage_revoke(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: ManageRevokeParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid manage_revoke parameters: {e}"),
        )
    })?;
    if !is_id(IdKind::Operation, &parsed.operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "invalid operation_id")
                .with_stage("admission"),
        ));
    }
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = sanitize_single_line(&parsed.args.client_id)
        .ok()
        .filter(|s| !s.is_empty());
    let _caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::Revoke,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    // F7: Serialize pair/revoke per `client_id` and coordinate SQLite revocation with reversible
    // credential removal so failures roll back cleanly and waiters wake ONLY AFTER commit.
    let client_lock = state.management.client_lock_for(&parsed.args.client_id);
    let _client_guard = client_lock.lock().unwrap_or_else(|e| e.into_inner());

    #[cfg(feature = "test-support")]
    if state.paths.test_mode {
        let pause_flag = state
            .paths
            .state_dir
            .join("test_pause_revoke_in_client_lock.flag");
        if pause_flag.exists() {
            let _ = std::fs::remove_file(&pause_flag);
            let _ = std::fs::write(
                state
                    .paths
                    .state_dir
                    .join("test_paused_revoke_in_client_lock.marker"),
                &parsed.args.client_id,
            );
            let release_flag = state
                .paths
                .state_dir
                .join("test_pause_revoke_in_client_lock.release");
            let wait_deadline = Instant::now() + Duration::from_secs(5);
            while !release_flag.exists() && Instant::now() < wait_deadline && !state.is_stopping() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    let removal = PreparedCredentialRemoval::prepare(&state.paths, &parsed.args.client_id)
        .map_err(|e| RpcError::application(&e))?;
    #[cfg(feature = "test-support")]
    let inject_commit_fault = removal.should_inject_commit_fault();
    let rem_cell = RefCell::new(removal);

    let now = now_utc_ms();
    let outcome = {
        let mut store = state.store();
        #[cfg(feature = "test-support")]
        {
            if inject_commit_fault {
                store.revoke_management_client_with_queue_coordinated_with_commit_fault(
                    &parsed.args.client_id,
                    now,
                    || rem_cell.borrow_mut().stage_remove(),
                    || rem_cell.borrow_mut().restore(),
                )
            } else {
                store.revoke_management_client_with_queue_coordinated(
                    &parsed.args.client_id,
                    now,
                    || rem_cell.borrow_mut().stage_remove(),
                    || rem_cell.borrow_mut().restore(),
                )
            }
        }
        #[cfg(not(feature = "test-support"))]
        {
            store.revoke_management_client_with_queue_coordinated(
                &parsed.args.client_id,
                now,
                || rem_cell.borrow_mut().stage_remove(),
                || rem_cell.borrow_mut().restore(),
            )
        }
    }
    .map_err(|e| RpcError::application(&e))?;

    rem_cell.into_inner().finish_committed();
    drop(_client_guard);

    // Wake blocked waiters for cancelled tasks and all active management waiters ONLY AFTER commit
    // succeeds, and nudge affected target workers so subsequent queued items proceed (#40 AC3/Q22).
    for task_id in &outcome.cancelled_task_ids {
        state.waiters.notify_ask(task_id);
    }
    state.waiters.notify_all();
    for target_id in &outcome.affected_target_instance_ids {
        state.queue.nudge_target(target_id);
    }
    // M1 / FIX-04: Trigger post-commit real-state verification for any in-flight `delivery_unknown`
    // items owned by the revoked client (never holding SQLite locks across host/transcript probes).
    if !outcome.inflight_task_ids.is_empty() {
        state
            .queue
            .verify_unknown_items_async(outcome.inflight_task_ids.clone());
    }

    let res = ManageRevokeResult {
        operation_id: parsed.operation_id,
        client_id: parsed.args.client_id,
        revoked_at: outcome.revoked_at,
        disconnected_connections: outcome.disconnected_connections,
        credential_removed: outcome.credential_removed,
        cancelled_tasks: outcome.cancelled_task_ids.len(),
        cancelled_task_ids: outcome.cancelled_task_ids,
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

// ---------------------------------------------------------------------------
// Cross-Session Discovery (`list_agents`) & Ask (`ask_agent`), Q23
// ---------------------------------------------------------------------------

pub(crate) struct DiscoveredAgent {
    pub session: WorkspaceSession,
    pub session_id: String,
    pub host_agent: HostAgent,
    pub instance_rec: Option<InstanceRecord>,
    pub candidate: ManagementCandidate,
    pub entry: ManagementAgentEntry,
}

pub(crate) struct DiscoverySnapshot {
    pub agents: Vec<DiscoveredAgent>,
    pub unavailable_sessions: Vec<UnavailableSessionInfo>,
    pub sessions: Vec<ManagementSessionEntry>,
    pub active_herdr_sessions: Vec<WorkspaceSession>,
    pub herdr_listing_succeeded: bool,
}

struct ParentRef {
    instance_id: String,
    pane_id: Option<String>,
    address: Option<String>,
}

struct SessionRelationMaps {
    parent_by_child: HashMap<String, ParentRef>,
    children_by_parent: HashMap<String, Vec<String>>,
    turn_by_child: HashMap<String, patmat_store::ManagedTurnRecord>,
    active_ask_by_inst: HashMap<String, (String, String, i64)>,
}

fn instance_record_to_snapshot_entry(
    sess: &SessionRecord,
    inst: &InstanceRecord,
    reachability: AgentReachability,
    rels: &SessionRelationMaps,
    now_ms: i64,
) -> ManagementAgentEntry {
    let address = format_management_address(
        sess.host,
        &sess.session_name,
        inst.current_name.as_deref(),
        &inst.pane_id,
    );
    let parent = rels.parent_by_child.get(&inst.instance_id);
    let agent_role = if parent.is_some() {
        "sub_agent".to_string()
    } else {
        "main".to_string()
    };
    let children = rels
        .children_by_parent
        .get(&inst.instance_id)
        .cloned()
        .unwrap_or_default();
    let latest_turn = rels.turn_by_child.get(&inst.instance_id);
    let active_ask = rels.active_ask_by_inst.get(&inst.instance_id);
    let ask_id = latest_turn
        .map(|t| t.ask_id.clone())
        .or_else(|| active_ask.map(|(id, _, _)| id.clone()));
    let current_task = active_ask.map(|(_, subj, _)| subj.clone());
    let elapsed_end = inst.ended_at.unwrap_or(now_ms);
    let elapsed_start = latest_turn
        .filter(|t| t.state != ManagedTurnState::Closed)
        .map(|t| t.started_at)
        .or_else(|| active_ask.map(|(_, _, created)| *created))
        .unwrap_or(inst.first_seen_at);
    let elapsed_ms = Some((elapsed_end - elapsed_start).max(0));
    let status = match reachability {
        AgentReachability::Exited => "exited".to_string(),
        AgentReachability::Unreachable => "unreachable".to_string(),
        AgentReachability::Undiscovered => "undiscovered".to_string(),
        AgentReachability::Live => "unknown".to_string(),
    };
    ManagementAgentEntry {
        host: sess.host,
        session_id: sess.session_id.clone(),
        session_name: sess.session_name.clone(),
        instance_id: Some(inst.instance_id.clone()),
        address,
        name: inst.current_name.clone(),
        short: None,
        pane_id: inst.pane_id.clone(),
        kind: inst.kind.clone(),
        cwd: None,
        status,
        identity_verified: true,
        role: None,
        doing: None,
        agent_role,
        parent_instance_id: parent.map(|p| p.instance_id.clone()),
        parent_pane_id: parent.and_then(|p| p.pane_id.clone()),
        parent_address: parent.and_then(|p| p.address.clone()),
        child_instance_ids: children,
        current_task,
        ask_id,
        turn: latest_turn.map(|t| t.turn),
        turn_state: latest_turn.map(|t| t.state),
        terminal_outcome: latest_turn.and_then(|t| t.terminal_outcome),
        elapsed_ms,
        waiting_on: None,
        delivery_eligible: false,
        reachability,
    }
}

fn load_session_relation_and_task_maps(
    store: &patmat_store::Store,
    sess: &SessionRecord,
    all_instances: &[InstanceRecord],
) -> SessionRelationMaps {
    let inst_by_id: HashMap<&str, &InstanceRecord> = all_instances
        .iter()
        .map(|i| (i.instance_id.as_str(), i))
        .collect();
    let mut parent_by_child: HashMap<String, ParentRef> = HashMap::new();
    let mut children_by_parent: HashMap<String, Vec<String>> = HashMap::new();

    if let Ok(rels) = store.list_active_spawn_relations_in_session(&sess.session_id) {
        for (rel, _child_inst) in rels {
            let (parent_pane, parent_addr) = match inst_by_id.get(rel.parent_instance_id.as_str()) {
                Some(p) => (
                    Some(p.pane_id.clone()),
                    Some(format_management_address(
                        sess.host,
                        &sess.session_name,
                        p.current_name.as_deref(),
                        &p.pane_id,
                    )),
                ),
                None => (None, None),
            };
            parent_by_child.insert(
                rel.child_instance_id.clone(),
                ParentRef {
                    instance_id: rel.parent_instance_id.clone(),
                    pane_id: parent_pane,
                    address: parent_addr,
                },
            );
            children_by_parent
                .entry(rel.parent_instance_id)
                .or_default()
                .push(rel.child_instance_id);
        }
    }
    if let Ok(res_map) = store.list_unreleased_subagent_reservations_in_session(&sess.session_id) {
        for (child_id, parent_id) in res_map {
            parent_by_child.entry(child_id.clone()).or_insert_with(|| {
                let (parent_pane, parent_addr) = match inst_by_id.get(parent_id.as_str()) {
                    Some(p) => (
                        Some(p.pane_id.clone()),
                        Some(format_management_address(
                            sess.host,
                            &sess.session_name,
                            p.current_name.as_deref(),
                            &p.pane_id,
                        )),
                    ),
                    None => (None, None),
                };
                ParentRef {
                    instance_id: parent_id.clone(),
                    pane_id: parent_pane,
                    address: parent_addr,
                }
            });
            let list = children_by_parent.entry(parent_id).or_default();
            if !list.contains(&child_id) {
                list.push(child_id);
            }
        }
    }

    let mut turn_by_child = HashMap::new();
    for inst in all_instances {
        if parent_by_child.contains_key(&inst.instance_id) {
            if let Ok(Some(t)) = store.get_latest_managed_turn_for_child(&inst.instance_id) {
                turn_by_child.insert(inst.instance_id.clone(), t);
            }
        }
    }
    let active_ask_by_inst = store
        .list_active_asks_for_session(&sess.session_id)
        .unwrap_or_default();
    SessionRelationMaps {
        parent_by_child,
        children_by_parent,
        turn_by_child,
        active_ask_by_inst,
    }
}

fn build_stored_session_entry(
    store: &patmat_store::Store,
    sess: &SessionRecord,
    status: SessionDiscoveryStatus,
    unavailable_code: Option<String>,
    unavailable_message: Option<String>,
    now_ms: i64,
) -> ManagementSessionEntry {
    let all_insts = store
        .list_instances_in_session(&sess.session_id)
        .unwrap_or_default();
    let rels = load_session_relation_and_task_maps(store, sess, &all_insts);

    let mut last_known_agents = Vec::new();
    let mut exited_agents = Vec::new();
    for inst in &all_insts {
        if inst.ended_at.is_none() {
            match status {
                SessionDiscoveryStatus::Unreachable => {
                    last_known_agents.push(instance_record_to_snapshot_entry(
                        sess,
                        inst,
                        AgentReachability::Unreachable,
                        &rels,
                        now_ms,
                    ));
                }
                SessionDiscoveryStatus::Undiscovered => {
                    last_known_agents.push(instance_record_to_snapshot_entry(
                        sess,
                        inst,
                        AgentReachability::Undiscovered,
                        &rels,
                        now_ms,
                    ));
                }
                _ => {}
            }
        } else if exited_agents.len() < MAX_EXITED_AGENTS_PER_SESSION {
            exited_agents.push(instance_record_to_snapshot_entry(
                sess,
                inst,
                AgentReachability::Exited,
                &rels,
                now_ms,
            ));
        }
    }
    ManagementSessionEntry {
        host: sess.host,
        session_id: Some(sess.session_id.clone()),
        session_name: sess.session_name.clone(),
        endpoint: Some(sess.endpoint.clone()),
        status,
        agents: Vec::new(),
        last_known_agents,
        exited_agents,
        unavailable_code,
        unavailable_message,
    }
}

/// Strictly validated test-only discovery configuration (`<state_dir>/test_discovery_config.json`,
/// S-H4.1). Unknown keys fail deserialization rather than silently falling back to defaults.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TestDiscoveryConfig {
    #[serde(default = "default_true")]
    pub initial_scan: bool,
    #[serde(default)]
    pub poll_ms: Option<u64>,
    #[serde(default)]
    pub hc_events: bool,
    #[serde(default)]
    pub herdr_events: bool,
}

fn default_true() -> bool {
    true
}

pub(crate) fn parse_test_discovery_config(
    raw: &str,
) -> Result<TestDiscoveryConfig, serde_json::Error> {
    serde_json::from_str(raw)
}

#[derive(Clone, Copy, Debug)]
struct EffectiveDiscoveryConfig {
    initial_scan: bool,
    poll_ms: u64,
    hc_events: bool,
    herdr_events: bool,
}

/// Owned handle to the background discovery observer thread and all child host watchers
/// (S-H2 / P-A2.2). Must be shut down explicitly via [`Self::shutdown`] on every daemon exit path
/// (including listener bind failure) without holding `store`, `queue_gate`, `instance_locks`, or
/// a `MutationGuard`.
pub(crate) struct DiscoveryObserver {
    wake: Arc<DiscoveryWake>,
    finished: Arc<(Mutex<bool>, Condvar)>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl DiscoveryObserver {
    pub(crate) fn shutdown(mut self, deadline: Instant) -> Result<(), PatmatError> {
        self.wake.request_stop();
        let Some(handle) = self.worker.take() else {
            return Ok(());
        };
        let mut done = self.finished.0.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(PatmatError::new(
                    ErrorCode::DaemonStopping,
                    "discovery observer did not exit before shutdown deadline",
                )
                .with_stage("daemon"));
            }
            let (guard, _) = self
                .finished
                .1
                .wait_timeout(done, rem)
                .unwrap_or_else(|e| e.into_inner());
            done = guard;
        }
        drop(done);
        let _ = handle.join();
        Ok(())
    }
}

impl Drop for DiscoveryObserver {
    fn drop(&mut self) {
        self.wake.request_stop();
    }
}

#[derive(Default)]
struct WatcherStop {
    stopped: Mutex<bool>,
    cv: Condvar,
}

impl WatcherStop {
    fn request(&self) {
        let mut g = self.stopped.lock().unwrap_or_else(|e| e.into_inner());
        *g = true;
        self.cv.notify_all();
    }

    fn is_stopped(&self, state: &DaemonState, wake: &DiscoveryWake) -> bool {
        *self.stopped.lock().unwrap_or_else(|e| e.into_inner())
            || wake.is_stopped()
            || state.is_stopping()
    }

    fn wait_timeout(&self, state: &DaemonState, wake: &DiscoveryWake, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.is_stopped(state, wake) {
                return true;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let slice = rem.min(Duration::from_millis(50));
            let g = self.stopped.lock().unwrap_or_else(|e| e.into_inner());
            if *g || wake.is_stopped() || state.is_stopping() {
                return true;
            }
            let (g, _) = self
                .cv
                .wait_timeout(g, slice)
                .unwrap_or_else(|e| e.into_inner());
            if *g || wake.is_stopped() || state.is_stopping() {
                return true;
            }
        }
    }
}

struct ManagedWatcher {
    stop: Arc<WatcherStop>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl ManagedWatcher {
    fn request_stop(&self) {
        self.stop.request();
    }

    fn join(mut self) {
        self.stop.request();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[derive(Default)]
struct ActiveWatchers {
    hc: Option<ManagedWatcher>,
    herdr: HashMap<(String, String), ManagedWatcher>,
}

impl ActiveWatchers {
    fn ensure_hc_watcher(&mut self, state: &Arc<DaemonState>, wake: &Arc<DiscoveryWake>) {
        if self.hc.is_some() || state.exec_env.hc_bin.is_none() {
            return;
        }
        if let Some(handle) = spawn_hc_events_watcher(Arc::clone(state), Arc::clone(wake)) {
            self.hc = Some(handle);
        }
    }

    fn stop_hc_watcher(&mut self) {
        if let Some(w) = self.hc.take() {
            w.join();
        }
    }

    fn stop_herdr_watchers(&mut self) {
        let old: Vec<ManagedWatcher> = self.herdr.drain().map(|(_, w)| w).collect();
        for w in &old {
            w.request_stop();
        }
        for w in old {
            w.join();
        }
    }

    fn sync_herdr_sessions(
        &mut self,
        state: &Arc<DaemonState>,
        wake: &Arc<DiscoveryWake>,
        running_sessions: &[WorkspaceSession],
    ) {
        let mut desired: HashMap<(String, String), String> = HashMap::new();
        for sess in running_sessions {
            if sess.endpoint.is_empty() || sess.endpoint == "default" {
                continue;
            }
            let norm_ep = patmat_host::process::normalize_socket_path(&sess.endpoint);
            let key = (norm_ep, sess.host_generation.clone());
            desired.entry(key).or_insert_with(|| sess.endpoint.clone());
        }

        let obsolete_keys: Vec<(String, String)> = self
            .herdr
            .keys()
            .filter(|k| !desired.contains_key(*k))
            .cloned()
            .collect();
        let mut removed = Vec::with_capacity(obsolete_keys.len());
        for k in obsolete_keys {
            if let Some(w) = self.herdr.remove(&k) {
                w.request_stop();
                removed.push(w);
            }
        }
        for w in removed {
            w.join();
        }

        for (key, endpoint) in desired {
            if self.herdr.contains_key(&key) {
                continue;
            }
            if let Some(w) =
                spawn_herdr_events_watcher(Arc::clone(state), Arc::clone(wake), endpoint)
            {
                self.herdr.insert(key, w);
            }
        }
    }

    fn stop_all(&mut self) {
        if let Some(ref w) = self.hc {
            w.request_stop();
        }
        for w in self.herdr.values() {
            w.request_stop();
        }
        if let Some(w) = self.hc.take() {
            w.join();
        }
        let herdr_list: Vec<ManagedWatcher> = self.herdr.drain().map(|(_, w)| w).collect();
        for w in herdr_list {
            w.join();
        }
    }
}

impl Drop for ActiveWatchers {
    fn drop(&mut self) {
        self.stop_all();
    }
}

struct FinishSignalGuard(Arc<(Mutex<bool>, Condvar)>);

impl Drop for FinishSignalGuard {
    fn drop(&mut self) {
        let mut done = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        self.0.1.notify_all();
    }
}

fn wake_sleep_interruptible(state: &DaemonState, wake: &DiscoveryWake, duration: Duration) -> bool {
    let deadline = Instant::now() + duration;
    while !wake.is_stopped() && !state.is_stopping() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return false;
        }
        if state.wait_stop_timeout(rem.min(Duration::from_millis(25))) {
            return true;
        }
    }
    true
}

/// Background startup initial scan + continuous discovery observer (Issue #3 #69 / M3 / FIX-02 /
/// S-H2 / P-A2 / P-C4).
///
/// - In production (`!test_mode`): performs an immediate startup workspace scan (registering
///   already-running Main Agents and sessions without waiting for the first `who`/`card`), manages
///   an optional `hc events --json` stream supervisor and per-`(endpoint, generation)` read-only
///   `herdr` `events.subscribe` watchers, and runs 5s compensation discovery while shutting down
///   cleanly and deterministically via [`DiscoveryObserver::shutdown`].
/// - In `test_mode`: stays quiet unless `<state_dir>/test_discovery_config.json` parses strictly
///   as [`TestDiscoveryConfig`] (`#[serde(deny_unknown_fields)]`).
pub(crate) fn start_discovery_observer(
    state: Arc<DaemonState>,
) -> Result<DiscoveryObserver, PatmatError> {
    const PROD_DISCOVERY_INTERVAL_MS: u64 = 5_000;
    const TEST_IDLE_MS: u64 = 250;

    let load_cfg = |st: &DaemonState| -> Option<EffectiveDiscoveryConfig> {
        if !st.paths.test_mode {
            return Some(EffectiveDiscoveryConfig {
                initial_scan: true,
                poll_ms: PROD_DISCOVERY_INTERVAL_MS,
                hc_events: st.exec_env.hc_bin.is_some(),
                herdr_events: st.exec_env.herdr_bin.is_some(),
            });
        }
        let cfg_path = st.paths.state_dir.join("test_discovery_config.json");
        let raw = std::fs::read_to_string(&cfg_path).ok()?;
        let parsed = parse_test_discovery_config(&raw).ok()?;
        Some(EffectiveDiscoveryConfig {
            initial_scan: parsed.initial_scan,
            poll_ms: parsed.poll_ms.unwrap_or(500).clamp(25, 10_000),
            hc_events: parsed.hc_events && st.exec_env.hc_bin.is_some(),
            herdr_events: parsed.herdr_events && st.exec_env.herdr_bin.is_some(),
        })
    };

    let wake = Arc::clone(&state.discovery_wake);
    let finished = Arc::new((Mutex::new(false), Condvar::new()));

    let state_main = Arc::clone(&state);
    let wake_main = Arc::clone(&wake);
    let finished_main = Arc::clone(&finished);

    let worker = std::thread::Builder::new()
        .name("host-discovery".into())
        .spawn(move || {
            // Drop order: `_finish_guard` is declared BEFORE `watchers`, so `watchers` drops
            // FIRST (stopping and joining ALL child watchers + reaping child processes) and ONLY
            // THEN `_finish_guard` marks `finished = true` and notifies `DiscoveryObserver::shutdown`.
            let _finish_guard = FinishSignalGuard(finished_main);
            let mut watchers = ActiveWatchers::default();
            let mut ran_initial = false;
            let mut synced_initial_herdr = false;
            let mut last_wake_gen = wake_main.generation();

            let is_stopped = || wake_main.is_stopped() || state_main.is_stopping();

            while !is_stopped() {
                let Some(cfg) = load_cfg(&state_main) else {
                    watchers.stop_all();
                    let (gen_now, stopped) =
                        wake_main.wait_timeout(last_wake_gen, Duration::from_millis(TEST_IDLE_MS));
                    last_wake_gen = gen_now;
                    if stopped || state_main.is_stopping() {
                        break;
                    }
                    continue;
                };

                if cfg.hc_events {
                    watchers.ensure_hc_watcher(&state_main, &wake_main);
                } else {
                    watchers.stop_hc_watcher();
                }

                if !cfg.herdr_events {
                    watchers.stop_herdr_watchers();
                }

                let should_scan = (!ran_initial && cfg.initial_scan) || ran_initial;
                if should_scan {
                    ran_initial = true;
                    synced_initial_herdr = true;
                    // Refresh `last_wake_gen` immediately BEFORE scanning so bursts coalesced
                    // during debounce run as one scan while events arriving DURING this scan
                    // trigger a follow-up pass.
                    last_wake_gen = wake_main.generation();
                    let snapshot = {
                        let Ok(_mut_guard) = state_main.try_enter_mutation() else {
                            break;
                        };
                        discover_all_workspace_agents(&state_main, now_utc_ms())
                    };
                    if cfg.herdr_events && snapshot.herdr_listing_succeeded && !is_stopped() {
                        watchers.sync_herdr_sessions(
                            &state_main,
                            &wake_main,
                            &snapshot.active_herdr_sessions,
                        );
                    }
                } else {
                    ran_initial = true;
                    if cfg.herdr_events && !synced_initial_herdr && !is_stopped() {
                        synced_initial_herdr = true;
                        if let Ok(listing) = state_main.herdr.list_all_sessions() {
                            watchers.sync_herdr_sessions(&state_main, &wake_main, &listing.running);
                        }
                    }
                }

                // Wait until `poll_ms` elapses, a host/card wake trigger arrives, or stop fires.
                let deadline = Instant::now() + Duration::from_millis(cfg.poll_ms);
                while !is_stopped() {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let slice = rem.min(Duration::from_millis(100));
                    let (gen_now, stopped) = wake_main.wait_timeout(last_wake_gen, slice);
                    if stopped || state_main.is_stopping() {
                        break;
                    }
                    if gen_now != last_wake_gen {
                        // Brief debounce so bursty host events / card commits coalesce into one scan.
                        let _ = wake_sleep_interruptible(
                            &state_main,
                            &wake_main,
                            Duration::from_millis(25),
                        );
                        break;
                    }
                }
            }

            drop(watchers);
        })
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to start discovery observer: {e}"),
            )
            .with_stage("daemon")
        })?;

    Ok(DiscoveryObserver {
        wake,
        finished,
        worker: Some(worker),
    })
}

fn is_valid_hc_event_json(line: &[u8]) -> bool {
    let trimmed = line
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|start| &line[start..])
        .unwrap_or(&[]);
    if trimmed.is_empty() {
        return false;
    }
    matches!(
        serde_json::from_slice::<Value>(trimmed),
        Ok(Value::Object(_))
    )
}

#[cfg(unix)]
fn new_hc_stdout_reader(
    stdout: std::process::ChildStdout,
) -> std::io::Result<patmat_host::process::NonblockingLineReader<std::process::ChildStdout>> {
    patmat_host::process::NonblockingLineReader::new(stdout)
}

#[cfg(windows)]
fn new_hc_stdout_reader(
    stdout: std::process::ChildStdout,
) -> std::io::Result<patmat_host::process::WindowsPipeLineReader> {
    Ok(patmat_host::process::WindowsPipeLineReader::new(stdout))
}

fn spawn_hc_events_watcher(
    state: Arc<DaemonState>,
    wake: Arc<DiscoveryWake>,
) -> Option<ManagedWatcher> {
    state.exec_env.hc_bin.as_ref()?;
    let stop = Arc::new(WatcherStop::default());
    let stop_bg = Arc::clone(&stop);

    let worker = std::thread::Builder::new()
        .name("hc-events-watch".into())
        .spawn(move || {
            use patmat_host::process::BoundedLineRead;

            let is_stopped = || stop_bg.is_stopped(&state, &wake);
            let mut backoff_ms = 500u64;

            while !is_stopped() {
                let Ok(mut cmd) = state.hc.build_events_command() else {
                    if stop_bg.wait_timeout(&state, &wake, Duration::from_millis(backoff_ms)) {
                        break;
                    }
                    backoff_ms = (backoff_ms * 2).min(15_000);
                    continue;
                };

                // Single supervisor exclusively owns `child`: sole caller of `try_wait()`,
                // `kill()`, and `wait()` — completely eliminating PID reuse races and Unix-only
                // `libc::kill` stopper threads (S-H2 / S-H1.5).
                let Ok(mut child) = cmd.spawn() else {
                    if stop_bg.wait_timeout(&state, &wake, Duration::from_millis(backoff_ms)) {
                        break;
                    }
                    backoff_ms = (backoff_ms * 2).min(15_000);
                    continue;
                };

                let stream_started = Instant::now();
                let mut saw_event = false;
                let mut observed_exit: Option<std::process::ExitStatus> = None;

                if let Some(stdout) = child.stdout.take() {
                    if let Ok(mut reader) = new_hc_stdout_reader(stdout) {
                        while !is_stopped() {
                            match reader
                                .read_line_interruptible(Duration::from_millis(50), is_stopped)
                            {
                                Ok(BoundedLineRead::Line(bytes)) => {
                                    if is_valid_hc_event_json(&bytes) {
                                        saw_event = true;
                                        backoff_ms = 500;
                                        wake.notify();
                                    }
                                }
                                Ok(BoundedLineRead::OversizedDiscarded) => {
                                    // Safely discarded >64 KiB line without OOM or logging payload.
                                }
                                Ok(BoundedLineRead::Timeout) => {
                                    if let Ok(Some(st)) = child.try_wait() {
                                        observed_exit = Some(st);
                                        break;
                                    }
                                }
                                Ok(BoundedLineRead::Eof) | Err(_) => break,
                            }
                        }
                    }
                }

                // Unified single-owner cleanup: only kill if the child has NOT already exited,
                // then reap unconditionally so no zombie or PID reuse race can occur.
                if observed_exit.is_none() {
                    match child.try_wait() {
                        Ok(Some(st)) => observed_exit = Some(st),
                        _ => {
                            let _ = child.kill();
                            observed_exit = child.wait().ok();
                        }
                    }
                }

                if is_stopped() {
                    break;
                }

                // Trigger a resync scan after a real stream disconnect so events missed during
                // disconnect are reconciled immediately without waiting for the 5s/10s poll.
                let exited_cleanly = observed_exit.is_some_and(|st| st.success());
                if saw_event
                    || exited_cleanly
                    || stream_started.elapsed() >= Duration::from_millis(150)
                {
                    wake.notify();
                }

                if stop_bg.wait_timeout(&state, &wake, Duration::from_millis(backoff_ms)) {
                    break;
                }
                backoff_ms = (backoff_ms * 2).min(15_000);
            }
        })
        .ok()?;

    Some(ManagedWatcher {
        stop,
        worker: Some(worker),
    })
}

fn spawn_herdr_events_watcher(
    state: Arc<DaemonState>,
    wake: Arc<DiscoveryWake>,
    endpoint: String,
) -> Option<ManagedWatcher> {
    let stop = Arc::new(WatcherStop::default());
    let stop_bg = Arc::clone(&stop);

    let worker = std::thread::Builder::new()
        .name("herdr-events-watch".into())
        .spawn(move || {
            use patmat_host::herdr::{HerdrEventPoll, HerdrEventSubscription};

            let is_stopped = || stop_bg.is_stopped(&state, &wake);
            let mut backoff_ms = 500u64;

            while !is_stopped() {
                let (stream_started, saw_event) = {
                    let mut sub = match HerdrEventSubscription::connect(
                        &endpoint,
                        Duration::from_secs(2),
                        is_stopped,
                    ) {
                        Ok(s) => s,
                        Err(_) => {
                            // Unsupported / unreachable / non-Unix endpoint degrades safely to the 5s
                            // compensation scan while backing off up to 15s.
                            if stop_bg.wait_timeout(
                                &state,
                                &wake,
                                Duration::from_millis(backoff_ms),
                            ) {
                                break;
                            }
                            backoff_ms = (backoff_ms * 2).min(15_000);
                            continue;
                        }
                    };

                    let stream_started = Instant::now();
                    let mut saw_event = false;
                    while !is_stopped() {
                        match sub.poll_next(Duration::from_millis(50), is_stopped) {
                            HerdrEventPoll::Event => {
                                saw_event = true;
                                backoff_ms = 500;
                                wake.notify();
                            }
                            HerdrEventPoll::Idle => continue,
                            HerdrEventPoll::Disconnected => break,
                        }
                    }
                    (stream_started, saw_event)
                };

                if is_stopped() {
                    break;
                }

                // Trigger a resync scan after disconnect so missed events are reconciled.
                if saw_event || stream_started.elapsed() >= Duration::from_millis(150) {
                    backoff_ms = 500;
                }
                wake.notify();

                if stop_bg.wait_timeout(&state, &wake, Duration::from_millis(backoff_ms)) {
                    break;
                }
                backoff_ms = (backoff_ms * 2).min(15_000);
            }
        })
        .ok()?;

    Some(ManagedWatcher {
        stop,
        worker: Some(worker),
    })
}

pub(crate) fn discover_all_workspace_agents(state: &DaemonState, now_ms: i64) -> DiscoverySnapshot {
    let mut discovered_agents = Vec::new();
    let mut unavailable = Vec::new();
    let mut session_entries = Vec::new();
    let mut active_herdr_sessions = Vec::new();
    let mut herdr_listing_succeeded = false;

    if state.is_stopping() {
        return DiscoverySnapshot {
            agents: discovered_agents,
            unavailable_sessions: unavailable,
            sessions: session_entries,
            active_herdr_sessions,
            herdr_listing_succeeded,
        };
    }

    // Load previously known workspace sessions so we can distinguish `unreachable` (preserved
    // without ending instances) vs confirmed `exited` vs `undiscovered` (Issue #35 AC1).
    let known_sessions: Vec<SessionRecord> = {
        let store = state.store();
        store.list_workspace_sessions().unwrap_or_default()
    };
    let mut seen_session_ids: HashSet<String> = HashSet::new();

    // 1. Discover `herdr` sessions (running and explicitly stopped) when `herdr` is installed.
    if state.exec_env.herdr_bin.is_some() && !state.is_stopping() {
        match state.herdr.list_all_sessions() {
            Ok(mut listing) => {
                herdr_listing_succeeded = true;
                // In isolated test mode, single-session mock `herdr` without `sessions.json`
                // falls back to a logical default session if `herdr agent list` responds.
                if !listing.authoritative
                    && listing.running.is_empty()
                    && listing.stopped.is_empty()
                    && state.paths.test_mode
                    && !state.is_stopping()
                {
                    let default_sock = state
                        .exec_env
                        .home
                        .as_deref()
                        .map(|h| format!("{h}/.config/herdr/herdr.sock"))
                        .unwrap_or_else(|| "default".to_string());
                    let probe_session = WorkspaceSession {
                        host: HostKind::Herdr,
                        session_name: "default".into(),
                        endpoint: default_sock.clone(),
                        host_generation: patmat_host::process::endpoint_generation(&default_sock),
                    };
                    if state.herdr.roster(&probe_session, now_ms).is_ok() {
                        listing.running.push(probe_session);
                    }
                }
                active_herdr_sessions = listing.running.clone();
                let running_endpoints: HashSet<String> =
                    listing.running.iter().map(|s| s.endpoint.clone()).collect();
                for session in listing.running {
                    if state.is_stopping() {
                        break;
                    }
                    let sess_entry = collect_session_agents(
                        state,
                        &state.herdr,
                        session,
                        &known_sessions,
                        now_ms,
                        &mut discovered_agents,
                        &mut unavailable,
                    );
                    if let Some(ref sid) = sess_entry.session_id {
                        seen_session_ids.insert(sid.clone());
                    }
                    session_entries.push(sess_entry);
                }

                // When `herdr session list --json` returned an authoritative listing, any
                // explicitly stopped (`running: false`) or previously known absent `herdr`
                // session is confirmed exited (NOT unreachable): mark its remaining live
                // instances ended and surface it with `status = exited`.
                if listing.authoritative && !state.is_stopping() {
                    let mut stopped_endpoints: HashSet<String> =
                        listing.stopped.iter().map(|s| s.endpoint.clone()).collect();
                    for prev in &known_sessions {
                        if state.is_stopping() {
                            break;
                        }
                        if prev.host != HostKind::Herdr
                            || seen_session_ids.contains(&prev.session_id)
                            || running_endpoints.contains(&prev.endpoint)
                        {
                            continue;
                        }
                        let ws = WorkspaceSession {
                            host: prev.host,
                            session_name: prev.session_name.clone(),
                            endpoint: prev.endpoint.clone(),
                            host_generation: prev.host_generation.clone(),
                        };
                        let sess_lock = state.session_reconcile_lock(&ws);
                        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
                        let terminated = {
                            let mut store = state.store();
                            let ended = store
                                .mark_missing_instances_ended_and_archive_turns_detailed(
                                    &prev.session_id,
                                    &[],
                                    now_ms,
                                )
                                .map(|(_, outcome)| outcome)
                                .unwrap_or_default();
                            let _ = store.mark_missing_active_reservations_orphan(
                                &prev.session_id,
                                &[],
                                now_ms,
                            );
                            ended
                        };
                        for ask_id in terminated.ended_ask_ids {
                            state.waiters.notify_ask(&ask_id);
                        }
                        for target_id in terminated.notification_target_ids {
                            state.queue.nudge_target(&target_id);
                        }
                        let entry = {
                            let store = state.store();
                            build_stored_session_entry(
                                &store,
                                prev,
                                SessionDiscoveryStatus::Exited,
                                None,
                                None,
                                now_ms,
                            )
                        };
                        seen_session_ids.insert(prev.session_id.clone());
                        stopped_endpoints.remove(&prev.endpoint);
                        if !entry.exited_agents.is_empty()
                            || listing
                                .stopped
                                .iter()
                                .any(|st| st.endpoint == prev.endpoint)
                        {
                            session_entries.push(entry);
                        }
                    }
                    // Surface any explicitly stopped (`running: false`) herdr session that had no
                    // prior SQLite session row yet.
                    for st in listing.stopped {
                        if stopped_endpoints.contains(&st.endpoint) {
                            session_entries.push(ManagementSessionEntry {
                                host: HostKind::Herdr,
                                session_id: None,
                                session_name: st.session_name,
                                endpoint: Some(st.endpoint),
                                status: SessionDiscoveryStatus::Exited,
                                agents: Vec::new(),
                                last_known_agents: Vec::new(),
                                exited_agents: Vec::new(),
                                unavailable_code: None,
                                unavailable_message: None,
                            });
                        }
                    }
                } else if !state.is_stopping() {
                    // Non-authoritative herdr session listing: never falsely mark previously known
                    // sessions as exited; surface them as `undiscovered` while keeping instances live.
                    let store = state.store();
                    for prev in &known_sessions {
                        if prev.host != HostKind::Herdr
                            || seen_session_ids.contains(&prev.session_id)
                            || running_endpoints.contains(&prev.endpoint)
                        {
                            continue;
                        }
                        let entry = build_stored_session_entry(
                            &store,
                            prev,
                            SessionDiscoveryStatus::Undiscovered,
                            None,
                            None,
                            now_ms,
                        );
                        if !entry.last_known_agents.is_empty() {
                            seen_session_ids.insert(prev.session_id.clone());
                            session_entries.push(entry);
                        }
                    }
                }
            }
            Err(err) => {
                // `herdr` discovery itself failed -> temporarily `unreachable`. NEVER clear or
                // mark previously known `herdr` instances as ended!
                unavailable.push(UnavailableSessionInfo {
                    host: HostKind::Herdr,
                    session_name: None,
                    endpoint: None,
                    code: err.code.as_str().to_string(),
                    message: err.message.clone(),
                });
                let store = state.store();
                for prev in known_sessions.iter().filter(|s| s.host == HostKind::Herdr) {
                    let entry = build_stored_session_entry(
                        &store,
                        prev,
                        SessionDiscoveryStatus::Unreachable,
                        Some(err.code.as_str().to_string()),
                        Some(err.message.clone()),
                        now_ms,
                    );
                    if !entry.last_known_agents.is_empty() {
                        seen_session_ids.insert(prev.session_id.clone());
                        session_entries.push(entry);
                    }
                }
            }
        }
    }

    // 2. Discover `hc` (Herdr app) workspace session when `hc` is installed.
    if state.exec_env.hc_bin.is_some() && !state.is_stopping() {
        match state.hc.discover_sessions() {
            Ok(sessions) => {
                for session in sessions {
                    if state.is_stopping() {
                        break;
                    }
                    let sess_entry = collect_session_agents(
                        state,
                        &state.hc,
                        session,
                        &known_sessions,
                        now_ms,
                        &mut discovered_agents,
                        &mut unavailable,
                    );
                    if let Some(ref sid) = sess_entry.session_id {
                        seen_session_ids.insert(sid.clone());
                    }
                    session_entries.push(sess_entry);
                }
            }
            Err(err) => {
                unavailable.push(UnavailableSessionInfo {
                    host: HostKind::Hc,
                    session_name: Some("app".into()),
                    endpoint: None,
                    code: err.code.as_str().to_string(),
                    message: err.message.clone(),
                });
                let store = state.store();
                let mut added_known_hc = false;
                for prev in known_sessions.iter().filter(|s| s.host == HostKind::Hc) {
                    let entry = build_stored_session_entry(
                        &store,
                        prev,
                        SessionDiscoveryStatus::Unreachable,
                        Some(err.code.as_str().to_string()),
                        Some(err.message.clone()),
                        now_ms,
                    );
                    if !entry.last_known_agents.is_empty() {
                        added_known_hc = true;
                        session_entries.push(entry);
                    }
                }
                if !added_known_hc {
                    session_entries.push(ManagementSessionEntry {
                        host: HostKind::Hc,
                        session_id: None,
                        session_name: "app".into(),
                        endpoint: None,
                        status: SessionDiscoveryStatus::Unreachable,
                        agents: Vec::new(),
                        last_known_agents: Vec::new(),
                        exited_agents: Vec::new(),
                        unavailable_code: Some(err.code.as_str().to_string()),
                        unavailable_message: Some(err.message),
                    });
                }
            }
        }
    }

    DiscoverySnapshot {
        agents: discovered_agents,
        unavailable_sessions: unavailable,
        sessions: session_entries,
        active_herdr_sessions,
        herdr_listing_succeeded,
    }
}

fn collect_session_agents(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    session: WorkspaceSession,
    known_sessions: &[SessionRecord],
    now_ms: i64,
    out_agents: &mut Vec<DiscoveredAgent>,
    out_unavailable: &mut Vec<UnavailableSessionInfo>,
) -> ManagementSessionEntry {
    // MF-10: Serialize per-session roster refresh + reconciliation across all ordinary and
    // management handlers so a stale snapshot can never end a newly-spawned or restarted instance.
    let session_lock = state.session_reconcile_lock(&session);
    let _session_guard = session_lock.lock().unwrap_or_else(|e| e.into_inner());

    let snapshot = match adapter.roster_snapshot(&session, now_ms) {
        Ok(s) => s,
        Err(err) => {
            // Partial outage on THIS session: preserve all previously known SQLite instances
            // untouched (NEVER end them!) and return an `unreachable` session entry.
            out_unavailable.push(UnavailableSessionInfo {
                host: session.host,
                session_name: Some(session.session_name.clone()),
                endpoint: Some(session.endpoint.clone()),
                code: err.code.as_str().to_string(),
                message: err.message.clone(),
            });
            if let Some(prev) = known_sessions.iter().find(|s| {
                s.host == session.host
                    && (s.endpoint == session.endpoint || s.session_name == session.session_name)
            }) {
                let store = state.store();
                return build_stored_session_entry(
                    &store,
                    prev,
                    SessionDiscoveryStatus::Unreachable,
                    Some(err.code.as_str().to_string()),
                    Some(err.message),
                    now_ms,
                );
            }
            return ManagementSessionEntry {
                host: session.host,
                session_id: None,
                session_name: session.session_name,
                endpoint: Some(session.endpoint),
                status: SessionDiscoveryStatus::Unreachable,
                agents: Vec::new(),
                last_known_agents: Vec::new(),
                exited_agents: Vec::new(),
                unavailable_code: Some(err.code.as_str().to_string()),
                unavailable_message: Some(err.message),
            };
        }
    };
    let roster = dsh::augment_roster(state, &session, snapshot.agents);

    let (sess_rec, inst_by_pane, rels, exited_agents) = {
        let mut store = state.store();
        let Ok(sess_rec) = store.upsert_workspace_session(
            session.host,
            &session.session_name,
            &session.endpoint,
            &session.host_generation,
            now_ms,
            random_16,
        ) else {
            out_unavailable.push(UnavailableSessionInfo {
                host: session.host,
                session_name: Some(session.session_name.clone()),
                endpoint: Some(session.endpoint.clone()),
                code: ErrorCode::StoreFailure.as_str().to_string(),
                message: "failed to persist discovered workspace session".into(),
            });
            return ManagementSessionEntry {
                host: session.host,
                session_id: None,
                session_name: session.session_name,
                endpoint: Some(session.endpoint),
                status: SessionDiscoveryStatus::Unreachable,
                agents: Vec::new(),
                last_known_agents: Vec::new(),
                exited_agents: Vec::new(),
                unavailable_code: Some(ErrorCode::StoreFailure.as_str().to_string()),
                unavailable_message: Some("failed to persist discovered workspace session".into()),
            };
        };
        let preserved_panes = match collect_preserved_live_panes(
            &store,
            session.host,
            &sess_rec.session_id,
            &roster,
            &snapshot.transient_live,
        ) {
            Ok(p) => p,
            Err(err) => {
                out_unavailable.push(UnavailableSessionInfo {
                    host: session.host,
                    session_name: Some(session.session_name.clone()),
                    endpoint: Some(session.endpoint.clone()),
                    code: err.code.as_str().to_string(),
                    message: err.message.clone(),
                });
                return ManagementSessionEntry {
                    host: session.host,
                    session_id: Some(sess_rec.session_id),
                    session_name: session.session_name,
                    endpoint: Some(session.endpoint),
                    status: SessionDiscoveryStatus::Unreachable,
                    agents: Vec::new(),
                    last_known_agents: Vec::new(),
                    exited_agents: Vec::new(),
                    unavailable_code: Some(err.code.as_str().to_string()),
                    unavailable_message: Some(err.message),
                };
            }
        };
        let mut live_panes: Vec<&str> = roster
            .iter()
            .filter(|a| a.incarnation.is_some())
            .map(|a| a.pane_id.as_str())
            .collect();
        for p in &preserved_panes {
            if !live_panes.contains(&p.as_str()) {
                live_panes.push(p.as_str());
            }
        }
        let mut terminated = patmat_store::TerminatedQueueOutcome::default();
        let mut unblocked_inst_ids: Vec<String> = Vec::new();
        if let Ok((_, outcome)) = store.mark_missing_instances_ended_and_archive_turns_detailed(
            &sess_rec.session_id,
            &live_panes,
            now_ms,
        ) {
            terminated.merge(outcome);
        }
        let _ = store.mark_missing_active_reservations_orphan(
            &sess_rec.session_id,
            &live_panes,
            now_ms,
        );
        let mut map = HashMap::new();
        for a in &roster {
            if let Some(inc) = &a.incarnation {
                if let Ok((rec, rep_outcome)) = store
                    .reconcile_instance_with_archived_turns_detailed(
                        &sess_rec.session_id,
                        &a.pane_id,
                        &a.kind,
                        inc,
                        a.name.as_deref(),
                        now_ms,
                        random_16,
                    )
                {
                    terminated.merge(rep_outcome);
                    map.insert(a.pane_id.clone(), rec);
                }
            } else if session.host == HostKind::Herdr {
                if let Some(placeholder) =
                    patmat_host::herdr::herdr_codex_spawn_terminal_incarnation(a)
                {
                    if let Ok(Some(existing)) =
                        store.get_live_instance_on_pane(&sess_rec.session_id, &a.pane_id)
                    {
                        if existing.kind == "codex"
                            && existing.incarnation_kind == placeholder.kind
                            && existing.incarnation_value == placeholder.value
                        {
                            map.insert(a.pane_id.clone(), existing);
                        } else if let Ok(rep_outcome) = store
                            .end_instance_archive_turns_and_release_reservation_detailed(
                                &existing.instance_id,
                                now_ms,
                            )
                        {
                            unblocked_inst_ids.push(existing.instance_id);
                            terminated.merge(rep_outcome);
                        }
                    }
                }
            }
        }
        let live_inst_ids: Vec<&str> = map.values().map(|r| r.instance_id.as_str()).collect();
        let _ = store.restore_live_orphan_reservations_active(
            &sess_rec.session_id,
            &live_inst_ids,
            now_ms,
        );

        let all_insts = store
            .list_instances_in_session(&sess_rec.session_id)
            .unwrap_or_default();
        let rels = load_session_relation_and_task_maps(&store, &sess_rec, &all_insts);
        let exited: Vec<ManagementAgentEntry> = all_insts
            .iter()
            .filter(|i| i.ended_at.is_some())
            .take(MAX_EXITED_AGENTS_PER_SESSION)
            .map(|inst| {
                instance_record_to_snapshot_entry(
                    &sess_rec,
                    inst,
                    AgentReachability::Exited,
                    &rels,
                    now_ms,
                )
            })
            .collect();

        drop(store);
        for inst_id in unblocked_inst_ids {
            state.prompts.observe_unblocked(&inst_id, now_ms);
        }
        for ask_id in terminated.ended_ask_ids {
            state.waiters.notify_ask(&ask_id);
        }
        for target_id in terminated.notification_target_ids {
            state.queue.nudge_target(&target_id);
        }
        (sess_rec, map, rels, exited)
    };
    let session_id = sess_rec.session_id;

    let mut session_live_entries = Vec::new();
    for a in roster {
        let short = a
            .raw
            .get("tokens")
            .and_then(|t| t.get("short"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let role = a
            .raw
            .get("tokens")
            .and_then(|t| t.get("role"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let doing = a
            .raw
            .get("tokens")
            .and_then(|t| t.get("doing"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let cwd = a
            .raw
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let address = format_management_address(
            session.host,
            &session.session_name,
            a.name.as_deref(),
            &a.pane_id,
        );
        let inst_rec = inst_by_pane.get(&a.pane_id).cloned();
        let instance_id = inst_rec.as_ref().map(|r| r.instance_id.clone());

        let parent = instance_id
            .as_deref()
            .and_then(|id| rels.parent_by_child.get(id));
        let agent_role = if parent.is_some() {
            "sub_agent".to_string()
        } else {
            "main".to_string()
        };
        let child_instance_ids = instance_id
            .as_deref()
            .and_then(|id| rels.children_by_parent.get(id))
            .cloned()
            .unwrap_or_default();
        let latest_turn = instance_id
            .as_deref()
            .and_then(|id| rels.turn_by_child.get(id));
        let active_ask = instance_id
            .as_deref()
            .and_then(|id| rels.active_ask_by_inst.get(id));
        let ask_id = latest_turn
            .filter(|t| t.state != ManagedTurnState::Closed)
            .map(|t| t.ask_id.clone())
            .or_else(|| active_ask.map(|(id, _, _)| id.clone()))
            .or_else(|| latest_turn.map(|t| t.ask_id.clone()));
        let current_task = active_ask
            .map(|(_, subj, _)| subj.clone())
            .or_else(|| doing.clone());
        let elapsed_start = latest_turn
            .filter(|t| t.state != ManagedTurnState::Closed)
            .map(|t| t.started_at)
            .or_else(|| active_ask.map(|(_, _, created)| *created))
            .or_else(|| inst_rec.as_ref().map(|r| r.first_seen_at));
        let elapsed_ms = elapsed_start.map(|st| (now_ms - st).max(0));
        let waiting_on = Some(match (a.status.as_str(), latest_turn.map(|t| t.state)) {
            ("blocked", _) => {
                if agent_role == "sub_agent" {
                    WaitingOn::Parent
                } else {
                    WaitingOn::User
                }
            }
            (_, Some(ManagedTurnState::AwaitingReply)) => WaitingOn::Parent,
            (_, Some(ManagedTurnState::Active)) | ("working", _) => WaitingOn::Child,
            _ => WaitingOn::None,
        });

        let candidate = ManagementCandidate {
            host: session.host,
            session_id: session_id.clone(),
            session_name: session.session_name.clone(),
            address: address.clone(),
            ordinary: RosterCandidate {
                pane_id: a.pane_id.clone(),
                full_name: a.name.clone(),
                short_label: short.clone(),
                kind: a.kind.clone(),
                status: a.status.clone(),
                cwd: cwd.clone(),
                delivery_eligible: a.delivery_eligible,
                identity_verified: a.identity_verified,
                instance_id: instance_id.clone(),
            },
        };
        let entry = ManagementAgentEntry {
            host: session.host,
            session_id: session_id.clone(),
            session_name: session.session_name.clone(),
            instance_id,
            address,
            name: a.name.clone(),
            short,
            pane_id: a.pane_id.clone(),
            kind: a.kind.clone(),
            cwd,
            status: a.status.clone(),
            identity_verified: a.identity_verified,
            role,
            doing,
            agent_role,
            parent_instance_id: parent.map(|p| p.instance_id.clone()),
            parent_pane_id: parent.and_then(|p| p.pane_id.clone()),
            parent_address: parent.and_then(|p| p.address.clone()),
            child_instance_ids,
            current_task,
            ask_id,
            turn: latest_turn.map(|t| t.turn),
            turn_state: latest_turn.map(|t| t.state),
            terminal_outcome: latest_turn.and_then(|t| t.terminal_outcome),
            elapsed_ms,
            waiting_on,
            delivery_eligible: a.delivery_eligible,
            reachability: AgentReachability::Live,
        };
        session_live_entries.push(entry.clone());
        out_agents.push(DiscoveredAgent {
            session: session.clone(),
            session_id: session_id.clone(),
            host_agent: a,
            instance_rec: inst_rec,
            candidate,
            entry,
        });
    }

    ManagementSessionEntry {
        host: session.host,
        session_id: Some(session_id),
        session_name: session.session_name,
        endpoint: Some(session.endpoint),
        status: SessionDiscoveryStatus::Live,
        agents: session_live_entries,
        last_known_agents: Vec::new(),
        exited_agents,
        unavailable_code: None,
        unavailable_message: None,
    }
}

pub fn handle_list_agents(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: ListAgentsParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid list_agents parameters: {e}"),
        )
    })?;
    let _caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::ListAgents,
            canonical_args: b"{}",
            expected_target_summary: None,
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    let mut snapshot = discover_all_workspace_agents(state, daemon_now_ms(&state.paths));
    let exited_sids: Vec<String> = snapshot
        .sessions
        .iter()
        .filter(|s| s.status == SessionDiscoveryStatus::Exited)
        .filter_map(|s| s.session_id.clone())
        .collect();
    if super::manage_close::cleanup_confirmed_exited_parents(state, &exited_sids) {
        snapshot = discover_all_workspace_agents(state, daemon_now_ms(&state.paths));
    }
    let discovery_complete = snapshot.unavailable_sessions.is_empty();
    let result = ListAgentsResult {
        agents: snapshot.agents.into_iter().map(|d| d.entry).collect(),
        unavailable_sessions: snapshot.unavailable_sessions,
        sessions: snapshot.sessions,
        discovery_complete,
    };
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

pub(crate) fn classify_missing_management_target(
    query: &ManagementTargetQuery,
    raw: &str,
    sessions: &[ManagementSessionEntry],
) -> Option<PatmatError> {
    match query {
        ManagementTargetQuery::Instance(inst_id) => {
            for s in sessions {
                if s.status == SessionDiscoveryStatus::Unreachable
                    && s.last_known_agents
                        .iter()
                        .any(|a| a.instance_id.as_deref() == Some(inst_id.as_str()))
                {
                    return Some(
                        PatmatError::new(
                            ErrorCode::HostUnavailable,
                            format!(
                                "target {inst_id} belongs to unreachable session {}/{}; instance is preserved (not exited) until reconnect",
                                s.host.as_str(),
                                s.session_name
                            ),
                        )
                        .with_stage("discovery")
                        .with_host(s.host.as_str())
                        .with_target(raw),
                    );
                }
                if s.status == SessionDiscoveryStatus::Undiscovered
                    && s.last_known_agents
                        .iter()
                        .any(|a| a.instance_id.as_deref() == Some(inst_id.as_str()))
                {
                    return Some(
                        PatmatError::new(
                            ErrorCode::TargetNotFound,
                            format!(
                                "target {inst_id} belongs to undiscovered session {}/{}",
                                s.host.as_str(),
                                s.session_name
                            ),
                        )
                        .with_stage("discovery")
                        .with_host(s.host.as_str())
                        .with_target(raw),
                    );
                }
                if s.exited_agents
                    .iter()
                    .any(|a| a.instance_id.as_deref() == Some(inst_id.as_str()))
                {
                    return Some(
                        PatmatError::new(
                            ErrorCode::StaleInstance,
                            format!(
                                "target {inst_id} in {}/{} has exited; run list_agents / patmat manage who to refresh",
                                s.host.as_str(),
                                s.session_name
                            ),
                        )
                        .with_stage("address")
                        .with_host(s.host.as_str())
                        .with_target(raw),
                    );
                }
            }
            None
        }
        ManagementTargetQuery::Herdr { session_name, .. } => {
            let s = sessions
                .iter()
                .find(|s| s.host == HostKind::Herdr && s.session_name == *session_name)?;
            match s.status {
                SessionDiscoveryStatus::Unreachable => Some(
                    PatmatError::new(
                        ErrorCode::HostUnavailable,
                        format!(
                            "workspace session herdr/{session_name} is currently unreachable; instances were preserved (not exited)"
                        ),
                    )
                    .with_stage("discovery")
                    .with_host("herdr")
                    .with_target(raw),
                ),
                SessionDiscoveryStatus::Exited => Some(
                    PatmatError::new(
                        ErrorCode::TargetNotFound,
                        format!("workspace session herdr/{session_name} has exited"),
                    )
                    .with_stage("discovery")
                    .with_host("herdr")
                    .with_target(raw),
                ),
                SessionDiscoveryStatus::Undiscovered => Some(
                    PatmatError::new(
                        ErrorCode::TargetNotFound,
                        format!("workspace session herdr/{session_name} is currently undiscovered"),
                    )
                    .with_stage("discovery")
                    .with_host("herdr")
                    .with_target(raw),
                ),
                SessionDiscoveryStatus::Live => None,
            }
        }
        ManagementTargetQuery::Hc { .. } => {
            let s = sessions.iter().find(|s| s.host == HostKind::Hc)?;
            match s.status {
                SessionDiscoveryStatus::Unreachable => Some(
                    PatmatError::new(
                        ErrorCode::HostUnavailable,
                        "workspace session hc/app is currently unreachable; instances were preserved (not exited)",
                    )
                    .with_stage("discovery")
                    .with_host("hc")
                    .with_target(raw),
                ),
                SessionDiscoveryStatus::Exited => Some(
                    PatmatError::new(
                        ErrorCode::TargetNotFound,
                        "workspace session hc/app has exited",
                    )
                    .with_stage("discovery")
                    .with_host("hc")
                    .with_target(raw),
                ),
                SessionDiscoveryStatus::Undiscovered => Some(
                    PatmatError::new(
                        ErrorCode::TargetNotFound,
                        "workspace session hc/app is currently undiscovered",
                    )
                    .with_stage("discovery")
                    .with_host("hc")
                    .with_target(raw),
                ),
                SessionDiscoveryStatus::Live => None,
            }
        }
        ManagementTargetQuery::Unqualified(_) => None,
    }
}

pub fn handle_ask_agent(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: AskAgentParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid ask_agent parameters: {e}"),
        )
    })?;
    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    handle_management_dispatch(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        ManagementOperation::AskAgent,
        "ask",
        &parsed.operation_id,
        &parsed.auth,
        &parsed.args.to,
        parsed.args.subject.as_deref(),
        &parsed.args.body,
        &canonical_args,
    )
}

pub fn handle_send_message(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: SendMessageParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid send_message parameters: {e}"),
        )
    })?;
    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    handle_management_dispatch(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        ManagementOperation::SendMessage,
        "send_message",
        &parsed.operation_id,
        &parsed.auth,
        &parsed.args.to,
        parsed.args.subject.as_deref(),
        &parsed.args.body,
        &canonical_args,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_management_dispatch(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    operation: ManagementOperation,
    op_method: &str,
    op_id: &str,
    auth: &ManagementAuth,
    raw_to: &str,
    raw_subject: Option<&str>,
    raw_body: &str,
    canonical_args: &[u8],
) -> Result<Value, RpcError> {
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    if !is_id(IdKind::Operation, op_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {op_id}"),
            )
            .with_stage("admission"),
        ));
    }

    let expected_summary = sanitize_single_line(raw_to).ok().filter(|s| !s.is_empty());
    let caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        auth,
        ManagementAuthRequest {
            operation,
            canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    // 0. MF-15 (Q5 L509): Check existing `operation_id` replay / conflict BEFORE target discovery,
    //    inspection, or blocked checks so replaying an already-admitted operation_id returns its
    //    recorded outcome even if the target later became blocked or disappeared, and altered
    //    arguments return `operation_conflict` (exit 11).
    let args_digest = sha256_hex(canonical_args);
    let existing_replay = {
        let store = state.store();
        match store
            .get_operation(op_id)
            .map_err(|e| RpcError::application(&e))?
        {
            None => None,
            Some(op) => {
                let stored_digest: String = store
                    .connection()
                    .query_row(
                        "SELECT args_sha256 FROM operations WHERE operation_id = ?1",
                        [op_id],
                        |row| row.get(0),
                    )
                    .map_err(|e| {
                        RpcError::application(
                            &PatmatError::new(
                                ErrorCode::StoreFailure,
                                format!("load operation args_sha256: {e}"),
                            )
                            .with_stage("store")
                            .with_operation_id(op_id),
                        )
                    })?;
                if op.principal_id == caller.principal_id
                    && op.method == op_method
                    && stored_digest == args_digest
                {
                    let ask_meta = store
                        .get_ask_by_operation(op_id)
                        .ok()
                        .flatten()
                        .map(|a| (a.to_host, a.to_address));
                    Some((op.state, op.request_id, op.outcome_json, ask_meta))
                } else {
                    return Err(RpcError::application(
                        &PatmatError::new(
                            ErrorCode::OperationConflict,
                            format!(
                                "operation_id {op_id} was already used for a different request"
                            ),
                        )
                        .with_stage("admission")
                        .with_operation_id(op_id),
                    ));
                }
            }
        }
    };
    if let Some((op_state, request_id, outcome_json, ask_meta)) = existing_replay {
        if let Some(ref gid) = caller.cli_grant_id {
            if let Some(ref rid) = request_id {
                state.management.bind_ask_wait_to_grant(gid, rid);
            }
        }
        let (fallback_host, fallback_target) = match ask_meta {
            Some((h, addr)) => (Some(h), addr),
            None => (None, raw_to.to_string()),
        };
        return replay_manage_ask_outcome(
            state,
            op_id,
            &op_state,
            request_id.as_deref(),
            outcome_json.as_deref(),
            fallback_host,
            &fallback_target,
        );
    }

    // 1. Validate target syntax, normalize body, derive unescaped stored subject (Q19).
    let parsed_query = parse_management_target(raw_to).map_err(|e| RpcError::application(&e))?;
    let qualified_expected_name = match &parsed_query {
        ManagementTargetQuery::Herdr { ordinary, .. }
        | ManagementTargetQuery::Hc { ordinary }
        | ManagementTargetQuery::Unqualified(ordinary) => match parse_target(ordinary) {
            Ok(TargetQuery::Qualified { full_name, .. }) => Some(full_name.to_string()),
            _ => None,
        },
        ManagementTargetQuery::Instance(_) => None,
    };
    let normalized_body = normalize_body(raw_body).map_err(|e| RpcError::application(&e))?;
    let (stored_subject, subject_source) = derive_stored_subject(raw_subject, &normalized_body)
        .map_err(|e| RpcError::application(&e))?;

    // 2. Discover across all reachable local workspace sessions and disambiguate target (Q23).
    let now = now_utc_ms();
    let snapshot = discover_all_workspace_agents(state, now);
    let discovery_complete = snapshot.unavailable_sessions.is_empty();
    let candidates: Vec<ManagementCandidate> = snapshot
        .agents
        .iter()
        .map(|d| d.candidate.clone())
        .collect();

    let resolved = match resolve_management_target(raw_to, &candidates, discovery_complete) {
        Ok(c) => c,
        Err(orig_err) => {
            // Distinguish temporarily unreachable vs confirmed exited vs undiscovered targets (AC1).
            let refined =
                classify_missing_management_target(&parsed_query, raw_to, &snapshot.sessions)
                    .unwrap_or(orig_err);
            return Err(RpcError::application(&refined));
        }
    };

    let target_disc = snapshot
        .agents
        .iter()
        .find(|d| {
            d.session_id == resolved.session_id && d.host_agent.pane_id == resolved.ordinary.pane_id
        })
        .expect("resolved management candidate came from snapshot");

    let host_kind = target_disc.session.host;
    let adapter = state.adapter(host_kind);

    if !target_disc.host_agent.delivery_eligible {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::CapabilityUnverified,
                format!(
                    "{} is not a verified delivery-eligible agent; the message was not delivered.",
                    target_disc.entry.address
                ),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&target_disc.entry.address),
        ));
    }
    let (Some(target_inc), Some(target_inst)) = (
        target_disc.host_agent.incarnation.clone(),
        target_disc.instance_rec.clone(),
    ) else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "{} lacks verified agent incarnation evidence; the message was not delivered.",
                    target_disc.entry.address
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&target_disc.entry.address),
        ));
    };

    // 2b. ADR 0005 / ADR 0006 / #43 AC1:
    //     - `LegacyBasic` pairings MUST NOT target sub-agents (`NotAuthorized`, 0 deliveries).
    //     - Unbound `spawn_reservations` ALWAYS reject (`NotAuthorized`).
    //     - `Full` scope (upgraded desktop MCP & explicit CLI) MAY target live bound sub-agents
    //       and share the sub-agent's single monotonic `managed_turns` sequence via `delivery_queue`.
    let target_parent_id = {
        let store = state.store();
        isolation::ensure_manage_target_allowed(
            &store,
            caller.management_scope,
            &target_inst.instance_id,
            &target_disc.entry.address,
            host_kind,
        )
        .map_err(|e| RpcError::application(&e))?
    };
    let targets_subagent = target_parent_id.is_some();

    // Ambiguous-provenance desktop confirmation when `ask_agent` targets a sub-agent
    // (`send_message` already enforced this in initial `authorize_management_operation`).
    if targets_subagent && operation == ManagementOperation::AskAgent {
        if let Some(ref desktop) = caller.desktop_client {
            if caller.provenance_ambiguous {
                verify_sensitive_operation_local_auth(
                    &state.paths,
                    &desktop.client_id,
                    operation.as_str(),
                    Some(&target_disc.entry.address),
                )
                .map_err(|e| RpcError::application(&e))?;
            }
        }
    }

    // 3. Serialize per-target delivery & re-inspect live instance immediately before Tx A.
    let target_lock = state.instance_locks.lock_for(&target_inst.instance_id);
    #[cfg(feature = "test-support")]
    if state.paths.test_mode
        && caller.desktop_client.is_some()
        && state
            .paths
            .state_dir
            .join("test_ask_lock_probe.flag")
            .exists()
    {
        let _ = std::fs::write(
            state.paths.state_dir.join("test_ask_lock_waiting.marker"),
            op_id,
        );
    }
    let target_guard = Some(target_lock.lock().unwrap_or_else(|e| e.into_inner()));

    // F7: Fast-fail immediately after acquiring target lock if the desktop pairing was revoked,
    // rotated, or disconnected while queued on `target_lock` (authoritative atomic check also runs
    // inside Transaction A admission below).
    let desktop_check = caller
        .desktop_client
        .as_ref()
        .map(|d| DesktopAdmissionCheck {
            client_id: &d.client_id,
            expected_credential_hash: &d.credential_hash,
            expected_paired_at: d.paired_at,
            connection_id: &caller.connection_id,
        });
    if let Some(ref chk) = desktop_check {
        let store = state.store();
        let valid_client = match store.get_management_client(chk.client_id) {
            Ok(Some(rec)) => {
                rec.revoked_at.is_none()
                    && rec.paired_at == chk.expected_paired_at
                    && constant_time_eq(&rec.credential_hash, chk.expected_credential_hash)
            }
            _ => false,
        };
        let valid_conn = match store.get_management_connection(chk.connection_id) {
            Ok(Some(c)) => c.client_id == chk.client_id && c.disconnected_at.is_none(),
            _ => false,
        };
        if !valid_client || !valid_conn {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::CredentialRevoked,
                    format!(
                        "desktop client {} was revoked or re-paired before ask admission; ask was not delivered.",
                        chk.client_id
                    ),
                )
                .with_stage("auth"),
            ));
        }
    }

    // Re-verify inside target lock that a concurrent `close_agent` / exit did not end this
    // target instance while we waited on `target_lock` (prevents enqueueing onto ended instances
    // even if the host is momentarily unreachable, #38 AC4).
    {
        let store = state.store();
        let still_live = store
            .get_instance(&target_inst.instance_id)
            .map_err(|e| RpcError::application(&e))?
            .is_some_and(|rec| rec.ended_at.is_none());
        if !still_live {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "{} is no longer live; the message was not delivered.",
                        target_disc.entry.address
                    ),
                )
                .with_stage("delivery")
                .with_host(host_kind.as_str())
                .with_target(&target_disc.entry.address),
            ));
        }
    }

    let target_addr = HostAddress {
        session: target_disc.session.clone(),
        pane_id: target_disc.host_agent.pane_id.clone(),
    };
    let mut unreachable_err: Option<PatmatError> = None;
    let fresh_target = match match dsh::inspect_if_dsh(state, &target_addr) {
        Some(res) => res,
        None => adapter.inspect(&target_addr, now_utc_ms()),
    } {
        Ok(t) => t,
        Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "{} is no longer live; the message was not delivered.",
                        target_disc.entry.address
                    ),
                )
                .with_stage("delivery")
                .with_host(host_kind.as_str())
                .with_target(&target_disc.entry.address),
            ));
        }
        Err(e) if matches!(e.code, ErrorCode::HostUnavailable | ErrorCode::ReadFailed) => {
            unreachable_err = Some(e);
            target_disc.host_agent.clone()
        }
        Err(e) => return Err(RpcError::application(&e)),
    };

    if unreachable_err.is_none() {
        if !fresh_target.delivery_eligible {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::CapabilityUnverified,
                    format!(
                        "{} is no longer delivery-eligible; the message was not delivered.",
                        target_disc.entry.address
                    ),
                )
                .with_stage("delivery")
                .with_host(host_kind.as_str())
                .with_target(&target_disc.entry.address),
            ));
        }
        if fresh_target.kind != target_disc.host_agent.kind
            || fresh_target.incarnation.as_ref() != Some(&target_inc)
        {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "target {} was replaced by a new agent instance before delivery; the message was not delivered.",
                        target_disc.entry.address
                    ),
                )
                .with_stage("delivery")
                .with_host(host_kind.as_str())
                .with_target(&target_disc.entry.address)
                .with_next_step("Run list_agents / patmat manage who to confirm the new instance."),
            ));
        }
        if let Some(expected_name) = qualified_expected_name.as_deref() {
            if fresh_target.name.as_deref() != Some(expected_name) {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::StaleInstance,
                        format!(
                            "Pane {} is no longer {expected_name}; the message was not delivered.",
                            fresh_target.pane_id
                        ),
                    )
                    .with_stage("delivery")
                    .with_host(host_kind.as_str())
                    .with_target(&target_disc.entry.address),
                ));
            }
        }
    }

    // 4. Validate rendered envelope size BEFORE Transaction A (rulings Q5, Q19, Q23, #43 AC2).
    let is_send_message = operation == ManagementOperation::SendMessage;
    let id_prefix = derive_message_prefix(None, None, true);
    let probe_id = format_message_id(&id_prefix, [0u8; 16]);
    if is_send_message {
        render_management_send_envelope(
            &probe_id,
            &caller.address,
            &stored_subject,
            subject_source,
            &normalized_body,
        )
        .map_err(|e| RpcError::application(&e))?;
    } else {
        render_management_ask_envelope(
            &probe_id,
            &caller.address,
            &stored_subject,
            subject_source,
            &normalized_body,
        )
        .map_err(|e| RpcError::application(&e))?;
    }

    let target_display = fresh_target
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&fresh_target.pane_id)
        .to_string();
    let target_qualified = format_management_address(
        host_kind,
        &target_disc.session.session_name,
        fresh_target.name.as_deref(),
        &fresh_target.pane_id,
    );

    // 5. Transaction A: durable admission with real pane-less management provenance (Q8, Q23),
    //    atomic v3 `delivery_queue` row (#39 AC1), v4 `task_results_meta` (#43), AND atomic
    //    re-verification of desktop pairing generation & active connection (F7).
    let admit_now = daemon_now_ms(&state.paths);
    let auth_scope = match caller.desktop_client.as_ref() {
        Some(d) => format_management_client_auth_scope(&d.client_id, d.paired_at),
        None => format!("management_cli:{}", caller.principal_id),
    };
    let (message_kind, task_kind, result_mode) = if is_send_message {
        (
            QueueMessageKind::SendMessage,
            TaskKind::ManagementSend,
            ResultMode::AutoResult,
        )
    } else {
        (
            QueueMessageKind::Ask,
            TaskKind::ManagementAsk,
            ResultMode::ExplicitReply,
        )
    };
    let target_cwd = fresh_target.raw.get("cwd").and_then(Value::as_str);
    let target_session_sid = auto_result::extract_transcript_session_id_from_target(
        &fresh_target.kind,
        Some(&target_inc),
        Some(&fresh_target.raw),
    );
    let queue_meta = QueueEnqueueMeta {
        message_kind,
        origin_class: QueueOriginClass::Management,
        from_type: "management",
        from_id: &caller.principal_id,
        auth_scope: &auth_scope,
        auth_connection_id: Some(&caller.connection_id),
        auth_conversation_id: Some(&caller.conversation_id),
        target_host: host_kind,
        target_session_id: &target_disc.session_id,
        target_instance_id: &target_inst.instance_id,
        target_pane_id: &fresh_target.pane_id,
        target_address: &target_qualified,
        target_display: &target_display,
        subject: Some(&stored_subject),
    };
    let task_meta = NewTaskMetaParams {
        task_kind,
        result_mode,
        parent_instance_id: target_parent_id.as_deref(),
        target_cwd,
        target_kind: Some(&fresh_target.kind),
        target_name: Some(&target_display),
        codex_session_id: target_session_sid.as_deref(),
        input_marker: None,
        transcript_path: None,
        transcript_baseline_offset: None,
    };
    let new_ask = NewAskParams {
        operation_id: op_id,
        principal_id: &caller.principal_id,
        canonical_args,
        from_type: "management",
        from_id: &caller.principal_id,
        from_connection_id: Some(&caller.connection_id),
        from_conversation_id: Some(&caller.conversation_id),
        from_address: &caller.address,
        from_session_id: None,
        from_pane_id: None,
        to_instance_id: &target_inst.instance_id,
        to_session_id: &target_disc.session_id,
        to_pane_id: &fresh_target.pane_id,
        to_address: &target_qualified,
        subject: &stored_subject,
        subject_source,
        body: &normalized_body,
        id_prefix: &id_prefix,
        now_ms: admit_now,
    };
    let render_fn = |allocated_id: &str| {
        let r = if is_send_message {
            render_management_send_envelope(
                allocated_id,
                &caller.address,
                &stored_subject,
                subject_source,
                &normalized_body,
            )?
        } else {
            render_management_ask_envelope(
                allocated_id,
                &caller.address,
                &stored_subject,
                subject_source,
                &normalized_body,
            )?
        };
        Ok((r.marker, r.text))
    };
    let admission = {
        let mut store = state.store();
        if targets_subagent {
            store
                .admit_management_subagent_queue_item_full(
                    &new_ask,
                    op_method,
                    desktop_check.as_ref(),
                    &queue_meta,
                    Some(&task_meta),
                    || Ok(random_16()),
                    render_fn,
                )
                .map_err(|e| RpcError::application(&e))?
        } else {
            store
                .admit_management_task_with_queue(
                    &new_ask,
                    op_method,
                    desktop_check.as_ref(),
                    &queue_meta,
                    Some(&task_meta),
                    || Ok(random_16()),
                    render_fn,
                )
                .map_err(|e| RpcError::application(&e))?
        }
    };

    let ask_id = match admission {
        AskAdmission::Admitted { ask_id } => ask_id,
        AskAdmission::Replay {
            state: op_state,
            request_id,
            outcome_json,
        } => {
            if let Some(ref gid) = caller.cli_grant_id {
                if let Some(ref rid) = request_id {
                    state.management.bind_ask_wait_to_grant(gid, rid);
                }
            }
            return replay_manage_ask_outcome(
                state,
                op_id,
                &op_state,
                request_id.as_deref(),
                outcome_json.as_deref(),
                Some(host_kind),
                &target_qualified,
            );
        }
    };

    // Allow CLI `--wait` on the SAME connection to reuse this ask/send authorization once (Q21 L1941).
    if let Some(ref gid) = caller.cli_grant_id {
        state.management.bind_ask_wait_to_grant(gid, &ask_id);
    }

    // 6. Immediate single-target dispatch fast-path (input protection, shared sub-agent turn
    //    serialization without interrupting active parent turns, send claim, or defer).
    let dispatch = if let Some(err) = unreachable_err {
        drop(target_guard);
        defer_unreachable_after_enqueue(
            state,
            &target_inst.instance_id,
            &ask_id,
            &err,
            &target_display,
            &fresh_target.kind,
        )
    } else {
        try_dispatch_item_now(
            state,
            &target_inst.instance_id,
            &ask_id,
            fresh_target.clone(),
            target_guard,
            Vec::new(),
        )
    };

    let to_brief = format!(
        "{target_qualified} ({}, {})",
        fresh_target.kind, fresh_target.status
    );

    match dispatch {
        DispatchOutcome::Delivered {
            execution,
            opened_turn,
            ..
        } => {
            let (turn, turn_state) = match opened_turn {
                Some(mt) => {
                    let st = if execution == ExecutionState::TurnEnded {
                        ManagedTurnState::AwaitingReply
                    } else {
                        mt.state
                    };
                    (Some(mt.turn), Some(st))
                }
                None => (None, None),
            };
            let record = RequestRecord {
                id: ask_id,
                operation_id: op_id.to_string(),
                from: AskFromInfo {
                    from_type: "management".to_string(),
                    id: caller.principal_id,
                    connection_id: Some(caller.connection_id),
                    conversation_id: Some(caller.conversation_id),
                    address: caller.address,
                    pane_id: None,
                    session_id: None,
                },
                to: AskToInfo {
                    instance_id: target_inst.instance_id,
                    host: host_kind,
                    session_id: target_disc.session_id.clone(),
                    pane_id: fresh_target.pane_id,
                    address: target_qualified,
                },
                subject: stored_subject,
                subject_source,
                created_at: admit_now,
                delivery: DeliveryState::Delivered.as_str().to_string(),
                execution: execution.as_str().to_string(),
                answer: AnswerState::Pending.as_str().to_string(),
                acceptance: AcceptanceState::Unverified.as_str().to_string(),
                reply: None,
                notification: None,
                timed_out: false,
                turn,
                turn_state,
                terminal_outcome: None,
                result_status: None,
                queue_state: Some(QueueItemState::Delivered.as_str().to_string()),
                defer_reason: None,
                last_attempt_at: None,
                target_paused_reason: None,
                replaced_by: None,
                cancel_reason: None,
                task_kind: Some(task_kind.as_str().to_string()),
                result_mode: Some(result_mode.as_str().to_string()),
                result_source: Some(ResultSource::None.as_str().to_string()),
                result_availability: Some(ResultAvailability::Pending.as_str().to_string()),
                auto_result: None,
                discrepancy: None,
                parent_instance_id: target_parent_id,
                elapsed_ms: Some(now_utc_ms().saturating_sub(admit_now).max(0)),
                completed_at: None,
                notification_suppressed: None,
                delivery_resolution: None,
                batch: None,
                retry_of_id: None,
            };
            let res = AskResult {
                record,
                to_brief,
                warnings: Vec::new(),
                replaced_id: None,
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        DispatchOutcome::AutoConfirmed {
            warnings: auto_warnings,
            ..
        } => {
            let store = state.store();
            let persisted = store.get_ask_record(&ask_id).ok().flatten();
            let record = match persisted {
                Some(p) => persisted_to_request_record(&p),
                None => {
                    return Err(RpcError::new(
                        rpc_code::INTERNAL_ERROR,
                        format!("missing persisted ask record for auto-confirmed {ask_id}"),
                    ));
                }
            };
            let res = AskResult {
                record,
                to_brief,
                warnings: auto_warnings,
                replaced_id: None,
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        DispatchOutcome::Queued {
            defer_reason,
            last_attempt_at,
            target_paused_reason,
            ..
        } => {
            let record = RequestRecord {
                id: ask_id,
                operation_id: op_id.to_string(),
                from: AskFromInfo {
                    from_type: "management".to_string(),
                    id: caller.principal_id,
                    connection_id: Some(caller.connection_id),
                    conversation_id: Some(caller.conversation_id),
                    address: caller.address,
                    pane_id: None,
                    session_id: None,
                },
                to: AskToInfo {
                    instance_id: target_inst.instance_id,
                    host: host_kind,
                    session_id: target_disc.session_id.clone(),
                    pane_id: fresh_target.pane_id,
                    address: target_qualified,
                },
                subject: stored_subject,
                subject_source,
                created_at: admit_now,
                delivery: DeliveryState::Queued.as_str().to_string(),
                execution: ExecutionState::Unknown.as_str().to_string(),
                answer: AnswerState::Pending.as_str().to_string(),
                acceptance: AcceptanceState::Unverified.as_str().to_string(),
                reply: None,
                notification: None,
                timed_out: false,
                turn: None,
                turn_state: None,
                terminal_outcome: None,
                result_status: None,
                queue_state: Some(QueueItemState::Queued.as_str().to_string()),
                defer_reason: defer_reason.map(|r| r.as_str().to_string()),
                last_attempt_at,
                target_paused_reason,
                replaced_by: None,
                cancel_reason: None,
                task_kind: Some(task_kind.as_str().to_string()),
                result_mode: Some(result_mode.as_str().to_string()),
                result_source: Some(ResultSource::None.as_str().to_string()),
                result_availability: Some(ResultAvailability::Pending.as_str().to_string()),
                auto_result: None,
                discrepancy: None,
                parent_instance_id: target_parent_id,
                elapsed_ms: Some(now_utc_ms().saturating_sub(admit_now).max(0)),
                completed_at: None,
                notification_suppressed: None,
                delivery_resolution: None,
                batch: None,
                retry_of_id: None,
            };
            let res = AskResult {
                record,
                to_brief,
                warnings: Vec::new(),
                replaced_id: None,
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
        DispatchOutcome::Failed(err)
        | DispatchOutcome::Unknown(err)
        | DispatchOutcome::StoreFailure(err) => Err(RpcError::application(&err)),
    }
}

// ---------------------------------------------------------------------------
// Cross-entry task history (`list_tasks`, Phase 3 #43 AC5)
// ---------------------------------------------------------------------------

pub fn handle_list_tasks(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: ListTasksParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid list_tasks parameters: {e}"),
        )
    })?;

    if let Some(limit) = parsed.args.limit {
        if limit == 0 {
            return Err(RpcError::application(
                &PatmatError::new(ErrorCode::InvalidArgument, "limit must be >= 1")
                    .with_stage("input"),
            ));
        }
    }
    if let (Some(since), Some(until)) = (parsed.args.since_ms, parsed.args.until_ms) {
        if since > until {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "since_ms cannot be greater than until_ms",
                )
                .with_stage("input"),
            ));
        }
    }

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let _caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::ListTasks,
            canonical_args: &canonical_args,
            expected_target_summary: None,
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    // Refresh any open Codex auto-results on demand so returned summaries are up to date
    // (strictly non-fatal and NEVER suppresses any notifications!).
    auto_result::observe_open_auto_results_sweep(state);

    // Best-effort discovery snapshot solely to report `unavailable_sessions`; partial host/session
    // failures MUST NEVER fail `list_tasks` or hide SQLite task history (#43 AC5).
    let now = daemon_now_ms(&state.paths);
    let snapshot = discover_all_workspace_agents(state, now);
    let mut warnings = Vec::new();
    if !snapshot.unavailable_sessions.is_empty() {
        warnings.push(format!(
            "{} workspace session(s) were unreachable during live status refresh; showing durable task history for all recorded sessions.",
            snapshot.unavailable_sessions.len()
        ));
    }

    let limit = parsed.args.limit.unwrap_or(50).clamp(1, 500);
    let filter = TaskHistoryFilter {
        project: parsed
            .args
            .project
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
        agent: parsed
            .args
            .agent
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
        status: parsed
            .args
            .status
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
        kind: parsed.args.kind.as_deref().filter(|s| !s.trim().is_empty()),
        since_ms: parsed.args.since_ms,
        until_ms: parsed.args.until_ms,
        limit,
    };

    let (rows, total_matched) = {
        let store = state.store();
        store
            .list_task_history(&filter, now)
            .map_err(|e| RpcError::application(&e))?
    };

    let tasks = rows
        .into_iter()
        .map(|row| TaskSummary {
            id: row.id,
            operation_id: row.operation_id,
            task_kind: row.task_kind,
            result_mode: row.result_mode,
            origin_type: row.origin_type,
            origin_id: row.origin_id,
            origin_address: row.origin_address,
            parent_instance_id: row.parent_instance_id,
            target_instance_id: row.target_instance_id,
            target_host: row.target_host,
            target_session_id: row.target_session_id,
            target_pane_id: row.target_pane_id,
            target_address: row.target_address,
            target_kind: row.target_kind,
            project: row.project,
            subject: row.subject,
            status: row.status,
            delivery: row.delivery,
            execution: row.execution,
            answer: row.answer,
            acceptance: row.acceptance,
            turn: row.turn,
            turn_state: row.turn_state,
            terminal_outcome: row.terminal_outcome,
            result_source: row.result_source,
            result_availability: row.result_availability,
            discrepancy_detected: row.discrepancy_detected,
            created_at: row.created_at,
            updated_at: row.updated_at,
            completed_at: row.completed_at,
            elapsed_ms: row.elapsed_ms,
        })
        .collect();

    let result = ListTasksResult {
        tasks,
        total_matched,
        unavailable_sessions: snapshot.unavailable_sessions,
        warnings,
    };
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn replay_manage_ask_outcome(
    state: &DaemonState,
    op_id: &str,
    op_state: &str,
    request_id: Option<&str>,
    outcome_json: Option<&str>,
    host_kind: Option<HostKind>,
    target: &str,
) -> Result<Value, RpcError> {
    if op_state == "completed" {
        if let Some(json) = outcome_json {
            if let Ok(res) = serde_json::from_str::<AskResult>(json) {
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }
        }
    }
    if op_state == "failed" || op_state == "unknown" {
        if let Some(json) = outcome_json {
            if let Ok(err) = serde_json::from_str::<PatmatError>(json) {
                return Err(RpcError::application(&err));
            }
        }
    }
    if op_state == "pending" {
        if let Some(rid) = request_id {
            let store = state.store();
            if let Ok(Some(persisted)) = store.get_ask_record(rid) {
                if persisted.delivery == "queued" {
                    let record = persisted_to_request_record(&persisted);
                    let to_brief = format!("{} (queued)", persisted.to_address);
                    let res = AskResult {
                        record,
                        to_brief,
                        warnings: Vec::new(),
                        replaced_id: None,
                    };
                    return serde_json::to_value(res)
                        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
                }
            }
        }
    }
    let mut err = PatmatError::new(
        ErrorCode::OperationUnknown,
        format!("ask operation {op_id} is in {op_state} state; delivery outcome is unknown"),
    )
    .with_stage("delivery")
    .with_target(target)
    .with_operation_id(op_id)
    .with_delivery(DeliveryState::Unknown)
    .with_next_step("Check the original target and request ID before deciding whether to resend.");
    if let Some(h) = host_kind {
        err = err.with_host(h.as_str());
    }
    if let Some(rid) = request_id {
        err = err.with_request_id(rid);
    }
    Err(RpcError::application(&err))
}

// ---------------------------------------------------------------------------
// Management `cancel_task` (Phase 3 Issue #40: Full scope + explicit management CLI)
// ---------------------------------------------------------------------------

pub fn handle_manage_cancel_task(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let parsed: ManageCancelTaskParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid management cancel_task parameters: {e}"),
        )
    })?;
    if !is_id(IdKind::Operation, &parsed.operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {}", parsed.operation_id),
            )
            .with_stage("admission"),
        ));
    }

    let lookup_id = parsed.args.id.as_deref().filter(|s| !s.is_empty());
    let lookup_op = parsed
        .args
        .operation_id
        .as_deref()
        .filter(|s| !s.is_empty());
    let selector = match (lookup_id, lookup_op) {
        (Some(id), None) => {
            validate_opaque_id(id).map_err(|e| RpcError::application(&e))?;
            CancelSelector::MessageId(id)
        }
        (None, Some(op_id)) => {
            if !is_id(IdKind::Operation, op_id) {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("invalid operation_id: {op_id}"),
                    )
                    .with_stage("input"),
                ));
            }
            CancelSelector::OperationId(op_id)
        }
        (Some(_), Some(_)) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "cancel_task accepts either id or operation_id, not both",
                )
                .with_stage("input"),
            ));
        }
        (None, None) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "cancel_task requires either id or operation_id",
                )
                .with_stage("input"),
            ));
        }
    };

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = lookup_id
        .or(lookup_op)
        .and_then(|s| sanitize_single_line(s).ok())
        .filter(|s| !s.is_empty());
    let caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::CancelTask,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    let desktop_check = caller
        .desktop_client
        .as_ref()
        .map(|d| DesktopAdmissionCheck {
            client_id: &d.client_id,
            expected_credential_hash: &d.credential_hash,
            expected_paired_at: d.paired_at,
            connection_id: &caller.connection_id,
        });
    let authority = CancelAuthority::ManagementFull {
        actor_id: &caller.principal_id,
        desktop_check: desktop_check.as_ref(),
    };
    let cancel_now = now_utc_ms();
    #[cfg(feature = "test-support")]
    let inject_fault = crate::daemon::queue::take_test_queue_commit_fault(&state.paths, "cancel");
    let cancelled = {
        let mut store = state.store();
        #[cfg(feature = "test-support")]
        {
            if inject_fault {
                store.cancel_queue_item_with_commit_fault(selector, authority, cancel_now)
            } else {
                store.cancel_queue_item(selector, authority, cancel_now)
            }
        }
        #[cfg(not(feature = "test-support"))]
        {
            store.cancel_queue_item(selector, authority, cancel_now)
        }
    }
    .map_err(|e| RpcError::application(&e))?;

    state.waiters.notify_ask(&cancelled.message_id);
    state.queue.nudge_target(&cancelled.target_instance_id);

    let res = CancelTaskResult {
        id: cancelled.message_id,
        operation_id: cancelled.operation_id,
        message_kind: cancelled.message_kind.as_str().to_string(),
        origin_class: cancelled.origin_class.as_str().to_string(),
        from_type: cancelled.from_type,
        from_id: cancelled.from_id,
        target_host: cancelled.target_host,
        target_session_id: cancelled.target_session_id,
        target_instance_id: cancelled.target_instance_id,
        target_address: cancelled.target_address,
        subject: cancelled.subject,
        delivery: DeliveryState::Failed.as_str().to_string(),
        queue_state: QueueItemState::Cancelled.as_str().to_string(),
        claim_state: SendClaimState::ConfirmedNotSent.as_str().to_string(),
        cancelled_at: cancelled.cancelled_at,
        cancelled_by: cancelled.cancelled_by,
        reason: cancelled.reason,
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

// ---------------------------------------------------------------------------
// Management `resolve_delivery` (Phase 3 Issue #42: Full scope + explicit management CLI)
// ---------------------------------------------------------------------------

pub fn handle_resolve_delivery(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    if !matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotAuthorized,
                "ordinary agents cannot resolve or unpause delivery_unknown items; use a direct full management entry (patmat manage resolve-delivery or upgraded desktop MCP resolve_delivery).",
            )
            .with_stage("auth"),
        ));
    }

    let parsed: ManageResolveDeliveryParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid resolve_delivery parameters: {e}"),
        )
    })?;
    if !is_id(IdKind::Operation, &parsed.operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {}", parsed.operation_id),
            )
            .with_stage("admission"),
        ));
    }

    let lookup_id = parsed.args.id.as_deref().filter(|s| !s.is_empty());
    let lookup_op = parsed
        .args
        .operation_id
        .as_deref()
        .filter(|s| !s.is_empty());
    let selector = match (lookup_id, lookup_op) {
        (Some(id), None) => {
            validate_opaque_id(id).map_err(|e| RpcError::application(&e))?;
            CancelSelector::MessageId(id)
        }
        (None, Some(op_id)) => {
            if !is_id(IdKind::Operation, op_id) {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("invalid operation_id: {op_id}"),
                    )
                    .with_stage("input"),
                ));
            }
            CancelSelector::OperationId(op_id)
        }
        (Some(_), Some(_)) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "resolve_delivery accepts either id or operation_id, not both",
                )
                .with_stage("input"),
            ));
        }
        (None, None) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "resolve_delivery requires either id or operation_id",
                )
                .with_stage("input"),
            ));
        }
    };

    let clean_note = match parsed.args.note.as_deref() {
        Some(raw) => {
            let cleaned = sanitize_single_line(raw)
                .map_err(|e| RpcError::application(&e.with_stage("input")))?;
            if cleaned.len() > 256 {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "resolve_delivery note exceeds 256 bytes",
                    )
                    .with_stage("input"),
                ));
            }
            if cleaned.is_empty() {
                None
            } else {
                Some(cleaned)
            }
        }
        None => None,
    };

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = lookup_id
        .or(lookup_op)
        .and_then(|s| sanitize_single_line(s).ok())
        .filter(|s| !s.is_empty())
        .map(|s| format!("{s} ({})", parsed.args.action.as_str()));

    // Centralized authorization: direct IPC only, Full scope only (rejects LegacyBasic),
    // enforces ambiguous-origin local confirmation for sensitive Phase 3 ops, verifies CLI grant/session.
    let caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::ResolveDelivery,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    let desktop_check = caller
        .desktop_client
        .as_ref()
        .map(|d| DesktopAdmissionCheck {
            client_id: &d.client_id,
            expected_credential_hash: &d.credential_hash,
            expected_paired_at: d.paired_at,
            connection_id: &caller.connection_id,
        });

    // Load candidate queue item (read-only) to acquire its per-target lock and run live
    // automatic verification BEFORE touching SQLite write transactions.
    let pre_item = {
        let store = state.store();
        match selector {
            CancelSelector::MessageId(id) => store.get_queue_item(id),
            CancelSelector::OperationId(op_id) => store.get_queue_item_by_operation_id(op_id),
        }
        .map_err(|e| RpcError::application(&e))?
    };

    let target_lock = pre_item
        .as_ref()
        .map(|it| state.instance_locks.lock_for(&it.target_instance_id));
    #[cfg_attr(not(feature = "test-support"), allow(unused_mut))]
    let mut target_guard = target_lock
        .as_ref()
        .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));

    // Run live automatic verification first (ZERO SQLite lock held across host I/O!).
    let auto_report = match pre_item.as_ref() {
        Some(it) if it.state == QueueItemState::DeliveryUnknown => {
            maybe_upgrade_herdr_codex_spawn_instance_for_unknown_item(state, it);
            crate::daemon::queue::verify_unknown_item_live(state, it)
        }
        _ => AutoVerificationReport {
            verdict: AutoVerificationVerdict::Pending,
            basis: "not_checked".into(),
            original_instance_verified: false,
            input_marker_matched: false,
            input_submitted: false,
            marker_only_in_draft: false,
            turn_or_seq_advanced: false,
            codex_session_matched: false,
            codex_turn_id: None,
            reply_committed: false,
            auto_result_committed: false,
            observed_status: None,
            seq_before: None,
            seq_after: None,
            turn_before: None,
            turn_after: None,
        },
    };

    // Deterministic test-only pause hook between live automatic verification and SQLite commit
    // so concurrency & late-evidence race integration tests can release `target_guard` cleanly
    // and let a concurrent `reply` or second `resolve_delivery` race into SQLite `BEGIN IMMEDIATE`.
    #[cfg(feature = "test-support")]
    if state.paths.test_mode {
        let pause_flag = state.paths.state_dir.join("test_pause_resolve.flag");
        if pause_flag.exists() {
            let _ = std::fs::remove_file(&pause_flag);
            drop(target_guard.take());
            let _ = std::fs::write(
                state.paths.state_dir.join("test_paused_resolve.marker"),
                pre_item
                    .as_ref()
                    .map(|it| it.message_id.as_str())
                    .unwrap_or("unknown"),
            );
            let release_flag = state.paths.state_dir.join("test_pause_resolve.release");
            let wait_deadline = Instant::now() + Duration::from_secs(5);
            while !release_flag.exists() && Instant::now() < wait_deadline && !state.is_stopping() {
                std::thread::sleep(Duration::from_millis(15));
            }
            target_guard = target_lock
                .as_ref()
                .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
        }
    }

    let resolve_now = now_utc_ms();
    let redispatch_auth_scope = caller.management_auth_scope();
    let redispatch_authority = RedispatchAuthority {
        auth_scope: &redispatch_auth_scope,
        connection_id: (!caller.connection_id.is_empty()).then_some(caller.connection_id.as_str()),
        conversation_id: (!caller.conversation_id.is_empty())
            .then_some(caller.conversation_id.as_str()),
    };
    let resolve_params = ResolveDeliveryParams {
        operation_id: &parsed.operation_id,
        principal_id: &caller.principal_id,
        canonical_args: &canonical_args,
        selector,
        action: parsed.args.action,
        confirm_not_received: parsed.args.confirm_not_received,
        user_confirmed: parsed.args.user_confirmed,
        note: clean_note.as_deref(),
        auto_report: &auto_report,
        desktop_check: desktop_check.as_ref(),
        redispatch_authority,
        now_ms: resolve_now,
    };

    #[cfg(feature = "test-support")]
    let inject_fault =
        crate::daemon::queue::take_test_queue_commit_fault(&state.paths, "resolve_delivery");

    let outcome_res = {
        let mut store = state.store();
        #[cfg(feature = "test-support")]
        let res = if inject_fault {
            store.resolve_delivery_human_commit_fault(&resolve_params, || Ok(random_16()))
        } else {
            store.resolve_delivery_human(&resolve_params, || Ok(random_16()))
        };
        #[cfg(not(feature = "test-support"))]
        let res = store.resolve_delivery_human(&resolve_params, || Ok(random_16()));
        res
    };
    let outcome = match outcome_res {
        Ok(o) => o,
        Err(err) => {
            drop(target_guard);
            if err.code == ErrorCode::OperationConflict {
                if let Some(ref it) = pre_item {
                    // Late evidence / live auto-verification may have reconciled & unpaused the target
                    // inside `resolve_delivery_human` before refusing `redispatch`/`abandon`.
                    state.waiters.notify_ask(&it.message_id);
                    state.queue.nudge_target(&it.target_instance_id);
                }
            }
            return Err(RpcError::application(&err));
        }
    };

    drop(target_guard);

    match outcome {
        HumanResolveOutcome::Replay {
            state: op_state,
            request_id,
            outcome_json,
        } => {
            if let Some(raw) = outcome_json.as_deref() {
                if let Ok(cached) = serde_json::from_str::<ResolveDeliveryResult>(raw) {
                    return serde_json::to_value(cached)
                        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
                }
            }
            Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!(
                        "resolve_delivery operation {} ({}) is in state {op_state}",
                        parsed.operation_id,
                        request_id.as_deref().unwrap_or("unknown")
                    ),
                )
                .with_stage("state")
                .with_operation_id(&parsed.operation_id),
            ))
        }
        HumanResolveOutcome::Resolved {
            item,
            resolution,
            target_unpaused,
            remaining_paused_item_id,
            redispatched_item,
            auto_reconciled_late_evidence,
        } => {
            state.waiters.notify_ask(&item.message_id);
            if let Some(ref retry_item) = redispatched_item {
                state.waiters.notify_ask(&retry_item.message_id);
            }
            if target_unpaused || redispatched_item.is_some() {
                state.queue.nudge_target(&item.target_instance_id);
            }

            let (delivery_state, execution, acceptance, orig_evidence_val) = {
                let store = state.store();
                let (d_state, _d_hc, d_ev) = store
                    .get_delivery_evidence(&item.message_id)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| {
                        (
                            DeliveryState::Unknown.as_str().to_string(),
                            resolution.original_host_code.clone(),
                            resolution.original_evidence_json.clone(),
                        )
                    });
                let ask_opt = store.get_ask_record(&item.message_id).ok().flatten();
                let exec = ask_opt
                    .as_ref()
                    .map(|a| a.execution.clone())
                    .unwrap_or_else(|| ExecutionState::Unknown.as_str().to_string());
                let acc = ask_opt
                    .as_ref()
                    .map(|a| a.acceptance.clone())
                    .unwrap_or_else(|| AcceptanceState::Unverified.as_str().to_string());
                let ev_val = d_ev
                    .as_deref()
                    .or(resolution.original_evidence_json.as_deref())
                    .and_then(|s| serde_json::from_str::<Value>(s).ok());
                (d_state, exec, acc, ev_val)
            };

            let batch = match (&item.batch_id, item.batch_size, item.batch_index) {
                (Some(bid), Some(bs), Some(bi)) if bs >= 2 => Some(DeliveryBatchInfo {
                    batch_id: bid.clone(),
                    batch_marker: item.batch_marker.clone(),
                    batch_size: bs,
                    batch_index: bi,
                }),
                _ => None,
            };

            let mut warnings = Vec::new();
            if auto_reconciled_late_evidence {
                warnings.push(
                    "Automatic verification / late evidence already confirmed receipt on the original target; recorded as auto_confirmed_received without fabricating a host receipt."
                        .to_string(),
                );
            } else if parsed.args.action == ResolveDeliveryAction::ConfirmReceived {
                warnings.push(
                    "Human confirmation is recorded separately from host delivery evidence (delivery stays unknown, host_receipt_recorded=false, acceptance stays unverified)."
                        .to_string(),
                );
            }

            let res = ResolveDeliveryResult {
                id: item.message_id.clone(),
                operation_id: item.operation_id.clone(),
                message_kind: item.message_kind.as_str().to_string(),
                origin_class: item.origin_class.as_str().to_string(),
                target_host: item.target_host,
                target_session_id: item.target_session_id.clone(),
                target_instance_id: item.target_instance_id.clone(),
                target_address: item.target_address.clone(),
                delivery: delivery_state,
                host_receipt_recorded: false,
                execution,
                acceptance,
                queue_state: item.state.as_str().to_string(),
                original_host_code: resolution.original_host_code.clone(),
                original_evidence: orig_evidence_val,
                resolution: crate::daemon::handlers::reply::resolution_record_to_info(&resolution),
                target_unpaused,
                remaining_paused_item_id,
                batch,
                warnings,
            };

            if let Ok(res_json) = serde_json::to_string(&res) {
                let mut store = state.store();
                let _ = store.finish_operation(
                    &parsed.operation_id,
                    "completed",
                    Some(&item.message_id),
                    Some(&res_json),
                    now_utc_ms(),
                );
            }

            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
    }
}

// ---------------------------------------------------------------------------
// Management `get_result` (cross-session lookup + bounded wait + live revocation)
// ---------------------------------------------------------------------------

pub fn handle_manage_get_result(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    peer_fd: RawIpcHandle,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: ManageGetResultParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid management get_result parameters: {e}"),
        )
    })?;

    let args = &parsed.args;
    if args.wait_seconds > MAX_WAIT_SECONDS {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "wait_seconds {} exceeds maximum allowed value of {MAX_WAIT_SECONDS}",
                    args.wait_seconds
                ),
            )
            .with_stage("input"),
        ));
    }

    if args.child.is_some() || args.turn.is_some() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "management get_result does not support --child/--turn; query by ask id or operation_id",
            )
            .with_stage("input"),
        ));
    }

    let lookup_id = args.id.as_deref().filter(|s| !s.is_empty());
    let lookup_op = args.operation_id.as_deref().filter(|s| !s.is_empty());
    match (lookup_id, lookup_op) {
        (Some(id), None) => {
            validate_opaque_id(id).map_err(|e| RpcError::application(&e))?;
        }
        (None, Some(op_id)) => {
            if !is_id(IdKind::Operation, op_id) {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("invalid operation_id: {op_id}"),
                    )
                    .with_stage("input"),
                ));
            }
        }
        (Some(_), Some(_)) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "get_result accepts either id or operation_id, not both",
                )
                .with_stage("input"),
            ));
        }
        (None, None) => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "get_result requires either id or operation_id",
                )
                .with_stage("input"),
            ));
        }
    }

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = lookup_id
        .or(lookup_op)
        .and_then(|s| sanitize_single_line(s).ok())
        .filter(|s| !s.is_empty());
    let caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::GetResult,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: lookup_id,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    let is_full_scope = caller.management_scope.allows(ManagementScope::Full);

    // P1 / FIX-01: Unified resource-level authorization for `legacy_basic` pairings.
    // `legacy_basic` may ONLY read its own ordinary Main-Agent `management_ask` records (NEVER
    // peer asks, parent/child tasks, other management clients' tasks, Phase 3 `send_message`,
    // sub-agent tasks, queued `tell`, or `start_agent` operation details).
    let authorize_manage_result_record = |store: &patmat_store::Store,
                                          rec: &PersistedAskRecord|
     -> Result<(), RpcError> {
        if is_full_scope {
            return Ok(());
        }
        let deny = || {
            RpcError::application(
                    &PatmatError::new(
                        ErrorCode::NotAuthorized,
                        format!(
                            "legacy pairing is not authorized to read work item {}; upgrade pairing permissions to full management scope.",
                            rec.id
                        ),
                    )
                    .with_stage("auth")
                    .with_request_id(&rec.id),
                )
        };
        if rec.from_type != "management" || rec.from_id != caller.principal_id {
            return Err(deny());
        }
        if rec.turn.is_some() {
            return Err(deny());
        }
        if store
            .get_spawn_relation_any(&rec.to_instance_id)
            .map_err(|e| RpcError::application(&e))?
            .is_some()
            || store
                .has_unreleased_subagent_reservation_for_instance(&rec.to_instance_id)
                .map_err(|e| RpcError::application(&e))?
        {
            return Err(deny());
        }
        if let Some(ref meta) = rec.task_meta {
            if meta.task_kind != patmat_core::results::TaskKind::ManagementAsk {
                return Err(deny());
            }
        } else {
            // Historical pre-v4 ask without `task_results_meta`: prove via `operations` that
            // it was an ordinary legacy `ask` created by this exact principal.
            let op = store
                .get_operation(&rec.operation_id)
                .map_err(|e| RpcError::application(&e))?
                .ok_or_else(deny)?;
            if op.principal_id != caller.principal_id || op.method != "ask" {
                return Err(deny());
            }
        }
        Ok(())
    };

    // 1. Initial lookup (Q16 L1501-1505 + #43 AC5 + P1/FIX-01): authorized `Full` management
    //    principals may read by exact ID or `operation_id` across sessions without rewriting
    //    original principal/conversation; `LegacyBasic` pairings are strictly scoped on BOTH
    //    `id` and `operation_id` to their own legacy Main-Agent `management_ask` records.
    enum InitialManageLookup {
        Ask(PersistedAskRecord),
        PendingStartOp,
        DirectResult(GetResultResult),
    }

    let resolve_initial_manage_ask =
        |store: &patmat_store::Store| -> Result<InitialManageLookup, RpcError> {
            match (lookup_id, lookup_op) {
                (Some(id), None) => match store
                    .get_ask_record(id)
                    .map_err(|e| RpcError::application(&e))?
                {
                    Some(rec) => {
                        authorize_manage_result_record(store, &rec)?;
                        Ok(InitialManageLookup::Ask(rec))
                    }
                    None => {
                        if let Some(item) = store
                            .get_queue_item(id)
                            .map_err(|e| RpcError::application(&e))?
                        {
                            if item.message_kind == QueueMessageKind::Tell
                                && item.state != QueueItemState::Delivered
                            {
                                if !is_full_scope {
                                    return Err(RpcError::application(
                                        &PatmatError::new(
                                            ErrorCode::NotAuthorized,
                                            format!(
                                                "legacy pairing is not authorized to query queued tell {id}; upgrade pairing permissions to full management scope."
                                            ),
                                        )
                                        .with_stage("auth")
                                        .with_request_id(id),
                                    ));
                                }
                                return Ok(InitialManageLookup::DirectResult(
                                    build_queue_tell_result(store, &item),
                                ));
                            }
                        }
                        Err(RpcError::application(&classify_missing_manage_id(
                            store, id,
                        )))
                    }
                },
                (None, Some(op_id)) => {
                    let op_opt = store
                        .get_operation(op_id)
                        .map_err(|e| RpcError::application(&e))?;
                    if !is_full_scope {
                        let Some(ref op) = op_opt else {
                            return Err(RpcError::application(
                                &PatmatError::new(
                                    ErrorCode::OperationUnknown,
                                    format!("no durable ask record found for operation {op_id}."),
                                )
                                .with_stage("request")
                                .with_operation_id(op_id)
                                .with_delivery(DeliveryCertainty::Unknown),
                            ));
                        };
                        if op.principal_id != caller.principal_id || op.method != "ask" {
                            return Err(RpcError::application(
                                &PatmatError::new(
                                    ErrorCode::NotAuthorized,
                                    format!("caller is not authorized to query operation {op_id}."),
                                )
                                .with_stage("auth")
                                .with_operation_id(op_id),
                            ));
                        }
                    }

                    match store
                        .get_ask_by_operation(op_id)
                        .map_err(|e| RpcError::application(&e))?
                    {
                        Some(rec) => {
                            authorize_manage_result_record(store, &rec)?;
                            Ok(InitialManageLookup::Ask(rec))
                        }
                        None => {
                            let Some(op) = op_opt else {
                                return Err(RpcError::application(
                                    &PatmatError::new(
                                        ErrorCode::OperationUnknown,
                                        format!(
                                            "no durable ask record found for operation {op_id}."
                                        ),
                                    )
                                    .with_stage("request")
                                    .with_operation_id(op_id)
                                    .with_delivery(DeliveryCertainty::Unknown),
                                ));
                            };
                            if matches!(
                                op.method.as_str(),
                                "ask" | "send_message" | "spawn" | "start_agent"
                            ) {
                                if let Some(rid) = op.request_id.as_deref() {
                                    if let Some(rec) = store
                                        .get_ask_record(rid)
                                        .map_err(|e| RpcError::application(&e))?
                                    {
                                        authorize_manage_result_record(store, &rec)?;
                                        return Ok(InitialManageLookup::Ask(rec));
                                    } else if store.has_expired_tombstone(rid).unwrap_or(false) {
                                        return Err(RpcError::application(
                                            &PatmatError::new(
                                                ErrorCode::RequestExpired,
                                                format!(
                                                    "ask {rid} (operation {op_id}) has expired."
                                                ),
                                            )
                                            .with_stage("request")
                                            .with_request_id(rid)
                                            .with_operation_id(op_id),
                                        ));
                                    }
                                }
                                if op.method == "start_agent" {
                                    if op.state == "pending" && args.wait_seconds > 0 {
                                        return Ok(InitialManageLookup::PendingStartOp);
                                    }
                                    if op.state == "failed" {
                                        if let Some(raw) = op.outcome_json.as_deref() {
                                            if let Ok(err) =
                                                serde_json::from_str::<PatmatError>(raw)
                                            {
                                                return Err(RpcError::application(&err));
                                            }
                                        }
                                    }
                                    if op.state == "completed" {
                                        if let Some(raw) = op.outcome_json.as_deref() {
                                            if let Ok(st) = serde_json::from_str::<
                                                patmat_proto::StartAgentResult,
                                            >(
                                                raw
                                            ) {
                                                if let Some(err) = st.initial_prompt_error {
                                                    return Err(RpcError::application(&err));
                                                }
                                                return Err(RpcError::application(
                                                    &PatmatError::new(
                                                        ErrorCode::UnknownId,
                                                        format!(
                                                            "start_agent operation {op_id} launched Main Agent {} ({}, {}) without a first prompt.",
                                                            st.full_name, st.pane_id, st.instance_id
                                                        ),
                                                    )
                                                    .with_stage("request")
                                                    .with_host(st.host.as_str())
                                                    .with_target(&st.address)
                                                    .with_operation_id(op_id)
                                                    .with_next_step(format!(
                                                        "Send a task to {} with `send_message` or `patmat manage send {}`.",
                                                        st.address, st.address
                                                    )),
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            Err(RpcError::application(
                                &PatmatError::new(
                                    ErrorCode::OperationUnknown,
                                    format!(
                                        "operation {op_id} has no durable ask record (method={}, state={}).",
                                        op.method, op.state
                                    ),
                                )
                                .with_stage("request")
                                .with_operation_id(op_id)
                                .with_delivery(DeliveryCertainty::Unknown),
                            ))
                        }
                    }
                }
                _ => unreachable!(),
            }
        };

    let wait_deadline = Instant::now() + Duration::from_secs(args.wait_seconds);
    let initial_lookup = {
        let store = state.store();
        resolve_initial_manage_ask(&store)?
    };
    let mut initial_ask = match initial_lookup {
        InitialManageLookup::Ask(rec) => rec,
        InitialManageLookup::DirectResult(res) => return serialize_manage_result(res),
        InitialManageLookup::PendingStartOp => {
            // `start_agent` operation is still `pending` while launching / admitting first prompt:
            // wait cleanly on `op_id` until it links a `request_id` or concludes.
            let op_id = lookup_op.expect("pending start_agent requires operation_id");
            let _op_slot = state
                .try_acquire_waiter_slot()
                .map_err(|e| RpcError::application(&e))?;
            let op_sub = state.waiters.subscribe(op_id);
            loop {
                if state.is_stopping() {
                    return Err(RpcError::application(
                        &PatmatError::new(
                            ErrorCode::DaemonStopping,
                            format!("patmat daemon is shutting down while waiting for {op_id}."),
                        )
                        .with_stage("daemon")
                        .with_operation_id(op_id),
                    ));
                }
                if let Some(ref desktop) = caller.desktop_client {
                    let valid = {
                        let store = state.store();
                        let client_ok = match store.get_management_client(&desktop.client_id) {
                            Ok(Some(rec)) => {
                                rec.revoked_at.is_none()
                                    && rec.paired_at == desktop.paired_at
                                    && constant_time_eq(
                                        &desktop.credential_hash,
                                        &rec.credential_hash,
                                    )
                            }
                            _ => false,
                        };
                        let conn_ok = match store.get_management_connection(&caller.connection_id) {
                            Ok(Some(c)) => {
                                c.client_id == desktop.client_id && c.disconnected_at.is_none()
                            }
                            _ => false,
                        };
                        client_ok && conn_ok
                    };
                    if !valid {
                        return Err(RpcError::application(
                            &PatmatError::new(
                                ErrorCode::CredentialRevoked,
                                "desktop client or connection was revoked while waiting.",
                            )
                            .with_stage("auth")
                            .with_operation_id(op_id),
                        ));
                    }
                }
                if is_peer_disconnected(peer_fd) {
                    return Err(RpcError::application(
                        &PatmatError::new(
                            ErrorCode::IpcError,
                            "client disconnected while waiting for start_agent operation",
                        )
                        .with_stage("ipc")
                        .with_operation_id(op_id),
                    ));
                }
                let seen_epoch = op_sub.epoch();
                let next_lookup = {
                    let store = state.store();
                    resolve_initial_manage_ask(&store)?
                };
                match next_lookup {
                    InitialManageLookup::Ask(rec) => break rec,
                    InitialManageLookup::DirectResult(res) => return serialize_manage_result(res),
                    InitialManageLookup::PendingStartOp => {}
                }
                let now_inst = Instant::now();
                if now_inst >= wait_deadline {
                    return Err(RpcError::application(
                        &PatmatError::new(
                            ErrorCode::OperationUnknown,
                            format!(
                                "Timed out after {}s waiting for start_agent operation {op_id} to complete.",
                                args.wait_seconds
                            ),
                        )
                        .with_stage("request")
                        .with_operation_id(op_id)
                        .with_delivery(DeliveryCertainty::Unknown),
                    ));
                }
                let slice = wait_deadline
                    .saturating_duration_since(now_inst)
                    .min(WAIT_POLL_SLICE);
                let _ = op_sub.wait_timeout(seen_epoch, slice);
            }
        }
    };

    // 1a. On-demand Codex auto-result observation & open managed turn probe (#43 AC1/AC2).
    if get_result::should_observe_auto_result(&initial_ask) {
        if let Ok(Some(updated)) = auto_result::observe_auto_result_for_ask(state, &initial_ask.id)
        {
            initial_ask = updated;
        }
    }
    if get_result::should_probe_open_managed_turn(&initial_ask) {
        let adapter = state.adapter(initial_ask.to_host);
        if let Ok(Some(updated)) =
            get_result::observe_open_managed_turn(state, adapter, &initial_ask)
        {
            initial_ask = updated;
        }
    }

    if let Some(mut ready) = evaluate_manage_immediate(&initial_ask, args.wait_seconds) {
        maybe_record_manage_initiator_pull(state, &initial_ask, &caller, &mut ready);
        return serialize_manage_result(ready);
    }

    // 2. Bounded wait: acquire waiter slot, subscribe race-free, and re-check desktop revocation
    //    on every wakeup so `manage revoke` disconnects live management waiters immediately (Q22).
    let _waiter_slot = state
        .try_acquire_waiter_slot()
        .map_err(|e| RpcError::application(&e))?;
    let ask_id = initial_ask.id.clone();
    let sub = state.waiters.subscribe(&ask_id);
    let deadline = Instant::now() + Duration::from_secs(args.wait_seconds);
    let mut last_auto_probe = Instant::now();
    let mut last_live_probe = Instant::now();
    let auto_probe_interval = Duration::from_millis(if state.paths.test_mode { 50 } else { 200 });
    let live_probe_interval = Duration::from_millis(250);

    loop {
        if state.is_stopping() {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DaemonStopping,
                    format!(
                        "patmat daemon is shutting down while waiting for {ask_id}; the ask remains preserved."
                    ),
                )
                .with_stage("daemon")
                .with_request_id(&ask_id),
            ));
        }

        // Re-check desktop registration & non-revoked state on every loop iteration (Q22 L2088-2093).
        if let Some(ref desktop) = caller.desktop_client {
            let valid = {
                let store = state.store();
                let client_ok = match store.get_management_client(&desktop.client_id) {
                    Ok(Some(rec)) => {
                        rec.revoked_at.is_none()
                            && rec.paired_at == desktop.paired_at
                            && constant_time_eq(&desktop.credential_hash, &rec.credential_hash)
                    }
                    _ => false,
                };
                let conn_ok = match store.get_management_connection(&caller.connection_id) {
                    Ok(Some(c)) => c.client_id == desktop.client_id && c.disconnected_at.is_none(),
                    _ => false,
                };
                client_ok && conn_ok
            };
            if !valid {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::CredentialRevoked,
                        format!(
                            "desktop client {} was revoked while waiting for {ask_id}",
                            desktop.client_id
                        ),
                    )
                    .with_stage("auth")
                    .with_request_id(&ask_id),
                ));
            }
        }

        let seen_epoch = sub.epoch();
        let mut latest = {
            let store = state.store();
            match store
                .get_ask_record(&ask_id)
                .map_err(|e| RpcError::application(&e))?
            {
                Some(rec) => rec,
                None => {
                    return Err(RpcError::application(&classify_missing_manage_id(
                        &store, &ask_id,
                    )));
                }
            }
        };

        if let Some(mut ready) = evaluate_manage_terminal(&latest, true) {
            maybe_record_manage_initiator_pull(state, &latest, &caller, &mut ready);
            return serialize_manage_result(ready);
        }

        if get_result::should_observe_auto_result(&latest)
            && last_auto_probe.elapsed() >= auto_probe_interval
        {
            last_auto_probe = Instant::now();
            if let Ok(Some(updated)) = auto_result::observe_auto_result_for_ask(state, &latest.id) {
                latest = updated;
                if let Some(mut ready) = evaluate_manage_terminal(&latest, true) {
                    maybe_record_manage_initiator_pull(state, &latest, &caller, &mut ready);
                    return serialize_manage_result(ready);
                }
            }
        }

        if get_result::should_probe_open_managed_turn(&latest)
            && last_live_probe.elapsed() >= live_probe_interval
        {
            last_live_probe = Instant::now();
            let adapter = state.adapter(latest.to_host);
            if let Ok(Some(updated)) =
                get_result::observe_open_managed_turn(state, adapter, &latest)
            {
                latest = updated;
                if let Some(mut ready) = evaluate_manage_terminal(&latest, true) {
                    maybe_record_manage_initiator_pull(state, &latest, &caller, &mut ready);
                    return serialize_manage_result(ready);
                }
            }
        }

        if is_peer_disconnected(peer_fd) {
            return Err(RpcError::application(
                &PatmatError::new(ErrorCode::IpcError, "client disconnected while waiting")
                    .with_stage("wait")
                    .with_request_id(&ask_id),
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let mut record = persisted_to_request_record(&latest);
            record.timed_out = true;
            if latest.turn_state == Some(ManagedTurnState::AwaitingReply) {
                return serialize_manage_result(GetResultResult {
                    record,
                    error: Some(manage_no_reply_error(&latest, false)),
                });
            }
            let mut err = PatmatError::new(
                ErrorCode::WaitTimeout,
                format!(
                    "Timed out after {}s waiting for a reply to {}. The ask remains open.",
                    args.wait_seconds, latest.id
                ),
            )
            .with_stage("wait")
            .with_host(latest.to_host.as_str())
            .with_target(&latest.to_address)
            .with_request_id(&latest.id)
            .with_operation_id(&latest.operation_id)
            .with_next_step(format!(
                "The request remains open; run `patmat manage result {}` (or MCP get_result) later.",
                latest.id
            ));
            if let Some(cert) = parse_delivery_cert(&latest.delivery) {
                err = err.with_delivery(cert);
            }
            if latest.delivery == "unknown" {
                err = err.with_retry_safe(false);
            }
            return serialize_manage_result(GetResultResult {
                record,
                error: Some(err),
            });
        }

        let _ = sub.wait_timeout(seen_epoch, remaining.min(WAIT_POLL_SLICE));
    }
}

fn is_reliable_management_binding(id: Option<&str>, kind: IdKind) -> Option<&str> {
    id.map(str::trim).filter(|s| is_id(kind, s))
}

/// FIX-12.4: Determine whether `caller` is the original management initiator of `ask` for
/// `initiator_pulled_at` attribution (NEVER tightens read permissions of `get_result`).
///
/// Rules:
/// 1. `ask.from_type == "management"` AND `ask.from_id == caller.principal_id`.
/// 2. If `ask.from_conversation_id` is reliably bound (`v_<32hex>`), require `caller.conversation_id`
///    to match (intentionally NOT requiring permanent `connection_id` match so reconnects in the
///    same conversation still work).
/// 3. Else if `ask.from_connection_id` is reliably bound (`c_<32hex>`), require `caller.connection_id`
///    to match.
/// 4. If neither is reliably bound, return `false` so bystander queries never record initiator pull.
fn is_matching_management_initiator(
    ask: &PersistedAskRecord,
    caller: &VerifiedManagementCaller,
) -> bool {
    if ask.from_type != "management" || ask.from_id != caller.principal_id {
        return false;
    }
    if let Some(ask_conv) =
        is_reliable_management_binding(ask.from_conversation_id.as_deref(), IdKind::Conversation)
    {
        return is_reliable_management_binding(
            Some(caller.conversation_id.as_str()),
            IdKind::Conversation,
        )
        .is_some_and(|caller_conv| caller_conv == ask_conv);
    }
    if let Some(ask_conn) =
        is_reliable_management_binding(ask.from_connection_id.as_deref(), IdKind::Connection)
    {
        return is_reliable_management_binding(
            Some(caller.connection_id.as_str()),
            IdKind::Connection,
        )
        .is_some_and(|caller_conn| caller_conn == ask_conn);
    }
    false
}

/// FIX-09: If a `delivery_unknown` item targets a Branch B `herdr` `codex` instance still recorded
/// with its pre-turn-1 `host_terminal` incarnation, check whether the live pane has now upgraded
/// to the matching `host_session` (`v1:<terminal>:<codex_sid>`). If so, reconcile IN PLACE under
/// `session_reconcile_lock` (strictly preserving the single `instance_id`) and bind
/// `task_results_meta.codex_session_id` BEFORE `verify_unknown_item_live` probes the transcript.
///
/// Caller holds Level 1 `instance_lock` (`target_guard`) and NO SQLite lock.
fn maybe_upgrade_herdr_codex_spawn_instance_for_unknown_item(
    state: &DaemonState,
    item: &patmat_store::DeliveryQueueItem,
) {
    if item.target_host != HostKind::Herdr {
        return;
    }
    let (inst, sess) = {
        let store = state.store();
        let inst = store.get_instance(&item.target_instance_id).ok().flatten();
        let sess = store.get_session(&item.target_session_id).ok().flatten();
        (inst, sess)
    };
    let (Some(inst), Some(sess)) = (inst, sess) else {
        return;
    };
    if inst.ended_at.is_some()
        || inst.kind != "codex"
        || inst.incarnation_kind != "host_terminal"
        || inst.incarnation_value.is_empty()
    {
        return;
    }
    let ws = WorkspaceSession {
        host: sess.host,
        session_name: sess.session_name,
        endpoint: sess.endpoint,
        host_generation: sess.host_generation,
    };
    let addr = HostAddress {
        session: ws.clone(),
        pane_id: item.target_pane_id.clone(),
    };
    let Ok(fresh) = state.adapter(sess.host).inspect(&addr, now_utc_ms()) else {
        return;
    };
    if !fresh.listed || fresh.kind != "codex" || !fresh.identity_verified {
        return;
    }
    let Some(ref new_inc) = fresh.incarnation else {
        return;
    };
    let expected_prefix = format!("v1:{}:", inst.incarnation_value);
    if new_inc.kind != "host_session"
        || new_inc.source != "herdr:codex"
        || !new_inc.value.starts_with(&expected_prefix)
    {
        return;
    }
    let sess_lock = state.session_reconcile_lock(&ws);
    let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
    let now = now_utc_ms();
    let mut store = state.store();
    let _ = store.reconcile_instance(
        &sess.session_id,
        &item.target_pane_id,
        "codex",
        new_inc,
        fresh.name.as_deref().or(inst.current_name.as_deref()),
        now,
        random_16,
    );
    if let Some(codex_sid) = auto_result::extract_transcript_session_id_from_target(
        "codex",
        Some(new_inc),
        Some(&fresh.raw),
    ) {
        let _ = store.update_task_transcript_binding(
            &item.message_id,
            Some(&codex_sid),
            None,
            None,
            None,
            now,
        );
    }
}

fn maybe_record_manage_initiator_pull(
    state: &DaemonState,
    ask: &PersistedAskRecord,
    caller: &VerifiedManagementCaller,
    ready: &mut GetResultResult,
) {
    // Only record initiator pull when the ORIGINAL management initiator receives a positive
    // success result; bystander management queries NEVER affect notification or initiator metadata.
    if ready.error.is_some() || !is_matching_management_initiator(ask, caller) {
        return;
    }
    let is_success = if let Some(ref reply) = ask.reply {
        reply.kind == ReplyKind::Answer && !reply.body.trim().is_empty()
    } else {
        ask.task_meta.as_ref().and_then(|m| m.auto_result_kind) == Some(AutoResultKind::FinalAnswer)
    };
    if is_success {
        let mut store = state.store();
        let _ = store.suppress_pending_success_notification(&ask.id, false, now_utc_ms());
    }
}

fn evaluate_manage_terminal(
    ask: &PersistedAskRecord,
    allow_unknown_wait: bool,
) -> Option<GetResultResult> {
    if let Some(ref reply) = ask.reply {
        if reply.body.trim().is_empty() {
            let err = PatmatError::new(
                ErrorCode::EmptyReply,
                format!(
                    "ask {} received an empty reply from {}; treating as empty_reply.",
                    ask.id, reply.by_address
                ),
            )
            .with_stage("result")
            .with_host(ask.to_host.as_str())
            .with_target(&ask.to_address)
            .with_request_id(&ask.id)
            .with_operation_id(&ask.operation_id);
            return Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(err),
            });
        }
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: None,
        });
    }
    if let Some(auto_kind) = ask.task_meta.as_ref().and_then(|m| m.auto_result_kind) {
        return match auto_kind {
            AutoResultKind::FinalAnswer
            | AutoResultKind::Clarification
            | AutoResultKind::Refused => Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: None,
            }),
            AutoResultKind::NoOutput => {
                let cli_label = match ask
                    .task_meta
                    .as_ref()
                    .and_then(|m| m.target_kind.as_deref())
                {
                    Some("codex") => "Codex",
                    Some("agy") => "AGY",
                    Some("claude") => "Claude",
                    Some("grok") => "Grok",
                    Some("dsh") => "dsh",
                    _ => "Task",
                };
                Some(GetResultResult {
                    record: persisted_to_request_record(ask),
                    error: Some(
                        PatmatError::new(
                            ErrorCode::NoReply,
                            format!(
                                "{cli_label} turn for {} on {} finished with no new assistant output (no_output); explicit `patmat reply {}` remains open.",
                                ask.id, ask.to_address, ask.id
                            ),
                        )
                        .with_stage("result")
                        .with_host(ask.to_host.as_str())
                        .with_target(&ask.to_address)
                        .with_request_id(&ask.id)
                        .with_operation_id(&ask.operation_id)
                        .with_recovery(ErrorRecovery::Waitable)
                        .with_retry_safe(true)
                        .normalized(),
                    ),
                })
            }
            AutoResultKind::Interrupted => Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(
                    PatmatError::new(
                        ErrorCode::Interrupted,
                        format!(
                            "Task {} on {} was interrupted before producing a final output.",
                            ask.id, ask.to_address
                        ),
                    )
                    .with_stage("result")
                    .with_host(ask.to_host.as_str())
                    .with_target(&ask.to_address)
                    .with_request_id(&ask.id)
                    .with_operation_id(&ask.operation_id)
                    .with_recovery(ErrorRecovery::Terminal)
                    .with_retry_safe(false)
                    .normalized(),
                ),
            }),
            AutoResultKind::Failed => {
                let detail = ask
                    .task_meta
                    .as_ref()
                    .and_then(|m| m.auto_result_body.as_deref())
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| format!(": {s}"))
                    .unwrap_or_default();
                Some(GetResultResult {
                    record: persisted_to_request_record(ask),
                    error: Some(
                        PatmatError::new(
                            ErrorCode::NoReply,
                            format!(
                                "Task turn for {} on {} ended in failure without a final answer{detail}.",
                                ask.id, ask.to_address
                            ),
                        )
                        .with_stage("result")
                        .with_host(ask.to_host.as_str())
                        .with_target(&ask.to_address)
                        .with_request_id(&ask.id)
                        .with_operation_id(&ask.operation_id)
                        .with_recovery(ErrorRecovery::Terminal)
                        .with_retry_safe(false)
                        .normalized(),
                    ),
                })
            }
        };
    }
    if ask.delivery == "failed" {
        if ask.queue_state.as_deref() == Some("replaced") {
            let by_suffix = ask
                .replaced_by
                .as_deref()
                .map(|new_id| format!(" by {new_id}"))
                .unwrap_or_default();
            let err = PatmatError::new(
                ErrorCode::Replaced,
                format!(
                    "Ask {} to {} was replaced before delivery{by_suffix}; confirmed not delivered.",
                    ask.id, ask.to_address
                ),
            )
            .with_stage("delivery")
            .with_host(ask.to_host.as_str())
            .with_target(&ask.to_address)
            .with_request_id(&ask.id)
            .with_operation_id(&ask.operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .normalized();
            return Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(err),
            });
        }
        if ask.queue_state.as_deref() == Some("cancelled") {
            let reason = ask
                .cancel_reason
                .as_deref()
                .or(ask.delivery_host_code.as_deref())
                .unwrap_or("cancelled");
            let msg = if reason == "credential_revoked" {
                format!(
                    "Ask {} to {} was cancelled before delivery because management authorization was revoked; confirmed not delivered.",
                    ask.id, ask.to_address
                )
            } else {
                format!(
                    "Ask {} to {} was cancelled before delivery ({reason}); confirmed not delivered.",
                    ask.id, ask.to_address
                )
            };
            let err = PatmatError::new(ErrorCode::Cancelled, msg)
                .with_stage("delivery")
                .with_host(ask.to_host.as_str())
                .with_target(&ask.to_address)
                .with_request_id(&ask.id)
                .with_operation_id(&ask.operation_id)
                .with_delivery(DeliveryCertainty::Failed)
                .normalized();
            return Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(err),
            });
        }
        let ended_queued_target_gone = ask.queue_state.as_deref() == Some("ended_target_gone")
            && matches!(
                ask.delivery_host_code.as_deref(),
                Some("target_gone" | "stale_instance")
            );
        let code = if ended_queued_target_gone {
            ErrorCode::TargetGone
        } else {
            match ask.delivery_host_code.as_deref() {
                Some("agent_blocked" | "blocked") => ErrorCode::Blocked,
                _ => ErrorCode::DeliveryFailed,
            }
        };
        let msg = if ended_queued_target_gone {
            format!(
                "Target {} exited or was replaced before delivery of ask {}; confirmed not delivered.",
                ask.to_address, ask.id
            )
        } else {
            format!(
                "Delivery of ask {} to {} failed; confirmed not delivered.",
                ask.id, ask.to_address
            )
        };
        let err = PatmatError::new(code, msg)
            .with_stage("delivery")
            .with_host(ask.to_host.as_str())
            .with_target(&ask.to_address)
            .with_request_id(&ask.id)
            .with_operation_id(&ask.operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .with_next_step(GUIDANCE_FAILED);
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: Some(err),
        });
    }
    if ask.turn_state == Some(ManagedTurnState::Closed) {
        return match ask.terminal_outcome {
            Some(ManagedTurnOutcome::Interrupted) => Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(
                    PatmatError::new(
                        ErrorCode::Interrupted,
                        format!(
                            "Managed turn for ask {} on {} was interrupted before producing a reply.",
                            ask.id, ask.to_address
                        ),
                    )
                    .with_stage("result")
                    .with_host(ask.to_host.as_str())
                    .with_target(&ask.to_address)
                    .with_request_id(&ask.id)
                    .with_operation_id(&ask.operation_id)
                    .with_recovery(ErrorRecovery::Terminal)
                    .with_retry_safe(false)
                    .normalized(),
                ),
            }),
            _ => Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(manage_no_reply_error(ask, true)),
            }),
        };
    }
    if ask
        .task_meta
        .as_ref()
        .is_some_and(|m| m.result_availability == patmat_core::ResultAvailability::Exited)
    {
        let err = PatmatError::new(
            ErrorCode::NoReply,
            format!(
                "Target {} exited or was closed before replying to {}.",
                ask.to_address, ask.id
            ),
        )
        .with_stage("result")
        .with_host(ask.to_host.as_str())
        .with_target(&ask.to_address)
        .with_request_id(&ask.id)
        .with_operation_id(&ask.operation_id)
        .with_recovery(ErrorRecovery::Terminal)
        .with_retry_safe(false)
        .normalized();
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: Some(err),
        });
    }
    if ask.delivery == "unknown" {
        match ask.delivery_resolution.as_ref().map(|r| r.resolution_state) {
            Some(
                ResolutionState::AutoConfirmedReceived | ResolutionState::HumanConfirmReceived,
            ) => {}
            Some(ResolutionState::HumanAbandoned | ResolutionState::HumanRedispatched) => {
                return Some(GetResultResult {
                    record: persisted_to_request_record(ask),
                    error: None,
                });
            }
            None | Some(ResolutionState::Pending) => {
                if !(allow_unknown_wait && ask.turn.is_some()) {
                    let err = PatmatError::new(
                        ErrorCode::DeliveryUnknown,
                        format!(
                            "Delivery of ask {} to {} could not be confirmed; no automatic retry was performed.",
                            ask.id, ask.to_address
                        ),
                    )
                    .with_stage("delivery")
                    .with_host(ask.to_host.as_str())
                    .with_target(&ask.to_address)
                    .with_request_id(&ask.id)
                    .with_operation_id(&ask.operation_id)
                    .with_delivery(DeliveryCertainty::Unknown)
                    .with_next_step(GUIDANCE_UNKNOWN);
                    return Some(GetResultResult {
                        record: persisted_to_request_record(ask),
                        error: Some(err),
                    });
                }
            }
        }
    }
    None
}

fn manage_no_reply_error(ask: &PersistedAskRecord, closed: bool) -> PatmatError {
    let msg = if closed {
        let reason = ask
            .terminal_outcome
            .map(ManagedTurnOutcome::as_str)
            .unwrap_or("closed");
        format!(
            "Managed turn for {} on {} ended ({reason}) without a reply.",
            ask.id, ask.to_address
        )
    } else {
        format!(
            "Sub-agent {} finished its turn for {} without calling `patmat reply` (state: awaiting_reply).",
            ask.to_address, ask.id
        )
    };
    PatmatError::new(ErrorCode::NoReply, msg)
        .with_stage("result")
        .with_host(ask.to_host.as_str())
        .with_target(&ask.to_address)
        .with_request_id(&ask.id)
        .with_operation_id(&ask.operation_id)
        .with_recovery(if closed {
            ErrorRecovery::Terminal
        } else {
            ErrorRecovery::Waitable
        })
        .with_retry_safe(!closed)
        .normalized()
}

fn evaluate_manage_immediate(
    ask: &PersistedAskRecord,
    wait_seconds: u64,
) -> Option<GetResultResult> {
    if let Some(term) = evaluate_manage_terminal(ask, wait_seconds > 0) {
        return Some(term);
    }
    if wait_seconds == 0 {
        if ask.turn_state == Some(ManagedTurnState::AwaitingReply) {
            return Some(GetResultResult {
                record: persisted_to_request_record(ask),
                error: Some(manage_no_reply_error(ask, false)),
            });
        }
        return Some(GetResultResult {
            record: persisted_to_request_record(ask),
            error: None,
        });
    }
    None
}

fn classify_missing_manage_id(store: &patmat_store::Store, id: &str) -> PatmatError {
    if store.has_expired_tombstone(id).unwrap_or(false) {
        return PatmatError::new(ErrorCode::RequestExpired, format!("ask {id} has expired."))
            .with_stage("request")
            .with_request_id(id);
    }
    if is_legacy_ask_id(id) {
        return PatmatError::new(
            ErrorCode::LegacyUnlinked,
            format!(
                "ask {id} has no durable request record. It may have been sent by an older patmat installation."
            ),
        )
        .with_stage("request")
        .with_request_id(id);
    }
    PatmatError::new(
        ErrorCode::UnknownId,
        format!("ask {id} has no durable request record."),
    )
    .with_stage("request")
    .with_request_id(id)
}

fn parse_delivery_cert(s: &str) -> Option<DeliveryCertainty> {
    match s {
        "queued" => Some(DeliveryCertainty::Queued),
        "sending" => Some(DeliveryCertainty::Sending),
        "delivered" => Some(DeliveryCertainty::Delivered),
        "failed" => Some(DeliveryCertainty::Failed),
        "unknown" => Some(DeliveryCertainty::Unknown),
        _ => None,
    }
}

fn serialize_manage_result(res: GetResultResult) -> Result<Value, RpcError> {
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_proto::{AskArgs, GetResultArgs, ManagePairArgs, ManageRevokeArgs};

    #[test]
    fn derive_cli_auth_binding_derives_summary_and_rejects_invalid_inputs() {
        let (verb, digest, summary) = derive_cli_auth_binding(&ManageCliOperation::Who).unwrap();
        assert_eq!(verb, "who");
        assert_eq!(digest, sha256_hex(b"{}"));
        assert_eq!(summary, None);

        let ask_args = AskArgs {
            to: "herdr/alpha/db@w1:p2".into(),
            subject: Some("Check".into()),
            body: "hello".into(),
            replace: false,
            replace_id: None,
        };
        let (verb, digest, summary) = derive_cli_auth_binding(&ManageCliOperation::Ask {
            args: ask_args.clone(),
        })
        .unwrap();
        assert_eq!(verb, "ask");
        assert_eq!(digest, sha256_hex(&serde_json::to_vec(&ask_args).unwrap()));
        assert_eq!(summary.as_deref(), Some("herdr/alpha/db@w1:p2"));

        // Empty or control-char targets fail closed before LocalAuthentication.
        let empty_to = ManageCliOperation::Ask {
            args: AskArgs {
                to: "   ".into(),
                subject: None,
                body: "x".into(),
                replace: false,
                replace_id: None,
            },
        };
        assert_eq!(
            derive_cli_auth_binding(&empty_to).unwrap_err().code,
            ErrorCode::InvalidArgument
        );

        let pair_ok = ManageCliOperation::Pair {
            args: ManagePairArgs {
                client_id: "claude-desktop".into(),
                app_path: "/Applications/Claude.app".into(),
                scope: ManagementScope::LegacyBasic,
            },
        };
        let (verb, _, summary) = derive_cli_auth_binding(&pair_ok).unwrap();
        assert_eq!(verb, "pair");
        assert_eq!(summary.as_deref(), Some("claude-desktop"));

        let revoke_ok = ManageCliOperation::Revoke {
            args: ManageRevokeArgs {
                client_id: "codex-desktop".into(),
            },
        };
        let (verb, _, summary) = derive_cli_auth_binding(&revoke_ok).unwrap();
        assert_eq!(verb, "revoke");
        assert_eq!(summary.as_deref(), Some("codex-desktop"));

        let result_both = ManageCliOperation::Result {
            args: GetResultArgs {
                id: Some("mgr-123".into()),
                operation_id: Some("op_0123456789abcdef0123456789abcdef".into()),
                child: None,
                turn: None,
                wait_seconds: 0,
            },
        };
        assert_eq!(
            derive_cli_auth_binding(&result_both).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn classify_delivery_error_state_preserves_unknown_and_proven_failures() {
        use crate::daemon::handlers::ask::classify_deliver_err_certainty;

        let unknown_code = PatmatError::new(ErrorCode::DeliveryUnknown, "stalled");
        assert_eq!(
            classify_deliver_err_certainty(&unknown_code),
            DeliveryState::Unknown
        );

        let unknown_cert = PatmatError::new(ErrorCode::HostUnavailable, "post-spawn wait error")
            .with_delivery(DeliveryCertainty::Unknown);
        assert_eq!(
            classify_deliver_err_certainty(&unknown_cert),
            DeliveryState::Unknown
        );

        let bare_host_unavailable =
            PatmatError::new(ErrorCode::HostUnavailable, "ambiguous host unavailable");
        assert_eq!(
            classify_deliver_err_certainty(&bare_host_unavailable),
            DeliveryState::Unknown
        );

        let pre_dispatch_host_unavailable =
            PatmatError::new(ErrorCode::HostUnavailable, "pre-spawn binary missing")
                .with_delivery(DeliveryCertainty::Failed);
        assert_eq!(
            classify_deliver_err_certainty(&pre_dispatch_host_unavailable),
            DeliveryState::Failed
        );

        let ipc_err = PatmatError::new(ErrorCode::IpcError, "broken pipe mid-call");
        assert_eq!(
            classify_deliver_err_certainty(&ipc_err),
            DeliveryState::Unknown
        );

        for pre_dispatch in [
            ErrorCode::MessageTooLarge,
            ErrorCode::Busy,
            ErrorCode::Blocked,
            ErrorCode::DeliveryFailed,
        ] {
            let err = PatmatError::new(pre_dispatch, "refused before dispatch");
            assert_eq!(
                classify_deliver_err_certainty(&err),
                DeliveryState::Failed,
                "expected Failed for {pre_dispatch:?}"
            );
        }
    }

    #[test]
    fn mutation_guard_enter_enforces_dekker_seqcst_protocol() {
        use std::sync::atomic::Ordering;
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let paths = crate::paths::RuntimePaths {
            state_dir: state_dir.clone(),
            config_dir: state_dir.join("config"),
            backups_dir: state_dir.join("backups"),
            log_dir: state_dir.join("logs"),
            credentials_dir: state_dir.join("credentials"),
            runtime_dir: tmp.path().join("run"),
            socket_path: tmp.path().join("run/d.sock"),
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            uid: crate::paths::effective_uid(),
            test_mode: true,
        };
        let store = patmat_store::Store::open(&state_dir, 1_000).unwrap();
        let exec_env = patmat_host::process::HostExecEnv::resolve("", None, None, false);
        let state = DaemonState::new("d_test".into(), 1_000, paths, store, exec_env);

        {
            let _g = state.try_enter_mutation().unwrap();
            assert_eq!(state.active_mutations.load(Ordering::SeqCst), 1);
        }
        assert_eq!(state.active_mutations.load(Ordering::SeqCst), 0);

        // Verify releasing the last management mutation notifies drain waiters immediately via
        // the unified `DaemonState::try_enter_mutation` path (FIX-20 / Smell-1).
        let state = std::sync::Arc::new(state);
        let entered = std::sync::Arc::new(std::sync::Barrier::new(2));
        let release = std::sync::Arc::new(std::sync::Barrier::new(2));
        let w_state = std::sync::Arc::clone(&state);
        let w_entered = std::sync::Arc::clone(&entered);
        let w_release = std::sync::Arc::clone(&release);
        let holder = std::thread::spawn(move || {
            let guard = w_state.try_enter_mutation().unwrap();
            w_entered.wait();
            w_release.wait();
            drop(guard);
        });
        entered.wait();
        state.request_stop();
        let Err(err) = state.try_enter_mutation() else {
            panic!("expected DaemonStopping after request_stop");
        };
        assert_eq!(err.code, ErrorCode::DaemonStopping);
        assert_eq!(state.active_mutations.load(Ordering::SeqCst), 1);
        let d_state = std::sync::Arc::clone(&state);
        let drainer = std::thread::spawn(move || {
            d_state.wait_for_active_mutations_drain(Duration::from_secs(2))
        });
        release.wait();
        holder.join().unwrap();
        assert_eq!(drainer.join().unwrap(), 0);
        assert_eq!(state.active_mutations.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn extract_pid_from_incarnation_supports_real_hc_process_terminal_and_dsh_acp() {
        assert_eq!(
            extract_pid_from_incarnation("process", "4242:1700000000000000"),
            Some(4242)
        );
        assert_eq!(
            extract_pid_from_incarnation("terminal", "5151:1700000000000"),
            Some(5151)
        );
        assert_eq!(
            extract_pid_from_incarnation("dsh_acp", "v1:3:sess-abc:6262:1700000000123456"),
            Some(6262)
        );
        assert_eq!(
            extract_pid_from_incarnation("hc:agent_ancestry_pid", "7373:12345"),
            Some(7373)
        );
        assert_eq!(extract_pid_from_incarnation("pid", "8484"), Some(8484));
        // PID <= 1 (init/kernel) and non-PID incarnations must never match.
        assert_eq!(
            extract_pid_from_incarnation("process", "1:1700000000"),
            None
        );
        assert_eq!(
            extract_pid_from_incarnation("process", "0:1700000000"),
            None
        );
        assert_eq!(
            extract_pid_from_incarnation("host_session", "33333333-4444-5555-6666-777777777777"),
            None
        );
        assert_eq!(
            extract_pid_from_incarnation("host_terminal", "term_w1:p2"),
            None
        );
    }

    #[test]
    fn consume_cli_grant_allows_single_bound_wait_after_start_and_rejects_other_ids() {
        let mgr = ManagementRuntime::default();
        let grant_id = "cg_test_start_wait".to_string();
        mgr.insert_cli_grant(
            grant_id.clone(),
            CliGrant {
                ipc_conn_id: 7,
                principal_id: "mgr:cli:501".into(),
                connection_id: "mc_test".into(),
                conversation_id: "mv_test".into(),
                verb: "start".into(),
                args_sha256: "deadbeef".into(),
                target_summary: Some("herdr/main".into()),
                expires_at: Instant::now() + Duration::from_secs(60),
                consumed: false,
                allowed_wait_ask_id: None,
                wait_consumed: false,
            },
        );

        // 1. First consumption for `start` succeeds.
        mgr.consume_cli_grant(7, &grant_id, "start", "deadbeef", Some("herdr/main"), None)
            .expect("initial start grant consumption must succeed");

        // 2. Bind the admitted initial ask_id to the start grant (as `manage_lifecycle.rs` does).
        mgr.bind_ask_wait_to_grant(&grant_id, "ask_initial_001");

        // 3. Wrong ask_id MUST be rejected.
        let wrong_err = mgr
            .consume_cli_grant(
                7,
                &grant_id,
                "result",
                "ignored",
                None,
                Some("ask_other_999"),
            )
            .unwrap_err();
        assert_eq!(wrong_err.code, ErrorCode::AuthDenied);

        // 4. Matching bound initial ask_id succeeds ONCE.
        mgr.consume_cli_grant(
            7,
            &grant_id,
            "result",
            "ignored",
            None,
            Some("ask_initial_001"),
        )
        .expect("bound wait after start must succeed under per-op CLI auth");

        // 5. Replaying the bound wait a second time MUST be rejected.
        let replay_err = mgr
            .consume_cli_grant(
                7,
                &grant_id,
                "result",
                "ignored",
                None,
                Some("ask_initial_001"),
            )
            .unwrap_err();
        assert_eq!(replay_err.code, ErrorCode::AuthDenied);
    }

    #[test]
    fn fix12_4_management_initiator_attribution_and_no_output_cli_labels() {
        use patmat_core::envelope::SubjectSource;
        use patmat_store::TaskResultMetaRecord;

        let conv_a = format_id(IdKind::Conversation, [0x11; 16]);
        let conv_b = format_id(IdKind::Conversation, [0x22; 16]);
        let conn_1 = format_id(IdKind::Connection, [0x33; 16]);
        let conn_2 = format_id(IdKind::Connection, [0x44; 16]);

        let make_ask = |from_type: &str,
                        from_id: &str,
                        conn: Option<&str>,
                        conv: Option<&str>,
                        kind: Option<&str>| {
            PersistedAskRecord {
                id: "mgr-00000000000000000000000000000001".into(),
                operation_id: "op_00000000000000000000000000000001".into(),
                from_type: from_type.into(),
                from_id: from_id.into(),
                from_connection_id: conn.map(str::to_string),
                from_conversation_id: conv.map(str::to_string),
                from_address: format!("{from_id}#{conn_1}"),
                from_session_id: None,
                from_pane_id: None,
                to_instance_id: "i_00000000000000000000000000000001".into(),
                to_host: HostKind::Herdr,
                to_session_id: "ws_00000000000000000000000000000001".into(),
                to_pane_id: "w1:p1".into(),
                to_address: "herdr/main/alpha@w1:p1".into(),
                subject: "test".into(),
                subject_source: SubjectSource::Explicit,
                body: "hello".into(),
                created_at: 1000,
                expires_at: 2000,
                delivery: "delivered".into(),
                delivery_host_code: None,
                execution: "turn_ended".into(),
                acceptance: "unverified".into(),
                reply: None,
                notification_state: None,
                notification_error: None,
                turn: None,
                turn_state: None,
                terminal_outcome: None,
                queue_state: Some("delivered".into()),
                defer_reason: None,
                last_attempt_at: None,
                target_paused_reason: None,
                task_meta: Some(TaskResultMetaRecord {
                    ask_id: "mgr-00000000000000000000000000000001".into(),
                    task_kind: TaskKind::ManagementSend,
                    result_mode: ResultMode::AutoResult,
                    result_source: ResultSource::AutoTranscript,
                    result_availability: ResultAvailability::NoOutput,
                    target_kind: kind.map(str::to_string),
                    target_name: Some("alpha".into()),
                    target_cwd: None,
                    parent_instance_id: None,
                    codex_session_id: None,
                    input_marker: None,
                    transcript_path: None,
                    transcript_baseline_offset: None,
                    auto_result_kind: Some(AutoResultKind::NoOutput),
                    auto_result_body: None,
                    auto_result_evidence_json: None,
                    auto_result_saved_at: Some(1500),
                    discrepancy_detected: false,
                    discrepancy_notified_at: None,
                    initiator_pulled_at: None,
                    notification_suppressed_at: None,
                    completed_at: None,
                    updated_at: 1500,
                }),
                result_revisions: Vec::new(),
                last_reply_reconcile: None,
                cancel_reason: None,
                replaced_by: None,
                delivery_resolution: None,
                batch: None,
                retry_of_id: None,
            }
        };
        let make_caller = |principal: &str, conn: &str, conv: &str| VerifiedManagementCaller {
            principal_id: principal.into(),
            connection_id: conn.into(),
            conversation_id: conv.into(),
            address: format!("{principal}#{conn}"),
            cli_grant_id: None,
            cli_session_id: None,
            desktop_client: None,
            management_scope: ManagementScope::Full,
            provenance_ambiguous: false,
            ambiguity_reason: None,
        };

        // 1. Same principal + same conversation across reconnect (NEW connection_id) -> MATCHES!
        let ask_conv = make_ask(
            "management",
            "mgr:claude-desktop",
            Some(&conn_1),
            Some(&conv_a),
            Some("codex"),
        );
        assert!(is_matching_management_initiator(
            &ask_conv,
            &make_caller("mgr:claude-desktop", &conn_1, &conv_a)
        ));
        assert!(is_matching_management_initiator(
            &ask_conv,
            &make_caller("mgr:claude-desktop", &conn_2, &conv_a)
        ));

        // 2. Same principal + DIFFERENT conversation -> bystander, MUST NOT match!
        assert!(!is_matching_management_initiator(
            &ask_conv,
            &make_caller("mgr:claude-desktop", &conn_1, &conv_b)
        ));
        assert!(!is_matching_management_initiator(
            &ask_conv,
            &make_caller("mgr:claude-desktop", &conn_2, &conv_b)
        ));

        // 3. Different principal or non-management ask -> MUST NOT match!
        assert!(!is_matching_management_initiator(
            &ask_conv,
            &make_caller("mgr:deepseek-desktop", &conn_1, &conv_a)
        ));
        let agent_ask = make_ask(
            "agent",
            "mgr:claude-desktop",
            Some(&conn_1),
            Some(&conv_a),
            Some("codex"),
        );
        assert!(!is_matching_management_initiator(
            &agent_ask,
            &make_caller("mgr:claude-desktop", &conn_1, &conv_a)
        ));

        // 4. Ask with NO reliable conversation_id falls back to reliable connection_id.
        let ask_conn_only = make_ask(
            "management",
            "mgr:claude-desktop",
            Some(&conn_1),
            None,
            Some("codex"),
        );
        assert!(is_matching_management_initiator(
            &ask_conn_only,
            &make_caller("mgr:claude-desktop", &conn_1, &conv_b)
        ));
        assert!(!is_matching_management_initiator(
            &ask_conn_only,
            &make_caller("mgr:claude-desktop", &conn_2, &conv_a)
        ));

        // 5. Neither conversation_id nor connection_id reliably bound -> NEVER attributes!
        let ask_unbound = make_ask(
            "management",
            "mgr:claude-desktop",
            None,
            None,
            Some("codex"),
        );
        assert!(!is_matching_management_initiator(
            &ask_unbound,
            &make_caller("mgr:claude-desktop", &conn_1, &conv_a)
        ));
        let ask_malformed = make_ask(
            "management",
            "mgr:claude-desktop",
            Some("bad_conn"),
            Some("bad_conv"),
            Some("codex"),
        );
        assert!(!is_matching_management_initiator(
            &ask_malformed,
            &make_caller("mgr:claude-desktop", &conn_1, &conv_a)
        ));

        // 6. Wave 1 follow-up 1: `evaluate_manage_terminal` NoOutput labels for all 5 CLIs + fallback.
        for (kind, expected_prefix) in [
            (Some("codex"), "Codex turn"),
            (Some("agy"), "AGY turn"),
            (Some("claude"), "Claude turn"),
            (Some("grok"), "Grok turn"),
            (Some("dsh"), "dsh turn"),
            (None, "Task turn"),
        ] {
            let ask = make_ask(
                "management",
                "mgr:cli:501",
                Some(&conn_1),
                Some(&conv_a),
                kind,
            );
            let res = evaluate_manage_terminal(&ask, false).expect("NoOutput is terminal");
            let err = res.error.expect("NoOutput produces NoReply error");
            assert_eq!(err.code, ErrorCode::NoReply);
            assert!(
                err.message.starts_with(expected_prefix),
                "kind={kind:?} expected prefix {expected_prefix:?}, got {:?}",
                err.message
            );
        }
    }

    #[test]
    fn m3_invalid_discovery_config_rejects_unknown_fields() {
        for bad in [
            r#"{"enable_startup_scan":true,"poll_interval_ms":60000,"enable_hc_events":false}"#,
            r#"{"initial_scan":true,"unknown_key":1}"#,
            r#"{"poll_interval_ms":500}"#,
            r#"{"enable_hc_events":true}"#,
        ] {
            assert!(
                parse_test_discovery_config(bad).is_err(),
                "TestDiscoveryConfig must reject unknown fields: {bad}"
            );
        }

        let valid = parse_test_discovery_config(
            r#"{"initial_scan":true,"poll_ms":10000,"hc_events":false}"#,
        )
        .expect("canonical TestDiscoveryConfig must parse");
        assert_eq!(
            valid,
            TestDiscoveryConfig {
                initial_scan: true,
                poll_ms: Some(10_000),
                hc_events: false,
                herdr_events: false,
            }
        );

        let with_herdr = parse_test_discovery_config(
            r#"{"initial_scan":false,"poll_ms":10000,"hc_events":true,"herdr_events":true}"#,
        )
        .expect("optional herdr_events field must parse");
        assert_eq!(
            with_herdr,
            TestDiscoveryConfig {
                initial_scan: false,
                poll_ms: Some(10_000),
                hc_events: true,
                herdr_events: true,
            }
        );
    }

    #[cfg(unix)]
    fn make_m3_unit_state(
        tmp: &std::path::Path,
        hc_script: &str,
        cfg_json: &str,
    ) -> Arc<DaemonState> {
        use std::os::unix::fs::PermissionsExt;

        let bin_dir = tmp.join("bin");
        let state_dir = tmp.join("state");
        let home_dir = tmp.join("home");
        let mock_state = tmp.join("mock");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();
        std::fs::create_dir_all(&mock_state).unwrap();

        let hc_bin = bin_dir.join("hc");
        std::fs::write(&hc_bin, hc_script).unwrap();
        std::fs::set_permissions(&hc_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(state_dir.join("test_discovery_config.json"), cfg_json).unwrap();

        let now = now_utc_ms();
        let store = patmat_store::Store::open(&state_dir, now).unwrap();
        let paths = crate::paths::RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: state_dir.join("d.sock"),
            runtime_dir: state_dir.clone(),
            state_dir,
            test_mode: true,
            uid: crate::paths::effective_uid(),
        };
        let exec_env = patmat_host::process::HostExecEnv {
            path: format!("{}:/usr/bin:/bin", bin_dir.display()),
            home: Some(home_dir.to_string_lossy().into_owned()),
            mock_state: Some(mock_state.to_string_lossy().into_owned()),
            herdr_bin: None,
            hc_bin: Some(hc_bin),
        };
        Arc::new(DaemonState::new(
            "d_m3_unit".into(),
            now,
            paths,
            store,
            exec_env,
        ))
    }

    #[cfg(unix)]
    #[test]
    fn m3_stop_joins_silent_watcher_and_reaps_child_unit() {
        let tmp = tempfile::tempdir().unwrap();
        let hc_script = r#"#!/bin/sh
if [ "$1" = "events" ]; then
  printf '%s\n' "$$" >"$MOCK_STATE/watcher.pid"
  exec /bin/sleep 60
fi
exit 1
"#;
        let state = make_m3_unit_state(
            tmp.path(),
            hc_script,
            r#"{"initial_scan":false,"poll_ms":10000,"hc_events":true}"#,
        );
        let observer = start_discovery_observer(Arc::clone(&state)).unwrap();

        let pid_path = tmp.path().join("mock/watcher.pid");
        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while !pid_path.exists() && Instant::now() < wait_deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(pid_path.exists(), "silent watcher did not spawn");
        let pid: i32 = std::fs::read_to_string(&pid_path)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, 0);

        let t0 = Instant::now();
        state.request_stop();
        observer
            .shutdown(Instant::now() + Duration::from_secs(3))
            .expect("shutdown must join silent watcher promptly");
        assert!(t0.elapsed() < Duration::from_secs(2));

        // Child MUST already be killed and reaped the instant shutdown returns!
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        assert_ne!(rc, 0);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[cfg(unix)]
    #[test]
    fn m3_immediate_child_exit_cannot_signal_reused_pid_unit() {
        let mut bystander = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        for round in 0..10 {
            let tmp = tempfile::tempdir().unwrap();
            let hc_script = "#!/bin/sh\nif [ \"$1\" = \"events\" ]; then exit 0; fi\nexit 1\n";
            let state = make_m3_unit_state(
                tmp.path(),
                hc_script,
                r#"{"initial_scan":false,"poll_ms":10000,"hc_events":true}"#,
            );
            let observer = start_discovery_observer(Arc::clone(&state)).unwrap();
            std::thread::sleep(Duration::from_millis(20 + (round % 3) * 15));
            state.request_stop();
            observer
                .shutdown(Instant::now() + Duration::from_secs(3))
                .expect("immediate-exit watcher shutdown must succeed cleanly");
            assert!(
                matches!(bystander.try_wait(), Ok(None)),
                "unrelated bystander must remain alive during round {round}"
            );
        }

        let _ = bystander.kill();
        let _ = bystander.wait();
    }
}
