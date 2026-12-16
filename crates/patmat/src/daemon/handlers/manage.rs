//! Management IPC handlers (`manage_authorize`, `manage_pair`, `manage_connections`,
//! `manage_revoke`, `list_agents`, `ask_agent`, and management `get_result`) per rulings
//! Q5, Q8, Q10, Q11, Q14, Q16, Q17, Q19, Q20, Q21, Q22, Q23.

use std::cell::RefCell;
use std::collections::HashMap;
use std::os::unix::io::RawFd;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use patmat::desktop::{profile_for_client, verify_inspected_bundle};
use patmat_core::address::{
    ManagementCandidate, ManagementTargetQuery, RosterCandidate, TargetQuery, desktop_display_name,
    format_management_address, parse_management_target, parse_target, resolve_management_target,
};
use patmat_core::envelope::{
    derive_stored_subject, normalize_body, render_management_ask_envelope, sanitize_single_line,
};
use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::evidence::{
    AcceptanceState, AnswerState, DeliveryState, ExecutionState, GUIDANCE_FAILED, GUIDANCE_UNKNOWN,
};
use patmat_core::identity::HostKind;
use patmat_core::ids::{
    IdKind, derive_message_prefix, format_id, format_message_id, hex, is_id, is_legacy_ask_id,
    validate_opaque_id,
};
use patmat_host::{
    Envelope, HostAdapter, HostAddress, HostAgent, VerifiedInstance, WorkspaceSession,
};
use patmat_proto::{
    AskAgentParams, AskFromInfo, AskResult, AskToInfo, ClientKind, GetResultResult,
    ListAgentsParams, ListAgentsResult, MAX_WAIT_SECONDS, ManageAuthorizeParams,
    ManageAuthorizeResult, ManageCliOperation, ManageConnectionInfo, ManageConnectionsParams,
    ManageConnectionsResult, ManageGetResultParams, ManagePairParams, ManagePairResult,
    ManageRevokeParams, ManageRevokeResult, ManagementAgentEntry, ManagementAuth, RequestRecord,
    RpcError, UnavailableSessionInfo, rpc_code,
};
use patmat_store::{
    AskAdmission, DesktopAdmissionCheck, InstanceRecord, ManagementClientRecord, NewAskParams,
    PersistedAskRecord, constant_time_eq, sha256_bytes, sha256_hex,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::isolation;
use crate::daemon::handlers::reply::persisted_to_request_record;
use crate::daemon::handlers::who::collect_preserved_live_panes;
use crate::daemon::state::DaemonState;
use crate::manage::{
    AUTH_TIMEOUT_SECS, PreparedCredentialFile, PreparedCredentialRemoval,
    build_registration_guidance, generate_desktop_credential, inspect_desktop_app_bundle,
    is_valid_credential_hex, resolve_trusted_patmat_identity, verify_cli_local_auth,
    verify_desktop_peer_origin,
};
use crate::sys::{PeerCreds, is_peer_disconnected, now_utc_ms, random_16};

const WAIT_POLL_SLICE: Duration = Duration::from_millis(100);

struct MutationGuard<'a>(&'a DaemonState);
impl<'a> MutationGuard<'a> {
    /// Race-free Dekker/SeqCst admission guard (MF-16, Q7): increment `active_mutations` BEFORE
    /// reading `state.is_stopping()` so shutdown drain (`stopping.store(true, SeqCst)` then
    /// `active_mutations.load(SeqCst)`) can never miss an in-flight mutation.
    fn enter(state: &'a DaemonState) -> Result<Self, PatmatError> {
        state.active_mutations.fetch_add(1, Ordering::SeqCst);
        if state.is_stopping() {
            state.active_mutations.fetch_sub(1, Ordering::SeqCst);
            return Err(PatmatError::new(
                ErrorCode::DaemonStopping,
                "patmat daemon is shutting down; retry after restart",
            )
            .with_stage("daemon"));
        }
        Ok(MutationGuard(state))
    }
}
impl Drop for MutationGuard<'_> {
    fn drop(&mut self) {
        self.0.active_mutations.fetch_sub(1, Ordering::SeqCst);
    }
}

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

/// In-memory runtime state for management grants and IPC-bound desktop connections.
#[derive(Default)]
pub struct ManagementRuntime {
    cli_grants: Mutex<HashMap<String, CliGrant>>,
    /// Maps daemon IPC connection ID -> desktop `management_connections.connection_id`.
    desktop_ipc_conns: Mutex<HashMap<u64, String>>,
    /// Per-`client_id` locks serializing `manage pair` and `manage revoke` mutations (F7).
    client_mutation_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl ManagementRuntime {
    fn client_lock_for(&self, client_id: &str) -> Arc<Mutex<()>> {
        let mut map = self
            .client_mutation_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(client_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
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

        // Special Q21 L1941 allowance: the single bounded wait immediately following an authorized
        // `ask` on the SAME connection for the SAME admitted ask ID.
        if verb == "result" && grant.verb == "ask" && grant.consumed {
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

    fn bind_ask_wait_to_grant(&self, grant_id: &str, ask_id: &str) {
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

/// Verified management caller identity (strictly pane-less per rulings Q23).
#[derive(Clone, Debug)]
struct VerifiedManagementCaller {
    principal_id: String,
    connection_id: String,
    conversation_id: String,
    address: String,
    cli_grant_id: Option<String>,
    desktop_client: Option<VerifiedDesktopCaller>,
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
        ManageCliOperation::Revoke { args } => {
            let summary = sanitize_non_empty(&args.client_id, "client_id")?;
            let canonical = serde_json::to_vec(args).map_err(|e| {
                PatmatError::new(ErrorCode::InternalError, e.to_string()).with_stage("auth")
            })?;
            Ok(("revoke", sha256_hex(&canonical), Some(summary)))
        }
    }
}

/// Handle `manage_authorize` for both explicit CLI (`ManageCli`) and Desktop MCP (`ManageMcp`).
pub fn handle_manage_authorize(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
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
            let client_rec =
                verify_desktop_client_and_origin(state, &client_id, &credential, peer.pid)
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
            let _client_rec =
                verify_desktop_client_and_origin(state, &client_id, &credential, peer.pid)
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
            };
            serde_json::to_value(res)
                .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
        }
    }
}

fn verify_desktop_client_and_origin(
    state: &DaemonState,
    client_id: &str,
    credential: &str,
    peer_pid: Option<u32>,
) -> Result<ManagementClientRecord, PatmatError> {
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

    verify_desktop_peer_origin(&state.paths, client_id, peer_pid, &rec.origin_requirement)?;
    Ok(rec)
}

/// Verify management auth for any management collaboration or administration IPC method.
#[allow(clippy::too_many_arguments)]
fn verify_management_caller(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    auth: &ManagementAuth,
    cli_only: bool,
    verb: &str,
    canonical_args: &[u8],
    expected_target_summary: Option<&str>,
    wait_ask_id: Option<&str>,
) -> Result<VerifiedManagementCaller, PatmatError> {
    match auth {
        ManagementAuth::Cli { grant_id } => {
            if client_kind != ClientKind::ManageCli {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    "CLI management grant cannot be used on a non-manage_cli connection",
                )
                .with_stage("auth"));
            }
            let digest = sha256_hex(canonical_args);
            let (principal_id, connection_id, conversation_id) =
                state.management.consume_cli_grant(
                    ipc_conn_id,
                    grant_id,
                    verb,
                    &digest,
                    expected_target_summary,
                    wait_ask_id,
                )?;
            let address = format!("{principal_id}#{connection_id}");
            Ok(VerifiedManagementCaller {
                principal_id,
                connection_id,
                conversation_id,
                address,
                cli_grant_id: Some(grant_id.clone()),
                desktop_client: None,
            })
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
            let client_rec =
                verify_desktop_client_and_origin(state, client_id, credential, peer.pid)?;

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
            Ok(VerifiedManagementCaller {
                principal_id,
                connection_id: connection_id.clone(),
                conversation_id: effective_conv_id,
                address,
                cli_grant_id: None,
                desktop_client: Some(VerifiedDesktopCaller {
                    client_id: client_id.clone(),
                    credential_hash: client_rec.credential_hash,
                    paired_at: client_rec.paired_at,
                }),
            })
        }
    }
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
    let _mut_guard = MutationGuard::enter(state).map_err(|e| RpcError::application(&e))?;

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = sanitize_single_line(&parsed.args.client_id)
        .ok()
        .filter(|s| !s.is_empty());
    let _caller = verify_management_caller(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        &parsed.auth,
        true,
        "pair",
        &canonical_args,
        expected_summary.as_deref(),
        None,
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

    // F7: Serialize pair/revoke mutations per `client_id` so concurrent rotations or revocations
    // never race on SQLite rows or credential files.
    let client_lock = state.management.client_lock_for(&parsed.args.client_id);
    let _client_guard = client_lock.lock().unwrap_or_else(|e| e.into_inner());

    // P0-A: Inspect the bundle AND verify expected bundle ID, signing ID, Team ID, and signing
    // policy BEFORE generating or rotating any credential or modifying stored pairing state.
    let expected_identity = profile.expected_identity();
    let inspected =
        inspect_desktop_app_bundle(&state.paths, &parsed.args.app_path, &expected_identity)
            .map_err(|e| RpcError::application(&e))?;
    let origin_rec =
        verify_inspected_bundle(profile, &inspected).map_err(|e| RpcError::application(&e))?;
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
    let now = now_utc_ms();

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
    };
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

pub fn handle_manage_connections(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: ManageConnectionsParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid manage_connections parameters: {e}"),
        )
    })?;
    let _caller = verify_management_caller(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        &parsed.auth,
        true,
        "connections",
        b"{}",
        None,
        None,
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
            let app_path = serde_json::from_str::<Value>(&rec.origin_requirement)
                .ok()
                .and_then(|v| {
                    v.get("app_path")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            ManageConnectionInfo {
                client_id: rec.client_id,
                client_type: rec.client_type,
                display_name: rec.display_name,
                app_path,
                paired_at: rec.paired_at,
                revoked_at: rec.revoked_at,
                last_used_at: rec.last_used_at,
                active_connections,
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
    let _mut_guard = MutationGuard::enter(state).map_err(|e| RpcError::application(&e))?;

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = sanitize_single_line(&parsed.args.client_id)
        .ok()
        .filter(|s| !s.is_empty());
    let _caller = verify_management_caller(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        &parsed.auth,
        true,
        "revoke",
        &canonical_args,
        expected_summary.as_deref(),
        None,
    )
    .map_err(|e| RpcError::application(&e))?;

    // F7: Serialize pair/revoke per `client_id` and coordinate SQLite revocation with reversible
    // credential removal so failures roll back cleanly and waiters wake ONLY AFTER commit.
    let client_lock = state.management.client_lock_for(&parsed.args.client_id);
    let _client_guard = client_lock.lock().unwrap_or_else(|e| e.into_inner());

    let removal = PreparedCredentialRemoval::prepare(&state.paths, &parsed.args.client_id)
        .map_err(|e| RpcError::application(&e))?;
    #[cfg(feature = "test-support")]
    let inject_commit_fault = removal.should_inject_commit_fault();
    let rem_cell = RefCell::new(removal);

    let now = now_utc_ms();
    let (revoked_at, disconnected_connections, credential_removed) = {
        let mut store = state.store();
        #[cfg(feature = "test-support")]
        {
            if inject_commit_fault {
                store.revoke_management_client_coordinated_with_commit_fault(
                    &parsed.args.client_id,
                    now,
                    || rem_cell.borrow_mut().stage_remove(),
                    || rem_cell.borrow_mut().restore(),
                )
            } else {
                store.revoke_management_client_coordinated(
                    &parsed.args.client_id,
                    now,
                    || rem_cell.borrow_mut().stage_remove(),
                    || rem_cell.borrow_mut().restore(),
                )
            }
        }
        #[cfg(not(feature = "test-support"))]
        {
            store.revoke_management_client_coordinated(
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

    // Wake all active management waiters ONLY AFTER commit succeeds so any waiter owned by the
    // revoked client re-checks registration state and exits with `credential_revoked` (Q22).
    state.waiters.notify_all();

    let res = ManageRevokeResult {
        operation_id: parsed.operation_id,
        client_id: parsed.args.client_id,
        revoked_at,
        disconnected_connections,
        credential_removed,
    };
    serde_json::to_value(res).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

// ---------------------------------------------------------------------------
// Cross-Session Discovery (`list_agents`) & Ask (`ask_agent`), Q23
// ---------------------------------------------------------------------------

struct DiscoveredAgent {
    session: WorkspaceSession,
    session_id: String,
    host_agent: HostAgent,
    instance_rec: Option<InstanceRecord>,
    candidate: ManagementCandidate,
    entry: ManagementAgentEntry,
}

struct DiscoverySnapshot {
    agents: Vec<DiscoveredAgent>,
    unavailable_sessions: Vec<UnavailableSessionInfo>,
}

fn discover_all_workspace_agents(state: &DaemonState, now_ms: i64) -> DiscoverySnapshot {
    let mut discovered_agents = Vec::new();
    let mut unavailable = Vec::new();

    // 1. Discover running named `herdr` sessions when `herdr` is installed.
    if state.exec_env.herdr_bin.is_some() {
        match state.herdr.discover_sessions() {
            Ok(mut sessions) => {
                // In isolated test mode, single-session mock `herdr` without `sessions.json`
                // falls back to a logical default session if `herdr agent list` responds.
                if sessions.is_empty() && state.paths.test_mode {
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
                        sessions.push(probe_session);
                    }
                }
                for session in sessions {
                    collect_session_agents(
                        state,
                        &state.herdr,
                        session,
                        now_ms,
                        &mut discovered_agents,
                        &mut unavailable,
                    );
                }
            }
            Err(err) => {
                unavailable.push(UnavailableSessionInfo {
                    host: HostKind::Herdr,
                    session_name: None,
                    endpoint: None,
                    code: err.code.as_str().to_string(),
                    message: err.message,
                });
            }
        }
    }

    // 2. Discover `hc` (Herdr app) workspace session when `hc` is installed.
    if state.exec_env.hc_bin.is_some() {
        match state.hc.discover_sessions() {
            Ok(sessions) => {
                for session in sessions {
                    collect_session_agents(
                        state,
                        &state.hc,
                        session,
                        now_ms,
                        &mut discovered_agents,
                        &mut unavailable,
                    );
                }
            }
            Err(err) => {
                unavailable.push(UnavailableSessionInfo {
                    host: HostKind::Hc,
                    session_name: Some("app".into()),
                    endpoint: None,
                    code: err.code.as_str().to_string(),
                    message: err.message,
                });
            }
        }
    }

    DiscoverySnapshot {
        agents: discovered_agents,
        unavailable_sessions: unavailable,
    }
}

fn collect_session_agents(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    session: WorkspaceSession,
    now_ms: i64,
    out_agents: &mut Vec<DiscoveredAgent>,
    out_unavailable: &mut Vec<UnavailableSessionInfo>,
) {
    // MF-10: Serialize per-session roster refresh + reconciliation across all ordinary and
    // management handlers so a stale snapshot can never end a newly-spawned or restarted instance.
    let session_lock = state.session_reconcile_lock(&session);
    let _session_guard = session_lock.lock().unwrap_or_else(|e| e.into_inner());

    let snapshot = match adapter.roster_snapshot(&session, now_ms) {
        Ok(s) => s,
        Err(err) => {
            out_unavailable.push(UnavailableSessionInfo {
                host: session.host,
                session_name: Some(session.session_name),
                endpoint: Some(session.endpoint),
                code: err.code.as_str().to_string(),
                message: err.message,
            });
            return;
        }
    };
    let roster = dsh::augment_roster(state, &session, snapshot.agents);

    let (session_id, inst_by_pane) = {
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
                session_name: Some(session.session_name),
                endpoint: Some(session.endpoint),
                code: ErrorCode::StoreFailure.as_str().to_string(),
                message: "failed to persist discovered workspace session".into(),
            });
            return;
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
                    session_name: Some(session.session_name),
                    endpoint: Some(session.endpoint),
                    code: err.code.as_str().to_string(),
                    message: err.message,
                });
                return;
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
        let mut archived = Vec::new();
        if let Ok((_, mut ended_asks)) = store.mark_missing_instances_ended_and_archive_turns(
            &sess_rec.session_id,
            &live_panes,
            now_ms,
        ) {
            archived.append(&mut ended_asks);
        }
        let _ = store.mark_missing_active_reservations_orphan(
            &sess_rec.session_id,
            &live_panes,
            now_ms,
        );
        let mut map = HashMap::new();
        for a in &roster {
            if let Some(inc) = &a.incarnation {
                if let Ok((rec, mut rep_archived)) = store.reconcile_instance_with_archived_turns(
                    &sess_rec.session_id,
                    &a.pane_id,
                    &a.kind,
                    inc,
                    a.name.as_deref(),
                    now_ms,
                    random_16,
                ) {
                    archived.append(&mut rep_archived);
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
                        } else if let Ok(mut rep_archived) = store
                            .end_instance_archive_turns_and_release_reservation(
                                &existing.instance_id,
                                now_ms,
                            )
                        {
                            state
                                .prompts
                                .observe_unblocked(&existing.instance_id, now_ms);
                            archived.append(&mut rep_archived);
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
        drop(store);
        for ask_id in archived {
            state.waiters.notify_ask(&ask_id);
        }
        (sess_rec.session_id, map)
    };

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
        };
        out_agents.push(DiscoveredAgent {
            session: session.clone(),
            session_id: session_id.clone(),
            host_agent: a,
            instance_rec: inst_rec,
            candidate,
            entry,
        });
    }
}

pub fn handle_list_agents(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: ListAgentsParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid list_agents parameters: {e}"),
        )
    })?;
    let _caller = verify_management_caller(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        &parsed.auth,
        false,
        "who",
        b"{}",
        None,
        None,
    )
    .map_err(|e| RpcError::application(&e))?;

    let snapshot = discover_all_workspace_agents(state, now_utc_ms());
    let result = ListAgentsResult {
        agents: snapshot.agents.into_iter().map(|d| d.entry).collect(),
        unavailable_sessions: snapshot.unavailable_sessions,
    };
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

pub fn handle_ask_agent(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: AskAgentParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid ask_agent parameters: {e}"),
        )
    })?;

    let _mut_guard = MutationGuard::enter(state).map_err(|e| RpcError::application(&e))?;

    if !is_id(IdKind::Operation, &parsed.operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {}", parsed.operation_id),
            )
            .with_stage("admission"),
        ));
    }

    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let expected_summary = sanitize_single_line(&parsed.args.to)
        .ok()
        .filter(|s| !s.is_empty());
    let caller = verify_management_caller(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        &parsed.auth,
        false,
        "ask",
        &canonical_args,
        expected_summary.as_deref(),
        None,
    )
    .map_err(|e| RpcError::application(&e))?;

    // 0. MF-15 (Q5 L509): Check existing `operation_id` replay / conflict BEFORE target discovery,
    //    inspection, or blocked checks so replaying an already-admitted operation_id returns its
    //    recorded outcome even if the target later became blocked or disappeared, and altered
    //    arguments return `operation_conflict` (exit 11).
    let op_id = &parsed.operation_id;
    let args_digest = sha256_hex(&canonical_args);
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
                        [op_id.as_str()],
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
                    && op.method == "ask"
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
            None => (None, parsed.args.to.clone()),
        };
        return replay_manage_ask_outcome(
            op_id,
            &op_state,
            request_id.as_deref(),
            outcome_json.as_deref(),
            fallback_host,
            &fallback_target,
        );
    }

    // 1. Validate target syntax, normalize body, derive unescaped stored subject (Q19).
    let parsed_query =
        parse_management_target(&parsed.args.to).map_err(|e| RpcError::application(&e))?;
    let qualified_expected_name = match &parsed_query {
        ManagementTargetQuery::Herdr { ordinary, .. }
        | ManagementTargetQuery::Hc { ordinary }
        | ManagementTargetQuery::Unqualified(ordinary) => match parse_target(ordinary) {
            Ok(TargetQuery::Qualified { full_name, .. }) => Some(full_name.to_string()),
            _ => None,
        },
        ManagementTargetQuery::Instance(_) => None,
    };
    let normalized_body =
        normalize_body(&parsed.args.body).map_err(|e| RpcError::application(&e))?;
    let (stored_subject, subject_source) =
        derive_stored_subject(parsed.args.subject.as_deref(), &normalized_body)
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

    let resolved = resolve_management_target(&parsed.args.to, &candidates, discovery_complete)
        .map_err(|e| RpcError::application(&e))?;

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

    // 2b. ADR 0006: management clients MUST NOT dispatch requests directly to any sub-agent.
    {
        let store = state.store();
        isolation::ensure_manage_can_ask_agent(
            &store,
            &target_inst.instance_id,
            &target_disc.entry.address,
            host_kind,
        )
        .map_err(|e| RpcError::application(&e))?;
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
            &parsed.operation_id,
        );
    }
    let mut target_guard = Some(target_lock.lock().unwrap_or_else(|e| e.into_inner()));

    // F7: Fast-fail immediately after acquiring target lock if the desktop pairing was revoked,
    // rotated, or disconnected while queued on `target_lock` (authoritative atomic check also runs
    // inside Transaction A `admit_management_ask` below).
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

    let target_addr = HostAddress {
        session: target_disc.session.clone(),
        pane_id: target_disc.host_agent.pane_id.clone(),
    };
    let fresh_target = match dsh::inspect_if_dsh(state, &target_addr) {
        Some(res) => res,
        None => adapter.inspect(&target_addr, now_utc_ms()),
    }
    .map_err(|e| {
        let mapped = if e.code == ErrorCode::TargetNotFound {
            PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "{} is no longer live; the message was not delivered.",
                    target_disc.entry.address
                ),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&target_disc.entry.address)
        } else {
            e
        };
        RpcError::application(&mapped)
    })?;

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
    if fresh_target.status == "blocked" {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::Blocked,
                format!(
                    "{} is stopped at a confirmation or question prompt (blocked); the message was not delivered.",
                    target_disc.entry.address
                ),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&target_disc.entry.address)
            .with_delivery(DeliveryState::Failed)
            .with_next_step("Handle the confirmation prompt on that terminal, then resend."),
        ));
    }

    // 4. Validate rendered envelope size BEFORE Transaction A (rulings Q5, Q19, Q23).
    let id_prefix = derive_message_prefix(None, None, true);
    let probe_id = format_message_id(&id_prefix, [0u8; 16]);
    render_management_ask_envelope(
        &probe_id,
        &caller.address,
        &stored_subject,
        subject_source,
        &normalized_body,
    )
    .map_err(|e| RpcError::application(&e))?;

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

    // 5. Transaction A: durable admission with real pane-less management provenance (Q8, Q23) AND
    //    atomic re-verification of desktop pairing generation & active connection (F7).
    let op_id = &parsed.operation_id;
    let admit_now = now_utc_ms();
    let admission = {
        let mut store = state.store();
        store
            .admit_management_ask(
                &NewAskParams {
                    operation_id: op_id,
                    principal_id: &caller.principal_id,
                    canonical_args: &canonical_args,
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
                },
                desktop_check.as_ref(),
                || Ok(random_16()),
            )
            .map_err(|e| RpcError::application(&e))?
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
                op_id,
                &op_state,
                request_id.as_deref(),
                outcome_json.as_deref(),
                Some(host_kind),
                &target_qualified,
            );
        }
    };

    // Allow CLI `--wait` on the SAME connection to reuse this ask's authorization once (Q21 L1941).
    if let Some(ref gid) = caller.cli_grant_id {
        state.management.bind_ask_wait_to_grant(gid, &ask_id);
    }

    // 6. Render final management envelope with the admitted `mgr-<32hex>` ID.
    let rendered = render_management_ask_envelope(
        &ask_id,
        &caller.address,
        &stored_subject,
        subject_source,
        &normalized_body,
    )
    .map_err(|e| RpcError::application(&e))?;

    // 7. Transaction B: claim `deliveries.state = 'sending'`.
    let claimed = {
        let mut store = state.store();
        store
            .claim_delivery_sending(&ask_id, now_utc_ms())
            .map_err(|e| RpcError::application(&e))?
    };
    if !claimed {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::OperationUnknown,
                format!("ask {ask_id} was already claimed; not dispatching again"),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&target_qualified)
            .with_request_id(&ask_id)
            .with_operation_id(op_id),
        ));
    }

    // 8. External host delivery ONCE (no SQLite lock held, never auto-retried).
    let seq_before = fresh_target
        .raw
        .get("state_change_seq")
        .and_then(Value::as_i64);
    let verified_target = VerifiedInstance {
        instance_id: target_inst.instance_id.clone(),
        session: target_disc.session.clone(),
        pane_id: fresh_target.pane_id.clone(),
        kind: fresh_target.kind.clone(),
        incarnation: target_inc,
    };
    let envelope = Envelope {
        marker: rendered.marker,
        text: rendered.text,
        seq_before,
        target_label: target_display.clone(),
    };

    // Drop `target_guard` before `dsh` ACP delivery (single-inflight is enforced inside `DshAcp`)
    // so nested MCP `reply`/`card` calls on `NO_PRE_UPDATE` cannot self-deadlock on the unified
    // `instance_id` lock; non-`dsh` targets retain `target_guard` across delivery (F6).
    if dsh::is_dsh_target(state, &verified_target) {
        drop(target_guard.take());
    }
    let delivery_evidence = match dsh::deliver_or_host(state, adapter, &verified_target, &envelope)
    {
        Ok(ev) => ev,
        Err(err) => {
            // MF-09: Preserve `DeliveryState::Unknown` unless the error explicitly proves a
            // pre-dispatch refusal, handle Tx C store failures explicitly (`store_failure`, exit
            // 10), and always notify waiting readers.
            let delivery_state = classify_delivery_error_state(&err);
            let op_state = match delivery_state {
                DeliveryState::Failed => "failed",
                _ => "unknown",
            };
            let err = err
                .with_request_id(&ask_id)
                .with_operation_id(op_id)
                .with_delivery(delivery_state);
            let err_json = Some(err.to_persisted_json().to_string());
            let ev_json = if delivery_state == DeliveryState::Failed {
                serde_json::json!({
                    "host": host_kind.as_str(),
                    "receipt": false,
                    "pre_dispatch_error": err.code.as_str(),
                })
            } else {
                serde_json::json!({
                    "host": host_kind.as_str(),
                    "receipt": false,
                    "uncertain_error": err.code.as_str(),
                })
            }
            .to_string();
            let tx_c_res = {
                let mut store = state.store();
                store.record_ask_delivery_outcome(
                    &ask_id,
                    op_id,
                    delivery_state,
                    ExecutionState::Unknown,
                    Some(err.code.as_str()),
                    &ev_json,
                    op_state,
                    err_json.as_deref(),
                    now_utc_ms(),
                )
            };
            state.waiters.notify_ask(&ask_id);
            if let Err(store_e) = tx_c_res {
                let store_err = PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!(
                        "failed to persist delivery outcome for ask {ask_id}: {}; host delivery may already have occurred",
                        store_e.message
                    ),
                )
                .with_stage("store")
                .with_host(host_kind.as_str())
                .with_target(&target_qualified)
                .with_request_id(&ask_id)
                .with_operation_id(op_id)
                .with_delivery(delivery_state)
                .with_next_step(
                    "Check the original target and request ID before deciding whether to resend.",
                );
                return Err(RpcError::application(&store_err));
            }
            return Err(RpcError::application(&err));
        }
    };

    let class = delivery_evidence.classification;
    let evidence_json = serde_json::to_string(&class.evidence).unwrap_or_else(|_| "{}".into());
    let to_brief = format!(
        "{target_qualified} ({}, {})",
        fresh_target.kind, fresh_target.status
    );

    let record = RequestRecord {
        id: ask_id.clone(),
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
            pane_id: fresh_target.pane_id.clone(),
            address: target_qualified.clone(),
        },
        subject: stored_subject,
        subject_source,
        created_at: admit_now,
        delivery: class.delivery.as_str().to_string(),
        execution: class.execution.as_str().to_string(),
        answer: AnswerState::Pending.as_str().to_string(),
        acceptance: AcceptanceState::Unverified.as_str().to_string(),
        reply: None,
        notification: None,
        timed_out: false,
        turn: None,
        turn_state: None,
        terminal_outcome: None,
        result_status: None,
    };

    let (op_state, outcome_json, response_result) = if class.delivery == DeliveryState::Delivered {
        let res = AskResult {
            record,
            to_brief,
            warnings: Vec::new(),
        };
        let json = serde_json::to_string(&res).ok();
        ("completed", json, Ok(res))
    } else {
        let err = class
            .into_error(host_kind.as_str(), &target_qualified, &ask_id, op_id)
            .unwrap_or_else(|| {
                PatmatError::new(ErrorCode::DeliveryUnknown, class.message.clone())
                    .with_stage("delivery")
                    .with_host(host_kind.as_str())
                    .with_target(&target_qualified)
                    .with_request_id(&ask_id)
                    .with_operation_id(op_id)
                    .with_delivery(class.delivery)
            });
        let json = Some(err.to_persisted_json().to_string());
        let st = match class.delivery {
            DeliveryState::Failed => "failed",
            _ => "unknown",
        };
        (st, json, Err(err))
    };

    // 9. Transaction C: persist observed delivery & execution evidence.
    let tx_c_res = {
        let mut store = state.store();
        store.record_ask_delivery_outcome(
            &ask_id,
            op_id,
            class.delivery,
            class.execution,
            class.host_code.as_deref(),
            &evidence_json,
            op_state,
            outcome_json.as_deref(),
            now_utc_ms(),
        )
    };
    state.waiters.notify_ask(&ask_id);
    if let Err(e) = tx_c_res {
        let store_err = PatmatError::new(
            ErrorCode::StoreFailure,
            format!(
                "failed to persist delivery outcome for ask {ask_id}: {}; host delivery may already have occurred",
                e.message
            ),
        )
        .with_stage("store")
        .with_host(host_kind.as_str())
        .with_target(&target_qualified)
        .with_request_id(&ask_id)
        .with_operation_id(op_id)
        .with_delivery(class.delivery)
        .with_next_step("Check the original target and request ID before deciding whether to resend.");
        return Err(RpcError::application(&store_err));
    }

    match response_result {
        Ok(res) => serde_json::to_value(res)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string())),
        Err(err) => Err(RpcError::application(&err)),
    }
}

/// Classify a `deliver_or_host` error into `DeliveryState::Failed` (proven pre-dispatch refusal)
/// vs `DeliveryState::Unknown` (uncertain / post-dispatch failure; MF-09, Q17, Q20).
fn classify_delivery_error_state(err: &PatmatError) -> DeliveryState {
    if err.delivery == Some(DeliveryCertainty::Unknown) || err.code == ErrorCode::DeliveryUnknown {
        return DeliveryState::Unknown;
    }
    if err.delivery == Some(DeliveryCertainty::Failed) {
        return DeliveryState::Failed;
    }
    match err.code {
        ErrorCode::MessageTooLarge
        | ErrorCode::Busy
        | ErrorCode::HostUnavailable
        | ErrorCode::Blocked
        | ErrorCode::DeliveryFailed
        | ErrorCode::TargetNotFound
        | ErrorCode::TargetGone
        | ErrorCode::StaleInstance
        | ErrorCode::CapabilityUnverified => DeliveryState::Failed,
        _ => DeliveryState::Unknown,
    }
}

fn replay_manage_ask_outcome(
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
// Management `get_result` (cross-session lookup + bounded wait + live revocation)
// ---------------------------------------------------------------------------

pub fn handle_manage_get_result(
    state: &DaemonState,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    peer_fd: RawFd,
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
    let caller = verify_management_caller(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        &parsed.auth,
        false,
        "result",
        &canonical_args,
        expected_summary.as_deref(),
        lookup_id,
    )
    .map_err(|e| RpcError::application(&e))?;

    // 1. Initial lookup (Q16 L1501-1505: authorized management principal may read by exact ID
    //    across sessions without rewriting original principal/conversation; `--operation` lookup
    //    requires matching principal_id).
    let initial_ask = {
        let store = state.store();
        match (lookup_id, lookup_op) {
            (Some(id), None) => match store
                .get_ask_record(id)
                .map_err(|e| RpcError::application(&e))?
            {
                Some(rec) => rec,
                None => {
                    return Err(RpcError::application(&classify_missing_manage_id(
                        &store, id,
                    )));
                }
            },
            (None, Some(op_id)) => match store
                .get_ask_by_operation(op_id)
                .map_err(|e| RpcError::application(&e))?
            {
                Some(rec) => {
                    if let Ok(Some(op)) = store.get_operation(op_id) {
                        if op.principal_id != caller.principal_id {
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
                    rec
                }
                None => {
                    let op_opt = store
                        .get_operation(op_id)
                        .map_err(|e| RpcError::application(&e))?;
                    let Some(op) = op_opt else {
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
                    if op.principal_id != caller.principal_id {
                        return Err(RpcError::application(
                            &PatmatError::new(
                                ErrorCode::NotAuthorized,
                                format!("caller is not authorized to query operation {op_id}."),
                            )
                            .with_stage("auth")
                            .with_operation_id(op_id),
                        ));
                    }
                    if op.method == "ask" {
                        if let Some(rid) = op.request_id.as_deref() {
                            if store.has_expired_tombstone(rid).unwrap_or(false) {
                                return Err(RpcError::application(
                                    &PatmatError::new(
                                        ErrorCode::RequestExpired,
                                        format!("ask {rid} (operation {op_id}) has expired."),
                                    )
                                    .with_stage("request")
                                    .with_request_id(rid)
                                    .with_operation_id(op_id),
                                ));
                            }
                        }
                    }
                    return Err(RpcError::application(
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
                    ));
                }
            },
            _ => unreachable!(),
        }
    };

    if let Some(ready) = evaluate_manage_immediate(&initial_ask, args.wait_seconds) {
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
        let latest = {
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

        if let Some(ready) = evaluate_manage_terminal(&latest) {
            return serialize_manage_result(ready);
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

fn evaluate_manage_terminal(ask: &PersistedAskRecord) -> Option<GetResultResult> {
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
    if ask.delivery == "failed" {
        let code = match ask.delivery_host_code.as_deref() {
            Some("agent_blocked" | "blocked") => ErrorCode::Blocked,
            _ => ErrorCode::DeliveryFailed,
        };
        let err = PatmatError::new(
            code,
            format!(
                "Delivery of ask {} to {} failed; confirmed not delivered.",
                ask.id, ask.to_address
            ),
        )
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
    if ask.delivery == "unknown" {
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
    None
}

fn evaluate_manage_immediate(
    ask: &PersistedAskRecord,
    wait_seconds: u64,
) -> Option<GetResultResult> {
    if let Some(term) = evaluate_manage_terminal(ask) {
        return Some(term);
    }
    if wait_seconds == 0 {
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
        let unknown_code = PatmatError::new(ErrorCode::DeliveryUnknown, "stalled");
        assert_eq!(
            classify_delivery_error_state(&unknown_code),
            DeliveryState::Unknown
        );

        let unknown_cert = PatmatError::new(ErrorCode::HostUnavailable, "post-spawn wait error")
            .with_delivery(DeliveryCertainty::Unknown);
        assert_eq!(
            classify_delivery_error_state(&unknown_cert),
            DeliveryState::Unknown
        );

        let ipc_err = PatmatError::new(ErrorCode::IpcError, "broken pipe mid-call");
        assert_eq!(
            classify_delivery_error_state(&ipc_err),
            DeliveryState::Unknown
        );

        for pre_dispatch in [
            ErrorCode::MessageTooLarge,
            ErrorCode::Busy,
            ErrorCode::HostUnavailable,
            ErrorCode::Blocked,
            ErrorCode::DeliveryFailed,
        ] {
            let err = PatmatError::new(pre_dispatch, "refused before dispatch");
            assert_eq!(
                classify_delivery_error_state(&err),
                DeliveryState::Failed,
                "expected Failed for {pre_dispatch:?}"
            );
        }
    }

    #[test]
    fn mutation_guard_enter_enforces_dekker_seqcst_protocol() {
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
            uid: unsafe { libc::geteuid() },
            test_mode: true,
        };
        let store = patmat_store::Store::open(&state_dir, 1_000).unwrap();
        let exec_env = patmat_host::process::HostExecEnv::resolve("", None, None, false);
        let state = DaemonState::new("d_test".into(), 1_000, paths, store, exec_env);

        {
            let _g = MutationGuard::enter(&state).unwrap();
            assert_eq!(state.active_mutations.load(Ordering::SeqCst), 1);
        }
        assert_eq!(state.active_mutations.load(Ordering::SeqCst), 0);

        state.request_stop();
        let Err(err) = MutationGuard::enter(&state) else {
            panic!("expected DaemonStopping after request_stop");
        };
        assert_eq!(err.code, ErrorCode::DaemonStopping);
        assert_eq!(state.active_mutations.load(Ordering::SeqCst), 0);
    }
}
