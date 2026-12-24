//! Per-command IPC handlers.
//!
//! Each command lives in its own module so downstream tickets (#7 `card`/`tell`, #8 `ask`/`reply`,
//! #9 `get_result`, #10 `spawn`/`dismiss`, #11 management, #12 `doctor`) can add handlers in
//! parallel with minimal edits to the dispatch table below.

pub mod answer;
pub mod ask;
pub mod cancel_task;
pub mod card;
pub mod control;
pub mod dismiss;
pub mod doctor;
pub mod get_result;
pub mod isolation;
pub mod manage;
pub mod manage_close;
pub mod manage_control;
pub mod manage_lifecycle;
pub mod me;
pub mod peek;
pub mod presets;
pub mod reply;
pub mod reservations;
pub mod spawn;
pub mod steer;
pub mod stop;
pub mod tell;
pub mod who;

use std::sync::Arc;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::transport::TransportChannel;
use patmat_proto::{ClientKind, Method, RpcError, RpcRequest, RpcResponse, rpc_code};
use serde_json::Value;

use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, PeerDisconnectProbe, RawIpcHandle};

/// Strict Phase 1 + Phase 2 RPC allowlist for `ClientKind::ManageCli | ClientKind::ManageMcp`
/// connections: ordinary collaboration and sub-agent lifecycle RPCs (`me`, `who`, `card`, `ask`,
/// `reply`, `tell`, `spawn`, `steer`, `stop`, `dismiss`, `release_reservation`, `peek`, `answer`,
/// `presets`, `daemon_stop`, `selftest`) MUST fail closed before touching host adapters or SQLite.
fn is_allowed_for_management_client(method: Method) -> bool {
    matches!(
        method,
        Method::Hello
            | Method::Ping
            | Method::DaemonStatus
            | Method::DaemonWorkInventory
            | Method::Doctor
            | Method::ManageAuthorize
            | Method::ManagePair
            | Method::ManageUpgrade
            | Method::ManageConnections
            | Method::ManageRevoke
            | Method::ListAgents
            | Method::AskAgent
            | Method::SendMessage
            | Method::StartAgent
            | Method::RenameAgent
            | Method::CloseAgent
            | Method::ListTasks
            | Method::PeekAgent
            | Method::InterruptAgent
            | Method::AnswerDialog
            | Method::GetResult
            | Method::CancelTask
            | Method::ResolveDelivery
    )
}

/// Shared method allowlist for ordinary non-direct transports (`PrivateFileRelay` and
/// `LoopbackHttp`). Management RPCs, `daemon_stop`, and `selftest` are NEVER permitted.
fn is_ordinary_collab_method(method: Method) -> bool {
    matches!(
        method,
        Method::Me
            | Method::Who
            | Method::Card
            | Method::Ask
            | Method::Reply
            | Method::Tell
            | Method::GetResult
            | Method::CancelTask
            | Method::Spawn
            | Method::Steer
            | Method::Stop
            | Method::Dismiss
            | Method::ReleaseReservation
            | Method::Peek
            | Method::Answer
            | Method::Presets
            | Method::Doctor
    )
}

/// True when `Method::Answer` parameters carry a `prompt_text` key (including explicit `null`,
/// fail-closed; valid choice-only `AnswerArgs` omits `prompt_text` via `skip_serializing_if`)
/// or malformed non-object `args`, which MUST strictly traverse direct local IPC (never private
/// file-relay or loopback HTTP).
pub(crate) fn answer_params_contain_prompt_text(params: &Value) -> bool {
    if params.get("prompt_text").is_some() {
        return true;
    }
    match params.get("args") {
        Some(Value::Object(map)) => map.contains_key("prompt_text"),
        // Fail closed for malformed non-object `args` on `Method::Answer` over non-direct transports.
        Some(_) => true,
        None => false,
    }
}

/// Shared redacted denial text for non-direct transports (`PrivateFileRelay` / `LoopbackHttp`),
/// returning a dedicated zero-persistence `NotAuthorized` message whenever `Method::Answer`
/// carries `prompt_text`.
pub(crate) fn non_direct_transport_denial_message(
    transport: TransportChannel,
    method: Option<Method>,
    method_name: &str,
    params: &Value,
) -> String {
    if method == Some(Method::Answer) && answer_params_contain_prompt_text(params) {
        format!(
            "prompt-bounded text answers are forbidden over {} to guarantee zero persistence; direct verifiable IPC is required.",
            transport.as_str()
        )
    } else {
        match transport {
            TransportChannel::PrivateFileRelay => format!(
                "method '{method_name}' is not permitted over private file-relay; global management, management sessions, and daemon control strictly require direct verifiable IPC."
            ),
            TransportChannel::LoopbackHttp => format!(
                "method '{method_name}' is not permitted over loopback network entry; global management, management sessions, and daemon control strictly require direct verifiable IPC."
            ),
            TransportChannel::DirectIpc => format!("method '{method_name}' is not permitted."),
        }
    }
}

/// True when operational logs MUST omit `byte_count` (`None`) so prompt-bounded `answer` /
/// `answer_dialog` payload byte lengths can never act as a persistence side channel.
pub(crate) fn should_redact_logged_byte_count(method: &str) -> bool {
    matches!(
        method,
        "answer" | "answer_dialog" | "tools/call:answer" | "tools/call:answer_dialog"
    )
}

/// Strict positive allowlist for restricted clients using private file-relay (Issue #48, ADR 0005):
/// - ONLY ordinary `ClientKind::Cli`, `ClientKind::Mcp`, or `ClientKind::Doctor` (NEVER
///   `ManageCli`, `ManageMcp`, `Selftest`).
/// - ONLY ordinary collaboration & already-permitted parent/child operations.
/// - NEVER management RPCs, NEVER `get_result` carrying management `auth`, NEVER `daemon_stop` or
///   `selftest`.
/// - NEVER `Method::Answer` carrying `prompt_text` (zero-persistence privacy boundary: restricted
///   dialog text MUST strictly traverse direct IPC in memory and never land in relay files).
pub fn is_allowed_on_private_relay(
    method: Method,
    params: &Value,
    client_kind: ClientKind,
) -> bool {
    if !matches!(
        client_kind,
        ClientKind::Cli | ClientKind::Mcp | ClientKind::Doctor
    ) {
        return false;
    }
    if params.get("auth").is_some() {
        return false;
    }
    if method == Method::Answer && answer_params_contain_prompt_text(params) {
        return false;
    }
    is_ordinary_collab_method(method)
}

/// Strict positive allowlist for the optional loopback-only network entry (Issue #48, ADR 0005):
/// - NEVER allows management clients, management operations, management sessions, `daemon_stop`,
///   or `selftest` (global management strictly requires direct kernel-verifiable local IPC).
/// - NEVER allows `Method::Answer` carrying `prompt_text` (zero-persistence privacy boundary:
///   prompt-bounded dialog text strictly requires direct verifiable local IPC).
pub fn is_allowed_on_loopback_http(
    method: Method,
    params: &Value,
    client_kind: ClientKind,
) -> bool {
    if !matches!(
        client_kind,
        ClientKind::Cli | ClientKind::Mcp | ClientKind::Doctor
    ) {
        return false;
    }
    if params.get("auth").is_some() {
        return false;
    }
    if method == Method::Answer && answer_params_contain_prompt_text(params) {
        return false;
    }
    matches!(method, Method::Ping | Method::DaemonStatus) || is_ordinary_collab_method(method)
}

/// Dispatch a post-`hello` RPC request arriving over direct local IPC.
pub fn dispatch(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    peer_fd: RawIpcHandle,
    req: RpcRequest,
) -> RpcResponse {
    dispatch_on_transport(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        &PeerDisconnectProbe::SocketFd(peer_fd),
        TransportChannel::DirectIpc,
        req,
    )
}

/// Unified transport-aware RPC dispatch enforcing shared authorization rules across Direct IPC,
/// Private File-Relay, and Loopback HTTP (Issue #48; ADR 0005).
pub fn dispatch_on_transport(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    disconnect: &PeerDisconnectProbe,
    transport: TransportChannel,
    req: RpcRequest,
) -> RpcResponse {
    let Some(method) = Method::parse(&req.method) else {
        // On non-direct transports, explicitly deny any management operation name (including
        // Phase 3 management tools not yet wired as standalone RPCs) with `not_authorized`
        // so probing management capabilities over relay/loopback always gets a crisp denial.
        if !transport.allows_management()
            && (patmat_proto::ManagementOperation::from_tool_name(&req.method).is_some()
                || req.method.starts_with("manage_"))
        {
            return RpcResponse::err(
                req.id,
                RpcError::application(
                    &PatmatError::new(
                        ErrorCode::NotAuthorized,
                        format!(
                            "management capability '{}' is forbidden over {}; global management requires a direct verifiable local IPC connection.",
                            req.method,
                            transport.as_str()
                        ),
                    )
                    .with_stage("auth"),
                ),
            );
        }
        return RpcResponse::err(
            req.id,
            RpcError::new(
                rpc_code::UNKNOWN_METHOD,
                format!("unknown method: {}", req.method),
            ),
        );
    };

    match transport {
        TransportChannel::DirectIpc => {}
        TransportChannel::PrivateFileRelay => {
            if !is_allowed_on_private_relay(method, &req.params, client_kind) {
                let msg = non_direct_transport_denial_message(
                    TransportChannel::PrivateFileRelay,
                    Some(method),
                    method.as_str(),
                    &req.params,
                );
                return RpcResponse::err(
                    req.id,
                    RpcError::application(
                        &PatmatError::new(ErrorCode::NotAuthorized, msg).with_stage("auth"),
                    ),
                );
            }
        }
        TransportChannel::LoopbackHttp => {
            if !is_allowed_on_loopback_http(method, &req.params, client_kind) {
                let msg = non_direct_transport_denial_message(
                    TransportChannel::LoopbackHttp,
                    Some(method),
                    method.as_str(),
                    &req.params,
                );
                return RpcResponse::err(
                    req.id,
                    RpcError::application(
                        &PatmatError::new(ErrorCode::NotAuthorized, msg).with_stage("auth"),
                    ),
                );
            }
        }
    }

    if matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp)
        && !is_allowed_for_management_client(method)
    {
        return RpcResponse::err(
            req.id,
            RpcError::application(
                &PatmatError::new(
                    ErrorCode::NotAuthorized,
                    format!(
                        "method '{}' is not permitted on management connections; use management endpoints (`list_agents`, `ask_agent`, `send_message`, `list_tasks`, `peek_agent`, `interrupt_agent`, `answer_dialog`, `start_agent`, `rename_agent`, `close_agent`, `get_result`, `cancel_task`, `resolve_delivery`, `manage_*`).",
                        method.as_str()
                    ),
                )
                .with_stage("auth"),
            ),
        );
    }

    let result = match method {
        Method::Hello => Err(RpcError::new(
            rpc_code::INVALID_REQUEST,
            "hello already completed on this connection",
        )),
        Method::Ping => control::handle_ping(),
        Method::DaemonStatus => control::handle_status(state),
        Method::DaemonStop => control::handle_stop(state, req.params),
        Method::DaemonWorkInventory => control::handle_work_inventory(state),
        Method::DaemonPrepareUninstall => control::handle_prepare_uninstall(state, req.params),
        Method::DaemonResumeQueue => control::handle_resume_queue(state, req.params),
        Method::Me => me::handle_me(state, client_kind, peer, req.params),
        Method::Who => who::handle_who(state, client_kind, peer, req.params),
        Method::Card => card::handle_card(state, client_kind, peer, req.params),
        Method::Ask => ask::handle_ask(state, client_kind, peer, req.params),
        Method::Reply => reply::handle_reply(state, client_kind, peer, req.params),
        Method::GetResult => {
            if matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp)
                || req.params.get("auth").is_some()
            {
                let Some(raw_fd) = disconnect.raw_socket_fd() else {
                    return RpcResponse::err(
                        req.id,
                        RpcError::application(
                            &PatmatError::new(
                                ErrorCode::AuthDenied,
                                "management get_result requires a direct verifiable IPC connection",
                            )
                            .with_stage("auth"),
                        ),
                    );
                };
                manage::handle_manage_get_result(
                    state,
                    client_kind,
                    ipc_conn_id,
                    peer,
                    raw_fd,
                    transport,
                    req.params,
                )
            } else {
                get_result::handle_get_result(state, client_kind, peer, disconnect, req.params)
            }
        }
        Method::Tell => tell::handle_tell(state, client_kind, peer, req.params),
        Method::Spawn => spawn::handle_spawn(state, client_kind, peer, req.params),
        Method::Steer => steer::handle_steer(state, client_kind, peer, req.params),
        Method::Stop => stop::handle_stop(state, client_kind, peer, req.params),
        Method::Dismiss => dismiss::handle_dismiss(state, client_kind, peer, req.params),
        Method::ReleaseReservation => {
            reservations::handle_release_reservation(state, peer, req.params)
        }
        Method::Peek => peek::handle_peek(state, client_kind, peer, req.params),
        Method::Answer => answer::handle_answer(state, client_kind, peer, req.params),
        Method::Presets => presets::handle_presets(state, client_kind, peer, req.params),
        Method::Doctor => doctor::handle_doctor(state, client_kind, peer, req.params),
        Method::ManageAuthorize => manage::handle_manage_authorize(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::ManagePair => {
            manage::handle_manage_pair(state, client_kind, ipc_conn_id, peer, transport, req.params)
        }
        Method::ManageUpgrade => manage::handle_manage_upgrade(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::ManageConnections => manage::handle_manage_connections(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::ManageRevoke => manage::handle_manage_revoke(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::ListAgents => {
            manage::handle_list_agents(state, client_kind, ipc_conn_id, peer, transport, req.params)
        }
        Method::AskAgent => {
            manage::handle_ask_agent(state, client_kind, ipc_conn_id, peer, transport, req.params)
        }
        Method::SendMessage => manage::handle_send_message(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::StartAgent => manage_lifecycle::handle_start_agent(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::RenameAgent => manage_lifecycle::handle_rename_agent(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::CloseAgent => manage_close::handle_close_agent(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::ListTasks => {
            manage::handle_list_tasks(state, client_kind, ipc_conn_id, peer, transport, req.params)
        }
        Method::PeekAgent => manage_control::handle_peek_agent(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::InterruptAgent => manage_control::handle_interrupt_agent(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::AnswerDialog => manage_control::handle_answer_dialog(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::CancelTask => {
            if matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp)
                || req.params.get("auth").is_some()
            {
                manage::handle_manage_cancel_task(
                    state,
                    client_kind,
                    ipc_conn_id,
                    peer,
                    transport,
                    req.params,
                )
            } else {
                cancel_task::handle_ordinary_cancel_task(state, client_kind, peer, req.params)
            }
        }
        Method::ResolveDelivery => manage::handle_resolve_delivery(
            state,
            client_kind,
            ipc_conn_id,
            peer,
            transport,
            req.params,
        ),
        Method::Selftest => {
            let Some(raw_fd) = disconnect.raw_socket_fd() else {
                return RpcResponse::err(
                    req.id,
                    RpcError::application(
                        &PatmatError::new(
                            ErrorCode::AuthDenied,
                            "selftest requires a direct verifiable IPC connection",
                        )
                        .with_stage("auth"),
                    ),
                );
            };
            crate::daemon::dsh::handle_selftest_dsh_rpc(
                state,
                client_kind,
                peer,
                raw_fd,
                req.params,
            )
        }
    };

    match result {
        Ok(val) => RpcResponse::ok(req.id, val),
        Err(err) => RpcResponse::err(req.id, err),
    }
}
