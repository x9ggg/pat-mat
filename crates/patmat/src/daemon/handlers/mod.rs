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

use std::os::unix::io::RawFd;
use std::sync::Arc;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_proto::{ClientKind, Method, RpcError, RpcRequest, RpcResponse, rpc_code};

use crate::daemon::state::DaemonState;
use crate::sys::PeerCreds;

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
            | Method::Doctor
            | Method::ManageAuthorize
            | Method::ManagePair
            | Method::ManageUpgrade
            | Method::ManageConnections
            | Method::ManageRevoke
            | Method::ListAgents
            | Method::AskAgent
            | Method::GetResult
            | Method::CancelTask
    )
}

/// Dispatch a post-`hello` RPC request to the owning handler module.
pub fn dispatch(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    peer_fd: RawFd,
    req: RpcRequest,
) -> RpcResponse {
    let Some(method) = Method::parse(&req.method) else {
        return RpcResponse::err(
            req.id,
            RpcError::new(
                rpc_code::UNKNOWN_METHOD,
                format!("unknown method: {}", req.method),
            ),
        );
    };

    if matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp)
        && !is_allowed_for_management_client(method)
    {
        return RpcResponse::err(
            req.id,
            RpcError::application(
                &PatmatError::new(
                    ErrorCode::NotAuthorized,
                    format!(
                        "method '{}' is not permitted on management connections; use management endpoints (`list_agents`, `ask_agent`, `get_result`, `cancel_task`, `manage_*`).",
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
        Method::Me => me::handle_me(state, client_kind, peer, req.params),
        Method::Who => who::handle_who(state, client_kind, peer, req.params),
        Method::Card => card::handle_card(state, client_kind, peer, req.params),
        Method::Ask => ask::handle_ask(state, client_kind, peer, req.params),
        Method::Reply => reply::handle_reply(state, client_kind, peer, req.params),
        Method::GetResult => {
            if matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp)
                || req.params.get("auth").is_some()
            {
                manage::handle_manage_get_result(
                    state,
                    client_kind,
                    ipc_conn_id,
                    peer,
                    peer_fd,
                    req.params,
                )
            } else {
                get_result::handle_get_result(state, client_kind, peer, peer_fd, req.params)
            }
        }
        Method::Tell => tell::handle_tell(state, client_kind, peer, req.params),
        Method::Spawn => spawn::handle_spawn(state, peer, req.params),
        Method::Steer => steer::handle_steer(state, client_kind, peer, req.params),
        Method::Stop => stop::handle_stop(state, client_kind, peer, req.params),
        Method::Dismiss => dismiss::handle_dismiss(state, peer, req.params),
        Method::ReleaseReservation => {
            reservations::handle_release_reservation(state, peer, req.params)
        }
        Method::Peek => peek::handle_peek(state, client_kind, peer, req.params),
        Method::Answer => answer::handle_answer(state, client_kind, peer, req.params),
        Method::Presets => presets::handle_presets(state, client_kind, peer, req.params),
        Method::Doctor => doctor::handle_doctor(state, client_kind, peer, req.params),
        Method::ManageAuthorize => {
            manage::handle_manage_authorize(state, client_kind, ipc_conn_id, peer, req.params)
        }
        Method::ManagePair => {
            manage::handle_manage_pair(state, client_kind, ipc_conn_id, peer, req.params)
        }
        Method::ManageUpgrade => {
            manage::handle_manage_upgrade(state, client_kind, ipc_conn_id, peer, req.params)
        }
        Method::ManageConnections => {
            manage::handle_manage_connections(state, client_kind, ipc_conn_id, peer, req.params)
        }
        Method::ManageRevoke => {
            manage::handle_manage_revoke(state, client_kind, ipc_conn_id, peer, req.params)
        }
        Method::ListAgents => {
            manage::handle_list_agents(state, client_kind, ipc_conn_id, peer, req.params)
        }
        Method::AskAgent => {
            manage::handle_ask_agent(state, client_kind, ipc_conn_id, peer, req.params)
        }
        Method::CancelTask => {
            if matches!(client_kind, ClientKind::ManageCli | ClientKind::ManageMcp)
                || req.params.get("auth").is_some()
            {
                manage::handle_manage_cancel_task(
                    state,
                    client_kind,
                    ipc_conn_id,
                    peer,
                    req.params,
                )
            } else {
                cancel_task::handle_ordinary_cancel_task(state, client_kind, peer, req.params)
            }
        }
        Method::Selftest => crate::daemon::dsh::handle_selftest_dsh_rpc(
            state,
            client_kind,
            peer,
            peer_fd,
            req.params,
        ),
    };

    match result {
        Ok(val) => RpcResponse::ok(req.id, val),
        Err(err) => RpcResponse::err(req.id, err),
    }
}
