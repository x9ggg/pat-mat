//! JSON-RPC 2.0 envelopes, the `hello` handshake and the method payloads shared by client and
//! daemon. Request arguments reject unknown fields; readers ignore unknown response fields.

use patmat_core::answer::{AnswerStatus, PromptTextConstraint};
use patmat_core::close::{
    AffectedTaskOutcomeKind, CloseImpactReason, CloseItemOutcomeKind, CloseStatus,
};
use patmat_core::config::{AfterStartMode, ConfigValidationIssue};
use patmat_core::envelope::SubjectSource;
use patmat_core::evidence::{ManagedTurnOutcome, ManagedTurnState, SteerStatus, StopStatus};
use patmat_core::identity::{CallerClaims, HostKind};
use patmat_core::presets::{PresetClientStatus, PresetScopeFilter, PresetView};
use patmat_core::projection::{WaitingOn, format_elapsed_compact};
use patmat_core::queue::{
    AutoVerificationReport, ResolutionSource, ResolutionState, ResolveDeliveryAction,
};
use patmat_core::readiness::{ContextInjectionSummary, StartupIdentityStage};
use patmat_core::roster::{RosterMatchKind, RosterScope, tilde_path};
use patmat_core::screen::{InputState, ScreenAssessment, ScreenPromptKind};
use patmat_core::service::{
    DaemonStartMode, DaemonStopReason, LastDaemonError, PassiveHostSummary, QueueResumeGateRecord,
    UninstallWorkSummary,
};
use patmat_core::{ErrorCode, PatmatError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// IPC protocol revision. Independent of the database `user_version`.
pub const PROTO_VERSION: u32 = 1;

/// JSON-RPC error codes (rulings Q5).
pub mod rpc_code {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const UNKNOWN_METHOD: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL_ERROR: i64 = -32603;
    pub const PROTOCOL_MISMATCH: i64 = -32001;
    pub const AUTH_FAILURE: i64 = -32002;
    pub const APPLICATION_ERROR: i64 = -32003;
    pub const FRAME_TOO_LARGE: i64 = -32004;
}

/// IPC method names (rulings Q5). Later issues implement the remaining methods; an unimplemented
/// method answers `-32601`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    Hello,
    Ping,
    Me,
    Who,
    Card,
    Ask,
    Reply,
    Tell,
    GetResult,
    Spawn,
    Steer,
    Stop,
    Dismiss,
    ReleaseReservation,
    Peek,
    Answer,
    Presets,
    Doctor,
    DaemonStatus,
    DaemonStop,
    DaemonWorkInventory,
    DaemonPrepareUninstall,
    DaemonResumeQueue,
    ManageAuthorize,
    ManagePair,
    ManageUpgrade,
    ManageConnections,
    ManageRevoke,
    ListAgents,
    AskAgent,
    CancelTask,
    ResolveDelivery,
    SendMessage,
    StartAgent,
    RenameAgent,
    CloseAgent,
    ListTasks,
    PeekAgent,
    InterruptAgent,
    AnswerDialog,
    Selftest,
}

impl Method {
    pub const ALL: &'static [Method] = &[
        Method::Hello,
        Method::Ping,
        Method::Me,
        Method::Who,
        Method::Card,
        Method::Ask,
        Method::Reply,
        Method::Tell,
        Method::GetResult,
        Method::Spawn,
        Method::Steer,
        Method::Stop,
        Method::Dismiss,
        Method::ReleaseReservation,
        Method::Peek,
        Method::Answer,
        Method::Presets,
        Method::Doctor,
        Method::DaemonStatus,
        Method::DaemonStop,
        Method::DaemonWorkInventory,
        Method::DaemonPrepareUninstall,
        Method::DaemonResumeQueue,
        Method::ManageAuthorize,
        Method::ManagePair,
        Method::ManageUpgrade,
        Method::ManageConnections,
        Method::ManageRevoke,
        Method::ListAgents,
        Method::AskAgent,
        Method::CancelTask,
        Method::ResolveDelivery,
        Method::SendMessage,
        Method::StartAgent,
        Method::RenameAgent,
        Method::CloseAgent,
        Method::ListTasks,
        Method::PeekAgent,
        Method::InterruptAgent,
        Method::AnswerDialog,
        Method::Selftest,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Method::Hello => "hello",
            Method::Ping => "ping",
            Method::Me => "me",
            Method::Who => "who",
            Method::Card => "card",
            Method::Ask => "ask",
            Method::Reply => "reply",
            Method::Tell => "tell",
            Method::GetResult => "get_result",
            Method::Spawn => "spawn",
            Method::Steer => "steer",
            Method::Stop => "stop",
            Method::Dismiss => "dismiss",
            Method::ReleaseReservation => "release_reservation",
            Method::Peek => "peek",
            Method::Answer => "answer",
            Method::Presets => "presets",
            Method::Doctor => "doctor",
            Method::DaemonStatus => "daemon_status",
            Method::DaemonStop => "daemon_stop",
            Method::DaemonWorkInventory => "daemon_work_inventory",
            Method::DaemonPrepareUninstall => "daemon_prepare_uninstall",
            Method::DaemonResumeQueue => "daemon_resume_queue",
            Method::ManageAuthorize => "manage_authorize",
            Method::ManagePair => "manage_pair",
            Method::ManageUpgrade => "manage_upgrade",
            Method::ManageConnections => "manage_connections",
            Method::ManageRevoke => "manage_revoke",
            Method::ListAgents => "list_agents",
            Method::AskAgent => "ask_agent",
            Method::CancelTask => "cancel_task",
            Method::ResolveDelivery => "resolve_delivery",
            Method::SendMessage => "send_message",
            Method::StartAgent => "start_agent",
            Method::RenameAgent => "rename_agent",
            Method::CloseAgent => "close_agent",
            Method::ListTasks => "list_tasks",
            Method::PeekAgent => "peek_agent",
            Method::InterruptAgent => "interrupt_agent",
            Method::AnswerDialog => "answer_dialog",
            Method::Selftest => "selftest",
        }
    }

    pub fn parse(text: &str) -> Option<Method> {
        Method::ALL.iter().copied().find(|m| m.as_str() == text)
    }
}

/// `client_kind` selects protocol behavior and never establishes authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    Cli,
    Mcp,
    ManageCli,
    ManageMcp,
    Doctor,
    Selftest,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// An application failure carrying the Q20 error object.
    pub fn application(err: &PatmatError) -> Self {
        RpcError {
            code: rpc_code::APPLICATION_ERROR,
            message: err.message.clone(),
            data: serde_json::to_value(err).ok(),
        }
    }

    /// An application failure carrying the Q20 error object plus one structured extra payload
    /// field (e.g. `pending_item` for `pending_slot_occupied`). Standard [`Self::into_patmat_error`]
    /// continues to deserialize [`PatmatError`] cleanly while rich callers can read the extra field.
    pub fn application_with_extra(err: &PatmatError, extra_key: &str, extra_val: Value) -> Self {
        let mut data =
            serde_json::to_value(err).unwrap_or_else(|_| Value::Object(Default::default()));
        if let Some(obj) = data.as_object_mut() {
            obj.insert(extra_key.to_string(), extra_val);
        }
        RpcError {
            code: rpc_code::APPLICATION_ERROR,
            message: err.message.clone(),
            data: Some(data),
        }
    }

    /// Convert any RPC failure into the shared error model for CLI and MCP presentation.
    pub fn into_patmat_error(self) -> PatmatError {
        if self.code == rpc_code::APPLICATION_ERROR {
            if let Some(err) = self
                .data
                .and_then(|d| serde_json::from_value::<PatmatError>(d).ok())
            {
                return err;
            }
        }
        let code = match self.code {
            rpc_code::PROTOCOL_MISMATCH => ErrorCode::ProtocolMismatch,
            rpc_code::AUTH_FAILURE => ErrorCode::AuthDenied,
            rpc_code::INVALID_PARAMS => ErrorCode::InvalidArgument,
            rpc_code::UNKNOWN_METHOD => ErrorCode::CapabilityUnverified,
            _ => ErrorCode::IpcError,
        };
        PatmatError::new(code, self.message)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        RpcResponse {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, error: RpcError) -> Self {
        RpcResponse {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Parse one request frame. Batches, non-objects and wrong `jsonrpc` versions are rejected.
#[allow(clippy::result_large_err)]
pub fn parse_request(frame: &[u8]) -> Result<RpcRequest, RpcResponse> {
    let value: Value = serde_json::from_slice(frame).map_err(|e| {
        RpcResponse::err(
            Value::Null,
            RpcError::new(rpc_code::PARSE_ERROR, format!("parse error: {e}")),
        )
    })?;
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    if !value.is_object() {
        return Err(RpcResponse::err(
            id,
            RpcError::new(
                rpc_code::INVALID_REQUEST,
                "expected one JSON-RPC request object",
            ),
        ));
    }
    let req: RpcRequest = serde_json::from_value(value).map_err(|e| {
        RpcResponse::err(
            id.clone(),
            RpcError::new(rpc_code::INVALID_REQUEST, format!("invalid request: {e}")),
        )
    })?;
    if req.jsonrpc != "2.0" {
        return Err(RpcResponse::err(
            id,
            RpcError::new(rpc_code::INVALID_REQUEST, "jsonrpc must be \"2.0\""),
        ));
    }
    Ok(req)
}

/// Feature capability identifiers advertised by the daemon in `HelloResult.capabilities`
/// (Phase 2 #26). Clients MUST check required capabilities before sending new fields or relying
/// on new daemon behavior, and MUST fail closed with `ErrorCode::DaemonCapabilityUnsupported`
/// instead of silently dropping unsupported fields.
pub mod capability {
    /// `PatmatError` carries structured `recovery` and `retry_safe` fields.
    pub const STRUCTURED_ERROR_RECOVERY: &str = "error.recovery.v1";
    /// `herdr` and `hc` share unified error classification, status normalization, and zero-persistence.
    pub const HOST_ERROR_PARITY: &str = "host.error_parity.v1";
    /// Host adapters expose non-persisted screen input-state classification and interrupt primitives.
    pub const HOST_SCREEN_INPUT_STATE: &str = "host.input_state.v1";
    /// CLI `result` and `--wait` commands support `--body-only` with strict stdout/stderr separation.
    pub const RESULT_BODY_ONLY: &str = "result.body_only.v1";
    /// Strictly read-only `me` identity self-inspection (`Method::Me`) with zero SQLite/host writes (#21).
    pub const ME_READONLY: &str = "me.readonly.v1";
    /// Extended `who` / `find` query & scope filtering (`query`, `scope = peers|mine`) with match diagnostics (#21).
    pub const WHO_QUERY_V1: &str = "who.query.v1";
    /// Optional `[naming]` (`project-cli`) and `[card]` missing-card hint/strict policy (#21).
    pub const NAMING_CARD_POLICY: &str = "card.policy.v1";
    /// Main Agent explicit long-term cards (`card --remember` / `--forget`), conflict-safe
    /// auto-restore, and atomic rename with session locking (#22).
    pub const LONG_TERM_CARDS_V1: &str = "card.long_term.v1";
    /// Daemon supports `presets` listing/validation and `spawn --preset <name>` (#23).
    pub const PRESETS_V1: &str = "presets.v1";
    /// Daemon supports fine-grained CLI startup readiness, Q14 first-session initialization,
    /// hybrid non-intrusive context injection, verified Codex update-dialog skip, and persisted
    /// `after_start_states` (#24).
    pub const SPAWN_READINESS_V1: &str = "spawn.readiness.v1";
    /// Daemon supports `spawn` with initial prompt (`--prompt` / non-empty stdin / MCP `prompt`),
    /// `--no-prompt`, three-stage async lifecycle, and Turn-1 creation (`#27`).
    pub const SPAWN_INITIAL_PROMPT: &str = "spawn.initial_prompt.v1";
    /// Daemon supports ADR 0006 single-layer sub-agent isolation, `managed_turns` monotonic turn
    /// tracking, `result --child [--turn N]`, and `--wait` late-reply observation on
    /// `delivery_unknown` (`#27`).
    pub const MANAGED_TURNS_V1: &str = "managed.turns.v1";
    /// Daemon supports parent -> sub-agent `steer` follow-up instructions on open managed turns
    /// (`active` / `awaiting_reply`, four-state `injected` / `queued` / `unsupported` / `unknown`, `#29`).
    pub const STEER_V1: &str = "managed.steer.v1";
    /// Daemon supports parent -> sub-agent `stop` interruption, `stopping` mutual exclusion, and
    /// explicit `--turn N --abandon` termination on managed turns (`#29`; ADR 0006).
    pub const STOP_V1: &str = "managed.stop.v1";
    /// Daemon enforces atomic `spawn_reservations` concurrency quotas (default 4 per parent / 10
    /// global), normalized worktree write-task overlap warnings, and orphan visibility/manual
    /// cleanup (`#31`).
    pub const SPAWN_RESERVATIONS_V1: &str = "spawn.reservations.v1";
    /// Daemon supports read-only bounded `peek` (`Method::Peek`), monotonic compact sub-agent
    /// progress projections (`card_projections`), and unified progress display (`#28`).
    pub const PEEK_AND_PROGRESS_V1: &str = "peek.progress.v1";
    /// Daemon supports parent-only structured sub-agent dialog answering (`Method::Answer`) with
    /// ephemeral in-memory one-time `prompt_id` issuance in `peek` and zero persistence (`#30`).
    pub const MANAGED_ANSWER_V1: &str = "managed.answer.v1";
    /// Daemon supports parent-only prompt-bounded single-line text answering (`prompt_text`) on
    /// `Method::Answer` over direct IPC with zero persistence (Phase 3 Spec #78).
    pub const MANAGED_ANSWER_TEXT_V1: &str = "managed.answer.text.v1";
    /// Daemon supports per-target durable delivery queueing, crash-safe send claim, host-specific
    /// input protection, sub-agent busy reasons, and per-target pause on `delivery_unknown` (`#39`).
    pub const DELIVERY_QUEUE_V1: &str = "delivery.queue.v1";
    /// Daemon supports ordinary shared pending-slot dedup & explicit replace (`ask`/`tell`),
    /// atomic `cancel_task` (ordinary self-only + full management), and revocation-coupled queue
    /// cancellation (`#40`).
    pub const QUEUE_CONTROL_V1: &str = "delivery.queue_control.v1";
    /// Daemon enforces shared Phase 3 management provenance/scope authorization, per-client
    /// legacy-to-full desktop upgrade (`Method::ManageUpgrade`), ambiguous-provenance local
    /// confirmation, and enriched per-session `list_agents` discovery (`#35`).
    pub const MANAGEMENT_PHASE3_AUTH_V1: &str = "management.phase3_auth.v1";
    /// Daemon supports explicit kernel-bound continuous CLI management sessions with 15-minute
    /// idle timeout, non-renewing passive polling, and strict non-inheritance (`#35`).
    pub const MANAGEMENT_CLI_SESSION_V1: &str = "management.cli_session.v1";
    /// Client/library exposes four-desktop-client discovery, isolation, and credential-free
    /// registration plans & verification status (`#35`).
    pub const MANAGEMENT_DESKTOP_PLAN_V1: &str = "management.desktop_plan.v1";
    /// Daemon supports Phase 3 per-user service lifecycle state, manual-stop pause semantics,
    /// execution-side reattach descriptors, and pre-reinstall queue pause gates (`#47`).
    pub const SERVICE_LIFECYCLE_V1: &str = "service.lifecycle.v1";
    /// Daemon supports Phase 3 shared sub-agent turns between parent and management, `send_message`,
    /// `list_tasks`, Codex automatic result matching/reconciliation, and original-initiator
    /// success-notification suppression (`#43`).
    pub const SHARED_TURNS_RESULTS_V1: &str = "managed.shared_turns_results.v1";
    /// Daemon supports host-permitted private file-relay for restricted ordinary clients while
    /// keeping global management & sessions strictly on direct verifiable IPC (`#48`).
    pub const RESTRICTED_RELAY_V1: &str = "transport.restricted_relay.v1";
    /// Daemon supports optional loopback-only local network entry with bearer token, Host/Origin,
    /// and body-size enforcement (`#48`).
    pub const LOOPBACK_HTTP_V1: &str = "transport.loopback_http.v1";
    /// Daemon supports global management bounded screen peek (`peek_agent`), turn-scoped
    /// interruption (`interrupt_agent`), and one-shot structured dialog answering (`answer_dialog`)
    /// sharing per-instance locks, turn control, and zero-persistence invariants (`#37`).
    pub const MANAGEMENT_OBSERVE_CONTROL_V1: &str = "management.observe_control.v1";
    /// Daemon supports durable queue restart recovery, batch traceability, automatic
    /// `delivery_unknown` verification, and full-management `resolve_delivery` (`#42`).
    pub const DELIVERY_RECOVERY_V1: &str = "delivery.recovery.v1";
    /// Daemon supports full-management independent Main Agent launch (`start_agent`) and
    /// Main-Agent-only safe rename (`rename_agent`) (`#36`).
    pub const MANAGEMENT_START_RENAME_V1: &str = "management.start_rename.v1";
    /// Daemon supports full-management safe `close_agent` with verified idle direct close,
    /// zero-draft-leak impact snapshot confirmation/re-verification, cascade sub-agent cleanup,
    /// and confirmed parent-exit cleanup (`#38`).
    pub const MANAGEMENT_CLOSE_AGENT_V1: &str = "management.close_agent.v1";
    /// Daemon supports unified in-flight recovery, live uninstall work inventory & transition
    /// coordination, and explicit post-reinstall queue resume confirmation (`#46`).
    pub const INFLIGHT_RECOVERY_UNINSTALL_GUARD_V1: &str = "recovery.uninstall_guard.v1";
}

/// Capabilities actively supported and advertised by this daemon build.
pub const DAEMON_CAPABILITIES: &[&str] = &[
    capability::STRUCTURED_ERROR_RECOVERY,
    capability::HOST_ERROR_PARITY,
    capability::HOST_SCREEN_INPUT_STATE,
    capability::RESULT_BODY_ONLY,
    capability::ME_READONLY,
    capability::WHO_QUERY_V1,
    capability::NAMING_CARD_POLICY,
    capability::LONG_TERM_CARDS_V1,
    capability::PRESETS_V1,
    capability::SPAWN_READINESS_V1,
    capability::SPAWN_INITIAL_PROMPT,
    capability::MANAGED_TURNS_V1,
    capability::STEER_V1,
    capability::STOP_V1,
    capability::SPAWN_RESERVATIONS_V1,
    capability::PEEK_AND_PROGRESS_V1,
    capability::MANAGED_ANSWER_V1,
    capability::MANAGED_ANSWER_TEXT_V1,
    capability::DELIVERY_QUEUE_V1,
    capability::QUEUE_CONTROL_V1,
    capability::MANAGEMENT_PHASE3_AUTH_V1,
    capability::MANAGEMENT_CLI_SESSION_V1,
    capability::MANAGEMENT_DESKTOP_PLAN_V1,
    capability::SERVICE_LIFECYCLE_V1,
    capability::SHARED_TURNS_RESULTS_V1,
    capability::RESTRICTED_RELAY_V1,
    capability::LOOPBACK_HTTP_V1,
    capability::MANAGEMENT_OBSERVE_CONTROL_V1,
    capability::DELIVERY_RECOVERY_V1,
    capability::MANAGEMENT_START_RENAME_V1,
    capability::MANAGEMENT_CLOSE_AGENT_V1,
    capability::INFLIGHT_RECOVERY_UNINSTALL_GUARD_V1,
];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloParams {
    pub proto: u32,
    pub client_version: String,
    pub client_kind: ClientKind,
    /// Optional client capability list. Omitted on the wire when empty so legacy Phase 1
    /// daemons (`deny_unknown_fields`) accept the handshake in a single round-trip.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HelloResult {
    pub proto: u32,
    pub daemon_version: String,
    pub schema_version: i64,
    pub daemon_id: String,
    pub pid: u32,
    pub max_frame_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_binary_sha256: Option<String>,
    /// Capabilities advertised by the daemon. Defaults to empty when talking to a legacy
    /// Phase 1 daemon that does not emit this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

impl HelloResult {
    /// Returns true if the daemon advertised the given capability token during `hello`.
    pub fn supports(&self, cap: &str) -> bool {
        self.capabilities.iter().any(|c| c == cap)
    }

    /// Fail closed with `DaemonCapabilityUnsupported` (exit 12) if the daemon does not advertise
    /// `cap`, preventing clients from silently dropping unsupported new fields on older daemons.
    pub fn require_capability(&self, cap: &str, feature: &str) -> Result<(), PatmatError> {
        if self.supports(cap) {
            return Ok(());
        }
        Err(PatmatError::new(
            ErrorCode::DaemonCapabilityUnsupported,
            format!(
                "The running patmat daemon (v{}) does not support {feature} (missing capability '{cap}').",
                self.daemon_version
            ),
        )
        .with_stage("ipc")
        .normalized())
    }

    /// Fail closed if any capability in `caps` is missing from the daemon's `hello` handshake.
    pub fn require_all(&self, caps: &[&str], feature: &str) -> Result<(), PatmatError> {
        for cap in caps {
            self.require_capability(cap, feature)?;
        }
        Ok(())
    }
}

/// Parameters of every ordinary collaboration request: optional mutation `operation_id`, the caller's
/// claims, and method-specific arguments.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryParams<A> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    pub caller: CallerClaims,
    pub args: A,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_default_scope(scope: &RosterScope) -> bool {
    *scope == RosterScope::All
}

/// Arguments for the strictly read-only `me` IPC method (Issue #21).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeArgs {}

/// Caller card status returned by `me` (Issue #21).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeCardInfo {
    pub full_name: Option<String>,
    pub short: Option<String>,
    pub role: Option<String>,
    pub doing: Option<String>,
    pub complete: bool,
    #[serde(default)]
    pub missing_fields: Vec<String>,
}

/// Authoritative parent info for a sub-agent caller returned by `me` (Issue #21).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeParentInfo {
    pub instance_id: String,
    pub pane_id: Option<String>,
    pub address: Option<String>,
}

/// Monotonic compact progress projection metadata for a sub-agent (Phase 2 #28).
/// Strictly compact metadata ONLY; never carries raw or redacted screen excerpts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressProjectionInfo {
    pub instance_id: String,
    pub turn: i64,
    pub revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_state: Option<ManagedTurnState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<i64>,
    #[serde(default)]
    pub waiting_on: WaitingOn,
}

impl ProgressProjectionInfo {
    /// Compact human-readable progress string shared by `who --mine`, `me`, and `peek`.
    pub fn render_compact(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(lbl) = self.label.as_deref().filter(|s| !s.is_empty()) {
            parts.push(lbl.to_string());
        } else if self.turn > 0 {
            parts.push(format!("T{}", self.turn));
        }
        if let Some(ms) = self.elapsed_ms.filter(|&v| v >= 0) {
            if self.turn > 0 {
                parts.push(format_elapsed_compact(ms));
            }
        }
        if self.waiting_on != WaitingOn::None {
            parts.push(format!("wait:{}", self.waiting_on.as_str()));
        }
        parts.join(" · ")
    }
}

/// Live sub-agent owned by the caller returned by `me` (Issue #21, extended with `#28` progress).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeChildSummary {
    pub instance_id: String,
    pub pane_id: String,
    pub full_name: Option<String>,
    pub address: String,
    pub kind: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ProgressProjectionInfo>,
}

/// Strictly read-only identity self-inspection payload returned by IPC `me` (Issue #21).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MeResult {
    pub host: HostKind,
    pub session: SessionSummary,
    pub pane_id: String,
    pub instance_id: Option<String>,
    pub full_name: Option<String>,
    pub address: String,
    pub qualified_address: String,
    pub kind: String,
    pub status: String,
    pub cwd: Option<String>,
    pub identity_verified: bool,
    pub delivery_eligible: bool,
    /// `"main"` or `"sub_agent"`.
    pub agent_role: String,
    pub parent: Option<MeParentInfo>,
    #[serde(default)]
    pub children: Vec<MeChildSummary>,
    pub card: MeCardInfo,
    /// Exact host-normalized agent object (same shape as an entry in `who --json`).
    pub agent: Value,
    /// Current pat&mat sub-agent concurrency quota snapshot (strictly read-only, #31).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<SpawnCapacitySummary>,
    /// Unreleased orphan/attention spawn reservations visible for manual inspection (#31).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphan_reservations: Vec<SpawnReservationSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl MeResult {
    /// Human-readable identity self-inspection summary for CLI and MCP `me`.
    pub fn render_text(&self, home: &str) -> String {
        let short_part = match self.card.short.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => format!(" \"{s}\""),
            None => String::new(),
        };
        let cwd_str = self
            .cwd
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|p| tilde_path(p, home))
            .unwrap_or_else(|| "(unknown)".to_string());
        let role_str = self
            .card
            .role
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("(none)");
        let doing_str = self
            .card
            .doing
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("(none)");
        let session_label = match self.host {
            HostKind::Herdr => format!(
                "herdr/{}",
                self.session.name.as_deref().unwrap_or("default")
            ),
            HostKind::Hc => "hc/app".to_string(),
        };
        let role_desc = if self.agent_role == "sub_agent" {
            match self.parent.as_ref() {
                Some(p) => {
                    let target = p
                        .address
                        .as_deref()
                        .or(p.pane_id.as_deref())
                        .unwrap_or(&p.instance_id);
                    format!("sub-agent of {target}")
                }
                None => "sub-agent".to_string(),
            }
        } else {
            "main".to_string()
        };
        let verified = if self.identity_verified { "yes" } else { "no" };
        let card_status = if self.card.complete {
            "complete".to_string()
        } else {
            format!(
                "incomplete (missing: {})",
                self.card.missing_fields.join(", ")
            )
        };
        let mut lines = vec![
            format!(
                "me: {}{}  |  {}  |  {}  |  {}  |  role: {}  |  doing: {}",
                self.address, short_part, self.kind, self.status, cwd_str, role_str, doing_str
            ),
            format!(
                "address: {}  |  session: {}  |  type: {}  |  verified: {}  |  card: {}",
                self.qualified_address, session_label, role_desc, verified, card_status
            ),
        ];
        if !self.children.is_empty() {
            let child_list = self
                .children
                .iter()
                .map(|c| {
                    match c
                        .progress
                        .as_ref()
                        .map(ProgressProjectionInfo::render_compact)
                        .filter(|s| !s.is_empty())
                    {
                        Some(prog) => format!("{} ({}, {}, {})", c.address, c.kind, c.status, prog),
                        None => format!("{} ({}, {})", c.address, c.kind, c.status),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!(
                "sub-agents ({}): {}",
                self.children.len(),
                child_list
            ));
        }
        if self.agent_role == "main" {
            if let Some(ref cap) = self.capacity {
                if cap.parent_used > 0 || cap.orphan_count > 0 {
                    lines.push(cap.summary_line());
                }
            }
        }
        lines.join("\n")
    }
}

/// Arguments for `who` / `find`. Unfiltered calls serialize as `{}` for Phase 1 daemon compatibility.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhoArgs {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<String>,
    #[serde(default, skip_serializing_if = "is_default_scope")]
    pub scope: RosterScope,
    /// List unreleased orphan/attention spawn reservations & concurrency capacity (#31;
    /// requires `spawn.reservations.v1`, omitted on wire when false).
    #[serde(default, skip_serializing_if = "is_false")]
    pub orphans: bool,
}

impl WhoArgs {
    /// True when any Phase 2 #21 filter or query is active (requires `WHO_QUERY_V1`).
    pub fn has_filters(&self) -> bool {
        !self.query.is_empty() || self.scope != RosterScope::All
    }

    /// True when this `who` call requests Phase 2 #31 orphan reservation visibility
    /// (requires `SPAWN_RESERVATIONS_V1`).
    pub fn requires_reservations_cap(&self) -> bool {
        self.orphans
    }
}

/// Structured match entry returned by filtered `who` / `find` (Issue #21).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoMatch {
    pub pane_id: String,
    pub full_name: Option<String>,
    pub short: Option<String>,
    pub qualified_address: String,
    pub session_address: String,
    pub agent: String,
    pub status: String,
    pub cwd: Option<String>,
    pub role: Option<String>,
    pub doing: Option<String>,
    /// `"main"` or `"sub_agent"`.
    pub agent_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_pane_id: Option<String>,
    pub is_me: bool,
    pub duplicate_name: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_kind: Option<RosterMatchKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_fields: Vec<String>,
    /// Authoritative daemon-owned compact sub-agent progress projection (Phase 2 #28).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ProgressProjectionInfo>,
}

/// Concise summary of an available candidate when a search matches zero agents (Issue #21).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoCandidateSummary {
    pub pane_id: String,
    pub qualified_address: String,
    pub short: Option<String>,
    pub agent: String,
    pub cwd: Option<String>,
    pub role: Option<String>,
    pub doing: Option<String>,
    #[serde(default)]
    pub missing_card_fields: Vec<String>,
}

/// Structured explanation when a filtered `who` / `find` query matches zero agents (Issue #21).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoNoMatchInfo {
    pub reason: String,
    #[serde(default)]
    pub missing_info: Vec<String>,
    #[serde(default)]
    pub candidates: Vec<WhoCandidateSummary>,
    pub auto_dispatched: bool,
}

/// The verified workspace session a request was scoped to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub host: HostKind,
    pub name: Option<String>,
    pub endpoint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WhoResult {
    /// The ordinary roster in the existing host-normalized shape (`who --json` prints it verbatim).
    pub agents: Vec<Value>,
    /// The caller's own pane when the daemon identified it.
    pub me: Option<String>,
    pub session: SessionSummary,
    #[serde(default, skip_serializing_if = "is_default_scope")]
    pub scope: RosterScope,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<String>,
    #[serde(default)]
    pub matches: Vec<WhoMatch>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ambiguous: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_match: Option<WhoNoMatchInfo>,
    /// True when `who --orphans` was requested (#31).
    #[serde(default, skip_serializing_if = "is_false")]
    pub orphans_only: bool,
    /// Current pat&mat sub-agent concurrency quota snapshot (#31).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<SpawnCapacitySummary>,
    /// Unreleased orphan/attention spawn reservations visible for manual inspection & cleanup (#31).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphan_reservations: Vec<SpawnReservationSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Arguments for the `card` IPC method (Issue #7; rulings Q13).
/// Each optional field distinguishes omitted (`None` = keep existing) from empty (`Some("")` = clear).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doing: Option<String>,
    /// Explicitly save this Main Agent's `full_name` + `short` + `role` as a long-term card
    /// keyed by `(project_root, worktree_root, kind)` (Phase 2 #22). Omitted when false for
    /// Phase 1 daemon wire compatibility.
    #[serde(default, skip_serializing_if = "is_false")]
    pub remember: bool,
    /// Explicitly clear any saved long-term card for this Main Agent's
    /// `(project_root, worktree_root, kind)` (Phase 2 #22). Omitted when false for Phase 1
    /// daemon wire compatibility.
    #[serde(default, skip_serializing_if = "is_false")]
    pub forget: bool,
}

impl CardArgs {
    /// True when this `card` call requests a Phase 2 `#22` long-term card operation
    /// (`--remember` or `--forget`, requiring `capability::LONG_TERM_CARDS_V1`).
    pub fn uses_long_term_card(&self) -> bool {
        self.remember || self.forget
    }
}

/// Structured summary of an explicit long-term card mutation performed by `card --remember` or
/// `card --forget` (Phase 2 #22). Never includes `doing`, `instance_id`, or open requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongTermCardSummary {
    /// `"remembered"`, `"forgotten"`, or `"not_found"`.
    pub action: String,
    pub project_root: String,
    pub worktree_root: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// Result of the `card` IPC method.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CardResult {
    pub operation_id: String,
    pub instance_id: Option<String>,
    pub pane_id: String,
    pub full_name: String,
    pub short: Option<String>,
    pub role: Option<String>,
    pub doing: Option<String>,
    /// Exact host-normalized agent object read back after updating the card.
    pub agent: Value,
    pub session: SessionSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_term_card: Option<LongTermCardSummary>,
}

impl CardResult {
    /// Baseline one-line card confirmation printed by `patmat card`.
    pub fn cli_line(&self) -> String {
        let short_part = match self.short.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => format!(" \"{s}\""),
            None => String::new(),
        };
        let role = self
            .role
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("(none)");
        let doing = self
            .doing
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("(none)");
        let base = format!(
            "card: {}{}  |  role: {}  |  doing: {}",
            self.full_name, short_part, role, doing
        );
        match self.long_term_card.as_ref().map(|l| l.action.as_str()) {
            Some("remembered") => format!("{base}  [remembered]"),
            Some("forgotten") => format!("{base}  [forgotten]"),
            Some("not_found") => format!("{base}  [nothing to forget]"),
            _ => base,
        }
    }
}

/// Summary of an existing unstarted pending item occupying the caller's single ordinary pending
/// slot (`ask` / `tell`) to a target (Phase 3 Issue #40 AC1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSlotInfo {
    pub id: String,
    pub operation_id: String,
    pub message_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub body: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub body_is_escaped: bool,
    pub target_instance_id: String,
    pub target_address: String,
    pub queue_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defer_reason: Option<String>,
    pub created_at: i64,
    pub waited_ms: i64,
    pub waited_display: String,
}

impl PendingSlotInfo {
    /// Human-readable summary showing original id, kind, waited duration, optional subject, and
    /// full original content so the sender can decide whether to replace or cancel it.
    pub fn render_text(&self) -> String {
        let mut lines = vec![format!(
            "Existing queued {} {} → {} (waited: {}{}):",
            self.message_kind,
            self.id,
            self.target_address,
            self.waited_display,
            self.defer_reason
                .as_deref()
                .map(|r| format!(", reason: {r}"))
                .unwrap_or_default()
        )];
        if let Some(subj) = self.subject.as_deref().filter(|s| !s.is_empty()) {
            lines.push(format!("subject: {subj}"));
        }
        if self.body_is_escaped {
            lines.push(format!(
                "content (escaped legacy envelope preview):\n{}",
                self.body
            ));
        } else {
            lines.push(format!("content:\n{}", self.body));
        }
        lines.join("\n")
    }
}

/// Arguments for the `tell` IPC method (Issue #7; rulings Q13, Q14, Q17, Q19; extended in #40).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TellArgs {
    pub to: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub replace: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_id: Option<String>,
}

impl TellArgs {
    pub fn requires_queue_control_cap(&self) -> bool {
        self.replace || self.replace_id.is_some()
    }
}

/// Result of the `tell` IPC method.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TellResult {
    pub id: String,
    pub operation_id: String,
    pub from_instance_id: String,
    pub from_address: String,
    pub to_instance_id: String,
    pub to_pane_id: String,
    pub to_address: String,
    pub to_brief: String,
    pub delivery: String,
    pub execution: String,
    pub session: SessionSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Durable per-target queue state (`queued`, `sending`, `delivered`, `failed`,
    /// `delivery_unknown`, `cancelled`, `replaced`, `ended_target_gone`, #39/#40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_state: Option<String>,
    /// Canonical screen-text-free reason this notice was deferred while queued (#39).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defer_reason: Option<String>,
    /// Last delivery/readiness attempt timestamp in UTC ms (#39).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<i64>,
    /// Set when the target's queue is paused (e.g. `delivery_unknown`, #39 AC4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_paused_reason: Option<String>,
    /// Set when this `tell` explicitly replaced a previous unstarted queued message (#40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_id: Option<String>,
}

impl TellResult {
    /// Baseline one-line confirmation printed by `patmat tell` (distinguishes delivered vs queued).
    pub fn cli_line(&self) -> String {
        let rep_suffix = match self.replaced_id.as_deref() {
            Some(old) if !old.is_empty() => format!(" [replaced {old}]"),
            _ => String::new(),
        };
        if self.delivery == "queued" {
            let reason_suffix = match self.defer_reason.as_deref() {
                Some(r) if !r.is_empty() => format!(" ({r})"),
                _ => String::new(),
            };
            return format!(
                "Queued tell {} → {}{}{}. Will deliver automatically when target is safe idle.",
                self.id, self.to_brief, rep_suffix, reason_suffix
            );
        }
        format!(
            "Delivered tell {} → {}{}.",
            self.id, self.to_brief, rep_suffix
        )
    }
}

/// Arguments for the `ask` IPC method (Issue #8; rulings Q5, Q8, Q14, Q16, Q19; extended in #40).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskArgs {
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub body: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub replace: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_id: Option<String>,
}

impl AskArgs {
    pub fn requires_queue_control_cap(&self) -> bool {
        self.replace || self.replace_id.is_some()
    }
}

/// Arguments for the `reply` IPC method (Issue #8; rulings Q15, Q18, Q19, Q29).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyArgs {
    pub re: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub body: String,
    #[serde(default)]
    pub refuse: bool,
}

/// Original requester metadata in the Q16 standard request record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskFromInfo {
    #[serde(rename = "type")]
    pub from_type: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    pub address: String,
    #[serde(default)]
    pub pane_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Original recipient metadata in the Q16 standard request record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskToInfo {
    pub instance_id: String,
    pub host: HostKind,
    pub session_id: String,
    pub pane_id: String,
    pub address: String,
}

/// Committed final reply metadata in the Q16 standard request record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyInfo {
    pub kind: String,
    pub by_instance_id: String,
    pub by_address: String,
    pub body: String,
    pub saved_at: i64,
}

/// Matched automatic transcript result metadata (Phase 3 #43/#44; ADR 0007).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoResultInfo {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub saved_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
}

/// One persisted result revision in the auto-result / explicit-reply reconciliation trail (#43).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultRevisionInfo {
    pub revision_seq: i64,
    pub source: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub discrepancy_against_prev: bool,
    pub created_at: i64,
}

/// Reconciliation and discrepancy trace between automatic transcript output and explicit `reply` (#43).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultDiscrepancyInfo {
    pub detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notified_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revisions: Vec<ResultRevisionInfo>,
}

/// Persisted batch-membership traceability for merged ordinary peer batches (#41 / #42).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryBatchInfo {
    pub batch_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_marker: Option<String>,
    pub batch_size: i64,
    pub batch_index: i64,
}

/// Separate persisted resolution record for a `delivery_unknown` item (#42; ADR 0008).
///
/// Strictly separates original delivery evidence (`host_receipt_recorded` stays `false`,
/// `deliveries.state` stays `"unknown"`), automatic verification findings, explicit human
/// management choice, any linked re-dispatched new ID, and observed actual outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryResolutionInfo {
    pub resolution_state: ResolutionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_source: Option<ResolutionSource>,
    /// Always `false` for `delivery_unknown` records: human choice is NEVER forged as a host receipt.
    pub host_receipt_recorded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_host_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_verification: Option<AutoVerificationReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_checked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_decision: Option<ResolveDeliveryAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_operation_id: Option<String>,
    pub user_confirmed: bool,
    pub not_received_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redispatched_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redispatched_operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_outcome: Option<String>,
}

/// Standard Q16 request record shared by `ask`, `reply`, and (#9) `get_result`.
///
/// Independently records `delivery`, `execution`, `answer`, `acceptance`, and `notification`
/// (rulings Q16, Q17).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestRecord {
    pub id: String,
    pub operation_id: String,
    pub from: AskFromInfo,
    pub to: AskToInfo,
    pub subject: String,
    pub subject_source: SubjectSource,
    pub created_at: i64,
    pub delivery: String,
    pub execution: String,
    pub answer: String,
    pub acceptance: String,
    pub reply: Option<ReplyInfo>,
    pub notification: Option<String>,
    pub timed_out: bool,
    /// Monotonic 1-based managed turn number when this ask targets a parent's sub-agent (#27; ADR 0006).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    /// Managed turn lifecycle state (`active` / `awaiting_reply` / `stopping` / `closed`, #27; ADR 0006).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_state: Option<ManagedTurnState>,
    /// Terminal outcome once `turn_state == closed` (`answered` / `refused` / `interrupted` / `exited` / `abandoned`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    /// Distinct result classification separating `answered`, `refused`, `no_reply`, `empty_reply`,
    /// `read_failed`, `interrupted`, `clarification`, `no_output`, and `failed` (#27 AC3 / #43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_status: Option<String>,
    /// Durable per-target queue state (`queued`, `sending`, `delivered`, `failed`,
    /// `delivery_unknown`, `ended_target_gone`, #39).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_state: Option<String>,
    /// Canonical screen-text-free reason this request is deferred while queued (#39).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defer_reason: Option<String>,
    /// Last delivery/readiness attempt timestamp in UTC ms (#39).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<i64>,
    /// Set when the target's queue is paused (e.g. `delivery_unknown`, #39 AC4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_paused_reason: Option<String>,
    /// Replacement message ID when this queued request was explicitly replaced before delivery (#40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<String>,
    /// Cancellation reason when this queued request was cancelled before delivery (#40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_reason: Option<String>,
    /// High-level task kind (`peer_ask`, `parent_spawn_prompt`, `parent_child_ask`,
    /// `management_ask`, `management_send`, #43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_kind: Option<String>,
    /// Result completion mode (`explicit_reply` or `auto_result`, #43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_mode: Option<String>,
    /// Authoritative result source (`none`, `auto_transcript`, `explicit_reply`,
    /// `explicit_reply_corrected`, #43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_source: Option<String>,
    /// Truthful result availability (`pending`, `available`, `clarification`, `no_output`,
    /// `unmatched`, `failed`, `refused`, `interrupted`, `exited`, `abandoned`, #43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_availability: Option<String>,
    /// Automatically matched transcript result (preserved alongside explicit reply if corrected, #43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_result: Option<AutoResultInfo>,
    /// Discrepancy trace and revision history when auto-result and explicit reply both arrive (#43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discrepancy: Option<ResultDiscrepancyInfo>,
    /// Authoritative spawning parent instance ID when the target is a sub-agent (#43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_instance_id: Option<String>,
    /// Observed elapsed wall-clock milliseconds from creation to completion (or query time, #43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<i64>,
    /// Completion timestamp in UTC ms once answered/clarified/failed/interrupted (#43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<i64>,
    /// True when the original initiator's active query/wait suppressed an unstarted success
    /// notification (#43 AC4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_suppressed: Option<bool>,
    /// Separate `delivery_unknown` verification & resolution audit record (#42; ADR 0008).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_resolution: Option<DeliveryResolutionInfo>,
    /// Item-by-item merged batch membership metadata when sent inside a peer batch (#41/#42).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<DeliveryBatchInfo>,
    /// Original `delivery_unknown` message ID when this request was created via confirmed redispatch (#42).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_of_id: Option<String>,
}

impl RequestRecord {
    /// Return the authoritative result body (valid explicit `reply` always takes precedence over
    /// an earlier automatic transcript result, #43 AC3).
    pub fn authoritative_body(&self) -> Option<&str> {
        if let Some(ref r) = self.reply {
            return Some(r.body.as_str());
        }
        self.auto_result.as_ref().and_then(|a| a.body.as_deref())
    }
}

/// Result returned by the `ask` IPC method (Issue #8; rulings Q16, Q20; extended in #40).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskResult {
    #[serde(flatten)]
    pub record: RequestRecord,
    pub to_brief: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Set when this `ask` explicitly replaced a previous unstarted queued message (#40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_id: Option<String>,
}

impl AskResult {
    /// Baseline one-line confirmation printed by `patmat ask` (distinguishes delivered vs queued).
    pub fn cli_line(&self) -> String {
        let turn_suffix = match self.record.turn {
            Some(turn) => format!(" [turn {turn}]"),
            None => String::new(),
        };
        let rep_suffix = match self.replaced_id.as_deref() {
            Some(old) if !old.is_empty() => format!(" [replaced {old}]"),
            _ => String::new(),
        };
        if self.record.delivery == "queued" {
            let reason_suffix = match self.record.defer_reason.as_deref() {
                Some(r) if !r.is_empty() => format!(" ({r})"),
                _ => String::new(),
            };
            return format!(
                "Queued ask {} → {}{}{}{}. Will deliver automatically when target is safe idle; inspect with \"patmat result {}\".",
                self.record.id,
                self.to_brief,
                turn_suffix,
                rep_suffix,
                reason_suffix,
                self.record.id
            );
        }
        format!(
            "Delivered ask {} → {}{}{}. The reply will come back into this conversation as a new message starting with \"[pat&mat reply {}]\".",
            self.record.id, self.to_brief, turn_suffix, rep_suffix, self.record.id
        )
    }
}

/// Result returned by the `reply` IPC method (Issue #8; rulings Q15, Q16, Q18, Q20).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyResult {
    #[serde(flatten)]
    pub record: RequestRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_brief: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl ReplyResult {
    /// Human-facing confirmation printed by `patmat reply` (baseline phrase when delivered, Q18
    /// warning when saved durably without confirmed notification).
    pub fn cli_line(&self) -> String {
        if self.record.notification.as_deref() == Some("delivered") {
            format!(
                "Delivered reply {} → {}.",
                self.record.id,
                self.to_brief
                    .as_deref()
                    .unwrap_or(&self.record.from.address)
            )
        } else if self.record.notification.as_deref() == Some("pending") {
            format!(
                "Saved reply {}. Notification pending; will deliver once {} is idle.",
                self.record.id,
                self.to_brief
                    .as_deref()
                    .unwrap_or(&self.record.from.address)
            )
        } else if self.record.from.from_type == "management" {
            format!(
                "Saved reply {}. The management requester can retrieve it with patmat result {}.",
                self.record.id, self.record.id
            )
        } else {
            format!(
                "Saved reply {}. Notification failed. The requester can retrieve it with patmat result {}.",
                self.record.id, self.record.id
            )
        }
    }
}

/// Maximum bounded wait duration in seconds (rulings Q16).
pub const MAX_WAIT_SECONDS: u64 = 3_600;

/// Arguments for the `get_result` IPC method (Issue #9 & Phase 2 #27; rulings Q5, Q16, Q17, Q20).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetResultArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// Sub-agent selector (`instance_id`, `full_name`, `full_name@pane`, or `pane_id`) for
    /// parent-owned managed-turn queries (`managed.turns.v1`, #27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child: Option<String>,
    /// Optional 1-based managed turn number (`--turn N`); defaults to the latest turn when omitted (#27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    #[serde(default)]
    pub wait_seconds: u64,
}

impl GetResultArgs {
    /// True when this query relies on Phase 2 #27 managed-turn selectors (`managed.turns.v1`).
    pub fn requires_managed_turns_cap(&self) -> bool {
        self.child.is_some() || self.turn.is_some()
    }
}

/// Result returned by the `get_result` IPC method (Issue #9; rulings Q16, Q17, Q20).
///
/// Always carries the durable [`RequestRecord`]. When the outcome is a non-zero exit category
/// (`delivery_failed`/`blocked` exit 6, `delivery_unknown` exit 7, `wait_timeout` exit 8),
/// `error` carries the canonical Q20 structured error alongside the preserved record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetResultResult {
    #[serde(flatten)]
    pub record: RequestRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PatmatError>,
}

impl RequestRecord {
    /// Human-readable multi-line summary showing independent delivery, execution, answer,
    /// acceptance, and notification states plus the final reply body when saved (rulings Q16, Q17).
    pub fn render_text(&self) -> String {
        let notif = self.notification.as_deref().unwrap_or("none");
        let subject_src = match self.subject_source {
            SubjectSource::Explicit => "explicit",
            SubjectSource::Summary => "summary",
        };
        let mut lines = vec![
            format!("ask: {}", self.id),
            format!(
                "from: {}  to: {} ({})",
                self.from.address,
                self.to.address,
                self.to.host.as_str()
            ),
            format!("subject: {} ({subject_src})", self.subject),
            format!(
                "delivery: {}  execution: {}  answer: {}  acceptance: {}  notification: {}",
                self.delivery, self.execution, self.answer, self.acceptance, notif
            ),
        ];
        if let Some(turn) = self.turn {
            let mut turn_line = format!("turn: {turn}");
            if let Some(ts) = self.turn_state {
                turn_line.push_str(&format!("  turn_state: {}", ts.as_str()));
            }
            if let Some(out) = self.terminal_outcome {
                turn_line.push_str(&format!("  terminal_outcome: {}", out.as_str()));
            }
            if let Some(ref rs) = self.result_status {
                turn_line.push_str(&format!("  result_status: {rs}"));
            }
            lines.push(turn_line);
        }
        if self.defer_reason.is_some()
            || self.target_paused_reason.is_some()
            || self.replaced_by.is_some()
            || self.cancel_reason.is_some()
            || matches!(
                self.queue_state.as_deref(),
                Some(
                    "queued"
                        | "sending"
                        | "cancelled"
                        | "replaced"
                        | "ended_target_gone"
                        | "delivery_unknown"
                )
            )
        {
            let mut qparts = Vec::new();
            if let Some(ref qs) = self.queue_state {
                qparts.push(format!("queue: {qs}"));
            }
            if let Some(ref dr) = self.defer_reason {
                qparts.push(format!("defer_reason: {dr}"));
            }
            if let Some(ref pr) = self.target_paused_reason {
                qparts.push(format!("target_paused: {pr}"));
            }
            if let Some(ref rb) = self.replaced_by {
                qparts.push(format!("replaced_by: {rb}"));
            }
            if let Some(ref cr) = self.cancel_reason {
                qparts.push(format!("cancel_reason: {cr}"));
            }
            if !qparts.is_empty() {
                lines.push(qparts.join("  "));
            }
        }
        if let Some(ref res) = self.delivery_resolution {
            let mut dparts = vec![format!("resolution: {}", res.resolution_state.as_str())];
            if let Some(src) = res.resolution_source {
                dparts.push(format!("source: {}", src.as_str()));
            }
            if let Some(act) = res.human_decision {
                dparts.push(format!("decision: {}", act.as_str()));
            }
            if let Some(ref rid) = res.redispatched_id {
                dparts.push(format!("redispatched_id: {rid}"));
            }
            if let Some(ref out) = res.actual_outcome {
                dparts.push(format!("outcome: {out}"));
            }
            lines.push(dparts.join("  "));
        }
        if let Some(ref orig_id) = self.retry_of_id {
            lines.push(format!("retry_of_id: {orig_id}"));
        }
        if let Some(ref batch) = self.batch {
            lines.push(format!(
                "batch: {} ({}/{})",
                batch.batch_id, batch.batch_index, batch.batch_size
            ));
        }
        if self.auto_result.is_some()
            || self.discrepancy.is_some()
            || matches!(
                self.result_availability.as_deref(),
                Some("clarification" | "refused" | "no_output" | "unmatched" | "failed")
            )
        {
            let mut rparts = Vec::new();
            if let Some(ref src) = self.result_source {
                rparts.push(format!("result_source: {src}"));
            }
            if let Some(ref avail) = self.result_availability {
                rparts.push(format!("result_availability: {avail}"));
            }
            if let Some(ref auto) = self.auto_result {
                if let Some(ref tsrc) = auto.source {
                    rparts.push(format!("transcript_source: {tsrc}"));
                }
                if let Some(dur) = auto.duration_ms {
                    rparts.push(format!("turn_duration_ms: {dur}"));
                }
            }
            if let Some(elapsed) = self.elapsed_ms {
                rparts.push(format!("elapsed_ms: {elapsed}"));
            }
            if !rparts.is_empty() {
                lines.push(rparts.join("  "));
            }
        }
        if let Some(reply) = &self.reply {
            lines.push(format!("reply ({}, by {}):", reply.kind, reply.by_address));
            lines.push(reply.body.clone());
            if let Some(ref disc) = self.discrepancy {
                if disc.detected {
                    lines.push(format!(
                        "discrepancy: explicit reply superseded earlier auto_result (revisions={})",
                        disc.revisions.len()
                    ));
                }
            }
        } else if let Some(auto) = &self.auto_result {
            lines.push(format!("auto_result ({}):", auto.kind));
            if let Some(ref body) = auto.body {
                if !body.is_empty() {
                    lines.push(body.clone());
                }
            }
        }
        lines.join("\n")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonStopParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<DaemonStopReason>,
}

/// Strictly read-only live active-work inventory returned by `daemon_work_inventory` (#46 AC3/AC4;
/// FIX-05 × FIX-10; FIX-23).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonWorkInventoryResult {
    pub work: UninstallWorkSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_queue_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_notification_seq: Option<i64>,
    #[serde(default)]
    pub pending_notification_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_resume_gate: Option<QueueResumeGateRecord>,
}

/// Parameters for `daemon_prepare_uninstall` (#46 AC3/AC4): atomically re-verifies live active
/// work under the daemon's queue-gate lock before uninstall proceeds, and arms
/// `queue-resume-gate.json` when proceeding without `--purge-data`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonPrepareUninstallParams {
    #[serde(default)]
    pub continue_with_active_work: bool,
    #[serde(default)]
    pub purge_data: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonPrepareUninstallResult {
    pub allowed: bool,
    pub work: UninstallWorkSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_queue_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_notification_seq: Option<i64>,
    #[serde(default)]
    pub pending_notification_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_resume_gate: Option<QueueResumeGateRecord>,
}

/// Parameters for `daemon_resume_queue` (#46 AC3/AC4; ADR 0009, Q31).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonResumeQueueParams {
    #[serde(default)]
    pub confirm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
}

/// Outcome of inspecting or explicitly confirming resumption of the pre-reinstall queue pause gate.
/// Invariant: `unknown_deliveries_remain_isolated` is ALWAYS `true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonResumeQueueResult {
    pub confirmed: bool,
    pub already_resumed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resumed_targets: Vec<String>,
    pub resumed_queued_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resumed_queued_ids: Vec<String>,
    pub excluded_revoked_count: usize,
    pub excluded_ended_count: usize,
    pub isolated_delivery_unknown_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub isolated_delivery_unknown_ids: Vec<String>,
    pub unknown_deliveries_remain_isolated: bool,
    #[serde(default)]
    pub resumed_notification_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resumed_notification_seqs: Vec<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resumed_notification_targets: Vec<String>,
    #[serde(default)]
    pub excluded_ended_notification_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_ended_notification_seqs: Vec<i64>,
    #[serde(default)]
    pub paused_target_notification_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paused_target_notification_seqs: Vec<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_resume_gate: Option<QueueResumeGateRecord>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DaemonStatusResult {
    pub daemon_id: String,
    pub pid: u32,
    pub proto: u32,
    pub daemon_version: String,
    pub schema_version: i64,
    pub started_at_ms: i64,
    pub socket: String,
    pub state_dir: String,
    pub test_mode: bool,
    pub active_connections: usize,
    #[serde(default)]
    pub active_waiters: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_mode: Option<DaemonStartMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_by_manual_stop: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available_hosts: Vec<PassiveHostSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<LastDaemonError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_paused_pending_confirm: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserved_exec_handles: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reattach_decisions: Vec<patmat_core::reattach::ReattachDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loopback_listen_addr: Option<String>,
}

/// Arguments for the `spawn` RPC method (rulings Q24, Q25 & Phase 2 #23, #27).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnArgs {
    /// Explicit CLI kind; optional when `preset` supplies a default CLI kind.
    #[serde(default)]
    pub kind: String,
    /// Optional named sub-agent preset (`presets.v1`, #23). Omitted when `None` for Phase 1 compat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Optional initial task prompt to dispatch as managed turn 1 (`spawn.initial_prompt.v1`, #27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// Optional single-line subject for the Turn-1 initial ask (`spawn.initial_prompt.v1`, #27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Explicit opt-out of initial prompt (`--no-prompt`, `spawn.initial_prompt.v1`, #27).
    /// Omitted on wire when `false` for Phase 1 daemon compatibility.
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_prompt: bool,
}

impl SpawnArgs {
    /// True when this call uses Phase 2 #27 initial-prompt flags (`spawn.initial_prompt.v1`).
    pub fn requires_initial_prompt_cap(&self) -> bool {
        self.prompt.is_some() || self.subject.is_some() || self.no_prompt
    }
}

/// Three-stage lifecycle status of a `spawn` operation (Phase 2 #27; ADR 0006):
/// `admitted` (`operation_id`) -> `created` (`child_instance_id`) -> initial prompt conclusion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpawnStage {
    Admitted,
    Created,
    InitialPromptDelivered,
    InitialPromptFailed,
    InitialPromptUnknown,
}

impl SpawnStage {
    pub fn as_str(self) -> &'static str {
        match self {
            SpawnStage::Admitted => "admitted",
            SpawnStage::Created => "created",
            SpawnStage::InitialPromptDelivered => "initial_prompt_delivered",
            SpawnStage::InitialPromptFailed => "initial_prompt_failed",
            SpawnStage::InitialPromptUnknown => "initial_prompt_unknown",
        }
    }
}

/// Observed readiness after spawning a child agent (rulings Q24 & Phase 2 #24).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpawnReadiness {
    Ready,
    IdentityPending,
    Blocked,
    Working,
    InputBusy,
    Unknown,
}

/// Persist-safe summary of a child's `after_start` action (`post_start_once` / `first_prompt_prefix`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfterStartSummary {
    pub mode: AfterStartMode,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Current pat&mat sub-agent concurrency quota usage & remaining capacity (Phase 2 #31).
/// Strictly scoped to sub-agents started via pat&mat (never counts native CLI subtasks or Main Agents).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnCapacitySummary {
    pub parent_used: usize,
    pub parent_limit: usize,
    pub parent_remaining: usize,
    pub global_used: usize,
    pub global_limit: usize,
    pub global_remaining: usize,
    pub orphan_count: usize,
    /// Always `"patmat_subagents_only"`.
    pub scope: String,
}

impl SpawnCapacitySummary {
    pub const SCOPE_PATMAT_SUBAGENTS_ONLY: &'static str = "patmat_subagents_only";

    /// Compact single-line human-readable capacity summary.
    pub fn summary_line(&self) -> String {
        let orphan_part = if self.orphan_count > 0 {
            format!(", {} orphan(s)", self.orphan_count)
        } else {
            String::new()
        };
        format!(
            "Capacity (pat&mat sub-agents only; native CLI subtasks excluded): parent {}/{} ({} remaining), global {}/{} ({} remaining{orphan_part}).",
            self.parent_used,
            self.parent_limit,
            self.parent_remaining,
            self.global_used,
            self.global_limit,
            self.global_remaining,
        )
    }
}

/// Read-only view of one unreleased `spawn_reservations` entry (Phase 2 #31).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnReservationSummary {
    pub reservation_id: String,
    pub operation_id: String,
    pub parent_instance_id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pane_id: Option<String>,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<String>,
    pub is_write_task: bool,
    pub state: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub owned_by_caller: bool,
    pub parent_ended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_on_host: Option<bool>,
}

/// Result returned by the `spawn` RPC method.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnResult {
    pub operation_id: String,
    pub host: HostKind,
    pub session_id: String,
    pub parent_instance_id: String,
    pub child_instance_id: String,
    pub full_name: String,
    pub kind: String,
    pub display_name: String,
    pub pane_id: String,
    pub tab_id: Option<String>,
    pub cwd: String,
    pub readiness: SpawnReadiness,
    pub message: String,
    /// Optional initial ask ID when the daemon supports `spawn.initial_prompt.v1` (#27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_ask_id: Option<String>,
    /// Three-stage lifecycle outcome (`created` / `initial_prompt_delivered` / `initial_prompt_failed` / `initial_prompt_unknown`, #27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<SpawnStage>,
    /// Managed turn number for the initial prompt (`Some(1)` when Turn 1 was admitted and remains open/delivered, #27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_turn: Option<i64>,
    /// Delivery certainty of the initial prompt (`delivered` / `failed` / `unknown`, #27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_delivery: Option<String>,
    /// Durable Turn-1 `RequestRecord` when an initial prompt was admitted (#27).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_ask: Option<RequestRecord>,
    /// Structured error when the child was created (Stage 2 succeeded) but Turn-1 initial prompt
    /// failed or ended with uncertain delivery (Stage 3, #27). Child address is preserved above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_prompt_error: Option<PatmatError>,
    /// Preset name applied during spawn, if `--preset` was used (#23).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// Final expanded CLI arguments passed to the spawned agent binary (#23).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effective_args: Vec<String>,
    /// Four-state startup identity & input-safety stage (#24 Q14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_stage: Option<StartupIdentityStage>,
    /// Observed tri-state input box status (`empty` / `nonempty` / `unknown`, #24).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_state: Option<InputState>,
    /// Blocking interactive prompt kind when stopped at a dialog (#24; zero screen text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_prompt: Option<ScreenPromptKind>,
    /// True when the CLI or a native background subagent/Swarm is still working (#24).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_working: Option<bool>,
    /// True when a verified Codex update dialog was safely skipped during startup (#24).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_dialog_skipped: Option<bool>,
    /// Hybrid non-intrusive context injection outcome metadata (#24).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_injection: Option<ContextInjectionSummary>,
    /// Persisted `after_start` action outcome summary, if configured (#24).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_start: Option<AfterStartSummary>,
    /// Atomic `spawn_reservations` row ID allocated before launch (#31).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation_id: Option<String>,
    /// Normalized worktree root path recorded for overlap detection (#31).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<String>,
    /// Whether this spawn was classified as a write-capable task (`false` for read-only presets/flags, #31).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_write_task: Option<bool>,
    /// Post-spawn per-parent & global sub-agent concurrency capacity snapshot (#31).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<SpawnCapacitySummary>,
    /// Non-blocking launch warnings (e.g. missing card hint, elevated custom preset, or worktree overlap).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Parameters for IPC `presets` listing and config validation (Phase 2 #23).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresetsParams {
    /// Optional caller claims when running inside a host; `None` in an ordinary terminal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<CallerClaims>,
    #[serde(default)]
    pub scope: PresetScopeFilter,
    #[serde(default)]
    pub validate: bool,
}

/// Result returned by the `presets` IPC method (Phase 2 #23).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetsResult {
    pub config_path: String,
    pub config_exists: bool,
    pub valid: bool,
    pub scope: PresetScopeFilter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_host: Option<HostKind>,
    pub presets: Vec<PresetView>,
    pub clients: Vec<PresetClientStatus>,
    #[serde(default)]
    pub issues: Vec<ConfigValidationIssue>,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Structured error when `valid == false` (accompanies `issues` while preserving config file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PatmatError>,
}

/// Default confirmation timeout for `stop` in seconds (aligns with `hc interrupt --timeout 5`).
pub const DEFAULT_STOP_TIMEOUT_SECONDS: u64 = 5;
/// Maximum confirmation timeout for `stop` in seconds.
pub const MAX_STOP_TIMEOUT_SECONDS: u64 = 30;

/// Arguments for the `steer` RPC method (Phase 2 Issue #29).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteerArgs {
    pub child: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    pub body: String,
}

/// Result returned by the `steer` RPC method (Phase 2 Issue #29).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteerResult {
    pub operation_id: String,
    pub ask_id: String,
    pub turn: i64,
    pub turn_state: ManagedTurnState,
    pub steer_status: SteerStatus,
    pub host: HostKind,
    pub session_id: String,
    pub parent_instance_id: String,
    pub child_instance_id: String,
    pub child_address: String,
    pub pane_id: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PatmatError>,
}

/// Arguments for the `stop` RPC method (Phase 2 Issue #29; ADR 0006).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopArgs {
    pub child: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub abandon: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
}

/// Result returned by the `stop` RPC method (Phase 2 Issue #29; ADR 0006).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopResult {
    pub operation_id: String,
    pub ask_id: String,
    pub turn: i64,
    pub turn_state: ManagedTurnState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    pub stop_status: StopStatus,
    pub host: HostKind,
    pub session_id: String,
    pub parent_instance_id: String,
    pub child_instance_id: String,
    pub child_address: String,
    pub pane_id: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PatmatError>,
}

/// Arguments for the `dismiss` RPC method (rulings Q24).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DismissArgs {
    pub full_name: String,
    #[serde(default)]
    pub force: bool,
}

/// Arguments for the strictly read-only bounded `peek` IPC method (Phase 2 #28).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeekArgs {
    /// Sub-agent target owned by the caller (`full_name`, `full_name@pane`, unique short label,
    /// `pane_id`, or `instance_id`).
    pub child: String,
    /// Optional trailing screen line count (default 30, bounded to 1..=200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<usize>,
}

/// Host-specific instructions for handing a blocked sub-agent prompt directly to the human user
/// (Phase 2 #30).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanHandoffPath {
    pub host: HostKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_name: Option<String>,
    pub pane_id: String,
    pub address: String,
    pub summary: String,
    pub inspect_command: String,
}

/// Structured blocking-dialog classification returned by `peek` and `still_blocked` `answer`
/// responses (Phase 2 #28 & #30).
///
/// `prompt_id`, `prompt_generation`, `allowed_actions`, and `expires_at` live strictly in daemon
/// memory and are populated ONLY when `parent_answerable == true && !requires_human`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeekBlockingPrompt {
    pub kind: ScreenPromptKind,
    pub requires_human: bool,
    pub parent_answerable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_answerable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_start: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_end: Option<usize>,
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_actions: Vec<String>,
    /// Optional single-line text capability present ONLY for recognized prompt-bounded text dialogs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_input: Option<PromptTextConstraint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_handoff: Option<HumanHandoffPath>,
}

/// Ephemeral in-memory response returned by IPC `peek` (Phase 2 #28).
/// NEVER persisted to SQLite (`operations`, `card_projections`), WAL, logs, or backups.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeekResult {
    pub host: HostKind,
    pub session: SessionSummary,
    pub child_instance_id: String,
    pub parent_instance_id: String,
    pub pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<String>,
    pub address: String,
    pub kind: String,
    pub host_status: String,
    pub supports_screen_ansi: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_state: Option<ManagedTurnState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<i64>,
    pub waiting_on: WaitingOn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ProgressProjectionInfo>,
    pub screen: ScreenAssessment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking: Option<PeekBlockingPrompt>,
    pub summary: String,
    pub requested_lines: usize,
    pub returned_lines: usize,
    pub total_lines: usize,
    pub truncated: bool,
    pub lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl PeekResult {
    /// Human-readable bounded preview summary for CLI and MCP `peek`.
    pub fn render_text(&self) -> String {
        let short_part = match self.short.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => format!(" \"{s}\""),
            None => String::new(),
        };
        let turn_part = match self.turn {
            Some(t) => {
                let st = self
                    .turn_state
                    .map(ManagedTurnState::as_str)
                    .unwrap_or("unknown");
                match self.elapsed_ms {
                    Some(ms) => format!("turn {t} ({st}, {})", format_elapsed_compact(ms)),
                    None => format!("turn {t} ({st})"),
                }
            }
            None => "no managed turn".to_string(),
        };
        let ansi = if self.supports_screen_ansi {
            "yes"
        } else {
            "no"
        };
        let trunc = if self.truncated { " (truncated)" } else { "" };
        let mut out = vec![
            format!(
                "peek: {}{} ({}, {})  |  {}  |  waiting_on: {}",
                self.address,
                short_part,
                self.kind,
                self.host_status,
                turn_part,
                self.waiting_on.as_str()
            ),
            format!("summary: {}", self.summary),
            format!(
                "screen: input={}  prompt={}  ansi={}  lines={}/{}{}",
                self.screen.input_state.as_str(),
                self.screen.prompt_kind.as_str(),
                ansi,
                self.returned_lines,
                self.total_lines,
                trunc
            ),
        ];
        if let Some(blk) = &self.blocking {
            let range = match (blk.line_start, blk.line_end) {
                (Some(s), Some(e)) if s == e => format!(" (line {s})"),
                (Some(s), Some(e)) => format!(" (lines {s}-{e})"),
                _ => String::new(),
            };
            out.push(format!(
                "blocking: {} at {}{}  |  requires_human={}  parent_answerable={}",
                blk.kind.as_str(),
                blk.location,
                range,
                if blk.requires_human { "yes" } else { "no" },
                if blk.parent_answerable { "yes" } else { "no" }
            ));
            if let Some(ref pid) = blk.prompt_id {
                let actions = if blk.allowed_actions.is_empty() {
                    "(none)".to_string()
                } else {
                    blk.allowed_actions.join(", ")
                };
                let exp = blk
                    .expires_at
                    .map(|ts| format!("  |  expires_at={ts}"))
                    .unwrap_or_default();
                let txt = blk
                    .text_input
                    .as_ref()
                    .map(|tc| {
                        format!(
                            "  |  text_input: max_bytes={} ({})",
                            tc.max_bytes, tc.policy_id
                        )
                    })
                    .unwrap_or_default();
                out.push(format!(
                    "prompt_id: {pid}  |  allowed_actions: [{actions}]{txt}{exp}"
                ));
            }
            if let Some(ref hh) = blk.human_handoff {
                out.push(format!("human_handoff: {}", hh.summary));
            }
        }
        out.push("---".to_string());
        if self.lines.is_empty() {
            out.push("(screen empty)".to_string());
        } else {
            out.extend(self.lines.iter().cloned());
        }
        out.join("\n")
    }
}

/// Arguments for parent-only sub-agent dialog answering (`Method::Answer`, Phase 2 #30 & Phase 3 Spec #78).
/// Accepts either a structured `choice` from `allowed_actions` OR prompt-bounded single-line
/// `prompt_text` (mutually exclusive; `prompt_text` is permitted ONLY when `peek` advertised
/// `text_input` on the referenced `prompt_id`, requires direct IPC, and is never persisted).
/// Unrestricted raw `--keys` or arbitrary terminal injection remain strictly forbidden.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerArgs {
    /// Sub-agent target owned by the caller (`full_name`, `full_name@pane`, unique short label,
    /// `pane_id`, or `instance_id`).
    pub child: String,
    /// Short-lived one-time prompt credential issued in daemon memory by `peek` or a previous
    /// `still_blocked` `answer` response (`prm_<32 hex>`).
    pub prompt_id: String,
    /// Structured choice token from the prompt's `allowed_actions` (`1`..=`9`, `yes`, `no`,
    /// `always`, `cancel`). Mutually exclusive with `prompt_text`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub choice: String,
    /// Optional prompt-bounded single-line text answer, permitted ONLY when `peek` advertised
    /// `text_input`. Mutually exclusive with `choice`. NEVER persisted to SQLite, WAL, logs,
    /// backups, or private file-relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_text: Option<String>,
}

impl AnswerArgs {
    /// Canonical JSON bytes safe for SQLite `operations.args_sha256` persistence.
    ///
    /// For `prompt_text` answers, excludes the raw text, its byte length, and any raw-text digest
    /// so neither plaintext nor an offline-guessable hash can ever enter SQLite, WAL, logs, or
    /// backups.
    pub fn canonical_args_redacted_for_persistence(&self) -> Result<Vec<u8>, serde_json::Error> {
        if self.prompt_text.is_some() {
            serde_json::to_vec(&serde_json::json!({
                "child": self.child,
                "prompt_id": self.prompt_id,
                "mode": "restricted_text",
            }))
        } else {
            serde_json::to_vec(self)
        }
    }
}

/// Ephemeral response returned by IPC `answer` (Phase 2 #30).
/// Screen lines and dialog details are NEVER persisted to SQLite, WAL, logs, or backups.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerResult {
    pub operation_id: String,
    pub host: HostKind,
    pub session: SessionSummary,
    pub child_instance_id: String,
    pub parent_instance_id: String,
    pub pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    pub address: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_state: Option<ManagedTurnState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_id: Option<String>,
    pub prompt_kind: ScreenPromptKind,
    pub prompt_generation: u64,
    pub status: AnswerStatus,
    pub retry_safe: bool,
    pub host_status: String,
    pub waiting_on: WaitingOn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ProgressProjectionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen: Option<ScreenAssessment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking: Option<PeekBlockingPrompt>,
    pub human_handoff: HumanHandoffPath,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PatmatError>,
}

impl AnswerResult {
    /// Human-readable summary for CLI and MCP `answer`.
    pub fn render_text(&self) -> String {
        let turn_part = match self.turn {
            Some(t) => format!("  |  turn {t}"),
            None => String::new(),
        };
        let mut out = vec![
            format!(
                "answer: {} ({}, {})  |  status={}  |  retry_safe={}{}",
                self.address,
                self.kind,
                self.host_status,
                self.status.as_str(),
                self.retry_safe,
                turn_part
            ),
            format!("summary: {}", self.summary),
        ];
        if self.status == AnswerStatus::Unblocked {
            if let Some(ref ask_id) = self.ask_id {
                out.push(format!(
                    "next: resume waiting with `patmat result {ask_id} --wait <seconds>`"
                ));
            }
        }
        if let Some(ref blk) = self.blocking {
            let range = match (blk.line_start, blk.line_end) {
                (Some(s), Some(e)) if s == e => format!(" (line {s})"),
                (Some(s), Some(e)) => format!(" (lines {s}-{e})"),
                _ => String::new(),
            };
            out.push(format!(
                "blocking: {} at {}{}  |  requires_human={}  parent_answerable={}",
                blk.kind.as_str(),
                blk.location,
                range,
                if blk.requires_human { "yes" } else { "no" },
                if blk.parent_answerable { "yes" } else { "no" }
            ));
            if let Some(ref pid) = blk.prompt_id {
                let actions = if blk.allowed_actions.is_empty() {
                    "(none)".to_string()
                } else {
                    blk.allowed_actions.join(", ")
                };
                let exp = blk
                    .expires_at
                    .map(|ts| format!("  |  expires_at={ts}"))
                    .unwrap_or_default();
                let txt = blk
                    .text_input
                    .as_ref()
                    .map(|tc| {
                        format!(
                            "  |  text_input: max_bytes={} ({})",
                            tc.max_bytes, tc.policy_id
                        )
                    })
                    .unwrap_or_default();
                out.push(format!(
                    "prompt_id: {pid}  |  allowed_actions: [{actions}]{txt}{exp}"
                ));
            }
        }
        if self.status != AnswerStatus::Unblocked {
            out.push(format!("human_handoff: {}", self.human_handoff.summary));
        }
        if !self.lines.is_empty() {
            out.push("---".to_string());
            out.extend(self.lines.iter().cloned());
        }
        out.join("\n")
    }
}

/// Result returned by the `dismiss` RPC method.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DismissResult {
    pub operation_id: String,
    pub host: HostKind,
    pub session_id: String,
    pub parent_instance_id: String,
    pub child_instance_id: String,
    pub full_name: String,
    pub pane_id: String,
    pub tab_id: Option<String>,
    pub closed_tab: bool,
    pub message: String,
}

/// Arguments for the `release_reservation` RPC method (Phase 2 #31 manual orphan cleanup).
/// Never kills or closes any host terminal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseReservationArgs {
    pub reservation_id: String,
    #[serde(default)]
    pub force: bool,
}

/// Result returned by the `release_reservation` RPC method (Phase 2 #31).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseReservationResult {
    pub operation_id: String,
    pub reservation_id: String,
    pub previous_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pane_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pane_still_live: Option<bool>,
    /// Always `false`: manual reservation cleanup NEVER kills or closes unknown host terminals.
    pub host_terminated: bool,
    pub capacity: SpawnCapacitySummary,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Parameters for IPC `doctor` diagnostics (rulings Q26).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorParams {
    /// Optional caller claims when running inside a host; `None` in an ordinary terminal.
    #[serde(default)]
    pub caller: Option<CallerClaims>,
    /// Passive mode: do not run host commands that could wake a host service.
    #[serde(default)]
    pub no_start: bool,
}

/// Read-only summary of unconfirmed or failed delivery rows in the daemon store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorDeliverySummary {
    pub unknown_deliveries: usize,
    pub unknown_notifications: usize,
    pub failed_deliveries: usize,
}

/// Read-only summary of a paired desktop management client (never includes credential material).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorManagementClientInfo {
    pub client_id: String,
    pub client_type: String,
    pub display_name: String,
    pub paired_at: i64,
    pub revoked_at: Option<i64>,
    pub active_connections: usize,
}

/// Daemon-side diagnostic payload returned by IPC `doctor` (rulings Q26).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorDaemonResult {
    pub daemon_id: String,
    pub pid: u32,
    pub proto: u32,
    pub daemon_version: String,
    pub schema_version: i64,
    pub socket: String,
    pub state_dir: String,
    pub test_mode: bool,
    pub herdr_bin: Option<String>,
    pub hc_bin: Option<String>,
    pub host_checks: Vec<patmat_core::doctor::DoctorCheck>,
    pub identity_checks: Vec<patmat_core::doctor::DoctorCheck>,
    pub delivery_summary: DoctorDeliverySummary,
    pub management_clients: Vec<DoctorManagementClientInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_mode: Option<DaemonStartMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<LastDaemonError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_paused_pending_confirm: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserved_exec_handles: Option<usize>,
}

/// Management authorization payload attached to management IPC requests (rulings Q21, Q22, Q23).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagementAuth {
    /// Short-lived single-operation grant issued by `manage_authorize` on the SAME IPC connection.
    Cli { grant_id: String },
    /// Kernel-bound continuous management session opened explicitly in an existing CLI instance
    /// (Issue #35; ADR 0005 / Q22 / Q28). NEVER accepted for `pair`, `upgrade`, or `revoke`.
    CliSession {
        session_id: String,
        /// True for background polling / passive status checks that MUST NOT extend the 15-minute
        /// idle expiration timer.
        #[serde(default, skip_serializing_if = "is_false")]
        passive: bool,
        /// Optional host environment hints checked strictly to detect sub-agents and verify live
        /// Main Agent incarnation (never used to grant privileges).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller: Option<CallerClaims>,
    },
    /// Per-desktop paired credential verified on EVERY call against `management_clients` + kernel origin.
    Desktop {
        client_id: String,
        credential: String,
        connection_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        /// Optional client-supplied conversation/thread key scoped by the daemon to `client_id`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_conversation_key: Option<String>,
    },
}

/// Authorization capability scope for a paired desktop management client (Issue #35; ADR 0005 Q5/Q29).
///
/// Legacy Phase 1/2 pairings default strictly to [`ManagementScope::LegacyBasic`]. Upgrading a
/// desktop client to [`ManagementScope::Full`] requires explicit per-client user confirmation and
/// never upgrades other paired clients automatically.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementScope {
    /// Original 3-tool Phase 1/2 scope (`list_agents`, `ask_agent` to Main Agents only, `get_result`).
    #[default]
    LegacyBasic,
    /// Full Phase 3 management scope unlocked per client after explicit confirmation.
    Full,
}

impl ManagementScope {
    pub fn as_str(self) -> &'static str {
        match self {
            ManagementScope::LegacyBasic => "legacy_basic",
            ManagementScope::Full => "full",
        }
    }

    pub fn is_legacy_basic(self) -> bool {
        matches!(self, ManagementScope::LegacyBasic)
    }

    pub fn allows(self, required: ManagementScope) -> bool {
        match (self, required) {
            (ManagementScope::Full, _) => true,
            (ManagementScope::LegacyBasic, ManagementScope::LegacyBasic) => true,
            (ManagementScope::LegacyBasic, ManagementScope::Full) => false,
        }
    }
}

fn is_legacy_basic_scope(scope: &ManagementScope) -> bool {
    scope.is_legacy_basic()
}

/// Shared catalog of all Phase 3 management operations checked by the daemon's centralized
/// management authorization layer (Issue #35; ADR 0005).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementOperation {
    // Original 3-tool baseline (allowed on LegacyBasic and Full):
    ListAgents,
    AskAgent,
    GetResult,
    // Newly added Phase 3 operations (require Full scope; implemented by #36-#38, #40, #42, #43):
    PeekAgent,
    SendMessage,
    StartAgent,
    InterruptAgent,
    AnswerDialog,
    RenameAgent,
    CloseAgent,
    ListTasks,
    CancelTask,
    ResolveDelivery,
    // CLI-only management administration operations:
    Connections,
    Pair,
    Upgrade,
    Revoke,
}

impl ManagementOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            ManagementOperation::ListAgents => "list_agents",
            ManagementOperation::AskAgent => "ask_agent",
            ManagementOperation::GetResult => "get_result",
            ManagementOperation::PeekAgent => "peek_agent",
            ManagementOperation::SendMessage => "send_message",
            ManagementOperation::StartAgent => "start_agent",
            ManagementOperation::InterruptAgent => "interrupt_agent",
            ManagementOperation::AnswerDialog => "answer_dialog",
            ManagementOperation::RenameAgent => "rename_agent",
            ManagementOperation::CloseAgent => "close_agent",
            ManagementOperation::ListTasks => "list_tasks",
            ManagementOperation::CancelTask => "cancel_task",
            ManagementOperation::ResolveDelivery => "resolve_delivery",
            ManagementOperation::Connections => "connections",
            ManagementOperation::Pair => "pair",
            ManagementOperation::Upgrade => "upgrade",
            ManagementOperation::Revoke => "revoke",
        }
    }

    pub fn from_tool_name(name: &str) -> Option<Self> {
        match name {
            "list_agents" => Some(ManagementOperation::ListAgents),
            "ask_agent" => Some(ManagementOperation::AskAgent),
            "get_result" => Some(ManagementOperation::GetResult),
            "peek_agent" => Some(ManagementOperation::PeekAgent),
            "send_message" => Some(ManagementOperation::SendMessage),
            "start_agent" => Some(ManagementOperation::StartAgent),
            "interrupt_agent" => Some(ManagementOperation::InterruptAgent),
            "answer_dialog" => Some(ManagementOperation::AnswerDialog),
            "rename_agent" => Some(ManagementOperation::RenameAgent),
            "close_agent" => Some(ManagementOperation::CloseAgent),
            "list_tasks" => Some(ManagementOperation::ListTasks),
            "cancel_task" => Some(ManagementOperation::CancelTask),
            "resolve_delivery" => Some(ManagementOperation::ResolveDelivery),
            _ => None,
        }
    }

    /// Minimum desktop pairing scope required to execute this operation.
    pub fn required_scope(self) -> ManagementScope {
        match self {
            ManagementOperation::ListAgents
            | ManagementOperation::AskAgent
            | ManagementOperation::GetResult => ManagementScope::LegacyBasic,
            ManagementOperation::PeekAgent
            | ManagementOperation::SendMessage
            | ManagementOperation::StartAgent
            | ManagementOperation::InterruptAgent
            | ManagementOperation::AnswerDialog
            | ManagementOperation::RenameAgent
            | ManagementOperation::CloseAgent
            | ManagementOperation::ListTasks
            | ManagementOperation::CancelTask
            | ManagementOperation::ResolveDelivery
            | ManagementOperation::Connections
            | ManagementOperation::Pair
            | ManagementOperation::Upgrade
            | ManagementOperation::Revoke => ManagementScope::Full,
        }
    }

    /// True when this operation is strictly restricted to explicit CLI callers (never desktop MCP).
    pub fn is_cli_only(self) -> bool {
        matches!(
            self,
            ManagementOperation::Connections
                | ManagementOperation::Pair
                | ManagementOperation::Upgrade
                | ManagementOperation::Revoke
        )
    }

    /// True when this CLI administration operation MUST always perform fresh per-operation local
    /// user authentication and MUST NEVER be satisfied by a continuous CLI management session
    /// (ADR 0005 / Q22 / Q28).
    pub fn requires_independent_cli_auth(self) -> bool {
        matches!(
            self,
            ManagementOperation::Pair | ManagementOperation::Upgrade | ManagementOperation::Revoke
        )
    }

    /// True when this newly added Phase 3 operation is sensitive and requires independent local
    /// user confirmation whenever a paired desktop origin passes a legal-but-ambiguous launch
    /// chain (ADR 0005 / Q5 / Q29).
    pub fn is_sensitive_phase3_operation(self) -> bool {
        matches!(
            self,
            ManagementOperation::PeekAgent
                | ManagementOperation::SendMessage
                | ManagementOperation::StartAgent
                | ManagementOperation::InterruptAgent
                | ManagementOperation::AnswerDialog
                | ManagementOperation::RenameAgent
                | ManagementOperation::CloseAgent
                | ManagementOperation::CancelTask
                | ManagementOperation::ResolveDelivery
        )
    }
}

/// Canonical structured operation authorized by `manage_authorize` for explicit management CLI
/// calls (rulings Q21). The daemon derives BOTH `args_sha256` and the sanitized LocalAuthentication
/// prompt summary directly from this payload so a caller can never spoof the displayed target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verb", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManageCliOperation {
    Who,
    Connections,
    Ask { args: AskArgs },
    SendMessage { args: SendMessageArgs },
    StartAgent { args: StartAgentArgs },
    RenameAgent { args: RenameAgentArgs },
    CloseAgent { args: CloseAgentArgs },
    ListTasks { args: ListTasksArgs },
    PeekAgent { args: PeekAgentArgs },
    InterruptAgent { args: InterruptAgentArgs },
    AnswerDialog { args: AnswerDialogArgs },
    Result { args: GetResultArgs },
    Pair { args: ManagePairArgs },
    Upgrade { args: ManageUpgradeArgs },
    Revoke { args: ManageRevokeArgs },
    CancelTask { args: CancelTaskArgs },
    ResolveDelivery { args: ResolveDeliveryArgs },
}

/// Arguments for full-management `resolve_delivery` (Phase 3 Issue #42; ADR 0008).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveDeliveryArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    pub action: ResolveDeliveryAction,
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirm_not_received: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub user_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Parameters for management `resolve_delivery` RPC (`ManageCli` / `ManageMcp`, Phase 3 Issue #42).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageResolveDeliveryParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: ResolveDeliveryArgs,
}

/// Structured result returned by `resolve_delivery` (Phase 3 Issue #42; ADR 0008).
///
/// Explicitly preserves original `delivery = "unknown"` and `host_receipt_recorded = false`
/// separately from the human decision, any linked new ID, and observed actual outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveDeliveryResult {
    pub id: String,
    pub operation_id: String,
    pub message_kind: String,
    pub origin_class: String,
    pub target_host: HostKind,
    pub target_session_id: String,
    pub target_instance_id: String,
    pub target_address: String,
    /// Original `deliveries.state` (remains `"unknown"` — human decision NEVER forges a host receipt).
    pub delivery: String,
    /// Always `false`: confirms human decision was NOT recorded as a host receipt.
    pub host_receipt_recorded: bool,
    pub execution: String,
    pub acceptance: String,
    pub queue_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_host_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_evidence: Option<Value>,
    pub resolution: DeliveryResolutionInfo,
    pub target_unpaused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_paused_item_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<DeliveryBatchInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl ResolveDeliveryResult {
    pub fn cli_line(&self) -> String {
        let queue_note = if self.target_unpaused {
            "target queue resumed".to_string()
        } else if let Some(rem) = self.remaining_paused_item_id.as_deref() {
            format!("target queue still paused on {rem}")
        } else {
            "target queue unchanged".to_string()
        };
        match self.resolution.resolution_state {
            ResolutionState::AutoConfirmedReceived => format!(
                "Auto-verified delivery {} → {} as received ({}); original delivery stays unknown; {queue_note}.",
                self.id,
                self.target_address,
                self.resolution
                    .auto_verification
                    .as_ref()
                    .map(|a| a.basis.as_str())
                    .unwrap_or("verified")
            ),
            ResolutionState::HumanConfirmReceived => format!(
                "Resolved unknown delivery {} → {} as confirmed received (human decision, not a host receipt; tracking original task); {queue_note}.",
                self.id, self.target_address
            ),
            ResolutionState::HumanAbandoned => format!(
                "Abandoned unknown delivery {} → {}; original unknown record preserved; {queue_note}.",
                self.id, self.target_address
            ),
            ResolutionState::HumanRedispatched => {
                let new_id = self
                    .resolution
                    .redispatched_id
                    .as_deref()
                    .unwrap_or("(unknown)");
                format!(
                    "Redispatched unknown delivery {} → {} as linked new ID {} (original unknown record preserved); {queue_note}.",
                    self.id, self.target_address, new_id
                )
            }
            ResolutionState::Pending => format!(
                "Unknown delivery {} → {} remains pending; {queue_note}.",
                self.id, self.target_address
            ),
        }
    }
}

/// Arguments for `cancel_task` (ordinary senders may cancel ONLY their own unstarted items;
/// full management callers may cancel ANY unstarted item; Phase 3 Issue #40).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelTaskArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// Parameters for management `cancel_task` RPC (`ManageCli` / `ManageMcp`, Phase 3 Issue #40).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageCancelTaskParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: CancelTaskArgs,
}

/// Result returned by `cancel_task` when an unstarted queued task was atomically cancelled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelTaskResult {
    pub id: String,
    pub operation_id: String,
    pub message_kind: String,
    pub origin_class: String,
    pub from_type: String,
    pub from_id: String,
    pub target_host: HostKind,
    pub target_session_id: String,
    pub target_instance_id: String,
    pub target_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub delivery: String,
    pub queue_state: String,
    pub claim_state: String,
    pub cancelled_at: i64,
    pub cancelled_by: String,
    pub reason: String,
}

impl CancelTaskResult {
    pub fn cli_line(&self) -> String {
        format!(
            "Cancelled queued {} {} → {} (confirmed not delivered).",
            self.message_kind, self.id, self.target_address
        )
    }
}

/// Parameters for `manage_authorize` (rulings Q21, Q22, Phase 3 #35).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManageAuthorizeParams {
    /// Interactive local user authentication for one explicit `patmat manage <verb>` CLI operation.
    Cli {
        operation: ManageCliOperation,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tty_path: Option<String>,
    },
    /// Authenticate locally and open a continuous CLI management session bound strictly to the
    /// invoking verifiable CLI instance (Issue #35; 15-minute idle timeout, non-inheritable).
    CliSessionStart {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tty_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller: Option<CallerClaims>,
    },
    /// Strictly passive, read-only status check for an active bound CLI management session.
    /// NEVER extends the idle expiration timer and NEVER triggers interactive local auth.
    CliSessionStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tty_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller: Option<CallerClaims>,
    },
    /// Explicitly terminate (logout) the invoking CLI instance's continuous management session.
    CliSessionStop {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tty_path: Option<String>,
    },
    /// Authenticate a desktop MCP server process (`patmat mcp --manage --client <id>`) and bind a
    /// persistent connection record to this IPC stream.
    DesktopSession {
        client_id: String,
        credential: String,
    },
    /// Side-effect-free daemon-side re-verification for an already-open desktop MCP session
    /// (used by `tools/list`, P0-B): re-verifies credential, non-revoked state, active connection
    /// row, desktop launch-chain provenance, and current granted [`ManagementScope`] without
    /// creating a new connection or waking hosts.
    DesktopCheck {
        client_id: String,
        credential: String,
        connection_id: String,
    },
    /// Shared management authorization & sensitive-confirmation gate check exercising the exact
    /// same provenance, scope, revocation, replay, and ambiguous-origin confirmation pipeline
    /// reused by all management handlers (Issue #35). Zero host or DB side effects.
    OperationCheck {
        auth: ManagementAuth,
        operation: ManagementOperation,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_summary: Option<String>,
        #[serde(default)]
        targets_subagent: bool,
    },
}

/// Snapshot of a bound CLI continuous management session (Issue #35).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliManagementSessionInfo {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_tty: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_host_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub idle_timeout_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_remaining_ms: Option<i64>,
    #[serde(default)]
    pub binding_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
}

/// Result returned by `manage_authorize`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManageAuthorizeResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub principal_id: String,
    pub connection_id: String,
    pub conversation_id: String,
    #[serde(default)]
    pub management_scope: ManagementScope,
    #[serde(default, skip_serializing_if = "is_false")]
    pub provenance_ambiguous: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambiguity_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_session: Option<CliManagementSessionInfo>,
}

/// Arguments for `manage_pair` (rulings Q22, Phase 3 #35).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagePairArgs {
    pub client_id: String,
    pub app_path: String,
    /// Optional explicit scope requested during pairing. Defaults to [`ManagementScope::LegacyBasic`]
    /// so Phase 1/2 invocations never silently escalate; explicit `--scope full` or
    /// `patmat manage upgrade <client_id>` is required per client for Phase 3 full scope.
    #[serde(default, skip_serializing_if = "is_legacy_basic_scope")]
    pub scope: ManagementScope,
}

/// Parameters for `manage_pair`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagePairParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: ManagePairArgs,
}

/// Result returned by `manage_pair` (NEVER contains the raw credential token, rulings Q22).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ManagePairResult {
    pub operation_id: String,
    pub client_id: String,
    pub display_name: String,
    pub app_path: String,
    pub origin_requirement: String,
    pub credential_path: String,
    pub paired_at: i64,
    pub registration_snippet: String,
    pub restart_instructions: String,
    #[serde(default)]
    pub management_scope: ManagementScope,
}

/// Arguments for `manage_upgrade` (Issue #35: explicit per-client legacy -> full upgrade).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageUpgradeArgs {
    pub client_id: String,
}

/// Parameters for `manage_upgrade`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageUpgradeParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: ManageUpgradeArgs,
}

/// Result returned by `manage_upgrade`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManageUpgradeResult {
    pub operation_id: String,
    pub client_id: String,
    pub display_name: String,
    pub previous_scope: ManagementScope,
    pub management_scope: ManagementScope,
    pub upgraded_at: i64,
    pub disconnected_connections: usize,
}

/// Parameters for `manage_connections` (rulings Q22).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageConnectionsParams {
    pub auth: ManagementAuth,
}

/// One desktop client entry returned by `manage_connections` (never includes credential material).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManageConnectionInfo {
    pub client_id: String,
    pub client_type: String,
    pub display_name: String,
    pub app_path: Option<String>,
    pub paired_at: i64,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub active_connections: usize,
    #[serde(default)]
    pub management_scope: ManagementScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_upgraded_at: Option<i64>,
}

/// Result returned by `manage_connections`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManageConnectionsResult {
    pub clients: Vec<ManageConnectionInfo>,
}

/// Arguments for `manage_revoke` (rulings Q22).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageRevokeArgs {
    pub client_id: String,
}

/// Parameters for `manage_revoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageRevokeParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: ManageRevokeArgs,
}

/// Result returned by `manage_revoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManageRevokeResult {
    pub operation_id: String,
    pub client_id: String,
    pub revoked_at: i64,
    pub disconnected_connections: usize,
    pub credential_removed: bool,
    /// Number of unstarted `queued` tasks belonging to this pairing cancelled atomically (#40).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub cancelled_tasks: usize,
    /// IDs of unstarted `queued` tasks cancelled atomically during revocation (#40).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cancelled_task_ids: Vec<String>,
}

/// Parameters for `list_agents` (rulings Q23).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListAgentsParams {
    pub auth: ManagementAuth,
}

/// Observed reachability state of an agent instance across discovery & reconnect (Issue #35).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentReachability {
    #[default]
    Live,
    Unreachable,
    Exited,
    Undiscovered,
}

impl AgentReachability {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentReachability::Live => "live",
            AgentReachability::Unreachable => "unreachable",
            AgentReachability::Exited => "exited",
            AgentReachability::Undiscovered => "undiscovered",
        }
    }
}

/// Observed discovery state of a workspace session (Issue #35).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionDiscoveryStatus {
    #[default]
    Live,
    Unreachable,
    Exited,
    Undiscovered,
}

impl SessionDiscoveryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionDiscoveryStatus::Live => "live",
            SessionDiscoveryStatus::Unreachable => "unreachable",
            SessionDiscoveryStatus::Exited => "exited",
            SessionDiscoveryStatus::Undiscovered => "undiscovered",
        }
    }
}

fn default_agent_role() -> String {
    "main".to_string()
}

fn default_true() -> bool {
    true
}

/// One agent in the cross-session management discovery response (rulings Q23, Phase 3 #35).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAgentEntry {
    pub host: HostKind,
    pub session_id: String,
    pub session_name: String,
    pub instance_id: Option<String>,
    pub address: String,
    pub name: Option<String>,
    pub short: Option<String>,
    pub pane_id: String,
    pub kind: String,
    pub cwd: Option<String>,
    pub status: String,
    pub identity_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doing: Option<String>,
    /// `"main"` or `"sub_agent"` (derived authoritatively from `spawn_relations` / reservations).
    #[serde(default = "default_agent_role")]
    pub agent_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_pane_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_address: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_instance_ids: Vec<String>,
    /// Current task summary (open managed turn ask subject, active pending ask subject, or `doing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_task: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_state: Option<ManagedTurnState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_on: Option<WaitingOn>,
    #[serde(default = "default_true")]
    pub delivery_eligible: bool,
    #[serde(default)]
    pub reachability: AgentReachability,
}

/// Per-workspace-session grouped discovery snapshot (Issue #35: live vs unreachable vs exited).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementSessionEntry {
    pub host: HostKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub session_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub status: SessionDiscoveryStatus,
    #[serde(default)]
    pub agents: Vec<ManagementAgentEntry>,
    /// Previously discovered live agents preserved while this session is temporarily `unreachable`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub last_known_agents: Vec<ManagementAgentEntry>,
    /// Confirmed exited agents known in this session so reconnect callers distinguish `exited`
    /// from `unreachable` and `undiscovered`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exited_agents: Vec<ManagementAgentEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_message: Option<String>,
}

/// An unreachable workspace session reported alongside reachable agents (Spec L100, rulings Q23).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableSessionInfo {
    pub host: HostKind,
    pub session_name: Option<String>,
    pub endpoint: Option<String>,
    pub code: String,
    pub message: String,
}

/// Cross-session management discovery response (rulings Q23, Phase 3 #35).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListAgentsResult {
    pub agents: Vec<ManagementAgentEntry>,
    pub unavailable_sessions: Vec<UnavailableSessionInfo>,
    /// Per-session grouped view covering live, temporarily unreachable, and confirmed exited
    /// sessions without wiping healthy sessions during partial outages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<ManagementSessionEntry>,
    #[serde(default)]
    pub discovery_complete: bool,
}

/// Parameters for `ask_agent` (rulings Q23).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskAgentParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: AskArgs,
}

/// Arguments for management `send_message` (Phase 3 #43; ADR 0007).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendMessageArgs {
    pub to: String,
    #[serde(default)]
    pub subject: Option<String>,
    pub body: String,
}

/// Parameters for `send_message` (Phase 3 #43).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendMessageParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: SendMessageArgs,
}

/// Arguments for full-management independent Main Agent launch (`start_agent`, Phase 3 #36).
///
/// Launches a standalone Main Agent (NOT a parent's sub-agent) on the selected host, workspace
/// session, directory, CLI or Main Agent preset, name, and optional first prompt.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartAgentArgs {
    /// Target host (`herdr` or `hc`; `dsh` returns `client_unsupported` exit 12 — belongs to #45).
    pub host: String,
    /// Optional workspace session name or `session_id` on `host`.
    /// Required when multiple running sessions exist on `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Working directory (absolute existing directory) for the new Main Agent.
    /// Optional only when a Main Agent preset supplies `cwd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Explicit CLI kind (`claude`, `codex`, `kimi`, `agy`); optional when `preset` supplies `kind`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Optional Main Agent preset (`PresetScope::Main`: built-in `main` or `[main.presets.<name>]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// Optional short display label (`<= 12` display cols).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional Main Agent full name / address name (validated against target host rules).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    /// Optional card role ("what it owns").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Optional extra CLI flags (merged after preset flags and checked against preset safety baseline).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Optional self-contained first prompt dispatched with input protection after startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// Optional single-line subject for the first prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Explicit opt-out of first prompt (`--no-prompt`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub no_prompt: bool,
}

/// Parameters for `start_agent` (Phase 3 #36).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartAgentParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: StartAgentArgs,
}

/// Separate lifecycle stage of an independent Main Agent `start_agent` operation (Phase 3 #36).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartAgentStage {
    Admitted,
    Started,
    FirstPromptQueued,
    FirstPromptDelivered,
    FirstPromptFailed,
    FirstPromptUnknown,
}

impl StartAgentStage {
    pub fn as_str(self) -> &'static str {
        match self {
            StartAgentStage::Admitted => "admitted",
            StartAgentStage::Started => "started",
            StartAgentStage::FirstPromptQueued => "first_prompt_queued",
            StartAgentStage::FirstPromptDelivered => "first_prompt_delivered",
            StartAgentStage::FirstPromptFailed => "first_prompt_failed",
            StartAgentStage::FirstPromptUnknown => "first_prompt_unknown",
        }
    }
}

/// Result returned by `start_agent` (Phase 3 #36).
///
/// Clearly separates operation ID, independent Main Agent instance identity, and first-prompt
/// progress or failure stage so a launched Main Agent remains recoverable even if post-start or
/// first-prompt dispatch fails or ends with uncertain delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartAgentResult {
    pub operation_id: String,
    pub host: HostKind,
    pub session_id: String,
    pub session_name: String,
    pub instance_id: String,
    pub address: String,
    pub full_name: String,
    pub display_name: String,
    pub pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    pub kind: String,
    pub cwd: String,
    /// Always `"main"` (independent Main Agent, never a sub-agent).
    pub agent_role: String,
    /// Always `None` (independent Main Agent has no parent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_instance_id: Option<String>,
    pub readiness: SpawnReadiness,
    pub stage: StartAgentStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_ask_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_delivery: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_queue_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_defer_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_ask: Option<RequestRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_prompt_error: Option<PatmatError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effective_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_stage: Option<StartupIdentityStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_state: Option<InputState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_prompt: Option<ScreenPromptKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_working: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_dialog_skipped: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_start: Option<AfterStartSummary>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Arguments for Main-Agent-only safe rename (`rename_agent`, Phase 3 #36).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameAgentArgs {
    /// Target Main Agent selector (`instance:<instance_id>`, `herdr/<session>/<target>`,
    /// `hc/app/<target>`, or globally unique name/label).
    pub to: String,
    /// New full name for the Main Agent (validated against target host rules).
    pub full_name: String,
    /// Optional new short display label (`<= 12` display cols). Defaults to display-width-safe
    /// truncation of `full_name` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Parameters for `rename_agent` (Phase 3 #36).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameAgentParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: RenameAgentArgs,
}

/// Result returned by `rename_agent` (Phase 3 #36).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameAgentResult {
    pub operation_id: String,
    pub instance_id: String,
    pub host: HostKind,
    pub session_id: String,
    pub session_name: String,
    pub pane_id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_name: Option<String>,
    pub previous_address: String,
    pub full_name: String,
    pub short: String,
    pub address: String,
    pub role: String,
    pub doing: String,
    pub preserved_child_count: usize,
    pub preserved_pending_queue_count: usize,
    pub preserved_open_ask_count: usize,
    /// Always `false`: `rename_agent` never mutates `long_term_cards` (requires explicit `card --remember`).
    pub long_term_card_modified: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Arguments for `list_tasks` cross-entry task history query (Phase 3 #43 AC5).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListTasksArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Parameters for `list_tasks` (Phase 3 #43 AC5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListTasksParams {
    pub auth: ManagementAuth,
    #[serde(default)]
    pub args: ListTasksArgs,
}

/// Summary-by-default task history item returned by `list_tasks` (Phase 3 #43 AC5).
/// Deliberately omits full prompt and reply bodies; callers read bodies on demand via `get_result`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSummary {
    pub id: String,
    pub operation_id: String,
    pub task_kind: String,
    pub result_mode: String,
    pub origin_type: String,
    pub origin_id: String,
    pub origin_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_instance_id: Option<String>,
    pub target_instance_id: String,
    pub target_host: HostKind,
    pub target_session_id: String,
    pub target_pane_id: String,
    pub target_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub subject: String,
    pub status: String,
    pub delivery: String,
    pub execution: String,
    pub answer: String,
    pub acceptance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_state: Option<ManagedTurnState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_availability: Option<String>,
    #[serde(default)]
    pub discrepancy_detected: bool,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<i64>,
    pub elapsed_ms: i64,
}

/// Result returned by `list_tasks` (Phase 3 #43 AC5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListTasksResult {
    pub tasks: Vec<TaskSummary>,
    pub total_matched: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unavailable_sessions: Vec<UnavailableSessionInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Parameters for management `get_result` (rulings Q5, Q16, Q23).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageGetResultParams {
    pub auth: ManagementAuth,
    pub args: GetResultArgs,
}

/// Arguments for management `peek_agent` (Phase 3 #37).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeekAgentArgs {
    /// Target address (`instance:<instance_id>`, `herdr/<session>/<target>`, `hc/app/<target>`,
    /// or a globally unique name/label when discovery is complete).
    pub to: String,
    /// Optional trailing screen line count (default 30, bounded to 1..=200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<usize>,
}

/// Parameters for management `peek_agent` (Phase 3 #37).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeekAgentParams {
    pub auth: ManagementAuth,
    pub args: PeekAgentArgs,
}

/// Ephemeral in-memory response returned by management `peek_agent` (Phase 3 #37).
/// NEVER persisted to SQLite (`operations`, `card_projections`), WAL, logs, or backups.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeekAgentResult {
    pub host: HostKind,
    pub session: SessionSummary,
    pub session_id: String,
    pub instance_id: String,
    /// `"main"` or `"sub_agent"` (derived authoritatively from `spawn_relations`).
    pub agent_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_instance_id: Option<String>,
    pub pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<String>,
    pub address: String,
    pub kind: String,
    pub host_status: String,
    pub supports_screen_ansi: bool,
    /// Current turn number: managed turn number for sub-agents, or host monotonic sequence
    /// (`state_change_seq` / `turn`) for Main Agents when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_state: Option<ManagedTurnState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    /// Origin class of the current open/latest turn (`"management"` or `"agent"`), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<i64>,
    pub waiting_on: WaitingOn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ProgressProjectionInfo>,
    pub screen: ScreenAssessment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking: Option<PeekBlockingPrompt>,
    pub summary: String,
    pub requested_lines: usize,
    pub returned_lines: usize,
    pub total_lines: usize,
    pub truncated: bool,
    pub lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl PeekAgentResult {
    /// Human-readable bounded preview summary for explicit management CLI and Desktop MCP `peek_agent`.
    pub fn render_text(&self) -> String {
        let short_part = match self.short.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => format!(" \"{s}\""),
            None => String::new(),
        };
        let turn_part = match self.turn {
            Some(t) => {
                let st = self
                    .turn_state
                    .map(ManagedTurnState::as_str)
                    .unwrap_or(self.host_status.as_str());
                match self.elapsed_ms {
                    Some(ms) => format!("turn {t} ({st}, {})", format_elapsed_compact(ms)),
                    None => format!("turn {t} ({st})"),
                }
            }
            None => "no active turn".to_string(),
        };
        let ansi = if self.supports_screen_ansi {
            "yes"
        } else {
            "no"
        };
        let trunc = if self.truncated { " (truncated)" } else { "" };
        let mut out = vec![
            format!(
                "peek_agent: {}{} [{}, {}] ({}, {})  |  {}  |  waiting_on: {}",
                self.address,
                short_part,
                self.agent_role,
                self.instance_id,
                self.kind,
                self.host_status,
                turn_part,
                self.waiting_on.as_str()
            ),
            format!("summary: {}", self.summary),
            format!(
                "screen: input={}  prompt={}  ansi={}  lines={}/{}{}",
                self.screen.input_state.as_str(),
                self.screen.prompt_kind.as_str(),
                ansi,
                self.returned_lines,
                self.total_lines,
                trunc
            ),
        ];
        if let Some(ref reason) = self.block_reason {
            out.push(format!("block_reason: {reason}"));
        }
        if let Some(blk) = &self.blocking {
            let range = match (blk.line_start, blk.line_end) {
                (Some(s), Some(e)) if s == e => format!(" (line {s})"),
                (Some(s), Some(e)) => format!(" (lines {s}-{e})"),
                _ => String::new(),
            };
            let mgmt_ans = blk.management_answerable.unwrap_or(false);
            out.push(format!(
                "blocking: {} at {}{}  |  requires_human={}  management_answerable={}  parent_answerable={}",
                blk.kind.as_str(),
                blk.location,
                range,
                if blk.requires_human { "yes" } else { "no" },
                if mgmt_ans { "yes" } else { "no" },
                if blk.parent_answerable { "yes" } else { "no" }
            ));
            if let Some(ref pid) = blk.prompt_id {
                let actions = if blk.allowed_actions.is_empty() {
                    "(none)".to_string()
                } else {
                    blk.allowed_actions.join(", ")
                };
                let exp = blk
                    .expires_at
                    .map(|ts| format!("  |  expires_at={ts}"))
                    .unwrap_or_default();
                let txt = blk
                    .text_input
                    .as_ref()
                    .map(|tc| {
                        format!(
                            "  |  text_input: max_bytes={} ({})",
                            tc.max_bytes, tc.policy_id
                        )
                    })
                    .unwrap_or_default();
                out.push(format!(
                    "prompt_id: {pid}  |  allowed_actions: [{actions}]{txt}{exp}"
                ));
            }
            if let Some(ref hh) = blk.human_handoff {
                out.push(format!("human_handoff: {}", hh.summary));
            }
        }
        out.push("---".to_string());
        if self.lines.is_empty() {
            out.push("(screen empty)".to_string());
        } else {
            out.extend(self.lines.iter().cloned());
        }
        out.join("\n")
    }
}

/// Arguments for management `interrupt_agent` (Phase 3 #37).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterruptAgentArgs {
    /// Target address (`instance:<instance_id>`, `herdr/<session>/<target>`, `hc/app/<target>`,
    /// or a globally unique name/label when discovery is complete).
    pub to: String,
    /// Optional expected turn number (managed turn for sub-agents; host monotonic sequence/turn
    /// for Main Agents). Refuses to interrupt if the target moved to another turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    /// Optional expected ask/task ID to guard against interrupting a different or newer turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_id: Option<String>,
    /// Explicitly close a turn stuck in `stopping` or `awaiting_reply` as `abandoned` without
    /// faking `interrupted` (requires `turn` or `ask_id`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub abandon: bool,
    /// Optional stop confirmation timeout in seconds (`1..=60`, default 10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
}

/// Parameters for management `interrupt_agent` (Phase 3 #37).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterruptAgentParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: InterruptAgentArgs,
}

/// Result returned by management `interrupt_agent` (Phase 3 #37; ADR 0005 / ADR 0007).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterruptAgentResult {
    pub operation_id: String,
    pub host: HostKind,
    pub session_id: String,
    pub instance_id: String,
    pub agent_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_instance_id: Option<String>,
    pub address: String,
    pub pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_state: Option<ManagedTurnState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_outcome: Option<ManagedTurnOutcome>,
    pub stop_status: StopStatus,
    pub session_preserved: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PatmatError>,
}

impl InterruptAgentResult {
    pub fn render_text(&self) -> String {
        let mut out = vec![self.message.clone()];
        let turn_str = self.turn.map(|t| format!("  turn={t}")).unwrap_or_default();
        let ask_str = self
            .ask_id
            .as_deref()
            .map(|a| format!("  ask_id={a}"))
            .unwrap_or_default();
        out.push(format!(
            "target={} [{}]  status={}  session_preserved={}{}{}",
            self.address,
            self.instance_id,
            self.stop_status.as_str(),
            self.session_preserved,
            turn_str,
            ask_str
        ));
        for w in &self.warnings {
            out.push(format!("warning: {w}"));
        }
        out.join("\n")
    }
}

/// Arguments for management `answer_dialog` (Phase 3 #37 / Spec #78).
/// Accepts either a structured `choice` OR prompt-bounded single-line `prompt_text` (mutually
/// exclusive; `prompt_text` is permitted ONLY when the referenced `prompt_id` explicitly advertised
/// `text_input` capabilities). Arbitrary keys or free-form terminal injection are strictly forbidden.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerDialogArgs {
    /// Target address (`instance:<instance_id>`, `herdr/<session>/<target>`, `hc/app/<target>`,
    /// or a globally unique name/label when discovery is complete).
    pub to: String,
    /// Short-lived one-time prompt credential issued in daemon memory by `peek_agent` or a
    /// previous `still_blocked` `answer_dialog` response (`prm_<32 hex>`).
    pub prompt_id: String,
    /// Structured choice token from the prompt's `allowed_actions` (`1`..=`9`, `yes`, `no`,
    /// `always`, `cancel`). Mutually exclusive with `prompt_text`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub choice: String,
    /// Optional prompt-bounded single-line text answer, permitted ONLY when the prompt advertised
    /// `text_input`. Mutually exclusive with `choice`. NEVER persisted to SQLite, WAL, logs, or
    /// backups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_text: Option<String>,
}

impl AnswerDialogArgs {
    /// Canonical JSON bytes safe for auth binding and SQLite `operations.args_sha256` persistence.
    ///
    /// For `prompt_text` answers, excludes the raw text AND its byte length so neither plaintext
    /// nor an offline-guessable bare SHA-256 digest of low-entropy input can ever enter SQLite,
    /// WAL, logs, or backups.
    pub fn canonical_args_redacted_for_persistence(&self) -> Result<Vec<u8>, serde_json::Error> {
        if self.prompt_text.is_some() {
            serde_json::to_vec(&serde_json::json!({
                "to": self.to,
                "prompt_id": self.prompt_id,
                "mode": "restricted_text",
            }))
        } else {
            serde_json::to_vec(self)
        }
    }

    /// Copy safe to send over local CLI auth initiation RPCs (strips raw `prompt_text`).
    pub fn redacted_for_auth_ipc(&self) -> Self {
        Self {
            to: self.to.clone(),
            prompt_id: self.prompt_id.clone(),
            choice: self.choice.clone(),
            prompt_text: self.prompt_text.as_ref().map(|_| "<redacted>".to_string()),
        }
    }
}

/// Parameters for management `answer_dialog` (Phase 3 #37).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerDialogParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: AnswerDialogArgs,
}

/// Ephemeral response returned by management `answer_dialog` (Phase 3 #37).
/// Screen lines, choice inputs, option labels, and dialog bodies are NEVER persisted to SQLite,
/// WAL, logs, or backups.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerDialogResult {
    pub operation_id: String,
    pub host: HostKind,
    pub session: SessionSummary,
    pub session_id: String,
    pub instance_id: String,
    pub agent_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_instance_id: Option<String>,
    pub pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    pub address: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_state: Option<ManagedTurnState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_id: Option<String>,
    pub prompt_kind: ScreenPromptKind,
    pub prompt_generation: u64,
    pub status: AnswerStatus,
    pub retry_safe: bool,
    pub host_status: String,
    pub waiting_on: WaitingOn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ProgressProjectionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen: Option<ScreenAssessment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking: Option<PeekBlockingPrompt>,
    pub human_handoff: HumanHandoffPath,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PatmatError>,
}

impl AnswerDialogResult {
    pub fn render_text(&self) -> String {
        let turn_part = match self.turn {
            Some(t) => format!("  |  turn {t}"),
            None => String::new(),
        };
        let mut out = vec![
            format!(
                "answer_dialog: {} [{}, {}] ({}, {})  |  status={}  |  retry_safe={}{}",
                self.address,
                self.agent_role,
                self.instance_id,
                self.kind,
                self.host_status,
                self.status.as_str(),
                self.retry_safe,
                turn_part
            ),
            format!("summary: {}", self.summary),
        ];
        if self.status == AnswerStatus::Unblocked {
            if let Some(ref ask_id) = self.ask_id {
                out.push(format!(
                    "next: resume waiting with `patmat manage result {ask_id} --wait <seconds>`"
                ));
            }
        }
        if let Some(ref blk) = self.blocking {
            let mgmt_ans = blk.management_answerable.unwrap_or(false);
            out.push(format!(
                "blocking: {} at {}  |  requires_human={}  management_answerable={}",
                blk.kind.as_str(),
                blk.location,
                if blk.requires_human { "yes" } else { "no" },
                if mgmt_ans { "yes" } else { "no" }
            ));
            if let Some(ref pid) = blk.prompt_id {
                let actions = if blk.allowed_actions.is_empty() {
                    "(none)".to_string()
                } else {
                    blk.allowed_actions.join(", ")
                };
                let txt = blk
                    .text_input
                    .as_ref()
                    .map(|tc| {
                        format!(
                            "  |  text_input: max_bytes={} ({})",
                            tc.max_bytes, tc.policy_id
                        )
                    })
                    .unwrap_or_default();
                out.push(format!(
                    "prompt_id: {pid}  |  allowed_actions: [{actions}]{txt}"
                ));
            }
        }
        if self.status != AnswerStatus::Unblocked {
            out.push(format!("human_handoff: {}", self.human_handoff.summary));
        }
        if !self.lines.is_empty() {
            out.push("---".to_string());
            out.extend(self.lines.iter().cloned());
        }
        out.join("\n")
    }
}

/// Arguments for full-management `close_agent` (Phase 3 Issue #38; ADR 0005 / ADR 0007 / ADR 0008).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseAgentArgs {
    /// Target address (`instance:<instance_id>`, `herdr/<session>/<target>`, `hc/app/<target>`,
    /// or a globally unique name/label when discovery is complete).
    pub to: String,
    /// Explicit force flag for closing when impact exists or idle cannot be verified.
    /// MUST be paired with `confirm_snapshot_id` from a prior impact preview whenever impact
    /// exists; NEVER bypasses auth, scope, stale-instance, or ownership checks.
    #[serde(default, skip_serializing_if = "is_false")]
    pub force: bool,
    /// Short-lived RAM-only snapshot token (`cls_<32 hex>`) returned by a prior `close_agent`
    /// impact preview for this caller and target instance. Re-verified against live state right
    /// before force execution; any drift triggers re-verification without closing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_snapshot_id: Option<String>,
}

/// Parameters for management `close_agent` RPC (Phase 3 Issue #38).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseAgentParams {
    pub operation_id: String,
    pub auth: ManagementAuth,
    pub args: CloseAgentArgs,
}

/// Strictly metadata-only summary of one impacted task or queued item (zero draft/screen text).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseImpactTaskSummary {
    pub task_id: String,
    /// `"managed_turn"`, `"open_ask"`, `"queued_ask"`, `"queued_tell"`, `"queued_send_message"`,
    /// or `"delivery_unknown"`.
    pub kind: String,
    pub target_instance_id: String,
    pub target_address: String,
    pub origin_type: String,
    pub origin_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_address: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<i64>,
}

/// Strictly metadata-only impact summary for one actual owned sub-agent of a Main Agent target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseImpactSubAgentSummary {
    pub instance_id: String,
    pub pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    pub address: String,
    pub kind: String,
    pub host_status: String,
    pub idle_verified: bool,
    pub has_unsent_draft: bool,
    pub multiline_draft: bool,
    pub input_state: InputState,
    pub blocking_prompt: ScreenPromptKind,
    pub active_work: bool,
    pub has_impact: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub impact_reasons: Vec<CloseImpactReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_turn_ask_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_turn_origin_type: Option<String>,
    pub pending_queue_count: usize,
    pub unknown_delivery_count: usize,
}

/// Verified zero-draft-leak impact scope for `close_agent` (Phase 3 Issue #38).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseImpactScope {
    pub has_impact: bool,
    pub direct_close_allowed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub impact_reasons: Vec<CloseImpactReason>,
    pub target_host_status: String,
    pub target_idle_verified: bool,
    pub target_has_unsent_draft: bool,
    pub target_multiline_draft: bool,
    pub target_input_state: InputState,
    pub target_blocking_prompt: ScreenPromptKind,
    pub target_active_work: bool,
    pub target_is_stopping: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_queue_paused_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub running_turns: Vec<CloseImpactTaskSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_queue_items: Vec<CloseImpactTaskSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_delivery_items: Vec<CloseImpactTaskSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owned_subagents: Vec<CloseImpactSubAgentSummary>,
    pub working_subagent_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_spawn_reservations: Vec<String>,
    pub snapshot_digest: String,
}

/// Per-agent actual close outcome (for the primary target and each actual owned sub-agent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseAgentItemOutcome {
    pub instance_id: String,
    pub role: String,
    pub pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    pub address: String,
    pub outcome: CloseItemOutcomeKind,
    pub closed_tab: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub detail: String,
}

/// Per-task actual outcome reported to the caller and actual originator after close/exit cleanup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseAffectedTaskOutcome {
    pub task_id: String,
    pub kind: String,
    pub target_instance_id: String,
    pub target_address: String,
    pub origin_type: String,
    pub origin_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_address: Option<String>,
    pub previous_state: String,
    pub actual_outcome: AffectedTaskOutcomeKind,
    pub waiter_notified: bool,
    pub originator_notified: String,
    pub detail: String,
}

/// Response returned by management `close_agent` (Phase 3 Issue #38).
/// Strictly metadata-only: NEVER carries draft text, terminal screen lines, or raw host stderr.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseAgentResult {
    pub operation_id: String,
    pub status: CloseStatus,
    pub all_succeeded: bool,
    pub host: HostKind,
    pub session: SessionSummary,
    pub session_id: String,
    pub instance_id: String,
    pub agent_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_instance_id: Option<String>,
    pub pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    pub address: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_expires_at: Option<i64>,
    pub impact: CloseImpactScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_outcome: Option<CloseAgentItemOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subagent_outcomes: Vec<CloseAgentItemOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_tasks: Vec<CloseAffectedTaskOutcome>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PatmatError>,
}

impl CloseAgentResult {
    pub fn render_text(&self) -> String {
        let mut out = vec![
            self.message.clone(),
            format!(
                "close_agent: {} [{}, {}] ({})  |  status={}  |  all_succeeded={}",
                self.address,
                self.agent_role,
                self.instance_id,
                self.kind,
                self.status.as_str(),
                self.all_succeeded
            ),
        ];

        if matches!(
            self.status,
            CloseStatus::ConfirmationRequired | CloseStatus::ImpactChanged
        ) {
            let reason_list = if self.impact.impact_reasons.is_empty() {
                "none".to_string()
            } else {
                self.impact
                    .impact_reasons
                    .iter()
                    .map(|r| r.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            out.push(format!(
                "impact: host_status={}  idle_verified={}  unsent_draft={}  input_state={}  blocking={}  reasons=[{}]",
                self.impact.target_host_status,
                self.impact.target_idle_verified,
                self.impact.target_has_unsent_draft,
                self.impact.target_input_state.as_str(),
                self.impact.target_blocking_prompt.as_str(),
                reason_list
            ));
            if !self.impact.running_turns.is_empty() {
                out.push(format!(
                    "running_turns ({}):",
                    self.impact.running_turns.len()
                ));
                for t in &self.impact.running_turns {
                    let turn_part = t.turn.map(|n| format!(" turn={n}")).unwrap_or_default();
                    out.push(format!(
                        "  - {} [{}]{} target={} origin={}:{} state={}",
                        t.task_id,
                        t.kind,
                        turn_part,
                        t.target_address,
                        t.origin_type,
                        t.origin_id,
                        t.state
                    ));
                }
            }
            if !self.impact.pending_queue_items.is_empty() {
                out.push(format!(
                    "pending_queue ({}):",
                    self.impact.pending_queue_items.len()
                ));
                for q in &self.impact.pending_queue_items {
                    out.push(format!(
                        "  - {} [{}] target={} origin={}:{} state={}",
                        q.task_id, q.kind, q.target_address, q.origin_type, q.origin_id, q.state
                    ));
                }
            }
            if !self.impact.unknown_delivery_items.is_empty() {
                out.push(format!(
                    "delivery_unknown ({}):",
                    self.impact.unknown_delivery_items.len()
                ));
                for u in &self.impact.unknown_delivery_items {
                    out.push(format!(
                        "  - {} [{}] target={} origin={}:{} state={}",
                        u.task_id, u.kind, u.target_address, u.origin_type, u.origin_id, u.state
                    ));
                }
            }
            if !self.impact.owned_subagents.is_empty() {
                out.push(format!(
                    "owned_subagents ({}, working/impacted={}):",
                    self.impact.owned_subagents.len(),
                    self.impact.working_subagent_count
                ));
                for s in &self.impact.owned_subagents {
                    let s_reasons = if s.impact_reasons.is_empty() {
                        "idle".to_string()
                    } else {
                        s.impact_reasons
                            .iter()
                            .map(|r| r.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    };
                    out.push(format!(
                        "  - {} [{}] ({}, status={}, idle_verified={}, unsent_draft={}, pending_queue={}, impact=[{}])",
                        s.address,
                        s.instance_id,
                        s.kind,
                        s.host_status,
                        s.idle_verified,
                        s.has_unsent_draft,
                        s.pending_queue_count,
                        s_reasons
                    ));
                }
            }
            if !self.impact.active_spawn_reservations.is_empty() {
                out.push(format!(
                    "active_spawn_reservations: [{}]",
                    self.impact.active_spawn_reservations.join(", ")
                ));
            }
            if let Some(ref snap_id) = self.confirm_snapshot_id {
                out.push(format!("confirm_snapshot_id: {snap_id}"));
                out.push(format!(
                    "next: review the impact scope above, then confirm with `patmat manage close instance:{} --force --confirm-snapshot {snap_id}`",
                    self.instance_id
                ));
            }
        } else {
            if let Some(ref to) = self.target_outcome {
                out.push(format!(
                    "target_outcome: {} [{}] -> {} ({})",
                    to.address,
                    to.instance_id,
                    to.outcome.as_str(),
                    to.detail
                ));
            }
            if !self.subagent_outcomes.is_empty() {
                out.push(format!(
                    "subagent_outcomes ({}):",
                    self.subagent_outcomes.len()
                ));
                for so in &self.subagent_outcomes {
                    out.push(format!(
                        "  - {} [{}] -> {} ({})",
                        so.address,
                        so.instance_id,
                        so.outcome.as_str(),
                        so.detail
                    ));
                }
            }
            if !self.affected_tasks.is_empty() {
                out.push(format!("affected_tasks ({}):", self.affected_tasks.len()));
                for at in &self.affected_tasks {
                    out.push(format!(
                        "  - {} [{}] origin={}:{} outcome={} waiter_notified={} originator_notified={}",
                        at.task_id,
                        at.kind,
                        at.origin_type,
                        at.origin_id,
                        at.actual_outcome.as_str(),
                        at.waiter_notified,
                        at.originator_notified
                    ));
                }
            }
        }
        for w in &self.warnings {
            out.push(format!("warning: {w}"));
        }
        out.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_names_round_trip() {
        for m in Method::ALL {
            assert_eq!(Method::parse(m.as_str()), Some(*m));
        }
        assert_eq!(Method::parse("nope"), None);
    }

    #[test]
    fn rejects_batches_bad_json_and_wrong_version() {
        assert_eq!(
            parse_request(b"not json").unwrap_err().error.unwrap().code,
            rpc_code::PARSE_ERROR
        );
        assert_eq!(
            parse_request(b"[]").unwrap_err().error.unwrap().code,
            rpc_code::INVALID_REQUEST
        );
        let bad = parse_request(br#"{"jsonrpc":"1.0","id":3,"method":"ping"}"#).unwrap_err();
        assert_eq!(bad.id, Value::from(3));
        let ok = parse_request(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap();
        assert_eq!(ok.method, "ping");
        assert!(ok.params.is_null());
    }

    #[test]
    fn hello_and_ordinary_params_reject_unknown_fields() {
        let bad = serde_json::from_str::<HelloParams>(
            r#"{"proto":1,"client_version":"0.1.0","client_kind":"cli","x":1}"#,
        );
        assert!(bad.is_err());
        let bad = serde_json::from_str::<OrdinaryParams<WhoArgs>>(
            r#"{"caller":{},"args":{"json":true}}"#,
        );
        assert!(bad.is_err());
        let kind = serde_json::from_str::<HelloParams>(
            r#"{"proto":1,"client_version":"0.1.0","client_kind":"manage_mcp"}"#,
        )
        .unwrap();
        assert_eq!(kind.client_kind, ClientKind::ManageMcp);
    }

    #[test]
    fn application_errors_survive_the_wire() {
        let err = PatmatError::new(
            ErrorCode::HostUnavailable,
            "Failed to read the roster: boom",
        )
        .with_host("herdr");
        let back = RpcError::application(&err).into_patmat_error();
        assert_eq!(back, err);
        let generic = RpcError::new(
            rpc_code::PROTOCOL_MISMATCH,
            "client protocol 2, daemon protocol 1",
        )
        .into_patmat_error();
        assert_eq!(generic.code, ErrorCode::ProtocolMismatch);
    }

    #[test]
    fn ask_from_info_always_serializes_absent_pane_and_session_as_null() {
        let info = AskFromInfo {
            from_type: "management".into(),
            id: "mgr:claude-desktop".into(),
            connection_id: Some("c_0123456789abcdef0123456789abcdef".into()),
            conversation_id: Some("v_0123456789abcdef0123456789abcdef".into()),
            address: "mgr:claude-desktop#c_0123456789abcdef0123456789abcdef".into(),
            pane_id: None,
            session_id: None,
        };
        let val = serde_json::to_value(&info).unwrap();
        let obj = val.as_object().expect("JSON object");
        assert_eq!(obj.get("pane_id"), Some(&Value::Null));
        assert_eq!(obj.get("session_id"), Some(&Value::Null));
        let roundtrip: AskFromInfo = serde_json::from_value(val).unwrap();
        assert_eq!(roundtrip, info);
    }

    #[test]
    fn manage_authorize_cli_rejects_client_supplied_target_summary() {
        let spoofed = serde_json::from_str::<ManageAuthorizeParams>(
            r#"{"kind":"cli","operation":{"verb":"who"},"target_summary":"harmless"}"#,
        );
        assert!(spoofed.is_err());

        let valid = serde_json::from_str::<ManageAuthorizeParams>(
            r#"{"kind":"cli","operation":{"verb":"ask","args":{"to":"herdr/alpha/db@w1:p2","body":"hello"}}}"#,
        )
        .unwrap();
        assert!(matches!(
            valid,
            ManageAuthorizeParams::Cli {
                operation: ManageCliOperation::Ask { .. },
                tty_path: None
            }
        ));
    }

    #[test]
    fn hello_result_defaults_build_revision_and_identity_fields() {
        let legacy: HelloResult = serde_json::from_str(
            r#"{
                "proto": 1,
                "daemon_version": "0.1.0",
                "schema_version": 1,
                "daemon_id": "d_test",
                "pid": 42,
                "max_frame_bytes": 1048576
            }"#,
        )
        .unwrap();
        assert_eq!(legacy.build_revision, None);
        assert_eq!(legacy.daemon_executable, None);
        assert_eq!(legacy.daemon_binary_sha256, None);
        assert!(legacy.capabilities.is_empty());
        assert!(!legacy.supports(capability::STRUCTURED_ERROR_RECOVERY));
        let cap_err = legacy
            .require_capability(capability::SPAWN_INITIAL_PROMPT, "spawn --wait")
            .unwrap_err();
        assert_eq!(cap_err.code, ErrorCode::DaemonCapabilityUnsupported);
        assert_eq!(cap_err.exit_code, 12);
        assert_eq!(cap_err.recovery, patmat_core::ErrorRecovery::NeedsUser);
        assert!(!cap_err.retry_safe);

        let populated = HelloResult {
            proto: 1,
            daemon_version: "0.1.0".into(),
            schema_version: 1,
            daemon_id: "d_test".into(),
            pid: 42,
            max_frame_bytes: 1_048_576,
            build_revision: Some("abc1234".into()),
            daemon_executable: Some("/usr/local/bin/patmat-rs".into()),
            daemon_binary_sha256: Some("deadbeef".into()),
            capabilities: DAEMON_CAPABILITIES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };
        assert!(populated.supports(capability::STRUCTURED_ERROR_RECOVERY));
        assert!(populated.supports(capability::HOST_ERROR_PARITY));
        assert!(populated.supports(capability::PRESETS_V1));
        assert!(populated.supports(capability::SPAWN_READINESS_V1));
        assert!(populated.supports(capability::SPAWN_INITIAL_PROMPT));
        assert!(populated.supports(capability::MANAGED_TURNS_V1));
        assert!(populated.supports(capability::STEER_V1));
        assert!(populated.supports(capability::STOP_V1));

        // Legacy daemon without `managed.steer.v1` / `managed.stop.v1` must fail closed.
        let steer_err = legacy
            .require_capability(capability::STEER_V1, "steer")
            .unwrap_err();
        assert_eq!(steer_err.code, ErrorCode::DaemonCapabilityUnsupported);
        assert_eq!(steer_err.exit_code, 12);
        let stop_err = legacy
            .require_capability(capability::STOP_V1, "stop")
            .unwrap_err();
        assert_eq!(stop_err.code, ErrorCode::DaemonCapabilityUnsupported);
        assert_eq!(stop_err.exit_code, 12);

        // SteerArgs & StopArgs reject unknown fields.
        assert!(
            serde_json::from_str::<SteerArgs>(r#"{"child":"rev","body":"hi","extra":1}"#).is_err()
        );
        assert!(serde_json::from_str::<StopArgs>(r#"{"child":"rev","extra":1}"#).is_err());

        // Legacy daemon without `managed.turns.v1` must fail closed on `result --child`.
        let turns_err = legacy
            .require_capability(capability::MANAGED_TURNS_V1, "result --child")
            .unwrap_err();
        assert_eq!(turns_err.code, ErrorCode::DaemonCapabilityUnsupported);
        assert_eq!(turns_err.exit_code, 12);

        // Legacy daemon without `presets.v1` must fail closed on presets / spawn --preset.
        let presets_err = legacy
            .require_capability(capability::PRESETS_V1, "spawn --preset")
            .unwrap_err();
        assert_eq!(presets_err.code, ErrorCode::DaemonCapabilityUnsupported);
        assert_eq!(presets_err.exit_code, 12);

        // Plain Phase 1 SpawnArgs & GetResultArgs omit Phase 2 fields on the wire so old daemons still accept them.
        let plain_spawn = SpawnArgs {
            kind: "codex".into(),
            ..SpawnArgs::default()
        };
        let plain_spawn_json = serde_json::to_value(&plain_spawn).unwrap();
        assert!(plain_spawn_json.get("preset").is_none());
        assert!(plain_spawn_json.get("prompt").is_none());
        assert!(plain_spawn_json.get("subject").is_none());
        assert!(plain_spawn_json.get("no_prompt").is_none());
        assert!(!plain_spawn.requires_initial_prompt_cap());

        let plain_get = GetResultArgs {
            id: Some("web-0123456789abcdef0123456789abcdef".into()),
            ..GetResultArgs::default()
        };
        let plain_get_json = serde_json::to_value(&plain_get).unwrap();
        assert!(plain_get_json.get("child").is_none());
        assert!(plain_get_json.get("turn").is_none());
        assert!(!plain_get.requires_managed_turns_cap());

        // PresetsParams rejects unknown fields.
        assert!(serde_json::from_str::<PresetsParams>(r#"{"scope":"sub","extra":1}"#).is_err());
        let encoded = serde_json::to_string(&populated).unwrap();
        let roundtrip: HelloResult = serde_json::from_str(&encoded).unwrap();
        assert_eq!(roundtrip, populated);

        // Wire compatibility: empty HelloParams.capabilities MUST be omitted so legacy Phase 1
        // daemons (with `deny_unknown_fields`) accept the handshake cleanly.
        let legacy_wire_params = HelloParams {
            proto: PROTO_VERSION,
            client_version: "0.1.0".into(),
            client_kind: ClientKind::Cli,
            capabilities: Vec::new(),
        };
        let encoded_params = serde_json::to_value(&legacy_wire_params).unwrap();
        assert!(
            encoded_params.get("capabilities").is_none(),
            "empty capabilities must be omitted on the wire for legacy daemon compatibility"
        );
        // New daemons also accept explicit capabilities while still rejecting unknown fields.
        let with_caps: HelloParams = serde_json::from_str(
            r#"{"proto":1,"client_version":"0.2.0","client_kind":"cli","capabilities":["error.recovery.v1"]}"#,
        )
        .unwrap();
        assert_eq!(
            with_caps.capabilities,
            vec!["error.recovery.v1".to_string()]
        );

        // #21 & #22 capabilities are advertised; default WhoArgs/CardArgs serialize as `{}` for Phase 1 compat.
        assert!(populated.supports(capability::ME_READONLY));
        assert!(populated.supports(capability::WHO_QUERY_V1));
        assert!(populated.supports(capability::NAMING_CARD_POLICY));
        assert!(populated.supports(capability::LONG_TERM_CARDS_V1));
        let ltc_err = legacy
            .require_capability(capability::LONG_TERM_CARDS_V1, "card --remember")
            .unwrap_err();
        assert_eq!(ltc_err.code, ErrorCode::DaemonCapabilityUnsupported);
        assert_eq!(ltc_err.exit_code, 12);
        assert_eq!(
            serde_json::to_value(CardArgs::default()).unwrap(),
            serde_json::json!({})
        );
        assert!(!CardArgs::default().uses_long_term_card());
        assert!(
            CardArgs {
                remember: true,
                ..CardArgs::default()
            }
            .uses_long_term_card()
        );
        assert!(
            CardArgs {
                forget: true,
                ..CardArgs::default()
            }
            .uses_long_term_card()
        );
        assert_eq!(
            serde_json::to_value(WhoArgs::default()).unwrap(),
            serde_json::json!({})
        );
        assert!(!WhoArgs::default().has_filters());
        assert!(!WhoArgs::default().requires_reservations_cap());
        assert!(
            WhoArgs {
                query: vec!["sql".into()],
                scope: RosterScope::All,
                orphans: false,
            }
            .has_filters()
        );
        assert!(
            WhoArgs {
                query: Vec::new(),
                scope: RosterScope::Peers,
                orphans: false,
            }
            .has_filters()
        );
        assert!(
            WhoArgs {
                orphans: true,
                ..WhoArgs::default()
            }
            .requires_reservations_cap()
        );
        assert!(DAEMON_CAPABILITIES.contains(&capability::SPAWN_RESERVATIONS_V1));
    }

    #[test]
    fn peek_and_progress_types_round_trip_and_advertise_capability() {
        assert!(DAEMON_CAPABILITIES.contains(&capability::PEEK_AND_PROGRESS_V1));
        assert_eq!(Method::parse("peek"), Some(Method::Peek));

        // PeekArgs rejects unknown fields (deny_unknown_fields).
        assert!(
            serde_json::from_str::<PeekArgs>(r#"{"child":"worker","lines":10,"extra":1}"#).is_err()
        );
        let args: PeekArgs = serde_json::from_str(r#"{"child":"worker","lines":15}"#).unwrap();
        assert_eq!(args.child, "worker");
        assert_eq!(args.lines, Some(15));

        let proj = ProgressProjectionInfo {
            instance_id: "i_0123456789abcdef0123456789abcdef".into(),
            turn: 2,
            revision: 4,
            label: Some("T2 · blocked (approval)".into()),
            updated_at: 1_700_000_005_000,
            turn_state: Some(ManagedTurnState::Active),
            terminal_outcome: None,
            ask_id: Some("ask-2".into()),
            started_at: Some(1_700_000_000_000),
            elapsed_ms: Some(5_000),
            waiting_on: WaitingOn::Parent,
        };
        assert_eq!(
            proj.render_compact(),
            "T2 · blocked (approval) · 5s · wait:parent"
        );

        let res = PeekResult {
            host: HostKind::Herdr,
            session: SessionSummary {
                host: HostKind::Herdr,
                name: Some("default".into()),
                endpoint: Some("/tmp/h.sock".into()),
            },
            child_instance_id: proj.instance_id.clone(),
            parent_instance_id: "i_parent".into(),
            pane_id: "w1:p9".into(),
            full_name: Some("worker".into()),
            short: Some("审查".into()),
            address: "worker@w1:p9".into(),
            kind: "claude".into(),
            host_status: "blocked".into(),
            supports_screen_ansi: true,
            turn: Some(2),
            turn_state: Some(ManagedTurnState::Active),
            terminal_outcome: None,
            ask_id: Some("ask-2".into()),
            elapsed_ms: Some(5_000),
            waiting_on: WaitingOn::Parent,
            progress: Some(proj),
            screen: ScreenAssessment {
                input_state: InputState::Unknown,
                prompt_kind: ScreenPromptKind::Approval,
                has_placeholder: false,
                multiline_draft: false,
                recognizable: true,
                active_work: false,
            },
            blocking: Some(PeekBlockingPrompt {
                kind: ScreenPromptKind::Approval,
                requires_human: false,
                parent_answerable: true,
                management_answerable: None,
                reason: None,
                line_start: Some(1),
                line_end: Some(2),
                location: "bottom_modal".into(),
                prompt_id: Some("prm_0123456789abcdef0123456789abcdef".into()),
                prompt_generation: Some(1),
                allowed_actions: vec!["1".into(), "2".into(), "cancel".into()],
                text_input: None,
                expires_at: Some(1_700_000_125_000),
                human_handoff: Some(HumanHandoffPath {
                    host: HostKind::Herdr,
                    session_name: Some("default".into()),
                    pane_id: "w1:p9".into(),
                    address: "worker@w1:p9".into(),
                    summary: "Switch to herdr session 'default' pane w1:p9 (worker@w1:p9) to handle this prompt directly.".into(),
                    inspect_command: "herdr agent read w1:p9".into(),
                }),
            }),
            summary: "turn 2 active (5s), blocked: approval at lines 1-2, waiting on parent".into(),
            requested_lines: 30,
            returned_lines: 2,
            total_lines: 40,
            truncated: true,
            lines: vec![
                "Do you want to run cargo test?".into(),
                "› 1. Allow once".into(),
            ],
            warnings: Vec::new(),
        };
        let encoded = serde_json::to_string(&res).unwrap();
        let decoded: PeekResult = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, res);
        let text = res.render_text();
        assert!(text.contains("peek: worker@w1:p9 \"审查\""));
        assert!(text.contains("blocking: approval at bottom_modal (lines 1-2)"));
        assert!(text.contains("requires_human=no  parent_answerable=yes"));
        assert!(text.contains("prompt_id: prm_0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn answer_protocol_types_reject_raw_keys_and_advertise_capability() {
        assert!(DAEMON_CAPABILITIES.contains(&capability::MANAGED_ANSWER_V1));
        assert!(DAEMON_CAPABILITIES.contains(&capability::MANAGED_ANSWER_TEXT_V1));
        assert_eq!(Method::parse("answer"), Some(Method::Answer));

        // AnswerArgs rejects unknown fields including `keys`, `raw_keys`, `text` (deny_unknown_fields).
        for bad in [
            r#"{"child":"worker","prompt_id":"prm_0123456789abcdef0123456789abcdef","choice":"1","keys":["enter"]}"#,
            r#"{"child":"worker","prompt_id":"prm_0123456789abcdef0123456789abcdef","raw_keys":["enter"]}"#,
            r#"{"child":"worker","prompt_id":"prm_0123456789abcdef0123456789abcdef","text":"hello"}"#,
        ] {
            assert!(
                serde_json::from_str::<AnswerArgs>(bad).is_err(),
                "AnswerArgs must reject unknown fields: {bad}"
            );
        }
        let args: AnswerArgs = serde_json::from_str(
            r#"{"child":"worker","prompt_id":"prm_0123456789abcdef0123456789abcdef","choice":"1"}"#,
        )
        .unwrap();
        assert_eq!(args.child, "worker");
        assert_eq!(args.choice, "1");
        assert_eq!(args.prompt_text, None);
        // Choice-only serialization omits `prompt_text` for backward compatibility with older daemons.
        let choice_wire = serde_json::to_value(&args).unwrap();
        assert!(choice_wire.get("prompt_text").is_none());

        // Restricted text mode deserializes without `choice`, omits empty `choice` on wire, and
        // redacts both raw text AND text length from `canonical_args_redacted_for_persistence()`.
        let text_short: AnswerArgs = serde_json::from_str(
            r#"{"child":"worker","prompt_id":"prm_0123456789abcdef0123456789abcdef","prompt_text":"ok"}"#,
        )
        .unwrap();
        let text_long = AnswerArgs {
            child: "worker".into(),
            prompt_id: "prm_0123456789abcdef0123456789abcdef".into(),
            choice: String::new(),
            prompt_text: Some("CANARY_LONG_SECRET_TEXT_1234567890_ABCDEFGHIJ".into()),
        };
        assert_eq!(text_short.choice, "");
        assert_eq!(text_short.prompt_text.as_deref(), Some("ok"));
        let text_wire = serde_json::to_value(&text_short).unwrap();
        assert!(text_wire.get("choice").is_none());
        assert_eq!(text_wire["prompt_text"], "ok");

        let canon_short = text_short
            .canonical_args_redacted_for_persistence()
            .unwrap();
        let canon_long = text_long.canonical_args_redacted_for_persistence().unwrap();
        assert_eq!(
            canon_short, canon_long,
            "redacted canonical bytes must be identical across different prompt_text lengths"
        );
        let canon_str = String::from_utf8(canon_long).unwrap();
        assert!(!canon_str.contains("CANARY_LONG_SECRET"));
        assert!(!canon_str.contains("ok"));
        let canon_val: Value = serde_json::from_str(&canon_str).unwrap();
        assert_eq!(
            canon_val,
            serde_json::json!({
                "child": "worker",
                "prompt_id": "prm_0123456789abcdef0123456789abcdef",
                "mode": "restricted_text"
            })
        );

        let res = AnswerResult {
            operation_id: "op_0123456789abcdef0123456789abcdef".into(),
            host: HostKind::Hc,
            session: SessionSummary {
                host: HostKind::Hc,
                name: Some("app".into()),
                endpoint: Some("/tmp/hc.sock".into()),
            },
            child_instance_id: "i_child".into(),
            parent_instance_id: "i_parent".into(),
            pane_id: "t7".into(),
            full_name: Some("worker".into()),
            address: "worker@t7".into(),
            kind: "codex".into(),
            turn: Some(1),
            turn_state: Some(ManagedTurnState::Active),
            ask_id: Some("lead-0123456789abcdef0123456789abcdef".into()),
            prompt_kind: ScreenPromptKind::Approval,
            prompt_generation: 1,
            status: AnswerStatus::StillBlocked,
            retry_safe: false,
            host_status: "blocked".into(),
            waiting_on: WaitingOn::Parent,
            progress: None,
            screen: None,
            blocking: Some(PeekBlockingPrompt {
                kind: ScreenPromptKind::Approval,
                requires_human: false,
                parent_answerable: true,
                management_answerable: None,
                reason: None,
                line_start: Some(1),
                line_end: Some(2),
                location: "bottom_modal".into(),
                prompt_id: Some("prm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
                prompt_generation: Some(2),
                allowed_actions: vec!["1".into(), "2".into(), "cancel".into()],
                text_input: None,
                expires_at: Some(1_700_000_240_000),
                human_handoff: None,
            }),
            human_handoff: HumanHandoffPath {
                host: HostKind::Hc,
                session_name: None,
                pane_id: "t7".into(),
                address: "worker@t7".into(),
                summary: "Switch to terminal t7 (worker@t7) in the Herdr app to handle this prompt directly.".into(),
                inspect_command: "hc read t7".into(),
            },
            summary: "still_blocked: approval at lines 1-2".into(),
            lines: vec!["Do you want to run cmd2?".into(), "› 1. Allow once".into()],
            warnings: Vec::new(),
            error: None,
        };
        let encoded = serde_json::to_string(&res).unwrap();
        let decoded: AnswerResult = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, res);
        let text = res.render_text();
        assert!(text.contains("status=still_blocked"));
        assert!(text.contains("prm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(text.contains("human_handoff:"));
    }

    #[test]
    fn start_agent_and_rename_agent_protocol_types_round_trip() {
        assert!(DAEMON_CAPABILITIES.contains(&capability::MANAGEMENT_START_RENAME_V1));
        assert_eq!(Method::parse("start_agent"), Some(Method::StartAgent));
        assert_eq!(Method::parse("rename_agent"), Some(Method::RenameAgent));

        assert!(
            serde_json::from_str::<StartAgentArgs>(r#"{"host":"herdr","cwd":"/tmp","unknown":1}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<RenameAgentArgs>(
                r#"{"to":"instance:i_1","full_name":"alpha","extra":true}"#
            )
            .is_err()
        );

        let start_args = StartAgentArgs {
            host: "herdr".into(),
            session: Some("default".into()),
            cwd: Some("/tmp/repo".into()),
            kind: Some("codex".into()),
            preset: Some("main".into()),
            name: Some("Alpha".into()),
            full_name: Some("alpha".into()),
            role: Some("lead".into()),
            args: vec!["--search".into()],
            prompt: Some("Check status".into()),
            subject: Some("Status".into()),
            no_prompt: false,
        };
        let enc = serde_json::to_string(&start_args).unwrap();
        assert_eq!(
            serde_json::from_str::<StartAgentArgs>(&enc).unwrap(),
            start_args
        );

        let rename_args = RenameAgentArgs {
            to: "instance:i_0123456789abcdef0123456789abcdef".into(),
            full_name: "alpha-v2".into(),
            name: Some("Alpha2".into()),
        };
        let enc_r = serde_json::to_string(&rename_args).unwrap();
        assert_eq!(
            serde_json::from_str::<RenameAgentArgs>(&enc_r).unwrap(),
            rename_args
        );
    }

    #[test]
    fn close_agent_protocol_types_round_trip_and_advertise_capability() {
        assert!(DAEMON_CAPABILITIES.contains(&capability::MANAGEMENT_CLOSE_AGENT_V1));
        assert_eq!(Method::parse("close_agent"), Some(Method::CloseAgent));
        assert!(
            serde_json::from_str::<CloseAgentArgs>(r#"{"to":"instance:i_1","yes":true}"#).is_err(),
            "CloseAgentArgs must reject unknown fields such as yes"
        );
        let args = CloseAgentArgs {
            to: "instance:i_0123456789abcdef0123456789abcdef".into(),
            force: true,
            confirm_snapshot_id: Some("cls_0123456789abcdef0123456789abcdef".into()),
        };
        let enc = serde_json::to_string(&args).unwrap();
        assert_eq!(serde_json::from_str::<CloseAgentArgs>(&enc).unwrap(), args);

        let res = CloseAgentResult {
            operation_id: "op_0123456789abcdef0123456789abcdef".into(),
            status: CloseStatus::ConfirmationRequired,
            all_succeeded: false,
            host: HostKind::Herdr,
            session: SessionSummary {
                host: HostKind::Herdr,
                name: Some("s1".into()),
                endpoint: Some("/tmp/s1.sock".into()),
            },
            session_id: "ws_0123456789abcdef0123456789abcdef".into(),
            instance_id: "i_0123456789abcdef0123456789abcdef".into(),
            agent_role: "main".into(),
            parent_instance_id: None,
            pane_id: "w1:p1".into(),
            full_name: Some("lead".into()),
            address: "herdr/s1/lead@w1:p1".into(),
            kind: "codex".into(),
            confirm_snapshot_id: Some("cls_0123456789abcdef0123456789abcdef".into()),
            snapshot_expires_at: Some(1_700_000_120_000),
            impact: CloseImpactScope {
                has_impact: true,
                direct_close_allowed: false,
                impact_reasons: vec![CloseImpactReason::UnsentDraft],
                target_host_status: "idle".into(),
                target_idle_verified: false,
                target_has_unsent_draft: true,
                target_multiline_draft: false,
                target_input_state: InputState::NonEmpty,
                target_blocking_prompt: ScreenPromptKind::None,
                target_active_work: false,
                target_is_stopping: false,
                target_queue_paused_reason: None,
                running_turns: Vec::new(),
                pending_queue_items: Vec::new(),
                unknown_delivery_items: Vec::new(),
                owned_subagents: Vec::new(),
                working_subagent_count: 0,
                active_spawn_reservations: Vec::new(),
                snapshot_digest: "abc123".into(),
            },
            target_outcome: None,
            subagent_outcomes: Vec::new(),
            affected_tasks: Vec::new(),
            message: "Close requires explicit force confirmation.".into(),
            warnings: Vec::new(),
            error: None,
        };
        let enc_res = serde_json::to_string(&res).unwrap();
        assert!(
            patmat_core::error::validate_persisted_outcome_json(&enc_res).is_ok(),
            "CloseAgentResult MUST stay free of forbidden screen/draft persistence keys"
        );
        assert_eq!(
            serde_json::from_str::<CloseAgentResult>(&enc_res).unwrap(),
            res
        );
        let text = res.render_text();
        assert!(text.contains("unsent_draft=true"));
        assert!(text.contains("cls_0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn daemon_work_inventory_and_prepare_uninstall_result_legacy_and_typed_round_trip() {
        use patmat_core::service::QueuePauseReason;

        // 1. Legacy responses omitting `max_notification_seq` and `pending_notification_count`
        //    must deserialize cleanly with fail-closed `None` and count `0`.
        let legacy_inv_json = r#"{
            "work": {
                "running_count": 0,
                "queued_count": 1,
                "delivery_unknown_count": 0,
                "source": "sqlite"
            },
            "max_queue_seq": 7
        }"#;
        let legacy_inv: DaemonWorkInventoryResult = serde_json::from_str(legacy_inv_json).unwrap();
        assert_eq!(legacy_inv.work.queued_count, 1);
        assert_eq!(legacy_inv.max_queue_seq, Some(7));
        assert_eq!(legacy_inv.max_notification_seq, None);
        assert_eq!(legacy_inv.pending_notification_count, 0);
        assert_eq!(legacy_inv.queue_resume_gate, None);

        let legacy_prep_json = r#"{
            "allowed": false,
            "work": {
                "running_count": 1,
                "queued_count": 0,
                "delivery_unknown_count": 0,
                "source": "sqlite"
            },
            "max_queue_seq": 3
        }"#;
        let legacy_prep: DaemonPrepareUninstallResult =
            serde_json::from_str(legacy_prep_json).unwrap();
        assert!(!legacy_prep.allowed);
        assert_eq!(legacy_prep.work.running_count, 1);
        assert_eq!(legacy_prep.max_queue_seq, Some(3));
        assert_eq!(legacy_prep.max_notification_seq, None);
        assert_eq!(legacy_prep.pending_notification_count, 0);
        assert_eq!(legacy_prep.queue_resume_gate, None);

        // 2. Zero values serialize explicitly (`max_notification_seq: 0`,
        //    `pending_notification_count: 0`) and round-trip cleanly.
        let zero_inv = DaemonWorkInventoryResult {
            work: UninstallWorkSummary::default(),
            max_queue_seq: Some(0),
            max_notification_seq: Some(0),
            pending_notification_count: 0,
            queue_resume_gate: None,
        };
        let zero_inv_val = serde_json::to_value(&zero_inv).unwrap();
        assert_eq!(zero_inv_val["max_queue_seq"], 0);
        assert_eq!(zero_inv_val["max_notification_seq"], 0);
        assert_eq!(zero_inv_val["pending_notification_count"], 0);
        assert_eq!(
            serde_json::from_value::<DaemonWorkInventoryResult>(zero_inv_val).unwrap(),
            zero_inv
        );

        // 3. `None` `max_notification_seq` is omitted on wire while `pending_notification_count`
        //    stays explicit.
        let none_seq_inv = DaemonWorkInventoryResult {
            work: UninstallWorkSummary::default(),
            max_queue_seq: None,
            max_notification_seq: None,
            pending_notification_count: 0,
            queue_resume_gate: None,
        };
        let none_seq_val = serde_json::to_value(&none_seq_inv).unwrap();
        assert!(none_seq_val.get("max_queue_seq").is_none());
        assert!(none_seq_val.get("max_notification_seq").is_none());
        assert_eq!(none_seq_val["pending_notification_count"], 0);
        assert_eq!(
            serde_json::from_value::<DaemonWorkInventoryResult>(none_seq_val).unwrap(),
            none_seq_inv
        );

        // 4. Non-zero populated values with armed gate round-trip identically for both structs.
        let gate = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            Some("0.2.0".to_string()),
            UninstallWorkSummary::default(),
            Some(9),
            Some(14),
            Some(3),
        );
        let full_inv = DaemonWorkInventoryResult {
            work: UninstallWorkSummary::default(),
            max_queue_seq: Some(9),
            max_notification_seq: Some(14),
            pending_notification_count: 3,
            queue_resume_gate: Some(gate.clone()),
        };
        let full_inv_val = serde_json::to_value(&full_inv).unwrap();
        assert_eq!(full_inv_val["max_notification_seq"], 14);
        assert_eq!(full_inv_val["pending_notification_count"], 3);
        assert_eq!(
            serde_json::from_value::<DaemonWorkInventoryResult>(full_inv_val).unwrap(),
            full_inv
        );

        let full_prep = DaemonPrepareUninstallResult {
            allowed: true,
            work: UninstallWorkSummary::default(),
            max_queue_seq: Some(9),
            max_notification_seq: Some(14),
            pending_notification_count: 3,
            queue_resume_gate: Some(gate),
        };
        let full_prep_val = serde_json::to_value(&full_prep).unwrap();
        assert_eq!(full_prep_val["allowed"], true);
        assert_eq!(full_prep_val["max_notification_seq"], 14);
        assert_eq!(full_prep_val["pending_notification_count"], 3);
        assert_eq!(
            serde_json::from_value::<DaemonPrepareUninstallResult>(full_prep_val).unwrap(),
            full_prep
        );
    }

    #[test]
    fn daemon_resume_queue_result_legacy_zero_and_populated_round_trip() {
        use patmat_core::service::QueuePauseReason;

        // 1. Legacy peer response omitting all 7 notification diagnostic fields deserializes
        //    cleanly with 0 counts and empty vectors.
        let legacy_json = r#"{
            "confirmed": false,
            "already_resumed": false,
            "resumed_targets": ["i_target_1"],
            "resumed_queued_count": 1,
            "resumed_queued_ids": ["q_1"],
            "excluded_revoked_count": 0,
            "excluded_ended_count": 1,
            "isolated_delivery_unknown_count": 1,
            "isolated_delivery_unknown_ids": ["q_unk_1"],
            "unknown_deliveries_remain_isolated": true
        }"#;
        let legacy: DaemonResumeQueueResult = serde_json::from_str(legacy_json).unwrap();
        assert!(!legacy.confirmed);
        assert!(!legacy.already_resumed);
        assert_eq!(legacy.resumed_targets, vec!["i_target_1"]);
        assert_eq!(legacy.resumed_queued_count, 1);
        assert_eq!(legacy.resumed_queued_ids, vec!["q_1"]);
        assert_eq!(legacy.excluded_ended_count, 1);
        assert_eq!(legacy.isolated_delivery_unknown_count, 1);
        assert_eq!(legacy.isolated_delivery_unknown_ids, vec!["q_unk_1"]);
        assert!(legacy.unknown_deliveries_remain_isolated);
        assert_eq!(legacy.resumed_notification_count, 0);
        assert!(legacy.resumed_notification_seqs.is_empty());
        assert!(legacy.resumed_notification_targets.is_empty());
        assert_eq!(legacy.excluded_ended_notification_count, 0);
        assert!(legacy.excluded_ended_notification_seqs.is_empty());
        assert_eq!(legacy.paused_target_notification_count, 0);
        assert!(legacy.paused_target_notification_seqs.is_empty());

        // 2. Zero-value / duplicate-confirm response keeps count fields explicit (`0`) while
        //    omitting empty Vec fields on the wire, and round-trips cleanly.
        let zero_res = DaemonResumeQueueResult {
            confirmed: true,
            already_resumed: true,
            confirmed_at_ms: Some(1_700_000_000_123),
            confirmed_by: Some("cli:explicit_user_confirm".to_string()),
            resumed_targets: Vec::new(),
            resumed_queued_count: 0,
            resumed_queued_ids: Vec::new(),
            excluded_revoked_count: 0,
            excluded_ended_count: 0,
            isolated_delivery_unknown_count: 0,
            isolated_delivery_unknown_ids: Vec::new(),
            unknown_deliveries_remain_isolated: true,
            resumed_notification_count: 0,
            resumed_notification_seqs: Vec::new(),
            resumed_notification_targets: Vec::new(),
            excluded_ended_notification_count: 0,
            excluded_ended_notification_seqs: Vec::new(),
            paused_target_notification_count: 0,
            paused_target_notification_seqs: Vec::new(),
            queue_resume_gate: None,
        };
        let zero_val = serde_json::to_value(&zero_res).unwrap();
        assert_eq!(zero_val["resumed_notification_count"], 0);
        assert_eq!(zero_val["excluded_ended_notification_count"], 0);
        assert_eq!(zero_val["paused_target_notification_count"], 0);
        assert!(zero_val.get("resumed_notification_seqs").is_none());
        assert!(zero_val.get("resumed_notification_targets").is_none());
        assert!(zero_val.get("excluded_ended_notification_seqs").is_none());
        assert!(zero_val.get("paused_target_notification_seqs").is_none());
        assert_eq!(
            serde_json::from_value::<DaemonResumeQueueResult>(zero_val).unwrap(),
            zero_res
        );

        // 3. Populated non-empty lists for preview and confirm preserve exact wire names and
        //    round-trip identically.
        let mut gate = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            Some("0.2.0".to_string()),
            UninstallWorkSummary::default(),
            Some(5),
            Some(12),
            Some(4),
        );
        gate.confirm_resume(1_700_000_001_000, "test:confirm".to_string());
        let populated = DaemonResumeQueueResult {
            confirmed: true,
            already_resumed: false,
            confirmed_at_ms: gate.confirmed_at_ms,
            confirmed_by: gate.confirmed_by.clone(),
            resumed_targets: vec!["i_a".to_string(), "i_b".to_string()],
            resumed_queued_count: 1,
            resumed_queued_ids: vec!["q_1".to_string()],
            excluded_revoked_count: 1,
            excluded_ended_count: 1,
            isolated_delivery_unknown_count: 1,
            isolated_delivery_unknown_ids: vec!["q_unk".to_string()],
            unknown_deliveries_remain_isolated: true,
            resumed_notification_count: 2,
            resumed_notification_seqs: vec![10, 11],
            resumed_notification_targets: vec!["i_b".to_string()],
            excluded_ended_notification_count: 1,
            excluded_ended_notification_seqs: vec![9],
            paused_target_notification_count: 1,
            paused_target_notification_seqs: vec![12],
            queue_resume_gate: Some(gate),
        };
        let populated_val = serde_json::to_value(&populated).unwrap();
        assert_eq!(populated_val["resumed_notification_count"], 2);
        assert_eq!(
            populated_val["resumed_notification_seqs"],
            serde_json::json!([10, 11])
        );
        assert_eq!(
            populated_val["resumed_notification_targets"],
            serde_json::json!(["i_b"])
        );
        assert_eq!(populated_val["excluded_ended_notification_count"], 1);
        assert_eq!(
            populated_val["excluded_ended_notification_seqs"],
            serde_json::json!([9])
        );
        assert_eq!(populated_val["paused_target_notification_count"], 1);
        assert_eq!(
            populated_val["paused_target_notification_seqs"],
            serde_json::json!([12])
        );
        assert_eq!(
            serde_json::from_value::<DaemonResumeQueueResult>(populated_val).unwrap(),
            populated
        );
    }

    #[test]
    fn request_record_render_text_includes_refused_result_availability_metadata() {
        let rec = RequestRecord {
            id: "web-0123456789abcdef0123456789abcdef".into(),
            operation_id: "op_0123456789abcdef0123456789abcdef".into(),
            from: AskFromInfo {
                from_type: "agent".into(),
                id: "i_from".into(),
                connection_id: None,
                conversation_id: None,
                address: "web@w1:p1".into(),
                pane_id: Some("w1:p1".into()),
                session_id: Some("ws_1".into()),
            },
            to: AskToInfo {
                instance_id: "i_to".into(),
                host: HostKind::Herdr,
                session_id: "ws_1".into(),
                pane_id: "w1:p2".into(),
                address: "claude@w1:p2".into(),
            },
            subject: "Deploy".into(),
            subject_source: SubjectSource::Explicit,
            created_at: 1000,
            delivery: "delivered".into(),
            execution: "turn_ended".into(),
            answer: "answered".into(),
            acceptance: "unverified".into(),
            reply: None,
            notification: None,
            timed_out: false,
            turn: Some(1),
            turn_state: Some(ManagedTurnState::Closed),
            terminal_outcome: Some(ManagedTurnOutcome::Refused),
            result_status: Some("refused".into()),
            queue_state: None,
            defer_reason: None,
            last_attempt_at: None,
            target_paused_reason: None,
            replaced_by: None,
            cancel_reason: None,
            task_kind: Some("parent_child_ask".into()),
            result_mode: Some("auto_result".into()),
            result_source: Some("auto_transcript".into()),
            result_availability: Some("refused".into()),
            auto_result: None,
            discrepancy: None,
            parent_instance_id: Some("i_from".into()),
            elapsed_ms: Some(420),
            completed_at: Some(1420),
            notification_suppressed: None,
            delivery_resolution: None,
            batch: None,
            retry_of_id: None,
        };
        let rendered = rec.render_text();
        assert!(
            rendered.contains("result_source: auto_transcript"),
            "rendered={rendered}"
        );
        assert!(
            rendered.contains("result_availability: refused"),
            "rendered={rendered}"
        );
        assert!(rendered.contains("elapsed_ms: 420"), "rendered={rendered}");
    }
}
