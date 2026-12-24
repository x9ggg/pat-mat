//! Daemon-held ACP JSON-RPC 2.0 NDJSON client over stdio/Unix transport
//! (Issue #15; Codex ruling #83 Part 3 §8.4–§8.6).
//!
//! Key guarantees:
//! - Single in-flight prompt per ACP session (second concurrent prompt rejected BEFORE writing).
//! - Background reader thread processes `session/update` notifications, `session/prompt` responses,
//!   and `session/request_permission` requests without blocking nested MCP calls.
//! - NEVER auto-approves `session/request_permission` (`allow-once` is forbidden); enters `blocked`
//!   status and cancels only on explicit teardown/cancellation.
//! - NEVER synthesizes `patmat reply` from ACP stdout or `session/prompt` response text.
//! - Reports `delivery_unknown` (never retries) when EOF or timeout occurs after bytes are written.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::dsh_transcript::{
    encode_dsh_permission_requested, encode_dsh_permission_resolved, encode_dsh_prompt_completed,
    encode_dsh_prompt_submitted, encode_dsh_session_update, encode_dsh_transport_closed,
};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::ExecutionState;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::sys::now_utc_ms;

const MAX_ACP_FRAME_BYTES: usize = 2 * 1024 * 1024;
const MAX_ASSISTANT_TEXT_BYTES: usize = 128 * 1024;
const MAX_TURN_EVENTS_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOOL_CALLS_RETAINED: usize = 256;
const MAX_DELIVERED_PROMPTS_RETAINED: usize = 128;
const MAX_COMPLETED_PROMPTS_RETAINED: usize = 64;
const MAX_STATE_TRANSITIONS_RETAINED: usize = 64;

/// Structured permission option advertised by `dsh` in `session/request_permission`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpPermissionOption {
    pub option_id: String,
    pub label: String,
    pub kind: String,
}

/// Live pending `session/request_permission` prompt awaiting authorized `answer`/`answer_dialog`
/// or explicit cancellation (NEVER persisted to disk, NEVER auto-approved).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpPendingPermission {
    pub request_id: Value,
    pub tool_call_id: String,
    pub tool_title: String,
    pub prompt_id: Option<u64>,
    pub options: Vec<AcpPermissionOption>,
    pub observed_at_ms: i64,
}

/// Authorized answer sent back to `dsh` for a pending `session/request_permission`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcpPermissionOutcome {
    Selected { option_id: String },
    Cancelled,
}

/// Reconstructed state seed handed from a detached `dsh-bridge` on Daemon restart reattach (#45).
#[derive(Clone, Debug)]
pub struct AcpReattachSeed {
    pub session_id: String,
    pub next_rpc_id: u64,
    pub state: AcpSessionState,
    pub inflight_prompt_id: Option<u64>,
    pub inflight_saw_progress: bool,
    pub pending_permission: Option<AcpPendingPermission>,
    pub turn_event_seq: u64,
    pub turn_events_ndjson: Vec<u8>,
    pub turn_events_truncated: bool,
    pub prompt_count: u64,
    pub last_prompt_id: Option<u64>,
    pub last_stop_reason: Option<String>,
    pub last_error: Option<String>,
    pub assistant_text: String,
    pub tool_calls: Vec<AcpToolCallEvent>,
    pub delivered_prompt_records: Vec<AcpDeliveredPromptRecord>,
}

/// Live state machine of one ACP session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcpSessionState {
    Idle,
    Working,
    BlockedApproval {
        request_id: Value,
        tool_call_id: String,
        options: Vec<String>,
    },
    Closed {
        reason: String,
    },
}

impl AcpSessionState {
    pub fn roster_status(&self) -> &'static str {
        match self {
            AcpSessionState::Idle => "idle",
            AcpSessionState::Working => "working",
            AcpSessionState::BlockedApproval { .. } => "blocked",
            AcpSessionState::Closed { .. } => "exited",
        }
    }

    pub fn is_closed(&self) -> bool {
        matches!(self, AcpSessionState::Closed { .. })
    }
}

/// Structured observation of one tool call emitted via ACP `session/update`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AcpToolCallEvent {
    pub tool_call_id: String,
    pub title: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_input: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_text: Option<String>,
    /// Monotonic per-session sequence assigned when this tool call was first observed.
    #[serde(default)]
    pub event_seq: u64,
    /// ACP JSON-RPC prompt ID that was in flight when this tool call started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_id: Option<u64>,
    /// True ONLY after a correlated `tool_call_update` was observed for this `tool_call_id`.
    #[serde(default)]
    pub has_update: bool,
}

/// Verified ACP-delivered prompt envelope recorded ONLY after ACP admission is confirmed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpDeliveredPromptRecord {
    pub prompt_id: u64,
    pub text: String,
    pub admitted_at_ms: i64,
    pub execution: String,
}

/// Redacted ACP session state transition recorded for diagnostics and lifecycle verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpStateTransition {
    pub seq: u64,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_id: Option<u64>,
    pub at_ms: i64,
}

/// Bounded structured transcript snapshot used by selftest/diagnostics to observe real `dsh`
/// conversation tool calls and messages (ruling #83 §8.5, #205 B2/B4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AcpTranscriptSnapshot {
    pub status: String,
    pub session_id: String,
    pub state_change_seq: u64,
    pub prompt_count: u64,
    pub tool_calls: Vec<AcpToolCallEvent>,
    pub assistant_text: String,
    /// Verified ACP-delivered incoming prompt envelopes (recorded ONLY after ACP confirms
    /// delivery; never populated on pre-delivery rejection or `delivery_unknown`; MF-17).
    #[serde(default)]
    pub delivered_prompts: Vec<String>,
    /// Prompt-ID-attributed delivered prompt envelopes for strict Event 1 verification (#205 B4).
    #[serde(default)]
    pub delivered_prompt_records: Vec<AcpDeliveredPromptRecord>,
    /// Bounded redacted ACP state transition log (#205 B2/B4).
    #[serde(default)]
    pub state_transitions: Vec<AcpStateTransition>,
    /// Number of queued + in-progress async reply notifications pending for this session (#205 B1/B3).
    #[serde(default)]
    pub pending_notifications: usize,
    /// Most recently admitted ACP JSON-RPC prompt ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_prompt_id: Option<u64>,
    /// Currently in-flight ACP JSON-RPC prompt ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inflight_prompt_id: Option<u64>,
    pub blocked_tool_call_id: Option<String>,
    pub last_stop_reason: Option<String>,
    pub last_error: Option<String>,
}

/// Result of ACP `initialize`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpInitResult {
    pub protocol_version: u64,
    pub agent_name: Option<String>,
    pub agent_version: Option<String>,
}

/// Result of ACP `session/new`.
#[derive(Clone, Debug, PartialEq)]
pub struct AcpNewSessionResult {
    pub session_id: String,
    pub config_options: Vec<Value>,
}

/// Outcome of submitting one prompt over ACP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcpPromptDelivery {
    /// Prompt was accepted by the ACP agent (confirmed via `session/update`, `request_permission`,
    /// or `session/prompt` response).
    Delivered {
        prompt_id: u64,
        execution: ExecutionState,
        stop_reason: Option<String>,
        blocked_tool_call_id: Option<String>,
    },
    /// Delivery definitely did NOT occur (pre-write state check or immediate JSON-RPC error).
    RejectedBeforeDelivery {
        code: ErrorCode,
        host_code: String,
        message: String,
    },
    /// Prompt bytes were written to the ACP stream, but admission/outcome could not be confirmed
    /// (EOF, broken transport, or timeout). Must NEVER be automatically retried (ruling #83 §8.6).
    DeliveryUnknown { host_code: String, message: String },
}

/// Explicit turn-completion outcome keyed strictly by `prompt_id` (#205 B2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcpTurnOutcome {
    Completed { stop_reason: Option<String> },
    RpcError { code: i64, message: String },
    Blocked { tool_call_id: String },
    Closed { reason: String },
    TimedOut,
}

/// Definite pre-write slot reservation refusal (zero bytes written to ACP).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpSlotReject {
    pub code: ErrorCode,
    pub host_code: String,
    pub message: String,
}

/// RAII atomic prompt-slot reservation shared by async reply notification workers, direct ACP
/// delivery, and selftest prompt submission (#205 B1/B2). Dropping an uncommitted reservation
/// cleanly releases the slot back to `Idle`.
pub struct PromptSlotReservation<'a> {
    client: &'a AcpClient,
    prompt_id: u64,
    committed: bool,
}

impl PromptSlotReservation<'_> {
    #[allow(dead_code)]
    pub fn prompt_id(&self) -> u64 {
        self.prompt_id
    }
}

impl Drop for PromptSlotReservation<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        {
            let mut g = self
                .client
                .shared
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if g.inflight_prompt_id == Some(self.prompt_id) {
                g.inflight_prompt_id = None;
                g.inflight_saw_progress = false;
                if !g.state.is_closed() {
                    g.state = AcpSessionState::Idle;
                    g.record_transition("idle", None);
                }
                g.bump_seq();
                self.client.shared.cv.notify_all();
            }
        }
        self.client.shared.notify_listeners();
    }
}

#[derive(Clone, Debug)]
enum RpcOutcome {
    Ok(Value),
    Err { code: i64, message: String },
}

#[derive(Debug)]
struct AcpInner {
    state: AcpSessionState,
    state_change_seq: u64,
    session_id: String,
    prompt_count: u64,
    last_prompt_id: Option<u64>,
    inflight_prompt_id: Option<u64>,
    inflight_saw_progress: bool,
    pending_permission: Option<AcpPendingPermission>,
    completed_prompts: HashMap<u64, (RpcOutcome, bool)>,
    completed_prompt_order: VecDeque<u64>,
    pending_control: HashMap<u64, RpcOutcome>,
    next_tool_event_seq: u64,
    tool_calls: Vec<AcpToolCallEvent>,
    assistant_text: String,
    delivered_prompts: Vec<String>,
    delivered_prompt_records: Vec<AcpDeliveredPromptRecord>,
    state_transitions: Vec<AcpStateTransition>,
    last_stop_reason: Option<String>,
    last_error: Option<String>,
    turn_event_seq: u64,
    turn_events_ndjson: Vec<u8>,
    turn_events_truncated: bool,
    detached_by_daemon: bool,
}

impl AcpInner {
    fn new() -> Self {
        AcpInner {
            state: AcpSessionState::Idle,
            state_change_seq: 1,
            session_id: String::new(),
            prompt_count: 0,
            last_prompt_id: None,
            inflight_prompt_id: None,
            inflight_saw_progress: false,
            pending_permission: None,
            completed_prompts: HashMap::new(),
            completed_prompt_order: VecDeque::new(),
            pending_control: HashMap::new(),
            next_tool_event_seq: 1,
            tool_calls: Vec::new(),
            assistant_text: String::new(),
            delivered_prompts: Vec::new(),
            delivered_prompt_records: Vec::new(),
            state_transitions: vec![AcpStateTransition {
                seq: 1,
                state: "idle".to_string(),
                prompt_id: None,
                at_ms: now_utc_ms(),
            }],
            last_stop_reason: None,
            last_error: None,
            turn_event_seq: 0,
            turn_events_ndjson: Vec::new(),
            turn_events_truncated: false,
            detached_by_daemon: false,
        }
    }

    fn from_reattach_seed(seed: AcpReattachSeed) -> Self {
        let initial_state_name = seed.state.roster_status().to_string();
        let delivered_prompts = seed
            .delivered_prompt_records
            .iter()
            .map(|r| r.text.clone())
            .collect();
        let next_tool_event_seq = seed
            .tool_calls
            .iter()
            .map(|t| t.event_seq)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        AcpInner {
            state: seed.state,
            state_change_seq: 1,
            session_id: seed.session_id,
            prompt_count: seed.prompt_count,
            last_prompt_id: seed.last_prompt_id,
            inflight_prompt_id: seed.inflight_prompt_id,
            inflight_saw_progress: seed.inflight_saw_progress,
            pending_permission: seed.pending_permission,
            completed_prompts: HashMap::new(),
            completed_prompt_order: VecDeque::new(),
            pending_control: HashMap::new(),
            next_tool_event_seq,
            tool_calls: seed.tool_calls,
            assistant_text: seed.assistant_text,
            delivered_prompts,
            delivered_prompt_records: seed.delivered_prompt_records,
            state_transitions: vec![AcpStateTransition {
                seq: 1,
                state: initial_state_name,
                prompt_id: seed.inflight_prompt_id,
                at_ms: now_utc_ms(),
            }],
            last_stop_reason: seed.last_stop_reason,
            last_error: seed.last_error,
            turn_event_seq: seed.turn_event_seq,
            turn_events_ndjson: seed.turn_events_ndjson,
            turn_events_truncated: seed.turn_events_truncated,
            detached_by_daemon: false,
        }
    }

    fn push_turn_event_bytes(&mut self, line: &[u8]) {
        if self.turn_events_ndjson.len().saturating_add(line.len()) > MAX_TURN_EVENTS_BYTES {
            self.turn_events_truncated = true;
            return;
        }
        self.turn_events_ndjson.extend_from_slice(line);
    }

    fn next_turn_seq(&mut self) -> u64 {
        self.turn_event_seq = self.turn_event_seq.saturating_add(1);
        self.turn_event_seq
    }

    fn record_delivered_prompt(&mut self, prompt_id: u64, text: &str, execution: ExecutionState) {
        if self.delivered_prompts.len() >= MAX_DELIVERED_PROMPTS_RETAINED {
            self.delivered_prompts.remove(0);
        }
        self.delivered_prompts.push(text.to_string());
        if self.delivered_prompt_records.len() >= MAX_DELIVERED_PROMPTS_RETAINED {
            self.delivered_prompt_records.remove(0);
        }
        self.delivered_prompt_records
            .push(AcpDeliveredPromptRecord {
                prompt_id,
                text: text.to_string(),
                admitted_at_ms: now_utc_ms(),
                execution: execution.as_str().to_string(),
            });
        self.last_prompt_id = Some(prompt_id);
    }

    fn record_completed_prompt(&mut self, prompt_id: u64, outcome: RpcOutcome, saw_progress: bool) {
        if !self.completed_prompts.contains_key(&prompt_id) {
            if self.completed_prompt_order.len() >= MAX_COMPLETED_PROMPTS_RETAINED {
                if let Some(oldest) = self.completed_prompt_order.pop_front() {
                    self.completed_prompts.remove(&oldest);
                }
            }
            self.completed_prompt_order.push_back(prompt_id);
        }
        self.completed_prompts
            .insert(prompt_id, (outcome, saw_progress));
    }

    fn record_transition(&mut self, state: &str, prompt_id: Option<u64>) {
        let next_seq = self.state_change_seq.saturating_add(1);
        if self.state_transitions.len() >= MAX_STATE_TRANSITIONS_RETAINED {
            self.state_transitions.remove(0);
        }
        self.state_transitions.push(AcpStateTransition {
            seq: next_seq,
            state: state.to_string(),
            prompt_id,
            at_ms: now_utc_ms(),
        });
    }

    fn bump_seq(&mut self) {
        self.state_change_seq = self.state_change_seq.saturating_add(1);
    }

    fn append_assistant_text(&mut self, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
        self.assistant_text.push_str(chunk);
        if self.assistant_text.len() > MAX_ASSISTANT_TEXT_BYTES {
            let excess = self.assistant_text.len() - MAX_ASSISTANT_TEXT_BYTES;
            let mut cut = excess;
            while cut < self.assistant_text.len() && !self.assistant_text.is_char_boundary(cut) {
                cut += 1;
            }
            self.assistant_text.drain(..cut);
        }
    }

    fn record_tool_call(&mut self, mut ev: AcpToolCallEvent) {
        if let Some(existing) = self
            .tool_calls
            .iter_mut()
            .find(|t| t.tool_call_id == ev.tool_call_id)
        {
            existing.status = ev.status;
            if !ev.title.is_empty() && existing.title.is_empty() {
                existing.title = ev.title;
            }
            if ev.raw_input.is_some() {
                existing.raw_input = ev.raw_input;
            }
            if ev.output_text.is_some() {
                existing.output_text = ev.output_text;
            }
            if ev.has_update {
                existing.has_update = true;
            }
            if existing.prompt_id.is_none() {
                existing.prompt_id = ev.prompt_id.or(self.inflight_prompt_id);
            }
        } else {
            let seq = self.next_tool_event_seq;
            self.next_tool_event_seq = self.next_tool_event_seq.saturating_add(1);
            ev.event_seq = seq;
            if ev.prompt_id.is_none() {
                ev.prompt_id = self.inflight_prompt_id;
            }
            if self.tool_calls.len() >= MAX_TOOL_CALLS_RETAINED {
                self.tool_calls.remove(0);
            }
            self.tool_calls.push(ev);
        }
    }
}

type StateListener = Arc<dyn Fn() + Send + Sync>;

struct AcpShared {
    inner: Mutex<AcpInner>,
    cv: Condvar,
    listeners: Mutex<Vec<StateListener>>,
}

impl AcpShared {
    fn notify_listeners(&self) {
        let cbs: Vec<StateListener> = self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for cb in cbs {
            cb();
        }
    }
}

type SharedWriter = Arc<Mutex<Option<BufWriter<Box<dyn Write + Send>>>>>;

/// Daemon-held ACP client owning the exclusive stdio/Unix NDJSON stream to one `dsh --profile acp`.
pub struct AcpClient {
    writer: SharedWriter,
    shared: Arc<AcpShared>,
    next_id: AtomicU64,
    shutdown_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    _reader_thread: thread::JoinHandle<()>,
}

impl AcpClient {
    /// Start an ACP client over a paired reader and writer (Unix socket or pipes).
    pub fn start(reader: Box<dyn Read + Send>, writer: Box<dyn Write + Send>) -> Self {
        Self::start_with_inner(reader, writer, AcpInner::new(), 1)
    }

    /// Reconstruct a live ACP client over a reattached detached `dsh-bridge` socket without
    /// recreating the ACP session or interrupting any in-flight/blocked turn (#45 AC3).
    pub fn start_reattached(
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        seed: AcpReattachSeed,
    ) -> Self {
        let next_id = seed.next_rpc_id.max(1);
        let inner = AcpInner::from_reattach_seed(seed);
        Self::start_with_inner(reader, writer, inner, next_id)
    }

    fn start_with_inner(
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        inner: AcpInner,
        next_rpc_id: u64,
    ) -> Self {
        let writer_arc: SharedWriter = Arc::new(Mutex::new(Some(BufWriter::new(writer))));
        let shared = Arc::new(AcpShared {
            inner: Mutex::new(inner),
            cv: Condvar::new(),
            listeners: Mutex::new(Vec::new()),
        });

        let r_shared = Arc::clone(&shared);
        let r_writer = Arc::clone(&writer_arc);
        let handle = thread::Builder::new()
            .name("dsh-acp-reader".into())
            .spawn(move || reader_loop(reader, r_shared, r_writer))
            .expect("spawn dsh-acp-reader thread");

        AcpClient {
            writer: writer_arc,
            shared,
            next_id: AtomicU64::new(next_rpc_id),
            shutdown_hook: Mutex::new(None),
            _reader_thread: handle,
        }
    }

    /// Attach a transport-level shutdown hook (e.g. `UnixStream::shutdown(Shutdown::Both)`) so
    /// `detach_without_closing()` immediately delivers EOF to a detached `dsh-bridge` even while
    /// this process is still alive and draining.
    pub fn with_shutdown_hook(self, hook: impl FnOnce() + Send + 'static) -> Self {
        *self.shutdown_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
        self
    }

    /// Return the current canonical NDJSON turn-event byte offset (captured right before
    /// submitting a prompt so stale prior-turn text is strictly excluded).
    pub fn current_turn_events_offset(&self) -> u64 {
        let g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        u64::try_from(g.turn_events_ndjson.len()).unwrap_or(0)
    }

    /// Export the current `(session_id, ndjson_bytes, truncated)` canonical turn-event stream for
    /// unified auto-result matching (`match_dsh_acp_turn_from_bytes`).
    pub fn export_turn_events(&self) -> (String, Vec<u8>, bool) {
        let g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        (
            g.session_id.clone(),
            g.turn_events_ndjson.clone(),
            g.turn_events_truncated,
        )
    }

    /// Return the current monotonic turn-event sequence number (persisted on reattach descriptors).
    pub fn last_turn_event_seq(&self) -> u64 {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .turn_event_seq
    }

    /// Return the live pending `session/request_permission` prompt if blocked on approval.
    pub fn pending_permission(&self) -> Option<AcpPendingPermission> {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_permission
            .clone()
    }

    /// Send a bridge-local control frame (`{"__patmat_bridge_ctl": ...}`) intercepted by
    /// `dsh-bridge` and NEVER forwarded to `dsh.stdin`.
    ///
    /// Rejects any payload lacking a recognized `__patmat_bridge_ctl` command so non-ACP internal
    /// frames can NEVER leak into `dsh.stdin` (P3 / FIX-03).
    pub fn send_bridge_control(&self, ctl: &Value) -> Result<(), PatmatError> {
        let Some(cmd) = ctl.get("__patmat_bridge_ctl").and_then(Value::as_str) else {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "bridge control frame must specify a string __patmat_bridge_ctl command",
            )
            .with_stage("dsh_acp"));
        };
        if !matches!(cmd, "set_turn_context" | "update_metadata" | "shutdown") {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("unrecognized bridge control command: {cmd}"),
            )
            .with_stage("dsh_acp"));
        }
        self.write_json(ctl)
    }

    /// Send an authorized JSON-RPC response to a pending `session/request_permission` prompt.
    ///
    /// NEVER auto-approves; validates exact `request_id` and advertised `option_id` before writing.
    pub fn respond_permission(
        &self,
        expected_request_id: &Value,
        outcome: AcpPermissionOutcome,
    ) -> Result<(), PatmatError> {
        let (req_id, tool_call_id, cur_pid, session_id, outcome_label, resp_json) = {
            let g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref pending) = g.pending_permission else {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    "dsh ACP session has no pending approval prompt",
                )
                .with_stage("dsh_acp"));
            };
            if &pending.request_id != expected_request_id {
                return Err(PatmatError::new(
                    ErrorCode::RequestExpired,
                    "dsh ACP approval prompt has changed or already resolved",
                )
                .with_stage("dsh_acp"));
            }
            let (label, payload) = match &outcome {
                AcpPermissionOutcome::Selected { option_id } => {
                    if !pending.options.is_empty()
                        && !pending.options.iter().any(|o| o.option_id == *option_id)
                    {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "option_id '{option_id}' is not advertised by pending dsh ACP approval"
                            ),
                        )
                        .with_stage("dsh_acp"));
                    }
                    (
                        format!("selected:{option_id}"),
                        json!({
                            "jsonrpc": "2.0",
                            "id": pending.request_id,
                            "result": {
                                "outcome": {
                                    "outcome": "selected",
                                    "optionId": option_id,
                                }
                            }
                        }),
                    )
                }
                AcpPermissionOutcome::Cancelled => (
                    "cancelled".to_string(),
                    json!({
                        "jsonrpc": "2.0",
                        "id": pending.request_id,
                        "result": {
                            "outcome": { "outcome": "cancelled" }
                        }
                    }),
                ),
            };
            (
                pending.request_id.clone(),
                pending.tool_call_id.clone(),
                g.inflight_prompt_id,
                g.session_id.clone(),
                label,
                payload,
            )
        };

        self.write_json(&resp_json)?;

        {
            let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.pending_permission
                .as_ref()
                .is_some_and(|p| p.request_id == req_id)
            {
                g.pending_permission = None;
                let seq = g.next_turn_seq();
                let line = encode_dsh_permission_resolved(
                    seq,
                    now_utc_ms(),
                    &session_id,
                    cur_pid,
                    &tool_call_id,
                    &outcome_label,
                );
                g.push_turn_event_bytes(&line);
                if matches!(g.state, AcpSessionState::BlockedApproval { .. }) {
                    if g.inflight_prompt_id.is_some() {
                        g.state = AcpSessionState::Working;
                        g.record_transition("working", cur_pid);
                    } else {
                        g.state = AcpSessionState::Idle;
                        g.record_transition("idle", None);
                    }
                }
                g.bump_seq();
                self.shared.cv.notify_all();
            }
        }
        self.shared.notify_listeners();
        Ok(())
    }

    /// Cancel an active or blocked ACP turn cleanly via `session/cancel` (plus cancelling any
    /// pending permission request) WITHOUT closing the ACP session or terminating `dsh` (#45 AC2).
    pub fn cancel_turn(&self, session_id: &str) -> Result<(), PatmatError> {
        let pending = self.pending_permission();
        if let Some(p) = pending {
            let _ = self.respond_permission(&p.request_id, AcpPermissionOutcome::Cancelled);
        }
        if session_id.is_empty() || !self.is_alive() {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                "dsh ACP session is closed; cannot cancel turn",
            )
            .with_stage("dsh_acp"));
        }
        self.write_json(&json!({
            "jsonrpc": "2.0",
            "method": "session/cancel",
            "params": { "sessionId": session_id }
        }))
    }

    /// Wait until an in-flight/blocked turn transitions to `Idle` or `Closed` (or timeout).
    pub fn wait_until_idle_or_closed(&self, timeout: Duration) -> AcpSessionState {
        let deadline = Instant::now() + timeout;
        let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if matches!(
                g.state,
                AcpSessionState::Idle | AcpSessionState::Closed { .. }
            ) {
                return g.state.clone();
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return g.state.clone();
            }
            let (next_g, _) = self
                .shared
                .cv
                .wait_timeout(g, remaining)
                .unwrap_or_else(|e| e.into_inner());
            g = next_g;
        }
    }

    /// Detach ONLY Daemon's side of the bridge transport on Daemon stop (#45 AC3).
    ///
    /// NEVER sends `session/cancel`, `session/close`, or permission `cancelled` so the execution-
    /// side `dsh-bridge` and `dsh --profile acp` survive Daemon stop/restart uninterrupted.
    pub fn detach_without_closing(&self) {
        {
            let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.detached_by_daemon = true;
            if !g.state.is_closed() {
                let pid = g.inflight_prompt_id;
                g.state = AcpSessionState::Closed {
                    reason: "detached on daemon stop".into(),
                };
                g.record_transition("detached", pid);
            }
            g.inflight_prompt_id = None;
            g.inflight_saw_progress = false;
            g.pending_permission = None;
            g.bump_seq();
            self.shared.cv.notify_all();
        }
        {
            let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
            *w = None;
        }
        if let Some(hook) = self
            .shutdown_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            hook();
        }
        self.shared.notify_listeners();
    }

    pub fn status(&self) -> AcpSessionState {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state
            .clone()
    }

    pub fn is_alive(&self) -> bool {
        !self.status().is_closed()
    }

    pub fn state_change_seq(&self) -> u64 {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state_change_seq
    }

    pub fn add_state_listener(&self, listener: Arc<dyn Fn() + Send + Sync>) {
        self.shared
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(listener);
    }

    pub fn snapshot(&self) -> AcpTranscriptSnapshot {
        let g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let blocked_tool_call_id = match &g.state {
            AcpSessionState::BlockedApproval { tool_call_id, .. } => Some(tool_call_id.clone()),
            _ => None,
        };
        AcpTranscriptSnapshot {
            status: g.state.roster_status().to_string(),
            session_id: g.session_id.clone(),
            state_change_seq: g.state_change_seq,
            prompt_count: g.prompt_count,
            tool_calls: g.tool_calls.clone(),
            assistant_text: g.assistant_text.clone(),
            delivered_prompts: g.delivered_prompts.clone(),
            delivered_prompt_records: g.delivered_prompt_records.clone(),
            state_transitions: g.state_transitions.clone(),
            pending_notifications: 0,
            last_prompt_id: g.last_prompt_id,
            inflight_prompt_id: g.inflight_prompt_id,
            blocked_tool_call_id,
            last_stop_reason: g.last_stop_reason.clone(),
            last_error: g.last_error.clone(),
        }
    }

    fn write_json(&self, msg: &Value) -> Result<(), PatmatError> {
        let mut bytes = serde_json::to_vec(msg).map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("ACP serialize error: {e}"),
            )
            .with_stage("dsh_acp")
        })?;
        bytes.push(b'\n');

        let mut w_guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let Some(writer) = w_guard.as_mut() else {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                "ACP transport is already closed",
            )
            .with_stage("dsh_acp"));
        };
        writer
            .write_all(&bytes)
            .and_then(|_| writer.flush())
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::IpcError,
                    format!("ACP transport write failed: {e}"),
                )
                .with_stage("dsh_acp")
            })
    }

    fn call_control(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, PatmatError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.write_json(&req)?;

        let deadline = Instant::now() + timeout;
        let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(outcome) = g.pending_control.remove(&id) {
                return match outcome {
                    RpcOutcome::Ok(val) => Ok(val),
                    RpcOutcome::Err { code, message } => Err(PatmatError::new(
                        ErrorCode::HostUnsupported,
                        format!("ACP {method} failed (code {code}): {message}"),
                    )
                    .with_stage("dsh_acp")),
                };
            }
            if let AcpSessionState::Closed { ref reason } = g.state {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!("ACP transport closed during {method}: {reason}"),
                )
                .with_stage("dsh_acp"));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(PatmatError::new(
                    ErrorCode::WaitTimeout,
                    format!("ACP {method} timed out after {}ms", timeout.as_millis()),
                )
                .with_stage("dsh_acp"));
            }
            let (next_g, _) = self
                .shared
                .cv
                .wait_timeout(g, remaining)
                .unwrap_or_else(|e| e.into_inner());
            g = next_g;
        }
    }

    /// Perform ACP `initialize`.
    pub fn initialize(&self, timeout: Duration) -> Result<AcpInitResult, PatmatError> {
        let res = self.call_control(
            "initialize",
            json!({
                "protocolVersion": 1,
                "clientInfo": {
                    "name": "patmat-daemon",
                    "version": VERSION,
                },
                "clientCapabilities": {},
            }),
            timeout,
        )?;
        let protocol_version = res
            .get("protocolVersion")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    "ACP initialize response missing protocolVersion",
                )
                .with_stage("dsh_acp")
            })?;
        let agent_name = res
            .pointer("/agentInfo/name")
            .and_then(Value::as_str)
            .map(str::to_string);
        let agent_version = res
            .pointer("/agentInfo/version")
            .and_then(Value::as_str)
            .map(str::to_string);
        Ok(AcpInitResult {
            protocol_version,
            agent_name,
            agent_version,
        })
    }

    /// Perform ACP `session/new` mounting ONLY the caller-supplied ordinary MCP server list.
    pub fn new_session(
        &self,
        cwd: &str,
        mcp_servers: Vec<Value>,
        timeout: Duration,
    ) -> Result<AcpNewSessionResult, PatmatError> {
        let res = self.call_control(
            "session/new",
            json!({
                "cwd": cwd,
                "mcpServers": mcp_servers,
            }),
            timeout,
        )?;
        let session_id = res
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    "ACP session/new response missing non-empty sessionId",
                )
                .with_stage("dsh_acp")
            })?
            .to_string();
        let config_options = res
            .get("configOptions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        {
            let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.session_id = session_id.clone();
            g.bump_seq();
        }
        Ok(AcpNewSessionResult {
            session_id,
            config_options,
        })
    }

    /// Perform ACP `session/set_config_option` (e.g. switching model route to `deepseek-account`).
    pub fn set_config_option(
        &self,
        session_id: &str,
        config_id: &str,
        value: &str,
        timeout: Duration,
    ) -> Result<Value, PatmatError> {
        self.call_control(
            "session/set_config_option",
            json!({
                "sessionId": session_id,
                "configId": config_id,
                "value": value,
            }),
            timeout,
        )
    }

    /// Atomically reserve the single in-flight prompt slot BEFORE writing anything to ACP
    /// (#205 B1/B2). Shared by direct delivery, async reply notification workers, and selftest
    /// prompt submission so checking `Idle` and writing never race.
    pub fn try_reserve_prompt_slot(
        &self,
        session_id: &str,
    ) -> Result<PromptSlotReservation<'_>, AcpSlotReject> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &g.state {
            AcpSessionState::Closed { reason } => {
                return Err(AcpSlotReject {
                    code: ErrorCode::StaleInstance,
                    host_code: "acp_closed".into(),
                    message: format!("dsh ACP session is closed ({reason}); not delivered"),
                });
            }
            AcpSessionState::BlockedApproval { tool_call_id, .. } => {
                return Err(AcpSlotReject {
                    code: ErrorCode::Blocked,
                    host_code: "acp_approval_blocked".into(),
                    message: format!(
                        "dsh ACP session is blocked waiting for manual approval (toolCallId={tool_call_id}); not delivered"
                    ),
                });
            }
            AcpSessionState::Working => {
                return Err(AcpSlotReject {
                    code: ErrorCode::Busy,
                    host_code: "acp_session_busy".into(),
                    message: "dsh ACP session already has an in-flight prompt; retry once idle"
                        .into(),
                });
            }
            AcpSessionState::Idle => {}
        }
        if g.inflight_prompt_id.is_some() {
            return Err(AcpSlotReject {
                code: ErrorCode::Busy,
                host_code: "acp_session_busy".into(),
                message: "dsh ACP session already has an in-flight prompt; retry once idle".into(),
            });
        }
        if !g.session_id.is_empty() && g.session_id != session_id {
            return Err(AcpSlotReject {
                code: ErrorCode::StaleInstance,
                host_code: "acp_session_mismatch".into(),
                message: format!(
                    "ACP sessionId mismatch (expected {}, got {session_id}); not delivered",
                    g.session_id
                ),
            });
        }
        g.state = AcpSessionState::Working;
        g.inflight_prompt_id = Some(id);
        g.inflight_saw_progress = false;
        g.prompt_count = g.prompt_count.saturating_add(1);
        g.record_transition("working", Some(id));
        g.bump_seq();
        Ok(PromptSlotReservation {
            client: self,
            prompt_id: id,
            committed: false,
        })
    }

    /// Deliver one prompt using a pre-reserved atomic prompt slot (#205 B1/B2).
    ///
    /// Writes the `session/prompt` frame ONCE, holds ZERO SQLite locks while waiting, NEVER clears
    /// in-flight on first `session/update`, and records confirmed delivered prompts ONLY after ACP
    /// confirms admission.
    pub fn deliver_reserved_prompt(
        &self,
        mut slot: PromptSlotReservation<'_>,
        session_id: &str,
        text: &str,
        admission_timeout: Duration,
    ) -> AcpPromptDelivery {
        let id = slot.prompt_id;
        // Mark committed BEFORE writing so Drop never releases an ambiguous in-flight prompt.
        slot.committed = true;

        // 1. Record `prompt_submitted` in canonical turn-event stream & write `session/prompt` ONCE.
        {
            let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let seq = g.next_turn_seq();
            let line = encode_dsh_prompt_submitted(seq, now_utc_ms(), session_id, id, text);
            g.push_turn_event_bytes(&line);
        }
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [
                    { "type": "text", "text": text }
                ]
            }
        });
        if let Err(err) = self.write_json(&req) {
            {
                let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                if g.inflight_prompt_id == Some(id) {
                    g.inflight_prompt_id = None;
                    g.inflight_saw_progress = false;
                    if !g.state.is_closed() {
                        g.state = AcpSessionState::Closed {
                            reason: err.message.clone(),
                        };
                        g.record_transition("closed", Some(id));
                    }
                    g.bump_seq();
                    self.shared.cv.notify_all();
                }
            }
            self.shared.notify_listeners();
            return AcpPromptDelivery::DeliveryUnknown {
                host_code: "acp_write_error".into(),
                message: format!(
                    "ACP prompt write failed ({}); outcome is unknown and was NOT retried",
                    err.message
                ),
            };
        }

        // 2. Observe admission: wait for first `session/update`, `session/request_permission`,
        //    `session/prompt` response for `id`, EOF, or bounded admission timeout.
        let deadline = Instant::now() + admission_timeout;
        let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some((outcome, saw_progress)) = g.completed_prompts.get(&id).cloned() {
                return match outcome {
                    RpcOutcome::Ok(val) => {
                        let stop_reason = val
                            .get("stopReason")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        g.record_delivered_prompt(id, text, ExecutionState::TurnEnded);
                        AcpPromptDelivery::Delivered {
                            prompt_id: id,
                            execution: ExecutionState::TurnEnded,
                            stop_reason,
                            blocked_tool_call_id: None,
                        }
                    }
                    RpcOutcome::Err { code, message } => {
                        // -32602 (invalid params: busy / unknown session / empty prompt) is a
                        // definite pre-execution rejection by `dsh-acp` (`dsh-acp/lib/index.js:740`).
                        if code == -32602 && !saw_progress {
                            let err_code = if message.contains("already in flight") {
                                ErrorCode::Busy
                            } else if message.contains("unknown session")
                                || message.contains("closing")
                            {
                                ErrorCode::StaleInstance
                            } else {
                                ErrorCode::DeliveryFailed
                            };
                            AcpPromptDelivery::RejectedBeforeDelivery {
                                code: err_code,
                                host_code: format!("acp_rpc_{code}"),
                                message: format!("ACP session/prompt rejected: {message}"),
                            }
                        } else if saw_progress {
                            // Turn started and then errored after prompt was delivered.
                            g.record_delivered_prompt(id, text, ExecutionState::TurnEnded);
                            AcpPromptDelivery::Delivered {
                                prompt_id: id,
                                execution: ExecutionState::TurnEnded,
                                stop_reason: Some("error".into()),
                                blocked_tool_call_id: None,
                            }
                        } else {
                            AcpPromptDelivery::DeliveryUnknown {
                                host_code: format!("acp_rpc_{code}"),
                                message: format!(
                                    "ACP session/prompt returned error {code} ({message}); delivery uncertain, NOT retried"
                                ),
                            }
                        }
                    }
                };
            }

            if let AcpSessionState::BlockedApproval {
                ref tool_call_id, ..
            } = g.state
            {
                let tc_id = tool_call_id.clone();
                g.record_delivered_prompt(id, text, ExecutionState::Blocked);
                return AcpPromptDelivery::Delivered {
                    prompt_id: id,
                    execution: ExecutionState::Blocked,
                    stop_reason: None,
                    blocked_tool_call_id: Some(tc_id),
                };
            }

            if g.inflight_prompt_id == Some(id) && g.inflight_saw_progress {
                g.record_delivered_prompt(id, text, ExecutionState::Started);
                return AcpPromptDelivery::Delivered {
                    prompt_id: id,
                    execution: ExecutionState::Started,
                    stop_reason: None,
                    blocked_tool_call_id: None,
                };
            }

            if let AcpSessionState::Closed { ref reason } = g.state {
                return AcpPromptDelivery::DeliveryUnknown {
                    host_code: "acp_eof_after_write".into(),
                    message: format!(
                        "ACP transport closed after writing prompt ({reason}); outcome is unknown and was NOT retried"
                    ),
                };
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return AcpPromptDelivery::DeliveryUnknown {
                    host_code: "acp_admission_timeout".into(),
                    message: format!(
                        "ACP prompt was written but no update or response arrived within {}ms; outcome is unknown and was NOT retried",
                        admission_timeout.as_millis()
                    ),
                };
            }

            let (next_g, _) = self
                .shared
                .cv
                .wait_timeout(g, remaining)
                .unwrap_or_else(|e| e.into_inner());
            g = next_g;
        }
    }

    /// Deliver one prompt to the bound ACP session.
    ///
    /// Enforces single-in-flight prompt (ruling #83 §8.6), never auto-approves permission requests,
    /// holds ZERO SQLite locks while waiting, and classifies pre-write rejections vs confirmed
    /// delivery vs `delivery_unknown` (never retrying).
    pub fn deliver_prompt(
        &self,
        session_id: &str,
        text: &str,
        admission_timeout: Duration,
    ) -> AcpPromptDelivery {
        let slot = match self.try_reserve_prompt_slot(session_id) {
            Ok(s) => s,
            Err(rej) => {
                return AcpPromptDelivery::RejectedBeforeDelivery {
                    code: rej.code,
                    host_code: rej.host_code,
                    message: rej.message,
                };
            }
        };
        self.deliver_reserved_prompt(slot, session_id, text, admission_timeout)
    }

    /// Wait strictly for `prompt_id` to reach a terminal turn outcome (`Completed`, `RpcError`,
    /// `Blocked`, `Closed`, or `TimedOut`), preventing subsequent turns from overwriting an
    /// unconsumed result (#205 B2).
    pub fn wait_for_prompt_completion(&self, prompt_id: u64, timeout: Duration) -> AcpTurnOutcome {
        let deadline = Instant::now() + timeout;
        let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some((outcome, _)) = g.completed_prompts.get(&prompt_id) {
                return match outcome {
                    RpcOutcome::Ok(val) => AcpTurnOutcome::Completed {
                        stop_reason: val
                            .get("stopReason")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    },
                    RpcOutcome::Err { code, message } => AcpTurnOutcome::RpcError {
                        code: *code,
                        message: message.clone(),
                    },
                };
            }
            if let AcpSessionState::BlockedApproval {
                ref tool_call_id, ..
            } = g.state
            {
                if g.inflight_prompt_id == Some(prompt_id) {
                    return AcpTurnOutcome::Blocked {
                        tool_call_id: tool_call_id.clone(),
                    };
                }
            }
            if let AcpSessionState::Closed { ref reason } = g.state {
                return AcpTurnOutcome::Closed {
                    reason: reason.clone(),
                };
            }
            if g.inflight_prompt_id != Some(prompt_id) {
                // Not in flight and not recorded in completed_prompts (e.g. evicted or never ran).
                return AcpTurnOutcome::TimedOut;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return AcpTurnOutcome::TimedOut;
            }
            let (next_g, _) = self
                .shared
                .cv
                .wait_timeout(g, remaining)
                .unwrap_or_else(|e| e.into_inner());
            g = next_g;
        }
    }

    /// Wait until any in-flight prompt finishes (returns to `Idle`), enters `BlockedApproval`, or
    /// the transport closes.
    #[cfg(all(test, unix))]
    pub fn wait_until_not_working(&self, timeout: Duration) -> AcpSessionState {
        let deadline = Instant::now() + timeout;
        let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if !matches!(g.state, AcpSessionState::Working) {
                return g.state.clone();
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return g.state.clone();
            }
            let (next_g, _) = self
                .shared
                .cv
                .wait_timeout(g, remaining)
                .unwrap_or_else(|e| e.into_inner());
            g = next_g;
        }
    }

    /// Gracefully close the ACP session (`cancelled` for any pending permission request — NEVER
    /// `allow-once` — followed by `session/cancel`, `session/close`, and writer EOF).
    pub fn close(&self, session_id: &str, timeout: Duration) {
        let pending_perm_id = {
            let g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            match &g.state {
                AcpSessionState::BlockedApproval { request_id, .. } => Some(request_id.clone()),
                _ => None,
            }
        };

        if let Some(req_id) = pending_perm_id {
            let cancel_resp = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "outcome": { "outcome": "cancelled" }
                }
            });
            let _ = self.write_json(&cancel_resp);
        }

        if !session_id.is_empty() && self.is_alive() {
            let _ = self.write_json(&json!({
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": { "sessionId": session_id }
            }));
            let _ = self.call_control("session/close", json!({ "sessionId": session_id }), timeout);
        }

        // Drop writer to signal stdin EOF to `dsh-acp-app` (`exitOnStdinEnd`).
        {
            let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
            *w = None;
        }
        {
            let mut g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !g.state.is_closed() {
                let pid = g.inflight_prompt_id;
                g.state = AcpSessionState::Closed {
                    reason: "closed by daemon".into(),
                };
                g.record_transition("closed", pid);
            }
            g.inflight_prompt_id = None;
            g.inflight_saw_progress = false;
            g.bump_seq();
            self.shared.cv.notify_all();
        }
        self.shared.notify_listeners();
    }
}

/// Parse ACP `session/new` grouped `configOptions` and select the required low-cost
/// `deepseek-account` Flash model opaque selector value (Codex ruling #184 §1.3).
///
/// Rules:
/// - Find `id == "model"`, `type == "select"`.
/// - Inspect ONLY the `group == "deepseek-account"` option group (never `deepseek-official`).
/// - Prefer `"deepseek-flash"`, then fall back to `"deepseek-v4-flash"`.
/// - NEVER auto-upgrade to Pro or any other model.
/// - Return the exact opaque `value` string advertised by the catalog.
pub fn select_deepseek_account_model_value(
    config_options: &[Value],
) -> Result<String, PatmatError> {
    let Some(model_opt) = config_options.iter().find(|opt| {
        opt.get("id").and_then(Value::as_str) == Some("model")
            && opt.get("type").and_then(Value::as_str) == Some("select")
    }) else {
        return Err(PatmatError::new(
            ErrorCode::HostUnsupported,
            "ACP session/new configOptions missing model select option (id=\"model\", type=\"select\")",
        )
        .with_stage("dsh_acp"));
    };

    let Some(groups) = model_opt.get("options").and_then(Value::as_array) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "ACP model configOptions has no option groups; deepseek-account authentication unavailable",
        )
        .with_stage("dsh_acp"));
    };

    let Some(account_group) = groups
        .iter()
        .find(|g| g.get("group").and_then(Value::as_str) == Some("deepseek-account"))
    else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "ACP model configOptions missing group=\"deepseek-account\"; DeepSeek account authentication unavailable or expired",
        )
        .with_stage("dsh_acp"));
    };

    let entries = account_group
        .get("options")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let mut flash_value: Option<String> = None;
    let mut v4_flash_value: Option<String> = None;

    for entry in entries {
        let Some(raw_val) = entry.get("value").and_then(Value::as_str) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<Value>(raw_val) else {
            continue;
        };
        let Some(arr) = parsed.as_array() else {
            continue;
        };
        if arr.len() != 2 {
            continue;
        }
        let Some(provider) = arr[0].as_str() else {
            continue;
        };
        let Some(model) = arr[1].as_str() else {
            continue;
        };
        if provider != "deepseek-account" {
            continue;
        }
        if model == "deepseek-flash" && flash_value.is_none() {
            flash_value = Some(raw_val.to_string());
        } else if model == "deepseek-v4-flash" && v4_flash_value.is_none() {
            v4_flash_value = Some(raw_val.to_string());
        }
    }

    if let Some(v) = flash_value.or(v4_flash_value) {
        return Ok(v);
    }

    Err(PatmatError::new(
        ErrorCode::HostUnsupported,
        "ACP deepseek-account catalog did not advertise allowed low-cost model (deepseek-flash or deepseek-v4-flash); refusing to fall back or upgrade to Pro",
    )
    .with_stage("dsh_acp"))
}

/// Strictly verify `session/set_config_option` returned `configOptions[].currentValue == expected_value`
/// for `id == "model"` (Codex ruling #184 §1.3).
pub fn verify_selected_model_current_value(
    set_response: &Value,
    expected_value: &str,
) -> Result<(), PatmatError> {
    let Some(options) = set_response.get("configOptions").and_then(Value::as_array) else {
        return Err(PatmatError::new(
            ErrorCode::HostUnsupported,
            "ACP session/set_config_option response missing configOptions array",
        )
        .with_stage("dsh_acp"));
    };
    let Some(model_opt) = options
        .iter()
        .find(|opt| opt.get("id").and_then(Value::as_str) == Some("model"))
    else {
        return Err(PatmatError::new(
            ErrorCode::HostUnsupported,
            "ACP session/set_config_option response missing id=\"model\" option",
        )
        .with_stage("dsh_acp"));
    };
    let actual = model_opt.get("currentValue").and_then(Value::as_str);
    if actual != Some(expected_value) {
        return Err(PatmatError::new(
            ErrorCode::HostUnsupported,
            format!(
                "ACP model selection mismatch: expected currentValue={expected_value}, got {actual:?}"
            ),
        )
        .with_stage("dsh_acp"));
    }
    Ok(())
}

fn reader_loop(reader: Box<dyn Read + Send>, shared: Arc<AcpShared>, writer: SharedWriter) {
    let mut br = BufReader::new(reader);
    let mut line = Vec::new();

    loop {
        line.clear();
        match read_bounded_line(&mut br, &mut line, MAX_ACP_FRAME_BYTES) {
            Ok(0) => {
                mark_closed(&shared, "EOF on ACP stream");
                return;
            }
            Ok(_) => {
                let trimmed = trim_ascii_whitespace(&line);
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(val) = serde_json::from_slice::<Value>(trimmed) else {
                    mark_closed(&shared, "malformed JSON frame on ACP stream");
                    return;
                };
                handle_incoming_message(&shared, &writer, val);
            }
            Err(reason) => {
                mark_closed(&shared, &reason);
                return;
            }
        }
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, String> {
    let mut total = 0usize;
    loop {
        let buf = reader
            .fill_buf()
            .map_err(|e| format!("ACP read error: {e}"))?;
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err(format!("ACP frame exceeded {max_bytes} bytes"));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        if total + buf.len() > max_bytes {
            return Err(format!("ACP frame exceeded {max_bytes} bytes"));
        }
        let len = buf.len();
        out.extend_from_slice(buf);
        reader.consume(len);
        total += len;
    }
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|i| i + 1)
        .unwrap_or(start);
    &bytes[start..end]
}

fn handle_incoming_message(shared: &Arc<AcpShared>, writer: &SharedWriter, val: Value) {
    let method = val.get("method").and_then(Value::as_str);
    let id = val.get("id").cloned();

    match (method, id) {
        // 1. Server-to-client JSON-RPC REQUEST (e.g. `session/request_permission`).
        (Some(m), Some(req_id)) => {
            if m == "session/request_permission" {
                let tool_call_id = val
                    .pointer("/params/toolCall/toolCallId")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let tool_title = val
                    .pointer("/params/toolCall/title")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&tool_call_id)
                    .to_string();
                let structured_options: Vec<AcpPermissionOption> = val
                    .pointer("/params/options")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|o| {
                                let option_id = o.get("optionId").and_then(Value::as_str)?;
                                let label = o
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.trim().is_empty())
                                    .unwrap_or(option_id)
                                    .to_string();
                                let kind = o
                                    .get("kind")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                Some(AcpPermissionOption {
                                    option_id: option_id.to_string(),
                                    label,
                                    kind,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let options: Vec<String> = structured_options
                    .iter()
                    .map(|o| o.option_id.clone())
                    .collect();

                // NEVER auto-approve! Record blocked state and wait for authorized answer / cancellation.
                {
                    let mut g = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let cur_pid = g.inflight_prompt_id;
                    let sid = g.session_id.clone();
                    let obs_now = now_utc_ms();
                    g.pending_permission = Some(AcpPendingPermission {
                        request_id: req_id.clone(),
                        tool_call_id: tool_call_id.clone(),
                        tool_title,
                        prompt_id: cur_pid,
                        options: structured_options,
                        observed_at_ms: obs_now,
                    });
                    let seq = g.next_turn_seq();
                    let line =
                        encode_dsh_permission_requested(seq, obs_now, &sid, cur_pid, &tool_call_id);
                    g.push_turn_event_bytes(&line);
                    g.state = AcpSessionState::BlockedApproval {
                        request_id: req_id,
                        tool_call_id,
                        options,
                    };
                    g.inflight_saw_progress = true;
                    g.record_transition("blocked", cur_pid);
                    g.bump_seq();
                    shared.cv.notify_all();
                }
                shared.notify_listeners();
            } else {
                // Unknown server-to-client request: return JSON-RPC Method Not Found (never approve).
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": format!("patmat ACP client does not support method {m}")
                    }
                });
                if let Ok(mut bytes) = serde_json::to_vec(&resp) {
                    bytes.push(b'\n');
                    let mut wg = writer.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(w) = wg.as_mut() {
                        let _ = w.write_all(&bytes).and_then(|_| w.flush());
                    }
                }
            }
        }
        // 2. Server-to-client NOTIFICATION (`session/update`).
        (Some(m), None) => {
            if m == "session/update" {
                handle_session_update(shared, &val);
            }
        }
        // 3. JSON-RPC RESPONSE to one of our requests.
        (None, Some(resp_id)) => {
            let Some(num_id) = resp_id.as_u64() else {
                return;
            };
            let outcome = if let Some(err) = val.get("error") {
                let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32603);
                let message = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("ACP error")
                    .to_string();
                RpcOutcome::Err { code, message }
            } else {
                RpcOutcome::Ok(val.get("result").cloned().unwrap_or(Value::Null))
            };

            let mut state_changed = false;
            {
                let mut g = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                if g.inflight_prompt_id == Some(num_id) {
                    g.inflight_prompt_id = None;
                    g.pending_permission = None;
                    let sid = g.session_id.clone();
                    let seq = g.next_turn_seq();
                    let line = match &outcome {
                        RpcOutcome::Ok(res) => {
                            let sr = res
                                .get("stopReason")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                            g.last_stop_reason = sr.clone();
                            g.last_error = None;
                            encode_dsh_prompt_completed(
                                seq,
                                now_utc_ms(),
                                &sid,
                                num_id,
                                sr.as_deref(),
                                None,
                                None,
                            )
                        }
                        RpcOutcome::Err { code, message } => {
                            g.last_error = Some(message.clone());
                            encode_dsh_prompt_completed(
                                seq,
                                now_utc_ms(),
                                &sid,
                                num_id,
                                None,
                                Some(*code),
                                Some(message.as_str()),
                            )
                        }
                    };
                    g.push_turn_event_bytes(&line);
                    let saw_progress = g.inflight_saw_progress;
                    g.inflight_saw_progress = false;
                    g.record_completed_prompt(num_id, outcome, saw_progress);
                    g.record_transition("turn_ended", Some(num_id));
                    if !g.state.is_closed() {
                        g.state = AcpSessionState::Idle;
                        g.record_transition("idle", None);
                    }
                    g.bump_seq();
                    state_changed = true;
                } else {
                    g.pending_control.insert(num_id, outcome);
                }
                shared.cv.notify_all();
            }
            if state_changed {
                shared.notify_listeners();
            }
        }
        (None, None) => {}
    }
}

fn handle_session_update(shared: &Arc<AcpShared>, val: &Value) {
    let Some(update) = val.pointer("/params/update") else {
        return;
    };
    let kind = update
        .get("sessionUpdate")
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut g = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
    // Ignore updates for a mismatched sessionId if one is already bound.
    if !g.session_id.is_empty() {
        if let Some(sid) = val.pointer("/params/sessionId").and_then(Value::as_str) {
            if sid != g.session_id {
                return;
            }
        }
    }

    // MF-17 / Q17: Only correlated turn-execution updates count as prompt admission progress;
    // uncorrelated metadata notifications (`available_commands_update`, `config_option_update`, etc.)
    // MUST NEVER confirm prompt delivery.
    let is_turn_progress = match kind {
        "agent_message_chunk" => {
            if let Some(txt) = update.pointer("/content/text").and_then(Value::as_str) {
                g.append_assistant_text(txt);
            }
            true
        }
        "agent_thought_chunk" => true,
        "tool_call" => {
            let tool_call_id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let title = update
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let status = update
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("in_progress")
                .to_string();
            let raw_input = update.get("rawInput").cloned();
            if !tool_call_id.is_empty() {
                let pid = g.inflight_prompt_id;
                g.record_tool_call(AcpToolCallEvent {
                    tool_call_id,
                    title,
                    status,
                    raw_input,
                    output_text: None,
                    event_seq: 0,
                    prompt_id: pid,
                    has_update: false,
                });
            }
            true
        }
        "tool_call_update" => {
            let tool_call_id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let status = update
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("completed")
                .to_string();
            let mut text_parts = Vec::new();
            if let Some(items) = update.get("content").and_then(Value::as_array) {
                for item in items {
                    if let Some(t) = item.pointer("/content/text").and_then(Value::as_str) {
                        text_parts.push(t);
                    }
                }
            }
            let output_text = if text_parts.is_empty() {
                None
            } else {
                Some(text_parts.join("\n"))
            };
            if !tool_call_id.is_empty() {
                let pid = g.inflight_prompt_id;
                g.record_tool_call(AcpToolCallEvent {
                    tool_call_id,
                    title: String::new(),
                    status,
                    raw_input: None,
                    output_text,
                    event_seq: 0,
                    prompt_id: pid,
                    has_update: true,
                });
            }
            true
        }
        _ => false,
    };

    // Record canonical `session_update` line in the in-memory NDJSON turn-event stream.
    let sid = g.session_id.clone();
    let cur_pid = g.inflight_prompt_id;
    let seq = g.next_turn_seq();
    let line = encode_dsh_session_update(seq, now_utc_ms(), &sid, cur_pid, update);
    g.push_turn_event_bytes(&line);

    if is_turn_progress && g.inflight_prompt_id.is_some() {
        g.inflight_saw_progress = true;
    }
    g.bump_seq();
    shared.cv.notify_all();
}

fn mark_closed(shared: &Arc<AcpShared>, reason: &str) {
    {
        let mut g = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let was_detached = g.detached_by_daemon;
        let pid = g.inflight_prompt_id;
        if !was_detached && !g.state.is_closed() {
            let sid = g.session_id.clone();
            let seq = g.next_turn_seq();
            let line = encode_dsh_transport_closed(seq, now_utc_ms(), &sid, pid, reason);
            g.push_turn_event_bytes(&line);
            g.state = AcpSessionState::Closed {
                reason: reason.to_string(),
            };
            g.record_transition("closed", pid);
        }
        g.inflight_prompt_id = None;
        g.inflight_saw_progress = false;
        g.pending_permission = None;
        g.bump_seq();
        shared.cv.notify_all();
    }
    shared.notify_listeners();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn acp_client_handles_init_session_prompt_busy_and_permission_without_auto_approve() {
        let (client_sock, peer_sock) = UnixStream::pair().unwrap();
        let client_r = client_sock.try_clone().unwrap();
        let client = AcpClient::start(Box::new(client_r), Box::new(client_sock));

        let peer = thread::spawn(move || {
            let mut br = BufReader::new(peer_sock.try_clone().unwrap());
            let mut bw = BufWriter::new(peer_sock);
            let mut read_msg = || -> Option<Value> {
                let mut line = String::new();
                if br.read_line(&mut line).ok()? == 0 {
                    return None;
                }
                serde_json::from_str(&line).ok()
            };
            let mut send = |v: Value| {
                let mut b = serde_json::to_vec(&v).unwrap();
                b.push(b'\n');
                bw.write_all(&b).unwrap();
                bw.flush().unwrap();
            };

            // 1. initialize
            let init = read_msg().unwrap();
            assert_eq!(init["method"], "initialize");
            send(json!({
                "jsonrpc": "2.0",
                "id": init["id"],
                "result": {
                    "protocolVersion": 1,
                    "agentInfo": { "name": "fake-dsh-acp", "version": "0.0.1" }
                }
            }));

            // 2. session/new
            let ns = read_msg().unwrap();
            assert_eq!(ns["method"], "session/new");
            send(json!({
                "jsonrpc": "2.0",
                "id": ns["id"],
                "result": { "sessionId": "acp-sess-1", "configOptions": [] }
            }));

            // 3. session/prompt -> triggers permission request (client must NEVER send allow-once!)
            let p1 = read_msg().unwrap();
            assert_eq!(p1["method"], "session/prompt");
            send(json!({
                "jsonrpc": "2.0",
                "id": "perm-1",
                "method": "session/request_permission",
                "params": {
                    "sessionId": "acp-sess-1",
                    "toolCall": { "toolCallId": "tc-1" },
                    "options": [
                        { "optionId": "allow-once", "name": "Allow once", "kind": "allow_once" },
                        { "optionId": "reject-once", "name": "Reject", "kind": "reject_once" }
                    ]
                }
            }));

            // Wait for close() to send cancelled outcome (NEVER allow-once!)
            let perm_reply = read_msg().unwrap();
            assert_eq!(perm_reply["id"], "perm-1");
            assert_eq!(perm_reply["result"]["outcome"]["outcome"], "cancelled");

            // Handle session/cancel and session/close
            let cancel_notif = read_msg().unwrap();
            assert_eq!(cancel_notif["method"], "session/cancel");
            let close_req = read_msg().unwrap();
            assert_eq!(close_req["method"], "session/close");
            send(json!({
                "jsonrpc": "2.0",
                "id": close_req["id"],
                "result": {}
            }));
        });

        let init = client.initialize(Duration::from_secs(2)).unwrap();
        assert_eq!(init.protocol_version, 1);
        let ns = client
            .new_session("/tmp", vec![], Duration::from_secs(2))
            .unwrap();
        assert_eq!(ns.session_id, "acp-sess-1");

        let delivery = client.deliver_prompt("acp-sess-1", "hi", Duration::from_secs(2));
        assert!(matches!(
            delivery,
            AcpPromptDelivery::Delivered {
                execution: ExecutionState::Blocked,
                stop_reason: None,
                ref blocked_tool_call_id,
                ..
            } if blocked_tool_call_id.as_deref() == Some("tc-1")
        ));

        // Subsequent prompt while blocked MUST be rejected before writing!
        let second = client.deliver_prompt("acp-sess-1", "second", Duration::from_secs(2));
        assert!(matches!(
            second,
            AcpPromptDelivery::RejectedBeforeDelivery {
                code: ErrorCode::Blocked,
                ..
            }
        ));

        client.close("acp-sess-1", Duration::from_secs(2));
        peer.join().unwrap();
    }

    #[test]
    fn uncorrelated_metadata_updates_never_confirm_prompt_delivery_and_verified_prompts_recorded() {
        let (client_sock, peer_sock) = UnixStream::pair().unwrap();
        let client_r = client_sock.try_clone().unwrap();
        let client = AcpClient::start(Box::new(client_r), Box::new(client_sock));

        let peer = thread::spawn(move || {
            let mut br = BufReader::new(peer_sock.try_clone().unwrap());
            let mut bw = BufWriter::new(peer_sock);
            let mut read_msg = || -> Option<Value> {
                let mut line = String::new();
                if br.read_line(&mut line).ok()? == 0 {
                    return None;
                }
                serde_json::from_str(&line).ok()
            };
            let mut send = |v: Value| {
                let mut b = serde_json::to_vec(&v).unwrap();
                b.push(b'\n');
                bw.write_all(&b).unwrap();
                bw.flush().unwrap();
            };

            let init = read_msg().unwrap();
            send(json!({
                "jsonrpc": "2.0",
                "id": init["id"],
                "result": { "protocolVersion": 1 }
            }));
            let ns = read_msg().unwrap();
            send(json!({
                "jsonrpc": "2.0",
                "id": ns["id"],
                "result": { "sessionId": "acp-mf17", "configOptions": [] }
            }));

            // Prompt 1: peer emits unrelated metadata updates (`available_commands_update`,
            // `config_option_update`) BEFORE rejecting with `-32602`. Client MUST return
            // `RejectedBeforeDelivery`, NOT `Delivered { Started }`!
            let p1 = read_msg().unwrap();
            send(json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": "acp-mf17",
                    "update": { "sessionUpdate": "available_commands_update", "commands": [] }
                }
            }));
            send(json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": "acp-mf17",
                    "update": { "sessionUpdate": "config_option_update", "configOptions": [] }
                }
            }));
            send(json!({
                "jsonrpc": "2.0",
                "id": p1["id"],
                "error": { "code": -32602, "message": "a prompt is already in flight" }
            }));

            // Prompt 2: peer emits correlated `agent_message_chunk` (WITHOUT echoing raw reply header)
            // and finishes turn -> MUST return `Delivered` AND record the delivered prompt envelope!
            let p2 = read_msg().unwrap();
            send(json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": "acp-mf17",
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": { "type": "text", "text": "Got it, thanks!" }
                    }
                }
            }));
            send(json!({
                "jsonrpc": "2.0",
                "id": p2["id"],
                "result": { "stopReason": "end_turn" }
            }));

            // Prompt 3: peer emits unrelated `available_commands_update` then drops EOF -> MUST return
            // `DeliveryUnknown` and MUST NOT record prompt 3 in `delivered_prompts`!
            let _p3 = read_msg().unwrap();
            send(json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": "acp-mf17",
                    "update": { "sessionUpdate": "available_commands_update", "commands": [] }
                }
            }));
            drop(bw);
        });

        client.initialize(Duration::from_secs(2)).unwrap();
        client
            .new_session("/tmp", vec![], Duration::from_secs(2))
            .unwrap();

        let d1 = client.deliver_prompt("acp-mf17", "rejected-prompt", Duration::from_secs(2));
        assert!(
            matches!(
                d1,
                AcpPromptDelivery::RejectedBeforeDelivery {
                    code: ErrorCode::Busy,
                    ..
                }
            ),
            "metadata updates + -32602 MUST yield RejectedBeforeDelivery, got {d1:?}"
        );
        assert!(
            client.snapshot().delivered_prompts.is_empty(),
            "rejected prompt must NOT be recorded in delivered_prompts"
        );

        let reply_env = "[pat&mat reply ask-1] from=dsh-r\nPM1R-token-xyz";
        let d2 = client.deliver_prompt("acp-mf17", reply_env, Duration::from_secs(2));
        assert!(matches!(d2, AcpPromptDelivery::Delivered { .. }));
        let _ = client.wait_until_not_working(Duration::from_secs(2));
        let snap2 = client.snapshot();
        assert_eq!(snap2.delivered_prompts, vec![reply_env.to_string()]);
        assert_eq!(snap2.assistant_text, "Got it, thanks!");

        let d3 = client.deliver_prompt("acp-mf17", "eof-prompt", Duration::from_secs(2));
        assert!(
            matches!(d3, AcpPromptDelivery::DeliveryUnknown { .. }),
            "metadata update + EOF MUST yield DeliveryUnknown, got {d3:?}"
        );
        let snap3 = client.snapshot();
        assert_eq!(
            snap3.delivered_prompts,
            vec![reply_env.to_string()],
            "DeliveryUnknown prompt must NOT be recorded in delivered_prompts"
        );

        peer.join().unwrap();
    }

    #[test]
    fn select_deepseek_account_model_prefers_flash_then_v4_flash_and_never_pro() {
        let both = vec![json!({
            "id": "model",
            "category": "model",
            "type": "select",
            "currentValue": "[\"deepseek-official\",\"deepseek-v4-flash\"]",
            "options": [
                {
                    "group": "deepseek-official",
                    "name": "DeepSeek",
                    "options": [
                        { "value": "[\"deepseek-official\",\"deepseek-flash\"]", "name": "Flash" }
                    ]
                },
                {
                    "group": "deepseek-account",
                    "name": "DeepSeek Account",
                    "options": [
                        { "value": "[\"deepseek-account\",\"deepseek-pro\"]", "name": "Pro" },
                        { "value": "[\"deepseek-account\",\"deepseek-v4-flash\"]", "name": "V4 Flash" },
                        { "value": "[\"deepseek-account\",\"deepseek-flash\"]", "name": "Flash" }
                    ]
                }
            ]
        })];
        assert_eq!(
            select_deepseek_account_model_value(&both).unwrap(),
            "[\"deepseek-account\",\"deepseek-flash\"]"
        );

        // Falls back to deepseek-v4-flash when deepseek-flash is absent.
        let v4_only = vec![json!({
            "id": "model",
            "type": "select",
            "options": [
                {
                    "group": "deepseek-account",
                    "options": [
                        { "value": "[\"deepseek-account\",\"deepseek-pro\"]" },
                        { "value": "[\"deepseek-account\",\"deepseek-v4-flash\"]" }
                    ]
                }
            ]
        })];
        assert_eq!(
            select_deepseek_account_model_value(&v4_only).unwrap(),
            "[\"deepseek-account\",\"deepseek-v4-flash\"]"
        );

        // Refuses Pro-only catalog (never upgrades!).
        let pro_only = vec![json!({
            "id": "model",
            "type": "select",
            "options": [
                {
                    "group": "deepseek-account",
                    "options": [
                        { "value": "[\"deepseek-account\",\"deepseek-pro\"]" },
                        { "value": "[\"deepseek-account\",\"deepseek-v4-pro\"]" }
                    ]
                }
            ]
        })];
        assert_eq!(
            select_deepseek_account_model_value(&pro_only)
                .unwrap_err()
                .code,
            ErrorCode::HostUnsupported
        );

        // Missing deepseek-account group (only deepseek-official present) yields AuthDenied.
        let official_only = vec![json!({
            "id": "model",
            "type": "select",
            "options": [
                {
                    "group": "deepseek-official",
                    "options": [
                        { "value": "[\"deepseek-official\",\"deepseek-flash\"]" }
                    ]
                }
            ]
        })];
        assert_eq!(
            select_deepseek_account_model_value(&official_only)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // Wrong provider tuple inside deepseek-account group is rejected.
        let spoofed_provider = vec![json!({
            "id": "model",
            "type": "select",
            "options": [
                {
                    "group": "deepseek-account",
                    "options": [
                        { "value": "[\"deepseek-official\",\"deepseek-flash\"]" }
                    ]
                }
            ]
        })];
        assert_eq!(
            select_deepseek_account_model_value(&spoofed_provider)
                .unwrap_err()
                .code,
            ErrorCode::HostUnsupported
        );
    }

    #[test]
    fn verify_selected_model_current_value_requires_strict_match() {
        let expected = "[\"deepseek-account\",\"deepseek-flash\"]";
        let ok_resp = json!({
            "configOptions": [
                {
                    "id": "model",
                    "type": "select",
                    "currentValue": expected,
                    "options": []
                }
            ]
        });
        assert!(verify_selected_model_current_value(&ok_resp, expected).is_ok());

        let wrong_resp = json!({
            "configOptions": [
                {
                    "id": "model",
                    "type": "select",
                    "currentValue": "[\"deepseek-official\",\"deepseek-v4-flash\"]",
                    "options": []
                }
            ]
        });
        assert_eq!(
            verify_selected_model_current_value(&wrong_resp, expected)
                .unwrap_err()
                .code,
            ErrorCode::HostUnsupported
        );

        let missing_resp = json!({ "configOptions": [] });
        assert_eq!(
            verify_selected_model_current_value(&missing_resp, expected)
                .unwrap_err()
                .code,
            ErrorCode::HostUnsupported
        );
    }

    #[test]
    fn b2_prompt_id_completion_tracking_never_overwritten_and_update_never_clears_inflight() {
        use std::sync::atomic::AtomicUsize;

        let (client_sock, peer_sock) = UnixStream::pair().unwrap();
        let client_r = client_sock.try_clone().unwrap();
        let client = AcpClient::start(Box::new(client_r), Box::new(client_sock));
        let wakes = Arc::new(AtomicUsize::new(0));
        let w_clone = Arc::clone(&wakes);
        client.add_state_listener(Arc::new(move || {
            w_clone.fetch_add(1, Ordering::SeqCst);
        }));

        let peer = thread::spawn(move || {
            let mut br = BufReader::new(peer_sock.try_clone().unwrap());
            let mut bw = BufWriter::new(peer_sock);
            let mut read_msg = || -> Option<Value> {
                let mut line = String::new();
                if br.read_line(&mut line).ok()? == 0 {
                    return None;
                }
                serde_json::from_str(&line).ok()
            };
            let mut send = |v: Value| {
                let mut b = serde_json::to_vec(&v).unwrap();
                b.push(b'\n');
                bw.write_all(&b).unwrap();
                bw.flush().unwrap();
            };

            let init = read_msg().unwrap();
            send(json!({ "jsonrpc": "2.0", "id": init["id"], "result": { "protocolVersion": 1 } }));
            let ns = read_msg().unwrap();
            send(
                json!({ "jsonrpc": "2.0", "id": ns["id"], "result": { "sessionId": "acp-b2", "configOptions": [] } }),
            );

            // Turn 1: send a `session/update` (must NOT clear in-flight!), pause 120ms, then end turn with `end_turn`.
            let p1 = read_msg().unwrap();
            send(json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": "acp-b2",
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": { "type": "text", "text": "turn1-progress" }
                    }
                }
            }));
            thread::sleep(Duration::from_millis(120));
            send(json!({
                "jsonrpc": "2.0",
                "id": p1["id"],
                "result": { "stopReason": "end_turn" }
            }));

            // Turn 2: immediately return with different stopReason `max_tokens`.
            let p2 = read_msg().unwrap();
            send(json!({
                "jsonrpc": "2.0",
                "id": p2["id"],
                "result": { "stopReason": "max_tokens" }
            }));

            // Turn 3: hang until peer drops EOF so wait_for_prompt_completion sees Closed.
            let _p3 = read_msg().unwrap();
            send(json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": "acp-b2",
                    "update": { "sessionUpdate": "agent_thought_chunk", "content": { "type": "text", "text": "thinking" } }
                }
            }));
            thread::sleep(Duration::from_millis(120));
            drop(bw);
        });

        client.initialize(Duration::from_secs(2)).unwrap();
        client
            .new_session("/tmp", vec![], Duration::from_secs(2))
            .unwrap();

        // Uncommitted PromptSlotReservation dropped MUST restore Idle and wake listeners!
        {
            let slot = client.try_reserve_prompt_slot("acp-b2").unwrap();
            assert!(slot.prompt_id() > 0);
            assert_eq!(client.status(), AcpSessionState::Working);
            // Concurrent reservation while held MUST fail with Busy!
            let conflict = client.try_reserve_prompt_slot("acp-b2");
            assert!(matches!(conflict, Err(ref r) if r.code == ErrorCode::Busy));
        }
        assert_eq!(client.status(), AcpSessionState::Idle);
        assert!(wakes.load(Ordering::SeqCst) >= 1);

        // Turn 1: `deliver_prompt` returns `Started` on first `session/update`, while session
        // REMAINS `Working` (in-flight NOT cleared on `session/update`!).
        let d1 = client.deliver_prompt("acp-b2", "turn-1", Duration::from_secs(2));
        let p1_id = match d1 {
            AcpPromptDelivery::Delivered {
                prompt_id,
                execution: ExecutionState::Started,
                ..
            } => prompt_id,
            other => panic!("expected Started delivery for turn 1, got {other:?}"),
        };
        assert_eq!(client.status(), AcpSessionState::Working);
        let concurrent = client.deliver_prompt("acp-b2", "concurrent", Duration::from_secs(1));
        assert!(matches!(
            concurrent,
            AcpPromptDelivery::RejectedBeforeDelivery {
                code: ErrorCode::Busy,
                ..
            }
        ));
        // Short timeout on wait_for_prompt_completion returns TimedOut while still working!
        assert_eq!(
            client.wait_for_prompt_completion(p1_id, Duration::from_millis(10)),
            AcpTurnOutcome::TimedOut
        );
        // Full wait succeeds with Turn 1's stopReason.
        assert_eq!(
            client.wait_for_prompt_completion(p1_id, Duration::from_secs(2)),
            AcpTurnOutcome::Completed {
                stop_reason: Some("end_turn".into()),
            }
        );

        // Turn 2 runs and completes with `max_tokens` — MUST NOT overwrite Turn 1's outcome!
        let d2 = client.deliver_prompt("acp-b2", "turn-2", Duration::from_secs(2));
        let p2_id = match d2 {
            AcpPromptDelivery::Delivered { prompt_id, .. } => prompt_id,
            other => panic!("expected Delivered for turn 2, got {other:?}"),
        };
        assert_ne!(p1_id, p2_id);
        assert_eq!(
            client.wait_for_prompt_completion(p2_id, Duration::from_secs(2)),
            AcpTurnOutcome::Completed {
                stop_reason: Some("max_tokens".into()),
            }
        );
        assert_eq!(
            client.wait_for_prompt_completion(p1_id, Duration::from_secs(1)),
            AcpTurnOutcome::Completed {
                stop_reason: Some("end_turn".into()),
            },
            "Turn 2 completion MUST NOT overwrite Turn 1 completion keyed by prompt_id"
        );

        // Turn 3 admitted, then EOF -> wait_for_prompt_completion returns Closed (NOT Completed!).
        let d3 = client.deliver_prompt("acp-b2", "turn-3", Duration::from_secs(2));
        let p3_id = match d3 {
            AcpPromptDelivery::Delivered { prompt_id, .. } => prompt_id,
            other => panic!("expected Delivered for turn 3, got {other:?}"),
        };
        assert!(matches!(
            client.wait_for_prompt_completion(p3_id, Duration::from_secs(2)),
            AcpTurnOutcome::Closed { .. }
        ));

        peer.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn p3_send_bridge_control_rejects_non_control_and_unknown_frames_without_writing() {
        let (client_sock, mut peer_sock) = UnixStream::pair().unwrap();
        peer_sock
            .set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();
        let client_r = client_sock.try_clone().unwrap();
        let client = AcpClient::start(Box::new(client_r), Box::new(client_sock));

        // Missing `__patmat_bridge_ctl` (the exact P3 bug frame!) MUST be rejected before write.
        let err1 = client
            .send_bridge_control(&json!({ "cmd": "update_metadata", "instance_id": "i_test" }))
            .expect_err("frame without __patmat_bridge_ctl must be rejected");
        assert_eq!(err1.code, ErrorCode::InvalidArgument);

        // Unknown control command MUST also be rejected.
        let err2 = client
            .send_bridge_control(&json!({ "__patmat_bridge_ctl": "evil_cmd" }))
            .expect_err("unrecognized __patmat_bridge_ctl command must be rejected");
        assert_eq!(err2.code, ErrorCode::InvalidArgument);

        // Zero frames were leaked to the underlying ACP transport!
        let mut peek_buf = [0u8; 64];
        assert!(
            peer_sock.read(&mut peek_buf).is_err(),
            "rejected non-control frames must not write to transport"
        );

        // Valid control frame passes through cleanly.
        client
            .send_bridge_control(&json!({ "__patmat_bridge_ctl": "shutdown" }))
            .unwrap();
        let mut line = String::new();
        let mut br = BufReader::new(peer_sock);
        br.read_line(&mut line).unwrap();
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["__patmat_bridge_ctl"], "shutdown");
    }
}
