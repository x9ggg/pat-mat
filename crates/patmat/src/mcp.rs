//! Native Rust MCP stdio server (`patmat-rs mcp`, rulings Q5, Q10, Q12, Q13, Q16, Q20 & board #25 Q2).
//!
//! Modularized around [`McpMode`] so Issue #11 can add `Management { client_id }` cleanly on top
//! of the same framed stdio transport, redacted logging, Q20 structured tool results, and
//! non-blocking cancellable wait engine.
//!
//! Concurrency & ordering invariants:
//! - Stdout carries ONLY compact newline-delimited JSON-RPC 2.0 frames, serialized via a `Mutex`.
//! - Fast / non-waiting calls run synchronously in arrival order so pipelined sequences
//!   (e.g. Codex `thread-A` -> `thread-B` -> `thread-A` on `who`) stay deterministic.
//! - Long-running operations (`ask{wait_seconds > 0}`, `get_result{wait_seconds > 0}`, all valid
//!   `spawn` calls with or without `prompt`, and `stop`) run on bounded worker threads
//!   (`MAX_CONCURRENT_MCP_WAITS`), keeping `ping`, `tools/list`, `me`, `who`, `reply`,
//!   `list_presets`, and `notifications/cancelled` completely unblocked.
//! - Client cancellation (`notifications/cancelled`) or client death (`STDOUT_FILENO` closed after
//!   stdin EOF) cancels every active [`CancelToken`] immediately, closing the daemon IPC wait
//!   stream so the daemon unregisters its waiter without cancelling the underlying ask or
//!   duplicating an in-flight spawn.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use patmat::desktop::{ConversationKey, profile_for_client};
use patmat_core::VERSION;
use patmat_core::answer::normalize_structured_choice;
use patmat_core::error::{ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::identity::select_entry;
use patmat_core::ids::{IdKind, is_id, validate_opaque_id};
use patmat_core::presets::{PresetScopeFilter, render_presets_text};
use patmat_core::projection::{PEEK_MAX_LINES, PEEK_MIN_LINES, validate_peek_lines};
use patmat_core::queue::ResolveDeliveryAction;
use patmat_core::roster::RosterScope;
#[cfg(test)]
use patmat_proto::management_mcp_tools;
use patmat_proto::{
    AnswerArgs, AnswerDialogArgs, AskArgs, CancelTaskArgs, CardArgs, ClientKind, CloseAgentArgs,
    DismissArgs, GetResultArgs, InterruptAgentArgs, ListTasksArgs, MAX_STOP_TIMEOUT_SECONDS,
    MAX_WAIT_SECONDS, ManagementAuth, ManagementScope, PeekAgentArgs, PeekArgs,
    ReleaseReservationArgs, RenameAgentArgs, ReplyArgs, RequestRecord, ResolveDeliveryArgs,
    SendMessageArgs, SpawnArgs, StartAgentArgs, SteerArgs, StopArgs, TellArgs, WhoArgs,
    management_mcp_tools_for_scope, management_tool_descriptor, ordinary_mcp_tools, rpc_code,
};
use serde_json::{Map, Value, json};

use crate::cli::{
    call_answer, call_ask_rich, call_cancel_task, call_card, call_dismiss, call_get_result,
    call_peek, call_presets, call_release_reservation, call_reply, call_spawn, call_steer,
    call_stop, call_tell_rich, durable_ask_lookup_args, enrich_wait_error_for_known_ask, fetch_me,
    fetch_who, format_who_output, lookup_durable_ask_record,
};
use crate::client::{CancelToken, CancellableCall};
use crate::doctor::{DoctorOptions, run_doctor};
use crate::manage::{
    DesktopMcpAuthState, DesktopMcpSession, call_desktop_answer_dialog, call_desktop_ask_agent,
    call_desktop_cancel_task, call_desktop_close_agent, call_desktop_get_result,
    call_desktop_interrupt_agent, call_desktop_list_agents, call_desktop_list_tasks,
    call_desktop_peek_agent, call_desktop_rename_agent, call_desktop_resolve_delivery,
    call_desktop_send_message, call_desktop_start_agent, desktop_mcp_check_auth_state,
    format_list_agents_text, format_list_tasks_text, format_manage_ask_line,
    format_manage_send_line, format_rename_agent_text, format_start_agent_text,
};
use crate::sys::{RedactedLogEntry, append_redacted_log, is_write_fd_closed};

/// Default and supported MCP protocol versions (rulings Q20).
const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-06-18";
const SUPPORTED_MCP_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// Hard upper bound for a single incoming MCP stdio line (2 MiB, protects against unbounded reads
/// while staying well above large tool arguments such as the 200 KiB validation stress case).
const MAX_MCP_LINE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum simultaneous asynchronous MCP wait workers per MCP server process.
const MAX_CONCURRENT_MCP_WAITS: usize = 16;

/// Known ordinary collaboration tools matching `patmat_proto::ordinary_mcp_tools()` 1-to-1.
pub const ORDINARY_TOOL_NAMES: &[&str] = &[
    "me",
    "who",
    "card",
    "ask",
    "reply",
    "get_result",
    "tell",
    "cancel_task",
    "spawn",
    "steer",
    "stop",
    "dismiss",
    "peek",
    "answer",
    "doctor",
    "list_presets",
];

/// Known Phase 1 management tools matching `patmat_proto::management_mcp_tools()` 1-to-1 (Q23).
#[allow(dead_code)]
pub const MANAGEMENT_TOOL_NAMES: &[&str] = &["list_agents", "ask_agent", "get_result"];

/// Operating mode for the MCP stdio server (rulings Q13, Q22, Q23).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpMode {
    Ordinary,
    Management { client_id: String },
}

/// Canonical tool execution result rendered into MCP `content[].text`, `isError`, and
/// `structuredContent` (rulings Q20).
#[derive(Clone, Debug)]
struct ToolOutcome {
    text: String,
    is_error: bool,
    structured_content: Value,
    error_code: Option<String>,
    request_id: Option<String>,
    operation_id: Option<String>,
}

impl ToolOutcome {
    fn ok(text: String, data: Value, warnings: Vec<String>) -> Self {
        let request_id = data.get("id").and_then(Value::as_str).map(str::to_string);
        let operation_id = data
            .get("operation_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        ToolOutcome {
            text,
            is_error: false,
            structured_content: json!({
                "ok": true,
                "data": data,
                "warnings": warnings,
            }),
            error_code: None,
            request_id,
            operation_id,
        }
    }

    fn err(err: &PatmatError) -> Self {
        let err = err.clone().normalized();
        let error_code = Some(err.code.as_str().to_string());
        let request_id = err.request_id().map(str::to_string);
        let operation_id = err.operation_id().map(str::to_string);
        let text = err.cli_text();
        ToolOutcome {
            text,
            is_error: true,
            structured_content: json!({
                "ok": false,
                "error": err,
            }),
            error_code,
            request_id,
            operation_id,
        }
    }

    fn err_with_data(text: String, data: Value, err: &PatmatError) -> Self {
        let err = err.clone().normalized();
        let error_code = Some(err.code.as_str().to_string());
        let request_id = err
            .request_id()
            .map(str::to_string)
            .or_else(|| data.get("id").and_then(Value::as_str).map(str::to_string));
        let operation_id = err.operation_id().map(str::to_string).or_else(|| {
            data.get("operation_id")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
        ToolOutcome {
            text,
            is_error: true,
            structured_content: json!({
                "ok": false,
                "data": data,
                "error": err,
            }),
            error_code,
            request_id,
            operation_id,
        }
    }

    fn to_rpc_response(&self, id: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": self.text }],
                "isError": self.is_error,
                "structuredContent": self.structured_content,
            }
        })
    }
}

/// Tracks in-flight asynchronous MCP wait requests by JSON-RPC request ID for cancellation.
#[derive(Default)]
struct InFlightWaits {
    tokens: Mutex<HashMap<String, CancelToken>>,
}

impl InFlightWaits {
    fn register(&self, key: &str) -> Result<CancelToken, PatmatError> {
        let mut map = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_CONCURRENT_MCP_WAITS {
            return Err(PatmatError::new(
                ErrorCode::Busy,
                "too many concurrent waiting MCP calls; retry shortly",
            )
            .with_stage("mcp"));
        }
        let token = CancelToken::new();
        map.insert(key.to_string(), token.clone());
        Ok(token)
    }

    fn unregister(&self, key: &str) {
        let mut map = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(key);
    }

    fn cancel(&self, key: &str) {
        let token = {
            let map = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
            map.get(key).cloned()
        };
        if let Some(t) = token {
            t.cancel();
        }
    }

    fn cancel_all(&self) {
        let tokens: Vec<CancelToken> = {
            let map = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
            map.values().cloned().collect()
        };
        for t in tokens {
            t.cancel();
        }
    }

    fn active_count(&self) -> usize {
        self.tokens.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

struct StdoutSink<W: Write = io::Stdout> {
    writer: Mutex<BufWriter<W>>,
    log_path: Option<String>,
    closed: AtomicBool,
}

impl StdoutSink<io::Stdout> {
    fn new(log_path: Option<String>) -> Self {
        Self::with_writer(io::stdout(), log_path)
    }
}

impl<W: Write> StdoutSink<W> {
    fn with_writer(writer: W, log_path: Option<String>) -> Self {
        StdoutSink {
            writer: Mutex::new(BufWriter::new(writer)),
            log_path,
            closed: AtomicBool::new(false),
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn log_in(&self, method: &str, byte_count: Option<usize>) {
        self.log(&RedactedLogEntry {
            direction: "in",
            method,
            request_id: None,
            operation_id: None,
            host: None,
            stage: Some("mcp"),
            error_code: None,
            duration_ms: None,
            byte_count,
        });
    }

    fn send(
        &self,
        frame: &Value,
        method: &str,
        request_id: Option<&str>,
        operation_id: Option<&str>,
        error_code: Option<&str>,
        duration_ms: Option<u64>,
    ) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        let Ok(bytes) = serde_json::to_vec(frame) else {
            return false;
        };
        self.log(&RedactedLogEntry {
            direction: "out",
            method,
            request_id,
            operation_id,
            host: None,
            stage: Some("mcp"),
            error_code,
            duration_ms,
            byte_count: if crate::daemon::handlers::should_redact_logged_byte_count(method) {
                None
            } else {
                Some(bytes.len())
            },
        });
        let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let ok = w.write_all(&bytes).is_ok() && w.write_all(b"\n").is_ok() && w.flush().is_ok();
        if !ok {
            self.closed.store(true, Ordering::SeqCst);
        }
        ok
    }

    fn log(&self, entry: &RedactedLogEntry<'_>) {
        if let Some(path) = self.log_path.as_deref().filter(|s| !s.is_empty()) {
            append_redacted_log(Path::new(path), false, entry);
        }
    }
}

fn dispatch_async_call_with<W, F>(
    sink: &Arc<StdoutSink<W>>,
    inflight: &Arc<InFlightWaits>,
    workers: &mut Vec<JoinHandle<()>>,
    id: Value,
    start: Instant,
    call: ToolCall,
    spawn_worker: F,
) -> bool
where
    W: Write + Send + 'static,
    F: FnOnce(Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>>,
{
    let tool_name = call.name();
    let log_method = format!("tools/call:{tool_name}");
    let key = canonical_id_key(&id);
    let token = match inflight.register(&key) {
        Ok(t) => t,
        Err(err) => {
            let outcome = ToolOutcome::err(&err);
            let resp = outcome.to_rpc_response(id);
            return sink.send(
                &resp,
                &log_method,
                None,
                None,
                outcome.error_code.as_deref(),
                Some(start.elapsed().as_millis() as u64),
            );
        }
    };
    // Reap any finished worker handles before spawning a new one.
    workers.retain(|h| !h.is_finished());

    let sink_c = Arc::clone(sink);
    let inflight_c = Arc::clone(inflight);
    let worker_key = key.clone();
    let worker_id = id.clone();
    let worker_log_method = log_method.clone();
    let tracked_session = call.tracked_mgmt_session();
    let handle = spawn_worker(Box::new(move || {
        let outcome = execute_tool_call(call, Some(&token));
        reconcile_mgmt_auth_invalidation(tracked_session.as_ref(), outcome.error_code.as_deref());
        inflight_c.unregister(&worker_key);
        // Per MCP 2025-06-18, do not emit a response for a cancelled request.
        if token.is_cancelled() {
            return;
        }
        let resp = outcome.to_rpc_response(worker_id);
        if !sink_c.send(
            &resp,
            &worker_log_method,
            outcome.request_id.as_deref(),
            outcome.operation_id.as_deref(),
            outcome.error_code.as_deref(),
            Some(start.elapsed().as_millis() as u64),
        ) {
            // Real stdout sink write failure (e.g. broken pipe / dead MCP client) must cancel
            // all remaining in-flight waits immediately on every platform, including Windows.
            inflight_c.cancel_all();
        }
    }));
    match handle {
        Ok(h) => {
            workers.push(h);
            true
        }
        Err(spawn_err) => {
            inflight.unregister(&key);
            let err = PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to start async MCP worker for {tool_name}: {spawn_err}"),
            )
            .with_stage("mcp")
            .with_recovery(ErrorRecovery::Waitable)
            .with_retry_safe(true)
            .with_next_step("Wait briefly and retry the tool call.");
            let outcome = ToolOutcome::err(&err);
            let resp = outcome.to_rpc_response(id);
            sink.send(
                &resp,
                &log_method,
                outcome.request_id.as_deref(),
                outcome.operation_id.as_deref(),
                outcome.error_code.as_deref(),
                Some(start.elapsed().as_millis() as u64),
            )
        }
    }
}

/// Best-effort non-blocking check for whether MCP `stdout` has lost its reader.
///
/// - On Unix, polls `STDOUT_FILENO` for `POLLHUP` / `POLLERR` / `POLLNVAL`.
/// - On Windows, delegates to the isolated `NtQueryInformationFile(FilePipeLocalInformation)`
///   probe on `stdout`'s handle (NEVER calling `PeekNamedPipe`, which requires `GENERIC_READ`).
///   Limitation: if a Windows host opens `stdout` without `FILE_READ_ATTRIBUTES` and closes ONLY
///   `stdout` while a long wait runs silently after `stdin` EOF, this probe returns `false`
///   conservatively until a sink write observes `BrokenPipe` or the client cancels/closes.
fn is_mcp_stdout_closed() -> bool {
    #[cfg(unix)]
    {
        is_write_fd_closed(libc::STDOUT_FILENO)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        is_write_fd_closed(io::stdout().as_raw_handle() as crate::sys::RawIpcHandle)
    }
}

/// Run the native Rust MCP JSON-RPC 2.0 server over stdin/stdout.
pub fn run_stdio(mode: McpMode) -> i32 {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let log_path = std::env::var("PATMAT_MCP_LOG").ok();
    let sink = Arc::new(StdoutSink::new(log_path));
    let inflight = Arc::new(InFlightWaits::default());
    let mut mgmt_session: Option<Arc<TrackedMgmtSession>> = None;
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let mut transport_broken = false;

    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut line_buf = Vec::new();

    loop {
        line_buf.clear();
        match read_bounded_line(&mut reader, &mut line_buf, MAX_MCP_LINE_BYTES) {
            Ok(LineRead::Eof) => break,
            Ok(LineRead::TooLong(n)) => {
                sink.log_in("oversized", Some(n));
                continue;
            }
            Ok(LineRead::Line) => {}
            Err(_) => {
                transport_broken = true;
                break;
            }
        }

        // Trim trailing CR/LF and ignore blank lines completely (zero output).
        while matches!(line_buf.last(), Some(b'\n' | b'\r')) {
            line_buf.pop();
        }
        if line_buf.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        let byte_count = line_buf.len();
        let Ok(val) = serde_json::from_slice::<Value>(&line_buf) else {
            sink.log_in("malformed", Some(byte_count));
            continue;
        };
        let Some(obj) = val.as_object() else {
            sink.log_in("malformed", Some(byte_count));
            continue;
        };

        let method = obj.get("method").and_then(Value::as_str);
        let tool_name = if method == Some("tools/call") {
            obj.get("params")
                .and_then(Value::as_object)
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
        } else {
            None
        };
        let logged_byte_count = if matches!(tool_name, Some("answer" | "answer_dialog"))
            || matches!(method, Some("answer" | "answer_dialog"))
        {
            None
        } else {
            Some(byte_count)
        };
        sink.log_in(method.unwrap_or("malformed"), logged_byte_count);

        let id = obj.get("id").cloned();
        let Some(id) = id else {
            // Notification (no `id`): handle `notifications/cancelled`; otherwise ignore.
            if method == Some("notifications/cancelled") {
                if let Some(req_id) = obj
                    .get("params")
                    .and_then(Value::as_object)
                    .and_then(|p| p.get("requestId"))
                {
                    inflight.cancel(&canonical_id_key(req_id));
                }
            }
            continue;
        };

        let start = Instant::now();
        let params = obj.get("params").cloned().unwrap_or(Value::Null);

        match method {
            Some("initialize") => {
                let resp = handle_initialize(&mode, &mut mgmt_session, id, &params);
                if !sink.send(
                    &resp,
                    "initialize",
                    None,
                    None,
                    None,
                    Some(start.elapsed().as_millis() as u64),
                ) {
                    transport_broken = true;
                    break;
                }
            }
            Some("ping") => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {},
                });
                if !sink.send(
                    &resp,
                    "ping",
                    None,
                    None,
                    None,
                    Some(start.elapsed().as_millis() as u64),
                ) {
                    transport_broken = true;
                    break;
                }
            }
            Some("tools/list") => {
                let resp = handle_tools_list(&mode, &mut mgmt_session, id);
                if !sink.send(
                    &resp,
                    "tools/list",
                    None,
                    None,
                    None,
                    Some(start.elapsed().as_millis() as u64),
                ) {
                    transport_broken = true;
                    break;
                }
            }
            Some("tools/call") => match prepare_tool_call(&mode, &mut mgmt_session, &params) {
                PreparedCall::RpcError { code, message, tag } => {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": code, "message": message },
                    });
                    if !sink.send(
                        &resp,
                        "tools/call",
                        None,
                        None,
                        Some(tag),
                        Some(start.elapsed().as_millis() as u64),
                    ) {
                        transport_broken = true;
                        break;
                    }
                }
                PreparedCall::ImmediateOutcome { tool_name, outcome } => {
                    let log_method = format!("tools/call:{tool_name}");
                    let resp = outcome.to_rpc_response(id);
                    if !sink.send(
                        &resp,
                        &log_method,
                        outcome.request_id.as_deref(),
                        outcome.operation_id.as_deref(),
                        outcome.error_code.as_deref(),
                        Some(start.elapsed().as_millis() as u64),
                    ) {
                        transport_broken = true;
                        break;
                    }
                }
                PreparedCall::Sync(call) => {
                    let log_method = format!("tools/call:{}", call.name());
                    let tracked_session = call.tracked_mgmt_session();
                    let outcome = execute_tool_call(call, None);
                    // Unified sync & async auth-invalidation latch (FIX-16.6 / Issue #35 AC2).
                    reconcile_mgmt_auth_invalidation(
                        tracked_session.as_ref(),
                        outcome.error_code.as_deref(),
                    );
                    let resp = outcome.to_rpc_response(id);
                    if !sink.send(
                        &resp,
                        &log_method,
                        outcome.request_id.as_deref(),
                        outcome.operation_id.as_deref(),
                        outcome.error_code.as_deref(),
                        Some(start.elapsed().as_millis() as u64),
                    ) {
                        transport_broken = true;
                        break;
                    }
                }
                PreparedCall::AsyncWait(call) => {
                    if !dispatch_async_call_with(
                        &sink,
                        &inflight,
                        &mut workers,
                        id,
                        start,
                        call,
                        |job| thread::Builder::new().name("mcp-wait".into()).spawn(job),
                    ) {
                        transport_broken = true;
                        break;
                    }
                }
            },
            other => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": rpc_code::UNKNOWN_METHOD,
                        "message": "method not found",
                    }
                });
                if !sink.send(
                    &resp,
                    other.unwrap_or("unknown"),
                    None,
                    None,
                    Some("method_not_found"),
                    Some(start.elapsed().as_millis() as u64),
                ) {
                    transport_broken = true;
                    break;
                }
            }
        }
    }

    // Drain any still-running async wait workers cleanly:
    // - On transport error or real stdout sink write failure, cancel every in-flight wait at once.
    // - On clean stdin EOF with stdout STILL open (e.g. `printf '...' | patmat mcp`), allow
    //   in-flight waits to complete and emit their JSON-RPC frames.
    // - If stdout closes while draining, cancel all active waits immediately so the daemon
    //   releases waiter slots without cancelling underlying asks.
    if transport_broken || sink.is_closed() {
        inflight.cancel_all();
    }
    while inflight.active_count() > 0 {
        if sink.is_closed() || is_mcp_stdout_closed() {
            inflight.cancel_all();
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    for h in workers {
        let _ = h.join();
    }
    drop(mgmt_session);

    0
}

enum LineRead {
    Line,
    TooLong(usize),
    Eof,
}

fn read_bounded_line(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
    limit: usize,
) -> io::Result<LineRead> {
    let mut discarded = 0usize;
    let mut too_long = false;
    loop {
        let buf = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return if too_long {
                Ok(LineRead::TooLong(discarded))
            } else if out.is_empty() {
                Ok(LineRead::Eof)
            } else {
                Ok(LineRead::Line)
            };
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if too_long || out.len() + pos > limit {
                discarded += out.len() + pos;
                out.clear();
                reader.consume(pos + 1);
                return Ok(LineRead::TooLong(discarded));
            }
            out.extend_from_slice(&buf[..pos]);
            reader.consume(pos + 1);
            return Ok(LineRead::Line);
        }
        let n = buf.len();
        if too_long || out.len() + n > limit {
            too_long = true;
            discarded += out.len() + n;
            out.clear();
        } else {
            out.extend_from_slice(buf);
        }
        reader.consume(n);
    }
}

fn canonical_id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

fn management_initialize_instructions(scope: Option<ManagementScope>) -> &'static str {
    match scope {
        Some(ManagementScope::LegacyBasic) => {
            "pat&mat management entry (legacy basic scope): discover live agents across local workspace sessions with list_agents, ask a disambiguated Main Agent with ask_agent, and retrieve results by id with get_result."
        }
        Some(ManagementScope::Full) => {
            "pat&mat management entry (full scope): manage live agents across local workspace sessions with list_agents, peek_agent, ask_agent, send_message, start_agent, interrupt_agent, answer_dialog, rename_agent, close_agent, list_tasks, get_result, cancel_task, and resolve_delivery."
        }
        None => {
            "pat&mat management entry (unauthorized): pair and authorize this desktop client before calling management tools; available tools depend on the client's granted management scope."
        }
    }
}

fn handle_initialize(
    mode: &McpMode,
    mgmt_session: &mut Option<Arc<TrackedMgmtSession>>,
    id: Value,
    params: &Value,
) -> Value {
    let requested = params
        .as_object()
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    let negotiated = requested
        .filter(|v| SUPPORTED_MCP_VERSIONS.contains(v))
        .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);

    let (server_name, instructions) = match mode {
        McpMode::Ordinary => (
            "patmat",
            "pat&mat: work with the other coding agents in this herdr or Herdr app. Messages from them arrive in your conversation starting with [pat&mat; answer an ask with the reply tool.",
        ),
        McpMode::Management { client_id } => {
            let scope = ensure_mgmt_session_scope(client_id, mgmt_session);
            ("patmat-manage", management_initialize_instructions(scope))
        }
    };

    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "protocolVersion": negotiated,
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": server_name,
                "version": VERSION,
            },
            "instructions": instructions
        }
    })
}

/// Process-local desktop management MCP session plus a sticky invalidation latch shared with
/// async worker threads. Once invalidated (by scope upgrade, revocation, credential rotation, or
/// provenance/auth failure), `mgmt_session` stays `Some(Arc<TrackedMgmtSession>)` with
/// `invalidated_error = Some(err)` so this MCP process NEVER reconnects or escalates scope while
/// preserving the exact rejection error code (`credential_revoked` vs `auth_denied`; Issue #35 AC2).
struct TrackedMgmtSession {
    session: DesktopMcpSession,
    invalidated_error: Mutex<Option<PatmatError>>,
    provenance_ambiguous: AtomicBool,
}

impl TrackedMgmtSession {
    fn new(session: DesktopMcpSession) -> Self {
        let ambiguous = session.provenance_ambiguous;
        Self {
            session,
            invalidated_error: Mutex::new(None),
            provenance_ambiguous: AtomicBool::new(ambiguous),
        }
    }

    fn current_invalidation(&self) -> Option<PatmatError> {
        self.invalidated_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn latch_invalidated(&self, err: PatmatError) {
        let mut guard = self
            .invalidated_error
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(err);
        }
    }
}

/// Unified sync/async desktop management auth-invalidation latch helper (FIX-16.6; Issue #35 AC2).
///
/// - `credential_revoked`: latch permanent invalidation immediately.
/// - `auth_denied`: re-verify actual live desktop auth state via `check_auth_state`:
///   - If the live session is still valid at the same scope (e.g. a single cancelled local
///     confirmation on an ambiguous-provenance desktop client), return `Some(provenance_ambiguous)`
///     WITHOUT latching so the MCP session stays usable.
///   - If live auth re-check fails or the client scope changed/upgraded, latch permanent
///     invalidation immediately so this MCP process never reconnects or escalates scope.
fn reconcile_mgmt_auth_invalidation_core<F>(
    invalidated_error: &Mutex<Option<PatmatError>>,
    client_id: &str,
    session_scope: ManagementScope,
    error_code: Option<&str>,
    check_auth_state: F,
) -> Option<bool>
where
    F: FnOnce() -> Result<DesktopMcpAuthState, PatmatError>,
{
    let latch = |err: PatmatError| {
        let mut guard = invalidated_error.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(err);
        }
    };
    match error_code {
        Some("credential_revoked") => {
            latch(
                PatmatError::new(
                    ErrorCode::CredentialRevoked,
                    "desktop management session was revoked, upgraded, or disconnected; restart the desktop client to re-establish a verified session.",
                )
                .with_stage("auth"),
            );
            None
        }
        Some("auth_denied") => match check_auth_state() {
            Ok(auth_state) => {
                if auth_state.management_scope != session_scope {
                    latch(
                        PatmatError::new(
                            ErrorCode::CredentialRevoked,
                            format!(
                                "desktop management session for {client_id} was upgraded; restart the desktop client to re-establish a verified session."
                            ),
                        )
                        .with_stage("auth"),
                    );
                    None
                } else {
                    Some(auth_state.provenance_ambiguous)
                }
            }
            Err(err) => {
                latch(err);
                None
            }
        },
        _ => None,
    }
}

fn reconcile_mgmt_auth_invalidation(
    tracked: Option<&Arc<TrackedMgmtSession>>,
    error_code: Option<&str>,
) {
    let Some(tracked) = tracked else {
        return;
    };
    if let Some(ambiguous) = reconcile_mgmt_auth_invalidation_core(
        &tracked.invalidated_error,
        &tracked.session.client_id,
        tracked.session.management_scope,
        error_code,
        || desktop_mcp_check_auth_state(&tracked.session),
    ) {
        tracked
            .provenance_ambiguous
            .store(ambiguous, Ordering::SeqCst);
    }
}

/// Establish or side-effect-free re-verify the live desktop management session and return its
/// currently authorized [`ManagementScope`] (`None` when unauthorized, revoked, or invalidated).
fn ensure_mgmt_session_scope(
    client_id: &str,
    mgmt_session: &mut Option<Arc<TrackedMgmtSession>>,
) -> Option<ManagementScope> {
    if let Some(ref tracked) = *mgmt_session {
        if tracked.current_invalidation().is_some() {
            return None;
        }
        match desktop_mcp_check_auth_state(&tracked.session) {
            Ok(auth_state) => {
                if auth_state.management_scope != tracked.session.management_scope {
                    // Never silently change/elevate scope on an already-open MCP process.
                    tracked.latch_invalidated(
                        PatmatError::new(
                            ErrorCode::CredentialRevoked,
                            format!(
                                "desktop management session for {client_id} was upgraded; restart the desktop client to re-establish a verified session."
                            ),
                        )
                        .with_stage("auth"),
                    );
                    None
                } else {
                    tracked
                        .provenance_ambiguous
                        .store(auth_state.provenance_ambiguous, Ordering::SeqCst);
                    Some(tracked.session.management_scope)
                }
            }
            Err(err) => {
                // Permanently latch invalidation WITHOUT clearing `mgmt_session = None`,
                // so this already-open MCP process NEVER silently reconnects or elevates
                // scope on a subsequent `tools/list` or `tools/call` (even after `manage
                // upgrade` or `manage revoke` + re-pair), while preserving the exact
                // `credential_revoked` vs `auth_denied` diagnostic.
                tracked.latch_invalidated(err);
                None
            }
        }
    } else {
        match DesktopMcpSession::connect(client_id) {
            Ok(sess) => {
                let scope = sess.management_scope;
                *mgmt_session = Some(Arc::new(TrackedMgmtSession::new(sess)));
                Some(scope)
            }
            Err(_) => None,
        }
    }
}

fn handle_tools_list(
    mode: &McpMode,
    mgmt_session: &mut Option<Arc<TrackedMgmtSession>>,
    id: Value,
) -> Value {
    let tools = match mode {
        McpMode::Ordinary => {
            // Outside herdr and the Herdr app (or nested HERDR_ENV=1 without HERDR_PANE_ID),
            // expose ZERO tools and never start the daemon (rulings Q13 & board #25 Q2).
            if select_entry(|k| std::env::var(k).ok(), None).is_ok() {
                ordinary_mcp_tools()
            } else {
                json!([])
            }
        }
        McpMode::Management { client_id } => {
            // Q22 L2072 & L2093, Issue #35 AC2: Expose management tools ONLY when this desktop
            // client has a verified paired credential, valid desktop origin, non-revoked state,
            // and filter strictly by its granted per-client `ManagementScope` AND implemented
            // tool catalog (never advertising unimplemented tools from later Phase 3 tickets).
            match ensure_mgmt_session_scope(client_id, mgmt_session) {
                Some(scope) => management_mcp_tools_for_scope(scope),
                None => json!([]),
            }
        }
    };
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "tools": tools },
    })
}

enum PreparedCall {
    RpcError {
        code: i64,
        message: &'static str,
        tag: &'static str,
    },
    ImmediateOutcome {
        tool_name: String,
        outcome: ToolOutcome,
    },
    Sync(ToolCall),
    AsyncWait(ToolCall),
}

enum ToolCall {
    Ordinary(OrdinaryToolCall),
    Management(ManagementToolCall),
}

impl ToolCall {
    fn name(&self) -> &'static str {
        match self {
            ToolCall::Ordinary(c) => c.name,
            ToolCall::Management(c) => c.name,
        }
    }

    fn tracked_mgmt_session(&self) -> Option<Arc<TrackedMgmtSession>> {
        match self {
            ToolCall::Ordinary(_) => None,
            ToolCall::Management(c) => Some(Arc::clone(&c.tracked_session)),
        }
    }
}

struct OrdinaryToolCall {
    name: &'static str,
    thread_override: Option<String>,
    parsed: ParsedTool,
}

struct ManagementToolCall {
    name: &'static str,
    auth: ManagementAuth,
    tracked_session: Arc<TrackedMgmtSession>,
    parsed: ParsedManagementTool,
}

#[derive(Debug)]
enum ParsedManagementTool {
    ListAgents,
    PeekAgent(PeekAgentArgs),
    AskAgent {
        args: AskArgs,
        wait_seconds: u64,
    },
    SendMessage {
        args: SendMessageArgs,
        wait_seconds: u64,
    },
    StartAgent {
        args: Box<StartAgentArgs>,
        wait_seconds: u64,
    },
    InterruptAgent(InterruptAgentArgs),
    AnswerDialog(AnswerDialogArgs),
    RenameAgent(RenameAgentArgs),
    CloseAgent(CloseAgentArgs),
    ListTasks(ListTasksArgs),
    GetResult(GetResultArgs),
    CancelTask(CancelTaskArgs),
    ResolveDelivery(ResolveDeliveryArgs),
}

enum ParsedTool {
    Me,
    Who {
        as_json: bool,
        args: WhoArgs,
    },
    Card(CardArgs),
    Ask {
        args: AskArgs,
        wait_seconds: u64,
    },
    Reply(ReplyArgs),
    GetResult(GetResultArgs),
    Tell(TellArgs),
    CancelTask(CancelTaskArgs),
    Spawn {
        args: SpawnArgs,
        wait_seconds: u64,
    },
    Steer(SteerArgs),
    Stop(StopArgs),
    Dismiss(DismissArgs),
    ReleaseReservation(ReleaseReservationArgs),
    Peek(PeekArgs),
    Answer(AnswerArgs),
    Doctor {
        no_start: bool,
    },
    ListPresets {
        scope: PresetScopeFilter,
        validate: bool,
    },
}

fn extract_codex_thread_id(params: &Map<String, Value>) -> Option<String> {
    params
        .get("_meta")
        .and_then(Value::as_object)
        .and_then(|m| m.get("x-codex-turn-metadata"))
        .and_then(Value::as_object)
        .and_then(|x| x.get("thread_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Extract an optional per-call verified conversation key from `_meta` using the desktop
/// client's [`patmat::desktop::DesktopProfile`] (P0-C: never trusts generic unverified
/// `_meta.{conversation_id,session_id,thread_id}`, never caches across calls; falls back to
/// connection-local `v_...` ID + JSON-RPC call ID + ask ID).
fn extract_management_conversation_key(
    client_id: &str,
    params: &Map<String, Value>,
) -> Option<String> {
    let profile = profile_for_client(client_id)?;
    let meta = params.get("_meta").unwrap_or(&Value::Null);
    match profile.conversation_key(meta) {
        ConversationKey::ClientScoped(key) if !key.is_empty() => Some(key),
        _ => None,
    }
}

fn prepare_tool_call(
    mode: &McpMode,
    mgmt_session: &mut Option<Arc<TrackedMgmtSession>>,
    params: &Value,
) -> PreparedCall {
    let Some(params_obj) = params.as_object() else {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            "invalid params: expected an object",
        )
        .with_stage("input");
        return PreparedCall::ImmediateOutcome {
            tool_name: "unknown".into(),
            outcome: ToolOutcome::err(&err),
        };
    };

    let Some(name_str) = params_obj.get("name").and_then(Value::as_str) else {
        return PreparedCall::RpcError {
            code: rpc_code::INVALID_PARAMS,
            message: "unknown tool",
            tag: "unknown_tool",
        };
    };

    match mode {
        McpMode::Management { client_id } => {
            prepare_management_tool_call(client_id, mgmt_session, name_str, params_obj)
        }
        McpMode::Ordinary => prepare_ordinary_tool_call(name_str, params_obj),
    }
}

fn prepare_management_tool_call(
    client_id: &str,
    mgmt_session: &mut Option<Arc<TrackedMgmtSession>>,
    name_str: &str,
    params_obj: &Map<String, Value>,
) -> PreparedCall {
    let Some(desc) = management_tool_descriptor(name_str) else {
        return PreparedCall::RpcError {
            code: rpc_code::INVALID_PARAMS,
            message: "unknown tool",
            tag: "unknown_tool",
        };
    };
    // Never advertise or accept unimplemented Phase 3 tools prematurely (#36/#37/#38/#42).
    // Implemented Full-scope Phase 3 tools (`send_message`, `list_tasks`, `cancel_task`) pass here
    // and are scope-enforced by daemon `authorize_management_operation` (legacy pairings get
    // `NotAuthorized`).
    if !desc.implemented {
        return PreparedCall::RpcError {
            code: rpc_code::INVALID_PARAMS,
            message: "unknown tool",
            tag: "unknown_tool",
        };
    }
    let tool_name = desc.name;

    let args_map = match params_obj.get("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "invalid arguments: expected an object",
            )
            .with_stage("input");
            return PreparedCall::ImmediateOutcome {
                tool_name: tool_name.into(),
                outcome: ToolOutcome::err(&err),
            };
        }
    };

    // Establish or verify authenticated desktop session BEFORE checking granted scope so
    // `LegacyBasic` pairings strictly see ONLY the 3 legacy tools (`-32602` on `send_message` /
    // `list_tasks`) while upgraded `Full` pairings access implemented Phase 3 tools (#35 / #43).
    if mgmt_session.is_none() {
        match DesktopMcpSession::connect(client_id) {
            Ok(sess) => {
                *mgmt_session = Some(Arc::new(TrackedMgmtSession::new(sess)));
            }
            Err(err) => {
                // Keep legacy 3-tool error behavior: unauthenticated calls to `Full`-only tools
                // still fail closed without leaking tool capabilities.
                if !MANAGEMENT_TOOL_NAMES.contains(&tool_name) {
                    return PreparedCall::RpcError {
                        code: rpc_code::INVALID_PARAMS,
                        message: "unknown tool",
                        tag: "unknown_tool",
                    };
                }
                return PreparedCall::ImmediateOutcome {
                    tool_name: tool_name.into(),
                    outcome: ToolOutcome::err(&err),
                };
            }
        }
    }
    let tracked = mgmt_session
        .as_ref()
        .expect("management session established above");
    if !tracked.session.management_scope.allows(desc.min_scope) {
        return PreparedCall::RpcError {
            code: rpc_code::INVALID_PARAMS,
            message: "unknown tool",
            tag: "unknown_tool",
        };
    }
    if let Some(err) = tracked.current_invalidation() {
        return PreparedCall::ImmediateOutcome {
            tool_name: tool_name.into(),
            outcome: ToolOutcome::err(&err),
        };
    }

    let parsed = match parse_management_tool_arguments(tool_name, args_map) {
        Ok(p) => p,
        Err(err) => {
            return PreparedCall::ImmediateOutcome {
                tool_name: tool_name.into(),
                outcome: ToolOutcome::err(&err),
            };
        }
    };

    let conv_key = extract_management_conversation_key(client_id, params_obj);
    let auth = tracked.session.auth_for_call(conv_key);
    let tracked_session = Arc::clone(tracked);

    let is_wait = matches!(
        parsed,
        ParsedManagementTool::AskAgent { wait_seconds, .. }
            | ParsedManagementTool::SendMessage { wait_seconds, .. }
            if wait_seconds > 0
    ) || matches!(parsed, ParsedManagementTool::StartAgent { .. })
        || matches!(parsed, ParsedManagementTool::InterruptAgent(_))
        || matches!(
            parsed,
            ParsedManagementTool::GetResult(ref a) if a.wait_seconds > 0
        );

    let call = ToolCall::Management(ManagementToolCall {
        name: tool_name,
        auth,
        tracked_session,
        parsed,
    });
    if is_wait {
        PreparedCall::AsyncWait(call)
    } else {
        PreparedCall::Sync(call)
    }
}

fn prepare_ordinary_tool_call(name_str: &str, params_obj: &Map<String, Value>) -> PreparedCall {
    let Some(&tool_name) = ORDINARY_TOOL_NAMES.iter().find(|&&n| n == name_str) else {
        return PreparedCall::RpcError {
            code: rpc_code::INVALID_PARAMS,
            message: "unknown tool",
            tag: "unknown_tool",
        };
    };

    let args_map = match params_obj.get("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "invalid arguments: expected an object",
            )
            .with_stage("input");
            return PreparedCall::ImmediateOutcome {
                tool_name: tool_name.into(),
                outcome: ToolOutcome::err(&err),
            };
        }
    };

    // Enforce host presence before executing ordinary tools (rulings Q13 & board #25 Q2).
    if let Err(err) = select_entry(|k| std::env::var(k).ok(), None) {
        return PreparedCall::ImmediateOutcome {
            tool_name: tool_name.into(),
            outcome: ToolOutcome::err(&err),
        };
    }

    // Per-call Codex thread ID override; never cached across calls (rulings Q12).
    let thread_override = extract_codex_thread_id(params_obj);

    let parsed = match parse_tool_arguments(tool_name, args_map) {
        Ok(p) => p,
        Err(err) => {
            return PreparedCall::ImmediateOutcome {
                tool_name: tool_name.into(),
                outcome: ToolOutcome::err(&err),
            };
        }
    };

    let is_wait = is_async_ordinary_tool(&parsed);

    let call = ToolCall::Ordinary(OrdinaryToolCall {
        name: tool_name,
        thread_override,
        parsed,
    });

    if is_wait {
        PreparedCall::AsyncWait(call)
    } else {
        PreparedCall::Sync(call)
    }
}

fn is_async_ordinary_tool(parsed: &ParsedTool) -> bool {
    matches!(
        parsed,
        ParsedTool::Ask { wait_seconds, .. } if *wait_seconds > 0
    ) || matches!(
        parsed,
        ParsedTool::GetResult(a) if a.wait_seconds > 0
    ) || matches!(parsed, ParsedTool::Spawn { .. })
        || matches!(parsed, ParsedTool::Stop(_))
}

fn parse_mcp_wait_seconds(tool: &str, v: &Value) -> Result<u64, PatmatError> {
    if v.is_null() {
        return Ok(0);
    }
    let Some(n) = v.as_u64() else {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{tool}: wait_seconds must be an integer between 0 and {MAX_WAIT_SECONDS}"),
        )
        .with_stage("mcp"));
    };
    if n > MAX_WAIT_SECONDS {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{tool}: wait_seconds {n} exceeds maximum allowed value of {MAX_WAIT_SECONDS}"),
        )
        .with_stage("mcp"));
    }
    Ok(n)
}

fn parse_tool_arguments(
    tool_name: &'static str,
    map: Map<String, Value>,
) -> Result<ParsedTool, PatmatError> {
    match tool_name {
        "me" => {
            if let Some((k, _)) = map.into_iter().next() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("me: unknown argument {k}"),
                )
                .with_stage("mcp"));
            }
            Ok(ParsedTool::Me)
        }
        "who" => {
            let mut as_json = false;
            let mut query_terms: Vec<String> = Vec::new();
            let mut explicit_scope: Option<RosterScope> = None;
            let mut peers = false;
            let mut mine = false;
            let mut orphans = false;
            for (k, v) in map {
                match k.as_str() {
                    "json" => match v {
                        Value::Null => {}
                        Value::Bool(b) => as_json = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "who: json must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "query" => match v {
                        Value::Null => {}
                        Value::String(s) => {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() {
                                query_terms =
                                    trimmed.split_whitespace().map(str::to_string).collect();
                            }
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "who: query must be a string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "scope" => match v {
                        Value::Null => {}
                        Value::String(s) => match s.as_str() {
                            "all" => explicit_scope = Some(RosterScope::All),
                            "peers" => explicit_scope = Some(RosterScope::Peers),
                            "mine" => explicit_scope = Some(RosterScope::Mine),
                            other => {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    format!(
                                        "who: invalid scope \"{other}\"; expected \"all\", \"peers\", or \"mine\""
                                    ),
                                )
                                .with_stage("mcp"));
                            }
                        },
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "who: scope must be a string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "peers" => match v {
                        Value::Null => {}
                        Value::Bool(b) => peers = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "who: peers must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "mine" => match v {
                        Value::Null => {}
                        Value::Bool(b) => mine = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "who: mine must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "orphans" => match v {
                        Value::Null => {}
                        Value::Bool(b) => orphans = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "who: orphans must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("who: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            if peers && mine {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "who: peers and mine cannot both be true",
                )
                .with_stage("mcp"));
            }
            let bool_scope = if peers {
                Some(RosterScope::Peers)
            } else if mine {
                Some(RosterScope::Mine)
            } else {
                None
            };
            let scope = match (explicit_scope, bool_scope) {
                (Some(a), Some(b)) if a != b => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "who: scope=\"{}\" conflicts with {}",
                            a.as_str(),
                            b.as_str()
                        ),
                    )
                    .with_stage("mcp"));
                }
                (Some(a), _) => a,
                (None, Some(b)) => b,
                (None, None) => RosterScope::All,
            };
            Ok(ParsedTool::Who {
                as_json,
                args: WhoArgs {
                    query: query_terms,
                    scope,
                    orphans,
                },
            })
        }
        "card" => {
            let mut card_args = CardArgs::default();
            for (k, v) in map {
                match k.as_str() {
                    "name" | "full_name" | "role" | "doing" => {
                        let s = match v {
                            Value::Null => continue,
                            Value::String(s) => s,
                            _ => {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    format!("card: {k} must be a string"),
                                )
                                .with_stage("mcp"));
                            }
                        };
                        match k.as_str() {
                            "name" => card_args.name = Some(s),
                            "full_name" => {
                                if !s.is_empty() {
                                    card_args.full_name = Some(s);
                                }
                            }
                            "role" => card_args.role = Some(s),
                            "doing" => card_args.doing = Some(s),
                            _ => unreachable!(),
                        }
                    }
                    "remember" | "forget" => {
                        let b = match v {
                            Value::Null => continue,
                            Value::Bool(b) => b,
                            _ => {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    format!("card: {k} must be a boolean"),
                                )
                                .with_stage("mcp"));
                            }
                        };
                        if k == "remember" {
                            card_args.remember = b;
                        } else {
                            card_args.forget = b;
                        }
                    }
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("card: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            if card_args.remember && card_args.forget {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "card: remember and forget cannot both be true",
                )
                .with_stage("mcp"));
            }
            Ok(ParsedTool::Card(card_args))
        }
        "ask" => {
            let mut to: Option<String> = None;
            let mut subject: Option<String> = None;
            let mut body: Option<String> = None;
            let mut wait_seconds: u64 = 0;
            let mut replace = false;
            let mut replace_id: Option<String> = None;
            for (k, v) in map {
                match k.as_str() {
                    "to" => match v.as_str() {
                        Some(s) if !s.is_empty() => to = Some(s.to_string()),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "ask requires a non-empty string \"to\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "subject" => match v {
                        Value::Null => {}
                        Value::String(s) if s.is_empty() => {}
                        Value::String(s) => subject = Some(s),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "ask: subject must be a string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "body" => match v.as_str() {
                        Some(s) => body = Some(s.to_string()),
                        None => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "ask requires a string \"body\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "wait_seconds" => {
                        wait_seconds = parse_mcp_wait_seconds("ask", &v)?;
                    }
                    "replace" => match v {
                        Value::Null => {}
                        Value::Bool(b) => replace = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "ask: replace must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "replace_id" => match v {
                        Value::Null => {}
                        Value::String(s) if !s.is_empty() => {
                            validate_opaque_id(&s)?;
                            replace = true;
                            replace_id = Some(s);
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "ask: replace_id must be a non-empty string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("ask: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            let Some(to) = to else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "ask requires a non-empty string \"to\"",
                )
                .with_stage("mcp"));
            };
            let Some(body) = body else {
                return Err(
                    PatmatError::new(ErrorCode::InvalidBody, "The body is empty").with_stage("mcp"),
                );
            };
            Ok(ParsedTool::Ask {
                args: AskArgs {
                    to,
                    subject,
                    body,
                    replace,
                    replace_id,
                },
                wait_seconds,
            })
        }
        "reply" => {
            let mut re: Option<String> = None;
            let mut to: Option<String> = None;
            let mut body: Option<String> = None;
            let mut refuse = false;
            for (k, v) in map {
                match k.as_str() {
                    "re" => match v.as_str() {
                        Some(s) if !s.is_empty() => re = Some(s.to_string()),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "reply requires a non-empty string \"re\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "to" => match v {
                        Value::Null => {}
                        Value::String(s) if s.is_empty() => {}
                        Value::String(s) => to = Some(s),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "reply: to must be a string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "body" => match v.as_str() {
                        Some(s) => body = Some(s.to_string()),
                        None => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "reply requires a string \"body\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "refuse" => match v {
                        Value::Null => {}
                        Value::Bool(b) => refuse = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "reply: refuse must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("reply: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            let Some(re) = re else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "reply requires a non-empty string \"re\"",
                )
                .with_stage("mcp"));
            };
            validate_opaque_id(&re)?;
            let Some(body) = body else {
                return Err(
                    PatmatError::new(ErrorCode::InvalidBody, "The body is empty").with_stage("mcp"),
                );
            };
            Ok(ParsedTool::Reply(ReplyArgs {
                re,
                to,
                body,
                refuse,
            }))
        }
        "get_result" => {
            let mut id: Option<String> = None;
            let mut operation_id: Option<String> = None;
            let mut child: Option<String> = None;
            let mut turn: Option<i64> = None;
            let mut wait_seconds: u64 = 0;
            for (k, v) in map {
                match k.as_str() {
                    "id" => match v {
                        Value::Null => {}
                        Value::String(s) if !s.is_empty() => id = Some(s),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "get_result: id must be a non-empty string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "operation_id" => match v {
                        Value::Null => {}
                        Value::String(s) if !s.is_empty() => operation_id = Some(s),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "get_result: operation_id must be a non-empty string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "child" => match v {
                        Value::Null => {}
                        Value::String(s) if !s.trim().is_empty() => child = Some(s),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "get_result: child must be a non-empty string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "turn" => match v {
                        Value::Null => {}
                        Value::Number(n) => {
                            let Some(u) = n.as_u64() else {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    "get_result: turn must be an integer >= 1",
                                )
                                .with_stage("mcp"));
                            };
                            if u == 0 || u > i64::MAX as u64 {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    "get_result: turn must be an integer >= 1",
                                )
                                .with_stage("mcp"));
                            }
                            turn = Some(u as i64);
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "get_result: turn must be an integer >= 1",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "wait_seconds" => {
                        wait_seconds = parse_mcp_wait_seconds("get_result", &v)?;
                    }
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("get_result: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            if turn.is_some() && child.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "get_result: \"turn\" requires \"child\"",
                )
                .with_stage("mcp"));
            }
            let selector_count = usize::from(id.is_some())
                + usize::from(operation_id.is_some())
                + usize::from(child.is_some());
            if selector_count == 0 {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "get_result requires one of \"id\", \"operation_id\", or \"child\"",
                )
                .with_stage("mcp"));
            }
            if selector_count > 1 {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "get_result accepts only one of \"id\", \"operation_id\", or \"child\"",
                )
                .with_stage("mcp"));
            }
            if let Some(req_id) = id.as_deref() {
                validate_opaque_id(req_id)?;
            } else if let Some(op_id) = operation_id.as_deref() {
                if !is_id(IdKind::Operation, op_id) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("get_result: invalid operation_id {op_id}"),
                    )
                    .with_stage("mcp"));
                }
            } else if let Some(child_sel) = child.as_deref() {
                if child_sel.starts_with('-') || child_sel.contains('\0') {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("get_result: invalid child selector {child_sel}"),
                    )
                    .with_stage("mcp"));
                }
            }
            Ok(ParsedTool::GetResult(GetResultArgs {
                id,
                operation_id,
                child,
                turn,
                wait_seconds,
            }))
        }
        "tell" => {
            let mut to: Option<String> = None;
            let mut body: Option<String> = None;
            let mut replace = false;
            let mut replace_id: Option<String> = None;
            for (k, v) in map {
                match k.as_str() {
                    "to" => match v.as_str() {
                        Some(s) if !s.is_empty() => to = Some(s.to_string()),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "tell requires a non-empty string \"to\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "body" => match v.as_str() {
                        Some(s) => body = Some(s.to_string()),
                        None => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "tell requires a string \"body\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "replace" => match v {
                        Value::Null => {}
                        Value::Bool(b) => replace = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "tell: replace must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "replace_id" => match v {
                        Value::Null => {}
                        Value::String(s) if !s.is_empty() => {
                            validate_opaque_id(&s)?;
                            replace = true;
                            replace_id = Some(s);
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "tell: replace_id must be a non-empty string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("tell: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            let Some(to) = to else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "tell requires a non-empty string \"to\"",
                )
                .with_stage("mcp"));
            };
            let Some(body) = body else {
                return Err(
                    PatmatError::new(ErrorCode::InvalidBody, "The body is empty").with_stage("mcp"),
                );
            };
            Ok(ParsedTool::Tell(TellArgs {
                to,
                body,
                replace,
                replace_id,
            }))
        }
        "cancel_task" => {
            let mut id: Option<String> = None;
            let mut operation_id: Option<String> = None;
            for (k, v) in map {
                match k.as_str() {
                    "id" => match v {
                        Value::Null => {}
                        Value::String(s) if !s.is_empty() => id = Some(s),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "cancel_task: id must be a non-empty string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "operation_id" => match v {
                        Value::Null => {}
                        Value::String(s) if !s.is_empty() => operation_id = Some(s),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "cancel_task: operation_id must be a non-empty string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("cancel_task: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            match (id.as_deref(), operation_id.as_deref()) {
                (Some(req_id), None) => validate_opaque_id(req_id)?,
                (None, Some(op_id)) => {
                    if !is_id(IdKind::Operation, op_id) {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("cancel_task: invalid operation_id {op_id}"),
                        )
                        .with_stage("mcp"));
                    }
                }
                (Some(_), Some(_)) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "cancel_task accepts either \"id\" or \"operation_id\", not both",
                    )
                    .with_stage("mcp"));
                }
                (None, None) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "cancel_task requires either \"id\" or \"operation_id\"",
                    )
                    .with_stage("mcp"));
                }
            }
            Ok(ParsedTool::CancelTask(CancelTaskArgs { id, operation_id }))
        }
        "spawn" => {
            const ALLOWED: &[&str] = &[
                "kind",
                "preset",
                "name",
                "full_name",
                "cwd",
                "role",
                "args",
                "prompt",
                "subject",
                "no_prompt",
                "wait_seconds",
            ];
            for k in map.keys() {
                if !ALLOWED.contains(&k.as_str()) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("spawn: unknown argument {k}"),
                    )
                    .with_stage("mcp"));
                }
            }
            let opt_str = |key: &str| -> Result<Option<String>, PatmatError> {
                match map.get(key) {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::String(s)) if s.is_empty() => Ok(None),
                    Some(Value::String(s)) => Ok(Some(s.clone())),
                    Some(_) => Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("spawn: {key} must be a string"),
                    )
                    .with_stage("mcp")),
                }
            };
            let kind_opt = opt_str("kind")?;
            let preset = opt_str("preset")?;
            if kind_opt.is_none() && preset.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "spawn requires a non-empty string \"kind\" or \"preset\"",
                )
                .with_stage("mcp"));
            }
            let kind = kind_opt.unwrap_or_default();
            let name = opt_str("name")?;
            let full_name = opt_str("full_name")?;
            let cwd = opt_str("cwd")?;
            let role = opt_str("role")?;
            let prompt = opt_str("prompt")?;
            let subject = opt_str("subject")?;
            let no_prompt = match map.get("no_prompt") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "spawn: no_prompt must be a boolean",
                    )
                    .with_stage("mcp"));
                }
            };
            let wait_seconds = match map.get("wait_seconds") {
                None | Some(Value::Null) => 0,
                Some(v) => parse_mcp_wait_seconds("spawn", v)?,
            };
            if no_prompt && prompt.is_some() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "spawn: cannot combine \"no_prompt\" with \"prompt\"",
                )
                .with_stage("mcp"));
            }
            if subject.is_some() && prompt.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "spawn: \"subject\" requires \"prompt\"",
                )
                .with_stage("mcp"));
            }
            if wait_seconds > 0 && prompt.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "spawn: \"wait_seconds\" > 0 requires \"prompt\"",
                )
                .with_stage("mcp"));
            }
            let cli_args = match map.get("args") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => {
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        let Some(s) = item.as_str() else {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "invalid arguments: args must be an array of strings",
                            )
                            .with_stage("mcp"));
                        };
                        out.push(s.to_string());
                    }
                    out
                }
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "invalid arguments: args must be an array of strings",
                    )
                    .with_stage("mcp"));
                }
            };
            Ok(ParsedTool::Spawn {
                args: SpawnArgs {
                    kind,
                    preset,
                    name,
                    full_name,
                    cwd,
                    role,
                    args: cli_args,
                    prompt,
                    subject,
                    no_prompt,
                },
                wait_seconds,
            })
        }
        "steer" => {
            const ALLOWED: &[&str] = &["child", "body", "turn"];
            for k in map.keys() {
                if !ALLOWED.contains(&k.as_str()) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("steer: unknown argument {k}"),
                    )
                    .with_stage("mcp"));
                }
            }
            let child = match map.get("child").and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => s.to_string(),
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "steer requires a non-empty string \"child\"",
                    )
                    .with_stage("mcp"));
                }
            };
            let body = match map.get("body").and_then(Value::as_str) {
                Some(s) => s.to_string(),
                None => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidBody,
                        "steer requires a string \"body\"",
                    )
                    .with_stage("mcp"));
                }
            };
            let turn = match map.get("turn") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => {
                    let Some(u) = n.as_u64() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "steer: turn must be an integer >= 1",
                        )
                        .with_stage("mcp"));
                    };
                    if u == 0 || u > i64::MAX as u64 {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "steer: turn must be an integer >= 1",
                        )
                        .with_stage("mcp"));
                    }
                    Some(u as i64)
                }
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "steer: turn must be an integer >= 1",
                    )
                    .with_stage("mcp"));
                }
            };
            Ok(ParsedTool::Steer(SteerArgs { child, turn, body }))
        }
        "stop" => {
            const ALLOWED: &[&str] = &["child", "turn", "abandon", "timeout_seconds"];
            for k in map.keys() {
                if !ALLOWED.contains(&k.as_str()) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("stop: unknown argument {k}"),
                    )
                    .with_stage("mcp"));
                }
            }
            let child = match map.get("child").and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => s.to_string(),
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "stop requires a non-empty string \"child\"",
                    )
                    .with_stage("mcp"));
                }
            };
            let turn = match map.get("turn") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => {
                    let Some(u) = n.as_u64() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "stop: turn must be an integer >= 1",
                        )
                        .with_stage("mcp"));
                    };
                    if u == 0 || u > i64::MAX as u64 {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "stop: turn must be an integer >= 1",
                        )
                        .with_stage("mcp"));
                    }
                    Some(u as i64)
                }
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "stop: turn must be an integer >= 1",
                    )
                    .with_stage("mcp"));
                }
            };
            let abandon = match map.get("abandon") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "stop: abandon must be a boolean",
                    )
                    .with_stage("mcp"));
                }
            };
            if abandon && turn.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "stop: \"abandon\" requires \"turn\"",
                )
                .with_stage("mcp"));
            }
            let timeout_seconds = match map.get("timeout_seconds") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => {
                    let Some(u) = n.as_u64() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "stop: timeout_seconds must be an integer between 1 and {MAX_STOP_TIMEOUT_SECONDS}"
                            ),
                        )
                        .with_stage("mcp"));
                    };
                    if u == 0 || u > MAX_STOP_TIMEOUT_SECONDS {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "stop: timeout_seconds must be between 1 and {MAX_STOP_TIMEOUT_SECONDS}"
                            ),
                        )
                        .with_stage("mcp"));
                    }
                    Some(u)
                }
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "stop: timeout_seconds must be an integer between 1 and {MAX_STOP_TIMEOUT_SECONDS}"
                        ),
                    )
                    .with_stage("mcp"));
                }
            };
            Ok(ParsedTool::Stop(StopArgs {
                child,
                turn,
                abandon,
                timeout_seconds,
            }))
        }
        "dismiss" => {
            const ALLOWED: &[&str] = &["full_name", "reservation_id", "force"];
            for k in map.keys() {
                if !ALLOWED.contains(&k.as_str()) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("dismiss: unknown argument {k}"),
                    )
                    .with_stage("mcp"));
                }
            }
            let opt_str = |key: &str| -> Result<Option<String>, PatmatError> {
                match map.get(key) {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::String(s)) if s.is_empty() => Ok(None),
                    Some(Value::String(s)) => Ok(Some(s.clone())),
                    Some(_) => Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("dismiss: {key} must be a string"),
                    )
                    .with_stage("mcp")),
                }
            };
            let full_name = opt_str("full_name")?;
            let reservation_id = opt_str("reservation_id")?;
            let force = match map.get("force") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "dismiss: force must be a boolean",
                    )
                    .with_stage("mcp"));
                }
            };
            match (full_name, reservation_id) {
                (Some(_), Some(_)) => Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "dismiss: cannot combine \"full_name\" with \"reservation_id\"",
                )
                .with_stage("mcp")),
                (Some(full_name), None) => {
                    Ok(ParsedTool::Dismiss(DismissArgs { full_name, force }))
                }
                (None, Some(reservation_id)) => {
                    Ok(ParsedTool::ReleaseReservation(ReleaseReservationArgs {
                        reservation_id,
                        force,
                    }))
                }
                (None, None) => Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "dismiss requires a non-empty string \"full_name\" or \"reservation_id\"",
                )
                .with_stage("mcp")),
            }
        }
        "peek" => {
            const ALLOWED: &[&str] = &["child", "lines"];
            for k in map.keys() {
                if !ALLOWED.contains(&k.as_str()) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("peek: unknown argument {k}"),
                    )
                    .with_stage("mcp"));
                }
            }
            let child = match map.get("child").and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "peek requires a non-empty string \"child\"",
                    )
                    .with_stage("mcp"));
                }
            };
            let lines = match map.get("lines") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => {
                    let Some(u) = n.as_u64() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "peek: lines must be an integer between {PEEK_MIN_LINES} and {PEEK_MAX_LINES}"
                            ),
                        )
                        .with_stage("mcp"));
                    };
                    let parsed = usize::try_from(u).map_err(|_| {
                        PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "peek: lines must be between {PEEK_MIN_LINES} and {PEEK_MAX_LINES}"
                            ),
                        )
                        .with_stage("mcp")
                    })?;
                    validate_peek_lines(Some(parsed))?;
                    Some(parsed)
                }
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "peek: lines must be an integer between {PEEK_MIN_LINES} and {PEEK_MAX_LINES}"
                        ),
                    )
                    .with_stage("mcp"));
                }
            };
            Ok(ParsedTool::Peek(PeekArgs { child, lines }))
        }
        "answer" => {
            const ALLOWED: &[&str] = &["child", "prompt_id", "choice", "prompt_text"];
            for k in map.keys() {
                if matches!(k.as_str(), "keys" | "raw_keys" | "text" | "input") {
                    // Static error: NEVER echo rejected arbitrary keys/text input values.
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "answer: raw keys/text input is not supported; pass a structured \"choice\" from peek allowed_actions (or \"prompt_text\" only when peek advertised text_input).",
                    )
                    .with_stage("mcp"));
                }
                if !ALLOWED.contains(&k.as_str()) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("answer: unknown argument {k}"),
                    )
                    .with_stage("mcp"));
                }
            }
            let child = match map.get("child").and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "answer requires a non-empty string \"child\"",
                    )
                    .with_stage("mcp"));
                }
            };
            let prompt_id = match map.get("prompt_id").and_then(Value::as_str) {
                Some(s) if is_id(IdKind::Prompt, s.trim()) => s.trim().to_string(),
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidId,
                        "answer requires a valid string \"prompt_id\" (prm_<32 hex>)",
                    )
                    .with_stage("mcp"));
                }
            };
            let choice_val = map.get("choice").filter(|v| !v.is_null());
            let text_val = map.get("prompt_text").filter(|v| !v.is_null());
            if choice_val.is_some() && text_val.is_some() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "answer accepts either \"choice\" or \"prompt_text\", not both.",
                )
                .with_stage("mcp"));
            }
            let (choice, prompt_text) = match (choice_val, text_val) {
                (Some(v), None) => {
                    let Some(raw_choice) = v.as_str() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "answer requires a non-empty string \"choice\" from peek allowed_actions",
                        )
                        .with_stage("mcp"));
                    };
                    (normalize_structured_choice(raw_choice)?, None)
                }
                (None, Some(v)) => {
                    let Some(raw_text) = v.as_str() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "answer \"prompt_text\" must be a non-empty single-line string without control characters.",
                        )
                        .with_stage("mcp"));
                    };
                    let validated = patmat_core::answer::normalize_restricted_prompt_text(
                        raw_text,
                        patmat_core::answer::RESTRICTED_TEXT_MAX_BYTES_DEFAULT,
                    )?;
                    (String::new(), Some(validated))
                }
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "answer requires either a structured \"choice\" or a prompt-bounded \"prompt_text\".",
                    )
                    .with_stage("mcp"));
                }
            };
            Ok(ParsedTool::Answer(AnswerArgs {
                child,
                prompt_id,
                choice,
                prompt_text,
            }))
        }
        "doctor" => {
            let mut no_start = false;
            for (k, v) in map {
                match k.as_str() {
                    "no_start" => match v {
                        Value::Null => {}
                        Value::Bool(b) => no_start = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "doctor: no_start must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("doctor: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            Ok(ParsedTool::Doctor { no_start })
        }
        "list_presets" => {
            let mut scope = PresetScopeFilter::All;
            let mut validate = false;
            for (k, v) in map {
                match k.as_str() {
                    "scope" => match v {
                        Value::Null => {}
                        Value::String(s) => {
                            let Some(parsed) = PresetScopeFilter::parse(&s) else {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    format!(
                                        "list_presets: invalid scope '{s}' (expected main, sub, or all)"
                                    ),
                                )
                                .with_stage("mcp"));
                            };
                            scope = parsed;
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "list_presets: scope must be a string (main, sub, or all)",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "validate" => match v {
                        Value::Null => {}
                        Value::Bool(b) => validate = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "list_presets: validate must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("list_presets: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            Ok(ParsedTool::ListPresets { scope, validate })
        }
        _ => Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("unknown tool {tool_name}"),
        )),
    }
}

fn parse_management_tool_arguments(
    tool_name: &'static str,
    map: Map<String, Value>,
) -> Result<ParsedManagementTool, PatmatError> {
    match tool_name {
        "list_agents" => {
            if let Some((k, _)) = map.into_iter().next() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("list_agents: unknown argument {k}"),
                )
                .with_stage("mcp"));
            }
            Ok(ParsedManagementTool::ListAgents)
        }
        "peek_agent" => {
            const ALLOWED: &[&str] = &["to", "lines"];
            for k in map.keys() {
                if !ALLOWED.contains(&k.as_str()) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("peek_agent: unknown argument {k}"),
                    )
                    .with_stage("mcp"));
                }
            }
            let to = match map.get("to").and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "peek_agent requires a non-empty string \"to\"",
                    )
                    .with_stage("mcp"));
                }
            };
            let lines = match map.get("lines") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => {
                    let Some(u) = n.as_u64() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "peek_agent: lines must be an integer between {PEEK_MIN_LINES} and {PEEK_MAX_LINES}"
                            ),
                        )
                        .with_stage("mcp"));
                    };
                    let parsed = usize::try_from(u).map_err(|_| {
                        PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "peek_agent: lines must be between {PEEK_MIN_LINES} and {PEEK_MAX_LINES}"
                            ),
                        )
                        .with_stage("mcp")
                    })?;
                    validate_peek_lines(Some(parsed))?;
                    Some(parsed)
                }
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "peek_agent: lines must be an integer between {PEEK_MIN_LINES} and {PEEK_MAX_LINES}"
                        ),
                    )
                    .with_stage("mcp"));
                }
            };
            Ok(ParsedManagementTool::PeekAgent(PeekAgentArgs { to, lines }))
        }
        "interrupt_agent" => {
            const ALLOWED: &[&str] = &["to", "turn", "ask_id", "abandon", "timeout_seconds"];
            for k in map.keys() {
                if !ALLOWED.contains(&k.as_str()) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("interrupt_agent: unknown argument {k}"),
                    )
                    .with_stage("mcp"));
                }
            }
            let to = match map.get("to").and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "interrupt_agent requires a non-empty string \"to\"",
                    )
                    .with_stage("mcp"));
                }
            };
            let turn = match map.get("turn") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => {
                    let Some(u) = n.as_u64() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "interrupt_agent: turn must be an integer >= 1",
                        )
                        .with_stage("mcp"));
                    };
                    if u == 0 || u > i64::MAX as u64 {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "interrupt_agent: turn must be an integer >= 1",
                        )
                        .with_stage("mcp"));
                    }
                    Some(u as i64)
                }
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "interrupt_agent: turn must be an integer >= 1",
                    )
                    .with_stage("mcp"));
                }
            };
            let ask_id = match map.get("ask_id") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if s.trim().is_empty() => None,
                Some(Value::String(s)) => {
                    let trimmed = s.trim();
                    validate_opaque_id(trimmed)?;
                    Some(trimmed.to_string())
                }
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "interrupt_agent: ask_id must be a string",
                    )
                    .with_stage("mcp"));
                }
            };
            let abandon = match map.get("abandon") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "interrupt_agent: abandon must be a boolean",
                    )
                    .with_stage("mcp"));
                }
            };
            if abandon && turn.is_none() && ask_id.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "interrupt_agent: \"abandon\" requires \"turn\" or \"ask_id\"",
                )
                .with_stage("mcp"));
            }
            let timeout_seconds = match map.get("timeout_seconds") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => {
                    let Some(u) = n.as_u64() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "interrupt_agent: timeout_seconds must be an integer between 1 and {MAX_STOP_TIMEOUT_SECONDS}"
                            ),
                        )
                        .with_stage("mcp"));
                    };
                    if u == 0 || u > MAX_STOP_TIMEOUT_SECONDS {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "interrupt_agent: timeout_seconds must be between 1 and {MAX_STOP_TIMEOUT_SECONDS}"
                            ),
                        )
                        .with_stage("mcp"));
                    }
                    Some(u)
                }
                Some(_) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "interrupt_agent: timeout_seconds must be an integer between 1 and {MAX_STOP_TIMEOUT_SECONDS}"
                        ),
                    )
                    .with_stage("mcp"));
                }
            };
            Ok(ParsedManagementTool::InterruptAgent(InterruptAgentArgs {
                to,
                turn,
                ask_id,
                abandon,
                timeout_seconds,
            }))
        }
        "answer_dialog" => {
            const ALLOWED: &[&str] = &["to", "prompt_id", "choice", "prompt_text"];
            for k in map.keys() {
                if matches!(k.as_str(), "keys" | "raw_keys" | "text" | "input") {
                    // Static error: NEVER echo rejected arbitrary keys/text input values.
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "answer_dialog: raw keys/text input is not supported; pass a structured \"choice\" from peek_agent allowed_actions (or \"prompt_text\" only when peek_agent advertised text_input).",
                    )
                    .with_stage("mcp"));
                }
                if !ALLOWED.contains(&k.as_str()) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("answer_dialog: unknown argument {k}"),
                    )
                    .with_stage("mcp"));
                }
            }
            let to = match map.get("to").and_then(Value::as_str) {
                Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "answer_dialog requires a non-empty string \"to\"",
                    )
                    .with_stage("mcp"));
                }
            };
            let prompt_id = match map.get("prompt_id").and_then(Value::as_str) {
                Some(s) if is_id(IdKind::Prompt, s.trim()) => s.trim().to_string(),
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidId,
                        "answer_dialog requires a valid string \"prompt_id\" (prm_<32 hex>)",
                    )
                    .with_stage("mcp"));
                }
            };
            let choice_val = map.get("choice").filter(|v| !v.is_null());
            let text_val = map.get("prompt_text").filter(|v| !v.is_null());
            if choice_val.is_some() && text_val.is_some() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "answer_dialog accepts either \"choice\" or \"prompt_text\", not both.",
                )
                .with_stage("mcp"));
            }
            let (choice, prompt_text) = match (choice_val, text_val) {
                (Some(v), None) => {
                    let Some(raw_choice) = v.as_str() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "answer_dialog requires a non-empty string \"choice\" from peek_agent allowed_actions",
                        )
                        .with_stage("mcp"));
                    };
                    (normalize_structured_choice(raw_choice)?, None)
                }
                (None, Some(v)) => {
                    let Some(raw_text) = v.as_str() else {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "answer_dialog \"prompt_text\" must be a non-empty single-line string without control characters.",
                        )
                        .with_stage("mcp"));
                    };
                    let validated = patmat_core::answer::normalize_restricted_prompt_text(
                        raw_text,
                        patmat_core::answer::RESTRICTED_TEXT_MAX_BYTES_DEFAULT,
                    )?;
                    (String::new(), Some(validated))
                }
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "answer_dialog requires either a structured \"choice\" or a prompt-bounded \"prompt_text\".",
                    )
                    .with_stage("mcp"));
                }
            };
            Ok(ParsedManagementTool::AnswerDialog(AnswerDialogArgs {
                to,
                prompt_id,
                choice,
                prompt_text,
            }))
        }
        "ask_agent" => {
            let mut to: Option<String> = None;
            let mut subject: Option<String> = None;
            let mut body: Option<String> = None;
            let mut wait_seconds: u64 = 0;
            for (k, v) in map {
                match k.as_str() {
                    "to" => match v.as_str() {
                        Some(s) if !s.is_empty() => to = Some(s.to_string()),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "ask_agent requires a non-empty string \"to\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "subject" => match v {
                        Value::Null => {}
                        Value::String(s) if s.is_empty() => {}
                        Value::String(s) => subject = Some(s),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "ask_agent: subject must be a string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "body" => match v.as_str() {
                        Some(s) => body = Some(s.to_string()),
                        None => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "ask_agent requires a string \"body\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "wait_seconds" => {
                        wait_seconds = parse_mcp_wait_seconds("ask_agent", &v)?;
                    }
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("ask_agent: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            let Some(to) = to else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "ask_agent requires a non-empty string \"to\"",
                )
                .with_stage("mcp"));
            };
            let Some(body) = body else {
                return Err(
                    PatmatError::new(ErrorCode::InvalidBody, "The body is empty").with_stage("mcp"),
                );
            };
            Ok(ParsedManagementTool::AskAgent {
                args: AskArgs {
                    to,
                    subject,
                    body,
                    replace: false,
                    replace_id: None,
                },
                wait_seconds,
            })
        }
        "send_message" => {
            let mut to: Option<String> = None;
            let mut subject: Option<String> = None;
            let mut body: Option<String> = None;
            let mut wait_seconds: u64 = 0;
            for (k, v) in map {
                match k.as_str() {
                    "to" => match v.as_str() {
                        Some(s) if !s.is_empty() => to = Some(s.to_string()),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "send_message requires a non-empty string \"to\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "subject" => match v {
                        Value::Null => {}
                        Value::String(s) if s.is_empty() => {}
                        Value::String(s) => subject = Some(s),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "send_message: subject must be a string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "body" => match v.as_str() {
                        Some(s) => body = Some(s.to_string()),
                        None => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "send_message requires a string \"body\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "wait_seconds" => {
                        wait_seconds = parse_mcp_wait_seconds("send_message", &v)?;
                    }
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("send_message: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            let Some(to) = to else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "send_message requires a non-empty string \"to\"",
                )
                .with_stage("mcp"));
            };
            let Some(body) = body else {
                return Err(
                    PatmatError::new(ErrorCode::InvalidBody, "The body is empty").with_stage("mcp"),
                );
            };
            Ok(ParsedManagementTool::SendMessage {
                args: SendMessageArgs { to, subject, body },
                wait_seconds,
            })
        }
        "start_agent" => {
            let mut host: Option<String> = None;
            let mut session: Option<String> = None;
            let mut cwd: Option<String> = None;
            let mut kind: Option<String> = None;
            let mut preset: Option<String> = None;
            let mut full_name: Option<String> = None;
            let mut name: Option<String> = None;
            let mut role: Option<String> = None;
            let mut extra_args: Vec<String> = Vec::new();
            let mut prompt: Option<String> = None;
            let mut subject: Option<String> = None;
            let mut no_prompt = false;
            let mut wait_seconds: u64 = 0;

            for (k, v) in map {
                match k.as_str() {
                    "host" => match v.as_str() {
                        Some(s) if !s.trim().is_empty() => host = Some(s.to_string()),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "start_agent requires a non-empty string \"host\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "session" | "cwd" | "kind" | "preset" | "full_name" | "name" | "role"
                    | "prompt" | "subject" => match v {
                        Value::Null => {}
                        Value::String(s) if s.is_empty() => {}
                        Value::String(s) => match k.as_str() {
                            "session" => session = Some(s),
                            "cwd" => cwd = Some(s),
                            "kind" => kind = Some(s),
                            "preset" => preset = Some(s),
                            "full_name" => full_name = Some(s),
                            "name" => name = Some(s),
                            "role" => role = Some(s),
                            "prompt" => prompt = Some(s),
                            "subject" => subject = Some(s),
                            _ => unreachable!(),
                        },
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                format!("start_agent: {k} must be a string"),
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "args" => match v {
                        Value::Null => {}
                        Value::Array(arr) => {
                            for item in arr {
                                let Some(s) = item.as_str() else {
                                    return Err(PatmatError::new(
                                        ErrorCode::InvalidArgument,
                                        "start_agent: every element of \"args\" must be a string",
                                    )
                                    .with_stage("mcp"));
                                };
                                extra_args.push(s.to_string());
                            }
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "start_agent: args must be an array of strings",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "no_prompt" => match v {
                        Value::Null => {}
                        Value::Bool(b) => no_prompt = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "start_agent: no_prompt must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "wait_seconds" => {
                        wait_seconds = parse_mcp_wait_seconds("start_agent", &v)?;
                    }
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("start_agent: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            let Some(host) = host else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "start_agent requires a non-empty string \"host\"",
                )
                .with_stage("mcp"));
            };
            if no_prompt && prompt.is_some() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "start_agent: cannot combine no_prompt=true with prompt",
                )
                .with_stage("mcp"));
            }
            if no_prompt && subject.is_some() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "start_agent: cannot combine no_prompt=true with subject",
                )
                .with_stage("mcp"));
            }
            if subject.is_some() && prompt.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "start_agent: subject requires a non-empty prompt",
                )
                .with_stage("mcp"));
            }
            if wait_seconds > 0 && prompt.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "start_agent: wait_seconds > 0 requires a non-empty prompt",
                )
                .with_stage("mcp"));
            }
            Ok(ParsedManagementTool::StartAgent {
                args: Box::new(StartAgentArgs {
                    host,
                    session,
                    cwd,
                    kind,
                    preset,
                    name,
                    full_name,
                    role,
                    args: extra_args,
                    prompt,
                    subject,
                    no_prompt,
                }),
                wait_seconds,
            })
        }
        "rename_agent" => {
            let mut to: Option<String> = None;
            let mut full_name: Option<String> = None;
            let mut name: Option<String> = None;
            for (k, v) in map {
                match k.as_str() {
                    "to" => match v.as_str() {
                        Some(s) if !s.is_empty() => to = Some(s.to_string()),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "rename_agent requires a non-empty string \"to\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "full_name" => match v.as_str() {
                        Some(s) if !s.is_empty() => full_name = Some(s.to_string()),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "rename_agent requires a non-empty string \"full_name\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "name" => match v {
                        Value::Null => {}
                        Value::String(s) if s.is_empty() => {}
                        Value::String(s) => name = Some(s),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "rename_agent: name must be a string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("rename_agent: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            let Some(to) = to else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "rename_agent requires a non-empty string \"to\"",
                )
                .with_stage("mcp"));
            };
            let Some(full_name) = full_name else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "rename_agent requires a non-empty string \"full_name\"",
                )
                .with_stage("mcp"));
            };
            Ok(ParsedManagementTool::RenameAgent(RenameAgentArgs {
                to,
                full_name,
                name,
            }))
        }
        "close_agent" => {
            let mut to: Option<String> = None;
            let mut force = false;
            let mut confirm_snapshot_id: Option<String> = None;
            for (k, v) in map {
                match k.as_str() {
                    "to" => match v.as_str() {
                        Some(s) if !s.trim().is_empty() => to = Some(s.trim().to_string()),
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "close_agent requires a non-empty string \"to\"",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "force" => match v {
                        Value::Null => force = false,
                        Value::Bool(b) => force = b,
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "close_agent: force must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "confirm_snapshot_id" => match v {
                        Value::Null => {}
                        Value::String(s) => {
                            let trimmed = s.trim();
                            if !is_id(IdKind::CloseSnapshot, trimmed) {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidId,
                                    "close_agent: confirm_snapshot_id must match cls_<32 hex>",
                                )
                                .with_stage("mcp"));
                            }
                            confirm_snapshot_id = Some(trimmed.to_string());
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "close_agent: confirm_snapshot_id must be a string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("close_agent: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            let Some(to) = to else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "close_agent requires a non-empty string \"to\"",
                )
                .with_stage("mcp"));
            };
            if confirm_snapshot_id.is_some() && !force {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "close_agent: confirm_snapshot_id requires force=true",
                )
                .with_stage("mcp"));
            }
            Ok(ParsedManagementTool::CloseAgent(CloseAgentArgs {
                to,
                force,
                confirm_snapshot_id,
            }))
        }
        "list_tasks" => {
            let mut args = ListTasksArgs::default();
            for (k, v) in map {
                match k.as_str() {
                    "project" | "agent" | "status" | "kind" => match v {
                        Value::Null => {}
                        Value::String(s) if s.trim().is_empty() => {}
                        Value::String(s) => match k.as_str() {
                            "project" => args.project = Some(s),
                            "agent" => args.agent = Some(s),
                            "status" => args.status = Some(s),
                            "kind" => args.kind = Some(s),
                            _ => unreachable!(),
                        },
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                format!("list_tasks: {k} must be a string"),
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "since_ms" | "until_ms" => match v {
                        Value::Null => {}
                        Value::Number(n) => {
                            let Some(ms) = n.as_i64() else {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    format!("list_tasks: {k} must be an integer"),
                                )
                                .with_stage("mcp"));
                            };
                            if k == "since_ms" {
                                args.since_ms = Some(ms);
                            } else {
                                args.until_ms = Some(ms);
                            }
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                format!("list_tasks: {k} must be an integer"),
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "limit" => match v {
                        Value::Null => {}
                        Value::Number(n) => {
                            let Some(u) = n.as_u64().filter(|&x| x >= 1) else {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    "list_tasks: limit must be an integer >= 1",
                                )
                                .with_stage("mcp"));
                            };
                            args.limit = Some(usize::try_from(u).unwrap_or(500));
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "list_tasks: limit must be an integer >= 1",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("list_tasks: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            Ok(ParsedManagementTool::ListTasks(args))
        }
        "get_result" => match parse_tool_arguments("get_result", map)? {
            ParsedTool::GetResult(args) => {
                if args.child.is_some() || args.turn.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "get_result: management clients do not support \"child\" or \"turn\"; query by \"id\" or \"operation_id\"",
                    )
                    .with_stage("mcp"));
                }
                Ok(ParsedManagementTool::GetResult(args))
            }
            _ => unreachable!(),
        },
        "cancel_task" => match parse_tool_arguments("cancel_task", map)? {
            ParsedTool::CancelTask(args) => Ok(ParsedManagementTool::CancelTask(args)),
            _ => unreachable!(),
        },
        "resolve_delivery" => {
            let mut id: Option<String> = None;
            let mut operation_id: Option<String> = None;
            let mut action: Option<ResolveDeliveryAction> = None;
            let mut confirm_not_received = false;
            let mut user_confirmed = false;
            let mut note: Option<String> = None;
            for (k, v) in map {
                match k.as_str() {
                    "id" => match v {
                        Value::Null => {}
                        Value::String(s) if !s.trim().is_empty() => {
                            id = Some(s);
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "resolve_delivery: id must be a non-empty string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "operation_id" => match v {
                        Value::Null => {}
                        Value::String(s) if !s.trim().is_empty() => {
                            operation_id = Some(s);
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "resolve_delivery: operation_id must be a non-empty string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "action" => {
                        let Some(s) = v.as_str() else {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "resolve_delivery: action must be \"confirm_received\", \"abandon\", or \"redispatch\"",
                            )
                            .with_stage("mcp"));
                        };
                        let parsed_action = match s {
                            "confirm_received" => ResolveDeliveryAction::ConfirmReceived,
                            "abandon" => ResolveDeliveryAction::Abandon,
                            "redispatch" => ResolveDeliveryAction::Redispatch,
                            _ => {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    format!(
                                        "resolve_delivery: invalid action {s:?} (expected \"confirm_received\", \"abandon\", or \"redispatch\")"
                                    ),
                                )
                                .with_stage("mcp"));
                            }
                        };
                        action = Some(parsed_action);
                    }
                    "confirm_not_received" => match v {
                        Value::Bool(b) => confirm_not_received = b,
                        Value::Null => {}
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "resolve_delivery: confirm_not_received must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "user_confirmed" => match v {
                        Value::Bool(b) => user_confirmed = b,
                        Value::Null => {}
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "resolve_delivery: user_confirmed must be a boolean",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    "note" => match v {
                        Value::Null => {}
                        Value::String(s) => {
                            if s.len() > 256 {
                                return Err(PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    "resolve_delivery: note exceeds 256 bytes",
                                )
                                .with_stage("mcp"));
                            }
                            note = Some(s);
                        }
                        _ => {
                            return Err(PatmatError::new(
                                ErrorCode::InvalidArgument,
                                "resolve_delivery: note must be a string",
                            )
                            .with_stage("mcp"));
                        }
                    },
                    other => {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("resolve_delivery: unknown argument {other}"),
                        )
                        .with_stage("mcp"));
                    }
                }
            }
            let Some(action) = action else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "resolve_delivery: missing required \"action\" argument",
                )
                .with_stage("mcp"));
            };
            match (id.as_deref(), operation_id.as_deref()) {
                (Some(req_id), None) => {
                    validate_opaque_id(req_id).map_err(|e| e.with_stage("mcp"))?;
                }
                (None, Some(op_id)) => {
                    if !is_id(IdKind::Operation, op_id) {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("resolve_delivery: invalid operation_id {op_id}"),
                        )
                        .with_stage("mcp"));
                    }
                }
                (Some(_), Some(_)) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "resolve_delivery accepts either \"id\" or \"operation_id\", not both",
                    )
                    .with_stage("mcp"));
                }
                (None, None) => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "resolve_delivery requires either \"id\" or \"operation_id\"",
                    )
                    .with_stage("mcp"));
                }
            }
            Ok(ParsedManagementTool::ResolveDelivery(ResolveDeliveryArgs {
                id,
                operation_id,
                action,
                confirm_not_received,
                user_confirmed,
                note,
            }))
        }
        _ => Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("unknown management tool {tool_name}"),
        )),
    }
}

fn execute_tool_call(call: ToolCall, cancel: Option<&CancelToken>) -> ToolOutcome {
    match call {
        ToolCall::Ordinary(c) => execute_ordinary_tool(c, cancel),
        ToolCall::Management(c) => execute_management_tool(c, cancel),
    }
}

fn execute_management_tool(call: ManagementToolCall, cancel: Option<&CancelToken>) -> ToolOutcome {
    match call.parsed {
        ParsedManagementTool::ListAgents => match call_desktop_list_agents(call.auth) {
            Ok(res) => {
                let text = format_list_agents_text(&res);
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                ToolOutcome::ok(text, data, Vec::new())
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedManagementTool::PeekAgent(args) => match call_desktop_peek_agent(call.auth, args) {
            Ok(res) => {
                let text = res.render_text();
                let warnings = res.warnings.clone();
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                ToolOutcome::ok(text, data, warnings)
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedManagementTool::InterruptAgent(args) => {
            match call_desktop_interrupt_agent(call.auth, args, cancel) {
                CancellableCall::Ok(res) => {
                    let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                    match res.error {
                        None => {
                            let text = append_mcp_warnings(res.render_text(), &res.warnings);
                            ToolOutcome::ok(text, data, res.warnings)
                        }
                        Some(ref err) => {
                            let err = err.clone().normalized();
                            let text = append_mcp_warnings(
                                format!("{}\n{}", res.render_text(), err.cli_text()),
                                &res.warnings,
                            );
                            ToolOutcome::err_with_data(text, data, &err)
                        }
                    }
                }
                CancellableCall::Err(err) => ToolOutcome::err(&err),
                CancellableCall::Cancelled => ToolOutcome::err(
                    &PatmatError::new(
                        ErrorCode::OperationUnknown,
                        "interrupt_agent wait cancelled by client; inspect target with peek_agent before retrying.",
                    )
                    .with_stage("wait")
                    .with_retry_safe(false)
                    .normalized(),
                ),
            }
        }
        ParsedManagementTool::AnswerDialog(args) => {
            match call_desktop_answer_dialog(call.auth, args) {
                Ok(res) => {
                    let text = res.render_text();
                    let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                    if let Some(ref err) = res.error {
                        let err = err.clone().normalized();
                        ToolOutcome::err_with_data(
                            format!("{text}\n{}", err.cli_text()),
                            data,
                            &err,
                        )
                    } else {
                        ToolOutcome::ok(text, data, res.warnings)
                    }
                }
                Err(err) => ToolOutcome::err(&err),
            }
        }
        ParsedManagementTool::AskAgent { args, wait_seconds } => {
            let ask_res = match call_desktop_ask_agent(call.auth.clone(), args) {
                Ok(r) => r,
                Err(err) => {
                    let err = err.normalized();
                    if let Some(lookup_args) = durable_ask_lookup_args(&err) {
                        if let CancellableCall::Ok(res) =
                            call_desktop_get_result(call.auth, lookup_args, cancel)
                        {
                            let data = serde_json::to_value(&res.record).unwrap_or(Value::Null);
                            let text = format!("{}\n{}", res.record.render_text(), err.cli_text());
                            return ToolOutcome::err_with_data(text, data, &err);
                        }
                    }
                    return ToolOutcome::err(&err);
                }
            };
            if wait_seconds == 0 {
                let text = format_manage_ask_line(&ask_res);
                let data = serde_json::to_value(&ask_res.record).unwrap_or(Value::Null);
                return ToolOutcome::ok(text, data, Vec::new());
            }
            let get_args = GetResultArgs {
                id: Some(ask_res.record.id.clone()),
                operation_id: None,
                child: None,
                turn: None,
                wait_seconds,
            };
            run_mcp_manage_get_result(call.auth, get_args, Some(&ask_res.record), cancel)
        }
        ParsedManagementTool::SendMessage { args, wait_seconds } => {
            let ask_res = match call_desktop_send_message(call.auth.clone(), args) {
                Ok(r) => r,
                Err(err) => {
                    let err = err.normalized();
                    if let Some(lookup_args) = durable_ask_lookup_args(&err) {
                        if let CancellableCall::Ok(res) =
                            call_desktop_get_result(call.auth, lookup_args, cancel)
                        {
                            let data = serde_json::to_value(&res.record).unwrap_or(Value::Null);
                            let text = format!("{}\n{}", res.record.render_text(), err.cli_text());
                            return ToolOutcome::err_with_data(text, data, &err);
                        }
                    }
                    return ToolOutcome::err(&err);
                }
            };
            if wait_seconds == 0 {
                let text = format_manage_send_line(&ask_res);
                let data = serde_json::to_value(&ask_res.record).unwrap_or(Value::Null);
                return ToolOutcome::ok(text, data, Vec::new());
            }
            let get_args = GetResultArgs {
                id: Some(ask_res.record.id.clone()),
                operation_id: None,
                child: None,
                turn: None,
                wait_seconds,
            };
            run_mcp_manage_get_result(call.auth, get_args, Some(&ask_res.record), cancel)
        }
        ParsedManagementTool::StartAgent { args, wait_seconds } => {
            let start_res = match call_desktop_start_agent(call.auth.clone(), *args) {
                Ok(r) => r,
                Err(err) => return ToolOutcome::err(&err),
            };
            if let Some(ref stage_err) = start_res.initial_prompt_error {
                let stage_err = stage_err.clone().normalized();
                if wait_seconds == 0 || stage_err.code != ErrorCode::DeliveryUnknown {
                    let data = serde_json::to_value(&start_res).unwrap_or(Value::Null);
                    let text = format!(
                        "{}\n{}",
                        format_start_agent_text(&start_res),
                        stage_err.cli_text()
                    );
                    return ToolOutcome::err_with_data(text, data, &stage_err);
                }
            }
            if wait_seconds == 0 {
                let text = format_start_agent_text(&start_res);
                let data = serde_json::to_value(&start_res).unwrap_or(Value::Null);
                return ToolOutcome::ok(text, data, start_res.warnings);
            }
            let Some(ask_id) = start_res.initial_ask_id.clone().filter(|s| !s.is_empty()) else {
                let data = serde_json::to_value(&start_res).unwrap_or(Value::Null);
                let text = format_start_agent_text(&start_res);
                return ToolOutcome::ok(text, data, start_res.warnings);
            };
            let get_args = GetResultArgs {
                id: Some(ask_id),
                operation_id: None,
                child: None,
                turn: None,
                wait_seconds,
            };
            run_mcp_manage_get_result(call.auth, get_args, start_res.initial_ask.as_ref(), cancel)
        }
        ParsedManagementTool::RenameAgent(args) => {
            match call_desktop_rename_agent(call.auth, args) {
                Ok(res) => {
                    let text = format_rename_agent_text(&res);
                    let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                    ToolOutcome::ok(text, data, res.warnings)
                }
                Err(err) => ToolOutcome::err(&err),
            }
        }
        ParsedManagementTool::CloseAgent(args) => match call_desktop_close_agent(call.auth, args) {
            Ok(res) => {
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                match res.error {
                    None => {
                        let text = append_mcp_warnings(res.render_text(), &res.warnings);
                        ToolOutcome::ok(text, data, res.warnings)
                    }
                    Some(ref err) => {
                        let err = err.clone().normalized();
                        let text = append_mcp_warnings(
                            format!("{}\n{}", res.render_text(), err.cli_text()),
                            &res.warnings,
                        );
                        ToolOutcome::err_with_data(text, data, &err)
                    }
                }
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedManagementTool::ListTasks(args) => match call_desktop_list_tasks(call.auth, args) {
            Ok(res) => {
                let text = format_list_tasks_text(&res);
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                ToolOutcome::ok(text, data, res.warnings)
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedManagementTool::GetResult(args) => {
            run_mcp_manage_get_result(call.auth, args, None, cancel)
        }
        ParsedManagementTool::CancelTask(args) => match call_desktop_cancel_task(call.auth, args) {
            Ok(res) => {
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                ToolOutcome::ok(res.cli_line(), data, Vec::new())
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedManagementTool::ResolveDelivery(args) => {
            match call_desktop_resolve_delivery(call.auth, args) {
                Ok(res) => {
                    let text = res.cli_line();
                    let warnings = res.warnings.clone();
                    let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                    ToolOutcome::ok(text, data, warnings)
                }
                Err(err) => ToolOutcome::err(&err),
            }
        }
    }
}

fn run_mcp_manage_get_result(
    auth: ManagementAuth,
    args: GetResultArgs,
    known_record: Option<&RequestRecord>,
    cancel: Option<&CancelToken>,
) -> ToolOutcome {
    match call_desktop_get_result(auth, args, cancel) {
        CancellableCall::Ok(res) => {
            let data = serde_json::to_value(&res.record).unwrap_or(Value::Null);
            match res.error {
                None => ToolOutcome::ok(res.record.render_text(), data, Vec::new()),
                Some(err) => {
                    let err = err.normalized();
                    let text = format!("{}\n{}", res.record.render_text(), err.cli_text());
                    ToolOutcome::err_with_data(text, data, &err)
                }
            }
        }
        CancellableCall::Err(err) => match known_record {
            Some(record) => {
                let err = enrich_wait_error_for_known_ask(err, record);
                let data = serde_json::to_value(record).unwrap_or(Value::Null);
                let text = format!("{}\n{}", record.render_text(), err.cli_text());
                ToolOutcome::err_with_data(text, data, &err)
            }
            None => ToolOutcome::err(&err),
        },
        CancellableCall::Cancelled => ToolOutcome::err(
            &PatmatError::new(ErrorCode::IpcError, "wait cancelled by client").with_stage("wait"),
        ),
    }
}

fn append_mcp_warnings(base: String, warnings: &[String]) -> String {
    if warnings.is_empty() {
        return base;
    }
    let mut out = base;
    for w in warnings {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("Note: ");
        out.push_str(w);
    }
    out
}

fn execute_ordinary_tool(call: OrdinaryToolCall, cancel: Option<&CancelToken>) -> ToolOutcome {
    match call.parsed {
        ParsedTool::Me => match fetch_me(ClientKind::Mcp, call.thread_override) {
            Ok(res) => {
                let home = std::env::var("HOME").unwrap_or_default();
                let text = append_mcp_warnings(res.render_text(&home), &res.warnings);
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                ToolOutcome::ok(text, data, res.warnings)
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedTool::Who { as_json, args } => {
            let rich = args.has_filters() || args.orphans;
            match fetch_who(ClientKind::Mcp, call.thread_override, args) {
                Ok(res) => {
                    let text = format_who_output(&res, as_json);
                    let data = if rich {
                        serde_json::to_value(&res).unwrap_or(Value::Null)
                    } else {
                        json!({
                            "agents": res.agents,
                            "me": res.me,
                            "session": res.session,
                        })
                    };
                    ToolOutcome::ok(text, data, res.warnings)
                }
                Err(err) => ToolOutcome::err(&err),
            }
        }
        ParsedTool::Card(args) => match call_card(ClientKind::Mcp, call.thread_override, args) {
            Ok(res) => {
                let text = append_mcp_warnings(res.cli_line(), &res.warnings);
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                ToolOutcome::ok(text, data, res.warnings)
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedTool::Ask { args, wait_seconds } => {
            let ask_res = match call_ask_rich(ClientKind::Mcp, call.thread_override.clone(), args) {
                Ok(r) => r,
                Err(boxed) => {
                    let (err, pending_item) = *boxed;
                    let err = err.normalized();
                    if let Some(pending) = pending_item {
                        let data = json!({ "existing": pending });
                        let text = format!("{}\n{}", pending.render_text(), err.cli_text());
                        return ToolOutcome::err_with_data(text, data, &err);
                    }
                    // MF-19a / F9 / Q20 L1862: Match CLI `--json` parity by attaching the durable
                    // `RequestRecord` in `structuredContent.data` on exit 6/7 persisted failures.
                    // Phase 2 #27 AC2: for managed sub-agent turns (`turn.is_some()`), when
                    // `wait_seconds > 0` hits `delivery_unknown`, continue observing late explicit
                    // replies without resending (ordinary peer asks preserve Phase 1 ruling #221).
                    if let Some(record) = lookup_durable_ask_record(
                        ClientKind::Mcp,
                        call.thread_override.clone(),
                        &err,
                        cancel,
                    ) {
                        if wait_seconds > 0
                            && err.code == ErrorCode::DeliveryUnknown
                            && record.turn.is_some()
                        {
                            let get_args = GetResultArgs {
                                id: Some(record.id.clone()),
                                operation_id: None,
                                child: None,
                                turn: None,
                                wait_seconds,
                            };
                            return run_mcp_get_result(
                                call.thread_override,
                                get_args,
                                Some(&record),
                                Vec::new(),
                                cancel,
                            );
                        }
                        let data = serde_json::to_value(&record).unwrap_or(Value::Null);
                        let text = format!("{}\n{}", record.render_text(), err.cli_text());
                        return ToolOutcome::err_with_data(text, data, &err);
                    }
                    return ToolOutcome::err(&err);
                }
            };
            if wait_seconds == 0 {
                let text = append_mcp_warnings(ask_res.cli_line(), &ask_res.warnings);
                let mut data = serde_json::to_value(&ask_res.record).unwrap_or(Value::Null);
                if let Some(ref old_id) = ask_res.replaced_id {
                    if let Some(obj) = data.as_object_mut() {
                        obj.insert("replaced_id".to_string(), Value::String(old_id.clone()));
                    }
                }
                return ToolOutcome::ok(text, data, ask_res.warnings);
            }
            let get_args = GetResultArgs {
                id: Some(ask_res.record.id.clone()),
                operation_id: None,
                child: None,
                turn: None,
                wait_seconds,
            };
            run_mcp_get_result(
                call.thread_override,
                get_args,
                Some(&ask_res.record),
                ask_res.warnings,
                cancel,
            )
        }
        ParsedTool::Reply(args) => match call_reply(ClientKind::Mcp, call.thread_override, args) {
            Ok(res) => {
                let text = res.cli_line();
                let data = serde_json::to_value(&res.record).unwrap_or(Value::Null);
                ToolOutcome::ok(text, data, res.warnings)
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedTool::GetResult(args) => {
            run_mcp_get_result(call.thread_override, args, None, Vec::new(), cancel)
        }
        ParsedTool::Tell(args) => match call_tell_rich(ClientKind::Mcp, call.thread_override, args)
        {
            Ok(res) => {
                let text = append_mcp_warnings(res.cli_line(), &res.warnings);
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                ToolOutcome::ok(text, data, res.warnings)
            }
            Err(boxed) => {
                let (err, pending_item) = *boxed;
                if let Some(pending) = pending_item {
                    let data = json!({ "existing": pending });
                    let text = format!("{}\n{}", pending.render_text(), err.cli_text());
                    return ToolOutcome::err_with_data(text, data, &err);
                }
                ToolOutcome::err(&err)
            }
        },
        ParsedTool::CancelTask(args) => {
            match call_cancel_task(ClientKind::Mcp, call.thread_override, args) {
                Ok(res) => {
                    let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                    ToolOutcome::ok(res.cli_line(), data, Vec::new())
                }
                Err(err) => ToolOutcome::err(&err),
            }
        }
        ParsedTool::Spawn { args, wait_seconds } => {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return ToolOutcome::err(
                    &PatmatError::new(ErrorCode::IpcError, "spawn cancelled by client")
                        .with_stage("mcp"),
                );
            }
            let res = match call_spawn(ClientKind::Mcp, call.thread_override.clone(), args) {
                Ok(r) => r,
                Err(err) => return ToolOutcome::err(&err),
            };
            if wait_seconds == 0 {
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                if let Some(ref stage_err) = res.initial_prompt_error {
                    let err = stage_err.clone().normalized();
                    let text = append_mcp_warnings(
                        format!("{}\n{}", res.message, err.cli_text()),
                        &res.warnings,
                    );
                    return ToolOutcome::err_with_data(text, data, &err);
                }
                let text = append_mcp_warnings(res.message.clone(), &res.warnings);
                return ToolOutcome::ok(text, data, res.warnings);
            }
            if let Some(ref stage_err) = res.initial_prompt_error {
                if stage_err.code != ErrorCode::DeliveryUnknown {
                    let err = stage_err.clone().normalized();
                    let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                    let text = append_mcp_warnings(
                        format!("{}\n{}", res.message, err.cli_text()),
                        &res.warnings,
                    );
                    return ToolOutcome::err_with_data(text, data, &err);
                }
            }
            let Some(ask_id) = res.initial_ask_id.clone().filter(|s| !s.is_empty()) else {
                let err = PatmatError::new(
                    ErrorCode::NoReply,
                    format!(
                        "Spawned {}, but no initial ask ID was returned to wait on.",
                        res.full_name
                    ),
                )
                .with_stage("spawn")
                .with_host(res.host.as_str())
                .with_target(&res.pane_id)
                .with_operation_id(&res.operation_id)
                .with_recovery(ErrorRecovery::Terminal)
                .with_retry_safe(false)
                .normalized();
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                return ToolOutcome::err_with_data(
                    format!("{}\n{}", res.message, err.cli_text()),
                    data,
                    &err,
                );
            };
            let get_args = GetResultArgs {
                id: Some(ask_id),
                operation_id: None,
                child: None,
                turn: None,
                wait_seconds,
            };
            run_mcp_get_result(
                call.thread_override,
                get_args,
                res.initial_ask.as_ref(),
                res.warnings,
                cancel,
            )
        }
        ParsedTool::Steer(args) => match call_steer(ClientKind::Mcp, call.thread_override, args) {
            Ok(res) => {
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                match res.error {
                    None => {
                        let text = append_mcp_warnings(res.message, &res.warnings);
                        ToolOutcome::ok(text, data, res.warnings)
                    }
                    Some(err) => {
                        let err = err.normalized();
                        let text = append_mcp_warnings(
                            format!("{}\n{}", res.message, err.cli_text()),
                            &res.warnings,
                        );
                        ToolOutcome::err_with_data(text, data, &err)
                    }
                }
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedTool::Stop(args) => match call_stop(ClientKind::Mcp, call.thread_override, args) {
            Ok(res) => {
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                match res.error {
                    None => {
                        let text = append_mcp_warnings(res.message, &res.warnings);
                        ToolOutcome::ok(text, data, res.warnings)
                    }
                    Some(err) => {
                        let err = err.normalized();
                        let text = append_mcp_warnings(
                            format!("{}\n{}", res.message, err.cli_text()),
                            &res.warnings,
                        );
                        ToolOutcome::err_with_data(text, data, &err)
                    }
                }
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedTool::Dismiss(args) => {
            match call_dismiss(ClientKind::Mcp, call.thread_override, args) {
                Ok(res) => {
                    let text = res.message.clone();
                    let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                    ToolOutcome::ok(text, data, Vec::new())
                }
                Err(err) => ToolOutcome::err(&err),
            }
        }
        ParsedTool::ReleaseReservation(args) => {
            match call_release_reservation(ClientKind::Mcp, call.thread_override, args) {
                Ok(res) => {
                    let text = append_mcp_warnings(res.message.clone(), &res.warnings);
                    let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                    ToolOutcome::ok(text, data, res.warnings)
                }
                Err(err) => ToolOutcome::err(&err),
            }
        }
        ParsedTool::Peek(args) => match call_peek(ClientKind::Mcp, call.thread_override, args) {
            Ok(res) => {
                let text = res.render_text();
                let warnings = res.warnings.clone();
                let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                ToolOutcome::ok(text, data, warnings)
            }
            Err(err) => ToolOutcome::err(&err),
        },
        ParsedTool::Answer(args) => {
            match call_answer(ClientKind::Mcp, call.thread_override, args) {
                Ok(res) => {
                    let text = res.render_text();
                    let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                    if let Some(ref err) = res.error {
                        ToolOutcome::err_with_data(format!("{text}\n{}", err.cli_text()), data, err)
                    } else {
                        ToolOutcome::ok(text, data, res.warnings)
                    }
                }
                Err(err) => ToolOutcome::err(&err),
            }
        }
        ParsedTool::Doctor { no_start } => {
            let report = run_doctor(&DoctorOptions {
                no_start,
                thread_override: call.thread_override,
                client_kind: Some(ClientKind::Mcp),
            });
            let env = report.to_json_envelope();
            let err_code = if report.has_failures() {
                Some("doctor_failed".to_string())
            } else {
                None
            };
            ToolOutcome {
                text: report.render_text(),
                is_error: report.has_failures(),
                structured_content: env,
                error_code: err_code,
                request_id: None,
                operation_id: None,
            }
        }
        ParsedTool::ListPresets { scope, validate } => {
            match call_presets(ClientKind::Mcp, call.thread_override, scope, validate) {
                Ok(res) => {
                    let text = render_presets_text(
                        &res.config_path,
                        res.config_exists,
                        res.valid,
                        res.scope,
                        res.active_host,
                        &res.presets,
                        &res.clients,
                        &res.issues,
                        validate,
                    );
                    let data = serde_json::to_value(&res).unwrap_or(Value::Null);
                    if res.valid {
                        ToolOutcome::ok(text, data, res.warnings)
                    } else {
                        let err = res
                            .error
                            .clone()
                            .unwrap_or_else(|| {
                                PatmatError::new(
                                    ErrorCode::InvalidArgument,
                                    format!("Invalid config {}", res.config_path),
                                )
                                .with_stage("config")
                                .with_recovery(ErrorRecovery::NeedsUser)
                                .with_retry_safe(false)
                            })
                            .normalized();
                        ToolOutcome::err_with_data(text, data, &err)
                    }
                }
                Err(err) => ToolOutcome::err(&err),
            }
        }
    }
}

fn run_mcp_get_result(
    thread_override: Option<String>,
    args: GetResultArgs,
    known_record: Option<&RequestRecord>,
    warnings: Vec<String>,
    cancel: Option<&CancelToken>,
) -> ToolOutcome {
    match call_get_result(ClientKind::Mcp, thread_override, args, cancel, || false) {
        CancellableCall::Ok(res) => {
            let data = serde_json::to_value(&res.record).unwrap_or(Value::Null);
            match res.error {
                None => {
                    let text = append_mcp_warnings(res.record.render_text(), &warnings);
                    ToolOutcome::ok(text, data, warnings)
                }
                Some(err) => {
                    let err = err.normalized();
                    let text = format!("{}\n{}", res.record.render_text(), err.cli_text());
                    ToolOutcome::err_with_data(text, data, &err)
                }
            }
        }
        CancellableCall::Err(err) => match known_record {
            Some(record) => {
                let err = enrich_wait_error_for_known_ask(err, record);
                let data = serde_json::to_value(record).unwrap_or(Value::Null);
                let text = format!("{}\n{}", record.render_text(), err.cli_text());
                ToolOutcome::err_with_data(text, data, &err)
            }
            None => ToolOutcome::err(&err),
        },
        CancellableCall::Cancelled => ToolOutcome::err(
            &PatmatError::new(ErrorCode::IpcError, "wait cancelled by client").with_stage("wait"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_tool_names_match_shared_registry_one_to_one() {
        let tools = ordinary_mcp_tools();
        let mut reg_names: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        let mut mcp_names: Vec<&str> = ORDINARY_TOOL_NAMES.to_vec();
        reg_names.sort_unstable();
        mcp_names.sort_unstable();
        assert_eq!(reg_names, mcp_names);
    }

    #[test]
    fn management_tool_names_match_shared_registry_one_to_one() {
        let tools = management_mcp_tools();
        let mut reg_names: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        let mut mcp_names: Vec<&str> = MANAGEMENT_TOOL_NAMES.to_vec();
        reg_names.sort_unstable();
        mcp_names.sort_unstable();
        assert_eq!(reg_names, mcp_names);
    }

    #[test]
    fn get_result_argument_validation_enforces_exactly_one_selector_and_bounds() {
        assert!(parse_tool_arguments("get_result", Map::new()).is_err());

        let mut both = Map::new();
        both.insert("id".into(), json!("web-0123456789abcdef0123456789abcdef"));
        both.insert(
            "operation_id".into(),
            json!("op_0123456789abcdef0123456789abcdef"),
        );
        assert!(parse_tool_arguments("get_result", both).is_err());

        let mut bad_wait = Map::new();
        bad_wait.insert("id".into(), json!("web-0123456789abcdef0123456789abcdef"));
        bad_wait.insert("wait_seconds".into(), json!(3601));
        assert!(parse_tool_arguments("get_result", bad_wait).is_err());

        let mut neg_wait = Map::new();
        neg_wait.insert("id".into(), json!("web-0123456789abcdef0123456789abcdef"));
        neg_wait.insert("wait_seconds".into(), json!(-1));
        assert!(parse_tool_arguments("get_result", neg_wait).is_err());

        let mut ok_op = Map::new();
        ok_op.insert(
            "operation_id".into(),
            json!("op_0123456789abcdef0123456789abcdef"),
        );
        ok_op.insert("wait_seconds".into(), json!(30));
        assert!(parse_tool_arguments("get_result", ok_op).is_ok());
    }

    #[test]
    fn card_rejects_unknown_null_and_non_string_keys() {
        let mut unknown_null = Map::new();
        unknown_null.insert("bogus_key".into(), Value::Null);
        let Err(err) = parse_tool_arguments("card", unknown_null) else {
            panic!("expected unknown null key to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("unknown argument bogus_key"));

        let mut unknown_num = Map::new();
        unknown_num.insert("bogus_key".into(), json!(123));
        let Err(err) = parse_tool_arguments("card", unknown_num) else {
            panic!("expected unknown numeric key to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("unknown argument bogus_key"));

        let mut bad_type = Map::new();
        bad_type.insert("role".into(), json!(42));
        let Err(err) = parse_tool_arguments("card", bad_type) else {
            panic!("expected non-string role to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("card: role must be a string"));

        let mut valid_with_null = Map::new();
        valid_with_null.insert("name".into(), Value::Null);
        valid_with_null.insert("role".into(), json!("api"));
        let Ok(parsed) = parse_tool_arguments("card", valid_with_null) else {
            panic!("expected valid card args with null optional field to succeed");
        };
        match parsed {
            ParsedTool::Card(args) => {
                assert_eq!(args.name, None);
                assert_eq!(args.role.as_deref(), Some("api"));
                assert!(!args.remember);
                assert!(!args.forget);
            }
            _ => panic!("expected ParsedTool::Card"),
        }

        // #22: remember & forget boolean parsing and mutual exclusion
        let mut bad_remember = Map::new();
        bad_remember.insert("remember".into(), json!("yes"));
        let Err(err) = parse_tool_arguments("card", bad_remember) else {
            panic!("expected non-boolean remember to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let mut both_flags = Map::new();
        both_flags.insert("remember".into(), json!(true));
        both_flags.insert("forget".into(), json!(true));
        let Err(err) = parse_tool_arguments("card", both_flags) else {
            panic!("expected remember+forget together to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let mut rem_args = Map::new();
        rem_args.insert("role".into(), json!("payments"));
        rem_args.insert("remember".into(), json!(true));
        rem_args.insert("forget".into(), Value::Null);
        let Ok(ParsedTool::Card(parsed_rem)) = parse_tool_arguments("card", rem_args) else {
            panic!("expected valid card remember args");
        };
        assert!(parsed_rem.remember);
        assert!(!parsed_rem.forget);
    }

    #[test]
    fn list_presets_and_spawn_preset_argument_validation() {
        // Default `list_presets` succeeds with scope=all, validate=false
        let Ok(ParsedTool::ListPresets { scope, validate }) =
            parse_tool_arguments("list_presets", Map::new())
        else {
            panic!("expected ParsedTool::ListPresets");
        };
        assert_eq!(scope, PresetScopeFilter::All);
        assert!(!validate);

        // Invalid scope & unknown arg rejected
        let mut bad_scope = Map::new();
        bad_scope.insert("scope".into(), json!("invalid"));
        assert!(parse_tool_arguments("list_presets", bad_scope).is_err());

        let mut bad_key = Map::new();
        bad_key.insert("unknown".into(), json!(true));
        assert!(parse_tool_arguments("list_presets", bad_key).is_err());

        // `spawn` accepts `preset` without `kind`, and rejects neither `kind` nor `preset`
        assert!(parse_tool_arguments("spawn", Map::new()).is_err());
        let mut preset_only = Map::new();
        preset_only.insert("preset".into(), json!("review"));
        let Ok(ParsedTool::Spawn {
            args: spawn_args, ..
        }) = parse_tool_arguments("spawn", preset_only)
        else {
            panic!("expected ParsedTool::Spawn");
        };
        assert_eq!(spawn_args.kind, "");
        assert_eq!(spawn_args.preset.as_deref(), Some("review"));

        // #27: spawn prompt/subject/no_prompt/wait_seconds & get_result child/turn validation.
        let mut sp_prompt = Map::new();
        sp_prompt.insert("kind".into(), json!("claude"));
        sp_prompt.insert("prompt".into(), json!("run audit"));
        sp_prompt.insert("subject".into(), json!("Audit"));
        sp_prompt.insert("wait_seconds".into(), json!(10));
        let Ok(ParsedTool::Spawn {
            args: sp_args,
            wait_seconds,
        }) = parse_tool_arguments("spawn", sp_prompt)
        else {
            panic!("expected ParsedTool::Spawn");
        };
        assert_eq!(sp_args.prompt.as_deref(), Some("run audit"));
        assert_eq!(sp_args.subject.as_deref(), Some("Audit"));
        assert_eq!(wait_seconds, 10);

        let mut bad_sp = Map::new();
        bad_sp.insert("kind".into(), json!("claude"));
        bad_sp.insert("no_prompt".into(), json!(true));
        bad_sp.insert("prompt".into(), json!("conflict"));
        assert!(parse_tool_arguments("spawn", bad_sp).is_err());

        let mut bad_wait = Map::new();
        bad_wait.insert("kind".into(), json!("claude"));
        bad_wait.insert("wait_seconds".into(), json!(5));
        assert!(parse_tool_arguments("spawn", bad_wait).is_err());

        let mut child_res = Map::new();
        child_res.insert("child".into(), json!("reviewer"));
        child_res.insert("turn".into(), json!(2));
        let Ok(ParsedTool::GetResult(gr)) = parse_tool_arguments("get_result", child_res.clone())
        else {
            panic!("expected ParsedTool::GetResult");
        };
        assert_eq!(gr.child.as_deref(), Some("reviewer"));
        assert_eq!(gr.turn, Some(2));
        // Management MCP get_result MUST reject child/turn.
        assert!(parse_management_tool_arguments("get_result", child_res).is_err());
    }

    #[test]
    fn steer_and_stop_argument_validation() {
        // `steer` requires non-empty child & string body; optional positive integer turn.
        assert!(parse_tool_arguments("steer", Map::new()).is_err());

        let mut steer_missing_body = Map::new();
        steer_missing_body.insert("child".into(), json!("worker"));
        let Err(err) = parse_tool_arguments("steer", steer_missing_body) else {
            panic!("expected steer without body to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidBody);

        let mut steer_bad_turn = Map::new();
        steer_bad_turn.insert("child".into(), json!("worker"));
        steer_bad_turn.insert("body".into(), json!("focus on auth"));
        steer_bad_turn.insert("turn".into(), json!(0));
        let Err(err) = parse_tool_arguments("steer", steer_bad_turn) else {
            panic!("expected steer turn=0 to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let mut steer_unknown = Map::new();
        steer_unknown.insert("child".into(), json!("worker"));
        steer_unknown.insert("body".into(), json!("focus on auth"));
        steer_unknown.insert("extra".into(), json!(true));
        let Err(err) = parse_tool_arguments("steer", steer_unknown) else {
            panic!("expected steer unknown arg to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let mut steer_ok = Map::new();
        steer_ok.insert("child".into(), json!("worker"));
        steer_ok.insert("body".into(), json!("check edge cases"));
        steer_ok.insert("turn".into(), json!(2));
        let Ok(ParsedTool::Steer(sa)) = parse_tool_arguments("steer", steer_ok) else {
            panic!("expected ParsedTool::Steer");
        };
        assert_eq!(sa.child, "worker");
        assert_eq!(sa.body, "check edge cases");
        assert_eq!(sa.turn, Some(2));

        // `stop` requires non-empty child; `abandon=true` requires `turn`; timeout in 1..=30.
        assert!(parse_tool_arguments("stop", Map::new()).is_err());

        let mut stop_abandon_no_turn = Map::new();
        stop_abandon_no_turn.insert("child".into(), json!("worker"));
        stop_abandon_no_turn.insert("abandon".into(), json!(true));
        let Err(err) = parse_tool_arguments("stop", stop_abandon_no_turn) else {
            panic!("expected stop abandon without turn to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let mut stop_bad_timeout = Map::new();
        stop_bad_timeout.insert("child".into(), json!("worker"));
        stop_bad_timeout.insert("timeout_seconds".into(), json!(31));
        let Err(err) = parse_tool_arguments("stop", stop_bad_timeout) else {
            panic!("expected stop timeout=31 to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let mut stop_zero_timeout = Map::new();
        stop_zero_timeout.insert("child".into(), json!("worker"));
        stop_zero_timeout.insert("timeout_seconds".into(), json!(0));
        let Err(err) = parse_tool_arguments("stop", stop_zero_timeout) else {
            panic!("expected stop timeout=0 to fail");
        };
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let mut stop_ok = Map::new();
        stop_ok.insert("child".into(), json!("worker"));
        stop_ok.insert("turn".into(), json!(3));
        stop_ok.insert("abandon".into(), json!(true));
        stop_ok.insert("timeout_seconds".into(), json!(10));
        let Ok(ParsedTool::Stop(st)) = parse_tool_arguments("stop", stop_ok) else {
            panic!("expected ParsedTool::Stop");
        };
        assert_eq!(st.child, "worker");
        assert_eq!(st.turn, Some(3));
        assert!(st.abandon);
        assert_eq!(st.timeout_seconds, Some(10));

        // Management MCP MUST reject ordinary parent-only `steer` & `stop`.
        assert!(parse_management_tool_arguments("steer", Map::new()).is_err());
        assert!(parse_management_tool_arguments("stop", Map::new()).is_err());

        // Ordinary MCP MUST NOT expose `resolve_delivery`; legacy 3-tool management MUST NOT either.
        assert!(!ORDINARY_TOOL_NAMES.contains(&"resolve_delivery"));
        assert!(!MANAGEMENT_TOOL_NAMES.contains(&"resolve_delivery"));
        assert!(parse_tool_arguments("resolve_delivery", Map::new()).is_err());

        // Management MCP `resolve_delivery` validates action, selector xor, booleans, and unknown keys.
        let mut ok_map = Map::new();
        ok_map.insert("id".into(), json!("mgr-0123456789abcdef0123456789abcdef"));
        ok_map.insert("action".into(), json!("redispatch"));
        ok_map.insert("confirm_not_received".into(), json!(true));
        ok_map.insert("user_confirmed".into(), json!(true));
        ok_map.insert("note".into(), json!("verified absent"));
        let Ok(ParsedManagementTool::ResolveDelivery(rd)) =
            parse_management_tool_arguments("resolve_delivery", ok_map)
        else {
            panic!("expected ParsedManagementTool::ResolveDelivery");
        };
        assert_eq!(rd.action, ResolveDeliveryAction::Redispatch);
        assert!(rd.confirm_not_received);
        assert!(rd.user_confirmed);
        assert_eq!(rd.note.as_deref(), Some("verified absent"));

        let mut bad_both = Map::new();
        bad_both.insert("id".into(), json!("mgr-0123456789abcdef0123456789abcdef"));
        bad_both.insert(
            "operation_id".into(),
            json!("op_0123456789abcdef0123456789abcdef"),
        );
        bad_both.insert("action".into(), json!("abandon"));
        assert!(parse_management_tool_arguments("resolve_delivery", bad_both).is_err());

        let mut bad_extra = Map::new();
        bad_extra.insert("id".into(), json!("mgr-0123456789abcdef0123456789abcdef"));
        bad_extra.insert("action".into(), json!("confirm_received"));
        bad_extra.insert("unknown".into(), json!(1));
        assert!(parse_management_tool_arguments("resolve_delivery", bad_extra).is_err());
    }

    #[test]
    fn management_observe_control_argument_validation() {
        // peek_agent: valid & bounds
        let mut peek_ok = Map::new();
        peek_ok.insert("to".into(), json!("herdr:work/api"));
        peek_ok.insert("lines".into(), json!(25));
        let Ok(ParsedManagementTool::PeekAgent(pa)) =
            parse_management_tool_arguments("peek_agent", peek_ok)
        else {
            panic!("expected ParsedManagementTool::PeekAgent");
        };
        assert_eq!(pa.to, "herdr:work/api");
        assert_eq!(pa.lines, Some(25));

        let mut peek_bad_lines = Map::new();
        peek_bad_lines.insert("to".into(), json!("api"));
        peek_bad_lines.insert("lines".into(), json!(999));
        assert!(parse_management_tool_arguments("peek_agent", peek_bad_lines).is_err());

        // interrupt_agent: abandon requires turn or ask_id; timeout bounded
        let mut int_bad_abandon = Map::new();
        int_bad_abandon.insert("to".into(), json!("api"));
        int_bad_abandon.insert("abandon".into(), json!(true));
        assert!(parse_management_tool_arguments("interrupt_agent", int_bad_abandon).is_err());

        let mut int_ok = Map::new();
        int_ok.insert("to".into(), json!("api"));
        int_ok.insert("turn".into(), json!(2));
        int_ok.insert("abandon".into(), json!(true));
        int_ok.insert("timeout_seconds".into(), json!(5));
        let Ok(ParsedManagementTool::InterruptAgent(ia)) =
            parse_management_tool_arguments("interrupt_agent", int_ok)
        else {
            panic!("expected ParsedManagementTool::InterruptAgent");
        };
        assert_eq!(ia.to, "api");
        assert_eq!(ia.turn, Some(2));
        assert!(ia.abandon);
        assert_eq!(ia.timeout_seconds, Some(5));

        // answer_dialog: rejects keys/text/arbitrary choice without echoing canary input
        let mut ans_keys = Map::new();
        ans_keys.insert("to".into(), json!("api"));
        ans_keys.insert(
            "prompt_id".into(),
            json!("prm_0123456789abcdef0123456789abcdef"),
        );
        ans_keys.insert("choice".into(), json!("yes"));
        ans_keys.insert("keys".into(), json!("CANARY_RAW_KEYS_SECRET"));
        let err = parse_management_tool_arguments("answer_dialog", ans_keys).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(!err.message.contains("CANARY_RAW_KEYS_SECRET"));

        let mut ans_arb = Map::new();
        ans_arb.insert("to".into(), json!("api"));
        ans_arb.insert(
            "prompt_id".into(),
            json!("prm_0123456789abcdef0123456789abcdef"),
        );
        ans_arb.insert("choice".into(), json!("CANARY_ARB_CHOICE_SECRET"));
        let err = parse_management_tool_arguments("answer_dialog", ans_arb).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(!err.message.contains("CANARY_ARB_CHOICE_SECRET"));

        let mut ans_ok = Map::new();
        ans_ok.insert("to".into(), json!("api"));
        ans_ok.insert(
            "prompt_id".into(),
            json!("prm_0123456789abcdef0123456789abcdef"),
        );
        ans_ok.insert("choice".into(), json!("y"));
        let Ok(ParsedManagementTool::AnswerDialog(ad)) =
            parse_management_tool_arguments("answer_dialog", ans_ok)
        else {
            panic!("expected ParsedManagementTool::AnswerDialog");
        };
        assert_eq!(ad.choice, "yes");

        // Ordinary `answer`: supports choice OR prompt_text (mutually exclusive), rejects raw keys/text
        // and malformed prompt_text without echoing canary values.
        let pid = "prm_0123456789abcdef0123456789abcdef";
        let mut ord_choice = Map::new();
        ord_choice.insert("child".into(), json!("worker"));
        ord_choice.insert("prompt_id".into(), json!(pid));
        ord_choice.insert("choice".into(), json!("Y"));
        let Ok(ParsedTool::Answer(oa)) = parse_tool_arguments("answer", ord_choice) else {
            panic!("expected ParsedTool::Answer for choice");
        };
        assert_eq!(oa.choice, "yes");
        assert_eq!(oa.prompt_text, None);

        let mut ord_text = Map::new();
        ord_text.insert("child".into(), json!("worker"));
        ord_text.insert("prompt_id".into(), json!(pid));
        ord_text.insert("prompt_text".into(), json!("focus on auth.rs"));
        let Ok(ParsedTool::Answer(oat)) = parse_tool_arguments("answer", ord_text) else {
            panic!("expected ParsedTool::Answer for prompt_text");
        };
        assert_eq!(oat.choice, "");
        assert_eq!(oat.prompt_text.as_deref(), Some("focus on auth.rs"));

        let mut ord_both = Map::new();
        ord_both.insert("child".into(), json!("worker"));
        ord_both.insert("prompt_id".into(), json!(pid));
        ord_both.insert("choice".into(), json!("cancel"));
        ord_both.insert("prompt_text".into(), json!("ok"));
        let Err(err_both) = parse_tool_arguments("answer", ord_both) else {
            panic!("expected error when both choice and prompt_text are supplied");
        };
        assert_eq!(err_both.code, ErrorCode::InvalidArgument);

        let mut ord_neither = Map::new();
        ord_neither.insert("child".into(), json!("worker"));
        ord_neither.insert("prompt_id".into(), json!(pid));
        let Err(err_neither) = parse_tool_arguments("answer", ord_neither) else {
            panic!("expected error when neither choice nor prompt_text is supplied");
        };
        assert_eq!(err_neither.code, ErrorCode::InvalidArgument);

        let canary = "CANARY_ORDINARY_ANSWER_MCP_78";
        for bad_key in ["keys", "raw_keys", "text", "input"] {
            let mut m = Map::new();
            m.insert("child".into(), json!("worker"));
            m.insert("prompt_id".into(), json!(pid));
            m.insert(bad_key.into(), json!(canary));
            let Err(err) = parse_tool_arguments("answer", m) else {
                panic!("expected error for forbidden key {bad_key}");
            };
            assert_eq!(err.code, ErrorCode::InvalidArgument);
            assert!(!err.message.contains(canary));
        }
        for bad_text in [
            format!("{canary}\nsecond-line"),
            format!("{canary}\x1b[31m"),
            format!("{canary}\u{2028}sep"),
            format!("{canary}\u{2029}sep"),
            "x".repeat(201),
            "   ".to_string(),
        ] {
            let mut m = Map::new();
            m.insert("child".into(), json!("worker"));
            m.insert("prompt_id".into(), json!(pid));
            m.insert("prompt_text".into(), json!(bad_text));
            let Err(err) = parse_tool_arguments("answer", m) else {
                panic!("expected error for malformed prompt_text");
            };
            assert_eq!(err.code, ErrorCode::InvalidArgument);
            assert!(!err.message.contains(canary));
        }
    }

    #[test]
    fn all_valid_spawn_variants_route_to_async_worker() {
        // 1. Plain `spawn` without `prompt` or `wait_seconds`.
        let mut plain = Map::new();
        plain.insert("kind".into(), json!("claude"));
        let parsed_plain = parse_tool_arguments("spawn", plain).unwrap();
        assert!(
            is_async_ordinary_tool(&parsed_plain),
            "no-prompt spawn must route through async worker"
        );

        // 2. Explicit `no_prompt: true`.
        let mut explicit_no_prompt = Map::new();
        explicit_no_prompt.insert("kind".into(), json!("claude"));
        explicit_no_prompt.insert("no_prompt".into(), json!(true));
        let parsed_no_prompt = parse_tool_arguments("spawn", explicit_no_prompt).unwrap();
        assert!(
            is_async_ordinary_tool(&parsed_no_prompt),
            "spawn with no_prompt=true must route through async worker"
        );

        // 3. Preset-only `spawn` without `prompt`.
        let mut preset_only = Map::new();
        preset_only.insert("preset".into(), json!("review"));
        let parsed_preset = parse_tool_arguments("spawn", preset_only).unwrap();
        assert!(
            is_async_ordinary_tool(&parsed_preset),
            "preset-only spawn without prompt must route through async worker"
        );

        // 4. `spawn` with `prompt` (with and without `wait_seconds`).
        let mut with_prompt = Map::new();
        with_prompt.insert("kind".into(), json!("codex"));
        with_prompt.insert("prompt".into(), json!("audit this"));
        let parsed_prompt = parse_tool_arguments("spawn", with_prompt).unwrap();
        assert!(is_async_ordinary_tool(&parsed_prompt));

        // 5. Lightweight tools remain synchronous.
        assert!(!is_async_ordinary_tool(&ParsedTool::Me));
        let parsed_presets = parse_tool_arguments("list_presets", Map::new()).unwrap();
        assert!(!is_async_ordinary_tool(&parsed_presets));
    }

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn dispatch_async_call_sends_structured_error_and_unregisters_on_thread_spawn_failure() {
        let buf = SharedBuf::default();
        let sink = Arc::new(StdoutSink::with_writer(buf.clone(), None));
        let inflight = Arc::new(InFlightWaits::default());
        let mut workers = Vec::new();

        let mut sp = Map::new();
        sp.insert("kind".into(), json!("claude"));
        let parsed = parse_tool_arguments("spawn", sp).unwrap();
        let call = ToolCall::Ordinary(OrdinaryToolCall {
            name: "spawn",
            thread_override: Some("thread-A".into()),
            parsed,
        });

        let ok = dispatch_async_call_with(
            &sink,
            &inflight,
            &mut workers,
            json!(77),
            Instant::now(),
            call,
            |_job| {
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "simulated EAGAIN",
                ))
            },
        );
        assert!(ok, "sink write must succeed after worker spawn failure");
        assert!(
            workers.is_empty(),
            "failed spawn must not push worker handle"
        );
        assert_eq!(
            inflight.active_count(),
            0,
            "failed worker spawn must unregister inflight request slot"
        );

        let raw = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 1, "expected exactly 1 JSON-RPC error frame");
        let resp: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 77);
        assert_eq!(resp["result"]["isError"], true);
        assert_eq!(resp["result"]["structuredContent"]["ok"], false);
        assert_eq!(
            resp["result"]["structuredContent"]["error"]["code"],
            "internal_error"
        );
        assert_eq!(resp["result"]["structuredContent"]["error"]["stage"], "mcp");
        assert_eq!(
            resp["result"]["structuredContent"]["error"]["recovery"],
            "waitable"
        );
        assert_eq!(
            resp["result"]["structuredContent"]["error"]["retry_safe"],
            true
        );
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("spawn") && text.contains("simulated EAGAIN"),
            "unexpected error text: {text}"
        );
    }

    #[test]
    fn management_close_agent_argument_validation_and_surface_isolation() {
        // Ordinary MCP and LegacyBasic management MUST NOT expose `close_agent`.
        assert!(!ORDINARY_TOOL_NAMES.contains(&"close_agent"));
        assert!(!MANAGEMENT_TOOL_NAMES.contains(&"close_agent"));
        assert!(parse_tool_arguments("close_agent", Map::new()).is_err());

        // Direct close parses cleanly.
        let mut direct = Map::new();
        direct.insert("to".into(), json!("herdr/alpha/lead@w1:p1"));
        let Ok(ParsedManagementTool::CloseAgent(ca)) =
            parse_management_tool_arguments("close_agent", direct)
        else {
            panic!("expected ParsedManagementTool::CloseAgent");
        };
        assert_eq!(ca.to, "herdr/alpha/lead@w1:p1");
        assert!(!ca.force);
        assert!(ca.confirm_snapshot_id.is_none());

        // Force close with valid snapshot parses cleanly.
        let mut forced = Map::new();
        forced.insert("to".into(), json!("instance:i_1234567890abcdef"));
        forced.insert("force".into(), json!(true));
        forced.insert(
            "confirm_snapshot_id".into(),
            json!("cls_0123456789abcdef0123456789abcdef"),
        );
        let Ok(ParsedManagementTool::CloseAgent(ca_f)) =
            parse_management_tool_arguments("close_agent", forced)
        else {
            panic!("expected forced ParsedManagementTool::CloseAgent");
        };
        assert!(ca_f.force);
        assert_eq!(
            ca_f.confirm_snapshot_id.as_deref(),
            Some("cls_0123456789abcdef0123456789abcdef")
        );

        // `confirm_snapshot_id` without `force=true` MUST be rejected.
        let mut bad_no_force = Map::new();
        bad_no_force.insert("to".into(), json!("lead"));
        bad_no_force.insert(
            "confirm_snapshot_id".into(),
            json!("cls_0123456789abcdef0123456789abcdef"),
        );
        assert_eq!(
            parse_management_tool_arguments("close_agent", bad_no_force)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );

        // Invalid `confirm_snapshot_id` format MUST be rejected with InvalidId.
        let mut bad_snap = Map::new();
        bad_snap.insert("to".into(), json!("lead"));
        bad_snap.insert("force".into(), json!(true));
        bad_snap.insert("confirm_snapshot_id".into(), json!("not-a-snapshot"));
        assert_eq!(
            parse_management_tool_arguments("close_agent", bad_snap)
                .unwrap_err()
                .code,
            ErrorCode::InvalidId
        );

        // Unknown / forbidden bypass keys like `yes` MUST be rejected.
        let mut bad_yes = Map::new();
        bad_yes.insert("to".into(), json!("lead"));
        bad_yes.insert("yes".into(), json!(true));
        assert_eq!(
            parse_management_tool_arguments("close_agent", bad_yes)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn unified_mgmt_auth_invalidation_latch_matches_policy_across_all_outcomes() {
        // 1. Single local confirmation cancel (`auth_denied`) on a still-valid session MUST NOT latch.
        let slot = Mutex::new(None);
        let ambig = reconcile_mgmt_auth_invalidation_core(
            &slot,
            "deepseek-desktop",
            ManagementScope::Full,
            Some("auth_denied"),
            || {
                Ok(DesktopMcpAuthState {
                    management_scope: ManagementScope::Full,
                    provenance_ambiguous: true,
                })
            },
        );
        assert_eq!(ambig, Some(true));
        assert!(
            slot.lock().unwrap().is_none(),
            "single local confirmation cancel must NOT permanently latch MCP session"
        );

        // 2. Real session invalidation on `auth_denied` (origin/credential failure) MUST latch.
        let slot_invalid = Mutex::new(None);
        reconcile_mgmt_auth_invalidation_core(
            &slot_invalid,
            "claude-desktop",
            ManagementScope::Full,
            Some("auth_denied"),
            || {
                Err(
                    PatmatError::new(ErrorCode::AuthDenied, "origin verification failed")
                        .with_stage("auth"),
                )
            },
        );
        assert_eq!(
            slot_invalid.lock().unwrap().as_ref().map(|e| e.code),
            Some(ErrorCode::AuthDenied)
        );

        // 3. Scope upgrade detected during `auth_denied` re-check MUST latch `CredentialRevoked`.
        let slot_upgraded = Mutex::new(None);
        reconcile_mgmt_auth_invalidation_core(
            &slot_upgraded,
            "claude-desktop",
            ManagementScope::LegacyBasic,
            Some("auth_denied"),
            || {
                Ok(DesktopMcpAuthState {
                    management_scope: ManagementScope::Full,
                    provenance_ambiguous: false,
                })
            },
        );
        assert_eq!(
            slot_upgraded.lock().unwrap().as_ref().map(|e| e.code),
            Some(ErrorCode::CredentialRevoked)
        );

        // 4. `credential_revoked` latches immediately without invoking re-check closure.
        let slot_rev = Mutex::new(None);
        let mut called = false;
        reconcile_mgmt_auth_invalidation_core(
            &slot_rev,
            "claude-desktop",
            ManagementScope::Full,
            Some("credential_revoked"),
            || {
                called = true;
                Ok(DesktopMcpAuthState {
                    management_scope: ManagementScope::Full,
                    provenance_ambiguous: false,
                })
            },
        );
        assert!(!called, "credential_revoked must latch directly");
        assert_eq!(
            slot_rev.lock().unwrap().as_ref().map(|e| e.code),
            Some(ErrorCode::CredentialRevoked)
        );
    }

    #[test]
    fn management_initialize_instructions_match_authorized_scope() {
        let legacy = management_initialize_instructions(Some(ManagementScope::LegacyBasic));
        for base_op in ["list_agents", "ask_agent", "get_result"] {
            assert!(
                legacy.contains(base_op),
                "legacy instructions should describe {base_op}: {legacy}"
            );
        }
        for full_only_op in [
            "peek_agent",
            "send_message",
            "start_agent",
            "interrupt_agent",
            "answer_dialog",
            "rename_agent",
            "close_agent",
            "list_tasks",
            "cancel_task",
            "resolve_delivery",
        ] {
            assert!(
                !legacy.contains(full_only_op),
                "legacy instructions MUST NOT claim Full-only tool {full_only_op}: {legacy}"
            );
        }

        let full = management_initialize_instructions(Some(ManagementScope::Full));
        for op in [
            "list_agents",
            "peek_agent",
            "ask_agent",
            "send_message",
            "start_agent",
            "interrupt_agent",
            "answer_dialog",
            "rename_agent",
            "close_agent",
            "list_tasks",
            "get_result",
            "cancel_task",
            "resolve_delivery",
        ] {
            assert!(
                full.contains(op),
                "full instructions should describe {op}: {full}"
            );
        }

        let unauth = management_initialize_instructions(None);
        assert!(!unauth.contains("send_message"));
        assert!(!unauth.contains("ask_agent"));
        assert!(unauth.contains("unauthorized"));
    }

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated broken stdout",
            ))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated broken stdout",
            ))
        }
    }

    #[test]
    fn stdout_sink_write_failure_latches_closed_and_cancels_remaining_inflight_waits() {
        let sink = Arc::new(StdoutSink::with_writer(FailingWriter, None));
        let inflight = Arc::new(InFlightWaits::default());
        let other_wait = inflight.register("other-wait").unwrap();
        assert!(!other_wait.is_cancelled());
        assert!(!sink.is_closed());

        let ok = sink.send(
            &json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
            "ping",
            None,
            None,
            None,
            Some(1),
        );
        assert!(!ok, "broken pipe writer must return false");
        assert!(
            sink.is_closed(),
            "sink must latch closed after write failure"
        );
        if sink.is_closed() {
            inflight.cancel_all();
        }
        assert!(
            other_wait.is_cancelled(),
            "sink write failure must cancel remaining in-flight waits"
        );
    }
}
