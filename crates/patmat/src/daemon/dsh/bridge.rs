//! Execution-side detached reattachable `dsh-bridge` server and Daemon-side probe/reattach client
//! (Phase 3 Issue #45; ADR 0009).
//!
//! Responsibilities & Hard Invariants:
//! - Runs INSIDE the real `herdr` pane or `hc` terminal as part of `patmat-rs dsh-bridge` when
//!   launched with `--reattach-socket <path>` for surviving execution instances
//!   (`IndependentMainAgent` and `ManagedSubAgent`).
//! - Owns `dsh.stdin`/`dsh.stdout` across Daemon disconnects, manual `daemon stop`, and Daemon
//!   restarts/upgrades: a Daemon socket EOF detaches ONLY the Daemon side and NEVER closes
//!   `dsh.stdin`, NEVER cancels/closes the ACP session, and NEVER auto-approves permissions.
//! - Runs ZERO second scheduler: never invents prompts, never retries, never writes SQLite, never
//!   synthesizes `patmat reply`, and never writes credentials, prompts, outputs, or dialog text to
//!   disk (strictly RAM-only ring state).
//! - Exposes a private `0600` same-UID Unix socket accepting `probe`, `reattach` (enforcing strict
//!   monotonic `daemon_generation` fencing and exact `acp_session_id` match), and `shutdown`.

use crate::sys::{LocalIpcListener, LocalIpcStream};
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::dsh_transcript::{
    encode_dsh_permission_requested, encode_dsh_permission_resolved, encode_dsh_prompt_completed,
    encode_dsh_prompt_submitted, encode_dsh_session_update, encode_dsh_transport_closed,
};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::reattach::DetachedTaskStatus;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::daemon::dsh::acp::{
    AcpDeliveredPromptRecord, AcpPendingPermission, AcpPermissionOption, AcpReattachSeed,
    AcpSessionState, AcpToolCallEvent,
};
use crate::sys::{now_utc_ms, verify_peer_credentials};

const MAX_BRIDGE_FRAME_BYTES: usize = 2 * 1024 * 1024;
const MAX_ASSISTANT_TEXT_BYTES: usize = 128 * 1024;
const MAX_TURN_EVENTS_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOOL_CALLS_RETAINED: usize = 256;
const MAX_DELIVERED_PROMPTS_RETAINED: usize = 128;
const BRIDGE_CONTROL_TIMEOUT: Duration = Duration::from_secs(3);

/// RAM-only initial metadata passed from Daemon to detached `dsh-bridge` on launch (never written
/// to disk by the bridge).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BridgeInitialMetadata {
    pub daemon_generation: u64,
    pub full_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doing: Option<String>,
    #[serde(default)]
    pub hc_env: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_id: Option<String>,
    #[serde(default)]
    pub dsh_home: String,
    #[serde(default)]
    pub executable: String,
    #[serde(default)]
    pub cwd: String,
}

/// Strictly read-only live probe response returned by `dsh-bridge` on `{"op":"probe"}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeProbeResponse {
    pub ok: bool,
    pub acp_session_id: String,
    pub daemon_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_request_id: Option<String>,
    pub latest_event_seq: u64,
    pub task_status: DetachedTaskStatus,
    pub dsh_pid: u32,
    pub wrapper_pid: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hc_env: Vec<(String, String)>,
}

/// Authenticated reattach snapshot returned by `dsh-bridge` on `{"op":"reattach",...}`.
#[derive(Clone, Debug)]
pub struct BridgeReattachResponse {
    pub seed: AcpReattachSeed,
    pub full_name: String,
    pub short_label: Option<String>,
    pub role: Option<String>,
    pub doing: Option<String>,
    pub hc_env: Vec<(String, String)>,
    pub core_id: Option<String>,
    pub dsh_home: String,
    pub executable: String,
    pub cwd: String,
    pub active_turn: Option<i64>,
    pub active_request_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireReattachSnapshot {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(default)]
    acp_session_id: String,
    #[serde(default)]
    next_rpc_id: u64,
    #[serde(default)]
    state_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    closed_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inflight_prompt_id: Option<u64>,
    #[serde(default)]
    inflight_saw_progress: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_permission: Option<AcpPendingPermission>,
    #[serde(default)]
    turn_event_seq: u64,
    #[serde(default)]
    turn_events_ndjson: String,
    #[serde(default)]
    turn_events_truncated: bool,
    #[serde(default)]
    prompt_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_prompt_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_stop_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
    #[serde(default)]
    assistant_text: String,
    #[serde(default)]
    tool_calls: Vec<AcpToolCallEvent>,
    #[serde(default)]
    delivered_prompt_records: Vec<AcpDeliveredPromptRecord>,
    #[serde(default)]
    full_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    short_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    doing: Option<String>,
    #[serde(default)]
    hc_env: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    core_id: Option<String>,
    #[serde(default)]
    dsh_home: String,
    #[serde(default)]
    executable: String,
    #[serde(default)]
    cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_turn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_request_id: Option<String>,
}

struct ActiveDaemonConn {
    writer: BufWriter<LocalIpcStream>,
}

struct BridgeInner {
    daemon_generation: u64,
    active_daemon: Option<ActiveDaemonConn>,
    acp_session_id: String,
    max_rpc_id_seen: u64,
    inflight_prompt_id: Option<u64>,
    inflight_saw_progress: bool,
    prompt_count: u64,
    last_prompt_id: Option<u64>,
    active_turn: Option<i64>,
    active_request_id: Option<String>,
    pending_permission: Option<AcpPendingPermission>,
    last_stop_reason: Option<String>,
    last_error: Option<String>,
    assistant_text: String,
    next_tool_event_seq: u64,
    tool_calls: Vec<AcpToolCallEvent>,
    delivered_prompt_records: Vec<AcpDeliveredPromptRecord>,
    turn_event_seq: u64,
    turn_events_ndjson: Vec<u8>,
    turn_events_truncated: bool,
    detached: bool,
    completed_while_detached: bool,
    blocked_while_detached: bool,
    meta: BridgeInitialMetadata,
    dsh_pid: u32,
    wrapper_pid: u32,
    dsh_exited: bool,
    shutdown_requested: bool,
}

impl BridgeInner {
    fn new(meta: BridgeInitialMetadata, dsh_pid: u32, initial_writer: LocalIpcStream) -> Self {
        let initial_gen = meta.daemon_generation;
        BridgeInner {
            daemon_generation: initial_gen,
            active_daemon: Some(ActiveDaemonConn {
                writer: BufWriter::new(initial_writer),
            }),
            acp_session_id: String::new(),
            max_rpc_id_seen: 0,
            inflight_prompt_id: None,
            inflight_saw_progress: false,
            prompt_count: 0,
            last_prompt_id: None,
            active_turn: None,
            active_request_id: None,
            pending_permission: None,
            last_stop_reason: None,
            last_error: None,
            assistant_text: String::new(),
            next_tool_event_seq: 1,
            tool_calls: Vec::new(),
            delivered_prompt_records: Vec::new(),
            turn_event_seq: 0,
            turn_events_ndjson: Vec::new(),
            turn_events_truncated: false,
            detached: false,
            completed_while_detached: false,
            blocked_while_detached: false,
            meta,
            dsh_pid,
            wrapper_pid: std::process::id(),
            dsh_exited: false,
            shutdown_requested: false,
        }
    }

    fn next_turn_seq(&mut self) -> u64 {
        self.turn_event_seq = self.turn_event_seq.saturating_add(1);
        self.turn_event_seq
    }

    fn push_turn_event_bytes(&mut self, line: &[u8]) {
        if self.turn_events_ndjson.len().saturating_add(line.len()) > MAX_TURN_EVENTS_BYTES {
            self.turn_events_truncated = true;
            return;
        }
        self.turn_events_ndjson.extend_from_slice(line);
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

    fn current_task_status(&self) -> DetachedTaskStatus {
        if self.blocked_while_detached || self.pending_permission.is_some() {
            DetachedTaskStatus::BlockedWhileDetached
        } else if self.completed_while_detached {
            DetachedTaskStatus::CompletedWhileDetached
        } else if self.inflight_prompt_id.is_some() {
            DetachedTaskStatus::StillRunning
        } else {
            DetachedTaskStatus::Idle
        }
    }

    fn probe_response(&self) -> BridgeProbeResponse {
        BridgeProbeResponse {
            ok: !self.dsh_exited && !self.shutdown_requested,
            acp_session_id: self.acp_session_id.clone(),
            daemon_generation: self.daemon_generation,
            active_turn: self.active_turn,
            active_request_id: self.active_request_id.clone(),
            latest_event_seq: self.turn_event_seq,
            task_status: self.current_task_status(),
            dsh_pid: self.dsh_pid,
            wrapper_pid: self.wrapper_pid,
            hc_env: self.meta.hc_env.clone(),
        }
    }

    fn reattach_snapshot(&self) -> WireReattachSnapshot {
        let state_kind = if self.dsh_exited {
            "closed"
        } else if self.pending_permission.is_some() {
            "blocked"
        } else if self.inflight_prompt_id.is_some() {
            "working"
        } else {
            "idle"
        };
        WireReattachSnapshot {
            ok: true,
            error: None,
            acp_session_id: self.acp_session_id.clone(),
            next_rpc_id: self.max_rpc_id_seen.saturating_add(1).max(1),
            state_kind: state_kind.to_string(),
            closed_reason: if self.dsh_exited {
                Some("dsh process exited".into())
            } else {
                None
            },
            inflight_prompt_id: self.inflight_prompt_id,
            inflight_saw_progress: self.inflight_saw_progress,
            pending_permission: self.pending_permission.clone(),
            turn_event_seq: self.turn_event_seq,
            turn_events_ndjson: String::from_utf8_lossy(&self.turn_events_ndjson).into_owned(),
            turn_events_truncated: self.turn_events_truncated,
            prompt_count: self.prompt_count,
            last_prompt_id: self.last_prompt_id,
            last_stop_reason: self.last_stop_reason.clone(),
            last_error: self.last_error.clone(),
            assistant_text: self.assistant_text.clone(),
            tool_calls: self.tool_calls.clone(),
            delivered_prompt_records: self.delivered_prompt_records.clone(),
            full_name: self.meta.full_name.clone(),
            short_label: self.meta.short_label.clone(),
            role: self.meta.role.clone(),
            doing: self.meta.doing.clone(),
            hc_env: self.meta.hc_env.clone(),
            core_id: self.meta.core_id.clone(),
            dsh_home: self.meta.dsh_home.clone(),
            executable: self.meta.executable.clone(),
            cwd: self.meta.cwd.clone(),
            active_turn: self.active_turn,
            active_request_id: self.active_request_id.clone(),
        }
    }
}

struct BridgeState {
    inner: Mutex<BridgeInner>,
    dsh_stdin: Mutex<Option<BufWriter<ChildStdin>>>,
    cv: Condvar,
}

impl BridgeState {
    fn write_to_dsh_stdin(&self, raw_line: &[u8]) -> bool {
        let mut g = self.dsh_stdin.lock().unwrap_or_else(|e| e.into_inner());
        let Some(w) = g.as_mut() else {
            return false;
        };
        if w.write_all(raw_line).is_err() || w.write_all(b"\n").is_err() || w.flush().is_err() {
            *g = None;
            return false;
        }
        true
    }

    fn close_dsh_stdin(&self) {
        let mut g = self.dsh_stdin.lock().unwrap_or_else(|e| e.into_inner());
        *g = None;
    }
}

/// Execute the persistent detached `dsh-bridge` relay + reattach listener until `dsh` exits or an
/// authorized `shutdown` control frame arrives.
pub fn run_detached_bridge_loop(
    reattach_socket: &Path,
    initial_reader: BufReader<LocalIpcStream>,
    initial_writer: LocalIpcStream,
    mut child: Child,
    child_stdin: Option<ChildStdin>,
    child_stdout: Option<ChildStdout>,
    meta: BridgeInitialMetadata,
) -> i32 {
    let expected_uid = crate::paths::effective_uid();
    if let Ok(m) = fs::symlink_metadata(reattach_socket) {
        if !m.file_type().is_symlink() {
            let _ = fs::remove_file(reattach_socket);
        }
    }
    let listener = match LocalIpcListener::bind(reattach_socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "patmat dsh-bridge: failed to bind reattach socket {}: {e}",
                reattach_socket.display()
            );
            kill_and_reap_child(&mut child);
            return 1;
        }
    };
    #[cfg(unix)]
    if fs::set_permissions(reattach_socket, fs::Permissions::from_mode(0o600)).is_err() {
        let _ = fs::remove_file(reattach_socket);
        kill_and_reap_child(&mut child);
        return 1;
    }
    if listener.set_nonblocking(true).is_err() {
        let _ = fs::remove_file(reattach_socket);
        kill_and_reap_child(&mut child);
        return 1;
    }

    let dsh_pid = child.id();
    let initial_gen = meta.daemon_generation;
    let state = Arc::new(BridgeState {
        inner: Mutex::new(BridgeInner::new(meta, dsh_pid, initial_writer)),
        dsh_stdin: Mutex::new(child_stdin.map(BufWriter::new)),
        cv: Condvar::new(),
    });

    // Spawn initial Daemon -> dsh.stdin pump.
    let init_state = Arc::clone(&state);
    let _init_in_pump = thread::Builder::new()
        .name("dsh-bridge-in".into())
        .spawn(move || daemon_to_dsh_pump(init_state, initial_reader, initial_gen));

    // Spawn dsh.stdout -> active Daemon pump.
    let out_state = Arc::clone(&state);
    let out_pump = thread::Builder::new()
        .name("dsh-bridge-out".into())
        .spawn(move || {
            if let Some(stdout) = child_stdout {
                dsh_stdout_pump(out_state, stdout);
            } else {
                let mut g = out_state.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.dsh_exited = true;
                g.active_daemon = None;
                out_state.cv.notify_all();
            }
        });

    // Main loop: serve same-UID `probe` / `reattach` / `shutdown` connections until `dsh` exits
    // or explicit `shutdown` is requested.
    loop {
        let should_stop = {
            let g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.dsh_exited || g.shutdown_requested
        };
        if should_stop {
            break;
        }

        match listener.accept() {
            Ok((stream, _)) => {
                handle_reattach_socket_connection(Arc::clone(&state), stream, expected_uid);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(25));
            }
        }
    }

    drop(listener);
    let _ = fs::remove_file(reattach_socket);
    state.close_dsh_stdin();
    if let Ok(h) = out_pump {
        let _ = h.join();
    }

    // Reap `dsh` promptly (1500ms grace, then SIGKILL) so wrapper never lingers after shutdown/exit.
    let deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return st.code().unwrap_or(1),
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_and_reap_child(&mut child);
                    return 1;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                kill_and_reap_child(&mut child);
                return 1;
            }
        }
    }
}

fn daemon_to_dsh_pump(
    state: Arc<BridgeState>,
    mut reader: BufReader<LocalIpcStream>,
    conn_generation: u64,
) {
    let mut line = Vec::new();
    loop {
        line.clear();
        match read_bounded_line(&mut reader, &mut line, MAX_BRIDGE_FRAME_BYTES) {
            Ok(0) | Err(_) => {
                // Daemon disconnected/stopped: mark detached ONLY if this connection is still the
                // active generation; NEVER close `dsh.stdin`!
                let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                if g.daemon_generation == conn_generation {
                    g.active_daemon = None;
                    g.detached = true;
                    state.cv.notify_all();
                }
                return;
            }
            Ok(_) => {
                let trimmed = trim_ascii_whitespace(&line);
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(val) = serde_json::from_slice::<Value>(trimmed) else {
                    continue;
                };

                // 1. Intercept bridge-local control frames (NEVER forwarded to `dsh.stdin`).
                if let Some(ctl) = val.get("__patmat_bridge_ctl").and_then(Value::as_str) {
                    let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if g.daemon_generation != conn_generation {
                        return;
                    }
                    match ctl {
                        "set_turn_context" => {
                            g.active_turn = val.get("active_turn").and_then(Value::as_i64);
                            g.active_request_id = val
                                .get("active_request_id")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                        }
                        "update_metadata" => {
                            if let Some(n) = val.get("full_name").and_then(Value::as_str) {
                                g.meta.full_name = n.to_string();
                            }
                            if val.get("short_label").is_some() {
                                g.meta.short_label = val
                                    .get("short_label")
                                    .and_then(Value::as_str)
                                    .map(str::to_string);
                            }
                            if val.get("role").is_some() {
                                g.meta.role =
                                    val.get("role").and_then(Value::as_str).map(str::to_string);
                            }
                            if val.get("doing").is_some() {
                                g.meta.doing =
                                    val.get("doing").and_then(Value::as_str).map(str::to_string);
                            }
                        }
                        "shutdown" => {
                            g.shutdown_requested = true;
                            g.active_daemon = None;
                            drop(g);
                            state.close_dsh_stdin();
                            state.cv.notify_all();
                            return;
                        }
                        _ => {}
                    }
                    continue;
                }

                // 2. Enforce generation fencing before forwarding any ACP frame to `dsh.stdin`.
                let forward_allowed = {
                    let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if g.daemon_generation != conn_generation || g.shutdown_requested {
                        false
                    } else {
                        observe_daemon_outbound_frame(&mut g, &val);
                        true
                    }
                };
                if !forward_allowed {
                    return;
                }

                if !state.write_to_dsh_stdin(trimmed) {
                    return;
                }
            }
        }
    }
}

fn observe_daemon_outbound_frame(g: &mut BridgeInner, val: &Value) {
    if let Some(num_id) = val.get("id").and_then(Value::as_u64) {
        if num_id > g.max_rpc_id_seen {
            g.max_rpc_id_seen = num_id;
        }
    }
    let method = val.get("method").and_then(Value::as_str);
    if method == Some("session/prompt") {
        if let Some(id) = val.get("id").and_then(Value::as_u64) {
            let sid = val
                .pointer("/params/sessionId")
                .and_then(Value::as_str)
                .unwrap_or(&g.acp_session_id)
                .to_string();
            let text = val
                .pointer("/params/prompt")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|b| {
                            if b.get("type").and_then(Value::as_str) == Some("text") {
                                b.get("text").and_then(Value::as_str)
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            g.inflight_prompt_id = Some(id);
            g.inflight_saw_progress = false;
            g.prompt_count = g.prompt_count.saturating_add(1);
            g.last_prompt_id = Some(id);
            g.completed_while_detached = false;
            g.blocked_while_detached = false;
            let now = now_utc_ms();
            let seq = g.next_turn_seq();
            let line = encode_dsh_prompt_submitted(seq, now, &sid, id, &text);
            g.push_turn_event_bytes(&line);
            if g.delivered_prompt_records.len() >= MAX_DELIVERED_PROMPTS_RETAINED {
                g.delivered_prompt_records.remove(0);
            }
            g.delivered_prompt_records.push(AcpDeliveredPromptRecord {
                prompt_id: id,
                text,
                admitted_at_ms: now,
                execution: "started".into(),
            });
        }
        return;
    }

    // Response from Daemon to a pending `session/request_permission`.
    if method.is_none() {
        if let Some(resp_id) = val.get("id") {
            let matches_perm = g
                .pending_permission
                .as_ref()
                .is_some_and(|p| &p.request_id == resp_id);
            if matches_perm {
                if let Some(perm) = g.pending_permission.take() {
                    let outcome_kind = val
                        .pointer("/result/outcome/outcome")
                        .and_then(Value::as_str)
                        .unwrap_or("cancelled");
                    let outcome_label = if outcome_kind == "selected" {
                        let opt = val
                            .pointer("/result/outcome/optionId")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        format!("selected:{opt}")
                    } else {
                        "cancelled".to_string()
                    };
                    g.blocked_while_detached = false;
                    let sid = g.acp_session_id.clone();
                    let cur_pid = g.inflight_prompt_id;
                    let seq = g.next_turn_seq();
                    let line = encode_dsh_permission_resolved(
                        seq,
                        now_utc_ms(),
                        &sid,
                        cur_pid,
                        &perm.tool_call_id,
                        &outcome_label,
                    );
                    g.push_turn_event_bytes(&line);
                }
            }
        }
    }
}

fn dsh_stdout_pump(state: Arc<BridgeState>, child_stdout: ChildStdout) {
    let mut br = BufReader::new(child_stdout);
    let mut line = Vec::new();
    loop {
        line.clear();
        match read_bounded_line(&mut br, &mut line, MAX_BRIDGE_FRAME_BYTES) {
            Ok(0) | Err(_) => {
                let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !g.dsh_exited {
                    let sid = g.acp_session_id.clone();
                    let pid = g.inflight_prompt_id;
                    let seq = g.next_turn_seq();
                    let ev = encode_dsh_transport_closed(
                        seq,
                        now_utc_ms(),
                        &sid,
                        pid,
                        "EOF on dsh stdout",
                    );
                    g.push_turn_event_bytes(&ev);
                    g.dsh_exited = true;
                    g.inflight_prompt_id = None;
                    g.pending_permission = None;
                    g.active_daemon = None;
                }
                state.cv.notify_all();
                return;
            }
            Ok(_) => {
                let trimmed = trim_ascii_whitespace(&line);
                if trimmed.is_empty() {
                    continue;
                }
                let parsed = serde_json::from_slice::<Value>(trimmed).ok();
                let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref val) = parsed {
                    observe_dsh_inbound_frame(&mut g, val);
                }
                if let Some(ref mut conn) = g.active_daemon {
                    if conn.writer.write_all(trimmed).is_err()
                        || conn.writer.write_all(b"\n").is_err()
                        || conn.writer.flush().is_err()
                    {
                        g.active_daemon = None;
                        g.detached = true;
                    }
                }
            }
        }
    }
}

fn observe_dsh_inbound_frame(g: &mut BridgeInner, val: &Value) {
    let method = val.get("method").and_then(Value::as_str);
    let id = val.get("id").cloned();

    match (method, id) {
        (Some("session/request_permission"), Some(req_id)) => {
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
            let cur_pid = g.inflight_prompt_id;
            let sid = g.acp_session_id.clone();
            let obs_now = now_utc_ms();
            g.pending_permission = Some(AcpPendingPermission {
                request_id: req_id,
                tool_call_id: tool_call_id.clone(),
                tool_title,
                prompt_id: cur_pid,
                options: structured_options,
                observed_at_ms: obs_now,
            });
            g.inflight_saw_progress = true;
            if g.detached {
                g.blocked_while_detached = true;
            }
            let seq = g.next_turn_seq();
            let line = encode_dsh_permission_requested(seq, obs_now, &sid, cur_pid, &tool_call_id);
            g.push_turn_event_bytes(&line);
        }
        (Some("session/update"), None) => {
            let Some(update) = val.pointer("/params/update") else {
                return;
            };
            if !g.acp_session_id.is_empty() {
                if let Some(sid) = val.pointer("/params/sessionId").and_then(Value::as_str) {
                    if sid != g.acp_session_id {
                        return;
                    }
                }
            }
            let kind = update
                .get("sessionUpdate")
                .and_then(Value::as_str)
                .unwrap_or("");
            let is_progress = match kind {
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
                "subagent_spawned" | "subagent_finished" | "task_backgrounded"
                | "task_completed" => true,
                _ => false,
            };
            let sid = g.acp_session_id.clone();
            let cur_pid = g.inflight_prompt_id;
            let seq = g.next_turn_seq();
            let line = encode_dsh_session_update(seq, now_utc_ms(), &sid, cur_pid, update);
            g.push_turn_event_bytes(&line);
            if is_progress && g.inflight_prompt_id.is_some() {
                g.inflight_saw_progress = true;
            }
        }
        (None, Some(resp_id)) => {
            let Some(num_id) = resp_id.as_u64() else {
                return;
            };
            if num_id > g.max_rpc_id_seen {
                g.max_rpc_id_seen = num_id;
            }
            if g.inflight_prompt_id == Some(num_id) {
                g.inflight_prompt_id = None;
                g.pending_permission = None;
                g.inflight_saw_progress = false;
                let sid = g.acp_session_id.clone();
                let seq = g.next_turn_seq();
                let line = if let Some(err) = val.get("error") {
                    let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32603);
                    let message = err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("ACP error")
                        .to_string();
                    g.last_error = Some(message.clone());
                    encode_dsh_prompt_completed(
                        seq,
                        now_utc_ms(),
                        &sid,
                        num_id,
                        None,
                        Some(code),
                        Some(&message),
                    )
                } else {
                    let sr = val
                        .pointer("/result/stopReason")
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
                };
                g.push_turn_event_bytes(&line);
                if g.detached {
                    g.completed_while_detached = true;
                    g.blocked_while_detached = false;
                }
            } else if let Some(sid) = val
                .pointer("/result/sessionId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                g.acp_session_id = sid.to_string();
            }
        }
        _ => {}
    }
}

fn handle_reattach_socket_connection(
    state: Arc<BridgeState>,
    stream: LocalIpcStream,
    expected_uid: u32,
) {
    if verify_peer_credentials(&stream, expected_uid).is_err() {
        return;
    }
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(BRIDGE_CONTROL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(BRIDGE_CONTROL_TIMEOUT));
    let Ok(write_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut writer = BufWriter::new(write_stream);

    let mut req_line = String::new();
    if reader.read_line(&mut req_line).is_err() {
        return;
    }
    let Ok(req) = serde_json::from_str::<Value>(req_line.trim()) else {
        return;
    };
    let op = req.get("op").and_then(Value::as_str).unwrap_or("");
    match op {
        "probe" => {
            let probe = {
                let g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.probe_response()
            };
            let _ = serde_json::to_writer(&mut writer, &probe);
            let _ = writer.write_all(b"\n");
            let _ = writer.flush();
        }
        "shutdown" => {
            {
                let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                g.shutdown_requested = true;
                g.active_daemon = None;
            }
            state.close_dsh_stdin();
            state.cv.notify_all();
            let _ = writeln!(writer, "{{\"ok\":true}}");
            let _ = writer.flush();
        }
        "reattach" => {
            let new_gen = req
                .get("daemon_generation")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let expected_sid = req
                .get("expected_acp_session_id")
                .and_then(Value::as_str)
                .unwrap_or("");

            let mut g = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.dsh_exited || g.shutdown_requested {
                let _ = writeln!(writer, "{{\"ok\":false,\"error\":\"bridge_closed\"}}");
                let _ = writer.flush();
                return;
            }
            if new_gen <= g.daemon_generation {
                let _ = writeln!(
                    writer,
                    "{{\"ok\":false,\"error\":\"generation_fenced_out\"}}"
                );
                let _ = writer.flush();
                return;
            }
            if g.acp_session_id.is_empty() || g.acp_session_id != expected_sid {
                let _ = writeln!(
                    writer,
                    "{{\"ok\":false,\"error\":\"acp_session_mismatch\"}}"
                );
                let _ = writer.flush();
                return;
            }

            let snap = g.reattach_snapshot();
            if serde_json::to_writer(&mut writer, &snap).is_err()
                || writer.write_all(b"\n").is_err()
                || writer.flush().is_err()
            {
                return;
            }

            // Switch stream to blocking long-lived mode and atomically swap active daemon writer.
            let _ = reader.get_ref().set_read_timeout(None);
            let _ = writer
                .get_ref()
                .set_write_timeout(Some(Duration::from_secs(5)));
            if let Some(old) = g.active_daemon.take() {
                let _ = old.writer.get_ref().shutdown(std::net::Shutdown::Both);
            }
            g.daemon_generation = new_gen;
            g.detached = false;
            g.completed_while_detached = false;
            g.blocked_while_detached = false;
            g.active_daemon = Some(ActiveDaemonConn { writer });
            drop(g);

            let pump_state = Arc::clone(&state);
            let _ = thread::Builder::new()
                .name("dsh-bridge-in".into())
                .spawn(move || daemon_to_dsh_pump(pump_state, reader, new_gen));
        }
        _ => {
            let _ = writeln!(writer, "{{\"ok\":false,\"error\":\"unknown_op\"}}");
            let _ = writer.flush();
        }
    }
}

// ---------------------------------------------------------------------------
// Daemon-side client helpers for probing, reattaching, and shutting down bridges
// ---------------------------------------------------------------------------

/// Verify a detached bridge socket is a regular same-UID `0600` non-symlink Unix socket (or
/// owner-only Named Pipe endpoint on Windows).
pub fn verify_bridge_socket_safe(path: &Path, expected_uid: u32) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_socket()
            || meta.uid() != expected_uid
        {
            return false;
        }
        let mode = meta.permissions().mode() & 0o777;
        (mode & 0o077) == 0
    }
    #[cfg(windows)]
    {
        let _ = expected_uid;
        let Some(parent) = path.parent() else {
            return false;
        };
        if parent.as_os_str().is_empty() {
            return false;
        }
        patmat::sys_windows::verify_owner_only_path(parent, "reattach").is_ok()
            && patmat::sys_windows::verify_owner_only_path(path, "reattach").is_ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, expected_uid);
        false
    }
}

/// Send a strictly read-only `{"op":"probe"}` to a detached `dsh-bridge` socket.
pub fn probe_detached_bridge(
    reattach_socket: &Path,
    expected_uid: u32,
) -> Result<BridgeProbeResponse, PatmatError> {
    if !verify_bridge_socket_safe(reattach_socket, expected_uid) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "detached bridge socket {} failed ownership/mode check",
                reattach_socket.display()
            ),
        )
        .with_stage("reattach"));
    }
    let stream = LocalIpcStream::connect(reattach_socket).map_err(|e| {
        PatmatError::new(
            ErrorCode::IpcError,
            format!("failed to connect to detached bridge socket: {e}"),
        )
        .with_stage("reattach")
    })?;
    verify_peer_credentials(&stream, expected_uid)?;
    let _ = stream.set_read_timeout(Some(BRIDGE_CONTROL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(BRIDGE_CONTROL_TIMEOUT));
    let mut writer = BufWriter::new(stream.try_clone().map_err(|e| {
        PatmatError::new(ErrorCode::IpcError, format!("bridge clone failed: {e}"))
            .with_stage("reattach")
    })?);
    let mut reader = BufReader::new(stream);
    writeln!(writer, "{{\"op\":\"probe\"}}")
        .and_then(|_| writer.flush())
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!("bridge probe write failed: {e}"),
            )
            .with_stage("reattach")
        })?;
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| {
        PatmatError::new(
            ErrorCode::IpcError,
            format!("bridge probe read failed: {e}"),
        )
        .with_stage("reattach")
    })?;
    serde_json::from_str::<BridgeProbeResponse>(line.trim()).map_err(|e| {
        PatmatError::new(
            ErrorCode::IpcError,
            format!("bridge probe malformed JSON: {e}"),
        )
        .with_stage("reattach")
    })
}

/// Live I/O streams and reattach state returned by [`reattach_detached_bridge`].
pub type ReattachedBridgeIo = (
    Box<dyn Read + Send>,
    Box<dyn Write + Send>,
    LocalIpcStream,
    BridgeReattachResponse,
);

/// Perform authenticated generation-fenced `{"op":"reattach"}` to a surviving `dsh-bridge`,
/// returning the live reader (preserving any buffered frames!), writer, and full state seed.
pub fn reattach_detached_bridge(
    reattach_socket: &Path,
    expected_uid: u32,
    daemon_generation: u64,
    expected_acp_session_id: &str,
) -> Result<ReattachedBridgeIo, PatmatError> {
    if !verify_bridge_socket_safe(reattach_socket, expected_uid) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "detached bridge socket {} failed ownership/mode check",
                reattach_socket.display()
            ),
        )
        .with_stage("reattach"));
    }
    let stream = LocalIpcStream::connect(reattach_socket).map_err(|e| {
        PatmatError::new(
            ErrorCode::IpcError,
            format!("failed to connect to detached bridge socket: {e}"),
        )
        .with_stage("reattach")
    })?;
    verify_peer_credentials(&stream, expected_uid)?;
    let _ = stream.set_read_timeout(Some(BRIDGE_CONTROL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(BRIDGE_CONTROL_TIMEOUT));
    let write_stream = stream.try_clone().map_err(|e| {
        PatmatError::new(ErrorCode::IpcError, format!("bridge clone failed: {e}"))
            .with_stage("reattach")
    })?;
    let mut reader = BufReader::new(stream);
    let mut writer = BufWriter::new(write_stream);

    let req = json!({
        "op": "reattach",
        "daemon_generation": daemon_generation,
        "expected_acp_session_id": expected_acp_session_id,
    });
    writeln!(writer, "{req}")
        .and_then(|_| writer.flush())
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::IpcError,
                format!("bridge reattach write failed: {e}"),
            )
            .with_stage("reattach")
        })?;

    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| {
        PatmatError::new(
            ErrorCode::IpcError,
            format!("bridge reattach read failed: {e}"),
        )
        .with_stage("reattach")
    })?;
    let wire: WireReattachSnapshot = serde_json::from_str(line.trim()).map_err(|e| {
        PatmatError::new(
            ErrorCode::IpcError,
            format!("bridge reattach malformed snapshot: {e}"),
        )
        .with_stage("reattach")
    })?;
    if !wire.ok {
        let code = wire.error.as_deref().unwrap_or("reattach_rejected");
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!("detached bridge rejected reattach: {code}"),
        )
        .with_stage("reattach"));
    }

    let _ = reader.get_ref().set_read_timeout(None);
    let raw_writer = writer.into_inner().map_err(|e| {
        PatmatError::new(
            ErrorCode::IpcError,
            format!("bridge writer unwrap failed: {e}"),
        )
        .with_stage("reattach")
    })?;
    let _ = raw_writer.set_write_timeout(Some(Duration::from_secs(5)));

    let state = match wire.state_kind.as_str() {
        "blocked" => {
            if let Some(ref p) = wire.pending_permission {
                AcpSessionState::BlockedApproval {
                    request_id: p.request_id.clone(),
                    tool_call_id: p.tool_call_id.clone(),
                    options: p.options.iter().map(|o| o.option_id.clone()).collect(),
                }
            } else {
                AcpSessionState::Working
            }
        }
        "working" => AcpSessionState::Working,
        "closed" => AcpSessionState::Closed {
            reason: wire
                .closed_reason
                .unwrap_or_else(|| "dsh process exited".into()),
        },
        _ => AcpSessionState::Idle,
    };

    let resp = BridgeReattachResponse {
        seed: AcpReattachSeed {
            session_id: wire.acp_session_id,
            next_rpc_id: wire.next_rpc_id,
            state,
            inflight_prompt_id: wire.inflight_prompt_id,
            inflight_saw_progress: wire.inflight_saw_progress,
            pending_permission: wire.pending_permission,
            turn_event_seq: wire.turn_event_seq,
            turn_events_ndjson: wire.turn_events_ndjson.into_bytes(),
            turn_events_truncated: wire.turn_events_truncated,
            prompt_count: wire.prompt_count,
            last_prompt_id: wire.last_prompt_id,
            last_stop_reason: wire.last_stop_reason,
            last_error: wire.last_error,
            assistant_text: wire.assistant_text,
            tool_calls: wire.tool_calls,
            delivered_prompt_records: wire.delivered_prompt_records,
        },
        full_name: wire.full_name,
        short_label: wire.short_label,
        role: wire.role,
        doing: wire.doing,
        hc_env: wire.hc_env,
        core_id: wire.core_id,
        dsh_home: wire.dsh_home,
        executable: wire.executable,
        cwd: wire.cwd,
        active_turn: wire.active_turn,
        active_request_id: wire.active_request_id,
    };

    let shutdown_clone = raw_writer.try_clone().map_err(|e| {
        PatmatError::new(
            ErrorCode::IpcError,
            format!("bridge shutdown clone failed: {e}"),
        )
        .with_stage("reattach")
    })?;
    Ok((Box::new(reader), Box::new(raw_writer), shutdown_clone, resp))
}

/// Request an explicit clean shutdown of a detached `dsh-bridge` over its reattach socket.
pub fn shutdown_detached_bridge(
    reattach_socket: &Path,
    expected_uid: u32,
) -> Result<(), PatmatError> {
    if !verify_bridge_socket_safe(reattach_socket, expected_uid) {
        return Ok(());
    }
    let Ok(stream) = LocalIpcStream::connect(reattach_socket) else {
        return Ok(());
    };
    if verify_peer_credentials(&stream, expected_uid).is_err() {
        return Ok(());
    }
    let _ = stream.set_read_timeout(Some(BRIDGE_CONTROL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(BRIDGE_CONTROL_TIMEOUT));
    let mut writer = BufWriter::new(stream);
    let _ = writeln!(writer, "{{\"op\":\"shutdown\"}}");
    let _ = writer.flush();
    Ok(())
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
            .map_err(|e| format!("bridge read error: {e}"))?;
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err(format!("bridge frame exceeded {max_bytes} bytes"));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        if total + buf.len() > max_bytes {
            return Err(format!("bridge frame exceeded {max_bytes} bytes"));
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

fn kill_and_reap_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};

    use patmat_core::dsh_transcript::{DshMatchOutcome, match_dsh_acp_turn_from_bytes};
    use patmat_core::results::AutoResultKind;
    use tempfile::TempDir;

    use crate::daemon::dsh::acp::{AcpClient, AcpPermissionOutcome, AcpPromptDelivery};

    /// Spawn a tiny inline Node mock ACP peer (zero external deps, zero MCP needed) to unit-test
    /// detached `dsh-bridge` survival across Daemon disconnect + generation-fenced reattach for
    /// BOTH `CompletedWhileDetached` AND `BlockedWhileDetached`.
    fn spawn_inline_mock_dsh(gate1: &Path, gate2: &Path) -> Child {
        let script = format!(
            r#"
const fs = require('fs');
const rl = require('readline').createInterface({{ input: process.stdin }});
const send = (o) => process.stdout.write(JSON.stringify(o) + '\n');
let permResolve = null;
let sid = 'acp_bridge_unit_01';
rl.on('line', async (line) => {{
  if (!line.trim()) return;
  const m = JSON.parse(line);
  if (m.method === undefined && m.id !== undefined && permResolve) {{
    const r = permResolve; permResolve = null;
    r(m.result?.outcome?.optionId || m.result?.outcome?.outcome || 'cancelled');
    return;
  }}
  if (m.method === 'initialize') {{
    send({{ jsonrpc: '2.0', id: m.id, result: {{ protocolVersion: 1, agentInfo: {{ name: 'mock', version: '1' }} }} }});
  }} else if (m.method === 'session/new') {{
    send({{ jsonrpc: '2.0', id: m.id, result: {{ sessionId: sid, configOptions: [] }} }});
  }} else if (m.method === 'session/prompt') {{
    const txt = (m.params?.prompt || []).map(p => p.text || '').join('\n');
    send({{ jsonrpc: '2.0', method: 'session/update', params: {{ sessionId: sid, update: {{ sessionUpdate: 'agent_thought_chunk', content: {{ type: 'text', text: 'working' }} }} }} }});
    if (txt.includes('COMPLETE_WHILE_DETACHED')) {{
      while (!fs.existsSync({g1})) await new Promise(r => setTimeout(r, 20));
      send({{ jsonrpc: '2.0', method: 'session/update', params: {{ sessionId: sid, update: {{ sessionUpdate: 'agent_message_chunk', content: {{ type: 'text', text: 'SURVIVED_DETACH_ANSWER' }} }} }} }});
      send({{ jsonrpc: '2.0', id: m.id, result: {{ stopReason: 'end_turn' }} }});
    }} else if (txt.includes('BLOCK_WHILE_DETACHED')) {{
      while (!fs.existsSync({g2})) await new Promise(r => setTimeout(r, 20));
      const p = new Promise(r => {{ permResolve = r; }});
      send({{
        jsonrpc: '2.0', id: 'perm-detached-1', method: 'session/request_permission',
        params: {{
          sessionId: sid,
          toolCall: {{ toolCallId: 'tc-perm-1', title: 'Run release check' }},
          options: [
            {{ optionId: 'allow-once', name: 'Allow once', kind: 'allow_once' }},
            {{ optionId: 'reject-once', name: 'Reject', kind: 'reject_once' }}
          ]
        }}
      }});
      const outcome = await p;
      send({{ jsonrpc: '2.0', method: 'session/update', params: {{ sessionId: sid, update: {{ sessionUpdate: 'agent_message_chunk', content: {{ type: 'text', text: 'UNBLOCKED:' + outcome }} }} }} }});
      send({{ jsonrpc: '2.0', id: m.id, result: {{ stopReason: outcome === 'cancelled' ? 'cancelled' : 'end_turn' }} }});
    }}
  }} else if (m.method === 'session/close') {{
    send({{ jsonrpc: '2.0', id: m.id, result: {{}} }});
  }}
}});
"#,
            g1 = serde_json::to_string(&gate1.to_string_lossy()).unwrap(),
            g2 = serde_json::to_string(&gate2.to_string_lossy()).unwrap(),
        );
        Command::new("node")
            .args(["-e", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn node inline mock")
    }

    #[test]
    fn detached_bridge_survives_daemon_disconnect_for_completed_and_blocked_turns_and_fences_stale_gen()
     {
        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("db-unit.sock");
        let gate1 = dir.path().join("gate1.go");
        let gate2 = dir.path().join("gate2.go");

        let mut child = spawn_inline_mock_dsh(&gate1, &gate2);
        let dsh_pid = child.id();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();

        let (daemon1_sock, bridge_init_sock) = UnixStream::pair().unwrap();
        let bridge_sock_path = sock_path.clone();
        let bridge_thread = thread::spawn(move || {
            let r = BufReader::new(bridge_init_sock.try_clone().unwrap());
            run_detached_bridge_loop(
                &bridge_sock_path,
                r,
                bridge_init_sock,
                child,
                stdin,
                stdout,
                BridgeInitialMetadata {
                    daemon_generation: 1,
                    full_name: "dsh-main".into(),
                    ..Default::default()
                },
            )
        });

        let uid = crate::paths::effective_uid();
        // Wait for reattach socket to bind.
        let deadline = Instant::now() + Duration::from_secs(3);
        while !sock_path.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }
        assert!(sock_path.exists(), "reattach socket must bind");

        // Daemon generation 1 initializes session and starts Turn 1 (COMPLETE_WHILE_DETACHED).
        let shutdown1 = daemon1_sock.try_clone().unwrap();
        let acp1 = AcpClient::start(
            Box::new(daemon1_sock.try_clone().unwrap()),
            Box::new(daemon1_sock),
        )
        .with_shutdown_hook(move || {
            let _ = shutdown1.shutdown(std::net::Shutdown::Both);
        });
        acp1.initialize(Duration::from_secs(3)).unwrap();
        let new_sess = acp1
            .new_session("/tmp", vec![], Duration::from_secs(3))
            .unwrap();
        assert_eq!(new_sess.session_id, "acp_bridge_unit_01");

        let baseline1 = acp1.current_turn_events_offset();
        let _ = acp1.send_bridge_control(&json!({
            "__patmat_bridge_ctl": "set_turn_context",
            "active_turn": 1,
            "active_request_id": "ask_detach_1",
        }));
        let del1 = acp1.deliver_prompt(
            &new_sess.session_id,
            "[pat&mat send ask_detach_1] COMPLETE_WHILE_DETACHED",
            Duration::from_secs(3),
        );
        assert!(matches!(del1, AcpPromptDelivery::Delivered { .. }));

        // Daemon 1 stops & detaches WITHOUT closing `dsh`!
        acp1.detach_without_closing();
        thread::sleep(Duration::from_millis(50));

        // While Daemon 1 is stopped, Turn 1 finishes!
        fs::write(&gate1, "go").unwrap();
        let mut probe1 = probe_detached_bridge(&sock_path, uid).unwrap();
        let wait_dl = Instant::now() + Duration::from_secs(3);
        while probe1.task_status != DetachedTaskStatus::CompletedWhileDetached
            && Instant::now() < wait_dl
        {
            thread::sleep(Duration::from_millis(25));
            probe1 = probe_detached_bridge(&sock_path, uid).unwrap();
        }
        assert_eq!(
            probe1.task_status,
            DetachedTaskStatus::CompletedWhileDetached
        );
        assert_eq!(probe1.acp_session_id, "acp_bridge_unit_01");
        assert_eq!(probe1.dsh_pid, dsh_pid);
        assert_eq!(probe1.active_turn, Some(1));
        assert_eq!(probe1.active_request_id.as_deref(), Some("ask_detach_1"));

        // Stale generation (<= 1) MUST be fenced out!
        assert!(reattach_detached_bridge(&sock_path, uid, 1, "acp_bridge_unit_01").is_err());
        // Wrong ACP session ID MUST be rejected!
        assert!(reattach_detached_bridge(&sock_path, uid, 2, "wrong_session_id").is_err());

        // Daemon generation 2 reattaches and recovers buffered Turn 1 completion via exact baseline!
        let (r2, w2, s2, snap2) =
            reattach_detached_bridge(&sock_path, uid, 2, "acp_bridge_unit_01").unwrap();
        let acp2 = AcpClient::start_reattached(r2, w2, snap2.seed).with_shutdown_hook(move || {
            let _ = s2.shutdown(std::net::Shutdown::Both);
        });
        let (sid2, bytes2, trunc2) = acp2.export_turn_events();
        assert!(!trunc2);
        match match_dsh_acp_turn_from_bytes(
            &bytes2,
            Some(&sid2),
            "[pat&mat send ask_detach_1]",
            baseline1,
        ) {
            DshMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("SURVIVED_DETACH_ANSWER"));
            }
            other => panic!("expected CompletedWhileDetached match, got {other:?}"),
        }

        // Now start Turn 2 (BLOCK_WHILE_DETACHED) on Daemon 2, then detach Daemon 2!
        let baseline2 = acp2.current_turn_events_offset();
        let _ = acp2.send_bridge_control(&json!({
            "__patmat_bridge_ctl": "set_turn_context",
            "active_turn": 2,
            "active_request_id": "ask_detach_2",
        }));
        let del2 = acp2.deliver_prompt(
            &new_sess.session_id,
            "[pat&mat send ask_detach_2] BLOCK_WHILE_DETACHED",
            Duration::from_secs(3),
        );
        assert!(matches!(del2, AcpPromptDelivery::Delivered { .. }));
        acp2.detach_without_closing();
        thread::sleep(Duration::from_millis(50));

        // While Daemon 2 is stopped, `dsh` blocks on `session/request_permission` (NEVER auto-approved!).
        fs::write(&gate2, "go").unwrap();
        let mut probe2 = probe_detached_bridge(&sock_path, uid).unwrap();
        let wait_dl2 = Instant::now() + Duration::from_secs(3);
        while probe2.task_status != DetachedTaskStatus::BlockedWhileDetached
            && Instant::now() < wait_dl2
        {
            thread::sleep(Duration::from_millis(25));
            probe2 = probe_detached_bridge(&sock_path, uid).unwrap();
        }
        assert_eq!(probe2.task_status, DetachedTaskStatus::BlockedWhileDetached);
        assert_eq!(probe2.dsh_pid, dsh_pid);

        // Daemon generation 3 reattaches, sees live pending approval, and sends authorized `allow-once`!
        let (r3, w3, s3, snap3) =
            reattach_detached_bridge(&sock_path, uid, 3, "acp_bridge_unit_01").unwrap();
        let acp3 = AcpClient::start_reattached(r3, w3, snap3.seed).with_shutdown_hook(move || {
            let _ = s3.shutdown(std::net::Shutdown::Both);
        });
        let perm = acp3
            .pending_permission()
            .expect("reattached client must expose pending permission");
        assert_eq!(perm.tool_call_id, "tc-perm-1");
        assert_eq!(perm.options.len(), 2);

        acp3.respond_permission(
            &perm.request_id,
            AcpPermissionOutcome::Selected {
                option_id: "allow-once".into(),
            },
        )
        .unwrap();
        assert_eq!(
            acp3.wait_until_idle_or_closed(Duration::from_secs(3)),
            AcpSessionState::Idle
        );

        let (sid3, bytes3, trunc3) = acp3.export_turn_events();
        assert!(!trunc3);
        match match_dsh_acp_turn_from_bytes(
            &bytes3,
            Some(&sid3),
            "[pat&mat send ask_detach_2]",
            baseline2,
        ) {
            DshMatchOutcome::Matched { kind, body, .. } => {
                assert_eq!(kind, AutoResultKind::FinalAnswer);
                assert_eq!(body.as_deref(), Some("UNBLOCKED:allow-once"));
            }
            other => panic!("expected unblocked Turn 2 match, got {other:?}"),
        }

        // Clean explicit shutdown tears down bridge & `dsh` and unlinks reattach socket.
        let _ = acp3.send_bridge_control(&json!({ "__patmat_bridge_ctl": "shutdown" }));
        let _ = bridge_thread.join();
        assert!(!sock_path.exists());
    }
}
