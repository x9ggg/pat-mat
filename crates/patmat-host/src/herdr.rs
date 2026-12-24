//! `herdr` CLI host adapter (rulings Q3, Q4, Q11, Q12, Q13).

use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use patmat_core::DOING_TTL_MS;
use patmat_core::address::validate_full_name;
use patmat_core::answer::validate_dialog_keys;
use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::evidence::{HerdrDeliveryObservation, SteerStatus, classify_herdr_delivery};
use patmat_core::host::{
    classify_host_error, cli_supports_working_steer, normalize_host_agent_status,
    spawn_exited_immediately_error,
};
use patmat_core::identity::{
    CallerClaims, HostKind, Incarnation, is_shell_name, recognize_agent_name,
};
use patmat_core::projection::{HERDR_PROGRESS_TOKEN_KEYS, validate_projection_label};
use patmat_core::readiness::{
    CodexUpdateSkipPlan, PaneBusyDecision, StartupObservation, evaluate_startup_readiness,
    plan_codex_update_skip, verify_herdr_pane_busy_can_retry,
};
use patmat_core::screen::ScreenPromptKind;
use patmat_core::spawn::{build_spawn_cli_args, candidate_spawn_names};
use patmat_core::transport::HostRelayPolicy;
use serde_json::Value;

use crate::process::{
    DELIVERY_TIMEOUT, DISMISS_TIMEOUT, HostExecEnv, INSPECT_TIMEOUT, SPAWN_TIMEOUT,
    SubprocessLimiter, endpoint_generation, normalize_socket_path, run_host_command,
    run_host_command_checked,
};
use crate::{
    CallerEvidence, CardPatch, CloseEvidence, DeliveryEvidence, DialogKeySendOutcome, DismissSpec,
    Envelope, HostAdapter, HostAddress, HostAgent, HostInterruptOutcome, HostResult,
    HostSpawnReadiness, InterruptEvidence, ProgressProjectionPatch, ScreenReadCoverage,
    ScreenSnapshot, SpawnEvidence, SpawnSpec, SteerEvidence, VerifiedInstance, WorkspaceSession,
    controlled_host_error_summary, sanitize_host_error_code,
};

/// Read-only metadata/lifecycle event types subscribed on verified `herdr` sessions (P-A2.1).
///
/// STRICTLY excludes `pane.output_matched`, `pane.scroll_changed`, and any pane output body.
pub const HERDR_DISCOVERY_SUBSCRIPTION_TYPES: &[&str] = &[
    "pane.agent_detected",
    "pane.agent_status_changed",
    "pane.created",
    "pane.updated",
    "pane.exited",
    "pane.closed",
    "workspace.metadata_updated",
];

/// Session-wide metadata/lifecycle event subset compatible with `herdr 0.9.5`, where
/// `Subscription::PaneAgentStatusChanged` requires a per-pane `pane_id`.
pub const HERDR_SESSION_WIDE_SUBSCRIPTION_TYPES: &[&str] = &[
    "pane.agent_detected",
    "pane.created",
    "pane.updated",
    "pane.exited",
    "pane.closed",
    "workspace.metadata_updated",
];

/// Build one NDJSON `events.subscribe` request line for the `herdr` socket API.
pub fn build_herdr_events_subscribe_request(
    request_id: &str,
    subscription_types: &[&str],
) -> String {
    let subs: Vec<Value> = subscription_types
        .iter()
        .map(|ty| serde_json::json!({ "type": ty }))
        .collect();
    let mut line = serde_json::json!({
        "id": request_id,
        "method": "events.subscribe",
        "params": {
            "subscriptions": subs,
        },
    })
    .to_string();
    line.push('\n');
    line
}

/// Classification of the initial NDJSON response line returned by `herdr` `events.subscribe`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HerdrSubscribeAck {
    /// Server confirmed subscription started (e.g. `{"id":"...","result":{"type":"subscription_started"}}`).
    Started,
    /// Server immediately streamed an event envelope without a separate ack line.
    Event,
    /// Server rejected the request shape with `invalid_request` (e.g. `herdr 0.9.5` requiring
    /// `pane_id` for `pane.agent_status_changed`), eligible for the 6-type session-wide fallback.
    ErrorInvalidRequest,
    /// Server rejected or returned an unrecognized response.
    ErrorOther,
}

pub fn classify_herdr_subscribe_ack(line: &[u8]) -> HerdrSubscribeAck {
    let Ok(val) = serde_json::from_slice::<Value>(line) else {
        return HerdrSubscribeAck::ErrorOther;
    };
    let Some(obj) = val.as_object() else {
        return HerdrSubscribeAck::ErrorOther;
    };
    if let Some(err) = obj.get("error").filter(|v| !v.is_null()) {
        let code = err.get("code").and_then(Value::as_str).unwrap_or("");
        if code == "invalid_request" {
            return HerdrSubscribeAck::ErrorInvalidRequest;
        }
        return HerdrSubscribeAck::ErrorOther;
    }
    if obj.get("result").is_some() {
        return HerdrSubscribeAck::Started;
    }
    if obj.get("event").and_then(Value::as_str).is_some() {
        return HerdrSubscribeAck::Event;
    }
    HerdrSubscribeAck::ErrorOther
}

/// Validate that a bounded NDJSON line from a `herdr` subscription is a structured event envelope
/// without retaining or logging any event body.
pub fn is_valid_herdr_event_line(line: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(line) else {
        return false;
    };
    val.as_object()
        .and_then(|obj| obj.get("event"))
        .and_then(Value::as_str)
        .is_some()
}

/// Result of polling an active read-only `herdr` `events.subscribe` stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HerdrEventPoll {
    /// One metadata/lifecycle event arrived (body discarded; wake discovery).
    Event,
    /// Poll timeout elapsed or malformed/oversized line safely ignored.
    Idle,
    /// Socket closed or errored; trigger one resync scan and reconnect/degrade.
    Disconnected,
}

/// Read-only `herdr` `events.subscribe` Unix socket subscription stream (P-A2.1).
///
/// Uses non-blocking bounded line reads (`<= 64 KiB`), never subscribes to pane output content,
/// never caches or logs event bodies, and degrades cleanly on non-Unix platforms or unsupported
/// servers.
pub struct HerdrEventSubscription {
    #[cfg(unix)]
    reader: crate::process::NonblockingLineReader<std::os::unix::net::UnixStream>,
    #[cfg(unix)]
    pending_initial_event: bool,
}

impl HerdrEventSubscription {
    #[cfg(unix)]
    fn try_handshake(
        endpoint: &str,
        request_id: &str,
        subscription_types: &[&str],
        handshake_timeout: Duration,
        should_stop: &impl Fn() -> bool,
    ) -> Result<Self, (HerdrSubscribeAck, PatmatError)> {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::time::Instant;

        use crate::process::{BoundedLineRead, NonblockingLineReader};

        let mut stream = UnixStream::connect(endpoint).map_err(|e| {
            (
                HerdrSubscribeAck::ErrorOther,
                PatmatError::new(
                    ErrorCode::HostUnavailable,
                    format!("failed to connect to herdr event socket: {e}"),
                )
                .with_stage("host")
                .with_host("herdr"),
            )
        })?;
        let write_timeout = handshake_timeout.min(Duration::from_secs(2));
        let _ = stream.set_write_timeout(Some(write_timeout));
        let payload = build_herdr_events_subscribe_request(request_id, subscription_types);
        stream
            .write_all(payload.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| {
                (
                    HerdrSubscribeAck::ErrorOther,
                    PatmatError::new(
                        ErrorCode::HostUnavailable,
                        format!("failed to send herdr events.subscribe request: {e}"),
                    )
                    .with_stage("host")
                    .with_host("herdr"),
                )
            })?;

        let mut reader = NonblockingLineReader::new(stream).map_err(|e| {
            (
                HerdrSubscribeAck::ErrorOther,
                PatmatError::new(
                    ErrorCode::HostUnavailable,
                    format!("failed to configure nonblocking herdr event stream: {e}"),
                )
                .with_stage("host")
                .with_host("herdr"),
            )
        })?;

        let deadline = Instant::now() + handshake_timeout;
        loop {
            if should_stop() {
                return Err((
                    HerdrSubscribeAck::ErrorOther,
                    PatmatError::new(
                        ErrorCode::DaemonStopping,
                        "herdr event subscription handshake interrupted by shutdown",
                    )
                    .with_stage("host")
                    .with_host("herdr"),
                ));
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err((
                    HerdrSubscribeAck::ErrorOther,
                    PatmatError::new(
                        ErrorCode::HostUnavailable,
                        "herdr events.subscribe handshake timed out",
                    )
                    .with_stage("host")
                    .with_host("herdr"),
                ));
            }
            let slice = rem.min(Duration::from_millis(50));
            match reader.read_line_interruptible(slice, should_stop) {
                Ok(BoundedLineRead::Timeout) => continue,
                Ok(BoundedLineRead::Line(bytes)) => match classify_herdr_subscribe_ack(&bytes) {
                    HerdrSubscribeAck::Started => {
                        return Ok(Self {
                            reader,
                            pending_initial_event: false,
                        });
                    }
                    HerdrSubscribeAck::Event => {
                        return Ok(Self {
                            reader,
                            pending_initial_event: true,
                        });
                    }
                    ack @ (HerdrSubscribeAck::ErrorInvalidRequest
                    | HerdrSubscribeAck::ErrorOther) => {
                        return Err((
                            ack,
                            PatmatError::new(
                                ErrorCode::HostUnsupported,
                                "herdr server rejected events.subscribe request",
                            )
                            .with_stage("host")
                            .with_host("herdr"),
                        ));
                    }
                },
                Ok(BoundedLineRead::OversizedDiscarded) | Ok(BoundedLineRead::Eof) | Err(_) => {
                    return Err((
                        HerdrSubscribeAck::ErrorOther,
                        PatmatError::new(
                            ErrorCode::HostUnsupported,
                            "herdr events.subscribe stream closed during handshake",
                        )
                        .with_stage("host")
                        .with_host("herdr"),
                    ));
                }
            }
        }
    }

    #[cfg(unix)]
    pub fn connect(
        endpoint: &str,
        handshake_timeout: Duration,
        should_stop: impl Fn() -> bool,
    ) -> HostResult<Self> {
        if endpoint.is_empty() || endpoint == "default" {
            return Err(PatmatError::new(
                ErrorCode::HostUnavailable,
                "herdr event subscription requires a verified session socket path",
            )
            .with_stage("host")
            .with_host("herdr"));
        }
        match Self::try_handshake(
            endpoint,
            "patmat-discovery-1",
            HERDR_DISCOVERY_SUBSCRIPTION_TYPES,
            handshake_timeout,
            &should_stop,
        ) {
            Ok(sub) => Ok(sub),
            Err((HerdrSubscribeAck::ErrorInvalidRequest, _)) if !should_stop() => {
                // `herdr 0.9.5` requires `pane_id` for `pane.agent_status_changed`; fall back
                // cleanly to the 6 session-wide metadata/lifecycle event types.
                Self::try_handshake(
                    endpoint,
                    "patmat-discovery-2",
                    HERDR_SESSION_WIDE_SUBSCRIPTION_TYPES,
                    handshake_timeout,
                    &should_stop,
                )
                .map_err(|(_, err)| err)
            }
            Err((_, err)) => Err(err),
        }
    }

    #[cfg(not(unix))]
    pub fn connect(
        _endpoint: &str,
        _handshake_timeout: Duration,
        _should_stop: impl Fn() -> bool,
    ) -> HostResult<Self> {
        Err(PatmatError::new(
            ErrorCode::HostUnsupported,
            "herdr event subscriptions are only supported over Unix domain sockets",
        )
        .with_stage("host")
        .with_host("herdr"))
    }

    #[cfg(unix)]
    pub fn poll_next(
        &mut self,
        poll_timeout: Duration,
        should_stop: impl Fn() -> bool,
    ) -> HerdrEventPoll {
        use crate::process::BoundedLineRead;

        if self.pending_initial_event {
            self.pending_initial_event = false;
            return HerdrEventPoll::Event;
        }
        match self
            .reader
            .read_line_interruptible(poll_timeout, should_stop)
        {
            Ok(BoundedLineRead::Line(bytes)) => {
                if is_valid_herdr_event_line(&bytes) {
                    HerdrEventPoll::Event
                } else {
                    HerdrEventPoll::Idle
                }
            }
            Ok(BoundedLineRead::OversizedDiscarded) | Ok(BoundedLineRead::Timeout) => {
                HerdrEventPoll::Idle
            }
            Ok(BoundedLineRead::Eof) | Err(_) => HerdrEventPoll::Disconnected,
        }
    }

    #[cfg(not(unix))]
    pub fn poll_next(
        &mut self,
        _poll_timeout: Duration,
        _should_stop: impl Fn() -> bool,
    ) -> HerdrEventPoll {
        HerdrEventPoll::Disconnected
    }
}

pub struct HerdrAdapter {
    exec_env: HostExecEnv,
    limiter: Arc<SubprocessLimiter>,
    /// True in `test-support` isolated test mode, where mock `herdr` may not implement
    /// `herdr session list --json` and uses a logical default session.
    test_mode: bool,
}

/// Result of querying `herdr session list --json` distinguishing running vs explicitly stopped
/// sessions (Issue #35: separates `exited` from `unreachable` and `undiscovered`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HerdrSessionListing {
    /// Sessions currently reported with `running == true`.
    pub running: Vec<WorkspaceSession>,
    /// Sessions explicitly reported with `running == false` (confirmed stopped/exited).
    pub stopped: Vec<WorkspaceSession>,
    /// True when `herdr session list --json` succeeded with an authoritative JSON `"sessions"`
    /// listing (false only when isolated test-mode legacy mock fallback returned empty).
    pub authoritative: bool,
}

impl HerdrAdapter {
    pub fn new(exec_env: HostExecEnv, limiter: Arc<SubprocessLimiter>, test_mode: bool) -> Self {
        HerdrAdapter {
            exec_env,
            limiter,
            test_mode,
        }
    }

    /// Query `herdr session list --json` returning both running and explicitly stopped sessions.
    pub fn list_all_sessions(&self) -> HostResult<HerdrSessionListing> {
        let bin = self.bin()?;
        let out = run_host_command(
            bin,
            &["session", "list", "--json"],
            &self.exec_env,
            &[],
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        )?;
        if out.status != Some(0) {
            // In test mode, legacy mock `herdr` may not implement `session list`.
            if self.test_mode {
                return Ok(HerdrSessionListing {
                    running: Vec::new(),
                    stopped: Vec::new(),
                    authoritative: false,
                });
            }
            return Err(classify_herdr_error(&out.stderr));
        }
        let trimmed = out.stdout.trim();
        if trimmed.is_empty() {
            if self.test_mode {
                return Ok(HerdrSessionListing {
                    running: Vec::new(),
                    stopped: Vec::new(),
                    authoritative: false,
                });
            }
            return Err(PatmatError::new(
                ErrorCode::HostUnsupported,
                "herdr session list --json returned empty output",
            )
            .with_stage("host")
            .with_host("herdr"));
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            PatmatError::new(
                ErrorCode::HostUnsupported,
                format!("herdr session list --json returned unrecognized format: {e}"),
            )
            .with_stage("host")
            .with_host("herdr")
        })?;
        let Some(sessions) = val.get("sessions").and_then(Value::as_array) else {
            return Err(PatmatError::new(
                ErrorCode::HostUnsupported,
                "herdr session list --json missing \"sessions\" array",
            )
            .with_stage("host")
            .with_host("herdr"));
        };
        let mut running = Vec::new();
        let mut stopped = Vec::new();
        for s in sessions {
            let Some(name) = s.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(socket_path) = s.get("socket_path").and_then(Value::as_str) else {
                continue;
            };
            let host_gen = s
                .get("generation")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| endpoint_generation(socket_path));
            let ws = WorkspaceSession {
                host: HostKind::Herdr,
                session_name: name.to_string(),
                endpoint: socket_path.to_string(),
                host_generation: host_gen,
            };
            if s.get("running").and_then(Value::as_bool) == Some(true) {
                running.push(ws);
            } else {
                stopped.push(ws);
            }
        }
        Ok(HerdrSessionListing {
            running,
            stopped,
            authoritative: true,
        })
    }

    fn bin(&self) -> HostResult<&PathBuf> {
        self.exec_env.herdr_bin.as_ref().ok_or_else(|| {
            PatmatError::new(
                ErrorCode::HostUnavailable,
                "herdr not found. Install it from https://herdr.dev",
            )
            .with_stage("host")
            .with_host("herdr")
        })
    }

    fn call_with_timeout(
        &self,
        session: Option<&WorkspaceSession>,
        args: &[&str],
        timeout: Duration,
    ) -> Result<Value, Box<(Option<String>, PatmatError)>> {
        let bin = self.bin().map_err(|e| Box::new((None, e)))?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if let Some(s) = session {
            if !s.endpoint.is_empty() {
                extra.push(("HERDR_SOCKET_PATH", &s.endpoint));
            }
        }
        let out = run_host_command(
            bin,
            args,
            &self.exec_env,
            &extra,
            None,
            timeout,
            &self.limiter,
        )
        .map_err(|e| Box::new((None, e)))?;
        if out.status == Some(0) {
            if out.stdout.trim().is_empty() {
                return Ok(Value::Null);
            }
            return serde_json::from_str::<Value>(&out.stdout).map_err(|e| {
                Box::new((
                    None,
                    PatmatError::new(
                        ErrorCode::HostUnsupported,
                        format!("herdr returned malformed JSON: {e}"),
                    )
                    .with_stage("host")
                    .with_host("herdr"),
                ))
            });
        }
        Err(Box::new(classify_herdr_error_with_code(&out.stderr)))
    }

    fn call(&self, session: Option<&WorkspaceSession>, args: &[&str]) -> HostResult<Value> {
        self.call_with_timeout(session, args, INSPECT_TIMEOUT)
            .map_err(|e| e.1)
    }

    /// Resolve the session for an ordinary caller against daemon-discovered sessions (rulings Q12).
    fn resolve_caller_session(&self, claims: &CallerClaims) -> HostResult<WorkspaceSession> {
        let discovered = self.discover_sessions()?;
        let claimed_socket = claims.socket_path.as_deref().filter(|s| !s.is_empty());

        if let Some(sock) = claimed_socket {
            let norm_sock = normalize_path_str(sock);
            if let Some(found) = discovered
                .iter()
                .find(|s| normalize_path_str(&s.endpoint) == norm_sock)
            {
                return Ok(found.clone());
            }
            // In non-mock production with real discovered sessions, an unknown endpoint is forged
            // or stopped -> fail closed (rulings Q12).
            if !discovered.is_empty() {
                return Err(PatmatError::new(
                    ErrorCode::IdentityUnverified,
                    format!("claimed herdr socket {sock} does not match any running herdr session"),
                )
                .with_stage("identity")
                .with_host("herdr"));
            }
            if !self.test_mode {
                return Err(PatmatError::new(
                    ErrorCode::HostUnavailable,
                    format!("no running herdr session discovered for socket {sock}"),
                )
                .with_stage("host")
                .with_host("herdr"));
            }
            return Ok(WorkspaceSession {
                host: HostKind::Herdr,
                session_name: "default".into(),
                endpoint: sock.to_string(),
                host_generation: endpoint_generation(sock),
            });
        }

        // Caller did NOT supply `HERDR_SOCKET_PATH`.
        // Safe ONLY when exactly one distinct running session exists; when multiple named sessions
        // are running, pane addresses (e.g. `w1:p1`) can collide across sessions, so fail closed
        // instead of guessing `"default"` or the first session.
        let mut unique_sessions: Vec<&WorkspaceSession> = Vec::new();
        for s in &discovered {
            let norm = normalize_path_str(&s.endpoint);
            if !unique_sessions
                .iter()
                .any(|u| normalize_path_str(&u.endpoint) == norm)
            {
                unique_sessions.push(s);
            }
        }
        if unique_sessions.len() == 1 {
            return Ok(unique_sessions[0].clone());
        }
        if unique_sessions.len() > 1 {
            let names = unique_sessions
                .iter()
                .map(|s| s.session_name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let pane_hint = claims
                .pane_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("(unknown)");
            return Err(PatmatError::new(
                ErrorCode::IdentityAmbiguous,
                format!(
                    "multiple running herdr sessions ({names}) exist and HERDR_SOCKET_PATH is not set; refusing to guess which session owns pane {pane_hint}"
                ),
            )
            .with_stage("identity")
            .with_host("herdr")
            .with_next_step("Ensure HERDR_SOCKET_PATH is passed from the active herdr pane before retrying."));
        }

        if self.test_mode {
            let default_sock = self
                .exec_env
                .home
                .as_deref()
                .map(|h| format!("{h}/.config/herdr/herdr.sock"))
                .unwrap_or_else(|| "default".to_string());
            return Ok(WorkspaceSession {
                host: HostKind::Herdr,
                session_name: "default".into(),
                endpoint: default_sock.clone(),
                host_generation: endpoint_generation(&default_sock),
            });
        }

        Err(PatmatError::new(
            ErrorCode::HostUnavailable,
            "no running herdr session discovered",
        )
        .with_stage("host")
        .with_host("herdr"))
    }
}

fn parse_relay_policy_value(obj: &Value) -> HostRelayPolicy {
    let bool_pol = obj
        .get("allow_private_relay")
        .and_then(Value::as_bool)
        .map(|b| {
            if b {
                HostRelayPolicy::ExplicitlyPermitted
            } else {
                HostRelayPolicy::ExplicitlyForbidden
            }
        });
    let str_pol = obj
        .get("private_relay")
        .and_then(Value::as_str)
        .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
            "allow" | "permit" | "permitted" | "enabled" => {
                Some(HostRelayPolicy::ExplicitlyPermitted)
            }
            "deny" | "forbid" | "forbidden" | "disabled" => {
                Some(HostRelayPolicy::ExplicitlyForbidden)
            }
            _ => None,
        });
    if bool_pol == Some(HostRelayPolicy::ExplicitlyForbidden)
        || str_pol == Some(HostRelayPolicy::ExplicitlyForbidden)
    {
        return HostRelayPolicy::ExplicitlyForbidden;
    }
    bool_pol.or(str_pol).unwrap_or(HostRelayPolicy::Unspecified)
}

/// Evaluate effective herdr private file-relay policy from `herdr session list --json` output
/// and optional routing socket path (FIX-08):
/// - Top-level `ExplicitlyForbidden` always wins.
/// - When a running session is uniquely matched (by normalized `claimed_socket`, or sole running
///   session when no socket is supplied), use that session's effective policy (falling back to
///   top-level when session policy is `Unspecified`).
/// - When NOT uniquely matched (multiple running sessions without socket, unmatched user-supplied
///   socket, or duplicate socket entries), if ANY running session explicitly forbids relay, return
///   `ExplicitlyForbidden` so neither missing nor unmatched sockets can bypass a veto.
fn evaluate_herdr_session_list_relay_policy(
    val: &Value,
    claimed_socket: Option<&str>,
) -> HostRelayPolicy {
    let top_root = parse_relay_policy_value(val);
    let top_result = val
        .get("result")
        .map(parse_relay_policy_value)
        .unwrap_or(HostRelayPolicy::Unspecified);
    if top_root == HostRelayPolicy::ExplicitlyForbidden
        || top_result == HostRelayPolicy::ExplicitlyForbidden
    {
        return HostRelayPolicy::ExplicitlyForbidden;
    }
    let top = if top_root != HostRelayPolicy::Unspecified {
        top_root
    } else {
        top_result
    };

    let Some(sessions) = val
        .get("sessions")
        .or_else(|| val.get("result").and_then(|r| r.get("sessions")))
        .and_then(Value::as_array)
    else {
        return top;
    };
    let running: Vec<&Value> = sessions
        .iter()
        .filter(|s| s.get("running").and_then(Value::as_bool) == Some(true))
        .collect();
    let claimed_sock = claimed_socket
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_path_str);

    let uniquely_matched = if let Some(ref norm_sock) = claimed_sock {
        let matches: Vec<&Value> = running
            .iter()
            .copied()
            .filter(|s| {
                s.get("socket_path")
                    .and_then(Value::as_str)
                    .map(normalize_path_str)
                    .as_deref()
                    == Some(norm_sock.as_str())
            })
            .collect();
        if matches.len() == 1 {
            Some(matches[0])
        } else {
            None
        }
    } else if running.len() == 1 {
        Some(running[0])
    } else {
        None
    };

    if let Some(sess) = uniquely_matched {
        let sess_pol = parse_relay_policy_value(sess);
        return if sess_pol != HostRelayPolicy::Unspecified {
            sess_pol
        } else {
            top
        };
    }

    if running
        .iter()
        .any(|s| parse_relay_policy_value(s) == HostRelayPolicy::ExplicitlyForbidden)
    {
        return HostRelayPolicy::ExplicitlyForbidden;
    }
    top
}

impl HostAdapter for HerdrAdapter {
    fn host_kind(&self) -> HostKind {
        HostKind::Herdr
    }

    fn discover_sessions(&self) -> HostResult<Vec<WorkspaceSession>> {
        self.list_all_sessions().map(|l| l.running)
    }

    fn roster(&self, session: &WorkspaceSession, _now_ms: i64) -> HostResult<Vec<HostAgent>> {
        let val = self.call(Some(session), &["agent", "list"])?;
        let Some(arr) = val
            .get("result")
            .and_then(|r| r.get("agents"))
            .and_then(Value::as_array)
        else {
            return Err(PatmatError::new(
                ErrorCode::HostUnsupported,
                "herdr agent list did not return result.agents",
            )
            .with_stage("host")
            .with_host("herdr"));
        };
        Ok(arr
            .iter()
            .filter_map(|v| parse_herdr_agent(v, self.test_mode))
            .collect())
    }

    fn inspect(&self, target: &HostAddress, _now_ms: i64) -> HostResult<HostAgent> {
        let val = self.call(Some(&target.session), &["agent", "get", &target.pane_id])?;
        let Some(agent_val) = val.get("result").and_then(|r| r.get("agent")) else {
            return Err(PatmatError::new(
                ErrorCode::TargetNotFound,
                format!("no agent {}", target.pane_id),
            )
            .with_stage("host")
            .with_host("herdr"));
        };
        parse_herdr_agent(agent_val, self.test_mode).ok_or_else(|| {
            PatmatError::new(
                ErrorCode::HostUnsupported,
                format!(
                    "herdr agent get {} returned invalid agent record",
                    target.pane_id
                ),
            )
            .with_stage("host")
            .with_host("herdr")
        })
    }

    fn pane_live_pids(&self, target: &HostAddress) -> HostResult<Option<Vec<i32>>> {
        let val = self.call(
            Some(&target.session),
            &["pane", "process-info", "--pane", &target.pane_id],
        )?;
        let Some(info) = val.get("result").and_then(|r| r.get("process_info")) else {
            return Ok(None);
        };
        let mut pids = Vec::new();
        let mut push_pid = |cand: Option<i64>| {
            if let Some(p) = cand.filter(|&v| v > 1 && v <= i64::from(i32::MAX)) {
                let pid = p as i32;
                if !pids.contains(&pid) {
                    pids.push(pid);
                }
            }
        };
        push_pid(info.get("shell_pid").and_then(Value::as_i64));
        if let Some(arr) = info.get("foreground_processes").and_then(Value::as_array) {
            for proc_val in arr {
                push_pid(proc_val.get("pid").and_then(Value::as_i64));
            }
        }
        Ok((!pids.is_empty()).then_some(pids))
    }

    fn identify_caller(
        &self,
        claims: &CallerClaims,
        peer_pid: Option<u32>,
        now_ms: i64,
    ) -> HostResult<CallerEvidence> {
        // Compare claimed PID with kernel-reported peer PID when both are present (rulings Q12).
        if let (Some(claimed), Some(actual)) = (claims.pid, peer_pid) {
            if claimed != actual {
                return Err(PatmatError::new(
                    ErrorCode::IdentityUnverified,
                    format!("claimed caller pid {claimed} does not match peer pid {actual}"),
                )
                .with_stage("identity")
                .with_host("herdr"));
            }
        }

        let Some(claimed_pane) = claims.pane_id.as_deref().filter(|s| !s.is_empty()) else {
            return Err(PatmatError::new(
                ErrorCode::MissingPane,
                "HERDR_ENV=1 is set, but HERDR_PANE_ID is empty.",
            )
            .with_stage("identity")
            .with_host("herdr"));
        };

        let session = self.resolve_caller_session(claims)?;

        // Codex thread disambiguation on herdr (rulings Q12, board #25):
        // Never blindly trust inherited HERDR_PANE_ID when a thread_id is present; retry up to 6
        // times (500ms apart in production, 50ms in test mode) before returning identity_ambiguous.
        if let Some(thread_id) = claims.thread_id.as_deref().filter(|s| !s.is_empty()) {
            let sleep_ms = if self.test_mode { 50 } else { 500 };
            let mut last_err = None;
            for attempt in 0..6 {
                let agents = self.roster(&session, now_ms)?;
                match resolve_codex_caller_with_mode(&agents, thread_id, self.test_mode) {
                    Ok(agent) => {
                        return Ok(CallerEvidence {
                            session,
                            pane_id: Some(agent.pane_id.clone()),
                            agent: Some(agent),
                        });
                    }
                    Err(e) => {
                        let retryable = matches!(e.code, ErrorCode::IdentityAmbiguous);
                        last_err = Some(e);
                        if !retryable || attempt == 5 {
                            break;
                        }
                        thread::sleep(Duration::from_millis(sleep_ms));
                    }
                }
            }
            return Err(last_err.unwrap_or_else(|| {
                PatmatError::new(
                    ErrorCode::IdentityAmbiguous,
                    "cannot disambiguate Codex caller pane",
                )
                .with_stage("identity")
                .with_host("herdr")
            }));
        }

        // Standard herdr caller: verify pane exists on the session's live roster.
        let agents = self.roster(&session, now_ms)?;
        if let Some(found) = agents.into_iter().find(|a| a.pane_id == claimed_pane) {
            return Ok(CallerEvidence {
                session,
                pane_id: Some(found.pane_id.clone()),
                agent: Some(found),
            });
        }

        // Not on agent roster -> fail closed on non-agent/plain-shell/non-existent panes (rulings Q12 & board #25).
        let msg = match self.call(Some(&session), &["pane", "get", claimed_pane]) {
            Ok(v) if v.get("result").and_then(|r| r.get("pane")).is_some() => {
                format!("pane {claimed_pane} is not running a verified agent in this herdr session")
            }
            _ => {
                format!("claimed pane {claimed_pane} does not exist in this herdr session")
            }
        };
        Err(PatmatError::new(ErrorCode::IdentityUnverified, msg)
            .with_stage("identity")
            .with_host("herdr"))
    }

    fn private_relay_policy(&self, claims: &CallerClaims) -> HostRelayPolicy {
        let Ok(bin) = self.bin() else {
            return HostRelayPolicy::Unspecified;
        };
        let Ok(out) = run_host_command(
            bin,
            &["session", "list", "--json"],
            &self.exec_env,
            &[],
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        ) else {
            return HostRelayPolicy::Unspecified;
        };
        if out.status != Some(0) {
            return HostRelayPolicy::Unspecified;
        }
        let Ok(val) = serde_json::from_str::<Value>(out.stdout.trim()) else {
            return HostRelayPolicy::Unspecified;
        };
        evaluate_herdr_session_list_relay_policy(&val, claims.socket_path.as_deref())
    }

    fn update_card(&self, target: &VerifiedInstance, card: &CardPatch) -> HostResult<HostAgent> {
        let final_name = if let Some(explicit) = card.full_name.as_deref() {
            validate_full_name(explicit)?;
            if card.current_name.as_deref() != Some(explicit) {
                self.rename_pane(&target.session, &target.pane_id, explicit)?;
            }
            explicit.to_string()
        } else if let Some(cur) = card.current_name.as_deref().filter(|s| !s.is_empty()) {
            cur.to_string()
        } else {
            self.auto_name_pane(&target.session, &target.pane_id, &card.auto_name_candidates)?
        };

        let mut meta_args: Vec<String> = vec![
            "pane".into(),
            "report-metadata".into(),
            target.pane_id.clone(),
            "--source".into(),
            "patmat".into(),
            "--token".into(),
            format!("name={final_name}"),
        ];
        if let Some(sid) = card.codex_thread_id.as_deref().filter(|s| !s.is_empty()) {
            meta_args.push("--token".into());
            meta_args.push(format!("sid={sid}"));
        }
        if let Some(short_opt) = &card.short {
            match short_opt.as_deref().filter(|s| !s.is_empty()) {
                Some(s) => {
                    meta_args.push("--token".into());
                    meta_args.push(format!("short={s}"));
                }
                None => {
                    meta_args.push("--clear-token".into());
                    meta_args.push("short".into());
                }
            }
        }
        if let Some(role_opt) = &card.role {
            match role_opt.as_deref().filter(|s| !s.is_empty()) {
                Some(r) => {
                    meta_args.push("--token".into());
                    meta_args.push(format!("role={r}"));
                }
                None => {
                    meta_args.push("--clear-token".into());
                    meta_args.push("role".into());
                }
            }
        }
        let arg_refs: Vec<&str> = meta_args.iter().map(String::as_str).collect();
        self.call(Some(&target.session), &arg_refs)?;

        if let Some(doing_opt) = &card.doing {
            let ttl_str = DOING_TTL_MS.to_string();
            match doing_opt.as_deref().filter(|s| !s.is_empty()) {
                Some(d) => {
                    let tok = format!("doing={d}");
                    self.call(
                        Some(&target.session),
                        &[
                            "pane",
                            "report-metadata",
                            &target.pane_id,
                            "--source",
                            "patmat",
                            "--token",
                            &tok,
                            "--ttl-ms",
                            &ttl_str,
                        ],
                    )?;
                }
                None => {
                    self.call(
                        Some(&target.session),
                        &[
                            "pane",
                            "report-metadata",
                            &target.pane_id,
                            "--source",
                            "patmat",
                            "--clear-token",
                            "doing",
                        ],
                    )?;
                }
            }
        }

        self.inspect(
            &HostAddress {
                session: target.session.clone(),
                pane_id: target.pane_id.clone(),
            },
            card.now_ms,
        )
    }

    fn project_progress(
        &self,
        target: &HostAddress,
        patch: &ProgressProjectionPatch,
    ) -> HostResult<()> {
        if !patch.clear_only {
            if let Some(lbl) = patch.label.as_deref().filter(|s| !s.is_empty()) {
                validate_projection_label(lbl)?;
            }
        }

        let mut meta_args: Vec<String> = vec![
            "pane".into(),
            "report-metadata".into(),
            target.pane_id.clone(),
            "--source".into(),
            "patmat".into(),
        ];

        if patch.clear_only {
            for &key in HERDR_PROGRESS_TOKEN_KEYS {
                meta_args.push("--clear-token".into());
                meta_args.push(key.into());
            }
        } else {
            meta_args.push("--token".into());
            meta_args.push(format!("instance_id={}", patch.instance_id));
            meta_args.push("--token".into());
            meta_args.push(format!("progress_rev={}", patch.revision));
            meta_args.push("--token".into());
            meta_args.push(format!("progress_at={}", patch.updated_at));
            if patch.turn > 0 {
                meta_args.push("--token".into());
                meta_args.push(format!("turn={}", patch.turn));
            } else {
                meta_args.push("--clear-token".into());
                meta_args.push("turn".into());
            }
            if let Some(lbl) = patch.label.as_deref().filter(|s| !s.is_empty()) {
                meta_args.push("--token".into());
                meta_args.push(format!("progress={lbl}"));
            } else {
                meta_args.push("--clear-token".into());
                meta_args.push("progress".into());
            }
            if let Some(ts) = patch.turn_state.as_deref().filter(|s| !s.is_empty()) {
                meta_args.push("--token".into());
                meta_args.push(format!("turn_state={ts}"));
            } else {
                meta_args.push("--clear-token".into());
                meta_args.push("turn_state".into());
            }
            if let Some(wo) = patch.waiting_on.as_deref().filter(|s| !s.is_empty()) {
                meta_args.push("--token".into());
                meta_args.push(format!("waiting_on={wo}"));
            } else {
                meta_args.push("--clear-token".into());
                meta_args.push("waiting_on".into());
            }
            if let Some(sa) = patch.turn_started_at.filter(|&v| v > 0) {
                meta_args.push("--token".into());
                meta_args.push(format!("turn_started_at={sa}"));
            } else {
                meta_args.push("--clear-token".into());
                meta_args.push("turn_started_at".into());
            }
        }

        let arg_refs: Vec<&str> = meta_args.iter().map(String::as_str).collect();
        self.call(Some(&target.session), &arg_refs)?;
        Ok(())
    }

    fn deliver(
        &self,
        target: &VerifiedInstance,
        envelope: &Envelope,
    ) -> HostResult<DeliveryEvidence> {
        let bin = self
            .bin()
            .map_err(|e| e.with_delivery(DeliveryCertainty::Failed))?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() {
            extra.push(("HERDR_SOCKET_PATH", &target.session.endpoint));
        }

        // Baseline herdr invocation (rulings Q17): NEVER retry automatically after an attempt.
        let args = [
            "agent",
            "prompt",
            target.pane_id.as_str(),
            envelope.text.as_str(),
            "--wait",
            "--until",
            "working",
            "--until",
            "blocked",
            "--timeout",
            "30000",
        ];

        // MF-13: pre-dispatch rejections (Busy, E2BIG, cmd.spawn failure) propagate as definitive
        // pre-dispatch errors instead of `delivery_unknown`; post-spawn timeout/wait errors stay
        // `delivery_unknown`.
        let out = match run_host_command_checked(
            bin,
            &args,
            &self.exec_env,
            &extra,
            None,
            DELIVERY_TIMEOUT,
            &self.limiter,
        ) {
            Ok(o) => o,
            Err(cmd_err) if !cmd_err.dispatched => {
                return Err(cmd_err.err.with_delivery(DeliveryCertainty::Failed));
            }
            Err(cmd_err) => {
                let obs = if cmd_err.is_timeout() {
                    let (seq_after, observed_status) = self.inspect_after_inconclusive(target);
                    HerdrDeliveryObservation::StalledOrTimeout {
                        host_code: "timeout".into(),
                        seq_before: envelope.seq_before,
                        seq_after,
                        observed_status,
                        marker_on_screen: None,
                    }
                } else {
                    HerdrDeliveryObservation::TransportLost {
                        message: cmd_err.err.message.clone(),
                    }
                };
                return Ok(DeliveryEvidence {
                    classification: classify_herdr_delivery(&envelope.target_label, &obs),
                });
            }
        };

        if out.status == Some(0) {
            let obs = match serde_json::from_str::<Value>(&out.stdout) {
                Ok(parsed) if parsed.get("result").is_some_and(Value::is_object) => {
                    let observed_working = parsed
                        .get("result")
                        .and_then(|r| {
                            r.get("agent_status")
                                .or_else(|| r.get("status"))
                                .and_then(Value::as_str)
                        })
                        .is_some_and(|s| s == "working");
                    HerdrDeliveryObservation::PromptAccepted { observed_working }
                }
                Ok(_) => HerdrDeliveryObservation::TransportLost {
                    message: "herdr agent prompt exited 0 without a valid result receipt".into(),
                },
                Err(e) => HerdrDeliveryObservation::TransportLost {
                    message: format!("herdr agent prompt exited 0 with malformed JSON: {e}"),
                },
            };
            return Ok(DeliveryEvidence {
                classification: classify_herdr_delivery(&envelope.target_label, &obs),
            });
        }

        let obs = if let Ok(v) = serde_json::from_str::<Value>(out.stderr.trim()) {
            let raw_code = v
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let raw_msg = v
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or(out.stderr.trim());
            let safe_code = sanitize_host_error_code(raw_code);
            let safe_msg =
                controlled_host_error_summary(HostKind::Herdr, safe_code.as_deref(), raw_msg);
            match safe_code.as_deref() {
                Some("agent_blocked") => {
                    HerdrDeliveryObservation::ExplicitBlocked { message: safe_msg }
                }
                Some(code @ ("agent_prompt_stalled" | "timeout")) => {
                    // At most one read-only host inspection; NEVER auto-retry (rulings Q17).
                    let (seq_after, observed_status) = self.inspect_after_inconclusive(target);
                    HerdrDeliveryObservation::StalledOrTimeout {
                        host_code: code.to_string(),
                        seq_before: envelope.seq_before,
                        seq_after,
                        observed_status,
                        marker_on_screen: None,
                    }
                }
                None => HerdrDeliveryObservation::TransportLost { message: safe_msg },
                Some(other) => HerdrDeliveryObservation::ExplicitRejected {
                    host_code: Some(other.to_string()),
                    message: safe_msg,
                },
            }
        } else {
            HerdrDeliveryObservation::TransportLost {
                message: controlled_host_error_summary(HostKind::Herdr, None, out.stderr.trim()),
            }
        };

        Ok(DeliveryEvidence {
            classification: classify_herdr_delivery(&envelope.target_label, &obs),
        })
    }

    fn claim_codex_thread(
        &self,
        target: &VerifiedInstance,
        thread_id: &str,
        full_name: &str,
    ) -> HostResult<()> {
        let sid_tok = format!("sid={thread_id}");
        let name_tok = format!("name={full_name}");
        self.call(
            Some(&target.session),
            &[
                "pane",
                "report-metadata",
                &target.pane_id,
                "--source",
                "patmat",
                "--token",
                &sid_tok,
                "--token",
                &name_tok,
            ],
        )?;
        Ok(())
    }

    fn spawn(&self, parent: &VerifiedInstance, spec: &SpawnSpec) -> HostResult<SpawnEvidence> {
        self.spawn_internal(&parent.session, Some(parent), spec)
    }

    fn start_main_agent(
        &self,
        session: &WorkspaceSession,
        spec: &SpawnSpec,
    ) -> HostResult<SpawnEvidence> {
        self.spawn_internal(session, None, spec)
    }

    fn dismiss(&self, child: &VerifiedInstance, spec: &DismissSpec) -> HostResult<CloseEvidence> {
        let session = &child.session;

        // Per Q24 step 6 (MF-06 fail closed): close the original created tab ONLY when:
        // 1. Live `current_tab_id` positively equals `created_tab` (never fail open on `None`), AND
        // 2. `herdr tab get <created_tab>` confirms `tab.tab_id == created_tab`, `pane_count == 1`,
        //    and if `result.tab.panes` or `result.panes` is present it positively lists solely
        //    `child.pane_id` (real herdr 0.9.5 `tab_info` omits `panes` and proves sole membership
        //    via `current_tab_id == created_tab` + `pane_count == 1`).
        // Otherwise close only the child pane so peers/unrelated panes are never affected.
        let mut close_created_tab: Option<String> = None;
        if let Some(ref created_tab) = spec.created_tab_id {
            let tab_still_matches = spec.current_tab_id.as_deref() == Some(created_tab.as_str());
            if tab_still_matches {
                if let Ok(tab_val) = self.call_with_timeout(
                    Some(session),
                    &["tab", "get", created_tab],
                    DISMISS_TIMEOUT,
                ) {
                    let result_obj = tab_val.get("result");
                    let tab_obj = result_obj.and_then(|r| r.get("tab"));
                    let tab_id_matches = tab_obj
                        .and_then(|t| t.get("tab_id"))
                        .and_then(Value::as_str)
                        == Some(created_tab.as_str());
                    let pane_count = tab_obj
                        .and_then(|t| t.get("pane_count"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let raw_panes = tab_obj
                        .and_then(|t| t.get("panes"))
                        .filter(|v| !v.is_null())
                        .or_else(|| {
                            result_obj
                                .and_then(|r| r.get("panes"))
                                .filter(|v| !v.is_null())
                        });
                    let panes_match = match raw_panes {
                        Some(Value::Array(panes)) => {
                            panes.len() == 1
                                && panes[0]
                                    .get("pane_id")
                                    .and_then(Value::as_str)
                                    .or_else(|| panes[0].as_str())
                                    == Some(child.pane_id.as_str())
                        }
                        Some(_) => false,
                        None => true,
                    };
                    if tab_id_matches && pane_count == 1 && panes_match {
                        close_created_tab = Some(created_tab.clone());
                    }
                }
            }
        }

        if let Some(tab_id) = close_created_tab {
            self.call_with_timeout(Some(session), &["tab", "close", &tab_id], DISMISS_TIMEOUT)
                .map_err(|boxed| {
                    let e = boxed.1;
                    PatmatError::new(
                        e.code,
                        format!("Failed to close {}: {}", child.pane_id, e.message),
                    )
                    .with_stage("dismiss")
                    .with_host("herdr")
                    .with_target(&child.pane_id)
                })?;
            Ok(CloseEvidence {
                closed_tab: true,
                closed_tab_id: Some(tab_id),
            })
        } else {
            self.call_with_timeout(
                Some(session),
                &["pane", "close", &child.pane_id],
                DISMISS_TIMEOUT,
            )
            .map_err(|boxed| {
                let e = boxed.1;
                PatmatError::new(
                    e.code,
                    format!("Failed to close {}: {}", child.pane_id, e.message),
                )
                .with_stage("dismiss")
                .with_host("herdr")
                .with_target(&child.pane_id)
            })?;
            Ok(CloseEvidence {
                closed_tab: false,
                closed_tab_id: None,
            })
        }
    }

    fn read_screen(&self, target: &HostAddress, max_lines: usize) -> HostResult<ScreenSnapshot> {
        let bin = self.bin()?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() {
            extra.push(("HERDR_SOCKET_PATH", &target.session.endpoint));
        }
        let lines_arg = max_lines.max(1).to_string();
        let out = run_host_command(
            bin,
            &[
                "agent",
                "read",
                &target.pane_id,
                "--ansi",
                "--lines",
                &lines_arg,
            ],
            &self.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        )?;
        if out.status != Some(0) {
            let (host_code, err) = classify_herdr_error_with_code(&out.stderr);
            if host_code.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::ReadFailed,
                    format!("failed to read herdr pane {}", target.pane_id),
                )
                .with_stage("host")
                .with_host("herdr")
                .with_target(&target.pane_id));
            }
            return Err(err.with_target(&target.pane_id));
        }
        Ok(ScreenSnapshot {
            host: HostKind::Herdr,
            pane_id: target.pane_id.clone(),
            raw_ansi: out.stdout,
            coverage: ScreenReadCoverage::ScrollbackRequested,
            degradation: None,
            host_reported_incomplete: false,
        })
    }

    fn interrupt(&self, target: &VerifiedInstance) -> HostResult<()> {
        self.call_with_timeout(
            Some(&target.session),
            &["agent", "send-keys", &target.pane_id, "ctrl+c"],
            INSPECT_TIMEOUT,
        )
        .map_err(|boxed| boxed.1.with_stage("host").with_target(&target.pane_id))?;
        Ok(())
    }

    fn send_dialog_keys(
        &self,
        target: &VerifiedInstance,
        keys: &[String],
    ) -> HostResult<DialogKeySendOutcome> {
        validate_dialog_keys(keys)?;
        let bin = match self.bin() {
            Ok(b) => b,
            Err(e) => {
                return Ok(DialogKeySendOutcome::Rejected(
                    PatmatError::new(
                        e.code,
                        format!(
                            "herdr rejected structured dialog key delivery ({})",
                            e.code.as_str()
                        ),
                    )
                    .with_stage("answer")
                    .with_host("herdr")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
        };
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() {
            extra.push(("HERDR_SOCKET_PATH", &target.session.endpoint));
        }
        let mut argv: Vec<&str> = Vec::with_capacity(keys.len() + 3);
        argv.push("agent");
        argv.push("send-keys");
        argv.push(&target.pane_id);
        for k in keys {
            argv.push(k.as_str());
        }
        let out = match run_host_command_checked(
            bin,
            &argv,
            &self.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        ) {
            Ok(o) => o,
            Err(cmd_err) if !cmd_err.dispatched => {
                return Ok(DialogKeySendOutcome::Rejected(
                    PatmatError::new(
                        cmd_err.err.code,
                        format!(
                            "herdr rejected structured dialog key delivery ({})",
                            cmd_err.err.code.as_str()
                        ),
                    )
                    .with_stage("answer")
                    .with_host("herdr")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
            Err(_) => {
                return Ok(DialogKeySendOutcome::Unknown(
                    PatmatError::new(
                        ErrorCode::OperationUnknown,
                        "herdr structured key delivery timed out or lost transport before receipt; inspect target before retrying.",
                    )
                    .with_stage("answer")
                    .with_host("herdr")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
        };

        if out.status == Some(0) {
            let trimmed = out.stdout.trim();
            if trimmed.is_empty() {
                return Ok(DialogKeySendOutcome::Sent);
            }
            return match serde_json::from_str::<Value>(trimmed) {
                Ok(v) if v.get("error").is_none() => Ok(DialogKeySendOutcome::Sent),
                _ => Ok(DialogKeySendOutcome::Unknown(
                    PatmatError::new(
                        ErrorCode::OperationUnknown,
                        "herdr agent send-keys exited 0 without a valid receipt; inspect target before retrying.",
                    )
                    .with_stage("answer")
                    .with_host("herdr")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                )),
            };
        }

        let (host_code, err) = classify_herdr_error_with_code(&out.stderr);
        if let Some(ref code) = host_code {
            let lc = code.to_ascii_lowercase();
            if !matches!(lc.as_str(), "timeout" | "unavailable" | "host_unavailable") {
                return Ok(DialogKeySendOutcome::Rejected(
                    PatmatError::new(
                        err.code,
                        format!(
                            "herdr rejected structured dialog key delivery ({})",
                            err.code.as_str()
                        ),
                    )
                    .with_stage("answer")
                    .with_host("herdr")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
        }
        Ok(DialogKeySendOutcome::Unknown(
            PatmatError::new(
                ErrorCode::OperationUnknown,
                "herdr structured key delivery returned an uncertain error; inspect target before retrying.",
            )
            .with_stage("answer")
            .with_host("herdr")
            .with_target(&target.pane_id)
            .with_retry_safe(false)
            .normalized(),
        ))
    }

    fn send_dialog_text(
        &self,
        target: &VerifiedInstance,
        text: &str,
        max_bytes: usize,
    ) -> HostResult<DialogKeySendOutcome> {
        let validated = patmat_core::answer::normalize_restricted_prompt_text(text, max_bytes)?;
        let bin = match self.bin() {
            Ok(b) => b,
            Err(e) => {
                return Ok(DialogKeySendOutcome::Rejected(
                    PatmatError::new(
                        e.code,
                        format!(
                            "herdr rejected prompt-bounded dialog text delivery ({})",
                            e.code.as_str()
                        ),
                    )
                    .with_stage("answer_dialog")
                    .with_host("herdr")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
        };
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() {
            extra.push(("HERDR_SOCKET_PATH", &target.session.endpoint));
        }
        let argv = ["pane", "send-text", "--", &target.pane_id, &validated];
        let out = match run_host_command_checked(
            bin,
            &argv,
            &self.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        ) {
            Ok(o) => o,
            Err(cmd_err) if !cmd_err.dispatched => {
                return Ok(DialogKeySendOutcome::Rejected(
                    PatmatError::new(
                        cmd_err.err.code,
                        format!(
                            "herdr rejected prompt-bounded dialog text delivery ({})",
                            cmd_err.err.code.as_str()
                        ),
                    )
                    .with_stage("answer_dialog")
                    .with_host("herdr")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
            Err(_) => {
                return Ok(DialogKeySendOutcome::Unknown(
                    PatmatError::new(
                        ErrorCode::OperationUnknown,
                        "herdr prompt-bounded dialog text delivery timed out or lost transport; inspect target before retrying.",
                    )
                    .with_stage("answer_dialog")
                    .with_host("herdr")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
        };

        if out.status != Some(0) {
            let (host_code, err) = classify_herdr_error_with_code(&out.stderr);
            if let Some(ref code) = host_code {
                let lc = code.to_ascii_lowercase();
                if !matches!(lc.as_str(), "timeout" | "unavailable" | "host_unavailable") {
                    return Ok(DialogKeySendOutcome::Rejected(
                        PatmatError::new(
                            err.code,
                            format!(
                                "herdr rejected prompt-bounded dialog text delivery ({})",
                                err.code.as_str()
                            ),
                        )
                        .with_stage("answer_dialog")
                        .with_host("herdr")
                        .with_target(&target.pane_id)
                        .with_retry_safe(false)
                        .normalized(),
                    ));
                }
            }
            return Ok(DialogKeySendOutcome::Unknown(
                PatmatError::new(
                    ErrorCode::OperationUnknown,
                    "herdr prompt-bounded dialog text delivery returned an uncertain error; inspect target before retrying.",
                )
                .with_stage("answer_dialog")
                .with_host("herdr")
                .with_target(&target.pane_id)
                .with_retry_safe(false)
                .normalized(),
            ));
        }

        let trimmed = out.stdout.trim();
        if !trimmed.is_empty() {
            match serde_json::from_str::<Value>(trimmed) {
                Ok(v) if v.get("error").is_none() => {}
                _ => {
                    return Ok(DialogKeySendOutcome::Unknown(
                        PatmatError::new(
                            ErrorCode::OperationUnknown,
                            "herdr pane send-text exited 0 without a valid receipt; inspect target before retrying.",
                        )
                        .with_stage("answer_dialog")
                        .with_host("herdr")
                        .with_target(&target.pane_id)
                        .with_retry_safe(false)
                        .normalized(),
                    ));
                }
            }
        }

        // Text has been dispatched into the pane; submit with Enter. Because text is already in
        // flight, ANY failure on Enter MUST degrade to `Unknown` (retry_safe=false), never `Rejected`.
        match self.send_dialog_keys(target, &["enter".to_string()])? {
            DialogKeySendOutcome::Sent => Ok(DialogKeySendOutcome::Sent),
            DialogKeySendOutcome::Rejected(_) | DialogKeySendOutcome::Unknown(_) => {
                Ok(DialogKeySendOutcome::Unknown(
                    PatmatError::new(
                        ErrorCode::OperationUnknown,
                        "herdr dialog text was sent, but Enter submission could not be confirmed; inspect target before retrying.",
                    )
                    .with_stage("answer_dialog")
                    .with_host("herdr")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ))
            }
        }
    }

    fn interrupt_turn(&self, target: &VerifiedInstance) -> HostResult<InterruptEvidence> {
        self.interrupt(target)?;
        Ok(InterruptEvidence {
            outcome: HostInterruptOutcome::SignalSent,
            key: Some("ctrl+c".to_string()),
        })
    }

    fn steer(
        &self,
        target: &VerifiedInstance,
        envelope: &Envelope,
        live_status: &str,
    ) -> HostResult<SteerEvidence> {
        if live_status == "blocked" {
            return Err(PatmatError::new(
                ErrorCode::Blocked,
                format!(
                    "{} is stopped at a confirmation or question prompt (blocked); steer was not delivered.",
                    envelope.target_label
                ),
            )
            .with_stage("steer")
            .with_host("herdr")
            .with_target(&envelope.target_label)
            .with_delivery(DeliveryCertainty::Failed)
            .normalized());
        }
        if live_status == "working" && !cli_supports_working_steer(&target.kind) {
            return Ok(SteerEvidence {
                status: SteerStatus::Unsupported,
                host_code: Some("working_steer_unsupported".into()),
                detail: format!(
                    "{} ({}) does not support live mid-turn steering while working; wait until idle (awaiting_reply) or stop the turn first.",
                    envelope.target_label, target.kind
                ),
                observed_working: true,
            });
        }

        let bin = self
            .bin()
            .map_err(|e| e.with_delivery(DeliveryCertainty::Failed))?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() {
            extra.push(("HERDR_SOCKET_PATH", &target.session.endpoint));
        }

        let args = [
            "agent",
            "prompt",
            target.pane_id.as_str(),
            envelope.text.as_str(),
            "--wait",
            "--until",
            "working",
            "--until",
            "blocked",
            "--timeout",
            "30000",
        ];

        let out = match run_host_command_checked(
            bin,
            &args,
            &self.exec_env,
            &extra,
            None,
            DELIVERY_TIMEOUT,
            &self.limiter,
        ) {
            Ok(o) => o,
            Err(cmd_err) if !cmd_err.dispatched => {
                return Err(cmd_err.err.with_delivery(DeliveryCertainty::Failed));
            }
            Err(cmd_err) => {
                let code = if cmd_err.is_timeout() {
                    "timeout"
                } else {
                    "transport_lost"
                };
                return Ok(SteerEvidence {
                    status: SteerStatus::Unknown,
                    host_code: Some(code.into()),
                    detail: format!(
                        "Steer delivery to {} could not be confirmed ({code}); no automatic retry was performed.",
                        envelope.target_label
                    ),
                    observed_working: false,
                });
            }
        };

        if out.status == Some(0) {
            let Ok(parsed) = serde_json::from_str::<Value>(&out.stdout) else {
                return Ok(SteerEvidence {
                    status: SteerStatus::Unknown,
                    host_code: Some("malformed_receipt".into()),
                    detail: format!(
                        "herdr agent prompt returned malformed JSON while steering {}; outcome is unknown.",
                        envelope.target_label
                    ),
                    observed_working: false,
                });
            };
            let Some(res) = parsed.get("result").and_then(Value::as_object) else {
                return Ok(SteerEvidence {
                    status: SteerStatus::Unknown,
                    host_code: Some("missing_receipt".into()),
                    detail: format!(
                        "herdr agent prompt exited 0 without a result receipt while steering {}; outcome is unknown.",
                        envelope.target_label
                    ),
                    observed_working: false,
                });
            };

            let explicit_status = res
                .get("steer")
                .or_else(|| res.get("steer_status"))
                .and_then(Value::as_str)
                .and_then(SteerStatus::parse);
            let explicit_queued = res.get("queued").and_then(Value::as_bool) == Some(true);
            let observed_working = res
                .get("agent_status")
                .or_else(|| res.get("status"))
                .and_then(Value::as_str)
                .is_some_and(|s| s == "working");

            let status = if let Some(s) = explicit_status {
                s
            } else if explicit_queued || live_status == "working" {
                SteerStatus::Queued
            } else if live_status == "idle" || live_status == "done" || observed_working {
                SteerStatus::Injected
            } else {
                SteerStatus::Unknown
            };

            let detail = match status {
                SteerStatus::Injected => format!(
                    "Injected supplementary guidance into {} ({}).",
                    envelope.target_label, target.pane_id
                ),
                SteerStatus::Queued => format!(
                    "Queued supplementary guidance for active {} ({}).",
                    envelope.target_label, target.pane_id
                ),
                SteerStatus::Unsupported => format!(
                    "{} ({}) reported steer unsupported.",
                    envelope.target_label, target.pane_id
                ),
                SteerStatus::Unknown => format!(
                    "Steer delivery to {} ({}) could not be confirmed; no automatic retry was performed.",
                    envelope.target_label, target.pane_id
                ),
            };
            return Ok(SteerEvidence {
                status,
                host_code: None,
                detail,
                observed_working: observed_working
                    || matches!(status, SteerStatus::Injected | SteerStatus::Queued),
            });
        }

        if let Ok(v) = serde_json::from_str::<Value>(out.stderr.trim()) {
            let raw_code = v
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let raw_msg = v
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or(out.stderr.trim());
            let safe_code = sanitize_host_error_code(raw_code);
            return match safe_code.as_deref() {
                Some("agent_blocked" | "blocked") => Err(PatmatError::new(
                    ErrorCode::Blocked,
                    format!(
                        "{} is stopped at a confirmation or question prompt (blocked); steer was not delivered.",
                        envelope.target_label
                    ),
                )
                .with_stage("steer")
                .with_host("herdr")
                .with_target(&envelope.target_label)
                .with_delivery(DeliveryCertainty::Failed)
                .normalized()),
                Some(
                    code @ ("unsupported"
                    | "unimplemented"
                    | "unknown_command"
                    | "steer_unsupported"
                    | "not_supported"),
                ) => Ok(SteerEvidence {
                    status: SteerStatus::Unsupported,
                    host_code: Some(code.to_string()),
                    detail: format!(
                        "herdr does not support steering {} in its current state ({code}).",
                        envelope.target_label
                    ),
                    observed_working: live_status == "working",
                }),
                Some(code @ ("agent_prompt_stalled" | "timeout")) => Ok(SteerEvidence {
                    status: SteerStatus::Unknown,
                    host_code: Some(code.to_string()),
                    detail: format!(
                        "Steer delivery to {} could not be confirmed ({code}); no automatic retry was performed.",
                        envelope.target_label
                    ),
                    observed_working: false,
                }),
                None => Ok(SteerEvidence {
                    status: SteerStatus::Unknown,
                    host_code: Some("transport_lost".into()),
                    detail: format!(
                        "Steer delivery to {} ended without a structured herdr error; outcome is unknown.",
                        envelope.target_label
                    ),
                    observed_working: false,
                }),
                Some(other) => {
                    let safe_msg =
                        controlled_host_error_summary(HostKind::Herdr, Some(other), raw_msg);
                    Err(classify_host_error(HostKind::Herdr, Some(other), &safe_msg)
                        .with_stage("steer")
                        .with_target(&envelope.target_label)
                        .with_delivery(DeliveryCertainty::Failed)
                        .normalized())
                }
            };
        }

        Ok(SteerEvidence {
            status: SteerStatus::Unknown,
            host_code: Some("transport_lost".into()),
            detail: format!(
                "Steer delivery to {} lost host connection or returned non-JSON error; outcome is unknown.",
                envelope.target_label
            ),
            observed_working: false,
        })
    }

    fn send_post_start_once(
        &self,
        target: &HostAddress,
        target_label: &str,
        seq_before: Option<i64>,
        text: &str,
    ) -> HostResult<DeliveryEvidence> {
        let bin = self
            .bin()
            .map_err(|e| e.with_delivery(DeliveryCertainty::Failed))?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() {
            extra.push(("HERDR_SOCKET_PATH", &target.session.endpoint));
        }
        let args = [
            "agent",
            "prompt",
            target.pane_id.as_str(),
            text,
            "--wait",
            "--until",
            "working",
            "--until",
            "blocked",
            "--timeout",
            "15000",
        ];
        let out = match run_host_command_checked(
            bin,
            &args,
            &self.exec_env,
            &extra,
            None,
            DELIVERY_TIMEOUT,
            &self.limiter,
        ) {
            Ok(o) => o,
            Err(cmd_err) if !cmd_err.dispatched => {
                return Err(cmd_err.err.with_delivery(DeliveryCertainty::Failed));
            }
            Err(cmd_err) => {
                let obs = if cmd_err.is_timeout() {
                    let (seq_after, observed_status) = self.inspect_addr_after_inconclusive(target);
                    HerdrDeliveryObservation::StalledOrTimeout {
                        host_code: "timeout".into(),
                        seq_before,
                        seq_after,
                        observed_status,
                        marker_on_screen: None,
                    }
                } else {
                    HerdrDeliveryObservation::TransportLost {
                        message: cmd_err.err.message.clone(),
                    }
                };
                return Ok(DeliveryEvidence {
                    classification: classify_herdr_delivery(target_label, &obs),
                });
            }
        };

        if out.status == Some(0) {
            let obs = match serde_json::from_str::<Value>(&out.stdout) {
                Ok(parsed) if parsed.get("result").is_some_and(Value::is_object) => {
                    let observed_working = parsed
                        .get("result")
                        .and_then(|r| {
                            r.get("agent_status")
                                .or_else(|| r.get("status"))
                                .and_then(Value::as_str)
                        })
                        .is_some_and(|s| s == "working");
                    HerdrDeliveryObservation::PromptAccepted { observed_working }
                }
                Ok(_) => HerdrDeliveryObservation::TransportLost {
                    message: "herdr agent prompt exited 0 without a valid result receipt".into(),
                },
                Err(e) => HerdrDeliveryObservation::TransportLost {
                    message: format!("herdr agent prompt exited 0 with malformed JSON: {e}"),
                },
            };
            return Ok(DeliveryEvidence {
                classification: classify_herdr_delivery(target_label, &obs),
            });
        }

        let obs = if let Ok(v) = serde_json::from_str::<Value>(out.stderr.trim()) {
            let raw_code = v
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let raw_msg = v
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or(out.stderr.trim());
            let safe_code = sanitize_host_error_code(raw_code);
            let safe_msg =
                controlled_host_error_summary(HostKind::Herdr, safe_code.as_deref(), raw_msg);
            match safe_code.as_deref() {
                Some("agent_blocked") => {
                    HerdrDeliveryObservation::ExplicitBlocked { message: safe_msg }
                }
                Some(code @ ("agent_prompt_stalled" | "timeout")) => {
                    let (seq_after, observed_status) = self.inspect_addr_after_inconclusive(target);
                    HerdrDeliveryObservation::StalledOrTimeout {
                        host_code: code.to_string(),
                        seq_before,
                        seq_after,
                        observed_status,
                        marker_on_screen: None,
                    }
                }
                None => HerdrDeliveryObservation::TransportLost { message: safe_msg },
                Some(other) => HerdrDeliveryObservation::ExplicitRejected {
                    host_code: Some(other.to_string()),
                    message: safe_msg,
                },
            }
        } else {
            HerdrDeliveryObservation::TransportLost {
                message: controlled_host_error_summary(HostKind::Herdr, None, out.stderr.trim()),
            }
        };

        Ok(DeliveryEvidence {
            classification: classify_herdr_delivery(target_label, &obs),
        })
    }

    fn await_herdr_codex_first_session(
        &self,
        target: &HostAddress,
        expected_terminal_id: &str,
    ) -> HostResult<Option<HostAgent>> {
        if expected_terminal_id.is_empty() {
            return Ok(None);
        }
        let expected_prefix = format!("v1:{expected_terminal_id}:");
        let (attempts, sleep_dur) = if self.test_mode {
            (5usize, Duration::from_millis(20))
        } else {
            (16usize, Duration::from_millis(250))
        };
        for attempt in 0..attempts {
            match self.inspect(target, 0) {
                Ok(agent) => {
                    let live_tid = agent.raw.get("terminal_id").and_then(Value::as_str);
                    if live_tid != Some(expected_terminal_id) || agent.kind != "codex" {
                        return Ok(None);
                    }
                    if agent.identity_verified {
                        if let Some(ref inc) = agent.incarnation {
                            if inc.kind == "host_session"
                                && inc.source == "herdr:codex"
                                && inc.value.starts_with(&expected_prefix)
                            {
                                return Ok(Some(agent));
                            }
                        }
                    }
                    // If `agent_session` became malformed, stop immediately (MF-05).
                    if !matches!(agent.raw.get("agent_session"), None | Some(Value::Null))
                        && !agent.identity_verified
                    {
                        return Ok(None);
                    }
                }
                Err(e) if e.code == ErrorCode::TargetNotFound => {
                    return Err(e);
                }
                Err(_) => {}
            }
            if attempt + 1 < attempts {
                thread::sleep(sleep_dur);
            }
        }
        Ok(None)
    }
}

impl HerdrAdapter {
    fn resolve_main_agent_workspace_id(&self, session: &WorkspaceSession) -> Option<String> {
        if let Ok(ws_val) = self.call(Some(session), &["workspace", "list"]) {
            let list = ws_val
                .get("result")
                .and_then(|r| r.get("workspaces").or(Some(r)))
                .or_else(|| ws_val.get("workspaces"))
                .and_then(Value::as_array);
            if let Some(arr) = list {
                let pick = arr
                    .iter()
                    .find(|w| w.get("focused").and_then(Value::as_bool) == Some(true))
                    .or_else(|| arr.first());
                if let Some(id) = pick
                    .and_then(|w| w.get("workspace_id").or_else(|| w.get("id")))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return Some(id.to_string());
                }
            }
        }
        if let Ok(agents) = self.roster(session, 0) {
            if let Some(first) = agents.first() {
                if let Ok(pane_val) = self.call(Some(session), &["pane", "get", &first.pane_id]) {
                    if let Some(ws_id) = pane_val
                        .get("result")
                        .and_then(|r| r.get("pane"))
                        .and_then(|p| p.get("workspace_id"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        return Some(ws_id.to_string());
                    }
                }
            }
        }
        None
    }

    fn spawn_internal(
        &self,
        session: &WorkspaceSession,
        parent: Option<&VerifiedInstance>,
        spec: &SpawnSpec,
    ) -> HostResult<SpawnEvidence> {
        // 1. Resolve workspace ID: for sub-agents require the verified parent's workspace;
        //    for independent Main Agents prefer the focused workspace or omit `--workspace`.
        let ws_id: Option<String> = if let Some(parent) = parent {
            let pane_val = self
                .call(Some(session), &["pane", "get", &parent.pane_id])
                .map_err(|e| {
                    PatmatError::new(
                        e.code,
                        format!("Failed to look up your pane: {}", e.message),
                    )
                    .with_stage("spawn")
                    .with_host("herdr")
                    .with_target(&parent.pane_id)
                })?;
            let id = pane_val
                .get("result")
                .and_then(|r| r.get("pane"))
                .and_then(|p| p.get("workspace_id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    PatmatError::new(
                        ErrorCode::HostUnsupported,
                        format!("herdr pane get {} missing workspace_id", parent.pane_id),
                    )
                    .with_stage("spawn")
                    .with_host("herdr")
                })?
                .to_string();
            Some(id)
        } else {
            self.resolve_main_agent_workspace_id(session)
        };

        // 2. Create a new unfocused tab in the target workspace with the requested cwd & label.
        let tab_label = spec
            .short
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&spec.base_name);
        let mut tab_args: Vec<&str> = vec!["tab", "create"];
        if let Some(ref ws) = ws_id {
            tab_args.push("--workspace");
            tab_args.push(ws.as_str());
        }
        tab_args.extend(["--cwd", &spec.cwd, "--label", tab_label, "--no-focus"]);
        let tab_val = self.call(Some(session), &tab_args).map_err(|e| {
            PatmatError::new(e.code, format!("Failed to create a new tab: {}", e.message))
                .with_stage(if parent.is_some() {
                    "spawn"
                } else {
                    "start_agent"
                })
                .with_host("herdr")
        })?;
        let tab_id = tab_val
            .get("result")
            .and_then(|r| r.get("tab"))
            .and_then(|t| t.get("tab_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    "herdr tab create response missing result.tab.tab_id",
                )
                .with_stage("spawn")
                .with_host("herdr")
            })?
            .to_string();
        let new_pane = tab_val
            .get("result")
            .and_then(|r| r.get("root_pane"))
            .and_then(|p| p.get("pane_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                let _ = self.call(Some(session), &["tab", "close", &tab_id]);
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    "herdr tab create response missing result.root_pane.pane_id",
                )
                .with_stage("spawn")
                .with_host("herdr")
            })?
            .to_string();

        // 3. Start the requested CLI with Codex startup flags, hybrid non-intrusive context
        //    injection args, optional Q14 Stage 3a positional initial prompt, collision fallback,
        //    and bounded `agent_pane_busy` retry ONLY when provably not started (rulings Q24, #24).
        const MAX_PANE_BUSY_RETRIES: usize = 3;
        let candidates = candidate_spawn_names(&spec.base_name, spec.explicit_name.is_some());
        let mut launch_args = build_spawn_cli_args(HostKind::Herdr, &spec.kind, &spec.args);
        launch_args.extend(spec.context_injection_args.iter().cloned());
        if let Some(ref prompt) = spec.initial_prompt {
            if !prompt.is_empty() {
                launch_args.push(prompt.clone());
            }
        }
        let child_addr = HostAddress {
            session: session.clone(),
            pane_id: new_pane.clone(),
        };
        let mut started: Option<String> = None;
        let mut launch_blocked = false;
        let mut last_err: Option<PatmatError> = None;
        let mut pane_has_unknown_agent = false;

        for candidate in &candidates {
            let mut argv: Vec<&str> = vec![
                "agent",
                "start",
                candidate.as_str(),
                "--kind",
                &spec.kind,
                "--pane",
                &new_pane,
            ];
            if !launch_args.is_empty() {
                argv.push("--");
                for a in &launch_args {
                    argv.push(a.as_str());
                }
            }
            let mut busy_retries = 0usize;
            loop {
                match self.call_with_timeout(Some(session), &argv, SPAWN_TIMEOUT) {
                    Ok(_) => {
                        started = Some(candidate.clone());
                        launch_blocked = false;
                        break;
                    }
                    Err(boxed) => match *boxed {
                        (Some(code), _) if code == "agent_not_ready" => {
                            started = Some(candidate.clone());
                            launch_blocked = true;
                            break;
                        }
                        (Some(code), err) if code == "agent_name_taken" => {
                            last_err = Some(err);
                            break;
                        }
                        (Some(code), err) if code == "agent_pane_busy" => {
                            let (agent_not_found, agent_succeeded) =
                                match self.inspect(&child_addr, 0) {
                                    Ok(_) => (false, true),
                                    Err(e) if e.code == ErrorCode::TargetNotFound => (true, false),
                                    Err(_) => (false, false),
                                };
                            let pane_info =
                                self.call(Some(session), &["pane", "get", &new_pane]).ok();
                            let process_info = self
                                .call(
                                    Some(session),
                                    &["pane", "process-info", "--pane", &new_pane],
                                )
                                .ok();
                            match verify_herdr_pane_busy_can_retry(
                                agent_not_found,
                                agent_succeeded,
                                pane_info.as_ref(),
                                process_info.as_ref(),
                                &spec.kind,
                            ) {
                                PaneBusyDecision::RetryAllowed
                                    if busy_retries < MAX_PANE_BUSY_RETRIES =>
                                {
                                    busy_retries += 1;
                                    let delay = if self.test_mode {
                                        Duration::from_millis(20)
                                    } else {
                                        Duration::from_millis(400 * (busy_retries as u64))
                                    };
                                    thread::sleep(delay);
                                    continue;
                                }
                                PaneBusyDecision::RetryAllowed => {
                                    last_err = Some(err.with_retry_safe(true));
                                    break;
                                }
                                PaneBusyDecision::AgentAlreadyPresent => {
                                    pane_has_unknown_agent = true;
                                    last_err = Some(
                                        PatmatError::new(
                                            ErrorCode::OperationUnknown,
                                            format!(
                                                "herdr reported agent_pane_busy on new pane {new_pane}, and an agent is already present there; not retrying start."
                                            ),
                                        )
                                        .with_stage("spawn")
                                        .with_host("herdr")
                                        .with_target(&new_pane)
                                        .with_retry_safe(false)
                                        .with_next_step(format!(
                                            "Inspect pane {new_pane} before taking further action; do not blindly spawn another."
                                        )),
                                    );
                                    break;
                                }
                                PaneBusyDecision::CannotVerify => {
                                    // Fail closed: we could not prove whether an agent already
                                    // started on `new_pane`, so neither retry nor blindly close tab.
                                    pane_has_unknown_agent = true;
                                    last_err = Some(err.with_retry_safe(false));
                                    break;
                                }
                            }
                        }
                        (_, err) => {
                            last_err = Some(err);
                            break;
                        }
                    },
                }
            }
            if started.is_some() {
                break;
            }
            if last_err
                .as_ref()
                .is_some_and(|e| e.code == ErrorCode::OperationConflict)
                && spec.explicit_name.is_none()
            {
                continue;
            }
            break;
        }

        let Some(started_name) = started else {
            if !pane_has_unknown_agent {
                let _ = self.call(Some(session), &["tab", "close", &tab_id]);
            }
            if let Some(err) = last_err {
                if err.code == ErrorCode::TargetGone {
                    return Err(spawn_exited_immediately_error(
                        HostKind::Herdr,
                        &spec.kind,
                        &new_pane,
                    ));
                }
                if err.code == ErrorCode::OperationUnknown {
                    return Err(err);
                }
                return Err(PatmatError::new(
                    err.code,
                    format!("Failed to start {}: {}", spec.kind, err.message),
                )
                .with_stage("spawn")
                .with_host("herdr")
                .with_recovery(err.recovery)
                .with_retry_safe(err.retry_safe));
            }
            return Err(PatmatError::new(
                ErrorCode::HostUnavailable,
                format!("Failed to start {}: unknown error", spec.kind),
            )
            .with_stage("spawn")
            .with_host("herdr"));
        };

        // 4. Rename tab if auto-naming picked a suffixed name and no custom --name was supplied.
        if spec.short.as_deref().unwrap_or("").is_empty() && started_name != spec.base_name {
            let _ = self.call(Some(session), &["tab", "rename", &tab_id, &started_name]);
        }

        // 5. Project corroborating metadata onto the new pane (parent token is emitted ONLY for
        //    sub-agent spawns; independent Main Agents strictly omit `parent=...`).
        let tok_name = format!("name={started_name}");
        let tok_parent = parent.map(|p| format!("parent={}", p.pane_id));
        let tok_short = spec
            .short
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| format!("short={s}"));
        let tok_role = spec
            .role
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|r| format!("role={r}"));
        let mut meta_args: Vec<&str> = vec![
            "pane",
            "report-metadata",
            &new_pane,
            "--source",
            "patmat",
            "--token",
            &tok_name,
        ];
        if let Some(ref p_tok) = tok_parent {
            meta_args.push("--token");
            meta_args.push(p_tok);
        }
        if let Some(ref s) = tok_short {
            meta_args.push("--token");
            meta_args.push(s);
        }
        if let Some(ref r) = tok_role {
            meta_args.push("--token");
            meta_args.push(r);
        }
        let _ = self.call(Some(session), &meta_args);

        // 6. Inspect the newly spawned child and detect immediate exit (`TargetGone`, zero screen leak).
        let mut child_agent = match self.inspect(&child_addr, 0) {
            Ok(agent) => Some(agent),
            Err(e) if e.code == ErrorCode::TargetNotFound => {
                let in_roster = self
                    .roster(session, 0)
                    .ok()
                    .and_then(|agents| agents.into_iter().find(|a| a.pane_id == new_pane));
                if in_roster.is_none() {
                    let _ = self.call(Some(session), &["tab", "close", &tab_id]);
                    return Err(spawn_exited_immediately_error(
                        HostKind::Herdr,
                        &spec.kind,
                        &new_pane,
                    ));
                }
                in_roster
            }
            Err(_) => self
                .roster(session, 0)
                .ok()
                .and_then(|agents| agents.into_iter().find(|a| a.pane_id == new_pane)),
        };

        // 7. In-memory screen inspection + verified-version Codex update-dialog safe Skip (at most
        //    ONCE, NEVER blind Enter, NEVER skipping login/trust/hook/approval/choice prompts).
        let mut screen_snap = self.read_screen(&child_addr, 40).ok();
        let mut update_dialog_skipped = false;
        if let Some(ref snap) = screen_snap {
            if let CodexUpdateSkipPlan::SkipWithKeys { keys, .. } =
                plan_codex_update_skip(&spec.kind, spec.cli_version.as_deref(), &snap.raw_ansi)
            {
                if self.send_keys(session, &new_pane, &keys).is_ok() {
                    let settle = if self.test_mode {
                        Duration::from_millis(20)
                    } else {
                        Duration::from_millis(350)
                    };
                    thread::sleep(settle);
                    match self.inspect(&child_addr, 0) {
                        Ok(refreshed) => {
                            child_agent = Some(refreshed);
                        }
                        Err(e) if e.code == ErrorCode::TargetNotFound => {
                            let _ = self.call(Some(session), &["tab", "close", &tab_id]);
                            return Err(spawn_exited_immediately_error(
                                HostKind::Herdr,
                                &spec.kind,
                                &new_pane,
                            ));
                        }
                        Err(_) => {}
                    }
                    match self.read_screen(&child_addr, 40) {
                        Ok(snap_after) => {
                            let assess_after = snap_after.assess_for_host();
                            if assess_after.prompt_kind != ScreenPromptKind::Update {
                                update_dialog_skipped = true;
                                if launch_blocked {
                                    let still_blocked_host =
                                        child_agent.as_ref().is_some_and(|a| a.status == "blocked");
                                    if !still_blocked_host
                                        && assess_after.prompt_kind == ScreenPromptKind::None
                                    {
                                        launch_blocked = false;
                                    }
                                }
                            }
                            screen_snap = Some(snap_after);
                        }
                        Err(_) => {
                            // Post-skip screen read failed: we cannot prove the Update dialog
                            // cleared, so NEVER report `update_dialog_skipped = true` and NEVER
                            // clear `launch_blocked`.
                            screen_snap = None;
                            launch_blocked = true;
                        }
                    }
                }
            }
        }

        // 8. Q14 Stage 3a first-session initialization poll: if `herdr` `codex` was started with a
        //    positional `initial_prompt` and currently sits at clean pre-turn-1 (`terminal_id` +
        //    `agent_session: null`), poll briefly for `herdr:codex` `agent_session` materialization.
        if spec.kind == "codex"
            && spec
                .initial_prompt
                .as_deref()
                .is_some_and(|p| !p.is_empty())
        {
            if let Some(tid) = child_agent
                .as_ref()
                .and_then(herdr_codex_spawn_terminal_incarnation)
                .map(|inc| inc.value)
            {
                if let Ok(Some(upgraded)) = self.await_herdr_codex_first_session(&child_addr, &tid)
                {
                    child_agent = Some(upgraded);
                    screen_snap = self.read_screen(&child_addr, 40).ok();
                }
            }
        }

        // 9. Brief idle confirmation (AC3): require two consecutive stable empty/idle observations
        //    separated by a brief settle window before classifying as input-safe.
        let mut screen_assessment = screen_snap.as_ref().map(ScreenSnapshot::assess_for_host);
        let mut brief_idle_confirmed = false;
        let initial_host_status = child_agent
            .as_ref()
            .map(|a| a.status.as_str())
            .unwrap_or("unknown");
        let initial_idle = initial_host_status == "idle" || initial_host_status == "done";
        if !launch_blocked && initial_idle && screen_assessment.is_some_and(|s| s.safe_to_submit())
        {
            let seq1 = child_agent
                .as_ref()
                .and_then(|a| a.raw.get("state_change_seq").and_then(Value::as_i64));
            let tid1 = child_agent
                .as_ref()
                .and_then(|a| a.raw.get("terminal_id").and_then(Value::as_str))
                .map(str::to_string);
            let brief_delay = if self.test_mode {
                Duration::from_millis(20)
            } else {
                Duration::from_millis(250)
            };
            thread::sleep(brief_delay);

            match self.inspect(&child_addr, 0) {
                Ok(agent2) => {
                    let snap2 = self.read_screen(&child_addr, 40).ok();
                    let assess2 = snap2.as_ref().map(ScreenSnapshot::assess_for_host);
                    let seq2 = agent2.raw.get("state_change_seq").and_then(Value::as_i64);
                    let tid2 = agent2
                        .raw
                        .get("terminal_id")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let status2_idle = agent2.status == "idle" || agent2.status == "done";
                    let stable = status2_idle
                        && seq2 == seq1
                        && tid2 == tid1
                        && assess2.is_some_and(|s| s.safe_to_submit());
                    child_agent = Some(agent2);
                    screen_assessment = assess2;
                    brief_idle_confirmed = stable;
                }
                Err(e) if e.code == ErrorCode::TargetNotFound => {
                    let _ = self.call(Some(session), &["tab", "close", &tab_id]);
                    return Err(spawn_exited_immediately_error(
                        HostKind::Herdr,
                        &spec.kind,
                        &new_pane,
                    ));
                }
                Err(_) => {
                    brief_idle_confirmed = false;
                }
            }
        }

        let identity_verified = child_agent
            .as_ref()
            .is_some_and(|a| a.listed && a.identity_verified && a.incarnation.is_some());
        let clean_pre_turn1_pending = !identity_verified
            && spec.kind == "codex"
            && child_agent
                .as_ref()
                .and_then(herdr_codex_spawn_terminal_incarnation)
                .is_some();
        let host_status = child_agent
            .as_ref()
            .map(|a| a.status.clone())
            .unwrap_or_else(|| "unknown".to_string());

        let decision = evaluate_startup_readiness(&StartupObservation {
            identity_verified,
            clean_pre_turn1_pending,
            host_reported: true,
            host_status,
            host_launch_blocked: launch_blocked,
            screen: screen_assessment,
            brief_idle_confirmed,
            update_dialog_skipped,
            fresh_hc_placeholder_allowed: false,
        });

        Ok(SpawnEvidence {
            pane_id: new_pane,
            tab_id: Some(tab_id),
            name: started_name,
            readiness: HostSpawnReadiness::from(decision.readiness),
            identity_stage: decision.identity_stage,
            input_state: decision.input_state,
            blocking_prompt: decision.blocking_prompt,
            background_working: decision.background_working,
            brief_idle_confirmed: decision.brief_idle_confirmed,
            update_dialog_skipped: decision.update_dialog_skipped,
            reported: true,
            safe_for_post_start_once: decision.safe_for_post_start_once,
            child_agent,
            native_parent: parent.map(|p| p.pane_id.clone()),
        })
    }
}

impl HerdrAdapter {
    fn send_keys(
        &self,
        session: &WorkspaceSession,
        pane_id: &str,
        keys: &[&str],
    ) -> HostResult<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut argv: Vec<&str> = Vec::with_capacity(keys.len() + 3);
        argv.push("agent");
        argv.push("send-keys");
        argv.push(pane_id);
        argv.extend(keys.iter().copied());
        self.call_with_timeout(Some(session), &argv, INSPECT_TIMEOUT)
            .map_err(|boxed| boxed.1.with_stage("host").with_target(pane_id))?;
        Ok(())
    }

    fn inspect_addr_after_inconclusive(
        &self,
        target: &HostAddress,
    ) -> (Option<i64>, Option<String>) {
        match self.inspect(target, 0) {
            Ok(agent) => {
                let seq = agent.raw.get("state_change_seq").and_then(Value::as_i64);
                (seq, Some(agent.status))
            }
            Err(_) => (None, None),
        }
    }

    fn rename_pane(&self, session: &WorkspaceSession, pane_id: &str, name: &str) -> HostResult<()> {
        let bin = self.bin()?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !session.endpoint.is_empty() {
            extra.push(("HERDR_SOCKET_PATH", &session.endpoint));
        }
        let out = run_host_command(
            bin,
            &["agent", "rename", pane_id, name],
            &self.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        )?;
        if out.status == Some(0) {
            return Ok(());
        }
        Err(classify_herdr_error(&out.stderr).with_stage("card"))
    }

    fn auto_name_pane(
        &self,
        session: &WorkspaceSession,
        pane_id: &str,
        candidates: &[String],
    ) -> HostResult<String> {
        let bin = self.bin()?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !session.endpoint.is_empty() {
            extra.push(("HERDR_SOCKET_PATH", &session.endpoint));
        }
        for cand in candidates {
            let out = run_host_command(
                bin,
                &["agent", "rename", pane_id, cand],
                &self.exec_env,
                &extra,
                None,
                INSPECT_TIMEOUT,
                &self.limiter,
            )?;
            if out.status == Some(0) {
                return Ok(cand.clone());
            }
            let code = serde_json::from_str::<Value>(out.stderr.trim())
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .and_then(|e| e.get("code"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            if code.as_deref() == Some("agent_name_taken") {
                continue;
            }
            return Err(classify_herdr_error(&out.stderr));
        }
        Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "Automatic naming failed (all candidate names are taken); set one with --full-name.",
        )
        .with_stage("card")
        .with_host("herdr"))
    }

    fn inspect_after_inconclusive(
        &self,
        target: &VerifiedInstance,
    ) -> (Option<i64>, Option<String>) {
        let addr = HostAddress {
            session: target.session.clone(),
            pane_id: target.pane_id.clone(),
        };
        match self.inspect(&addr, 0) {
            Ok(agent) => {
                let seq = agent.raw.get("state_change_seq").and_then(Value::as_i64);
                (seq, Some(agent.status))
            }
            Err(_) => (None, None),
        }
    }
}

/// Strictly validate a live `herdr:codex` native `agent_session` object (ruling #82 §①):
/// requires `agent == "codex"`, `agent_session.agent == "codex"`, `agent_session.source == "herdr:codex"`,
/// `agent_session.kind == "id"`, and a non-empty `agent_session.value`.
fn verified_herdr_codex_session(val: &Value) -> Option<&str> {
    if val.get("agent").and_then(Value::as_str) != Some("codex") {
        return None;
    }
    let sess = val.get("agent_session")?.as_object()?;
    if sess.get("agent").and_then(Value::as_str) != Some("codex") {
        return None;
    }
    if sess.get("source").and_then(Value::as_str) != Some("herdr:codex") {
        return None;
    }
    if sess.get("kind").and_then(Value::as_str) != Some("id") {
        return None;
    }
    sess.get("value")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Canonicalize an agent identifier for comparing `agent_session.agent` with a pane's `agent`.
fn canonical_session_agent(raw: &str) -> String {
    let hyphenated = raw.trim().to_ascii_lowercase().replace('_', "-");
    recognize_agent_name(&hyphenated)
        .map(str::to_string)
        .unwrap_or(hyphenated)
}

/// Strictly validate a non-Codex live `herdr` `agent_session` object in production (MF-05):
/// requires non-empty `value`, `kind == "id"`, `source` starting with `"herdr:"` (and not the
/// synthetic mock `"herdr:agent_session"`), and `agent` matching the pane's canonical agent kind.
fn verified_herdr_non_codex_session<'a>(
    val: &'a Value,
    pane_kind: &str,
) -> Option<(&'a str, &'a str)> {
    let sess = val.get("agent_session")?.as_object()?;
    let sess_agent = sess
        .get("agent")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    let source = sess
        .get("source")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    let kind = sess.get("kind").and_then(Value::as_str)?;
    let value = sess
        .get("value")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    if !source.starts_with("herdr:") || source == "herdr:agent_session" {
        return None;
    }
    if kind != "id" {
        return None;
    }
    if canonical_session_agent(sess_agent) != canonical_session_agent(pane_kind) {
        return None;
    }
    Some((value, source))
}

/// Minimal offline mock fixture form (`{"value":"sess-1"}` or
/// `{"value":"sess-1","source":"herdr:agent_session"}` with no `agent`/`kind`).
/// Allowed ONLY when `test_mode == true` (MF-05).
fn minimal_mock_session_value(sess: &serde_json::Map<String, Value>) -> Option<(&str, &str)> {
    let val = sess
        .get("value")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    let has_agent = sess.contains_key("agent");
    let has_kind = sess.contains_key("kind");
    let source = sess.get("source").and_then(Value::as_str);
    if !has_agent && !has_kind && matches!(source, None | Some("herdr:agent_session")) {
        return Some((val, source.unwrap_or("herdr:agent_session")));
    }
    None
}

/// True when a Codex agent carries an `agent_session` field that violates the `herdr:codex`
/// schema (wrong/missing agent, source, kind, empty value, or non-object).
/// Minimal offline test fixtures are permitted ONLY when `test_mode == true` (MF-05).
fn has_malformed_codex_session(val: &Value, test_mode: bool) -> bool {
    let Some(raw_sess) = val.get("agent_session") else {
        return false;
    };
    if raw_sess.is_null() {
        return false;
    }
    let Some(sess) = raw_sess.as_object() else {
        return true;
    };
    if verified_herdr_codex_session(val).is_some() {
        return false;
    }
    if test_mode && minimal_mock_session_value(sess).is_some() {
        return false;
    }
    true
}

/// Disambiguate a Codex caller on herdr per rulings Q12 & ruling #82 §① (strict production mode).
pub fn resolve_codex_caller(agents: &[HostAgent], thread_id: &str) -> HostResult<HostAgent> {
    resolve_codex_caller_with_mode(agents, thread_id, false)
}

/// Disambiguate a Codex caller on herdr per rulings Q12 & ruling #82 §①:
///
/// Always scans ALL Codex panes and checks ALL conflicts BEFORE returning:
/// 1. Exact host-verified `herdr:codex` `agent_session.value == thread_id` (works even when `idle`):
///    - Rejects duplicate session matches (`>1` pane).
///    - Rejects same-pane `tokens.sid` conflict (non-empty `sid != thread_id`).
///    - Rejects cross-pane `tokens.sid` conflict (another pane holds `sid == thread_id`).
/// 2. Otherwise exact unique `tokens.sid == thread_id`:
///    - Rejects duplicate `sid` claims.
///    - Rejects if that pane has a verified `agent_session` pointing to a DIFFERENT thread,
///      or a malformed `agent_session`.
/// 3. Otherwise initial claim ONLY if there is exactly one `working` unclaimed Codex pane
///    (empty `tokens.sid` — name changes never invalidate a live claim — and no conflicting or
///    malformed `agent_session`).
/// 4. Otherwise fails closed with `IdentityAmbiguous`.
fn resolve_codex_caller_with_mode(
    agents: &[HostAgent],
    thread_id: &str,
    test_mode: bool,
) -> HostResult<HostAgent> {
    if thread_id.is_empty() {
        return Err(
            PatmatError::new(ErrorCode::IdentityAmbiguous, "Codex thread_id is empty")
                .with_stage("identity")
                .with_host("herdr"),
        );
    }

    let codex: Vec<&HostAgent> = agents.iter().filter(|a| a.kind == "codex").collect();

    let session_matches: Vec<&HostAgent> = codex
        .iter()
        .copied()
        .filter(|a| verified_herdr_codex_session(&a.raw) == Some(thread_id))
        .collect();
    let sid_matches: Vec<&HostAgent> = codex
        .iter()
        .copied()
        .filter(|a| token_str(&a.raw, "sid") == Some(thread_id))
        .collect();

    // Check 1: Host-verified `herdr:codex` agent_session binding (full conflict scan first).
    if session_matches.len() > 1 {
        return Err(PatmatError::new(
            ErrorCode::IdentityAmbiguous,
            format!("multiple Codex panes report agent_session {thread_id}"),
        )
        .with_stage("identity")
        .with_host("herdr"));
    }
    if session_matches.len() == 1 {
        let pane = session_matches[0];
        if let Some(pane_sid) = token_str(&pane.raw, "sid").filter(|s| !s.is_empty()) {
            if pane_sid != thread_id {
                return Err(PatmatError::new(
                    ErrorCode::IdentityAmbiguous,
                    format!(
                        "pane {} reports agent_session {thread_id} but holds conflicting sid {pane_sid}",
                        pane.pane_id
                    ),
                )
                .with_stage("identity")
                .with_host("herdr"));
            }
        }
        if sid_matches
            .iter()
            .any(|other| other.pane_id != pane.pane_id)
        {
            return Err(PatmatError::new(
                ErrorCode::IdentityAmbiguous,
                format!(
                    "thread {thread_id} matches agent_session on {} but tokens.sid on another pane",
                    pane.pane_id
                ),
            )
            .with_stage("identity")
            .with_host("herdr"));
        }
        return Ok(pane.clone());
    }

    // Check 2: Existing `tokens.sid` binding (reject duplicates and session contradictions).
    if sid_matches.len() > 1 {
        return Err(PatmatError::new(
            ErrorCode::IdentityAmbiguous,
            format!("multiple Codex panes claim thread {thread_id}"),
        )
        .with_stage("identity")
        .with_host("herdr"));
    }
    if sid_matches.len() == 1 {
        let pane = sid_matches[0];
        if has_malformed_codex_session(&pane.raw, test_mode) {
            return Err(PatmatError::new(
                ErrorCode::IdentityAmbiguous,
                format!(
                    "pane {} has a malformed agent_session; refusing weak sid fallback",
                    pane.pane_id
                ),
            )
            .with_stage("identity")
            .with_host("herdr"));
        }
        if let Some(other_sess) = verified_herdr_codex_session(&pane.raw) {
            if other_sess != thread_id {
                return Err(PatmatError::new(
                    ErrorCode::IdentityAmbiguous,
                    format!(
                        "pane {} holds sid {thread_id} but verified agent_session points to {other_sess}",
                        pane.pane_id
                    ),
                )
                .with_stage("identity")
                .with_host("herdr"));
            }
        }
        return Ok(pane.clone());
    }

    // Check 3: Initial claim on sole working unclaimed Codex pane (name change NEVER invalidates
    // an existing non-empty `sid`; panes with malformed or other verified sessions are excluded).
    let free: Vec<&HostAgent> = codex
        .iter()
        .copied()
        .filter(|a| a.status == "working")
        .filter(|a| {
            let sid = token_str(&a.raw, "sid").unwrap_or("");
            sid.is_empty()
                && !has_malformed_codex_session(&a.raw, test_mode)
                && verified_herdr_codex_session(&a.raw).is_none()
        })
        .collect();

    if free.len() == 1 {
        return Ok(free[0].clone());
    }

    Err(PatmatError::new(
        ErrorCode::IdentityAmbiguous,
        "Cannot tell which pane this Codex session is in: several Codex sessions are working at once or another live thread holds the pane.",
    )
    .with_stage("identity")
    .with_host("herdr"))
}

fn parse_herdr_agent(val: &Value, test_mode: bool) -> Option<HostAgent> {
    let pane_id = val.get("pane_id")?.as_str()?.to_string();
    let raw_kind = val.get("agent").and_then(Value::as_str).unwrap_or("agent");
    // Shell exclusion safety even if a host ever reports a shell name.
    if is_shell_name(raw_kind) {
        return None;
    }
    let kind_norm = raw_kind.trim().to_ascii_lowercase().replace('_', "-");
    let kind = recognize_agent_name(&kind_norm)
        .map(str::to_string)
        .unwrap_or_else(|| raw_kind.to_string());
    let status =
        normalize_host_agent_status(val.get("agent_status").and_then(Value::as_str)).to_string();
    let name = val
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Incarnation extraction (rulings Q11, ruling #82 §② & MF-05):
    // - For Codex: bare `terminal_id` without verified `agent_session` yields `None`
    //   (`identity_verified = false`, read-only discovery only).
    // - Verified `herdr:codex` session binds deterministic `v1:<terminal_id>:<uuid>` when
    //   `terminal_id` is present so BOTH `/new` session change and terminal replacement are caught.
    // - Minimal mock `agent_session` fixtures are accepted ONLY when `test_mode == true`.
    let incarnation = extract_herdr_incarnation(val, &kind, test_mode);
    let identity_verified = incarnation.is_some();

    let mut raw = val.clone();
    if let Some(obj) = raw.as_object_mut() {
        if raw_kind != kind {
            obj.insert("agent".into(), Value::String(kind.clone()));
        }
        if obj
            .get("agent_status")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("error"))
        {
            obj.insert("agent_status".into(), Value::String(status.clone()));
        }
    }

    Some(HostAgent {
        pane_id,
        name,
        kind,
        status,
        incarnation,
        listed: true,
        identity_verified,
        delivery_eligible: true,
        raw,
    })
}

/// Incarnation `kind` persisted for a freshly spawned pre-turn-1 `herdr` `codex` child before
/// `herdr:codex` reports its first conversation `agent_session`.
pub const HERDR_SPAWN_TERMINAL_KIND: &str = "host_terminal";

/// Incarnation `source` distinguishing a spawn-time terminal-scoped `herdr` `codex` placeholder
/// from a verified `herdr:codex` session incarnation.
pub const HERDR_SPAWN_TERMINAL_SOURCE: &str = "herdr:spawn_terminal";

/// Extract a terminal-scoped spawn placeholder incarnation ONLY for a clean pre-turn-1 `herdr`
/// `codex` agent:
/// - `agent.listed == true`, `!agent.identity_verified`, `agent.incarnation.is_none()`
/// - `agent.kind == "codex"` and `raw.agent == "codex"`
/// - `raw.agent_session` is absent or JSON `null` (NEVER malformed per MF-05!)
/// - `raw.terminal_id` is a non-empty string (`term_X`)
///
/// NOTE: `extract_herdr_incarnation` intentionally keeps returning `None` (`identity_verified = false`)
/// so `ask`/`tell`/`reply`/`card`/`manage ask` remain fail-closed (Ruling #82 §②). This helper is
/// used SOLELY for `spawn` child binding, pre-turn-1 roster preservation, and parent `dismiss`.
pub fn herdr_codex_spawn_terminal_incarnation(agent: &HostAgent) -> Option<Incarnation> {
    if !agent.listed || agent.identity_verified || agent.incarnation.is_some() {
        return None;
    }
    if agent.kind != "codex" || agent.raw.get("agent").and_then(Value::as_str) != Some("codex") {
        return None;
    }
    if !matches!(agent.raw.get("agent_session"), None | Some(Value::Null)) {
        return None;
    }
    let tid = agent
        .raw
        .get("terminal_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    Some(Incarnation {
        kind: HERDR_SPAWN_TERMINAL_KIND.into(),
        value: tid.to_string(),
        source: HERDR_SPAWN_TERMINAL_SOURCE.into(),
    })
}

fn extract_herdr_incarnation(val: &Value, kind: &str, test_mode: bool) -> Option<Incarnation> {
    let terminal_id = val
        .get("terminal_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    if kind == "codex" {
        if has_malformed_codex_session(val, test_mode) {
            return None;
        }
        if let Some(sess_val) = verified_herdr_codex_session(val) {
            let encoded = match terminal_id {
                Some(tid) => format!("v1:{tid}:{sess_val}"),
                None => sess_val.to_string(),
            };
            return Some(Incarnation {
                kind: "host_session".into(),
                value: encoded,
                source: "herdr:codex".into(),
            });
        }
        // Minimal offline fixture compatibility ONLY when `test_mode == true` (MF-05).
        if test_mode {
            if let Some(sess) = val.get("agent_session").and_then(Value::as_object) {
                if let Some((v, source)) = minimal_mock_session_value(sess) {
                    let encoded = match terminal_id {
                        Some(tid) => format!("v1:{tid}:{v}"),
                        None => v.to_string(),
                    };
                    return Some(Incarnation {
                        kind: "host_session".into(),
                        value: encoded,
                        source: source.to_string(),
                    });
                }
            }
        }
        // Ruling #82 §②: bare `terminal_id` alone is NEVER a verified Codex incarnation!
        return None;
    }

    if let Some(raw_sess) = val.get("agent_session").filter(|v| !v.is_null()) {
        if let Some((v, source)) = verified_herdr_non_codex_session(val, kind) {
            return Some(Incarnation {
                kind: "host_session".into(),
                value: v.to_string(),
                source: source.to_string(),
            });
        }
        if test_mode {
            if let Some(sess) = raw_sess.as_object() {
                if let Some((v, source)) = minimal_mock_session_value(sess) {
                    return Some(Incarnation {
                        kind: "host_session".into(),
                        value: v.to_string(),
                        source: source.to_string(),
                    });
                }
            }
        }
        // MF-05: reject malformed/wrong-agent/wrong-source/wrong-kind `agent_session` in
        // production instead of silently falling back to weaker evidence.
        return None;
    }

    if let Some(tid) = terminal_id {
        return Some(Incarnation {
            kind: "host_terminal".into(),
            value: tid.to_string(),
            source: "herdr:terminal_id".into(),
        });
    }
    None
}

fn token_str<'a>(val: &'a Value, key: &str) -> Option<&'a str> {
    val.get("tokens")?.get(key)?.as_str()
}

fn normalize_path_str(path: &str) -> String {
    normalize_socket_path(path)
}

fn classify_herdr_error(stderr: &str) -> PatmatError {
    classify_herdr_error_with_code(stderr).1
}

fn classify_herdr_error_with_code(stderr: &str) -> (Option<String>, PatmatError) {
    if let Ok(v) = serde_json::from_str::<Value>(stderr.trim()) {
        let raw_code = v
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let raw_msg = v
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or(stderr.trim());
        let host_code = sanitize_host_error_code(raw_code);
        let safe_msg =
            controlled_host_error_summary(HostKind::Herdr, host_code.as_deref(), raw_msg);
        let err = classify_host_error(HostKind::Herdr, host_code.as_deref(), &safe_msg);
        return (host_code, err);
    }
    let safe_msg = controlled_host_error_summary(HostKind::Herdr, None, stderr.trim());
    (None, classify_host_error(HostKind::Herdr, None, &safe_msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mk_codex(
        pane: &str,
        name: Option<&str>,
        status: &str,
        sid: Option<&str>,
        tname: Option<&str>,
    ) -> HostAgent {
        let mut tokens = serde_json::Map::new();
        if let Some(s) = sid {
            tokens.insert("sid".into(), json!(s));
        }
        if let Some(t) = tname {
            tokens.insert("name".into(), json!(t));
        }
        let raw = json!({
            "pane_id": pane,
            "name": name,
            "agent": "codex",
            "agent_status": status,
            "tokens": Value::Object(tokens),
        });
        parse_herdr_agent(&raw, false).unwrap()
    }

    #[test]
    fn codex_disambiguation_matches_bound_thread_and_never_steals_live_claim() {
        let agents = vec![
            mk_codex("w1:p1", Some("a"), "working", Some("t-a"), Some("a")),
            mk_codex("w1:p2", Some("b"), "idle", Some("t-b"), Some("b")),
        ];
        assert_eq!(
            resolve_codex_caller(&agents, "t-b").unwrap().pane_id,
            "w1:p2"
        );
        // Unknown thread t-c must NOT steal w1:p1's live claim even though w1:p1 is the sole busy pane!
        let err = resolve_codex_caller(&agents, "t-c").unwrap_err();
        assert_eq!(err.code, ErrorCode::IdentityAmbiguous);
    }

    #[test]
    fn codex_duplicate_sid_fails_closed() {
        let agents = vec![
            mk_codex("w1:p1", Some("a"), "working", Some("dup"), Some("a")),
            mk_codex("w1:p2", Some("b"), "working", Some("dup"), Some("b")),
        ];
        let err = resolve_codex_caller(&agents, "dup").unwrap_err();
        assert_eq!(err.code, ErrorCode::IdentityAmbiguous);
    }

    #[test]
    fn codex_initial_claim_succeeds_for_sole_working_unclaimed_and_rejects_multiple() {
        let single = vec![
            mk_codex("w1:p1", None, "working", None, None),
            mk_codex("w1:p2", Some("other"), "idle", None, None),
        ];
        assert_eq!(
            resolve_codex_caller(&single, "t-new").unwrap().pane_id,
            "w1:p1"
        );

        let multiple = vec![
            mk_codex("w1:p1", None, "working", None, None),
            mk_codex("w1:p2", None, "working", None, None),
        ];
        assert_eq!(
            resolve_codex_caller(&multiple, "t-new").unwrap_err().code,
            ErrorCode::IdentityAmbiguous
        );
    }

    fn mk_codex_full(
        pane: &str,
        name: Option<&str>,
        status: &str,
        sid: Option<&str>,
        terminal_id: Option<&str>,
        agent_session: Option<Value>,
    ) -> HostAgent {
        let mut tokens = serde_json::Map::new();
        if let Some(s) = sid {
            tokens.insert("sid".into(), json!(s));
        }
        if let Some(n) = name {
            tokens.insert("name".into(), json!(n));
        }
        let mut obj = serde_json::Map::new();
        obj.insert("pane_id".into(), json!(pane));
        obj.insert("name".into(), json!(name));
        obj.insert("agent".into(), json!("codex"));
        obj.insert("agent_status".into(), json!(status));
        obj.insert("tokens".into(), Value::Object(tokens));
        if let Some(tid) = terminal_id {
            obj.insert("terminal_id".into(), json!(tid));
        }
        if let Some(sess) = agent_session {
            obj.insert("agent_session".into(), sess);
        }
        parse_herdr_agent(&Value::Object(obj), false).unwrap()
    }

    fn valid_codex_sess(uuid: &str) -> Value {
        json!({
            "agent": "codex",
            "source": "herdr:codex",
            "kind": "id",
            "value": uuid,
        })
    }

    #[test]
    fn ruling_82_codex_session_priority_conflict_matrix_and_incarnation() {
        // 1. Unique valid herdr:codex session resolves even when status == "idle" and sid is absent!
        let a_idle = mk_codex_full(
            "w1:p1",
            Some("a"),
            "idle",
            None,
            Some("term_1"),
            Some(valid_codex_sess("uuid-a")),
        );
        let b_working = mk_codex_full(
            "w1:p2",
            Some("b"),
            "working",
            None,
            Some("term_2"),
            Some(valid_codex_sess("uuid-b")),
        );
        assert_eq!(
            resolve_codex_caller(&[a_idle.clone(), b_working.clone()], "uuid-a")
                .unwrap()
                .pane_id,
            "w1:p1"
        );
        // Incarnation binds BOTH terminal_id and session UUID deterministically.
        assert_eq!(
            a_idle.incarnation.as_ref().unwrap().value,
            "v1:term_1:uuid-a"
        );
        assert!(a_idle.identity_verified);

        // 2. Duplicate agent_session UUID across two panes -> IdentityAmbiguous.
        let dup = mk_codex_full(
            "w1:p3",
            Some("c"),
            "idle",
            None,
            Some("term_3"),
            Some(valid_codex_sess("uuid-a")),
        );
        assert_eq!(
            resolve_codex_caller(&[a_idle.clone(), dup], "uuid-a")
                .unwrap_err()
                .code,
            ErrorCode::IdentityAmbiguous
        );

        // 3. Same-pane conflict: agent_session == uuid-a, tokens.sid == uuid-other -> IdentityAmbiguous.
        let same_pane_conflict = mk_codex_full(
            "w1:p1",
            Some("a"),
            "idle",
            Some("uuid-other"),
            Some("term_1"),
            Some(valid_codex_sess("uuid-a")),
        );
        assert_eq!(
            resolve_codex_caller(&[same_pane_conflict], "uuid-a")
                .unwrap_err()
                .code,
            ErrorCode::IdentityAmbiguous
        );

        // 4. Cross-pane conflict: pane A has agent_session == uuid-a, pane B has sid == uuid-a -> IdentityAmbiguous.
        let cross_b = mk_codex_full(
            "w1:p2",
            Some("b"),
            "idle",
            Some("uuid-a"),
            Some("term_2"),
            None,
        );
        assert_eq!(
            resolve_codex_caller(&[a_idle.clone(), cross_b], "uuid-a")
                .unwrap_err()
                .code,
            ErrorCode::IdentityAmbiguous
        );

        // 5. sid matches pane, but pane's verified agent_session points to another thread -> IdentityAmbiguous.
        let sid_mismatch = mk_codex_full(
            "w1:p1",
            Some("a"),
            "idle",
            Some("uuid-old"),
            Some("term_1"),
            Some(valid_codex_sess("uuid-new")),
        );
        assert_eq!(
            resolve_codex_caller(&[sid_mismatch], "uuid-old")
                .unwrap_err()
                .code,
            ErrorCode::IdentityAmbiguous
        );

        // 6. Malformed / wrong-source / wrong-agent / wrong-kind agent_session -> rejected & identity_verified=false.
        for bad_sess in [
            json!({"agent": "claude", "source": "herdr:codex", "kind": "id", "value": "uuid-x"}),
            json!({"agent": "codex", "source": "patmat", "kind": "id", "value": "uuid-x"}),
            json!({"agent": "codex", "source": "herdr:codex", "kind": "title", "value": "uuid-x"}),
            json!({"agent": "codex", "source": "herdr:codex", "kind": "id", "value": ""}),
            json!("not-an-object"),
        ] {
            let bad = mk_codex_full(
                "w1:p1",
                Some("a"),
                "working",
                Some("uuid-x"),
                Some("term_1"),
                Some(bad_sess),
            );
            assert!(!bad.identity_verified);
            assert!(bad.incarnation.is_none());
            assert_eq!(
                resolve_codex_caller(&[bad], "uuid-x").unwrap_err().code,
                ErrorCode::IdentityAmbiguous
            );
        }

        // 7. Bare terminal_id without agent_session on Codex -> listed read-only, identity_verified=false!
        let bare = mk_codex_full("w1:p9", Some("cold"), "idle", None, Some("term_9"), None);
        assert!(bare.listed);
        assert!(!bare.identity_verified);
        assert!(bare.incarnation.is_none());

        // 8. Name change alone must NOT allow another thread to steal an existing non-empty `sid`!
        let renamed_raw = json!({
            "pane_id": "w1:p1",
            "name": "renamed-a",
            "agent": "codex",
            "agent_status": "working",
            "tokens": {"sid": "uuid-owner", "name": "old-name-a"},
        });
        let renamed = parse_herdr_agent(&renamed_raw, false).unwrap();
        assert_eq!(
            resolve_codex_caller(&[renamed], "uuid-thief")
                .unwrap_err()
                .code,
            ErrorCode::IdentityAmbiguous
        );
    }

    #[test]
    fn mf05_production_rejects_minimal_agent_session_for_codex_and_non_codex() {
        // Production (test_mode=false): Codex with minimal {"value":"other-thread"} + tokens.sid
        // MUST fail closed (malformed agent_session cannot bypass via weak sid!).
        let codex_minimal_raw = json!({
            "pane_id": "w1:p1",
            "name": "cx",
            "agent": "codex",
            "agent_status": "idle",
            "terminal_id": "term_1",
            "agent_session": {"value": "other-thread"},
            "tokens": {"sid": "thread-A"},
        });
        let codex_prod = parse_herdr_agent(&codex_minimal_raw, false).unwrap();
        assert!(!codex_prod.identity_verified);
        assert!(codex_prod.incarnation.is_none());
        assert_eq!(
            resolve_codex_caller(&[codex_prod], "thread-A")
                .unwrap_err()
                .code,
            ErrorCode::IdentityAmbiguous
        );

        // In test_mode=true, offline mock minimal fixture remains accepted.
        let codex_test = parse_herdr_agent(&codex_minimal_raw, true).unwrap();
        assert!(codex_test.identity_verified);
        assert!(codex_test.incarnation.is_some());

        // Production (test_mode=false): Non-Codex with missing/wrong agent/source/kind MUST be rejected.
        for bad_sess in [
            json!({"value": "sess-1"}),
            json!({"value": "sess-1", "source": "herdr:agent_session"}),
            json!({"agent": "codex", "source": "herdr:claude", "kind": "id", "value": "sess-1"}),
            json!({"agent": "claude", "source": "patmat", "kind": "id", "value": "sess-1"}),
            json!({"agent": "claude", "source": "herdr:claude", "kind": "title", "value": "sess-1"}),
        ] {
            let raw = json!({
                "pane_id": "w1:p2",
                "name": "cl",
                "agent": "claude",
                "agent_status": "idle",
                "terminal_id": "term_2",
                "agent_session": bad_sess,
            });
            let a = parse_herdr_agent(&raw, false).unwrap();
            assert!(
                !a.identity_verified,
                "must reject malformed non-codex session {bad_sess}"
            );
            assert!(a.incarnation.is_none());
        }

        // Valid production non-Codex sessions (including agy / antigravity_cli) are accepted.
        let claude_ok = parse_herdr_agent(
            &json!({
                "pane_id": "w1:p3", "name": "cl", "agent": "claude", "agent_status": "idle",
                "agent_session": {"agent": "claude", "source": "herdr:claude", "kind": "id", "value": "uuid-c1"}
            }),
            false,
        )
        .unwrap();
        assert!(claude_ok.identity_verified);
        assert_eq!(claude_ok.incarnation.unwrap().value, "uuid-c1");

        let agy_ok = parse_herdr_agent(
            &json!({
                "pane_id": "w1:p4", "name": "ag", "agent": "agy", "agent_status": "idle",
                "agent_session": {"agent": "antigravity_cli", "source": "herdr:antigravity_cli", "kind": "id", "value": "uuid-a1"}
            }),
            false,
        )
        .unwrap();
        assert!(agy_ok.identity_verified);
        assert_eq!(agy_ok.incarnation.unwrap().value, "uuid-a1");
    }

    #[cfg(unix)]
    #[test]
    fn mf06_herdr_dismiss_fails_closed_when_tab_id_missing_or_panes_mismatch() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_herdr = dir.path().join("herdr");
        let tab_resp_file = dir.path().join("tab_resp.json");
        let cmd_log = dir.path().join("herdr.log");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ \"$1\" = tab ] && [ \"$2\" = get ]; then\n  cat '{}'\n  exit 0\nfi\nprintf '{{\"result\":{{\"ok\":true}}}}\\n'\n",
            cmd_log.display(),
            tab_resp_file.display(),
        );
        std::fs::write(&mock_herdr, script).unwrap();
        std::fs::set_permissions(&mock_herdr, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: Some(mock_herdr),
            hc_bin: None,
        };
        let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        let child = VerifiedInstance {
            instance_id: "inst_c".into(),
            session: WorkspaceSession {
                host: HostKind::Herdr,
                session_name: "default".into(),
                endpoint: "/tmp/test.sock".into(),
                host_generation: "logical:/tmp/test.sock".into(),
            },
            pane_id: "w1:p99".into(),
            kind: "claude".into(),
            incarnation: Incarnation {
                kind: "host_session".into(),
                value: "s1".into(),
                source: "herdr:claude".into(),
            },
        };

        // Case 1: current_tab_id is None (child tab unknown) -> MUST close pane only, NOT tab!
        std::fs::write(
            &tab_resp_file,
            r#"{"result":{"tab":{"tab_id":"tab-1","pane_count":1}}}"#,
        )
        .unwrap();
        std::fs::write(&cmd_log, "").unwrap();
        let ev1 = adapter
            .dismiss(
                &child,
                &DismissSpec {
                    force: false,
                    created_tab_id: Some("tab-1".into()),
                    current_tab_id: None,
                },
            )
            .unwrap();
        assert!(!ev1.closed_tab);
        let log1 = std::fs::read_to_string(&cmd_log).unwrap();
        assert!(log1.contains("pane close w1:p99"));
        assert!(!log1.contains("tab close"));

        // Case 2: sibling result.panes lists a different pane -> MUST close pane only, NOT tab!
        std::fs::write(
            &tab_resp_file,
            r#"{"result":{"tab":{"tab_id":"tab-1","pane_count":1},"panes":[{"pane_id":"w1:p2"}]}}"#,
        )
        .unwrap();
        std::fs::write(&cmd_log, "").unwrap();
        let ev2 = adapter
            .dismiss(
                &child,
                &DismissSpec {
                    force: false,
                    created_tab_id: Some("tab-1".into()),
                    current_tab_id: Some("tab-1".into()),
                },
            )
            .unwrap();
        assert!(!ev2.closed_tab);
        let log2 = std::fs::read_to_string(&cmd_log).unwrap();
        assert!(log2.contains("pane close w1:p99"));
        assert!(!log2.contains("tab close"));

        // Case 3: current_tab_id == created_tab_id, pane_count == 1, and result.panes == [child] -> closes tab!
        std::fs::write(
            &tab_resp_file,
            r#"{"result":{"tab":{"tab_id":"tab-1","pane_count":1},"panes":[{"pane_id":"w1:p99"}]}}"#,
        )
        .unwrap();
        std::fs::write(&cmd_log, "").unwrap();
        let ev3 = adapter
            .dismiss(
                &child,
                &DismissSpec {
                    force: false,
                    created_tab_id: Some("tab-1".into()),
                    current_tab_id: Some("tab-1".into()),
                },
            )
            .unwrap();
        assert!(ev3.closed_tab);
        assert_eq!(ev3.closed_tab_id.as_deref(), Some("tab-1"));
        let log3 = std::fs::read_to_string(&cmd_log).unwrap();
        assert!(log3.contains("tab close tab-1"));
    }

    #[test]
    fn mf13_herdr_deliver_propagates_pre_dispatch_busy_and_spawn_errors() {
        let dir = tempfile::tempdir().unwrap();
        let target = VerifiedInstance {
            instance_id: "inst_t".into(),
            session: WorkspaceSession {
                host: HostKind::Herdr,
                session_name: "default".into(),
                endpoint: "/tmp/test.sock".into(),
                host_generation: "logical:/tmp/test.sock".into(),
            },
            pane_id: "w1:p2".into(),
            kind: "claude".into(),
            incarnation: Incarnation {
                kind: "host_session".into(),
                value: "s1".into(),
                source: "herdr:claude".into(),
            },
        };
        let envl = Envelope {
            marker: "[pat&mat ask a1]".into(),
            text: "hi".into(),
            seq_before: None,
            target_label: "db".into(),
        };

        // Pre-dispatch Busy (zero limiter slots) -> Err(Busy), NOT DeliveryUnknown.
        let env_busy = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: Some(PathBuf::from("/usr/bin/true")),
            hc_bin: None,
        };
        let busy_adapter = HerdrAdapter::new(env_busy, Arc::new(SubprocessLimiter::new(0)), false);
        let err = busy_adapter.deliver(&target, &envl).unwrap_err();
        assert_eq!(err.code, ErrorCode::Busy);
        assert_eq!(err.delivery, Some(DeliveryCertainty::Failed));

        // Pre-spawn HostUnavailable (missing executable) -> Err(HostUnavailable), NOT DeliveryUnknown.
        let env_missing = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: Some(dir.path().join("no-such-herdr")),
            hc_bin: None,
        };
        let missing_adapter =
            HerdrAdapter::new(env_missing, Arc::new(SubprocessLimiter::new(4)), false);
        let err = missing_adapter.deliver(&target, &envl).unwrap_err();
        assert_eq!(err.code, ErrorCode::HostUnavailable);
        assert_eq!(err.delivery, Some(DeliveryCertainty::Failed));
    }

    #[cfg(unix)]
    #[test]
    fn p1_herdr_multi_session_same_pane_without_socket_refuses_to_guess() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sock_default = dir.path().join("herdr-default.sock");
        let sock_work = dir.path().join("herdr-work.sock");
        std::fs::write(&sock_default, "").unwrap();
        std::fs::write(&sock_work, "").unwrap();
        let canon_default = std::fs::canonicalize(&sock_default)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let canon_work = std::fs::canonicalize(&sock_work)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let sessions_file = dir.path().join("sessions.json");
        let mock_herdr = dir.path().join("herdr");
        let script = format!(
            r#"#!/bin/sh
case "$1" in
  session)
    cat '{sessions}'
    ;;
  agent)
    if [ "$2" = list ]; then
      if [ "${{HERDR_SOCKET_PATH:-}}" = "{sock_w}" ]; then
        printf '{{"result":{{"agents":[{{"pane_id":"w1:p1","name":"bob","agent":"claude","agent_status":"idle","terminal_id":"term_w1","agent_session":{{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-bob"}},"tokens":{{"name":"bob"}}}}]}}}}\n'
      else
        printf '{{"result":{{"agents":[{{"pane_id":"w1:p1","name":"alice","agent":"claude","agent_status":"idle","terminal_id":"term_d1","agent_session":{{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-alice"}},"tokens":{{"name":"alice"}}}}]}}}}\n'
      fi
    fi
    ;;
esac
"#,
            sessions = sessions_file.display(),
            sock_w = canon_work,
        );
        std::fs::write(&mock_herdr, script).unwrap();
        std::fs::set_permissions(&mock_herdr, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: Some(mock_herdr),
            hc_bin: None,
        };
        let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);

        // Case 1: Two running sessions (`default` + `work`) share pane `w1:p1`; caller lacks
        // `HERDR_SOCKET_PATH` -> MUST fail closed with `IdentityAmbiguous` (never guess `default`!).
        std::fs::write(
            &sessions_file,
            json!({
                "sessions": [
                    {"name": "default", "running": true, "socket_path": canon_default},
                    {"name": "work", "running": true, "socket_path": canon_work},
                ]
            })
            .to_string(),
        )
        .unwrap();
        let no_sock_claims = CallerClaims {
            host: Some(HostKind::Herdr),
            pane_id: Some("w1:p1".into()),
            ..CallerClaims::default()
        };
        let err1 = adapter
            .identify_caller(&no_sock_claims, None, 0)
            .unwrap_err();
        assert_eq!(
            err1.code,
            ErrorCode::IdentityAmbiguous,
            "multi-session caller without socket must fail closed instead of picking default: {err1:?}"
        );

        // Case 2: Same multi-session setup with Codex thread_id and missing socket -> STILL fails closed.
        let codex_no_sock = CallerClaims {
            host: Some(HostKind::Herdr),
            pane_id: Some("w1:p1".into()),
            thread_id: Some("uuid-thread-1".into()),
            ..CallerClaims::default()
        };
        let err_cx = adapter
            .identify_caller(&codex_no_sock, None, 0)
            .unwrap_err();
        assert_eq!(err_cx.code, ErrorCode::IdentityAmbiguous);

        // Case 3: Supplying the exact session socket resolves `work`'s `w1:p1` (`bob`) cleanly.
        let with_work_sock = CallerClaims {
            host: Some(HostKind::Herdr),
            pane_id: Some("w1:p1".into()),
            socket_path: Some(canon_work.clone()),
            ..CallerClaims::default()
        };
        let ev_work = adapter.identify_caller(&with_work_sock, None, 0).unwrap();
        assert_eq!(ev_work.session.session_name, "work");
        assert_eq!(ev_work.agent.unwrap().name.as_deref(), Some("bob"));

        // Case 4: Two non-default sessions (`alpha` + `beta`) share pane `w1:p1`; missing socket ->
        // MUST fail closed instead of picking the first session!
        std::fs::write(
            &sessions_file,
            json!({
                "sessions": [
                    {"name": "alpha", "running": true, "socket_path": canon_default},
                    {"name": "beta", "running": true, "socket_path": canon_work},
                ]
            })
            .to_string(),
        )
        .unwrap();
        let err2 = adapter
            .identify_caller(&no_sock_claims, None, 0)
            .unwrap_err();
        assert_eq!(
            err2.code,
            ErrorCode::IdentityAmbiguous,
            "two non-default sessions without socket must not guess first session: {err2:?}"
        );

        // Case 5: Only ONE running session (`work`) -> missing socket resolves unambiguously.
        std::fs::write(
            &sessions_file,
            json!({
                "sessions": [
                    {"name": "work", "running": true, "socket_path": canon_work},
                ]
            })
            .to_string(),
        )
        .unwrap();
        let single_ev = adapter.identify_caller(&no_sock_claims, None, 0).unwrap();
        assert_eq!(single_ev.session.session_name, "work");
        assert_eq!(single_ev.agent.unwrap().name.as_deref(), Some("bob"));
    }

    #[test]
    fn herdr_codex_spawn_terminal_placeholder_accepts_only_clean_pre_turn1_and_keeps_ruling_82() {
        // 1. Clean pre-turn-1 codex (`agent_session: null` or absent + non-empty `terminal_id`):
        //    `parse_herdr_agent` STILL keeps `identity_verified == false` & `incarnation == None`
        //    (Ruling #82 §②), while `herdr_codex_spawn_terminal_incarnation` yields the terminal-
        //    scoped spawn placeholder.
        for raw in [
            json!({
                "pane_id": "w1:p2", "name": "b4child", "agent": "codex", "agent_status": "idle",
                "terminal_id": "term_6629483cc96762", "agent_session": null, "tokens": {}
            }),
            json!({
                "pane_id": "w1:p2", "name": "b4child", "agent": "codex", "agent_status": "idle",
                "terminal_id": "term_6629483cc96762", "tokens": {}
            }),
        ] {
            let agent = parse_herdr_agent(&raw, false).unwrap();
            assert!(agent.listed);
            assert!(!agent.identity_verified);
            assert!(agent.incarnation.is_none());
            assert_eq!(
                herdr_codex_spawn_terminal_incarnation(&agent),
                Some(Incarnation {
                    kind: HERDR_SPAWN_TERMINAL_KIND.into(),
                    value: "term_6629483cc96762".into(),
                    source: HERDR_SPAWN_TERMINAL_SOURCE.into(),
                })
            );
        }

        // 2. Malformed `agent_session` (MF-05) MUST be rejected even with a valid `terminal_id`!
        for bad_sess in [
            json!({"agent": "claude", "source": "herdr:codex", "kind": "id", "value": "uuid-x"}),
            json!({"agent": "codex", "source": "patmat", "kind": "id", "value": "uuid-x"}),
            json!({"agent": "codex", "source": "herdr:codex", "kind": "title", "value": "uuid-x"}),
            json!({"agent": "codex", "source": "herdr:codex", "kind": "id", "value": ""}),
            json!({"value": "minimal-only"}),
            json!("not-an-object"),
            json!(42),
            json!([]),
        ] {
            let raw = json!({
                "pane_id": "w1:p2", "name": "bad", "agent": "codex", "agent_status": "idle",
                "terminal_id": "term_1", "agent_session": bad_sess, "tokens": {}
            });
            let agent = parse_herdr_agent(&raw, false).unwrap();
            assert!(!agent.identity_verified);
            assert!(agent.incarnation.is_none());
            assert!(
                herdr_codex_spawn_terminal_incarnation(&agent).is_none(),
                "MF-05: malformed agent_session {bad_sess} must NOT fall back to spawn placeholder"
            );
        }

        // 3. Missing or empty `terminal_id` -> rejected.
        for bad_tid in [None, Some(json!(null)), Some(json!("")), Some(json!(123))] {
            let mut obj = serde_json::Map::new();
            obj.insert("pane_id".into(), json!("w1:p2"));
            obj.insert("name".into(), json!("no-tid"));
            obj.insert("agent".into(), json!("codex"));
            obj.insert("agent_status".into(), json!("idle"));
            obj.insert("agent_session".into(), Value::Null);
            if let Some(tid) = bad_tid {
                obj.insert("terminal_id".into(), tid);
            }
            let agent = parse_herdr_agent(&Value::Object(obj), false).unwrap();
            assert!(herdr_codex_spawn_terminal_incarnation(&agent).is_none());
        }

        // 4. Non-codex agent or already-verified codex or unlisted agent -> rejected.
        let claude = parse_herdr_agent(
            &json!({
                "pane_id": "w1:p3", "name": "cl", "agent": "claude", "agent_status": "idle",
                "terminal_id": "term_cl", "agent_session": null
            }),
            false,
        )
        .unwrap();
        assert!(herdr_codex_spawn_terminal_incarnation(&claude).is_none());

        let verified_codex = mk_codex_full(
            "w1:p4",
            Some("cx"),
            "idle",
            None,
            Some("term_v"),
            Some(valid_codex_sess("uuid-v")),
        );
        assert!(verified_codex.identity_verified);
        assert!(herdr_codex_spawn_terminal_incarnation(&verified_codex).is_none());

        let mut unlisted = parse_herdr_agent(
            &json!({
                "pane_id": "w1:p5", "name": "u", "agent": "codex", "agent_status": "idle",
                "terminal_id": "term_u", "agent_session": null
            }),
            false,
        )
        .unwrap();
        unlisted.listed = false;
        assert!(herdr_codex_spawn_terminal_incarnation(&unlisted).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn herdr_normalizes_error_status_and_supports_read_screen_and_interrupt() {
        use std::os::unix::fs::PermissionsExt;

        let raw = json!({
            "pane_id": "w1:p9",
            "name": "err-peer",
            "agent": "codex",
            "agent_status": "error",
            "terminal_id": "term_9",
            "agent_session": valid_codex_sess("uuid-err")
        });
        let agent = parse_herdr_agent(&raw, false).unwrap();
        assert_eq!(agent.status, "blocked");
        assert_eq!(
            agent.raw.get("agent_status").and_then(Value::as_str),
            Some("blocked")
        );

        let done_raw = json!({
            "pane_id": "w1:p10",
            "name": "done-peer",
            "agent": "codex",
            "agent_status": "done",
            "terminal_id": "term_10",
            "agent_session": valid_codex_sess("uuid-done")
        });
        let done_agent = parse_herdr_agent(&done_raw, false).unwrap();
        assert_eq!(done_agent.status, "done");
        assert_eq!(
            done_agent.raw.get("agent_status").and_then(Value::as_str),
            Some("done")
        );

        let dir = tempfile::tempdir().unwrap();
        let mock_herdr = dir.path().join("herdr");
        let log_file = dir.path().join("herdr.log");
        let sock = dir.path().join("default.sock");
        std::fs::write(&sock, "").unwrap();
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{}"
case "$*" in
  *"agent read"*)
    printf '› \033[2mAsk Codex to do anything\033[0m\n'
    ;;
  *"agent send-keys"*)
    printf '{{"ok":true,"result":{{"sent":true}}}}\n'
    ;;
  *)
    printf '{{"ok":true,"result":{{}}}}\n'
    ;;
esac
"#,
            log_file.display()
        );
        std::fs::write(&mock_herdr, script).unwrap();
        std::fs::set_permissions(&mock_herdr, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: Some(mock_herdr),
            hc_bin: None,
        };
        let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        assert!(adapter.capabilities().supports_read_screen);
        assert!(adapter.capabilities().supports_screen_ansi);
        assert!(adapter.capabilities().supports_interrupt);
        let session = WorkspaceSession {
            host: HostKind::Herdr,
            endpoint: sock.to_string_lossy().into_owned(),
            session_name: "default".into(),
            host_generation: "1:1".into(),
        };
        let addr = HostAddress {
            session: session.clone(),
            pane_id: "w1:p9".into(),
        };
        let snap = adapter.read_screen(&addr, 35).unwrap();
        let assess = snap.assess();
        assert_eq!(assess.input_state, patmat_core::InputState::Empty);
        assert!(assess.has_placeholder);
        let target = VerifiedInstance {
            instance_id: "inst_err".into(),
            session,
            pane_id: "w1:p9".into(),
            kind: "codex".into(),
            incarnation: Incarnation {
                kind: "herdr:codex".into(),
                value: "uuid-err".into(),
                source: "herdr:codex".into(),
            },
        };
        adapter.interrupt(&target).unwrap();

        let logged = std::fs::read_to_string(&log_file).unwrap();
        assert!(logged.contains("agent read w1:p9 --ansi --lines 35"));
        assert!(logged.contains("agent send-keys w1:p9 ctrl+c"));
    }

    #[cfg(unix)]
    #[test]
    fn q14_stage3a_positional_initial_prompt_materializes_verified_codex_session() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_herdr = dir.path().join("herdr");
        let log_file = dir.path().join("herdr.log");
        let get_cnt = dir.path().join("get_cnt");
        let sock = dir.path().join("herdr.sock");
        std::fs::write(&sock, b"").unwrap();

        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$1 $2\" in\n\
               'pane get') printf '{{\"result\":{{\"pane\":{{\"pane_id\":\"%s\",\"workspace_id\":\"ws1\"}}}}}}\\n' \"$3\" ;;\n\
               'tab create') printf '{{\"result\":{{\"tab\":{{\"tab_id\":\"t9\"}},\"root_pane\":{{\"pane_id\":\"w1:p9\"}}}}}}\\n' ;;\n\
               'pane report-metadata') printf '{{\"result\":{{\"ok\":true}}}}\\n' ;;\n\
               'agent start') printf '{{\"result\":{{\"ok\":true}}}}\\n' ;;\n\
               'agent read') printf '\\033[1m›\\033[0m \\033[2mAsk Codex to do anything\\033[0m\\n  ? for shortcuts\\n' ;;\n\
               'agent get')\n\
                 n=$(cat '{}' 2>/dev/null || echo 0)\n\
                 n=$((n + 1))\n\
                 printf '%s' \"$n\" > '{}'\n\
                 if [ \"$n\" -lt 3 ]; then\n\
                   printf '{{\"result\":{{\"agent\":{{\"pane_id\":\"w1:p9\",\"name\":\"s3a-child\",\"agent\":\"codex\",\"agent_status\":\"idle\",\"terminal_id\":\"term_s3a\",\"agent_session\":null,\"state_change_seq\":1,\"tokens\":{{}}}}}}}}\\n'\n\
                 else\n\
                   printf '{{\"result\":{{\"agent\":{{\"pane_id\":\"w1:p9\",\"name\":\"s3a-child\",\"agent\":\"codex\",\"agent_status\":\"idle\",\"terminal_id\":\"term_s3a\",\"agent_session\":{{\"agent\":\"codex\",\"kind\":\"id\",\"source\":\"herdr:codex\",\"value\":\"uuid-stage3a-1\"}},\"state_change_seq\":2,\"tokens\":{{}}}}}}}}\\n'\n\
                 fi\n\
                 ;;\n\
             esac\n",
            log_file.display(),
            get_cnt.display(),
            get_cnt.display()
        );
        std::fs::write(&mock_herdr, script).unwrap();
        std::fs::set_permissions(&mock_herdr, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: Some(mock_herdr),
            hc_bin: None,
        };
        let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);
        let session = WorkspaceSession {
            host: HostKind::Herdr,
            endpoint: sock.to_string_lossy().into_owned(),
            session_name: "default".into(),
            host_generation: "1:1".into(),
        };
        let parent = VerifiedInstance {
            instance_id: "i_parent".into(),
            session,
            pane_id: "w1:p1".into(),
            kind: "codex".into(),
            incarnation: Incarnation {
                kind: "host_session".into(),
                value: "v1:term_p:uuid-p".into(),
                source: "herdr:codex".into(),
            },
        };
        let spec = SpawnSpec {
            kind: "codex".into(),
            explicit_name: Some("s3a-child".into()),
            base_name: "s3a-child".into(),
            short: None,
            cwd: "/tmp".into(),
            role: None,
            args: Vec::new(),
            context_injection_args: vec!["-c".into(), "developer_instructions=\"ctx\"".into()],
            initial_prompt: Some("Start turn 1 immediately".into()),
            cli_version: Some("codex-cli 0.177.3".into()),
            hc_scope: None,
        };

        let ev = adapter.spawn(&parent, &spec).unwrap();
        assert_eq!(
            ev.identity_stage,
            patmat_core::StartupIdentityStage::IdentityVerifiedInputSafe
        );
        assert_eq!(ev.readiness, HostSpawnReadiness::Ready);
        let child = ev.child_agent.expect("child agent present");
        assert!(child.identity_verified);
        assert_eq!(
            child.incarnation.as_ref().map(|i| i.value.as_str()),
            Some("v1:term_s3a:uuid-stage3a-1")
        );
        let logged = std::fs::read_to_string(&log_file).unwrap();
        assert!(logged.contains(
            "agent start s3a-child --kind codex --pane w1:p9 -- -c check_for_update_on_startup=false -c developer_instructions=\"ctx\" Start turn 1 immediately"
        ));
    }

    #[test]
    fn kimi_aliases_normalize_and_fail_closed_on_mismatched_session_and_spawn_has_no_fallback_model()
     {
        // 1. Kimi aliases and "Kimi Code" title normalize to canonical `"kimi"` and accept
        //    matching `herdr:kimi*` sessions while rejecting mismatched/malformed sessions (MF-05).
        for (raw_agent, sess_agent, sess_source) in [
            ("kimi", "kimi", "herdr:kimi"),
            ("kimi-code", "kimi_code", "herdr:kimi_code"),
            ("kimi-cli", "kimi_cli", "herdr:kimi_cli"),
            ("Kimi Code", "kimi-code", "herdr:kimi"),
        ] {
            let parsed = parse_herdr_agent(
                &json!({
                    "pane_id": "w1:p5",
                    "name": "km",
                    "agent": raw_agent,
                    "agent_status": "idle",
                    "terminal_id": "term_k5",
                    "agent_session": {
                        "agent": sess_agent,
                        "source": sess_source,
                        "kind": "id",
                        "value": "kimi-sess-1"
                    }
                }),
                false,
            )
            .unwrap();
            assert_eq!(parsed.kind, "kimi", "raw_agent={raw_agent}");
            assert_eq!(parsed.raw["agent"], "kimi", "raw_agent={raw_agent}");
            assert!(parsed.identity_verified, "raw_agent={raw_agent}");
            assert_eq!(
                parsed.incarnation.as_ref().map(|i| i.value.as_str()),
                Some("kimi-sess-1")
            );
        }

        // Mismatched session agent (`claude` on a `kimi-code` pane) MUST fail closed (`identity_verified = false`).
        let mismatched = parse_herdr_agent(
            &json!({
                "pane_id": "w1:p6",
                "name": "km-bad",
                "agent": "kimi-code",
                "agent_status": "idle",
                "terminal_id": "term_k6",
                "agent_session": {
                    "agent": "claude",
                    "source": "herdr:claude",
                    "kind": "id",
                    "value": "wrong-sess"
                }
            }),
            false,
        )
        .unwrap();
        assert_eq!(mismatched.kind, "kimi");
        assert!(!mismatched.identity_verified);
        assert!(mismatched.incarnation.is_none());

        // 2. Spawning `kimi` with no model args passes `--kind kimi` with ZERO hardcoded `--model`
        //    or approval-bypass flags.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            let mock_herdr = dir.path().join("herdr");
            let log_file = dir.path().join("herdr.log");
            let sock = dir.path().join("herdr.sock");
            std::fs::write(&sock, "").unwrap();
            let script = format!(
                r#"#!/bin/sh
printf '%s\n' "$*" >> '{}'
if [ "$1" = pane ] && [ "$2" = get ]; then
  printf '{{"result":{{"pane":{{"pane_id":"w1:p1","workspace_id":"w1"}}}}}}\n'
  exit 0
fi
if [ "$1" = tab ] && [ "$2" = create ]; then
  printf '{{"result":{{"tab":{{"tab_id":"t_k"}},"root_pane":{{"pane_id":"w1:p9"}}}}}}\n'
  exit 0
fi
if [ "$1" = agent ] && [ "$2" = start ]; then
  printf '{{"result":{{"ok":true}}}}\n'
  exit 0
fi
if [ "$1" = agent ] && [ "$2" = get ]; then
  printf '{{"result":{{"agent":{{"pane_id":"w1:p9","name":"k-child","agent":"kimi-code","agent_status":"idle","terminal_id":"term_k9","state_change_seq":1,"agent_session":{{"agent":"kimi_code","source":"herdr:kimi","kind":"id","value":"k-sess-9"}}}}}}}}\n'
  exit 0
fi
if [ "$1" = agent ] && [ "$2" = read ]; then
  printf '────────────────────\n› \033[2mAsk Kimi anything...\033[0m\n────────────────────\n'
  exit 0
fi
printf '{{"result":{{"ok":true}}}}\n'
"#,
                log_file.display()
            );
            std::fs::write(&mock_herdr, script).unwrap();
            std::fs::set_permissions(&mock_herdr, std::fs::Permissions::from_mode(0o755)).unwrap();

            let env = HostExecEnv {
                path: format!("{}:/usr/bin:/bin", dir.path().display()),
                home: Some(dir.path().to_string_lossy().into_owned()),
                mock_state: None,
                herdr_bin: Some(mock_herdr),
                hc_bin: None,
            };
            let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);
            let parent = VerifiedInstance {
                instance_id: "i_parent".into(),
                session: WorkspaceSession {
                    host: HostKind::Herdr,
                    endpoint: sock.to_string_lossy().into_owned(),
                    session_name: "default".into(),
                    host_generation: "1:1".into(),
                },
                pane_id: "w1:p1".into(),
                kind: "codex".into(),
                incarnation: Incarnation {
                    kind: "host_session".into(),
                    value: "v1:term_p:uuid-p".into(),
                    source: "herdr:codex".into(),
                },
            };
            let spec = SpawnSpec {
                kind: "kimi".into(),
                explicit_name: Some("k-child".into()),
                base_name: "k-child".into(),
                short: None,
                cwd: "/tmp".into(),
                role: None,
                args: Vec::new(),
                context_injection_args: Vec::new(),
                initial_prompt: None,
                cli_version: None,
                hc_scope: None,
            };

            let ev = adapter.spawn(&parent, &spec).unwrap();
            assert_eq!(ev.readiness, HostSpawnReadiness::Ready);
            let child = ev.child_agent.expect("child agent");
            assert_eq!(child.kind, "kimi");
            assert!(child.identity_verified);

            let logged = std::fs::read_to_string(&log_file).unwrap();
            let start_line = logged
                .lines()
                .find(|l| l.starts_with("agent start "))
                .expect("agent start recorded");
            assert_eq!(start_line, "agent start k-child --kind kimi --pane w1:p9");
            assert!(!start_line.contains("--model"));
            assert!(!start_line.contains("-m"));
            assert!(!start_line.contains("--yolo"));
            assert!(!start_line.contains("--auto"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn herdr_project_progress_writes_clears_and_rejects_screen_text() {
        let dir = tempfile::TempDir::new().unwrap();
        let log_file = dir.path().join("herdr.log");
        let bin = dir.path().join("herdr");
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nprintf '{{\"result\":{{\"ok\":true}}}}\\n'\n",
            log_file.display()
        );
        std::fs::write(&bin, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let env = HostExecEnv::resolve(
            &format!("{}:/usr/bin:/bin", dir.path().display()),
            None,
            None,
            false,
        );
        let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);
        let target = HostAddress {
            session: WorkspaceSession {
                host: HostKind::Herdr,
                session_name: "default".into(),
                endpoint: String::new(),
                host_generation: "1:1".into(),
            },
            pane_id: "w1:p9".into(),
        };

        // 1. Rejects non-allowlisted screen text BEFORE executing subprocess.
        let bad = ProgressProjectionPatch {
            instance_id: "i_abc".into(),
            turn: 1,
            revision: 1,
            label: Some("fatal: SECRET_SCREEN_LINE".into()),
            turn_state: Some("active".into()),
            waiting_on: Some("child".into()),
            turn_started_at: Some(1_700_000_000_000),
            updated_at: 1_700_000_001_000,
            clear_only: false,
        };
        assert!(adapter.project_progress(&target, &bad).is_err());
        assert!(!log_file.exists(), "invalid label must never invoke herdr");

        // 2. Valid compact progress writes all tokens in one report-metadata call.
        let good = ProgressProjectionPatch {
            instance_id: "i_abc".into(),
            turn: 2,
            revision: 5,
            label: Some("T2 · blocked (approval)".into()),
            turn_state: Some("active".into()),
            waiting_on: Some("parent".into()),
            turn_started_at: Some(1_700_000_000_000),
            updated_at: 1_700_000_005_000,
            clear_only: false,
        };
        adapter.project_progress(&target, &good).unwrap();

        // 3. Clear patch scrubs every progress token on terminal reuse.
        adapter
            .project_progress(&target, &ProgressProjectionPatch::clear(1_700_000_009_000))
            .unwrap();

        let lines: Vec<String> = std::fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("--token instance_id=i_abc"));
        assert!(lines[0].contains("--token progress_rev=5"));
        assert!(lines[0].contains("--token turn=2"));
        assert!(lines[0].contains("--token progress=T2 · blocked (approval)"));
        assert!(lines[0].contains("--token waiting_on=parent"));
        assert!(lines[1].contains("--clear-token instance_id"));
        assert!(lines[1].contains("--clear-token progress"));
        assert!(lines[1].contains("--clear-token progress_rev"));
    }

    #[cfg(unix)]
    #[test]
    fn herdr_send_dialog_keys_enforces_allowlist_and_distinguishes_sent_rejected_unknown() {
        let dir = tempfile::TempDir::new().unwrap();
        let log_file = dir.path().join("herdr.log");
        let mode_file = dir.path().join("mode");
        let bin = dir.path().join("herdr");
        let script = format!(
            r#"#!/bin/sh
echo "$*" >> '{}'
mode=$(cat '{}' 2>/dev/null || echo ok)
case "$mode" in
  ok) printf '{{"result":{{"ok":true}}}}\n'; exit 0 ;;
  gone) printf '{{"error":{{"code":"pane_closed","message":"pane closed HOST_ERR_SCREEN_CANARY_LEAK_777"}}}}\n' >&2; exit 1 ;;
  malformed) printf 'not-json\n'; exit 0 ;;
  transport) printf 'broken pipe\n' >&2; exit 1 ;;
esac
"#,
            log_file.display(),
            mode_file.display()
        );
        std::fs::write(&bin, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let env = HostExecEnv::resolve(
            &format!("{}:/usr/bin:/bin", dir.path().display()),
            None,
            None,
            false,
        );
        let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);
        let target = VerifiedInstance {
            instance_id: "i_c1".into(),
            session: WorkspaceSession {
                host: HostKind::Herdr,
                session_name: "default".into(),
                endpoint: String::new(),
                host_generation: "1:1".into(),
            },
            pane_id: "w1:p9".into(),
            kind: "claude".into(),
            incarnation: Incarnation {
                kind: "host_session".into(),
                value: "sess-1".into(),
                source: "herdr".into(),
            },
        };

        // 1. Disallowed key fails BEFORE spawning subprocess.
        assert!(
            adapter
                .send_dialog_keys(&target, &["ctrl+c".to_string()])
                .is_err()
        );
        assert!(!log_file.exists());

        // 2. Sent outcome.
        std::fs::write(&mode_file, "ok").unwrap();
        assert_eq!(
            adapter
                .send_dialog_keys(&target, &["down".into(), "enter".into()])
                .unwrap(),
            DialogKeySendOutcome::Sent
        );

        // 3. Explicit host rejection -> Rejected(TargetGone) with zero raw host stderr echo.
        std::fs::write(&mode_file, "gone").unwrap();
        match adapter.send_dialog_keys(&target, &["esc".into()]).unwrap() {
            DialogKeySendOutcome::Rejected(err) => {
                assert_eq!(err.code, ErrorCode::TargetGone);
                assert!(
                    !err.message.contains("HOST_ERR_SCREEN_CANARY_LEAK_777"),
                    "Rejected error must never echo raw host stderr message: {}",
                    err.message
                );
            }
            other => panic!("expected Rejected, got {other:?}"),
        }

        // 4. Malformed receipt on exit 0 -> Unknown(retry_safe=false).
        std::fs::write(&mode_file, "malformed").unwrap();
        match adapter
            .send_dialog_keys(&target, &["enter".into()])
            .unwrap()
        {
            DialogKeySendOutcome::Unknown(err) => {
                assert_eq!(err.code, ErrorCode::OperationUnknown);
                assert!(!err.retry_safe);
            }
            other => panic!("expected Unknown, got {other:?}"),
        }

        // 5. Unstructured transport failure -> Unknown(retry_safe=false).
        std::fs::write(&mode_file, "transport").unwrap();
        match adapter
            .send_dialog_keys(&target, &["enter".into()])
            .unwrap()
        {
            DialogKeySendOutcome::Unknown(err) => {
                assert_eq!(err.code, ErrorCode::OperationUnknown);
                assert!(!err.retry_safe);
            }
            other => panic!("expected Unknown, got {other:?}"),
        }

        let logged = std::fs::read_to_string(&log_file).unwrap();
        assert!(logged.contains("agent send-keys w1:p9 down enter"));
        assert!(logged.contains("agent send-keys w1:p9 esc"));
    }

    #[cfg(unix)]
    #[test]
    fn herdr_steer_four_states_and_interrupt_turn_evidence() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_herdr = dir.path().join("herdr");
        let mode_file = dir.path().join("mode");
        let sock = dir.path().join("herdr.sock");
        std::fs::write(&sock, b"").unwrap();
        let script = format!(
            "#!/bin/sh\n\
             mode=$(cat '{}' 2>/dev/null || echo ok)\n\
             if [ \"$1\" = \"agent\" ] && [ \"$2\" = \"send-keys\" ]; then\n\
               printf '{{\"result\":{{\"ok\":true}}}}\\n'\n\
               exit 0\n\
             fi\n\
             if [ \"$1\" = \"agent\" ] && [ \"$2\" = \"prompt\" ]; then\n\
               case \"$mode\" in\n\
                 ok) printf '{{\"result\":{{\"ok\":true,\"agent_status\":\"working\"}}}}\\n'; exit 0 ;;\n\
                 unsupported) printf '{{\"error\":{{\"code\":\"steer_unsupported\",\"message\":\"not supported\"}}}}\\n' >&2; exit 1 ;;\n\
                 stalled) printf '{{\"error\":{{\"code\":\"agent_prompt_stalled\",\"message\":\"stalled\"}}}}\\n' >&2; exit 1 ;;\n\
                 blocked) printf '{{\"error\":{{\"code\":\"agent_blocked\",\"message\":\"approval\"}}}}\\n' >&2; exit 1 ;;\n\
               esac\n\
             fi\n\
             printf '{{\"result\":{{}}}}\\n'\n",
            mode_file.display()
        );
        std::fs::write(&mock_herdr, script).unwrap();
        std::fs::set_permissions(&mock_herdr, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: Some(mock_herdr),
            hc_bin: None,
        };
        let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        let session = WorkspaceSession {
            host: HostKind::Herdr,
            endpoint: sock.to_string_lossy().into_owned(),
            session_name: "default".into(),
            host_generation: "1:1".into(),
        };
        let target = VerifiedInstance {
            instance_id: "i_1".into(),
            session: session.clone(),
            pane_id: "w1:p3".into(),
            kind: "claude".into(),
            incarnation: Incarnation {
                kind: "host_session".into(),
                value: "s1".into(),
                source: "herdr:claude".into(),
            },
        };
        let env_msg = Envelope {
            marker: "[pat&mat steer a1]".into(),
            text: "[pat&mat steer a1] turn=1\nextra".into(),
            seq_before: Some(1),
            target_label: "rev".into(),
        };

        // 1. idle -> injected; working (claude) -> queued.
        std::fs::write(&mode_file, "ok").unwrap();
        assert_eq!(
            adapter.steer(&target, &env_msg, "idle").unwrap().status,
            SteerStatus::Injected
        );
        assert_eq!(
            adapter.steer(&target, &env_msg, "working").unwrap().status,
            SteerStatus::Queued
        );

        // 2. working on unverified mid-turn CLI (`kimi`) -> unsupported without calling host.
        let mut kimi_target = target.clone();
        kimi_target.kind = "kimi".into();
        assert_eq!(
            adapter
                .steer(&kimi_target, &env_msg, "working")
                .unwrap()
                .status,
            SteerStatus::Unsupported
        );

        // 3. host returns steer_unsupported -> unsupported.
        std::fs::write(&mode_file, "unsupported").unwrap();
        assert_eq!(
            adapter.steer(&target, &env_msg, "idle").unwrap().status,
            SteerStatus::Unsupported
        );

        // 4. stalled -> unknown; blocked -> Err(Blocked).
        std::fs::write(&mode_file, "stalled").unwrap();
        assert_eq!(
            adapter.steer(&target, &env_msg, "idle").unwrap().status,
            SteerStatus::Unknown
        );
        std::fs::write(&mode_file, "blocked").unwrap();
        assert_eq!(
            adapter.steer(&target, &env_msg, "idle").unwrap_err().code,
            ErrorCode::Blocked
        );

        // 5. interrupt_turn returns SignalSent + ctrl+c.
        let intr = adapter.interrupt_turn(&target).unwrap();
        assert_eq!(intr.outcome, HostInterruptOutcome::SignalSent);
        assert_eq!(intr.key.as_deref(), Some("ctrl+c"));
    }

    #[cfg(unix)]
    #[test]
    fn x4_herdr_error_passthrough_never_leaks_screen_canary_in_steer_deliver_or_classify() {
        use std::os::unix::fs::PermissionsExt;

        let canary = "HERDR_X4_SCREEN_CANARY_987654";
        let dir = tempfile::tempdir().unwrap();
        let mock_herdr = dir.path().join("herdr");
        let mode_file = dir.path().join("mode");
        let sock = dir.path().join("herdr.sock");
        std::fs::write(&sock, b"").unwrap();
        let script = format!(
            "#!/bin/sh\n\
             mode=$(cat '{}' 2>/dev/null || echo blocked)\n\
             if [ \"$1\" = \"agent\" ] && [ \"$2\" = \"prompt\" ]; then\n\
               case \"$mode\" in\n\
                 blocked) printf '{{\"error\":{{\"code\":\"agent_blocked\",\"message\":\"screen {canary}\"}}}}\\n' >&2; exit 1 ;;\n\
                 unsupported) printf '{{\"error\":{{\"code\":\"steer_unsupported\",\"message\":\"screen {canary}\"}}}}\\n' >&2; exit 1 ;;\n\
                 other) printf '{{\"error\":{{\"code\":\"pane_closed\",\"message\":\"screen {canary}\"}}}}\\n' >&2; exit 1 ;;\n\
                 bad_code) printf '{{\"error\":{{\"code\":\"bad {canary}\",\"message\":\"screen {canary}\"}}}}\\n' >&2; exit 1 ;;\n\
                 raw_stderr) printf 'raw stderr dump {canary}\\n' >&2; exit 1 ;;\n\
               esac\n\
             fi\n\
             printf '{{\"result\":{{}}}}\\n'\n",
            mode_file.display(),
            canary = canary,
        );
        std::fs::write(&mock_herdr, script).unwrap();
        std::fs::set_permissions(&mock_herdr, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: Some(mock_herdr),
            hc_bin: None,
        };
        let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        let session = WorkspaceSession {
            host: HostKind::Herdr,
            endpoint: sock.to_string_lossy().into_owned(),
            session_name: "default".into(),
            host_generation: "1:1".into(),
        };
        let target = VerifiedInstance {
            instance_id: "i_1".into(),
            session,
            pane_id: "w1:p3".into(),
            kind: "claude".into(),
            incarnation: Incarnation {
                kind: "host_session".into(),
                value: "s1".into(),
                source: "herdr:claude".into(),
            },
        };
        let env_msg = Envelope {
            marker: "[pat&mat steer a1]".into(),
            text: "check".into(),
            seq_before: Some(1),
            target_label: "rev".into(),
        };

        for mode in ["blocked", "unsupported", "other", "bad_code", "raw_stderr"] {
            std::fs::write(&mode_file, mode).unwrap();
            match adapter.steer(&target, &env_msg, "idle") {
                Ok(ev) => {
                    assert!(
                        !ev.detail.contains(canary),
                        "herdr steer Ok(detail) leaked canary in mode={mode}: {}",
                        ev.detail
                    );
                    assert!(
                        !ev.host_code.as_deref().unwrap_or("").contains(canary),
                        "herdr steer host_code leaked canary in mode={mode}: {:?}",
                        ev.host_code
                    );
                }
                Err(err) => {
                    assert!(
                        !err.message.contains(canary),
                        "herdr steer Err(message) leaked canary in mode={mode}: {}",
                        err.message
                    );
                }
            }
            let deliv = adapter.deliver(&target, &env_msg).unwrap();
            assert!(
                !deliv.classification.message.contains(canary),
                "herdr deliver classification leaked canary in mode={mode}: {}",
                deliv.classification.message
            );
            assert!(
                !deliv
                    .classification
                    .host_code
                    .as_deref()
                    .unwrap_or("")
                    .contains(canary),
                "herdr deliver host_code leaked canary in mode={mode}: {:?}",
                deliv.classification.host_code
            );
        }

        let eperm = classify_herdr_error(&format!("connect: Operation not permitted {canary}"));
        assert_eq!(eperm.code, ErrorCode::HostUnavailable);
        assert!(eperm.message.contains("Operation not permitted"));
        assert!(!eperm.message.contains(canary));
    }

    #[test]
    fn fix08_herdr_relay_policy_enforces_top_level_multi_session_and_unmatched_socket_veto() {
        let top_forbid = serde_json::json!({
            "allow_private_relay": false,
            "sessions": [
                {"name": "s1", "running": true, "socket_path": "/tmp/herdr-s1.sock", "allow_private_relay": true}
            ]
        });
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&top_forbid, Some("/tmp/herdr-s1.sock")),
            HostRelayPolicy::ExplicitlyForbidden
        );
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&top_forbid, None),
            HostRelayPolicy::ExplicitlyForbidden
        );

        let multi = serde_json::json!({
            "sessions": [
                {"name": "restricted", "running": true, "socket_path": "/tmp/herdr-forbid.sock", "allow_private_relay": false},
                {"name": "open", "running": true, "socket_path": "/tmp/herdr-allow.sock", "allow_private_relay": true},
                {"name": "neutral", "running": true, "socket_path": "/tmp/herdr-neutral.sock"},
                {"name": "stopped", "running": false, "socket_path": "/tmp/herdr-stopped.sock", "allow_private_relay": false}
            ]
        });
        // Multi-session without socket -> any running session veto denies.
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&multi, None),
            HostRelayPolicy::ExplicitlyForbidden
        );
        // Unmatched user-supplied socket MUST NEVER bypass a running session's veto.
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&multi, Some("/tmp/herdr-bogus.sock")),
            HostRelayPolicy::ExplicitlyForbidden
        );
        // Explicitly matching the forbidding session -> ExplicitlyForbidden.
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&multi, Some("/tmp/herdr-forbid.sock")),
            HostRelayPolicy::ExplicitlyForbidden
        );
        // Explicitly matching the allowed session -> ExplicitlyPermitted.
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&multi, Some("/tmp/herdr-allow.sock")),
            HostRelayPolicy::ExplicitlyPermitted
        );
        // Explicitly matching a session with no explicit override -> Unspecified (effective policy).
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&multi, Some("/tmp/herdr-neutral.sock")),
            HostRelayPolicy::Unspecified
        );

        // Single running forbidding session + unmatched bogus socket -> still ExplicitlyForbidden.
        let single_forbid = serde_json::json!({
            "sessions": [
                {"name": "only", "running": true, "socket_path": "/tmp/herdr-only.sock", "private_relay": "forbid"}
            ]
        });
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&single_forbid, None),
            HostRelayPolicy::ExplicitlyForbidden
        );
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&single_forbid, Some("/tmp/herdr-fake.sock")),
            HostRelayPolicy::ExplicitlyForbidden
        );

        // Duplicate socket entries where one forbids -> not uniquely matched -> ExplicitlyForbidden.
        let dup_sock = serde_json::json!({
            "sessions": [
                {"name": "dup1", "running": true, "socket_path": "/tmp/herdr-dup.sock", "allow_private_relay": true},
                {"name": "dup2", "running": true, "socket_path": "/tmp/herdr-dup.sock", "allow_private_relay": false}
            ]
        });
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&dup_sock, Some("/tmp/herdr-dup.sock")),
            HostRelayPolicy::ExplicitlyForbidden
        );

        // Multi-session where none forbid -> Unspecified when no socket is supplied.
        let multi_ok = serde_json::json!({
            "sessions": [
                {"name": "a", "running": true, "socket_path": "/tmp/herdr-a.sock", "allow_private_relay": true},
                {"name": "b", "running": true, "socket_path": "/tmp/herdr-b.sock"}
            ]
        });
        assert_eq!(
            evaluate_herdr_session_list_relay_policy(&multi_ok, None),
            HostRelayPolicy::Unspecified
        );
    }

    #[cfg(unix)]
    #[test]
    fn fix08_herdr_adapter_private_relay_policy_queries_live_cli() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_herdr = dir.path().join("herdr");
        let sessions_file = dir.path().join("sessions.json");
        std::fs::write(
            &sessions_file,
            r#"{"sessions":[{"name":"forbid","running":true,"socket_path":"/tmp/h-forbid.sock","allow_private_relay":false},{"name":"allow","running":true,"socket_path":"/tmp/h-allow.sock","allow_private_relay":true}]}"#,
        )
        .unwrap();
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"session\" ] && [ \"$2\" = \"list\" ]; then\n  cat '{}'\n  exit 0\nfi\nexit 1\n",
            sessions_file.display()
        );
        std::fs::write(&mock_herdr, script).unwrap();
        std::fs::set_permissions(&mock_herdr, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: Some(mock_herdr),
            hc_bin: None,
        };
        let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);

        // Routing-only claims with no socket -> veto enforced.
        let no_sock = CallerClaims {
            host: Some(HostKind::Herdr),
            ..CallerClaims::default()
        };
        assert_eq!(
            adapter.private_relay_policy(&no_sock),
            HostRelayPolicy::ExplicitlyForbidden
        );

        // Unmatched socket -> veto enforced.
        let bogus_sock = CallerClaims {
            host: Some(HostKind::Herdr),
            socket_path: Some("/tmp/h-bogus.sock".into()),
            ..CallerClaims::default()
        };
        assert_eq!(
            adapter.private_relay_policy(&bogus_sock),
            HostRelayPolicy::ExplicitlyForbidden
        );

        // Explicitly matched allowed session -> ExplicitlyPermitted.
        let allow_sock = CallerClaims {
            host: Some(HostKind::Herdr),
            socket_path: Some("/tmp/h-allow.sock".into()),
            ..CallerClaims::default()
        };
        assert_eq!(
            adapter.private_relay_policy(&allow_sock),
            HostRelayPolicy::ExplicitlyPermitted
        );
    }

    #[cfg(unix)]
    #[test]
    fn p_c3_herdr_pane_live_pids_returns_none_on_empty_or_invalid_pids() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_herdr = dir.path().join("herdr");
        let resp_file = dir.path().join("resp.json");
        let script = format!("#!/bin/sh\ncat '{}'\n", resp_file.display());
        std::fs::write(&mock_herdr, script).unwrap();
        std::fs::set_permissions(&mock_herdr, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: Some(mock_herdr),
            hc_bin: None,
        };
        let adapter = HerdrAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        let target = HostAddress {
            session: WorkspaceSession {
                host: HostKind::Herdr,
                session_name: "alpha".into(),
                endpoint: "/tmp/herdr-alpha.sock".into(),
                host_generation: "gen1".into(),
            },
            pane_id: "w1:p2".into(),
        };

        for (label, payload) in [
            ("empty process_info", r#"{"result":{"process_info":{}}}"#),
            (
                "empty foreground_processes",
                r#"{"result":{"process_info":{"pane_id":"w1:p2","foreground_processes":[]}}}"#,
            ),
            (
                "invalid pids only (0, 1, negative, > i32::MAX)",
                r#"{"result":{"process_info":{"shell_pid":0,"foreground_process_group_id":1,"foreground_processes":[{"pid":-5},{"pid":2147483648}]}}}"#,
            ),
            (
                "pgid only (foreground_process_group_id must not be treated as live pid)",
                r#"{"result":{"process_info":{"pane_id":"w1:p2","foreground_process_group_id":5555}}}"#,
            ),
        ] {
            std::fs::write(&resp_file, payload).unwrap();
            let got = adapter.pane_live_pids(&target).unwrap();
            assert_eq!(
                got, None,
                "herdr pane_live_pids must return Ok(None) for {label}, got {got:?}"
            );
        }

        std::fs::write(
            &resp_file,
            r#"{"result":{"process_info":{"shell_pid":4242,"foreground_process_group_id":1,"foreground_processes":[{"pid":4242},{"pid":4243},{"pid":-1}]}}}"#,
        )
        .unwrap();
        assert_eq!(
            adapter.pane_live_pids(&target).unwrap(),
            Some(vec![4242, 4243])
        );
    }

    #[test]
    fn p_a2_herdr_subscribe_request_excludes_output_and_classifies_acks() {
        for types in [
            HERDR_DISCOVERY_SUBSCRIPTION_TYPES,
            HERDR_SESSION_WIDE_SUBSCRIPTION_TYPES,
        ] {
            for &ty in types {
                assert!(
                    !ty.contains("output") && !ty.contains("scroll"),
                    "herdr subscription must never include pane output or scroll events: {ty}"
                );
            }
            let raw = build_herdr_events_subscribe_request("req-1", types);
            assert!(raw.ends_with('\n'));
            let v: Value = serde_json::from_str(raw.trim()).unwrap();
            assert_eq!(v["id"], "req-1");
            assert_eq!(v["method"], "events.subscribe");
            let subs = v["params"]["subscriptions"].as_array().unwrap();
            assert_eq!(subs.len(), types.len());
        }

        assert_eq!(
            classify_herdr_subscribe_ack(
                br#"{"id":"req-1","result":{"type":"subscription_started"}}"#
            ),
            HerdrSubscribeAck::Started
        );
        assert_eq!(
            classify_herdr_subscribe_ack(
                br#"{"id":"req-1","result":{"type":"subscription_started"},"error":null}"#
            ),
            HerdrSubscribeAck::Started
        );
        assert_eq!(
            classify_herdr_subscribe_ack(
                br#"{"id":"req-1","error":{"code":"invalid_request","message":"missing pane_id"}}"#
            ),
            HerdrSubscribeAck::ErrorInvalidRequest
        );
        assert_eq!(
            classify_herdr_subscribe_ack(
                br#"{"id":"req-1","error":{"code":"unsupported_method","message":"nope"}}"#
            ),
            HerdrSubscribeAck::ErrorOther
        );
        assert_eq!(
            classify_herdr_subscribe_ack(br#"{"event":"pane_created","data":{}}"#),
            HerdrSubscribeAck::Event
        );
        assert!(is_valid_herdr_event_line(
            br#"{"event":"pane_agent_detected","data":{"pane_id":"w1:p1"}}"#
        ));
        assert!(!is_valid_herdr_event_line(b"not-json"));
        assert!(!is_valid_herdr_event_line(br#"{"ok":true}"#));
    }

    #[cfg(unix)]
    #[test]
    fn p_a2_herdr_event_subscription_connects_falls_back_handles_oversized_and_stops() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};

        let sock_dir = tempfile::Builder::new()
            .prefix("pmherdrsub-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else {
                std::path::PathBuf::from("/tmp")
            })
            .unwrap();
        let sock_path = sock_dir.path().join("herdr.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        // Mock server: rejects first 7-type subscribe with `invalid_request` (simulating herdr 0.9.5),
        // accepts 6-type fallback with `subscription_started`, sends bad JSON + >64KiB line + valid event,
        // then holds socket open silently until client drops.
        let server_done = Arc::new(AtomicBool::new(false));
        let server_done_bg = Arc::clone(&server_done);
        let server = thread::spawn(move || {
            // Connection 1: 7-type request -> reject with invalid_request.
            let (mut s1, _) = listener.accept().unwrap();
            let mut r1 = BufReader::new(s1.try_clone().unwrap());
            let mut line1 = String::new();
            r1.read_line(&mut line1).unwrap();
            let v1: Value = serde_json::from_str(&line1).unwrap();
            assert_eq!(v1["method"], "events.subscribe");
            let subs1 = v1["params"]["subscriptions"].as_array().unwrap();
            assert_eq!(subs1.len(), HERDR_DISCOVERY_SUBSCRIPTION_TYPES.len());
            s1.write_all(
                br#"{"id":"patmat-discovery-1","error":{"code":"invalid_request","message":"missing pane_id"}}"#,
            )
            .unwrap();
            s1.write_all(b"\n").unwrap();
            drop(s1);

            // Connection 2: 6-type fallback -> accept and stream test frames.
            let (mut s2, _) = listener.accept().unwrap();
            let mut r2 = BufReader::new(s2.try_clone().unwrap());
            let mut line2 = String::new();
            r2.read_line(&mut line2).unwrap();
            let v2: Value = serde_json::from_str(&line2).unwrap();
            assert_eq!(v2["method"], "events.subscribe");
            let subs2 = v2["params"]["subscriptions"].as_array().unwrap();
            assert_eq!(subs2.len(), HERDR_SESSION_WIDE_SUBSCRIPTION_TYPES.len());
            s2.write_all(
                br#"{"id":"patmat-discovery-2","result":{"type":"subscription_started"}}"#,
            )
            .unwrap();
            s2.write_all(b"\n").unwrap();
            // Bad JSON line + oversized >64KiB line + valid event line.
            s2.write_all(b"not-valid-json\n").unwrap();
            let big = format!(
                "{{\"event\":\"pane_updated\",\"pad\":\"{}\"}}\n",
                "x".repeat(crate::process::MAX_HOST_EVENT_LINE_BYTES + 4096)
            );
            s2.write_all(big.as_bytes()).unwrap();
            s2.write_all(br#"{"event":"pane_agent_detected","data":{"pane_id":"w1:p2"}}"#)
                .unwrap();
            s2.write_all(b"\n").unwrap();
            s2.flush().unwrap();

            // Keep open briefly until client checks silent interruption, then close for disconnect test.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !server_done_bg.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            drop(s2);
        });

        let mut sub = HerdrEventSubscription::connect(
            sock_path.to_str().unwrap(),
            Duration::from_secs(2),
            || false,
        )
        .expect("connect must fall back cleanly to 6 session-wide types");

        // Poll until the valid event arrives after skipping bad JSON and oversized line.
        let mut got_event = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            match sub.poll_next(Duration::from_millis(50), || false) {
                HerdrEventPoll::Event => {
                    got_event = true;
                    break;
                }
                HerdrEventPoll::Idle => continue,
                HerdrEventPoll::Disconnected => panic!("unexpected early disconnect"),
            }
        }
        assert!(
            got_event,
            "must deliver valid event after bad JSON and >64KiB line"
        );

        // Silent socket must interrupt immediately when stop flips true.
        let t0 = std::time::Instant::now();
        assert_eq!(
            sub.poll_next(Duration::from_secs(10), || true),
            HerdrEventPoll::Idle
        );
        assert!(t0.elapsed() < Duration::from_millis(200));

        // Closing server socket reports Disconnected cleanly.
        server_done.store(true, Ordering::SeqCst);
        let mut saw_disconnect = false;
        let disc_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < disc_deadline {
            if sub.poll_next(Duration::from_millis(50), || false) == HerdrEventPoll::Disconnected {
                saw_disconnect = true;
                break;
            }
        }
        assert!(saw_disconnect);
        server.join().unwrap();
    }
}
