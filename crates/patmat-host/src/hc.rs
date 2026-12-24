//! `hc` (herdr-core / Herdr app) CLI host adapter (rulings Q3, Q4, Q11, Q12, Q13, and board #25 Q1).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use patmat_core::DOING_TTL_MS;
use patmat_core::address::{is_hc_reserved_name, validate_full_name_for_host};
use patmat_core::answer::validate_dialog_keys;
use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::evidence::{
    HcDeliveryObservation, HcFollowupObservation, SteerStatus, classify_hc_delivery,
};
use patmat_core::host::{
    classify_host_error, cli_supports_working_steer, normalize_host_agent_status,
    spawn_exited_immediately_error,
};
use patmat_core::identity::{
    CallerClaims, HostKind, Incarnation, classify_hc_terminal_with_status,
    corroborated_reported_agent_kind, corroborated_reported_agent_kind_with_program, is_shell_name,
    normalize_process_name, recognize_agent_name, recognize_agent_process,
};
use patmat_core::projection::{HC_PROGRESS_LABEL_KEYS, validate_projection_label};
use patmat_core::readiness::{
    CodexUpdateSkipPlan, StartupObservation, evaluate_startup_readiness, plan_codex_update_skip,
};
use patmat_core::screen::{ScreenAssessment, ScreenPromptKind};
use patmat_core::spawn::{build_spawn_cli_args, candidate_spawn_names};
use patmat_core::transport::HostRelayPolicy;
use serde_json::{Map, Value, json};

use crate::process::{
    CmdOutput, CommandFailureKind, DELIVERY_TIMEOUT, DISMISS_TIMEOUT, HostCommandError,
    HostExecEnv, INSPECT_TIMEOUT, SPAWN_TIMEOUT, SubprocessLimiter, configure_host_command_env,
    endpoint_generation, is_process_descendant, normalize_socket_path, process_start_time_and_ppid,
    run_host_command, run_host_command_checked,
};
use crate::{
    CallerEvidence, CardPatch, CloseEvidence, DeliveryEvidence, DialogKeySendOutcome, DismissSpec,
    Envelope, HostAdapter, HostAddress, HostAgent, HostInterruptOutcome, HostResult,
    HostSpawnReadiness, InterruptEvidence, ProgressProjectionPatch, RosterSnapshot,
    ScreenReadCoverage, ScreenReadDegradation, ScreenSnapshot, SpawnEvidence, SpawnSpec,
    SteerEvidence, TransientLiveAgent, VerifiedInstance, WorkspaceSession,
    controlled_host_error_summary, sanitize_host_error_code,
};

/// Threshold at or below which `HcAdapter::read_screen` calls `hc read <addr>` without `--lines`.
///
/// In `hc 0.1.23`, `hc read --lines N` requests `N` lines of scrollback history *above* the
/// visible screen (default `0`). Passing `--lines 30`/`40` on a freshly started TUI terminal
/// (e.g. `codex 0.177.3`) blocks ~11-12s and trips `INSPECT_TIMEOUT` (5s), whereas omitting
/// `--lines` returns the full visible screen in ~12-19ms without `[hc] incomplete:`.
const HC_READ_VISIBLE_SCREEN_THRESHOLD: usize = 60;

pub struct HcAdapter {
    exec_env: HostExecEnv,
    limiter: Arc<SubprocessLimiter>,
    #[allow(dead_code)] // Reserved for test-mode-specific host behavior in #7–#12.
    test_mode: bool,
}

impl HcAdapter {
    pub fn new(exec_env: HostExecEnv, limiter: Arc<SubprocessLimiter>, test_mode: bool) -> Self {
        HcAdapter {
            exec_env,
            limiter,
            test_mode,
        }
    }

    /// Build a sanitized `hc events --json` [`Command`] for a canonical discovered `hc` session
    /// (P-C4 / S-H2). Forwards `HC_SOCKET` and `HC_TERMINAL_SOCKET` only when `session.endpoint`
    /// is a concrete socket path (omitting both for `"default"`). Never inherits ambient daemon
    /// environment variables or credentials.
    pub fn build_events_command_for_session(
        &self,
        session: &WorkspaceSession,
    ) -> HostResult<Command> {
        let bin = self.bin()?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !session.endpoint.is_empty() && session.endpoint != "default" {
            extra.push(("HC_SOCKET", &session.endpoint));
            extra.push(("HC_TERMINAL_SOCKET", &session.endpoint));
        }
        let mut cmd = Command::new(bin);
        cmd.args(["events", "--json"]);
        configure_host_command_env(&mut cmd, &self.exec_env, &extra);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        Ok(cmd)
    }

    /// Resolve the canonical `hc` session via [`HostAdapter::discover_sessions`] /
    /// [`Self::resolve_session`] and build a sanitized `hc events --json` [`Command`] (P-C4).
    pub fn build_events_command(&self) -> HostResult<Command> {
        let session = match self.discover_sessions()?.into_iter().next() {
            Some(s) => s,
            None => self.resolve_session(None)?,
        };
        self.build_events_command_for_session(&session)
    }

    fn bin(&self) -> HostResult<&PathBuf> {
        self.exec_env.hc_bin.as_ref().ok_or_else(|| {
            PatmatError::new(
                ErrorCode::HostUnavailable,
                "hc (herdr-core) not found. Install the Herdr app from https://herdr.dev",
            )
            .with_stage("host")
            .with_host("hc")
        })
    }

    fn call_connect(&self, session: &WorkspaceSession, payload: &str) -> HostResult<Value> {
        let bin = self.bin()?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !session.endpoint.is_empty() && session.endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", &session.endpoint));
            extra.push(("HC_SOCKET", &session.endpoint));
        }
        let out = run_host_command(
            bin,
            &["connect"],
            &self.exec_env,
            &extra,
            Some(payload.as_bytes()),
            INSPECT_TIMEOUT,
            &self.limiter,
        )?;
        if out.status != Some(0) {
            return Err(classify_hc_error(&out.stderr));
        }
        serde_json::from_str::<Value>(&out.stdout).map_err(|e| {
            PatmatError::new(
                ErrorCode::HostUnsupported,
                format!("herdr-core did not return a terminal list: {e}"),
            )
            .with_stage("host")
            .with_host("hc")
        })
    }

    fn run_hc_checked(
        &self,
        session: &WorkspaceSession,
        args: &[&str],
        extra_env: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<CmdOutput, HostCommandError> {
        let bin = self.bin().map_err(|err| HostCommandError {
            err,
            dispatched: false,
            kind: CommandFailureKind::Other,
        })?;
        let mut env: Vec<(&str, &str)> = Vec::with_capacity(extra_env.len() + 2);
        if !session.endpoint.is_empty() && session.endpoint != "default" {
            env.push(("HC_TERMINAL_SOCKET", &session.endpoint));
            env.push(("HC_SOCKET", &session.endpoint));
        }
        for &(k, v) in extra_env {
            env.push((k, v));
        }
        run_host_command_checked(
            bin,
            args,
            &self.exec_env,
            &env,
            None,
            timeout,
            &self.limiter,
        )
    }

    fn run_hc(
        &self,
        session: &WorkspaceSession,
        args: &[&str],
        extra_env: &[(&str, &str)],
        timeout: Duration,
    ) -> HostResult<CmdOutput> {
        self.run_hc_checked(session, args, extra_env, timeout)
            .map_err(|e| e.err)
    }

    fn call_get(&self, session: &WorkspaceSession, addr: &str) -> HostResult<Value> {
        let out = self.run_hc(session, &["get", addr], &[], INSPECT_TIMEOUT)?;
        if out.status != Some(0) {
            return Err(classify_hc_error(&out.stderr));
        }
        serde_json::from_str::<Value>(&out.stdout).map_err(|e| {
            PatmatError::new(
                ErrorCode::HostUnsupported,
                format!("hc get {addr} returned malformed JSON: {e}"),
            )
            .with_stage("host")
            .with_host("hc")
        })
    }

    /// Resolve the canonical default `herdr-core` socket path on disk when present
    /// (`$HOME/.local/state/herdr-core/default/default.sock`), so `discover_sessions()` and callers
    /// with or without `HC_TERMINAL_SOCKET` share one canonical endpoint and rotate generation when
    /// `herdr-core` restarts (rulings Q11, Q12, Q13).
    fn resolve_default_socket(&self) -> Option<String> {
        let home = self.exec_env.home.as_deref().filter(|s| !s.is_empty())?;
        let candidate = PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("herdr-core")
            .join("default")
            .join("default.sock");
        if candidate.exists() {
            return Some(normalize_socket_path(&candidate.to_string_lossy()));
        }
        None
    }

    /// Best-effort read-only `hc server status --json` generation lookup when no socket path exists
    /// on disk (never auto-starts `herdr-core`).
    fn probe_server_generation(&self, endpoint: &str) -> Option<String> {
        let bin = self.exec_env.hc_bin.as_ref()?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !endpoint.is_empty() && endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", endpoint));
            extra.push(("HC_SOCKET", endpoint));
        }
        let out = run_host_command(
            bin,
            &["server", "status", "--json"],
            &self.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        )
        .ok()?;
        if out.status != Some(0) {
            return None;
        }
        let val: Value = serde_json::from_str(out.stdout.trim()).ok()?;
        let pid = val.get("pid").and_then(Value::as_i64).filter(|&p| p > 0)?;
        let core_id = val
            .get("core")
            .and_then(|c| c.get("id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("core");
        if let Some((start_us, _)) = process_start_time_and_ppid(pid as i32) {
            return Some(format!("hc:{core_id}:{pid}:{start_us}"));
        }
        Some(format!("hc:{core_id}:{pid}"))
    }

    fn resolve_session(&self, claims: Option<&CallerClaims>) -> HostResult<WorkspaceSession> {
        let claimed_sock = claims
            .and_then(|c| c.hc_terminal_socket.as_deref())
            .filter(|s| !s.is_empty());

        let endpoint = if let Some(s) = claimed_sock {
            // Verify the claimed socket path exists when explicitly supplied (reject forged
            // nonexistent endpoints in both production and test mode, rulings Q12).
            if !std::path::Path::new(s).exists() {
                return Err(PatmatError::new(
                    ErrorCode::IdentityUnverified,
                    format!("claimed hc socket {s} does not exist"),
                )
                .with_stage("identity")
                .with_host("hc"));
            }
            normalize_socket_path(s)
        } else {
            self.resolve_default_socket()
                .unwrap_or_else(|| "default".to_string())
        };

        let host_gen = if endpoint != "default" {
            endpoint_generation(&endpoint)
        } else {
            self.probe_server_generation(&endpoint)
                .unwrap_or_else(|| endpoint_generation(&endpoint))
        };
        Ok(WorkspaceSession {
            host: HostKind::Hc,
            session_name: "app".into(),
            endpoint,
            host_generation: host_gen,
        })
    }

    fn query_hc_info_relay_policy(
        &self,
        bin: &std::path::Path,
        socket: Option<&str>,
    ) -> Option<HostRelayPolicy> {
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if let Some(sock) = socket {
            extra.push(("HC_TERMINAL_SOCKET", sock));
            extra.push(("HC_SOCKET", sock));
        }
        let out = run_host_command(
            bin,
            &["info", "--json"],
            &self.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        )
        .ok()?;
        if out.status != Some(0) {
            return None;
        }
        let val: Value = serde_json::from_str(out.stdout.trim()).ok()?;
        Some(parse_hc_info_relay_policy(&val))
    }

    fn parse_hc_read_output(
        pane_id: &str,
        out: CmdOutput,
        coverage: ScreenReadCoverage,
        fallback_degradation: Option<ScreenReadDegradation>,
    ) -> (HostResult<ScreenSnapshot>, Option<ScreenReadDegradation>) {
        if out.status == Some(0) {
            let host_reported_incomplete = hc_output_reports_incomplete(&out.stdout);
            let degradation = fallback_degradation.or_else(|| {
                host_reported_incomplete.then_some(ScreenReadDegradation::HostReportedIncomplete)
            });
            return (
                Ok(ScreenSnapshot {
                    host: HostKind::Hc,
                    pane_id: pane_id.to_string(),
                    raw_ansi: out.stdout,
                    coverage,
                    degradation,
                    host_reported_incomplete,
                }),
                None,
            );
        }
        let op_not_permitted = out.stderr.contains("Operation not permitted");
        let (host_kind, err) = classify_hc_error_with_kind(&out.stderr);
        if op_not_permitted {
            return (Err(err.with_target(pane_id)), None);
        }
        if host_kind.is_none() {
            return (
                Err(PatmatError::new(
                    ErrorCode::ReadFailed,
                    format!("failed to read hc terminal {pane_id}"),
                )
                .with_stage("host")
                .with_host("hc")
                .with_target(pane_id)),
                Some(ScreenReadDegradation::ScrollbackReadFailed),
            );
        }
        let fallback_reason =
            if should_fallback_hc_scrollback_read_error(host_kind.as_deref(), &err) {
                if host_kind
                    .as_deref()
                    .is_some_and(|k| k.eq_ignore_ascii_case("timeout"))
                {
                    Some(ScreenReadDegradation::ScrollbackTimeout)
                } else {
                    Some(ScreenReadDegradation::ScrollbackReadFailed)
                }
            } else {
                None
            };
        (Err(err.with_target(pane_id)), fallback_reason)
    }
}

fn parse_hc_relay_policy_object(obj: &Value) -> HostRelayPolicy {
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

/// Parse `hc info --json` private file-relay policy across root, `result`, `core`, and
/// `result.core`; any explicit veto (`ExplicitlyForbidden`) wins over `ExplicitlyPermitted`.
fn parse_hc_info_relay_policy(val: &Value) -> HostRelayPolicy {
    let mut permitted = false;
    for candidate in [
        Some(val),
        val.get("result"),
        val.get("core"),
        val.get("result").and_then(|r| r.get("core")),
    ]
    .into_iter()
    .flatten()
    {
        match parse_hc_relay_policy_object(candidate) {
            HostRelayPolicy::ExplicitlyForbidden => return HostRelayPolicy::ExplicitlyForbidden,
            HostRelayPolicy::ExplicitlyPermitted => permitted = true,
            HostRelayPolicy::Unspecified => {}
        }
    }
    if permitted {
        HostRelayPolicy::ExplicitlyPermitted
    } else {
        HostRelayPolicy::Unspecified
    }
}

impl HostAdapter for HcAdapter {
    fn host_kind(&self) -> HostKind {
        HostKind::Hc
    }

    fn discover_sessions(&self) -> HostResult<Vec<WorkspaceSession>> {
        if self.exec_env.hc_bin.is_none() {
            return Ok(Vec::new());
        }
        Ok(vec![self.resolve_session(None)?])
    }

    fn roster(&self, session: &WorkspaceSession, now_ms: i64) -> HostResult<Vec<HostAgent>> {
        Ok(self.roster_snapshot(session, now_ms)?.agents)
    }

    fn roster_snapshot(
        &self,
        session: &WorkspaceSession,
        now_ms: i64,
    ) -> HostResult<RosterSnapshot> {
        let resp = self.call_connect(
            session,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"terminal.list\",\"params\":{}}\n",
        )?;
        let Some(terms) = resp
            .get("result")
            .and_then(|r| r.get("terminals"))
            .and_then(Value::as_array)
        else {
            return Err(PatmatError::new(
                ErrorCode::HostUnsupported,
                "herdr-core did not return a terminal list",
            )
            .with_stage("host")
            .with_host("hc"));
        };
        let mut agents = Vec::new();
        let mut transient_live = Vec::new();
        for t in terms {
            if let Some(agent) = normalize_hc_terminal(t, now_ms) {
                if agent.listed {
                    agents.push(agent);
                } else if let Some(transient) = extract_hc_transient_live(t, self.test_mode) {
                    transient_live.push(transient);
                }
            }
        }
        Ok(RosterSnapshot {
            agents,
            transient_live,
        })
    }

    fn inspect(&self, target: &HostAddress, now_ms: i64) -> HostResult<HostAgent> {
        let term = self.call_get(&target.session, &target.pane_id)?;
        normalize_hc_terminal(&term, now_ms).ok_or_else(|| {
            PatmatError::new(
                ErrorCode::HostUnsupported,
                format!("hc get {} returned invalid terminal record", target.pane_id),
            )
            .with_stage("host")
            .with_host("hc")
        })
    }

    fn pane_live_pids(&self, target: &HostAddress) -> HostResult<Option<Vec<i32>>> {
        let term = self.call_get(&target.session, &target.pane_id)?;
        let mut pids = Vec::new();
        for cand in [
            term.get("program")
                .and_then(|p| p.get("pid"))
                .and_then(Value::as_i64),
            term.get("foreground")
                .and_then(|f| f.get("pid"))
                .and_then(Value::as_i64),
            term.get("pid").and_then(Value::as_i64),
        ] {
            if let Some(p) = cand.filter(|&v| v > 1 && v <= i64::from(i32::MAX)) {
                let pid = p as i32;
                if !pids.contains(&pid) {
                    pids.push(pid);
                }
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
        if let (Some(claimed), Some(actual)) = (claims.pid, peer_pid) {
            if claimed != actual {
                return Err(PatmatError::new(
                    ErrorCode::IdentityUnverified,
                    format!("claimed caller pid {claimed} does not match peer pid {actual}"),
                )
                .with_stage("identity")
                .with_host("hc"));
            }
        }

        let Some(term_id) = claims.pane_id.as_deref().filter(|s| !s.is_empty()) else {
            return Err(
                PatmatError::new(ErrorCode::NotInHost, "HC_TERMINAL_ID is empty.")
                    .with_stage("identity")
                    .with_host("hc"),
            );
        };

        let session = self.resolve_session(Some(claims))?;
        let term = self.call_get(&session, term_id).map_err(|e| {
            if e.code == ErrorCode::TargetNotFound {
                PatmatError::new(
                    ErrorCode::IdentityUnverified,
                    format!("claimed hc terminal {term_id} does not exist"),
                )
                .with_stage("identity")
                .with_host("hc")
            } else {
                e
            }
        })?;

        let state = term.get("state").and_then(Value::as_str).unwrap_or("");
        if state != "live" {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!("claimed hc terminal {term_id} is no longer live (state={state})"),
            )
            .with_stage("identity")
            .with_host("hc"));
        }

        let mut agent = normalize_hc_terminal(&term, now_ms).ok_or_else(|| {
            PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("cannot parse hc terminal {term_id}"),
            )
            .with_stage("identity")
            .with_host("hc")
        })?;

        // Reject shell-only callers on hc (rulings Q12 & board #43 Q2):
        // A transient shell wrapper (e.g. an agent invoking `patmat card` via bash) is permitted
        // ONLY when:
        //   1. `term.program.name` is a non-shell verified agent (exact known agent/alias or
        //      reported agent program), AND
        //   2. Kernel process ancestry independently links `peer_pid` as a descendant of the
        //      terminal's agent PID (`program.pid` or `term.pid`), AND
        //   3. Kernel process creation time verifies a live agent incarnation.
        // Neither `reported=true` nor `program.name=kimi` alone authorizes a shell wrapper!
        let reported = term
            .get("reported")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let fg_name = term
            .get("foreground")
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let prog_name = term
            .get("program")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let effective_fg = fg_name.or(prog_name);
        if effective_fg.is_some_and(is_shell_name) {
            if let Some((verified_kind, verified_inc)) =
                verify_hc_transient_shell_caller(&term, peer_pid)
            {
                agent.kind = verified_kind;
                agent.incarnation = Some(verified_inc);
                agent.identity_verified = true;
            } else {
                return Err(PatmatError::new(
                    ErrorCode::IdentityUnverified,
                    format!("hc terminal {term_id} is sitting at a plain shell, not an agent"),
                )
                .with_stage("identity")
                .with_host("hc"));
            }
        } else if !agent.delivery_eligible {
            // Non-reporting hc callers (and terminals with stale/uncorroborated `reported=true` +
            // stale `status.app` after terminal reuse) MUST be an exact known agent name/alias or
            // a program-corroborated truncated Kimi title (board #24 Q1, #42 Q2, Issue #25).
            // Reject non-agent processes (`node`, `dsh`, `python3`, `kimi-1.2`, empty).
            let Some(known_kind) = recognize_agent_process(fg_name, prog_name) else {
                return Err(PatmatError::new(
                    ErrorCode::IdentityUnverified,
                    format!(
                        "hc terminal {term_id} is not running a verified coding agent (reported={reported}, process={})",
                        effective_fg.unwrap_or("unknown")
                    ),
                )
                .with_stage("identity")
                .with_host("hc"));
            };
            agent.kind = known_kind.to_string();
            if agent.incarnation.is_none() {
                if let Some(inc) = extract_hc_incarnation(&term) {
                    agent.incarnation = Some(inc);
                    agent.identity_verified = true;
                }
            }
        }

        // Handle hc manual shared-process Codex risk (board #10 handoff to #6):
        // If the caller carries a Codex thread_id AND the terminal itself is NOT running Codex
        // (e.g. inherited HC_TERMINAL_ID from another terminal), fail closed instead of borrowing
        // that terminal's identity!
        if claims.thread_id.as_deref().is_some_and(|s| !s.is_empty())
            && !agent.kind.eq_ignore_ascii_case("codex")
        {
            return Err(PatmatError::new(
                ErrorCode::IdentityAmbiguous,
                format!(
                    "Codex thread claim contradicts hc terminal {term_id} (running {}); run Codex with --no-daemon in the Herdr app",
                    agent.kind
                ),
            )
            .with_stage("identity")
            .with_host("hc"));
        }

        Ok(CallerEvidence {
            session,
            pane_id: Some(term_id.to_string()),
            agent: Some(agent),
        })
    }

    fn private_relay_policy(&self, claims: &CallerClaims) -> HostRelayPolicy {
        let Ok(bin) = self.bin() else {
            return HostRelayPolicy::Unspecified;
        };
        let claimed_sock = claims
            .hc_terminal_socket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "default");
        if let Some(sock) = claimed_sock {
            if let Some(policy) = self.query_hc_info_relay_policy(bin, Some(sock)) {
                return policy;
            }
            // Never let a forged/unreachable `hc_terminal_socket` bypass an explicit default-host
            // veto, and never upgrade a failed socket query to `ExplicitlyPermitted`.
            if self.query_hc_info_relay_policy(bin, None)
                == Some(HostRelayPolicy::ExplicitlyForbidden)
            {
                return HostRelayPolicy::ExplicitlyForbidden;
            }
            return HostRelayPolicy::Unspecified;
        }
        self.query_hc_info_relay_policy(bin, None)
            .unwrap_or(HostRelayPolicy::Unspecified)
    }

    fn update_card(&self, target: &VerifiedInstance, card: &CardPatch) -> HostResult<HostAgent> {
        let final_name = if let Some(explicit) = card.full_name.as_deref() {
            validate_full_name_for_host(explicit, HostKind::Hc)?;
            let roster = self.roster(&target.session, card.now_ms)?;
            if roster
                .iter()
                .any(|a| a.pane_id != target.pane_id && a.name.as_deref() == Some(explicit))
            {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!("another agent is named {explicit}"),
                )
                .with_stage("card")
                .with_host("hc"));
            }
            explicit.to_string()
        } else if let Some(cur) = card.current_name.as_deref().filter(|s| !s.is_empty()) {
            cur.to_string()
        } else {
            let roster = self.roster(&target.session, card.now_ms)?;
            let mut chosen = None;
            for cand in &card.auto_name_candidates {
                if is_hc_reserved_name(cand) {
                    continue;
                }
                if roster.iter().any(|a| {
                    a.pane_id != target.pane_id && a.name.as_deref() == Some(cand.as_str())
                }) {
                    continue;
                }
                chosen = Some(cand.clone());
                break;
            }
            chosen.ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "Automatic naming failed (all candidate names are taken); set one with --full-name.",
                )
                .with_stage("card")
                .with_host("hc")
            })?
        };

        let mut args: Vec<String> = vec![
            "label".into(),
            target.pane_id.clone(),
            format!("patmat.name={final_name}"),
        ];
        if let Some(short_opt) = &card.short {
            args.push(format!(
                "patmat.short={}",
                short_opt.as_deref().unwrap_or("")
            ));
        }
        if let Some(role_opt) = &card.role {
            args.push(format!("patmat.role={}", role_opt.as_deref().unwrap_or("")));
        }
        if let Some(doing_opt) = &card.doing {
            match doing_opt.as_deref().filter(|s| !s.is_empty()) {
                Some(d) => {
                    args.push(format!("patmat.doing={d}"));
                    args.push(format!("patmat.doing_at={}", card.now_ms));
                }
                None => {
                    args.push("patmat.doing=".into());
                    args.push("patmat.doing_at=".into());
                }
            }
        }

        let bin = self.bin()?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() && target.session.endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", &target.session.endpoint));
            extra.push(("HC_SOCKET", &target.session.endpoint));
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run_host_command(
            bin,
            &arg_refs,
            &self.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        )?;
        if out.status != Some(0) {
            return Err(classify_hc_error(&out.stderr));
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

        let mut args: Vec<String> = vec!["label".into(), target.pane_id.clone()];
        if patch.clear_only {
            for &key in HC_PROGRESS_LABEL_KEYS {
                args.push(format!("{key}="));
            }
        } else {
            args.push(format!("patmat.instance_id={}", patch.instance_id));
            args.push(format!("patmat.progress_rev={}", patch.revision));
            args.push(format!("patmat.progress_at={}", patch.updated_at));
            if patch.turn > 0 {
                args.push(format!("patmat.turn={}", patch.turn));
            } else {
                args.push("patmat.turn=".into());
            }
            args.push(format!(
                "patmat.progress={}",
                patch.label.as_deref().unwrap_or("")
            ));
            args.push(format!(
                "patmat.turn_state={}",
                patch.turn_state.as_deref().unwrap_or("")
            ));
            args.push(format!(
                "patmat.waiting_on={}",
                patch.waiting_on.as_deref().unwrap_or("")
            ));
            if let Some(sa) = patch.turn_started_at.filter(|&v| v > 0) {
                args.push(format!("patmat.turn_started_at={sa}"));
            } else {
                args.push("patmat.turn_started_at=".into());
            }
        }

        let bin = self.bin()?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() && target.session.endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", &target.session.endpoint));
            extra.push(("HC_SOCKET", &target.session.endpoint));
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run_host_command(
            bin,
            &arg_refs,
            &self.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        )?;
        if out.status != Some(0) {
            return Err(classify_hc_error(&out.stderr));
        }
        Ok(())
    }

    fn deliver(
        &self,
        target: &VerifiedInstance,
        envelope: &Envelope,
    ) -> HostResult<DeliveryEvidence> {
        // R1 + F6 defense-in-depth (board #25 Q1): verify live terminal is still the exact same
        // listed, delivery-eligible agent instance (`kind` AND `incarnation`) immediately before
        // invoking `hc send`, guaranteeing 0 deliveries if the terminal was externally replaced,
        // exited, or reverted to a shell/unmanaged process.
        let live_check = self
            .inspect(
                &HostAddress {
                    session: target.session.clone(),
                    pane_id: target.pane_id.clone(),
                },
                0,
            )
            .map_err(|e| e.with_delivery(DeliveryCertainty::Failed))?;
        if live_check.listed && !live_check.delivery_eligible {
            return Err(PatmatError::new(
                ErrorCode::CapabilityUnverified,
                format!(
                    "{} is not a verified delivery-eligible agent (terminal {}); the message was not delivered.",
                    envelope.target_label, target.pane_id
                ),
            )
            .with_stage("delivery")
            .with_host("hc")
            .with_target(&envelope.target_label)
            .with_delivery(DeliveryCertainty::Failed));
        }
        let same_incarnation = live_check.incarnation.as_ref().is_some_and(|inc| {
            inc.kind == target.incarnation.kind && inc.value == target.incarnation.value
        });
        if !live_check.listed
            || !live_check.identity_verified
            || live_check.kind != target.kind
            || !same_incarnation
        {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "{} (terminal {}) was replaced or is no longer the verified target instance before delivery; the message was not delivered.",
                    envelope.target_label, target.pane_id
                ),
            )
            .with_stage("delivery")
            .with_host("hc")
            .with_target(&envelope.target_label)
            .with_delivery(DeliveryCertainty::Failed));
        }

        let bin = self
            .bin()
            .map_err(|e| e.with_delivery(DeliveryCertainty::Failed))?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() && target.session.endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", &target.session.endpoint));
            extra.push(("HC_SOCKET", &target.session.endpoint));
        }

        // Invoke `hc send` ONCE — NEVER retry automatically (rulings Q17 & board #43 Q3).
        // Pre-dispatch rejections (Busy, E2BIG, cmd.spawn failure) propagate as definitive
        // pre-dispatch errors instead of `delivery_unknown` (MF-13).
        let out = match run_host_command_checked(
            bin,
            &["send", target.pane_id.as_str(), envelope.text.as_str()],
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
                let obs = HcDeliveryObservation::TransportLost {
                    message: cmd_err.err.message.clone(),
                };
                return Ok(DeliveryEvidence {
                    classification: classify_hc_delivery(
                        &envelope.target_label,
                        &target.pane_id,
                        &obs,
                    ),
                });
            }
        };

        if out.status != Some(0) {
            let obs = if let Ok(v) = serde_json::from_str::<Value>(out.stderr.trim()) {
                let raw_kind = v
                    .get("error")
                    .and_then(|e| e.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let raw_msg = v
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or(out.stderr.trim());
                let safe_kind = sanitize_host_error_code(raw_kind);
                let safe_msg =
                    controlled_host_error_summary(HostKind::Hc, safe_kind.as_deref(), raw_msg);
                match safe_kind.as_deref() {
                    Some("blocked") => HcDeliveryObservation::ExplicitBlocked { message: safe_msg },
                    None => HcDeliveryObservation::TransportLost { message: safe_msg },
                    Some(other) => HcDeliveryObservation::ExplicitRejected {
                        host_code: Some(other.to_string()),
                        message: safe_msg,
                    },
                }
            } else {
                HcDeliveryObservation::TransportLost {
                    message: controlled_host_error_summary(HostKind::Hc, None, out.stderr.trim()),
                }
            };
            return Ok(DeliveryEvidence {
                classification: classify_hc_delivery(&envelope.target_label, &target.pane_id, &obs),
            });
        }

        let obs = match serde_json::from_str::<Value>(out.stdout.trim()) {
            Ok(Value::Object(obj)) if !obj.contains_key("error") && obj.contains_key("started") => {
                match obj.get("started") {
                    Some(Value::Bool(true)) => HcDeliveryObservation::SendAccepted {
                        started: Some(true),
                        followup: None,
                    },
                    Some(Value::Null) => HcDeliveryObservation::SendAccepted {
                        started: None,
                        followup: None,
                    },
                    Some(Value::Bool(false)) => {
                        // Board #43 Q3: started=false is ALWAYS delivery_unknown; perform at most one
                        // read-only `hc get` to record follow-up evidence and never retry `hc send`.
                        let followup = self.inspect_after_not_started(target, envelope.seq_before);
                        HcDeliveryObservation::SendAccepted {
                            started: Some(false),
                            followup: Some(followup),
                        }
                    }
                    _ => HcDeliveryObservation::TransportLost {
                        message: "hc send returned unexpected started field".into(),
                    },
                }
            }
            Ok(_) => HcDeliveryObservation::TransportLost {
                message: "hc send exited 0 without a valid receipt object".into(),
            },
            Err(e) => HcDeliveryObservation::TransportLost {
                message: format!("hc send returned malformed JSON: {e}"),
            },
        };

        Ok(DeliveryEvidence {
            classification: classify_hc_delivery(&envelope.target_label, &target.pane_id, &obs),
        })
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

    fn dismiss(&self, child: &VerifiedInstance, _spec: &DismissSpec) -> HostResult<CloseEvidence> {
        let session = &child.session;

        // 1. Kill the verified child terminal (rulings Q24 step 7).
        let kill_out = self.run_hc(session, &["kill", &child.pane_id], &[], DISMISS_TIMEOUT)?;
        if kill_out.status != Some(0) {
            let err = classify_hc_error(&kill_out.stderr);
            return Err(PatmatError::new(
                err.code,
                format!("Failed to close {}: {}", child.pane_id, err.message),
            )
            .with_stage("dismiss")
            .with_host("hc")
            .with_target(&child.pane_id));
        }

        // 2. Verify termination before removing its attributable record.
        let mut terminated = false;
        for attempt in 0..10 {
            match self.call_get(session, &child.pane_id) {
                Err(e) if e.code == ErrorCode::TargetNotFound => {
                    terminated = true;
                    break;
                }
                Ok(term) => {
                    let st = term.get("state").and_then(Value::as_str).unwrap_or("");
                    if st != "live" {
                        terminated = true;
                        break;
                    }
                }
                Err(_) => {
                    // Transient read error right after kill; retry briefly.
                }
            }
            if attempt < 9 {
                thread::sleep(Duration::from_millis(50));
            }
        }
        if !terminated {
            return Err(PatmatError::new(
                ErrorCode::OperationUnknown,
                format!(
                    "Sent kill to terminal {}, but it still reports live; record was not removed.",
                    child.pane_id
                ),
            )
            .with_stage("dismiss")
            .with_host("hc")
            .with_target(&child.pane_id));
        }

        // 3. Remove only this child's attributable terminal record (best-effort if already removed).
        let _ = self.run_hc(session, &["rm", &child.pane_id], &[], DISMISS_TIMEOUT);

        Ok(CloseEvidence {
            closed_tab: false,
            closed_tab_id: None,
        })
    }

    fn read_screen(&self, target: &HostAddress, max_lines: usize) -> HostResult<ScreenSnapshot> {
        let read_visible_only = |coverage: ScreenReadCoverage,
                                 fallback_degradation: Option<ScreenReadDegradation>|
         -> HostResult<ScreenSnapshot> {
            let out = self.run_hc(
                &target.session,
                &["read", &target.pane_id],
                &[],
                INSPECT_TIMEOUT,
            )?;
            Self::parse_hc_read_output(&target.pane_id, out, coverage, fallback_degradation).0
        };

        if max_lines <= HC_READ_VISIBLE_SCREEN_THRESHOLD {
            return read_visible_only(ScreenReadCoverage::VisibleOnly, None);
        }

        let lines_arg = max_lines.to_string();
        match self.run_hc_checked(
            &target.session,
            &["read", &target.pane_id, "--lines", &lines_arg],
            &[],
            INSPECT_TIMEOUT,
        ) {
            Ok(out) => match Self::parse_hc_read_output(
                &target.pane_id,
                out,
                ScreenReadCoverage::ScrollbackRequested,
                None,
            ) {
                (Ok(snap), _) => Ok(snap),
                (Err(_), Some(deg)) => {
                    read_visible_only(ScreenReadCoverage::VisibleFallback, Some(deg))
                }
                (Err(err), None) => Err(err),
            },
            Err(cmd_err) if cmd_err.is_timeout() => read_visible_only(
                ScreenReadCoverage::VisibleFallback,
                Some(ScreenReadDegradation::ScrollbackTimeout),
            ),
            Err(cmd_err) => Err(cmd_err.err),
        }
    }

    fn interrupt(&self, target: &VerifiedInstance) -> HostResult<()> {
        let _ = self.interrupt_turn(target)?;
        Ok(())
    }

    fn interrupt_turn(&self, target: &VerifiedInstance) -> HostResult<InterruptEvidence> {
        // Real `hc 0.1.23` defaults `hc interrupt` to `--timeout 10`s. Explicitly pass
        // `--timeout 5` and wait up to `DISMISS_TIMEOUT` (15s) so the host always returns a
        // structured JSON result instead of being SIGKILL'd by a shorter subprocess timeout.
        let out = self.run_hc(
            &target.session,
            &["interrupt", &target.pane_id, "--timeout", "5", "--json"],
            &[],
            DISMISS_TIMEOUT,
        )?;
        if out.status != Some(0) {
            return Err(classify_hc_error(&out.stderr)
                .with_stage("host")
                .with_target(&target.pane_id));
        }
        let parsed = serde_json::from_str::<Value>(out.stdout.trim()).ok();
        let outcome_raw = parsed.as_ref().and_then(|v| {
            v.get("outcome")
                .or_else(|| v.get("result").and_then(|r| r.get("outcome")))
                .and_then(Value::as_str)
        });
        let key = parsed
            .as_ref()
            .and_then(|v| {
                v.get("key")
                    .or_else(|| v.get("result").and_then(|r| r.get("key")))
                    .and_then(Value::as_str)
            })
            .map(str::to_string);
        let outcome = match outcome_raw {
            Some("stopped") => HostInterruptOutcome::Stopped,
            Some("exited") => HostInterruptOutcome::Exited,
            Some("still_working") => HostInterruptOutcome::StillWorking,
            Some("unknown") => HostInterruptOutcome::Unknown,
            _ => HostInterruptOutcome::SignalSent,
        };
        Ok(InterruptEvidence { outcome, key })
    }

    fn steer(
        &self,
        target: &VerifiedInstance,
        envelope: &Envelope,
        live_status: &str,
    ) -> HostResult<SteerEvidence> {
        // Re-verify live terminal is still the exact same listed, verified instance immediately
        // before invoking `hc send` (same defense-in-depth as `deliver`).
        let live_check = self
            .inspect(
                &HostAddress {
                    session: target.session.clone(),
                    pane_id: target.pane_id.clone(),
                },
                0,
            )
            .map_err(|e| e.with_delivery(DeliveryCertainty::Failed))?;
        if live_check.listed && !live_check.delivery_eligible {
            return Ok(SteerEvidence {
                status: SteerStatus::Unsupported,
                host_code: Some("unreported_agent".into()),
                detail: format!(
                    "{} (terminal {}) does not report status to hc and cannot be steered safely.",
                    envelope.target_label, target.pane_id
                ),
                observed_working: false,
            });
        }
        let same_incarnation = live_check.incarnation.as_ref().is_some_and(|inc| {
            inc.kind == target.incarnation.kind && inc.value == target.incarnation.value
        });
        if !live_check.listed
            || !live_check.identity_verified
            || live_check.kind != target.kind
            || !same_incarnation
        {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "{} (terminal {}) was replaced or is no longer the verified target instance before steer; nothing was delivered.",
                    envelope.target_label, target.pane_id
                ),
            )
            .with_stage("steer")
            .with_host("hc")
            .with_target(&envelope.target_label)
            .with_delivery(DeliveryCertainty::Failed));
        }

        let effective_status = if live_check.status.is_empty() {
            live_status
        } else {
            live_check.status.as_str()
        };
        if effective_status == "blocked" {
            return Err(PatmatError::new(
                ErrorCode::Blocked,
                format!(
                    "{} is stopped at a confirmation or question prompt (blocked); steer was not delivered.",
                    envelope.target_label
                ),
            )
            .with_stage("steer")
            .with_host("hc")
            .with_target(&envelope.target_label)
            .with_delivery(DeliveryCertainty::Failed)
            .normalized());
        }
        if effective_status == "working" && !cli_supports_working_steer(&target.kind) {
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
        if !target.session.endpoint.is_empty() && target.session.endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", &target.session.endpoint));
            extra.push(("HC_SOCKET", &target.session.endpoint));
        }

        // Invoke `hc send` ONCE — NEVER retry automatically after dispatch begins.
        let out = match run_host_command_checked(
            bin,
            &["send", target.pane_id.as_str(), envelope.text.as_str()],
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
            Err(_) => {
                return Ok(SteerEvidence {
                    status: SteerStatus::Unknown,
                    host_code: Some("transport_lost".into()),
                    detail: format!(
                        "Connection to herdr-core was lost after steer dispatch to {} began; outcome is unknown.",
                        envelope.target_label
                    ),
                    observed_working: false,
                });
            }
        };

        if out.status != Some(0) {
            if let Ok(v) = serde_json::from_str::<Value>(out.stderr.trim()) {
                let raw_kind = v
                    .get("error")
                    .and_then(|e| e.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let raw_msg = v
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or(out.stderr.trim());
                let safe_kind = sanitize_host_error_code(raw_kind);
                return match safe_kind.as_deref() {
                    Some("blocked") => Err(PatmatError::new(
                        ErrorCode::Blocked,
                        format!(
                            "{} is stopped at a confirmation or question prompt (blocked); steer was not delivered.",
                            envelope.target_label
                        ),
                    )
                    .with_stage("steer")
                    .with_host("hc")
                    .with_target(&envelope.target_label)
                    .with_delivery(DeliveryCertainty::Failed)
                    .normalized()),
                    Some(
                        kind @ ("unsupported"
                        | "unimplemented"
                        | "steer_unsupported"
                        | "status_mismatch"),
                    ) => Ok(SteerEvidence {
                        status: SteerStatus::Unsupported,
                        host_code: Some(kind.to_string()),
                        detail: format!(
                            "hc does not support steering {} in its current state ({kind}).",
                            envelope.target_label
                        ),
                        observed_working: effective_status == "working",
                    }),
                    None => Ok(SteerEvidence {
                        status: SteerStatus::Unknown,
                        host_code: Some("transport_lost".into()),
                        detail: format!(
                            "Steer delivery to {} failed without a structured hc error; outcome is unknown.",
                            envelope.target_label
                        ),
                        observed_working: false,
                    }),
                    Some(other) => {
                        let safe_msg =
                            controlled_host_error_summary(HostKind::Hc, Some(other), raw_msg);
                        Err(classify_host_error(HostKind::Hc, Some(other), &safe_msg)
                            .with_stage("steer")
                            .with_target(&envelope.target_label)
                            .with_delivery(DeliveryCertainty::Failed)
                            .normalized())
                    }
                };
            }
            return Ok(SteerEvidence {
                status: SteerStatus::Unknown,
                host_code: Some("transport_lost".into()),
                detail: format!(
                    "Steer delivery to {} returned a non-JSON hc error; outcome is unknown.",
                    envelope.target_label
                ),
                observed_working: false,
            });
        }

        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(out.stdout.trim()) else {
            return Ok(SteerEvidence {
                status: SteerStatus::Unknown,
                host_code: Some("malformed_receipt".into()),
                detail: format!(
                    "hc send returned malformed JSON while steering {}; outcome is unknown.",
                    envelope.target_label
                ),
                observed_working: false,
            });
        };
        if obj.contains_key("error") {
            return Ok(SteerEvidence {
                status: SteerStatus::Unknown,
                host_code: Some("unexpected_error_receipt".into()),
                detail: format!(
                    "hc send returned an unexpected error payload while steering {}; outcome is unknown.",
                    envelope.target_label
                ),
                observed_working: false,
            });
        }

        let explicit_status = obj
            .get("steer")
            .or_else(|| obj.get("steer_status"))
            .and_then(Value::as_str)
            .and_then(SteerStatus::parse);
        let explicit_queued = obj.get("queued").and_then(Value::as_bool) == Some(true);
        let sent_status = obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or(effective_status);

        let (status, observed_working) = if let Some(s) = explicit_status {
            (s, matches!(s, SteerStatus::Injected | SteerStatus::Queued))
        } else if explicit_queued {
            (SteerStatus::Queued, true)
        } else {
            match obj.get("started") {
                Some(Value::Bool(true)) => {
                    if sent_status == "working" || effective_status == "working" {
                        (SteerStatus::Queued, true)
                    } else {
                        (SteerStatus::Injected, true)
                    }
                }
                Some(Value::Bool(false)) | Some(Value::Null) | None => {
                    (SteerStatus::Unknown, false)
                }
                _ => (SteerStatus::Unknown, false),
            }
        };

        let detail = match status {
            SteerStatus::Injected => format!(
                "Injected supplementary guidance into {} (terminal {}).",
                envelope.target_label, target.pane_id
            ),
            SteerStatus::Queued => format!(
                "Queued supplementary guidance for active {} (terminal {}).",
                envelope.target_label, target.pane_id
            ),
            SteerStatus::Unsupported => format!(
                "{} (terminal {}) reported steer unsupported.",
                envelope.target_label, target.pane_id
            ),
            SteerStatus::Unknown => format!(
                "hc send to {} (terminal {}) could not confirm steer delivery; no automatic retry was performed.",
                envelope.target_label, target.pane_id
            ),
        };
        Ok(SteerEvidence {
            status,
            host_code: (status == SteerStatus::Unknown).then(|| "not_confirmed".into()),
            detail,
            observed_working,
        })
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
                            "hc rejected structured dialog key delivery ({})",
                            e.code.as_str()
                        ),
                    )
                    .with_stage("answer")
                    .with_host("hc")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
        };
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() && target.session.endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", &target.session.endpoint));
            extra.push(("HC_SOCKET", &target.session.endpoint));
        }
        let mut argv: Vec<&str> = Vec::with_capacity(keys.len() + 3);
        argv.push("keys");
        argv.push(&target.pane_id);
        for k in keys {
            argv.push(k.as_str());
        }
        argv.push("--json");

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
                            "hc rejected structured dialog key delivery ({})",
                            cmd_err.err.code.as_str()
                        ),
                    )
                    .with_stage("answer")
                    .with_host("hc")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
            Err(_) => {
                return Ok(DialogKeySendOutcome::Unknown(
                    PatmatError::new(
                        ErrorCode::OperationUnknown,
                        "hc structured key delivery timed out or lost transport before receipt; inspect target before retrying.",
                    )
                    .with_stage("answer")
                    .with_host("hc")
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
                        "hc keys exited 0 without a valid receipt; inspect target before retrying.",
                    )
                    .with_stage("answer")
                    .with_host("hc")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                )),
            };
        }

        let (host_kind, err) = classify_hc_error_with_kind(&out.stderr);
        if let Some(ref kind) = host_kind {
            let lc = kind.to_ascii_lowercase();
            if !matches!(lc.as_str(), "timeout" | "unavailable" | "host_unavailable") {
                return Ok(DialogKeySendOutcome::Rejected(
                    PatmatError::new(
                        err.code,
                        format!(
                            "hc rejected structured dialog key delivery ({})",
                            err.code.as_str()
                        ),
                    )
                    .with_stage("answer")
                    .with_host("hc")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
        }
        Ok(DialogKeySendOutcome::Unknown(
            PatmatError::new(
                ErrorCode::OperationUnknown,
                "hc structured key delivery returned an uncertain error; inspect target before retrying.",
            )
            .with_stage("answer")
            .with_host("hc")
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
                            "hc rejected prompt-bounded dialog text delivery ({})",
                            e.code.as_str()
                        ),
                    )
                    .with_stage("answer_dialog")
                    .with_host("hc")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
        };
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() && target.session.endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", &target.session.endpoint));
            extra.push(("HC_SOCKET", &target.session.endpoint));
        }
        let argv = [
            "send",
            "--force",
            "--json",
            "--",
            &target.pane_id,
            &validated,
        ];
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
                            "hc rejected prompt-bounded dialog text delivery ({})",
                            cmd_err.err.code.as_str()
                        ),
                    )
                    .with_stage("answer_dialog")
                    .with_host("hc")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
            Err(_) => {
                return Ok(DialogKeySendOutcome::Unknown(
                    PatmatError::new(
                        ErrorCode::OperationUnknown,
                        "hc prompt-bounded dialog text delivery timed out or lost transport; inspect target before retrying.",
                    )
                    .with_stage("answer_dialog")
                    .with_host("hc")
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
                        "hc send exited 0 without a valid receipt; inspect target before retrying.",
                    )
                    .with_stage("answer_dialog")
                    .with_host("hc")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                )),
            };
        }

        let (host_kind, err) = classify_hc_error_with_kind(&out.stderr);
        if let Some(ref kind) = host_kind {
            let lc = kind.to_ascii_lowercase();
            if !matches!(lc.as_str(), "timeout" | "unavailable" | "host_unavailable") {
                return Ok(DialogKeySendOutcome::Rejected(
                    PatmatError::new(
                        err.code,
                        format!(
                            "hc rejected prompt-bounded dialog text delivery ({})",
                            err.code.as_str()
                        ),
                    )
                    .with_stage("answer_dialog")
                    .with_host("hc")
                    .with_target(&target.pane_id)
                    .with_retry_safe(false)
                    .normalized(),
                ));
            }
        }
        Ok(DialogKeySendOutcome::Unknown(
            PatmatError::new(
                ErrorCode::OperationUnknown,
                "hc prompt-bounded dialog text delivery returned an uncertain error; inspect target before retrying.",
            )
            .with_stage("answer_dialog")
            .with_host("hc")
            .with_target(&target.pane_id)
            .with_retry_safe(false)
            .normalized(),
        ))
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
        if !target.session.endpoint.is_empty() && target.session.endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", &target.session.endpoint));
            extra.push(("HC_SOCKET", &target.session.endpoint));
        }
        let out = match run_host_command_checked(
            bin,
            &["send", target.pane_id.as_str(), text],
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
                let obs = HcDeliveryObservation::TransportLost {
                    message: cmd_err.err.message.clone(),
                };
                return Ok(DeliveryEvidence {
                    classification: classify_hc_delivery(target_label, &target.pane_id, &obs),
                });
            }
        };

        if out.status != Some(0) {
            let obs = if let Ok(v) = serde_json::from_str::<Value>(out.stderr.trim()) {
                let raw_kind = v
                    .get("error")
                    .and_then(|e| e.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let raw_msg = v
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or(out.stderr.trim());
                let safe_kind = sanitize_host_error_code(raw_kind);
                let safe_msg =
                    controlled_host_error_summary(HostKind::Hc, safe_kind.as_deref(), raw_msg);
                match safe_kind.as_deref() {
                    Some("blocked") => HcDeliveryObservation::ExplicitBlocked { message: safe_msg },
                    None => HcDeliveryObservation::TransportLost { message: safe_msg },
                    Some(other) => HcDeliveryObservation::ExplicitRejected {
                        host_code: Some(other.to_string()),
                        message: safe_msg,
                    },
                }
            } else {
                HcDeliveryObservation::TransportLost {
                    message: controlled_host_error_summary(HostKind::Hc, None, out.stderr.trim()),
                }
            };
            return Ok(DeliveryEvidence {
                classification: classify_hc_delivery(target_label, &target.pane_id, &obs),
            });
        }

        let obs = match serde_json::from_str::<Value>(out.stdout.trim()) {
            Ok(Value::Object(obj)) if !obj.contains_key("error") && obj.contains_key("started") => {
                match obj.get("started") {
                    Some(Value::Bool(true)) => HcDeliveryObservation::SendAccepted {
                        started: Some(true),
                        followup: None,
                    },
                    Some(Value::Null) => HcDeliveryObservation::SendAccepted {
                        started: None,
                        followup: None,
                    },
                    Some(Value::Bool(false)) => {
                        let followup = self.inspect_addr_after_not_started(target, seq_before);
                        HcDeliveryObservation::SendAccepted {
                            started: Some(false),
                            followup: Some(followup),
                        }
                    }
                    _ => HcDeliveryObservation::TransportLost {
                        message: "hc send returned unexpected started field".into(),
                    },
                }
            }
            Ok(_) => HcDeliveryObservation::TransportLost {
                message: "hc send exited 0 without a valid receipt object".into(),
            },
            Err(e) => HcDeliveryObservation::TransportLost {
                message: format!("hc send returned malformed JSON: {e}"),
            },
        };

        Ok(DeliveryEvidence {
            classification: classify_hc_delivery(target_label, &target.pane_id, &obs),
        })
    }
}

impl HcAdapter {
    fn spawn_internal(
        &self,
        session: &WorkspaceSession,
        parent: Option<&VerifiedInstance>,
        spec: &SpawnSpec,
    ) -> HostResult<SpawnEvidence> {
        if let Some(ref explicit) = spec.explicit_name {
            if is_hc_reserved_name(explicit) {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "The full name {explicit} looks like a terminal address; pick another."
                    ),
                )
                .with_stage("validation")
                .with_host("hc"));
            }
        }

        let now_ms = current_utc_ms();
        let existing = self.roster(session, now_ms)?;
        let existing_names: Vec<String> = existing.into_iter().filter_map(|a| a.name).collect();

        let candidates = candidate_spawn_names(&spec.base_name, spec.explicit_name.is_some());
        let mut launch_args = build_spawn_cli_args(HostKind::Hc, &spec.kind, &spec.args);
        launch_args.extend(spec.context_injection_args.iter().cloned());
        if let Some(ref prompt) = spec.initial_prompt {
            if !prompt.is_empty() {
                launch_args.push(prompt.clone());
            }
        }
        // For Kimi, resolve the concrete executable path (`~/.kimi-code/bin`, `~/.local/bin`,
        // `/opt/homebrew/bin`, `PATH`, covering `kimi` / `kimi-code` / `kimi-cli`) so `herdr-core`
        // finds Kimi outside minimal GUI PATH AND `argv[0]` has enough length to prevent
        // `setproctitle("Kimi Code")` truncation when no `--model` flag is passed — without ever
        // hardcoding a paid fallback model (Issue #25).
        let launch_program: String = if spec.kind == "kimi" {
            self.exec_env
                .find_cli_binary("kimi")
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| spec.kind.clone())
        } else {
            spec.kind.clone()
        };

        let label_short = spec
            .short
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| format!("patmat.short={s}"));
        let label_role = spec
            .role
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|r| format!("patmat.role={r}"));

        // Inject verified caller context ONLY on sub-agent `hc run` calls; independent Main Agents
        // pass `--no-parent` and an empty env (NO `HC_TERMINAL_ID`, NO `HC_SCOPE`) per #36.
        let mut run_env: Vec<(&str, &str)> = Vec::new();
        if let Some(parent) = parent {
            run_env.push(("HC_TERMINAL_ID", &parent.pane_id));
            if let Some(ref scope) = spec.hc_scope {
                if !scope.is_empty() {
                    run_env.push(("HC_SCOPE", scope));
                }
            }
        }

        let mut started: Option<(String, String)> = None;
        let mut last_err: Option<PatmatError> = None;

        for candidate in &candidates {
            if is_hc_reserved_name(candidate) {
                continue;
            }
            if existing_names.iter().any(|n| n == candidate) {
                last_err = Some(
                    PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!("another agent is named {candidate}"),
                    )
                    .with_stage(if parent.is_some() {
                        "spawn"
                    } else {
                        "start_agent"
                    })
                    .with_host("hc"),
                );
                if spec.explicit_name.is_some() {
                    break;
                }
                continue;
            }

            let label_name = format!("patmat.name={candidate}");
            let mut argv: Vec<&str> = vec!["run", "--bg", "--json"];
            if parent.is_none() {
                argv.push("--no-parent");
            }
            argv.extend([
                "--name",
                candidate.as_str(),
                "--cwd",
                &spec.cwd,
                "--label",
                &label_name,
            ]);
            if let Some(ref s) = label_short {
                argv.push("--label");
                argv.push(s);
            }
            if let Some(ref r) = label_role {
                argv.push("--label");
                argv.push(r);
            }
            argv.push("--");
            argv.push(&launch_program);
            for a in &launch_args {
                argv.push(a.as_str());
            }

            let out = self.run_hc(session, &argv, &run_env, SPAWN_TIMEOUT)?;
            if out.status == Some(0) {
                let parsed: Value = serde_json::from_str(&out.stdout).map_err(|e| {
                    PatmatError::new(
                        ErrorCode::HostUnsupported,
                        format!("hc run returned malformed JSON: {e}"),
                    )
                    .with_stage("spawn")
                    .with_host("hc")
                })?;
                let addr = parsed
                    .get("address")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        PatmatError::new(
                            ErrorCode::HostUnsupported,
                            "hc run response missing terminal address",
                        )
                        .with_stage("spawn")
                        .with_host("hc")
                    })?
                    .to_string();
                started = Some((candidate.clone(), addr));
                break;
            }

            let (kind, err) = classify_hc_error_with_kind(&out.stderr);
            last_err = Some(err);
            if kind.as_deref() == Some("name_taken") && spec.explicit_name.is_none() {
                continue;
            }
            break;
        }

        let Some((started_name, addr)) = started else {
            let why = last_err
                .as_ref()
                .map(|e| e.message.as_str())
                .unwrap_or("unknown error");
            let code = last_err
                .as_ref()
                .map(|e| e.code)
                .unwrap_or(ErrorCode::HostUnavailable);
            return Err(
                PatmatError::new(code, format!("Failed to start {}: {why}", spec.kind))
                    .with_stage("spawn")
                    .with_host("hc"),
            );
        };

        // Preserve baseline 30-second readiness wait + 10-second transient blocked/error
        // observation window (rulings Q24).
        let _ = self.run_hc(
            session,
            &["wait", &addr, "--timeout", "30"],
            &[],
            Duration::from_secs(35),
        );
        let obs_sleep = if self.test_mode {
            Duration::from_millis(20)
        } else {
            Duration::from_secs(1)
        };
        let mut final_term = Value::Null;
        for step in 0..=10 {
            let term = self.call_get(session, &addr).map_err(|e| {
                PatmatError::new(
                    e.code,
                    format!(
                        "Started {started_name}, but cannot read it back: {}",
                        e.message
                    ),
                )
                .with_stage("spawn")
                .with_host("hc")
                .with_target(&addr)
            })?;
            let is_transient = matches!(
                term.get("status")
                    .and_then(Value::as_object)
                    .and_then(|s| s.get("state"))
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                "blocked" | "error"
            );
            final_term = term;
            if !is_transient {
                break;
            }
            if step < 10 {
                thread::sleep(obs_sleep);
            }
        }

        // Verify native `parent`: sub-agents MUST match the verified caller; independent Main
        // Agents MUST have `native_parent == None` (never secretly bound to any parent).
        let native_parent = final_term
            .get("parent")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        match parent {
            Some(parent) => {
                if native_parent.as_deref() != Some(parent.pane_id.as_str()) {
                    // Clean up mis-parented terminal so no orphaned child remains.
                    let _ = self.run_hc(session, &["kill", &addr], &[], DISMISS_TIMEOUT);
                    let _ = self.run_hc(session, &["rm", &addr], &[], DISMISS_TIMEOUT);
                    return Err(PatmatError::new(
                        ErrorCode::CapabilityUnverified,
                        format!(
                            "hc run created terminal {addr} with native parent {:?}, expected verified caller {}",
                            native_parent, parent.pane_id
                        ),
                    )
                    .with_stage("spawn")
                    .with_host("hc")
                    .with_target(&addr));
                }
            }
            None => {
                if native_parent.is_some() {
                    let _ = self.run_hc(session, &["kill", &addr], &[], DISMISS_TIMEOUT);
                    let _ = self.run_hc(session, &["rm", &addr], &[], DISMISS_TIMEOUT);
                    return Err(PatmatError::new(
                        ErrorCode::CapabilityUnverified,
                        format!(
                            "hc run created independent Main Agent terminal {addr} with unexpected native parent {:?}",
                            native_parent
                        ),
                    )
                    .with_stage("start_agent")
                    .with_host("hc")
                    .with_target(&addr));
                }
            }
        }

        let term_state = final_term
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("");
        if term_state != "live" {
            // Security fix (Phase 2 #26): NEVER call `hc read` or include terminal screen lines
            // in `PatmatError.message` because failed spawn errors are persisted to SQLite
            // `operations.outcome_json` / WAL.
            return Err(spawn_exited_immediately_error(
                HostKind::Hc,
                &spec.kind,
                &addr,
            ));
        }

        let child_addr = HostAddress {
            session: session.clone(),
            pane_id: addr.clone(),
        };

        // In-memory screen inspection + verified-version Codex update-dialog safe Skip (at most
        // ONCE, NEVER blind Enter, NEVER skipping login/trust/hook/approval/choice prompts).
        let mut screen_snap = self.read_screen(&child_addr, 40).ok();
        let mut update_dialog_skipped = false;
        let mut launch_blocked = false;
        if let Some(ref snap) = screen_snap {
            if let CodexUpdateSkipPlan::SkipWithKeys { keys, .. } =
                plan_codex_update_skip(&spec.kind, spec.cli_version.as_deref(), &snap.raw_ansi)
            {
                if self.send_keys(session, &addr, &keys).is_ok() {
                    let settle = if self.test_mode {
                        Duration::from_millis(20)
                    } else {
                        Duration::from_millis(350)
                    };
                    thread::sleep(settle);
                    match self.call_get(session, &addr) {
                        Ok(refreshed) => {
                            let refreshed_state =
                                refreshed.get("state").and_then(Value::as_str).unwrap_or("");
                            if refreshed_state != "live" {
                                return Err(spawn_exited_immediately_error(
                                    HostKind::Hc,
                                    &spec.kind,
                                    &addr,
                                ));
                            }
                            final_term = refreshed;
                        }
                        Err(e) if e.code == ErrorCode::TargetNotFound => {
                            return Err(spawn_exited_immediately_error(
                                HostKind::Hc,
                                &spec.kind,
                                &addr,
                            ));
                        }
                        Err(_) => {}
                    }
                    match self.read_screen(&child_addr, 40) {
                        Ok(snap_after) => {
                            if snap_after.assess_for_host().prompt_kind != ScreenPromptKind::Update
                            {
                                update_dialog_skipped = true;
                            }
                            screen_snap = Some(snap_after);
                        }
                        Err(_) => {
                            // Post-skip screen read failed: cannot prove Update dialog cleared,
                            // so keep `update_dialog_skipped = false` and stay blocked.
                            screen_snap = None;
                            launch_blocked = true;
                        }
                    }
                }
            }
        }

        // Assess screen with `supports_screen_ansi = false` (hc 0.1.23 plain-text read) and
        // confirm brief idle stability ONLY when the input box is strictly verified `Empty`
        // (`safe_to_submit() == true`). Under frozen SPEC:76, `InputState::Unknown` (including
        // plain-text placeholders without ANSI dim proof), `NonEmpty`, dialogs, active work, and
        // unrecognized screens all fail closed so user drafts are never overwritten.
        let mut screen_assessment = screen_snap.as_ref().map(ScreenSnapshot::assess_for_host);
        let mut brief_idle_confirmed = false;
        let initial_reported = final_term
            .get("reported")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let initial_status_str = normalize_host_agent_status(
            final_term
                .get("status")
                .and_then(Value::as_object)
                .and_then(|s| s.get("state"))
                .and_then(Value::as_str),
        );
        let initial_idle = initial_status_str == "idle" || initial_status_str == "done";
        let initial_turn = final_term.get("turn").and_then(Value::as_i64);
        let hc_spawn_screen_safe = |assess: Option<ScreenAssessment>| -> bool {
            assess.is_some_and(|s| s.safe_to_submit())
        };
        if !launch_blocked
            && initial_reported
            && initial_idle
            && hc_spawn_screen_safe(screen_assessment)
        {
            let turn1 = initial_turn;
            let brief_delay = if self.test_mode {
                Duration::from_millis(20)
            } else {
                Duration::from_millis(250)
            };
            thread::sleep(brief_delay);

            match self.call_get(session, &addr) {
                Ok(term2) => {
                    let st2 = term2.get("state").and_then(Value::as_str).unwrap_or("");
                    if st2 != "live" {
                        return Err(spawn_exited_immediately_error(
                            HostKind::Hc,
                            &spec.kind,
                            &addr,
                        ));
                    }
                    let snap2 = self.read_screen(&child_addr, 40).ok();
                    let assess2 = snap2.as_ref().map(ScreenSnapshot::assess_for_host);
                    let rep2 = term2
                        .get("reported")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let status2 = normalize_host_agent_status(
                        term2
                            .get("status")
                            .and_then(Value::as_object)
                            .and_then(|s| s.get("state"))
                            .and_then(Value::as_str),
                    );
                    let turn2 = term2.get("turn").and_then(Value::as_i64);
                    let stable = rep2
                        && (status2 == "idle" || status2 == "done")
                        && turn2 == turn1
                        && hc_spawn_screen_safe(assess2);
                    final_term = term2;
                    screen_assessment = assess2;
                    brief_idle_confirmed = stable;
                }
                Err(e) if e.code == ErrorCode::TargetNotFound => {
                    return Err(spawn_exited_immediately_error(
                        HostKind::Hc,
                        &spec.kind,
                        &addr,
                    ));
                }
                Err(_) => {
                    brief_idle_confirmed = false;
                }
            }
        }

        let reported = final_term
            .get("reported")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let host_status = normalize_host_agent_status(
            final_term
                .get("status")
                .and_then(Value::as_object)
                .and_then(|s| s.get("state"))
                .and_then(Value::as_str),
        )
        .to_string();

        let child_agent = normalize_hc_terminal(&final_term, current_utc_ms());
        let identity_verified = child_agent
            .as_ref()
            .is_some_and(|a| a.listed && a.identity_verified && a.incarnation.is_some());

        let decision = evaluate_startup_readiness(&StartupObservation {
            identity_verified,
            clean_pre_turn1_pending: false,
            host_reported: reported,
            host_status,
            host_launch_blocked: launch_blocked,
            screen: screen_assessment,
            brief_idle_confirmed,
            update_dialog_skipped,
            fresh_hc_placeholder_allowed: false,
        });

        Ok(SpawnEvidence {
            pane_id: addr,
            tab_id: None,
            name: started_name,
            readiness: HostSpawnReadiness::from(decision.readiness),
            identity_stage: decision.identity_stage,
            input_state: decision.input_state,
            blocking_prompt: decision.blocking_prompt,
            background_working: decision.background_working,
            brief_idle_confirmed: decision.brief_idle_confirmed,
            update_dialog_skipped: decision.update_dialog_skipped,
            reported,
            safe_for_post_start_once: decision.safe_for_post_start_once,
            child_agent,
            native_parent,
        })
    }
}

impl HcAdapter {
    fn send_keys(&self, session: &WorkspaceSession, addr: &str, keys: &[&str]) -> HostResult<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut argv: Vec<&str> = Vec::with_capacity(keys.len() + 3);
        argv.push("keys");
        argv.push(addr);
        argv.extend(keys.iter().copied());
        argv.push("--json");
        let out = self.run_hc(session, &argv, &[], INSPECT_TIMEOUT)?;
        if out.status != Some(0) {
            return Err(classify_hc_error(&out.stderr)
                .with_stage("host")
                .with_target(addr));
        }
        Ok(())
    }

    fn inspect_addr_after_not_started(
        &self,
        target: &HostAddress,
        turn_before: Option<i64>,
    ) -> HcFollowupObservation {
        match self.call_get(&target.session, &target.pane_id) {
            Ok(term) => {
                let state = term.get("state").and_then(Value::as_str).unwrap_or("");
                let live = state == "live";
                let fg_name = term
                    .get("foreground")
                    .and_then(|f| f.get("name"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let prog_name = term
                    .get("program")
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let exited_to_shell = !live || fg_name.or(prog_name).is_some_and(is_shell_name);
                let observed_status = term
                    .get("status")
                    .and_then(|s| s.get("state"))
                    .and_then(Value::as_str)
                    .map(|s| normalize_host_agent_status(Some(s)).to_string());
                let turn_after = term.get("turn").and_then(Value::as_i64);
                HcFollowupObservation {
                    live: Some(live),
                    exited_to_shell,
                    observed_status,
                    turn_before,
                    turn_after,
                    marker_on_screen: None,
                }
            }
            Err(_) => HcFollowupObservation {
                live: None,
                exited_to_shell: false,
                observed_status: None,
                turn_before,
                turn_after: None,
                marker_on_screen: None,
            },
        }
    }

    fn inspect_after_not_started(
        &self,
        target: &VerifiedInstance,
        turn_before: Option<i64>,
    ) -> HcFollowupObservation {
        match self.call_get(&target.session, &target.pane_id) {
            Ok(term) => {
                let state = term.get("state").and_then(Value::as_str).unwrap_or("");
                let live = state == "live";
                let fg_name = term
                    .get("foreground")
                    .and_then(|f| f.get("name"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let prog_name = term
                    .get("program")
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let exited_to_shell = !live || fg_name.or(prog_name).is_some_and(is_shell_name);
                let observed_status = term
                    .get("status")
                    .and_then(|s| s.get("state"))
                    .and_then(Value::as_str)
                    .map(|s| normalize_host_agent_status(Some(s)).to_string());
                let turn_after = term.get("turn").and_then(Value::as_i64);
                HcFollowupObservation {
                    live: Some(live),
                    exited_to_shell,
                    observed_status,
                    turn_before,
                    turn_after,
                    marker_on_screen: None,
                }
            }
            Err(_) => HcFollowupObservation {
                turn_before,
                ..HcFollowupObservation::default()
            },
        }
    }
}

/// Independently verify a transient shell wrapper inside an `hc` terminal (rulings Q12 & board #43 Q2).
///
/// Requires ALL of:
/// 1. Non-shell agent `program.name` (exact known agent name/alias, or `reported == true` with
///    non-shell `program.name`).
/// 2. Kernel-verified process ancestry: `peer_pid` must be a live descendant of the terminal's
///    agent process PID (`program.pid` or `term.pid`).
/// 3. Kernel-verified process start time on that agent PID, yielding a verified `Incarnation`.
fn verify_hc_transient_shell_caller(
    term: &Value,
    peer_pid: Option<u32>,
) -> Option<(String, Incarnation)> {
    let peer = peer_pid.filter(|&p| p > 0)? as i32;
    let prog_name = term
        .get("program")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    if is_shell_name(prog_name) {
        return None;
    }
    let reported = term
        .get("reported")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let status_app = term
        .get("status")
        .and_then(Value::as_object)
        .and_then(|s| s.get("app"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let canonical_kind = if let Some(known) = recognize_agent_name(prog_name) {
        known.to_string()
    } else if reported {
        corroborated_reported_agent_kind(prog_name, status_app)?
    } else {
        return None;
    };

    let agent_pid = term
        .get("program")
        .and_then(|p| p.get("pid"))
        .and_then(Value::as_i64)
        .or_else(|| term.get("pid").and_then(Value::as_i64))
        .filter(|&p| p > 0)? as i32;

    if !is_process_descendant(peer, agent_pid) {
        return None;
    }
    let (start_us, _) = process_start_time_and_ppid(agent_pid)?;
    let inc = Incarnation {
        kind: "process".into(),
        value: format!("{agent_pid}:{start_us}"),
        source: "hc:agent_ancestry_pid".into(),
    };
    Some((canonical_kind, inc))
}

fn current_utc_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Normalize one `hc` terminal JSON object into the baseline `who --json` agent shape plus
/// separate `listed`, `identity_verified`, and `delivery_eligible` flags (rulings Q13 & board #25 Q1).
pub fn normalize_hc_terminal(term: &Value, now_ms: i64) -> Option<HostAgent> {
    let address = term.get("address")?.as_str()?.to_string();
    let state = term.get("state").and_then(Value::as_str).unwrap_or("");
    let reported = term
        .get("reported")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let labels = term.get("labels").and_then(Value::as_object);

    let patmat_name = labels
        .and_then(|l| l.get("patmat.name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let fg_name = term
        .get("foreground")
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let prog_name = term
        .get("program")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let status_obj = term.get("status").and_then(Value::as_object);
    let status_app = status_obj
        .and_then(|s| s.get("app"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let raw_incarnation = extract_hc_incarnation(term);
    let class = classify_hc_terminal_with_status(
        state,
        reported,
        fg_name,
        prog_name,
        patmat_name,
        status_app,
        raw_incarnation.is_some(),
    );
    // MF-04: never leak a verified incarnation when `classify_hc_terminal_with_status` rejected the
    // terminal (non-agent, plain shell, stale reported/status.app, or non-live state).
    let incarnation = if class.identity_verified {
        raw_incarnation
    } else {
        None
    };

    let name = patmat_name
        .or_else(|| {
            term.get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_string);

    // Derive `kind` from live process evidence FIRST so stale `status.app` left behind after an old
    // agent exits can NEVER misidentify a newly launched unmanaged process (e.g. `node`/`dsh`) or
    // different agent in a reused terminal. When `reported == true`, check
    // `corroborated_reported_agent_kind_with_program` first so status-corroborated truncated Kimi
    // titles (e.g. `fg="Kimi Cod"`, `program="zsh"`, `status.app="kimi"`) normalize to canonical
    // `"kimi"` while mismatched/stale `status.app` still falls back to live process evidence.
    let kind = if reported {
        corroborated_reported_agent_kind_with_program(fg_name, prog_name, status_app)
            .or_else(|| recognize_agent_process(fg_name, prog_name).map(str::to_string))
    } else {
        recognize_agent_process(fg_name, prog_name).map(str::to_string)
    }
    .or_else(|| {
        fg_name.or(prog_name).map(|p| {
            recognize_agent_name(p)
                .map(str::to_string)
                .unwrap_or_else(|| normalize_process_name(p))
        })
    })
    .or_else(|| {
        status_app.map(|app| {
            recognize_agent_name(app)
                .map(str::to_string)
                .unwrap_or_else(|| normalize_process_name(app))
        })
    })
    .unwrap_or_else(|| "agent".to_string());
    // Only trust `status.state` when `reported=true` is corroborated with the live process;
    // otherwise stale status from a previously exited agent must report `"unknown"`.
    // Normalize through `normalize_host_agent_status` so `"error"` aligns with `"blocked"` across
    // CLI, MCP, and `mods/patmat/main.js`.
    let agent_status = if class.delivery_eligible {
        normalize_host_agent_status(
            status_obj
                .and_then(|s| s.get("state"))
                .and_then(Value::as_str),
        )
        .to_string()
    } else {
        "unknown".to_string()
    };

    let cwd = term
        .get("foreground")
        .and_then(|f| f.get("cwd"))
        .or_else(|| term.get("cwd"))
        .cloned()
        .unwrap_or(Value::Null);

    let turn = term.get("turn").cloned().unwrap_or(Value::Null);
    let title = term
        .get("title")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .unwrap_or(Value::Null);

    // Build `tokens` matching baseline HC_AGENT jq projection (dropping null entries).
    let mut tokens = Map::new();
    if let Some(v) = labels
        .and_then(|l| l.get("patmat.name"))
        .filter(|v| !v.is_null())
    {
        tokens.insert("name".into(), v.clone());
    }
    if let Some(v) = labels
        .and_then(|l| l.get("patmat.short"))
        .filter(|v| !v.is_null())
    {
        tokens.insert("short".into(), v.clone());
    }
    if let Some(v) = labels
        .and_then(|l| l.get("patmat.role"))
        .filter(|v| !v.is_null())
    {
        tokens.insert("role".into(), v.clone());
    }
    let doing_at_ms: i64 = labels
        .and_then(|l| l.get("patmat.doing_at"))
        .and_then(|v| match v {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        })
        .unwrap_or(0);
    if doing_at_ms.saturating_add(DOING_TTL_MS) > now_ms {
        if let Some(v) = labels
            .and_then(|l| l.get("patmat.doing"))
            .filter(|v| !v.is_null())
        {
            tokens.insert("doing".into(), v.clone());
        }
    }
    if let Some(p) = term.get("parent").filter(|v| !v.is_null()) {
        tokens.insert("parent".into(), p.clone());
    }
    // Phase 2 #28: read back daemon-owned compact progress projection labels into `tokens`
    // (mirroring `herdr` token keys and `mods/patmat/main.js` TTL semantics).
    if let Some(v) = labels
        .and_then(|l| l.get("patmat.instance_id"))
        .filter(|v| !v.is_null() && v.as_str() != Some(""))
    {
        tokens.insert("instance_id".into(), v.clone());
    }
    let progress_at_ms: i64 = labels
        .and_then(|l| l.get("patmat.progress_at"))
        .and_then(|v| match v {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        })
        .unwrap_or(0);
    if progress_at_ms > 0 && progress_at_ms.saturating_add(DOING_TTL_MS) > now_ms {
        for &(label_key, token_key) in &[
            ("patmat.turn", "turn"),
            ("patmat.progress_rev", "progress_rev"),
            ("patmat.progress_at", "progress_at"),
            ("patmat.progress", "progress"),
            ("patmat.turn_state", "turn_state"),
            ("patmat.waiting_on", "waiting_on"),
            ("patmat.turn_started_at", "turn_started_at"),
        ] {
            if let Some(v) = labels
                .and_then(|l| l.get(label_key))
                .filter(|v| !v.is_null() && v.as_str() != Some(""))
            {
                tokens.insert(token_key.into(), v.clone());
            }
        }
    }

    // Exact baseline field order and keys for `who --json` compatibility!
    let raw = json!({
        "pane_id": address,
        "name": name,
        "agent": kind,
        "agent_status": agent_status,
        "cwd": cwd,
        "tab_id": Value::Null,
        "state_change_seq": turn,
        "terminal_title_stripped": title,
        "listed": class.listed,
        "tokens": Value::Object(tokens),
    });

    Some(HostAgent {
        pane_id: address,
        name,
        kind,
        status: agent_status,
        incarnation,
        listed: class.listed,
        identity_verified: class.identity_verified,
        delivery_eligible: class.delivery_eligible,
        raw,
    })
}

/// Return the canonical verified agent kind when `term.program.name` itself is a non-shell agent
/// (either a known coding agent/alias, or a corroborated `reported=true` custom reporter).
fn verified_hc_agent_program_kind(term: &Value) -> Option<String> {
    let prog_name = term
        .get("program")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    if is_shell_name(prog_name) {
        return None;
    }
    if let Some(known) = recognize_agent_name(prog_name) {
        return Some(known.to_string());
    }
    let reported = term
        .get("reported")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if reported {
        let status_app = term
            .get("status")
            .and_then(Value::as_object)
            .and_then(|s| s.get("app"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        return corroborated_reported_agent_kind(prog_name, status_app);
    }
    None
}

/// Extract transient-invisibility evidence for a live, currently unlisted `hc` terminal so
/// `who`/`ask`/`tell`/`reply` refreshes do not falsely mark a still-live agent ended when it
/// temporarily spawns a foreground shell or subprocess, while still marking confirmed exits ended.
fn extract_hc_transient_live(term: &Value, test_mode: bool) -> Option<TransientLiveAgent> {
    if term.get("state").and_then(Value::as_str) != Some("live") {
        return None;
    }
    let address = term.get("address")?.as_str()?.to_string();
    let fg_pid = term
        .get("foreground")
        .and_then(|f| f.get("pid"))
        .and_then(Value::as_i64)
        .filter(|&p| p > 0)
        .map(|p| p as u32);

    // Path A: Terminal's own `program` is a verified non-shell agent (e.g. `hc run -- codex`).
    if let Some(prog_kind) = verified_hc_agent_program_kind(term) {
        let prog_pid = term
            .get("program")
            .and_then(|p| p.get("pid"))
            .and_then(Value::as_i64)
            .filter(|&p| p > 0);
        let term_pid = term.get("pid").and_then(Value::as_i64).filter(|&p| p > 0);
        let agent_pid = prog_pid.or(term_pid);

        if let Some(apid) = agent_pid {
            if let Some((start_us, _)) = process_start_time_and_ppid(apid as i32) {
                // If foreground.pid is also a live OS process, verify it descends from `apid`.
                let fg_ok = match fg_pid {
                    Some(f) if process_start_time_and_ppid(f as i32).is_some() => {
                        is_process_descendant(f as i32, apid as i32)
                    }
                    _ => true,
                };
                if fg_ok {
                    return Some(TransientLiveAgent {
                        pane_id: address,
                        kind: Some(prog_kind),
                        incarnation: Some(Incarnation {
                            kind: "process".into(),
                            value: format!("{apid}:{start_us}"),
                            source: "hc:program_pid".into(),
                        }),
                        foreground_pid: fg_pid,
                    });
                }
                return None;
            }
            // In isolated mock tests, synthetic PIDs are corroborated by `created_ms`.
            if test_mode {
                if let Some(created_ms) = term.get("created_ms").and_then(Value::as_u64) {
                    let inc = if prog_pid.is_some() {
                        Incarnation {
                            kind: "process".into(),
                            value: format!("{apid}:{created_ms}"),
                            source: "hc:program_pid_created".into(),
                        }
                    } else {
                        Incarnation {
                            kind: "terminal".into(),
                            value: format!("{apid}:{created_ms}"),
                            source: "hc:terminal_pid_created".into(),
                        }
                    };
                    return Some(TransientLiveAgent {
                        pane_id: address,
                        kind: Some(prog_kind),
                        incarnation: Some(inc),
                        foreground_pid: fg_pid,
                    });
                }
            }
        }
        return None;
    }

    // Path B: Shell-launched agent (e.g. `claude` started inside `zsh`) temporarily running a
    // foreground command; pass the live foreground PID so daemon reconciliation can corroborate
    // against the original recorded agent PID via kernel start time and ancestry.
    if let Some(fpid) = fg_pid {
        if process_start_time_and_ppid(fpid as i32).is_some() {
            return Some(TransientLiveAgent {
                pane_id: address,
                kind: None,
                incarnation: None,
                foreground_pid: Some(fpid),
            });
        }
    }

    None
}

/// Extract incarnation evidence for an `hc` terminal (rulings Q11):
/// 1. When `program` is a verified non-shell agent with a live OS `program.pid` (and foreground is
///    either the same process, absent, or a descendant subprocess), preserve the original agent
///    process identity `{program.pid}:{start_us}` so foreground child commands never churn identity.
/// 2. Foreground process PID + kernel creation time (if PID is live on this host), else
///    `{foreground.pid}:{created_ms}` or `{program.pid}:{created_ms}` in mock fixtures.
/// 3. Terminal `(pid, created_ms)` when both are present (mock / headless core).
fn extract_hc_incarnation(term: &Value) -> Option<Incarnation> {
    let fg_pid = term
        .get("foreground")
        .and_then(|f| f.get("pid"))
        .and_then(Value::as_i64)
        .filter(|&p| p > 0);
    let has_agent_program = verified_hc_agent_program_kind(term).is_some();
    let prog_pid = if has_agent_program {
        term.get("program")
            .and_then(|p| p.get("pid"))
            .and_then(Value::as_i64)
            .filter(|&p| p > 0)
    } else {
        None
    };

    if let Some(ppid) = prog_pid {
        if let Some((start_us, _)) = process_start_time_and_ppid(ppid as i32) {
            let preserve_prog = match fg_pid {
                None => true,
                Some(fp) if fp == ppid => true,
                Some(fp) => is_process_descendant(fp as i32, ppid as i32),
            };
            if preserve_prog {
                let source = if fg_pid == Some(ppid) {
                    "hc:foreground_pid"
                } else {
                    "hc:program_pid"
                };
                return Some(Incarnation {
                    kind: "process".into(),
                    value: format!("{ppid}:{start_us}"),
                    source: source.into(),
                });
            }
        }
    }

    if let Some(fg_pid) = fg_pid {
        if let Some((start_us, _)) = process_start_time_and_ppid(fg_pid as i32) {
            return Some(Incarnation {
                kind: "process".into(),
                value: format!("{fg_pid}:{start_us}"),
                source: "hc:foreground_pid".into(),
            });
        }
        // In mock fixtures foreground.pid may be synthetic; combine with created_ms if present.
        if let Some(created_ms) = term.get("created_ms").and_then(Value::as_u64) {
            return Some(Incarnation {
                kind: "process".into(),
                value: format!("{fg_pid}:{created_ms}"),
                source: "hc:foreground_pid_created".into(),
            });
        }
    }
    if let Some(ppid) = prog_pid {
        if let Some(created_ms) = term.get("created_ms").and_then(Value::as_u64) {
            return Some(Incarnation {
                kind: "process".into(),
                value: format!("{ppid}:{created_ms}"),
                source: "hc:program_pid_created".into(),
            });
        }
    }
    if let (Some(pid), Some(created_ms)) = (
        term.get("pid").and_then(Value::as_u64),
        term.get("created_ms").and_then(Value::as_u64),
    ) {
        return Some(Incarnation {
            kind: "terminal".into(),
            value: format!("{pid}:{created_ms}"),
            source: "hc:terminal_pid_created".into(),
        });
    }
    None
}

fn hc_output_reports_incomplete(raw: &str) -> bool {
    raw.lines().any(|l| {
        l.trim()
            .to_ascii_lowercase()
            .starts_with("[hc] incomplete:")
    })
}

fn should_fallback_hc_scrollback_read_error(host_kind: Option<&str>, err: &PatmatError) -> bool {
    host_kind.is_some_and(|k| k.eq_ignore_ascii_case("timeout"))
        || err.code == ErrorCode::ReadFailed
}

fn classify_hc_error(stderr: &str) -> PatmatError {
    classify_hc_error_with_kind(stderr).1
}

fn classify_hc_error_with_kind(stderr: &str) -> (Option<String>, PatmatError) {
    if let Ok(v) = serde_json::from_str::<Value>(stderr.trim()) {
        let raw_kind = v
            .get("error")
            .and_then(|e| e.get("kind"))
            .and_then(Value::as_str)
            .or_else(|| {
                v.get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("");
        let raw_msg = v
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or(stderr.trim());
        let host_kind = sanitize_host_error_code(raw_kind);
        let safe_msg = controlled_host_error_summary(HostKind::Hc, host_kind.as_deref(), raw_msg);
        let err = classify_host_error(HostKind::Hc, host_kind.as_deref(), &safe_msg);
        return (host_kind, err);
    }
    let safe_msg = controlled_host_error_summary(HostKind::Hc, None, stderr.trim());
    (None, classify_host_error(HostKind::Hc, None, &safe_msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_hc_terminals_with_r1_and_doing_ttl() {
        let now = 1_700_000_000_000i64;
        // Reported claude with valid doing
        let t1 = json!({
            "address": "t1", "name": "t1", "state": "live", "reported": true, "turn": 2,
            "cwd": "/tmp/app", "foreground": {"name": "claude", "cwd": "/tmp/app"},
            "status": {"app": "claude", "state": "working"},
            "labels": {"patmat.name": "app", "patmat.short": "主控", "patmat.doing": "协调", "patmat.doing_at": (now - 1000).to_string()}
        });
        let a1 = normalize_hc_terminal(&t1, now).unwrap();
        assert!(a1.listed && a1.delivery_eligible);
        assert_eq!(a1.raw["tokens"]["doing"], "协调");

        // Expired doing at exact boundary (doing_at + DOING_TTL_MS == now -> expired)
        let t_exp = json!({
            "address": "t2", "name": "t2", "state": "live", "reported": true, "turn": 1,
            "foreground": {"name": "codex"}, "status": {"app": "codex", "state": "idle"},
            "labels": {"patmat.name": "api", "patmat.doing": "old", "patmat.doing_at": (now - DOING_TTL_MS).to_string()}
        });
        let a_exp = normalize_hc_terminal(&t_exp, now).unwrap();
        assert!(a_exp.raw["tokens"].get("doing").is_none());

        // R1 defect: dsh running under node with patmat.name label & reported=false -> MUST NOT BE LISTED
        let t_r1 = json!({
            "address": "t9", "name": "dsh-pane", "state": "live", "reported": false, "turn": 1,
            "foreground": {"name": "node", "argv": ["node", "/opt/homebrew/bin/dsh", "--profile", "acp"]},
            "status": null,
            "labels": {"patmat.name": "dsh-dev", "patmat.short": "深度"}
        });
        let a_r1 = normalize_hc_terminal(&t_r1, now).unwrap();
        assert!(!a_r1.listed && !a_r1.delivery_eligible);

        // kimi-dev compatibility: reported=false, foreground=kimi, patmat.name -> listed read-only, NOT delivery_eligible
        let t_kimi = json!({
            "address": "t4", "name": "t4", "state": "live", "reported": false, "turn": 1,
            "pid": 1004, "created_ms": 1700000004000u64,
            "foreground": {"name": "kimi", "cwd": "/tmp/kimi"}, "status": null,
            "labels": {"patmat.name": "kimi-dev", "patmat.short": "Kimi"}
        });
        let a_kimi = normalize_hc_terminal(&t_kimi, now).unwrap();
        assert!(a_kimi.listed && a_kimi.identity_verified && !a_kimi.delivery_eligible);
        assert!(a_kimi.incarnation.is_some());

        // MF-04: non-agent / shell / exited terminals must NOT leak incarnation even with pid+created_ms!
        for unverified in [
            json!({
                "address": "t8", "name": "t8", "state": "live", "reported": false, "turn": 1,
                "pid": 2001, "created_ms": 1700000001000u64,
                "foreground": {"name": "node"}, "status": null,
                "labels": {"patmat.name": "node-app"}
            }),
            json!({
                "address": "t9", "name": "t9", "state": "live", "reported": true, "turn": 1,
                "pid": 2002, "created_ms": 1700000002000u64,
                "foreground": {"name": "zsh"}, "status": {"app": "claude", "state": "idle"},
                "labels": {"patmat.name": "shell-back"}
            }),
            json!({
                "address": "t10", "name": "t10", "state": "exited", "reported": true, "turn": 1,
                "pid": 2003, "created_ms": 1700000003000u64,
                "foreground": {"name": "claude"}, "status": {"app": "claude", "state": "idle"},
                "labels": {"patmat.name": "dead"}
            }),
        ] {
            let a = normalize_hc_terminal(&unverified, now).unwrap();
            assert!(!a.listed);
            assert!(!a.identity_verified);
            assert!(
                a.incarnation.is_none(),
                "must clear incarnation for {:?}",
                unverified["address"]
            );
        }

        // MF-14: empty-string filtering on patmat.name / foreground.name and fallback to program.name
        let t_prog = json!({
            "address": "t11", "name": "fallback-name", "state": "live", "reported": false, "turn": 1,
            "pid": 2004, "created_ms": 1700000004000u64,
            "foreground": {"name": ""}, "program": {"name": "/opt/homebrew/bin/codex"},
            "status": null, "labels": {"patmat.name": ""}
        });
        let a_prog = normalize_hc_terminal(&t_prog, now).unwrap();
        assert_eq!(a_prog.name.as_deref(), Some("fallback-name"));
        assert_eq!(a_prog.kind, "codex");

        let t_kimi_prog = json!({
            "address": "t12", "name": "t12", "state": "live", "reported": false, "turn": 1,
            "pid": 2005, "created_ms": 1700000005000u64,
            "foreground": {"name": ""}, "program": {"name": "kimi"},
            "status": null, "labels": {"patmat.name": "kimi-dev"}
        });
        let a_kp = normalize_hc_terminal(&t_kimi_prog, now).unwrap();
        assert!(a_kp.listed && a_kp.identity_verified);
        assert_eq!(a_kp.kind, "kimi");
    }

    #[cfg(unix)]
    #[test]
    fn hc_resolve_session_unifies_default_socket_and_rotates_on_recreate() {
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join(".local/state/herdr-core/default");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let sock_path = sock_dir.join("default.sock");
        std::fs::write(&sock_path, b"").unwrap();

        let env = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(PathBuf::from("/usr/bin/true")),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);

        let from_discover = adapter.resolve_session(None).unwrap();
        let claims = CallerClaims {
            host: Some(HostKind::Hc),
            hc_terminal_socket: Some(sock_path.to_string_lossy().into_owned()),
            ..CallerClaims::default()
        };
        let from_explicit = adapter.resolve_session(Some(&claims)).unwrap();
        assert_eq!(from_discover.endpoint, from_explicit.endpoint);
        assert_eq!(from_discover.host_generation, from_explicit.host_generation);
        assert!(from_discover.host_generation.starts_with("sock:"));

        // Keep the old inode alive while replacing default.sock with a new file (new inode).
        let old_copy = sock_dir.join("old.sock");
        std::fs::rename(&sock_path, &old_copy).unwrap();
        std::fs::write(&sock_path, b"restarted").unwrap();
        let after_restart = adapter.resolve_session(None).unwrap();
        assert_eq!(after_restart.endpoint, from_discover.endpoint);
        assert_ne!(after_restart.host_generation, from_discover.host_generation);
    }

    #[cfg(unix)]
    #[test]
    fn hc_identify_caller_rejects_non_agent_and_deliver_handles_malformed_json_and_busy() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let mode_file = dir.path().join("mode");
        let script = format!(
            "#!/bin/sh\nmode=$(cat '{}' 2>/dev/null || echo non_agent)\ncase \"$1\" in\n  get)\n    if [ \"$mode\" = non_agent ]; then\n      printf '{{\"address\":\"t1\",\"state\":\"live\",\"reported\":false,\"pid\":123,\"created_ms\":1000,\"foreground\":{{\"name\":\"node\"}},\"status\":null,\"labels\":{{\"patmat.name\":\"n1\"}}}}\\n'\n    else\n      printf '{{\"address\":\"t2\",\"state\":\"live\",\"reported\":true,\"pid\":124,\"created_ms\":1000,\"foreground\":{{\"name\":\"claude\"}},\"status\":{{\"app\":\"claude\",\"state\":\"idle\"}},\"labels\":{{\"patmat.name\":\"c1\"}}}}\\n'\n    fi\n    ;;\n  send)\n    case \"$mode\" in\n      json_null) printf 'null\\n' ;;\n      json_err) printf '{{\"error\":{{\"kind\":\"bad\"}}}}\\n' ;;\n      json_empty_obj) printf '{{}}\\n' ;;\n      *) printf '{{\"started\":true}}\\n' ;;\n    esac\n    ;;\nesac\n",
            mode_file.display()
        );
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let limiter = Arc::new(SubprocessLimiter::new(1));
        let adapter = HcAdapter::new(env.clone(), Arc::clone(&limiter), true);

        // MF-04: non-reporting `node` caller rejected with IdentityUnverified (exit 9).
        std::fs::write(&mode_file, "non_agent").unwrap();
        let claims = CallerClaims {
            host: Some(HostKind::Hc),
            pane_id: Some("t1".into()),
            ..CallerClaims::default()
        };
        let err = adapter.identify_caller(&claims, None, 0).unwrap_err();
        assert_eq!(err.code, ErrorCode::IdentityUnverified);

        let session = adapter.resolve_session(None).unwrap();
        let target = VerifiedInstance {
            instance_id: "inst_1".into(),
            session,
            pane_id: "t2".into(),
            kind: "claude".into(),
            incarnation: Incarnation {
                kind: "terminal".into(),
                value: "124:1000".into(),
                source: "hc:terminal_pid_created".into(),
            },
        };
        let envl = Envelope {
            marker: "[pat&mat ask a1]".into(),
            text: "hello".into(),
            seq_before: None,
            target_label: "c1".into(),
        };

        // MF-13: exit-0 non-object / error / missing-started JSON must map to DeliveryUnknown, NOT Delivered.
        for bad_mode in ["json_null", "json_err", "json_empty_obj"] {
            std::fs::write(&mode_file, bad_mode).unwrap();
            let ev = adapter.deliver(&target, &envl).unwrap();
            assert_eq!(
                ev.classification.delivery,
                patmat_core::evidence::DeliveryState::Unknown,
                "mode={bad_mode} must NOT classify as Delivered"
            );
        }

        // MF-13: pre-dispatch Busy (limiter exhausted) propagates Err(Busy), NOT DeliveryUnknown.
        std::fs::write(&mode_file, "ok").unwrap();
        let zero_limiter = Arc::new(SubprocessLimiter::new(0));
        let busy_adapter = HcAdapter::new(env.clone(), zero_limiter, true);
        let busy_err = busy_adapter.deliver(&target, &envl).unwrap_err();
        assert_eq!(busy_err.code, ErrorCode::Busy);
        assert_eq!(busy_err.delivery, Some(DeliveryCertainty::Failed));

        // MF-13: pre-spawn failure (nonexistent hc binary) propagates Err(HostUnavailable), NOT DeliveryUnknown.
        let mut missing_env = env;
        missing_env.hc_bin = Some(dir.path().join("no-such-hc-bin"));
        let missing_adapter = HcAdapter::new(missing_env, limiter, true);
        // Inspect will fail pre-dispatch with HostUnavailable + Failed delivery certainty.
        let spawn_err = missing_adapter.deliver(&target, &envl).unwrap_err();
        assert_eq!(spawn_err.code, ErrorCode::HostUnavailable);
        assert_eq!(spawn_err.delivery, Some(DeliveryCertainty::Failed));
    }

    #[cfg(unix)]
    #[test]
    fn f6_hc_deliver_final_check_rejects_replaced_incarnation_and_kind_with_zero_sends() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let get_json_file = dir.path().join("get.json");
        let send_log = dir.path().join("send.log");
        let script = format!(
            r#"#!/bin/sh
case "$1" in
  get)
    cat '{}'
    ;;
  send)
    printf '%s\n' "$*" >> '{}'
    printf '{{"started":true}}\n'
    ;;
esac
"#,
            get_json_file.display(),
            send_log.display(),
        );
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);
        let session = adapter.resolve_session(None).unwrap();
        let target = VerifiedInstance {
            instance_id: "inst_target".into(),
            session,
            pane_id: "t2".into(),
            kind: "claude".into(),
            incarnation: Incarnation {
                kind: "terminal".into(),
                value: "124:1000".into(),
                source: "hc:terminal_pid_created".into(),
            },
        };
        let envl = Envelope {
            marker: "[pat&mat ask a1]".into(),
            text: "hello".into(),
            seq_before: None,
            target_label: "c1".into(),
        };

        // 1. Replaced incarnation (still live + reported + delivery_eligible=true, same kind="claude",
        //    different pid/created_ms) -> MUST fail with StaleInstance and ZERO hc send calls!
        std::fs::write(
            &get_json_file,
            r#"{"address":"t2","state":"live","reported":true,"pid":999,"created_ms":2000,"foreground":{"name":"claude"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"c1"}}"#,
        )
        .unwrap();
        let err_inc = adapter.deliver(&target, &envl).unwrap_err();
        assert_eq!(err_inc.code, ErrorCode::StaleInstance);
        assert_eq!(err_inc.delivery, Some(DeliveryCertainty::Failed));

        // 2. Replaced kind (same pid/created_ms, delivery_eligible=true, but kind changed to codex)
        //    -> MUST fail with StaleInstance and ZERO hc send calls!
        std::fs::write(
            &get_json_file,
            r#"{"address":"t2","state":"live","reported":true,"pid":124,"created_ms":1000,"foreground":{"name":"codex"},"status":{"app":"codex","state":"idle"},"labels":{"patmat.name":"c1"}}"#,
        )
        .unwrap();
        let err_kind = adapter.deliver(&target, &envl).unwrap_err();
        assert_eq!(err_kind.code, ErrorCode::StaleInstance);
        assert_eq!(err_kind.delivery, Some(DeliveryCertainty::Failed));

        // 3. Reverted to shell or reused by unmanaged node with stale reported+status.app
        //    -> MUST fail with StaleInstance and ZERO hc send calls!
        for stale_term in [
            r#"{"address":"t2","state":"live","reported":true,"pid":124,"created_ms":1000,"foreground":{"name":"zsh"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"c1"}}"#,
            r#"{"address":"t2","state":"live","reported":true,"pid":124,"created_ms":1000,"foreground":{"name":"node"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"c1"}}"#,
        ] {
            std::fs::write(&get_json_file, stale_term).unwrap();
            let err_stale = adapter.deliver(&target, &envl).unwrap_err();
            assert_eq!(err_stale.code, ErrorCode::StaleInstance);
            assert_eq!(err_stale.delivery, Some(DeliveryCertainty::Failed));
        }

        // 4. Non-reporting listed agent (`kimi`) -> CapabilityUnverified and ZERO hc send calls!
        std::fs::write(
            &get_json_file,
            r#"{"address":"t2","state":"live","reported":false,"pid":124,"created_ms":1000,"foreground":{"name":"kimi"},"status":null,"labels":{"patmat.name":"c1"}}"#,
        )
        .unwrap();
        let err_cap = adapter.deliver(&target, &envl).unwrap_err();
        assert_eq!(err_cap.code, ErrorCode::CapabilityUnverified);
        assert_eq!(err_cap.delivery, Some(DeliveryCertainty::Failed));

        assert!(
            !send_log.exists(),
            "ZERO hc send calls permitted when final check detects replacement or ineligibility"
        );

        // 5. Exact matching kind & incarnation succeeds with exactly 1 hc send call.
        std::fs::write(
            &get_json_file,
            r#"{"address":"t2","state":"live","reported":true,"pid":124,"created_ms":1000,"foreground":{"name":"claude"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"c1"}}"#,
        )
        .unwrap();
        let ok = adapter.deliver(&target, &envl).unwrap();
        assert_eq!(
            ok.classification.delivery,
            patmat_core::evidence::DeliveryState::Delivered
        );
        let sends = std::fs::read_to_string(&send_log).unwrap();
        assert_eq!(sends.lines().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn p1_hc_stale_reported_and_status_app_rejects_reused_terminal_node_and_dsh() {
        use std::os::unix::fs::PermissionsExt;

        let now = 1_700_000_000_000i64;
        // Reused terminal: old claude exited leaving stale reported=true + status.app="claude",
        // now running unmanaged `node` (e.g. `node /opt/homebrew/bin/dsh`).
        let reused_node = json!({
            "address": "t1", "name": "t1", "state": "live", "reported": true, "turn": 3,
            "pid": 5001, "created_ms": 1700000001000u64,
            "program": {"name": "zsh", "pid": 5001},
            "foreground": {"name": "node", "argv": ["node", "/opt/homebrew/bin/dsh", "--profile", "acp"]},
            "status": {"app": "claude", "state": "idle"},
            "labels": {"patmat.name": "app"}
        });
        let a_node = normalize_hc_terminal(&reused_node, now).unwrap();
        assert!(!a_node.listed && !a_node.identity_verified && !a_node.delivery_eligible);
        assert!(a_node.incarnation.is_none());
        assert_eq!(
            a_node.kind, "node",
            "stale status.app must not misidentify node as claude"
        );
        assert_eq!(a_node.status, "unknown");

        // Reused terminal running unmanaged `dsh` directly (both with stale status.app="codex"
        // and self-matching status.app="dsh").
        for stale_app in ["codex", "dsh"] {
            let reused_dsh = json!({
                "address": "t2", "name": "t2", "state": "live", "reported": true, "turn": 2,
                "pid": 5002, "created_ms": 1700000002000u64,
                "foreground": {"name": "dsh"},
                "status": {"app": stale_app, "state": "idle"},
                "labels": {"patmat.name": "dsh-dev"}
            });
            let a_dsh = normalize_hc_terminal(&reused_dsh, now).unwrap();
            assert!(!a_dsh.listed && !a_dsh.identity_verified && !a_dsh.delivery_eligible);
            assert!(a_dsh.incarnation.is_none());
            assert_eq!(a_dsh.kind, "dsh");
            assert_eq!(a_dsh.status, "unknown");
        }

        // Reused terminal running unreported `kimi` after old `claude` exited leaving stale
        // reported=true + status={"app":"claude","state":"idle"}: MUST list read-only as `kimi`
        // (`delivery_eligible=false`, `status="unknown"`), NEVER as delivery-eligible `claude`!
        let reused_kimi = json!({
            "address": "t3", "name": "t3", "state": "live", "reported": true, "turn": 5,
            "pid": 5003, "created_ms": 1700000003000u64,
            "program": {"name": "zsh", "pid": 5003},
            "foreground": {"name": "kimi"},
            "status": {"app": "claude", "state": "idle"},
            "labels": {"patmat.name": "app"}
        });
        let a_kimi = normalize_hc_terminal(&reused_kimi, now).unwrap();
        assert!(a_kimi.listed && a_kimi.identity_verified && !a_kimi.delivery_eligible);
        assert_eq!(a_kimi.kind, "kimi");
        assert_eq!(a_kimi.status, "unknown");

        // `identify_caller` MUST also reject reused terminals running `node`, `dsh`, or a `node`
        // program spawning a transient `bash` wrapper even when stale `reported=true` is present!
        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let get_json_file = dir.path().join("get.json");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = get ]; then cat '{}'; fi\n",
            get_json_file.display()
        );
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();
        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);
        let my_pid = std::process::id();

        let node_transient_shell = json!({
            "address": "t4", "state": "live", "reported": true, "pid": my_pid,
            "program": {"name": "node", "pid": my_pid},
            "foreground": {"name": "bash", "pid": my_pid},
            "status": {"app": "claude", "state": "idle"},
            "labels": {"patmat.name": "app"}
        });
        for term in [reused_node, node_transient_shell] {
            let addr = term["address"].as_str().unwrap().to_string();
            std::fs::write(&get_json_file, term.to_string()).unwrap();
            let claims = CallerClaims {
                host: Some(HostKind::Hc),
                pane_id: Some(addr),
                ..CallerClaims::default()
            };
            let err = adapter
                .identify_caller(&claims, Some(my_pid), now)
                .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::IdentityUnverified,
                "stale reported=true must NOT authorize unmanaged node caller: {err:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn p1_hc_roster_snapshot_distinguishes_transient_shell_from_confirmed_exit() {
        use std::os::unix::fs::PermissionsExt;

        let my_pid = std::process::id();
        let (my_start_us, _) = process_start_time_and_ppid(my_pid as i32)
            .expect("current test process must have kernel start time on macOS");

        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let list_json = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "terminals": [
                    {
                        "address": "t_live_agent",
                        "state": "live",
                        "reported": true,
                        "program": {"name": "codex", "pid": my_pid},
                        "foreground": {"name": "codex"},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "live-cx"}
                    },
                    {
                        "address": "t_transient_shell",
                        "state": "live",
                        "reported": true,
                        "program": {"name": "codex", "pid": my_pid},
                        "foreground": {"name": "zsh", "pid": my_pid},
                        "status": {"app": "codex", "state": "working"},
                        "labels": {"patmat.name": "busy-cx"}
                    },
                    {
                        "address": "t_exited",
                        "state": "exited",
                        "reported": true,
                        "program": {"name": "codex", "pid": my_pid},
                        "foreground": {"name": "zsh", "pid": my_pid},
                        "status": {"app": "codex", "state": "idle"},
                        "labels": {"patmat.name": "gone-cx"}
                    },
                    {
                        "address": "t_dead_shell_program",
                        "state": "live",
                        "reported": false,
                        "program": {"name": "zsh", "pid": 999998},
                        "foreground": {"name": "zsh", "pid": 999999},
                        "status": null,
                        "labels": {"patmat.name": "dead-sh"}
                    }
                ]
            }
        });
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = connect ]; then cat >/dev/null; printf '%s\\n' '{}'; fi\n",
            list_json
        );
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        let session = adapter.resolve_session(None).unwrap();
        let snap = adapter.roster_snapshot(&session, 0).unwrap();

        // Only `t_live_agent` is listed on the ordinary roster, and its incarnation uses the
        // original `program.pid` (`{my_pid}:{my_start_us}`) even when `foreground.pid` is absent!
        assert_eq!(snap.agents.len(), 1);
        assert_eq!(snap.agents[0].pane_id, "t_live_agent");
        assert_eq!(
            snap.agents[0].incarnation.as_ref().unwrap().value,
            format!("{my_pid}:{my_start_us}")
        );

        // `t_transient_shell` is unlisted (not deliverable into zsh) but preserved in
        // `transient_live` with the exact original `{my_pid}:{my_start_us}` process identity!
        // `t_exited` and `t_dead_shell_program` are NOT in `transient_live`!
        assert_eq!(snap.transient_live.len(), 1);
        assert_eq!(snap.transient_live[0].pane_id, "t_transient_shell");
        assert_eq!(snap.transient_live[0].kind.as_deref(), Some("codex"));
        assert_eq!(
            snap.transient_live[0].incarnation.as_ref().unwrap().value,
            format!("{my_pid}:{my_start_us}")
        );
    }

    #[cfg(unix)]
    #[test]
    fn hc_spawn_immediate_exit_never_reads_or_leaks_screen_canary() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let canary = "PM_CANARY_HC_UNIT_SECRET_904";
        let read_flag = dir.path().join("read_was_called");
        let script = format!(
            r#"#!/bin/sh
if [ "$1" = "run" ]; then
  printf '{{"address":"t_gone"}}\n'
  exit 0
fi
if [ "$1" = "wait" ]; then
  exit 0
fi
if [ "$1" = "get" ]; then
  printf '{{"address":"t_gone","state":"exited","reported":false,"parent":"t_parent","program":{{"name":"claude","pid":123}},"foreground":{{"name":"claude","pid":123}}}}\n'
  exit 0
fi
if [ "$1" = "connect" ]; then
  cat >/dev/null
  printf '{{"result":{{"terminals":[]}}}}\n'
  exit 0
fi
if [ "$1" = "read" ]; then
  touch "{}"
  printf '{}\n'
  exit 0
fi
printf '{{}}\n'
"#,
            read_flag.display(),
            canary
        );
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        let session = adapter.resolve_session(None).unwrap();
        let parent = VerifiedInstance {
            instance_id: "inst_parent".into(),
            session,
            pane_id: "t_parent".into(),
            kind: "codex".into(),
            incarnation: Incarnation {
                kind: "proc".into(),
                value: "1:1".into(),
                source: "hc".into(),
            },
        };
        let spec = SpawnSpec {
            kind: "claude".into(),
            cwd: "/tmp".into(),
            base_name: "gone-child".into(),
            explicit_name: Some("gone-child".into()),
            short: None,
            role: None,
            args: Vec::new(),
            context_injection_args: Vec::new(),
            initial_prompt: None,
            cli_version: None,
            hc_scope: None,
        };
        let err = adapter.spawn(&parent, &spec).unwrap_err();
        assert_eq!(err.code, ErrorCode::TargetGone);
        assert_eq!(err.exit_code, 6);
        assert_eq!(err.recovery, patmat_core::ErrorRecovery::Terminal);
        assert!(!err.retry_safe);
        assert!(err.message.contains("exited right after starting"));
        assert!(
            !err.message.contains(canary),
            "screen canary leaked into error message: {}",
            err.message
        );
        assert!(
            !read_flag.exists(),
            "hc spawn immediate exit must NOT invoke `hc read` at all"
        );
    }

    #[cfg(unix)]
    #[test]
    fn hc_normalizes_error_status_to_blocked_and_supports_read_screen_and_interrupt() {
        use std::os::unix::fs::PermissionsExt;

        let raw = json!({
            "address": "t_err",
            "state": "live",
            "reported": true,
            "program": {"name": "codex", "pid": std::process::id()},
            "foreground": {"name": "codex", "pid": std::process::id()},
            "status": {"app": "codex", "state": "error"},
            "labels": {"patmat.name": "err-cx"}
        });
        let agent = normalize_hc_terminal(&raw, 1000).unwrap();
        assert_eq!(agent.status, "blocked");

        // Real `hc 0.1.23` reports `"done"` when an agent finishes a turn; preserve `"done"`.
        let done_raw = json!({
            "address": "t_done",
            "state": "live",
            "reported": true,
            "program": {"name": "codex", "pid": std::process::id()},
            "foreground": {"name": "codex", "pid": std::process::id()},
            "status": {"app": "codex", "state": "done"},
            "labels": {"patmat.name": "done-cx"}
        });
        let done_agent = normalize_hc_terminal(&done_raw, 1000).unwrap();
        assert_eq!(done_agent.status, "done");

        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let log_file = dir.path().join("hc.log");
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{}"
if [ "$1" = "read" ]; then
  printf '› \n\n  demo-model · 100%% left · /workspace/demo\n'
  exit 0
fi
if [ "$1" = "interrupt" ]; then
  if [ "$2" = "t_finished" ]; then
    printf '{{"error":{{"kind":"finished","message":"t_finished has finished"}}}}\n' >&2
    exit 11
  fi
  printf '{{"ok":true,"result":{{"interrupted":true}}}}\n'
  exit 0
fi
printf '{{"ok":true,"result":{{}}}}\n'
"#,
            log_file.display()
        );
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        assert!(adapter.capabilities().supports_read_screen);
        assert!(!adapter.capabilities().supports_screen_ansi);
        assert!(adapter.capabilities().supports_interrupt);
        let session = adapter.resolve_session(None).unwrap();
        let addr = HostAddress {
            session: session.clone(),
            pane_id: "t_err".into(),
        };
        let snap = adapter.read_screen(&addr, 40).unwrap();
        let assess = snap.assess();
        assert_eq!(assess.input_state, patmat_core::InputState::Empty);
        let target = VerifiedInstance {
            instance_id: "inst_err".into(),
            session: session.clone(),
            pane_id: "t_err".into(),
            kind: "codex".into(),
            incarnation: Incarnation {
                kind: "proc".into(),
                value: "1:1".into(),
                source: "hc".into(),
            },
        };
        adapter.interrupt(&target).unwrap();

        // Real `hc 0.1.23` returns `kind="finished"` (exit 11) on exited terminals -> TargetGone (exit 6).
        let finished_target = VerifiedInstance {
            instance_id: "inst_fin".into(),
            session,
            pane_id: "t_finished".into(),
            kind: "codex".into(),
            incarnation: Incarnation {
                kind: "proc".into(),
                value: "1:2".into(),
                source: "hc".into(),
            },
        };
        let fin_err = adapter.interrupt(&finished_target).unwrap_err();
        assert_eq!(fin_err.code, ErrorCode::TargetGone);
        assert_eq!(fin_err.exit_code, 6);
        assert_eq!(fin_err.recovery, patmat_core::ErrorRecovery::Terminal);
        assert!(!fin_err.retry_safe);

        let logged = std::fs::read_to_string(&log_file).unwrap();
        assert!(
            logged.lines().any(|line| line == "read t_err"),
            "max_lines <= 60 must invoke `hc read <addr>` without `--lines`, got:\n{logged}"
        );
        assert!(
            !logged.contains("read t_err --lines"),
            "max_lines <= 60 must omit `--lines`, got:\n{logged}"
        );
        assert!(logged.contains("interrupt t_err --timeout 5 --json"));
    }

    #[cfg(unix)]
    #[test]
    fn hc_read_screen_omits_lines_for_visible_window_and_falls_back_on_scrollback_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let log_file = dir.path().join("hc.log");
        let mode_file = dir.path().join("read_mode");
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "read" ]; then
  addr="$2"
  mode=$(cat "{mode}" 2>/dev/null || echo ok)
  has_lines=0
  if [ "$3" = "--lines" ]; then
    has_lines=1
  fi
  if [ "$has_lines" = "1" ]; then
    case "$mode" in
      ok)
        printf 'history line 1\nhistory line 2\n› Ask Codex to do anything\n'
        exit 0
        ;;
      sleep_timeout)
        exec /bin/sleep 10
        ;;
      json_timeout)
        printf '{{"error":{{"kind":"timeout","message":"scrollback timed out"}}}}\n' >&2
        exit 1
        ;;
      json_read_failed)
        printf '{{"error":{{"kind":"read_failed","message":"scrollback read failed"}}}}\n' >&2
        exit 1
        ;;
      not_found)
        printf '{{"error":{{"kind":"not_found","message":"no terminal %s"}}}}\n' "$addr" >&2
        exit 1
        ;;
      finished)
        printf '{{"error":{{"kind":"finished","message":"terminal %s exited"}}}}\n' "$addr" >&2
        exit 11
        ;;
      perm_denied_timed_out_text)
        printf '{{"error":{{"kind":"permission_denied","message":"session timed out for user"}}}}\n' >&2
        exit 1
        ;;
      eperm)
        printf 'connect: Operation not permitted HC_EPERM_CANARY\n' >&2
        exit 1
        ;;
      incomplete_visible)
        printf '› Ask Codex to do anything\n[hc] incomplete: older output may be missing\n'
        exit 0
        ;;
      double_fail_canary)
        printf 'untyped scrollback boom HC_READ_SECRET_CANARY_904\n' >&2
        exit 1
        ;;
    esac
  else
    if [ "$mode" = "double_fail_canary" ]; then
      printf 'untyped visible boom HC_READ_SECRET_CANARY_904\n' >&2
      exit 1
    fi
    if [ "$mode" = "incomplete_visible" ]; then
      printf '› Ask Codex to do anything\n[hc] incomplete: older output may be missing\n'
      exit 0
    fi
    printf '› Ask Codex to do anything\n\n  GPT-6.3-Astra · Context 0%% used\n'
    exit 0
  fi
fi
printf '{{}}\n'
"#,
            log = log_file.display(),
            mode = mode_file.display()
        );
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        let session = adapter.resolve_session(None).unwrap();
        let addr = HostAddress {
            session,
            pane_id: "t_vis".into(),
        };

        // (a) max_lines <= 60 (including default peek=30, spawn=40, boundary=60) omits `--lines`
        //     and records `ScreenReadCoverage::VisibleOnly`.
        std::fs::write(&mode_file, "ok").unwrap();
        for max_lines in [30usize, 40, 60] {
            std::fs::write(&log_file, "").unwrap();
            let snap = adapter.read_screen(&addr, max_lines).unwrap();
            assert!(snap.raw_ansi.contains("Ask Codex to do anything"));
            assert_eq!(snap.coverage, ScreenReadCoverage::VisibleOnly);
            assert_eq!(snap.degradation, None);
            assert!(!snap.host_reported_incomplete);
            let logged = std::fs::read_to_string(&log_file).unwrap();
            assert_eq!(
                logged.lines().collect::<Vec<_>>(),
                vec!["read t_vis"],
                "max_lines={max_lines} must call `hc read t_vis` without `--lines`"
            );
        }

        // (a2) `[hc] incomplete:` marker on visible-only read sets `host_reported_incomplete = true`.
        std::fs::write(&mode_file, "incomplete_visible").unwrap();
        let snap_inc = adapter.read_screen(&addr, 32).unwrap();
        assert_eq!(snap_inc.coverage, ScreenReadCoverage::VisibleOnly);
        assert_eq!(
            snap_inc.degradation,
            Some(ScreenReadDegradation::HostReportedIncomplete)
        );
        assert!(snap_inc.host_reported_incomplete);
        std::fs::write(&mode_file, "ok").unwrap();

        // (b) max_lines > 60 (boundary=61 and explicit history=120) passes `--lines N`
        //     and records `ScreenReadCoverage::ScrollbackRequested`.
        for max_lines in [61usize, 120] {
            std::fs::write(&log_file, "").unwrap();
            let snap = adapter.read_screen(&addr, max_lines).unwrap();
            assert!(snap.raw_ansi.contains("history line 1"));
            assert_eq!(snap.coverage, ScreenReadCoverage::ScrollbackRequested);
            assert_eq!(snap.degradation, None);
            assert!(!snap.host_reported_incomplete);
            let logged = std::fs::read_to_string(&log_file).unwrap();
            assert_eq!(
                logged.lines().collect::<Vec<_>>(),
                vec![format!("read t_vis --lines {max_lines}")],
                "max_lines={max_lines} must pass `--lines {max_lines}`"
            );
        }

        // (c1) max_lines > 60 hitting real INSPECT_TIMEOUT falls back once to `hc read <addr>`
        //      and records `VisibleFallback` + `ScrollbackTimeout`.
        std::fs::write(&mode_file, "sleep_timeout").unwrap();
        std::fs::write(&log_file, "").unwrap();
        let snap_timeout = adapter.read_screen(&addr, 80).unwrap();
        assert!(snap_timeout.raw_ansi.contains("Ask Codex to do anything"));
        assert_eq!(snap_timeout.coverage, ScreenReadCoverage::VisibleFallback);
        assert_eq!(
            snap_timeout.degradation,
            Some(ScreenReadDegradation::ScrollbackTimeout)
        );
        let logged_timeout = std::fs::read_to_string(&log_file).unwrap();
        assert_eq!(
            logged_timeout.lines().collect::<Vec<_>>(),
            vec!["read t_vis --lines 80", "read t_vis"],
            "real subprocess timeout on --lines > 60 must fall back once to `hc read t_vis`"
        );

        // (c2) Structured hc `timeout` and `read_failed` on `--lines > 60` degrade cleanly with
        //      accurate degradation kinds.
        for (mode, expected_deg) in [
            ("json_timeout", ScreenReadDegradation::ScrollbackTimeout),
            (
                "json_read_failed",
                ScreenReadDegradation::ScrollbackReadFailed,
            ),
        ] {
            std::fs::write(&mode_file, mode).unwrap();
            std::fs::write(&log_file, "").unwrap();
            let snap = adapter.read_screen(&addr, 90).unwrap();
            assert!(snap.raw_ansi.contains("Ask Codex to do anything"));
            assert_eq!(snap.coverage, ScreenReadCoverage::VisibleFallback);
            assert_eq!(snap.degradation, Some(expected_deg), "mode={mode}");
            let logged = std::fs::read_to_string(&log_file).unwrap();
            assert_eq!(
                logged.lines().collect::<Vec<_>>(),
                vec!["read t_vis --lines 90", "read t_vis"],
                "mode={mode} must fall back once to `hc read t_vis`"
            );
        }

        // (c3) Definite terminal & permission errors (`not_found`, `finished`, `permission_denied`
        //      even with `"timed out"` inside error text, and `Operation not permitted`) MUST NOT fallback!
        for (mode, expected_code) in [
            ("not_found", ErrorCode::TargetNotFound),
            ("finished", ErrorCode::TargetGone),
            ("perm_denied_timed_out_text", ErrorCode::NotAuthorized),
            ("eperm", ErrorCode::HostUnavailable),
        ] {
            std::fs::write(&mode_file, mode).unwrap();
            std::fs::write(&log_file, "").unwrap();
            let err = adapter.read_screen(&addr, 90).unwrap_err();
            assert_eq!(err.code, expected_code, "mode={mode}");
            assert!(
                !err.message.contains("HC_EPERM_CANARY"),
                "raw stderr canary must never leak: {}",
                err.message
            );
            let logged = std::fs::read_to_string(&log_file).unwrap();
            assert_eq!(
                logged.lines().collect::<Vec<_>>(),
                vec!["read t_vis --lines 90"],
                "mode={mode} must fail immediately without fallback read"
            );
        }

        // (c4) Double failure preserves ReadFailed and NEVER leaks raw stderr/screen canary.
        std::fs::write(&mode_file, "double_fail_canary").unwrap();
        std::fs::write(&log_file, "").unwrap();
        let double_err = adapter.read_screen(&addr, 90).unwrap_err();
        assert_eq!(double_err.code, ErrorCode::ReadFailed);
        assert!(
            !double_err.message.contains("HC_READ_SECRET_CANARY_904"),
            "ReadFailed error must never echo untyped stderr/screen text: {}",
            double_err.message
        );
        let logged_double = std::fs::read_to_string(&log_file).unwrap();
        assert_eq!(
            logged_double.lines().collect::<Vec<_>>(),
            vec!["read t_vis --lines 90", "read t_vis"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn kimi_hc_aliases_truncated_titles_readonly_boundary_and_resolved_launch_path() {
        use std::os::unix::fs::PermissionsExt;

        let now = 1_700_000_000_000_i64;

        // 1. Unreported `hc` Kimi aliases & program-corroborated truncated title -> listed read-only,
        //    canonical `kind == "kimi"`, `status == "unknown"`, NEVER `delivery_eligible`!
        for (fg, prog) in [
            ("kimi-code", Some("zsh")),
            ("kimi-cli", Some("zsh")),
            ("Kimi Code", Some("zsh")),
            ("Kimi Cod", Some("/Users/u/.kimi-code/bin/kimi")),
            ("kimi-cod", Some("kimi-code")),
            ("kim", Some("kimi-cli")),
        ] {
            let term = json!({
                "address": "t25",
                "name": "t25",
                "state": "live",
                "reported": false,
                "turn": 1,
                "pid": 8201,
                "created_ms": 1_700_000_000_000_i64,
                "cwd": "/tmp/kimi",
                "foreground": {"name": fg, "pid": 8201},
                "program": {"name": prog.unwrap_or("")},
                "status": null,
                "labels": {"patmat.name": "kimi-dev", "patmat.short": "Kimi"}
            });
            let a = normalize_hc_terminal(&term, now).unwrap();
            assert!(a.listed, "fg={fg} prog={prog:?} should be listed");
            assert!(a.identity_verified, "fg={fg} prog={prog:?}");
            assert!(
                !a.delivery_eligible,
                "unreported hc Kimi ({fg}) MUST NOT be delivery_eligible"
            );
            assert_eq!(a.kind, "kimi", "fg={fg} prog={prog:?}");
            assert_eq!(a.status, "unknown", "fg={fg} prog={prog:?}");
        }

        // Uncorroborated truncated title (zsh program, no reported status) MUST remain unlisted.
        let uncorroborated = json!({
            "address": "t26",
            "state": "live",
            "reported": false,
            "pid": 8202,
            "created_ms": 1_700_000_000_000_i64,
            "foreground": {"name": "Kimi Cod", "pid": 8202},
            "program": {"name": "zsh"},
            "status": null,
            "labels": {"patmat.name": "spoof"}
        });
        let a_bad = normalize_hc_terminal(&uncorroborated, now).unwrap();
        assert!(!a_bad.listed && !a_bad.identity_verified && !a_bad.delivery_eligible);

        // Reported `hc` Kimi with truncated title (`Kimi Cod` / `kimi-`) and `program.name="zsh"`
        // corroborated by `status.app="kimi"` MUST normalize `kind` AND `raw["agent"]` to `"kimi"`.
        for (fg, app) in [("Kimi Cod", "kimi"), ("kimi-", "kimi-code")] {
            let reported_trunc = json!({
                "address": "t27",
                "state": "live",
                "reported": true,
                "pid": 8203,
                "created_ms": 1_700_000_000_000_i64,
                "foreground": {"name": fg, "pid": 8203},
                "program": {"name": "zsh"},
                "status": {"app": app, "state": "idle"},
                "labels": {"patmat.name": "k-reported-trunc"}
            });
            let a_rep = normalize_hc_terminal(&reported_trunc, now).unwrap();
            assert!(a_rep.listed, "reported trunc fg={fg} app={app}");
            assert!(a_rep.identity_verified, "reported trunc fg={fg} app={app}");
            assert!(a_rep.delivery_eligible, "reported trunc fg={fg} app={app}");
            assert_eq!(a_rep.kind, "kimi", "reported trunc fg={fg} app={app}");
            assert_eq!(
                a_rep.raw["agent"], "kimi",
                "reported trunc fg={fg} app={app}"
            );
            assert_eq!(a_rep.status, "idle", "reported trunc fg={fg} app={app}");
        }

        // Program-corroborated 5-char `kimi-` truncation (unreported) stays listed read-only.
        let dash_trunc = json!({
            "address": "t28",
            "state": "live",
            "reported": false,
            "pid": 8204,
            "created_ms": 1_700_000_000_000_i64,
            "foreground": {"name": "kimi-", "pid": 8204},
            "program": {"name": "/Users/demo/.kimi-code/bin/kimi-code"},
            "status": null,
            "labels": {"patmat.name": "k-dash-trunc"}
        });
        let a_dash = normalize_hc_terminal(&dash_trunc, now).unwrap();
        assert!(a_dash.listed && a_dash.identity_verified && !a_dash.delivery_eligible);
        assert_eq!(a_dash.kind, "kimi");
        assert_eq!(a_dash.raw["agent"], "kimi");

        // 2. Spawning `kimi` on `hc` resolves installed binary path (e.g. `~/.kimi-code/bin/kimi`
        //    or alias `kimi-code` on PATH) with ZERO hardcoded `--model` flag, preventing short
        //    4-char `argv[0]` truncation while staying read-only (`readiness == Unknown`).
        let dir = tempfile::tempdir().unwrap();
        let fake_home = dir.path().join("home");
        let kimi_bin = fake_home.join(".kimi-code/bin/kimi-code");
        std::fs::create_dir_all(kimi_bin.parent().unwrap()).unwrap();
        std::fs::write(&kimi_bin, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&kimi_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mock_hc = dir.path().join("hc");
        let log_file = dir.path().join("hc.log");
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{}'
if [ "$1" = connect ]; then
  printf '{{"result":{{"terminals":[]}}}}\n'
  exit 0
fi
if [ "$1" = run ]; then
  printf '{{"address":"t90"}}\n'
  exit 0
fi
if [ "$1" = wait ]; then
  exit 0
fi
if [ "$1" = get ]; then
  printf '{{"address":"t90","name":"k-hc","state":"live","reported":false,"parent":"t1","turn":1,"pid":9001,"created_ms":1700000000000,"cwd":"/tmp","program":{{"name":"{}","pid":9001}},"foreground":{{"name":"Kimi Cod","pid":9001}},"status":null,"labels":{{"patmat.name":"k-hc"}}}}\n'
  exit 0
fi
if [ "$1" = read ]; then
  printf '› Ask Kimi anything...\n'
  exit 0
fi
printf '{{}}\n'
"#,
            log_file.display(),
            kimi_bin.display()
        );
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv::resolve(
            &format!("{}:/usr/bin:/bin", dir.path().display()),
            Some(fake_home.to_str().unwrap()),
            None,
            true,
        );
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);
        let session = WorkspaceSession {
            host: HostKind::Hc,
            session_name: "app".into(),
            endpoint: "default".into(),
            host_generation: "mock".into(),
        };
        let parent = VerifiedInstance {
            instance_id: "i_p".into(),
            session: session.clone(),
            pane_id: "t1".into(),
            kind: "codex".into(),
            incarnation: Incarnation {
                kind: "process".into(),
                value: "100:1".into(),
                source: "hc".into(),
            },
        };
        let spec = SpawnSpec {
            kind: "kimi".into(),
            explicit_name: Some("k-hc".into()),
            base_name: "k-hc".into(),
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
        assert!(!ev.reported);
        assert_eq!(ev.readiness, HostSpawnReadiness::Unknown);
        assert!(!ev.safe_for_post_start_once);
        let child = ev.child_agent.expect("child agent present");
        assert!(child.listed);
        assert!(child.identity_verified);
        assert!(!child.delivery_eligible);
        assert_eq!(child.kind, "kimi");

        let logged = std::fs::read_to_string(&log_file).unwrap();
        let run_line = logged
            .lines()
            .find(|l| l.starts_with("run "))
            .expect("hc run recorded");
        assert!(
            run_line.ends_with(&format!("-- {}", kimi_bin.display())),
            "hc run should launch resolved Kimi path without hardcoded model flags: {run_line}"
        );
        assert!(!run_line.contains("--model"));
        assert!(!run_line.contains("-m"));

        // 3. Delivering to that unreported `hc` Kimi child MUST fail with CapabilityUnverified
        //    (exit 12) and emit ZERO `hc send` calls!
        let target = VerifiedInstance {
            instance_id: "i_k".into(),
            session,
            pane_id: "t90".into(),
            kind: "kimi".into(),
            incarnation: child.incarnation.unwrap(),
        };
        let deliv_err = adapter
            .deliver(
                &target,
                &Envelope {
                    marker: "k-msg-1".into(),
                    target_label: "k-hc".into(),
                    text: "[pat&mat ask k-msg-1] hi".into(),
                    seq_before: Some(1),
                },
            )
            .unwrap_err();
        assert_eq!(deliv_err.code, ErrorCode::CapabilityUnverified);
        assert_eq!(deliv_err.exit_code, 12);
        let logged_after = std::fs::read_to_string(&log_file).unwrap();
        assert!(
            !logged_after.lines().any(|l| l.starts_with("send ")),
            "unreported hc Kimi MUST trigger ZERO hc send calls: {logged_after}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn hc_project_progress_and_normalize_ttl_enforce_compact_allowlist() {
        let dir = tempfile::TempDir::new().unwrap();
        let log_file = dir.path().join("hc.log");
        let bin = dir.path().join("hc");
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nprintf '{{\"ok\":true}}\\n'\n",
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
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);
        let target = HostAddress {
            session: WorkspaceSession {
                host: HostKind::Hc,
                session_name: "app".into(),
                endpoint: "default".into(),
                host_generation: "1:1".into(),
            },
            pane_id: "t9".into(),
        };

        // 1. Non-allowlisted screen text rejected BEFORE calling hc.
        let bad = ProgressProjectionPatch {
            instance_id: "i_hc1".into(),
            turn: 1,
            revision: 1,
            label: Some("T1 · SECRET_CANARY_OUT".into()),
            turn_state: Some("active".into()),
            waiting_on: Some("child".into()),
            turn_started_at: Some(1_700_000_000_000),
            updated_at: 1_700_000_001_000,
            clear_only: false,
        };
        assert!(adapter.project_progress(&target, &bad).is_err());
        assert!(!log_file.exists());

        // 2. Valid projection & clear patches invoke `hc label` cleanly.
        let good = ProgressProjectionPatch {
            instance_id: "i_hc1".into(),
            turn: 1,
            revision: 2,
            label: Some("T1 · working".into()),
            turn_state: Some("active".into()),
            waiting_on: Some("child".into()),
            turn_started_at: Some(1_700_000_000_000),
            updated_at: 1_700_000_002_000,
            clear_only: false,
        };
        adapter.project_progress(&target, &good).unwrap();
        adapter
            .project_progress(&target, &ProgressProjectionPatch::clear(1_700_000_003_000))
            .unwrap();

        let lines: Vec<String> = std::fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("patmat.instance_id=i_hc1"));
        assert!(lines[0].contains("patmat.progress_rev=2"));
        assert!(lines[0].contains("patmat.progress=T1 · working"));
        assert!(lines[1].contains("patmat.instance_id="));
        assert!(lines[1].contains("patmat.progress="));

        // 3. `normalize_hc_terminal` projects fresh `patmat.progress*` labels into `tokens` and
        //    expires stale ones past `DOING_TTL_MS` while retaining `instance_id` for scrubbing.
        let now = 1_700_000_050_000i64;
        let fresh_term = json!({
            "address": "t9",
            "state": "live",
            "reported": true,
            "pid": 9001,
            "created_ms": 1_700_000_000_000i64,
            "foreground": {"name": "claude"},
            "status": {"app": "claude", "state": "working"},
            "labels": {
                "patmat.name": "worker",
                "patmat.instance_id": "i_hc1",
                "patmat.turn": "1",
                "patmat.progress_rev": "2",
                "patmat.progress_at": (now - 1000).to_string(),
                "patmat.progress": "T1 · working",
                "patmat.turn_state": "active",
                "patmat.waiting_on": "child",
                "patmat.turn_started_at": (now - 5000).to_string()
            }
        });
        let norm_fresh = normalize_hc_terminal(&fresh_term, now).unwrap();
        assert_eq!(norm_fresh.raw["tokens"]["instance_id"], "i_hc1");
        assert_eq!(norm_fresh.raw["tokens"]["turn"], "1");
        assert_eq!(norm_fresh.raw["tokens"]["progress_rev"], "2");
        assert_eq!(norm_fresh.raw["tokens"]["progress"], "T1 · working");
        assert_eq!(norm_fresh.raw["tokens"]["waiting_on"], "child");

        let expired_term = json!({
            "address": "t9",
            "state": "live",
            "reported": true,
            "pid": 9001,
            "created_ms": 1_700_000_000_000i64,
            "foreground": {"name": "claude"},
            "status": {"app": "claude", "state": "idle"},
            "labels": {
                "patmat.name": "worker",
                "patmat.instance_id": "i_old",
                "patmat.turn": "1",
                "patmat.progress_rev": "2",
                "patmat.progress_at": (now - DOING_TTL_MS).to_string(),
                "patmat.progress": "T1 · working"
            }
        });
        let norm_exp = normalize_hc_terminal(&expired_term, now).unwrap();
        assert_eq!(norm_exp.raw["tokens"]["instance_id"], "i_old");
        assert!(norm_exp.raw["tokens"].get("progress").is_none());
        assert!(norm_exp.raw["tokens"].get("turn").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn hc_send_dialog_keys_enforces_allowlist_and_distinguishes_sent_rejected_unknown() {
        let dir = tempfile::TempDir::new().unwrap();
        let log_file = dir.path().join("hc.log");
        let mode_file = dir.path().join("mode");
        let bin = dir.path().join("hc");
        let script = format!(
            r#"#!/bin/sh
echo "$*" >> '{}'
mode=$(cat '{}' 2>/dev/null || echo ok)
case "$mode" in
  ok) printf '{{"ok":true}}\n'; exit 0 ;;
  finished) printf '{{"error":{{"kind":"finished","message":"terminal exited HOST_ERR_SCREEN_CANARY_LEAK_777"}}}}\n' >&2; exit 11 ;;
  malformed) printf 'not-json\n'; exit 0 ;;
  transport) printf 'socket closed\n' >&2; exit 1 ;;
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
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);
        let target = VerifiedInstance {
            instance_id: "i_hc1".into(),
            session: WorkspaceSession {
                host: HostKind::Hc,
                session_name: "app".into(),
                endpoint: "default".into(),
                host_generation: "1:1".into(),
            },
            pane_id: "t9".into(),
            kind: "codex".into(),
            incarnation: Incarnation {
                kind: "proc".into(),
                value: "1:1".into(),
                source: "hc".into(),
            },
        };

        assert!(
            adapter
                .send_dialog_keys(&target, &["raw;rm".to_string()])
                .is_err()
        );
        assert!(!log_file.exists());

        std::fs::write(&mode_file, "ok").unwrap();
        assert_eq!(
            adapter
                .send_dialog_keys(&target, &["down".into(), "enter".into()])
                .unwrap(),
            DialogKeySendOutcome::Sent
        );

        std::fs::write(&mode_file, "finished").unwrap();
        match adapter.send_dialog_keys(&target, &["esc".into()]).unwrap() {
            DialogKeySendOutcome::Rejected(err) => {
                assert_eq!(err.code, ErrorCode::TargetGone);
                assert!(
                    !err.message.contains("HOST_ERR_SCREEN_CANARY_LEAK_777"),
                    "Rejected error must never echo raw hc stderr message: {}",
                    err.message
                );
            }
            other => panic!("expected Rejected, got {other:?}"),
        }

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
        assert!(logged.contains("keys t9 down enter --json"));
        assert!(logged.contains("keys t9 esc --json"));
    }

    #[cfg(unix)]
    #[test]
    fn hc_steer_four_states_and_interrupt_turn_outcomes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let send_mode = dir.path().join("send_mode");
        let intr_mode = dir.path().join("intr_mode");
        let term_state = dir.path().join("term_status");
        std::fs::write(&term_state, "idle").unwrap();
        let script = format!(
            "#!/bin/sh\n\
             sm=$(cat '{}' 2>/dev/null || echo started)\n\
             im=$(cat '{}' 2>/dev/null || echo stopped)\n\
             st=$(cat '{}' 2>/dev/null || echo idle)\n\
             if [ \"$1\" = \"get\" ]; then\n\
               printf '{{\"address\":\"t3\",\"name\":\"rev\",\"state\":\"live\",\"reported\":true,\"turn\":1,\"pid\":999,\"created_ms\":1700000000001,\"cwd\":\"/tmp\",\"foreground\":{{\"name\":\"claude\",\"cwd\":\"/tmp\"}},\"status\":{{\"app\":\"claude\",\"state\":\"%s\"}},\"labels\":{{\"patmat.name\":\"rev\"}}}}\\n' \"$st\"\n\
               exit 0\n\
             fi\n\
             if [ \"$1\" = \"send\" ]; then\n\
               case \"$sm\" in\n\
                 started) printf '{{\"started\":true,\"status\":\"%s\",\"turn\":2}}\\n' \"$st\"; exit 0 ;;\n\
                 false) printf '{{\"started\":false,\"status\":\"%s\",\"turn\":1}}\\n' \"$st\"; exit 0 ;;\n\
                 null) printf '{{\"started\":null,\"turn\":1}}\\n'; exit 0 ;;\n\
                 unsupported) printf '{{\"error\":{{\"kind\":\"status_mismatch\",\"message\":\"busy\"}}}}\\n' >&2; exit 1 ;;\n\
                 blocked) printf '{{\"error\":{{\"kind\":\"blocked\",\"message\":\"prompt\"}}}}\\n' >&2; exit 1 ;;\n\
               esac\n\
             fi\n\
             if [ \"$1\" = \"interrupt\" ]; then\n\
               case \"$im\" in\n\
                 stopped) printf '{{\"key\":\"esc\",\"outcome\":\"stopped\"}}\\n'; exit 0 ;;\n\
                 still_working) printf '{{\"key\":\"esc\",\"outcome\":\"still_working\"}}\\n'; exit 0 ;;\n\
                 exited) printf '{{\"key\":\"esc\",\"outcome\":\"exited\"}}\\n'; exit 0 ;;\n\
                 unknown) printf '{{\"key\":\"ctrl+c\",\"outcome\":\"unknown\"}}\\n'; exit 0 ;;\n\
               esac\n\
             fi\n\
             printf '{{\"ok\":true}}\\n'\n",
            send_mode.display(),
            intr_mode.display(),
            term_state.display()
        );
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        let session = adapter.resolve_session(None).unwrap();
        let live = adapter
            .inspect(
                &HostAddress {
                    session: session.clone(),
                    pane_id: "t3".into(),
                },
                0,
            )
            .unwrap();
        let target = VerifiedInstance {
            instance_id: "i_hc".into(),
            session,
            pane_id: "t3".into(),
            kind: "claude".into(),
            incarnation: live.incarnation.unwrap(),
        };
        let env_msg = Envelope {
            marker: "[pat&mat steer a1]".into(),
            text: "[pat&mat steer a1] turn=1\nextra".into(),
            seq_before: Some(1),
            target_label: "rev".into(),
        };

        // 1. idle + started:true -> injected; working + started:true -> queued.
        std::fs::write(&send_mode, "started").unwrap();
        std::fs::write(&term_state, "idle").unwrap();
        assert_eq!(
            adapter.steer(&target, &env_msg, "idle").unwrap().status,
            SteerStatus::Injected
        );
        std::fs::write(&term_state, "working").unwrap();
        assert_eq!(
            adapter.steer(&target, &env_msg, "working").unwrap().status,
            SteerStatus::Queued
        );

        // 2. status_mismatch -> unsupported; started:false & started:null -> unknown; blocked -> Err(Blocked).
        std::fs::write(&term_state, "idle").unwrap();
        std::fs::write(&send_mode, "unsupported").unwrap();
        assert_eq!(
            adapter.steer(&target, &env_msg, "idle").unwrap().status,
            SteerStatus::Unsupported
        );
        std::fs::write(&send_mode, "false").unwrap();
        assert_eq!(
            adapter.steer(&target, &env_msg, "idle").unwrap().status,
            SteerStatus::Unknown
        );
        std::fs::write(&send_mode, "null").unwrap();
        assert_eq!(
            adapter.steer(&target, &env_msg, "idle").unwrap().status,
            SteerStatus::Unknown
        );
        std::fs::write(&send_mode, "blocked").unwrap();
        assert_eq!(
            adapter.steer(&target, &env_msg, "idle").unwrap_err().code,
            ErrorCode::Blocked
        );

        // 3. hc interrupt_turn parses all four real `hc 0.1.23` outcomes.
        for (mode, expected) in [
            ("stopped", HostInterruptOutcome::Stopped),
            ("still_working", HostInterruptOutcome::StillWorking),
            ("exited", HostInterruptOutcome::Exited),
            ("unknown", HostInterruptOutcome::Unknown),
        ] {
            std::fs::write(&intr_mode, mode).unwrap();
            let ev = adapter.interrupt_turn(&target).unwrap();
            assert_eq!(ev.outcome, expected, "hc interrupt mode={mode}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn x4_hc_error_passthrough_never_leaks_screen_canary_in_steer_deliver_or_classify() {
        use std::os::unix::fs::PermissionsExt;

        let canary = "HC_X4_SCREEN_CANARY_987654";
        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let send_mode = dir.path().join("send_mode");
        let script = format!(
            "#!/bin/sh\n\
             sm=$(cat '{}' 2>/dev/null || echo blocked)\n\
             if [ \"$1\" = \"get\" ]; then\n\
               printf '{{\"address\":\"t3\",\"name\":\"rev\",\"state\":\"live\",\"reported\":true,\"turn\":1,\"pid\":999,\"created_ms\":1700000000001,\"cwd\":\"/tmp\",\"foreground\":{{\"name\":\"claude\",\"cwd\":\"/tmp\"}},\"status\":{{\"app\":\"claude\",\"state\":\"idle\"}},\"labels\":{{\"patmat.name\":\"rev\"}}}}\\n'\n\
               exit 0\n\
             fi\n\
             if [ \"$1\" = \"send\" ]; then\n\
               case \"$sm\" in\n\
                 blocked) printf '{{\"error\":{{\"kind\":\"blocked\",\"message\":\"screen {canary}\"}}}}\\n' >&2; exit 1 ;;\n\
                 unsupported) printf '{{\"error\":{{\"kind\":\"status_mismatch\",\"message\":\"screen {canary}\"}}}}\\n' >&2; exit 1 ;;\n\
                 other) printf '{{\"error\":{{\"kind\":\"finished\",\"message\":\"screen {canary}\"}}}}\\n' >&2; exit 1 ;;\n\
                 bad_kind) printf '{{\"error\":{{\"kind\":\"bad {canary}\",\"message\":\"screen {canary}\"}}}}\\n' >&2; exit 1 ;;\n\
                 raw_stderr) printf 'raw stderr dump {canary}\\n' >&2; exit 1 ;;\n\
               esac\n\
             fi\n\
             printf '{{\"ok\":true}}\\n'\n",
            send_mode.display(),
            canary = canary,
        );
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        let session = adapter.resolve_session(None).unwrap();
        let live = adapter
            .inspect(
                &HostAddress {
                    session: session.clone(),
                    pane_id: "t3".into(),
                },
                0,
            )
            .unwrap();
        let target = VerifiedInstance {
            instance_id: "i_hc".into(),
            session,
            pane_id: "t3".into(),
            kind: "claude".into(),
            incarnation: live.incarnation.unwrap(),
        };
        let env_msg = Envelope {
            marker: "[pat&mat steer a1]".into(),
            text: "check".into(),
            seq_before: Some(1),
            target_label: "rev".into(),
        };

        for mode in ["blocked", "unsupported", "other", "bad_kind", "raw_stderr"] {
            std::fs::write(&send_mode, mode).unwrap();
            match adapter.steer(&target, &env_msg, "idle") {
                Ok(ev) => {
                    assert!(
                        !ev.detail.contains(canary),
                        "hc steer Ok(detail) leaked canary in mode={mode}: {}",
                        ev.detail
                    );
                    assert!(
                        !ev.host_code.as_deref().unwrap_or("").contains(canary),
                        "hc steer host_code leaked canary in mode={mode}: {:?}",
                        ev.host_code
                    );
                }
                Err(err) => {
                    assert!(
                        !err.message.contains(canary),
                        "hc steer Err(message) leaked canary in mode={mode}: {}",
                        err.message
                    );
                }
            }
            let deliv = adapter.deliver(&target, &env_msg).unwrap();
            assert!(
                !deliv.classification.message.contains(canary),
                "hc deliver classification leaked canary in mode={mode}: {}",
                deliv.classification.message
            );
            assert!(
                !deliv
                    .classification
                    .host_code
                    .as_deref()
                    .unwrap_or("")
                    .contains(canary),
                "hc deliver host_code leaked canary in mode={mode}: {:?}",
                deliv.classification.host_code
            );
        }

        // Direct `classify_hc_error` preserves `Operation not permitted` without echoing raw canary.
        let eperm = classify_hc_error(&format!("connect: Operation not permitted {canary}"));
        assert_eq!(eperm.code, ErrorCode::HostUnavailable);
        assert!(eperm.message.contains("Operation not permitted"));
        assert!(!eperm.message.contains(canary));
    }

    #[test]
    fn fix08_parse_hc_info_relay_policy_prefers_veto_across_nested_objects() {
        assert_eq!(
            parse_hc_info_relay_policy(&json!({"allow_private_relay": false})),
            HostRelayPolicy::ExplicitlyForbidden
        );
        assert_eq!(
            parse_hc_info_relay_policy(&json!({"result": {"core": {"private_relay": "forbid"}}})),
            HostRelayPolicy::ExplicitlyForbidden
        );
        assert_eq!(
            parse_hc_info_relay_policy(&json!({
                "allow_private_relay": true,
                "core": {"allow_private_relay": false}
            })),
            HostRelayPolicy::ExplicitlyForbidden
        );
        assert_eq!(
            parse_hc_info_relay_policy(&json!({"result": {"allow_private_relay": true}})),
            HostRelayPolicy::ExplicitlyPermitted
        );
        assert_eq!(
            parse_hc_info_relay_policy(&json!({"core": {"id": "default"}})),
            HostRelayPolicy::Unspecified
        );
    }

    #[cfg(unix)]
    #[test]
    fn fix08_hc_adapter_private_relay_policy_honors_veto_and_blocks_bogus_socket_bypass() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let script = r#"#!/bin/sh
if [ "$1" = "info" ] && [ "$2" = "--json" ]; then
  if [ -n "${HC_TERMINAL_SOCKET:-}" ]; then
    if [ "$HC_TERMINAL_SOCKET" = "/tmp/hc-allow.sock" ]; then
      printf '{"result":{"core":{"allow_private_relay":true}}}\n'
      exit 0
    fi
    printf '{"error":{"kind":"unreachable","message":"bad socket"}}\n' >&2
    exit 1
  fi
  printf '{"result":{"core":{"allow_private_relay":false}}}\n'
  exit 0
fi
exit 1
"#;
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);

        // Routing-only claims with no socket -> queries default hc -> ExplicitlyForbidden.
        let default_claims = CallerClaims {
            host: Some(HostKind::Hc),
            ..CallerClaims::default()
        };
        assert_eq!(
            adapter.private_relay_policy(&default_claims),
            HostRelayPolicy::ExplicitlyForbidden
        );

        // Unreachable/bogus user-supplied socket MUST NOT bypass default hc veto.
        let bogus_claims = CallerClaims {
            host: Some(HostKind::Hc),
            hc_terminal_socket: Some("/tmp/hc-bogus.sock".into()),
            ..CallerClaims::default()
        };
        assert_eq!(
            adapter.private_relay_policy(&bogus_claims),
            HostRelayPolicy::ExplicitlyForbidden
        );

        // Valid reachable allowed hc socket -> ExplicitlyPermitted.
        let allowed_claims = CallerClaims {
            host: Some(HostKind::Hc),
            hc_terminal_socket: Some("/tmp/hc-allow.sock".into()),
            ..CallerClaims::default()
        };
        assert_eq!(
            adapter.private_relay_policy(&allowed_claims),
            HostRelayPolicy::ExplicitlyPermitted
        );
    }

    #[cfg(unix)]
    #[test]
    fn p_c3_hc_pane_live_pids_returns_none_on_empty_or_invalid_pids() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mock_hc = dir.path().join("hc");
        let resp_file = dir.path().join("resp.json");
        let script = format!("#!/bin/sh\ncat '{}'\n", resp_file.display());
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(dir.path().to_string_lossy().into_owned()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), false);
        let target = HostAddress {
            session: WorkspaceSession {
                host: HostKind::Hc,
                session_name: "app".into(),
                endpoint: "default".into(),
                host_generation: "hc-gen-1".into(),
            },
            pane_id: "t1".into(),
        };

        for (label, payload) in [
            ("empty terminal json", r#"{"address":"t1"}"#),
            (
                "invalid pids only (0, 1, negative, > i32::MAX)",
                r#"{"address":"t1","program":{"pid":0},"foreground":{"pid":-9},"pid":2147483648}"#,
            ),
        ] {
            std::fs::write(&resp_file, payload).unwrap();
            let got = adapter.pane_live_pids(&target).unwrap();
            assert_eq!(
                got, None,
                "hc pane_live_pids must return Ok(None) for {label}, got {got:?}"
            );
        }

        std::fs::write(
            &resp_file,
            r#"{"address":"t1","program":{"pid":5100},"foreground":{"pid":5101},"pid":1}"#,
        )
        .unwrap();
        assert_eq!(
            adapter.pane_live_pids(&target).unwrap(),
            Some(vec![5100, 5101])
        );
    }

    #[cfg(unix)]
    #[test]
    fn p_c4_hc_build_events_command_sanitizes_env_and_omits_default_socket_vars() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let fake_home = dir.path().join("home");
        std::fs::create_dir_all(&fake_home).unwrap();
        let mock_hc = dir.path().join("hc");
        let script = r#"#!/bin/sh
if [ "$1" = "events" ] && [ "$2" = "--json" ]; then
  /usr/bin/env
  exit 0
fi
exit 1
"#;
        std::fs::write(&mock_hc, script).unwrap();
        std::fs::set_permissions(&mock_hc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = HostExecEnv {
            path: format!("{}:/usr/bin:/bin", dir.path().display()),
            home: Some(fake_home.to_string_lossy().into_owned()),
            mock_state: Some("/tmp/patmat-hc-mock".into()),
            herdr_bin: None,
            hc_bin: Some(mock_hc),
        };
        let adapter = HcAdapter::new(env, Arc::new(SubprocessLimiter::new(4)), true);

        // 1. Default endpoint (no default.sock on disk) -> omits HC_SOCKET and HC_TERMINAL_SOCKET.
        let mut cmd_default = adapter.build_events_command().unwrap();
        let out_default = cmd_default.output().unwrap();
        assert!(out_default.status.success());
        let vars_default: std::collections::HashMap<String, String> =
            String::from_utf8_lossy(&out_default.stdout)
                .lines()
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        assert!(!vars_default.contains_key("HC_SOCKET"));
        assert!(!vars_default.contains_key("HC_TERMINAL_SOCKET"));
        assert_eq!(
            vars_default.get("HOME").map(String::as_str),
            Some(fake_home.to_string_lossy().as_ref())
        );
        assert_eq!(
            vars_default.get("MOCK_STATE").map(String::as_str),
            Some("/tmp/patmat-hc-mock")
        );
        // `/bin/sh` itself populates PWD/SHLVL/_ when launching a shell script; verify zero
        // ambient parent environment variables leaked through.
        let non_shell_default: Vec<&str> = vars_default
            .keys()
            .map(String::as_str)
            .filter(|k| !matches!(*k, "PWD" | "SHLVL" | "_"))
            .collect();
        assert_eq!(
            non_shell_default.len(),
            3,
            "default hc events command must contain only PATH, HOME, MOCK_STATE: {vars_default:?}"
        );

        // 2. Concrete canonical socket path on disk -> forwards BOTH HC_SOCKET and HC_TERMINAL_SOCKET.
        let sock_dir = fake_home.join(".local/state/herdr-core/default");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let sock_path = sock_dir.join("default.sock");
        std::fs::write(&sock_path, "").unwrap();
        let expected_sock = normalize_socket_path(&sock_path.to_string_lossy());

        let mut cmd_sock = adapter.build_events_command().unwrap();
        let out_sock = cmd_sock.output().unwrap();
        assert!(out_sock.status.success());
        let vars_sock: std::collections::HashMap<String, String> =
            String::from_utf8_lossy(&out_sock.stdout)
                .lines()
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        assert_eq!(
            vars_sock.get("HC_SOCKET").map(String::as_str),
            Some(expected_sock.as_str())
        );
        assert_eq!(
            vars_sock.get("HC_TERMINAL_SOCKET").map(String::as_str),
            Some(expected_sock.as_str())
        );
        let non_shell_sock: Vec<&str> = vars_sock
            .keys()
            .map(String::as_str)
            .filter(|k| !matches!(*k, "PWD" | "SHLVL" | "_"))
            .collect();
        assert_eq!(
            non_shell_sock.len(),
            5,
            "concrete hc events command must contain only sanitized vars + HC_SOCKET/HC_TERMINAL_SOCKET: {vars_sock:?}"
        );
    }
}
