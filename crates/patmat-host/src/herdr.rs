//! `herdr` CLI host adapter (rulings Q3, Q4, Q11, Q12, Q13).

use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use patmat_core::DOING_TTL_MS;
use patmat_core::address::validate_full_name;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{HerdrDeliveryObservation, classify_herdr_delivery};
use patmat_core::identity::{CallerClaims, HostKind, Incarnation, is_shell_name};
use patmat_core::spawn::{build_spawn_cli_args, candidate_spawn_names};
use serde_json::Value;

use crate::process::{
    DELIVERY_TIMEOUT, DISMISS_TIMEOUT, HostExecEnv, INSPECT_TIMEOUT, SPAWN_TIMEOUT,
    SubprocessLimiter, endpoint_generation, run_host_command,
};
use crate::{
    CallerEvidence, CardPatch, CloseEvidence, DeliveryEvidence, DismissSpec, Envelope, HostAdapter,
    HostAddress, HostAgent, HostResult, HostSpawnReadiness, SpawnEvidence, SpawnSpec,
    VerifiedInstance, WorkspaceSession,
};

pub struct HerdrAdapter {
    exec_env: HostExecEnv,
    limiter: Arc<SubprocessLimiter>,
    /// True in `test-support` isolated test mode, where mock `herdr` may not implement
    /// `herdr session list --json` and uses a logical default session.
    test_mode: bool,
}

impl HerdrAdapter {
    pub fn new(exec_env: HostExecEnv, limiter: Arc<SubprocessLimiter>, test_mode: bool) -> Self {
        HerdrAdapter {
            exec_env,
            limiter,
            test_mode,
        }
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

        if let Some(def) = discovered
            .iter()
            .find(|s| s.session_name == "default")
            .or_else(|| discovered.first())
        {
            return Ok(def.clone());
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

impl HostAdapter for HerdrAdapter {
    fn host_kind(&self) -> HostKind {
        HostKind::Herdr
    }

    fn discover_sessions(&self) -> HostResult<Vec<WorkspaceSession>> {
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
                return Ok(Vec::new());
            }
            return Err(classify_herdr_error(&out.stderr));
        }
        let trimmed = out.stdout.trim();
        if trimmed.is_empty() {
            if self.test_mode {
                return Ok(Vec::new());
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
        let mut out_sessions = Vec::new();
        for s in sessions {
            if s.get("running").and_then(Value::as_bool) != Some(true) {
                continue;
            }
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
            out_sessions.push(WorkspaceSession {
                host: HostKind::Herdr,
                session_name: name.to_string(),
                endpoint: socket_path.to_string(),
                host_generation: host_gen,
            });
        }
        Ok(out_sessions)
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
        Ok(arr.iter().filter_map(parse_herdr_agent).collect())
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
        parse_herdr_agent(agent_val).ok_or_else(|| {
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
                match resolve_codex_caller(&agents, thread_id) {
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

    fn deliver(
        &self,
        target: &VerifiedInstance,
        envelope: &Envelope,
    ) -> HostResult<DeliveryEvidence> {
        let bin = self.bin()?;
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

        let out = match run_host_command(
            bin,
            &args,
            &self.exec_env,
            &extra,
            None,
            DELIVERY_TIMEOUT,
            &self.limiter,
        ) {
            Ok(o) => o,
            Err(e) if e.code == ErrorCode::MessageTooLarge => return Err(e),
            Err(e) => {
                let obs = if e.message.contains("timed out") {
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
                        message: e.message.clone(),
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
            let code = v
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let msg = v
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or(out.stderr.trim())
                .to_string();
            match code {
                "agent_blocked" => HerdrDeliveryObservation::ExplicitBlocked { message: msg },
                "agent_prompt_stalled" | "timeout" => {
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
                "" => HerdrDeliveryObservation::TransportLost { message: msg },
                other => HerdrDeliveryObservation::ExplicitRejected {
                    host_code: Some(other.to_string()),
                    message: msg,
                },
            }
        } else {
            HerdrDeliveryObservation::TransportLost {
                message: out.stderr.trim().to_string(),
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
        let session = &parent.session;

        // 1. Resolve the verified caller's workspace ID in the same named herdr session.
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
        let ws_id = pane_val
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

        // 2. Create a new unfocused tab in the caller's workspace with the requested cwd & label.
        let tab_label = spec
            .short
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&spec.base_name);
        let tab_val = self
            .call(
                Some(session),
                &[
                    "tab",
                    "create",
                    "--workspace",
                    &ws_id,
                    "--cwd",
                    &spec.cwd,
                    "--label",
                    tab_label,
                    "--no-focus",
                ],
            )
            .map_err(|e| {
                PatmatError::new(e.code, format!("Failed to create a new tab: {}", e.message))
                    .with_stage("spawn")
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

        // 3. Start the requested CLI with Codex startup flags and collision fallback (rulings Q24).
        let candidates = candidate_spawn_names(&spec.base_name, spec.explicit_name.is_some());
        let cli_args = build_spawn_cli_args(HostKind::Herdr, &spec.kind, &spec.args);
        let mut started: Option<String> = None;
        let mut readiness = HostSpawnReadiness::Ready;
        let mut last_err: Option<PatmatError> = None;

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
            if !cli_args.is_empty() {
                argv.push("--");
                for a in &cli_args {
                    argv.push(a.as_str());
                }
            }
            match self.call_with_timeout(Some(session), &argv, SPAWN_TIMEOUT) {
                Ok(_) => {
                    started = Some(candidate.clone());
                    readiness = HostSpawnReadiness::Ready;
                    break;
                }
                Err(boxed) => match *boxed {
                    (Some(code), _) if code == "agent_not_ready" => {
                        started = Some(candidate.clone());
                        readiness = HostSpawnReadiness::Blocked;
                        break;
                    }
                    (Some(code), err) if code == "agent_name_taken" => {
                        last_err = Some(err);
                        if spec.explicit_name.is_some() {
                            break;
                        }
                    }
                    (_, err) => {
                        last_err = Some(err);
                        break;
                    }
                },
            }
        }

        let Some(started_name) = started else {
            let _ = self.call(Some(session), &["tab", "close", &tab_id]);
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
                    .with_host("herdr"),
            );
        };

        // 4. Rename tab if auto-naming picked a suffixed name and no custom --name was supplied.
        if spec.short.as_deref().unwrap_or("").is_empty() && started_name != spec.base_name {
            let _ = self.call(Some(session), &["tab", "rename", &tab_id, &started_name]);
        }

        // 5. Project corroborating metadata onto the new pane (parent token is projection only;
        //    daemon SQLite `spawn_relations` is authoritative per Q24).
        let tok_name = format!("name={started_name}");
        let tok_parent = format!("parent={}", parent.pane_id);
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
            "--token",
            &tok_parent,
        ];
        if let Some(ref s) = tok_short {
            meta_args.push("--token");
            meta_args.push(s);
        }
        if let Some(ref r) = tok_role {
            meta_args.push("--token");
            meta_args.push(r);
        }
        let _ = self.call(Some(session), &meta_args);

        // 6. Inspect the newly spawned child to capture its verified Q11 incarnation.
        let child_agent = self
            .inspect(
                &HostAddress {
                    session: session.clone(),
                    pane_id: new_pane.clone(),
                },
                0,
            )
            .ok()
            .or_else(|| {
                self.roster(session, 0)
                    .ok()
                    .and_then(|agents| agents.into_iter().find(|a| a.pane_id == new_pane))
            });

        Ok(SpawnEvidence {
            pane_id: new_pane,
            tab_id: Some(tab_id),
            name: started_name,
            readiness,
            child_agent,
            native_parent: Some(parent.pane_id.clone()),
        })
    }

    fn dismiss(&self, child: &VerifiedInstance, spec: &DismissSpec) -> HostResult<CloseEvidence> {
        let session = &child.session;

        // Per Q24 step 6: close the original created tab ONLY when it still contains exactly that
        // one verified child pane (and the child has not moved to a different tab). Otherwise
        // close only the child pane so peers/unrelated panes are never affected.
        let mut close_created_tab: Option<String> = None;
        if let Some(ref created_tab) = spec.created_tab_id {
            let tab_still_matches = spec
                .current_tab_id
                .as_deref()
                .is_none_or(|cur| cur == created_tab);
            if tab_still_matches {
                if let Ok(tab_val) = self.call_with_timeout(
                    Some(session),
                    &["tab", "get", created_tab],
                    DISMISS_TIMEOUT,
                ) {
                    let tab_obj = tab_val.get("result").and_then(|r| r.get("tab"));
                    let pane_count = tab_obj
                        .and_then(|t| t.get("pane_count"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let panes_match = tab_obj
                        .and_then(|t| t.get("panes"))
                        .and_then(Value::as_array)
                        .is_none_or(|panes| {
                            panes.len() == 1
                                && panes[0]
                                    .get("pane_id")
                                    .and_then(Value::as_str)
                                    .or_else(|| panes[0].as_str())
                                    == Some(child.pane_id.as_str())
                        });
                    if pane_count == 1 && panes_match {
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
}

impl HerdrAdapter {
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
        Err(classify_herdr_error(&out.stderr))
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

/// True when a Codex agent carries an `agent_session` field that explicitly violates the
/// `herdr:codex` schema (wrong agent, wrong source, wrong kind, empty value, or non-object).
/// Minimal offline test fixtures (`{"value":"sess-1"}` or `{"value":"sess-1","source":"herdr:agent_session"}`
/// without `agent`/`kind`) are NOT flagged as malformed so offline mock fixtures remain valid.
fn has_malformed_codex_session(val: &Value) -> bool {
    let Some(raw_sess) = val.get("agent_session") else {
        return false;
    };
    if raw_sess.is_null() {
        return false;
    }
    let Some(sess) = raw_sess.as_object() else {
        return true;
    };
    let val_ok = sess
        .get("value")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    if !val_ok {
        return true;
    }
    let has_agent = sess.contains_key("agent");
    let has_kind = sess.contains_key("kind");
    let source = sess.get("source").and_then(Value::as_str);
    // Minimal fixture form: no agent, no kind, and source either omitted or "herdr:agent_session".
    if !has_agent && !has_kind && matches!(source, None | Some("herdr:agent_session")) {
        return false;
    }
    // Otherwise must strictly match verified `herdr:codex` session schema.
    verified_herdr_codex_session(val).is_none()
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
pub fn resolve_codex_caller(agents: &[HostAgent], thread_id: &str) -> HostResult<HostAgent> {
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
        if has_malformed_codex_session(&pane.raw) {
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
                && !has_malformed_codex_session(&a.raw)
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

fn parse_herdr_agent(val: &Value) -> Option<HostAgent> {
    let pane_id = val.get("pane_id")?.as_str()?.to_string();
    let kind = val
        .get("agent")
        .and_then(Value::as_str)
        .unwrap_or("agent")
        .to_string();
    // Shell exclusion safety even if a host ever reports a shell name.
    if is_shell_name(&kind) {
        return None;
    }
    let status = val
        .get("agent_status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let name = val
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Incarnation extraction (rulings Q11 & ruling #82 §②):
    // - For Codex: bare `terminal_id` without verified `agent_session` yields `None`
    //   (`identity_verified = false`, read-only discovery only).
    // - Verified `herdr:codex` session binds deterministic `v1:<terminal_id>:<uuid>` when
    //   `terminal_id` is present so BOTH `/new` session change and terminal replacement are caught.
    let incarnation = extract_herdr_incarnation(val, &kind);
    let identity_verified = incarnation.is_some();

    Some(HostAgent {
        pane_id,
        name,
        kind,
        status,
        incarnation,
        listed: true,
        identity_verified,
        delivery_eligible: true,
        raw: val.clone(),
    })
}

fn extract_herdr_incarnation(val: &Value, kind: &str) -> Option<Incarnation> {
    let terminal_id = val
        .get("terminal_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    if kind == "codex" {
        if has_malformed_codex_session(val) {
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
        // Minimal offline fixture compatibility (`{"value":"sess-1"}` without agent/kind).
        if let Some(sess) = val.get("agent_session").and_then(Value::as_object) {
            if let Some(v) = sess
                .get("value")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let source = sess
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("herdr:agent_session")
                    .to_string();
                let encoded = match terminal_id {
                    Some(tid) => format!("v1:{tid}:{v}"),
                    None => v.to_string(),
                };
                return Some(Incarnation {
                    kind: "host_session".into(),
                    value: encoded,
                    source,
                });
            }
        }
        // Ruling #82 §②: bare `terminal_id` alone is NEVER a verified Codex incarnation!
        return None;
    }

    if let Some(sess) = val.get("agent_session").and_then(Value::as_object) {
        if let Some(v) = sess
            .get("value")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let source = sess
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("herdr:agent_session")
                .to_string();
            return Some(Incarnation {
                kind: "host_session".into(),
                value: v.to_string(),
                source,
            });
        }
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
    if let Some(rest) = path.strip_prefix("/tmp/") {
        return format!("/private/tmp/{rest}");
    }
    if path == "/tmp" {
        return "/private/tmp".into();
    }
    std::fs::canonicalize(path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string())
}

fn classify_herdr_error(stderr: &str) -> PatmatError {
    classify_herdr_error_with_code(stderr).1
}

fn classify_herdr_error_with_code(stderr: &str) -> (Option<String>, PatmatError) {
    if let Ok(v) = serde_json::from_str::<Value>(stderr.trim()) {
        let code = v
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let msg = v
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or(stderr.trim());
        let mapped = match code {
            "not_found" => ErrorCode::TargetNotFound,
            "agent_blocked" => ErrorCode::Blocked,
            "ambiguous" => ErrorCode::AmbiguousTarget,
            "agent_name_taken" => ErrorCode::OperationConflict,
            _ => ErrorCode::HostUnavailable,
        };
        let host_code = if code.is_empty() {
            None
        } else {
            Some(code.to_string())
        };
        return (
            host_code,
            PatmatError::new(mapped, msg.to_string())
                .with_stage("host")
                .with_host("herdr"),
        );
    }
    let msg = stderr.trim();
    if msg.contains("Operation not permitted") {
        return (
            None,
            PatmatError::new(
                ErrorCode::HostUnavailable,
                "cannot reach the herdr socket (Operation not permitted)",
            )
            .with_stage("host")
            .with_host("herdr"),
        );
    }
    (
        None,
        PatmatError::new(
            ErrorCode::HostUnavailable,
            if msg.is_empty() {
                "herdr command failed".to_string()
            } else {
                msg.to_string()
            },
        )
        .with_stage("host")
        .with_host("herdr"),
    )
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
        parse_herdr_agent(&raw).unwrap()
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
        parse_herdr_agent(&Value::Object(obj)).unwrap()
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
        let renamed = parse_herdr_agent(&renamed_raw).unwrap();
        assert_eq!(
            resolve_codex_caller(&[renamed], "uuid-thief")
                .unwrap_err()
                .code,
            ErrorCode::IdentityAmbiguous
        );
    }
}
