//! `hc` (herdr-core / Herdr app) CLI host adapter (rulings Q3, Q4, Q11, Q12, Q13, and board #25 Q1).

use std::path::PathBuf;
use std::sync::Arc;

use patmat_core::DOING_TTL_MS;
use patmat_core::address::{is_hc_reserved_name, validate_full_name_for_host};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{HcDeliveryObservation, HcFollowupObservation, classify_hc_delivery};
use patmat_core::identity::{
    CallerClaims, HostKind, Incarnation, classify_hc_terminal, is_shell_name, recognize_agent_name,
};
use serde_json::{Map, Value, json};

use crate::process::{
    DELIVERY_TIMEOUT, HostExecEnv, INSPECT_TIMEOUT, SubprocessLimiter, endpoint_generation,
    is_process_descendant, process_start_time_and_ppid, run_host_command,
};
use crate::{
    CallerEvidence, CardPatch, DeliveryEvidence, Envelope, HostAdapter, HostAddress, HostAgent,
    HostResult, VerifiedInstance, WorkspaceSession,
};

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

    fn call_get(&self, session: &WorkspaceSession, addr: &str) -> HostResult<Value> {
        let bin = self.bin()?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !session.endpoint.is_empty() && session.endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", &session.endpoint));
        }
        let out = run_host_command(
            bin,
            &["get", addr],
            &self.exec_env,
            &extra,
            None,
            INSPECT_TIMEOUT,
            &self.limiter,
        )?;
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
            s.to_string()
        } else {
            "default".to_string()
        };

        let host_gen = endpoint_generation(&endpoint);
        Ok(WorkspaceSession {
            host: HostKind::Hc,
            session_name: "app".into(),
            endpoint,
            host_generation: host_gen,
        })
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
        Ok(terms
            .iter()
            .filter_map(|t| normalize_hc_terminal(t, now_ms))
            .filter(|a| a.listed)
            .collect())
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

    fn update_card(&self, target: &VerifiedInstance, card: &CardPatch) -> HostResult<HostAgent> {
        let final_name = if let Some(explicit) = card.full_name.as_deref() {
            validate_full_name_for_host(explicit, HostKind::Hc)?;
            let roster = self.roster(&target.session, card.now_ms)?;
            if roster
                .iter()
                .any(|a| a.pane_id != target.pane_id && a.name.as_deref() == Some(explicit))
            {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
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

    fn deliver(
        &self,
        target: &VerifiedInstance,
        envelope: &Envelope,
    ) -> HostResult<DeliveryEvidence> {
        // R1 defense-in-depth (board #25 Q1): verify live terminal is delivery_eligible
        // (reported=true & non-shell) immediately before invoking `hc send`.
        let live_check = self.inspect(
            &HostAddress {
                session: target.session.clone(),
                pane_id: target.pane_id.clone(),
            },
            0,
        )?;
        if !live_check.delivery_eligible {
            return Err(PatmatError::new(
                ErrorCode::CapabilityUnverified,
                format!(
                    "{} is not a verified delivery-eligible agent (terminal {}); the message was not delivered.",
                    envelope.target_label, target.pane_id
                ),
            )
            .with_stage("delivery")
            .with_host("hc")
            .with_target(&envelope.target_label));
        }

        let bin = self.bin()?;
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if !target.session.endpoint.is_empty() && target.session.endpoint != "default" {
            extra.push(("HC_TERMINAL_SOCKET", &target.session.endpoint));
        }

        // Invoke `hc send` ONCE — NEVER retry automatically (rulings Q17 & board #43 Q3).
        let out = match run_host_command(
            bin,
            &["send", target.pane_id.as_str(), envelope.text.as_str()],
            &self.exec_env,
            &extra,
            None,
            DELIVERY_TIMEOUT,
            &self.limiter,
        ) {
            Ok(o) => o,
            Err(e) if e.code == ErrorCode::MessageTooLarge => return Err(e),
            Err(e) => {
                let obs = HcDeliveryObservation::TransportLost {
                    message: e.message.clone(),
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
                let kind = v
                    .get("error")
                    .and_then(|e| e.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let msg = v
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or(out.stderr.trim())
                    .to_string();
                match kind {
                    "blocked" => HcDeliveryObservation::ExplicitBlocked { message: msg },
                    "" => HcDeliveryObservation::TransportLost { message: msg },
                    other => HcDeliveryObservation::ExplicitRejected {
                        host_code: Some(other.to_string()),
                        message: msg,
                    },
                }
            } else {
                HcDeliveryObservation::TransportLost {
                    message: out.stderr.trim().to_string(),
                }
            };
            return Ok(DeliveryEvidence {
                classification: classify_hc_delivery(&envelope.target_label, &target.pane_id, &obs),
            });
        }

        let obs = match serde_json::from_str::<Value>(out.stdout.trim()) {
            Ok(v) => match v.get("started") {
                Some(Value::Bool(true)) => HcDeliveryObservation::SendAccepted {
                    started: Some(true),
                    followup: None,
                },
                Some(Value::Null) | None => HcDeliveryObservation::SendAccepted {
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
            },
            Err(e) => HcDeliveryObservation::TransportLost {
                message: format!("hc send returned malformed JSON: {e}"),
            },
        };

        Ok(DeliveryEvidence {
            classification: classify_hc_delivery(&envelope.target_label, &target.pane_id, &obs),
        })
    }
}

impl HcAdapter {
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
                let exited_to_shell = !live || fg_name.is_some_and(is_shell_name);
                let observed_status = term
                    .get("status")
                    .and_then(|s| s.get("state"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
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
    let canonical_kind = if let Some(known) = recognize_agent_name(prog_name) {
        known.to_string()
    } else if reported {
        prog_name.to_string()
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
        .and_then(Value::as_str);
    let fg_name = term
        .get("foreground")
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str);
    let prog_name = term
        .get("program")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str);

    let incarnation = extract_hc_incarnation(term);
    let class = classify_hc_terminal(
        state,
        reported,
        fg_name,
        prog_name,
        patmat_name,
        incarnation.is_some(),
    );

    let name = patmat_name
        .or_else(|| term.get("name").and_then(Value::as_str))
        .map(str::to_string);

    let status_obj = term.get("status").and_then(Value::as_object);
    let kind = status_obj
        .and_then(|s| s.get("app"))
        .and_then(Value::as_str)
        .or(fg_name)
        .unwrap_or("agent")
        .to_string();
    let agent_status = status_obj
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();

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

/// Extract incarnation evidence for an `hc` terminal (rulings Q11):
/// 1. Foreground process PID + kernel creation time (if PID is live on this host), else
/// 2. Terminal `(pid, created_ms)` when both are present (mock / headless core).
fn extract_hc_incarnation(term: &Value) -> Option<Incarnation> {
    if let Some(fg_pid) = term
        .get("foreground")
        .and_then(|f| f.get("pid"))
        .and_then(Value::as_i64)
        .filter(|&p| p > 0)
    {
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

fn classify_hc_error(stderr: &str) -> PatmatError {
    if let Ok(v) = serde_json::from_str::<Value>(stderr.trim()) {
        let kind = v
            .get("error")
            .and_then(|e| e.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let msg = v
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or(stderr.trim());
        let mapped = match kind {
            "not_found" => ErrorCode::TargetNotFound,
            "blocked" => ErrorCode::Blocked,
            "unavailable" => ErrorCode::HostUnavailable,
            _ => ErrorCode::HostUnavailable,
        };
        return PatmatError::new(mapped, msg.to_string())
            .with_stage("host")
            .with_host("hc");
    }
    let msg = stderr.trim();
    PatmatError::new(
        ErrorCode::HostUnavailable,
        if msg.is_empty() {
            "hc command failed".to_string()
        } else {
            msg.to_string()
        },
    )
    .with_stage("host")
    .with_host("hc")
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
            "foreground": {"name": "kimi", "cwd": "/tmp/kimi"}, "status": null,
            "labels": {"patmat.name": "kimi-dev", "patmat.short": "Kimi"}
        });
        let a_kimi = normalize_hc_terminal(&t_kimi, now).unwrap();
        assert!(a_kimi.listed && !a_kimi.delivery_eligible);
    }
}
