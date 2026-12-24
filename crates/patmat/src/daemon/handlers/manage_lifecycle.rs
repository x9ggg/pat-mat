//! Full-management independent Main Agent launch (`start_agent`) and Main-Agent-only safe rename
//! (`rename_agent`) handlers (Phase 3 Issue #36; parent #3; ADRs 0003, 0005, 0007, 0008).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
#[cfg(feature = "test-support")]
use std::time::Instant;

use patmat_core::address::{
    ManagementTargetQuery, TargetQuery, display_cols, format_management_address,
    parse_management_target, parse_target, resolve_management_target, slug as slug_name,
    validate_full_name, validate_full_name_for_host,
};
use patmat_core::config::{AfterStartMode, PatmatConfig, parse_config_toml};
use patmat_core::envelope::{
    SubjectSource, derive_stored_subject, normalize_body, render_management_send_envelope,
    sanitize_single_line,
};
use patmat_core::error::{DeliveryCertainty, ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::evidence::{AcceptanceState, AnswerState, DeliveryState, ExecutionState};
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::ids::{IdKind, derive_message_prefix, format_id, is_id};
use patmat_core::presets::resolve_main_agent_with_preset;
use patmat_core::queue::{QueueItemState, QueueMessageKind, QueueOriginClass};
use patmat_core::readiness::{
    StartupIdentityStage, StartupObservation, compose_first_prompt_body,
    evaluate_startup_readiness, validate_after_start_payload,
};
use patmat_core::results::{ResultAvailability, ResultMode, ResultSource, TaskKind};
use patmat_core::spawn::{
    MAX_DISPLAY_COLS, build_spawn_cli_args, check_display_name_width, is_hc_reserved_name,
    normalize_spawn_kind, sanitize_one_line,
};
use patmat_core::transport::TransportChannel;
use patmat_host::{
    CardPatch, Envelope, HostAdapter, HostAddress, HostSpawnReadiness, SpawnEvidence, SpawnSpec,
    VerifiedInstance, WorkspaceSession, herdr::herdr_codex_spawn_terminal_incarnation,
};
use patmat_proto::{
    AfterStartSummary, AskFromInfo, AskToInfo, ClientKind, ManagementOperation, RenameAgentArgs,
    RenameAgentParams, RenameAgentResult, RequestRecord, RpcError, SpawnReadiness, StartAgentArgs,
    StartAgentParams, StartAgentResult, StartAgentStage, rpc_code,
};
use patmat_store::{
    AfterStartState, AskAdmission, NewAfterStartSeed, NewAskParams, NewTaskMetaParams,
    OperationReservation, PreTurn1FirstPromptClaim, QueueEnqueueMeta,
};
use serde_json::Value;

use crate::daemon::auto_result;
use crate::daemon::dsh;
use crate::daemon::handlers::manage::{
    ManagementAuthRequest, VerifiedManagementCaller, authorize_management_operation,
    classify_missing_management_target, discover_all_workspace_agents,
};
use crate::daemon::queue::{DispatchOutcome, try_dispatch_item_now};
use crate::daemon::state::DaemonState;
use crate::paths::read_config_file;
use crate::selftest::check_agy_spawn_preflight;
use crate::sys::{PeerCreds, daemon_now_ms, now_utc_ms, random_16};

fn truncate_to_display_cols(s: &str, max_cols: usize) -> String {
    let mut out = String::new();
    let mut cols = 0usize;
    for ch in s.chars() {
        let mut buf = [0u8; 4];
        let w = display_cols(ch.encode_utf8(&mut buf));
        if cols + w > max_cols {
            break;
        }
        out.push(ch);
        cols += w;
    }
    out
}

fn sanitize_non_empty_field(raw: &str, field: &str) -> Result<String, PatmatError> {
    let clean = sanitize_single_line(raw).map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{field} must be a single line without control characters"),
        )
        .with_stage("validation")
    })?;
    if clean.is_empty() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{field} cannot be empty"),
        )
        .with_stage("validation"));
    }
    Ok(clean)
}

/// Derive a deterministic, sanitized single-line local-auth summary for `start_agent`.
pub(super) fn start_agent_auth_summary(
    args: &StartAgentArgs,
) -> Result<Option<String>, PatmatError> {
    let host = sanitize_non_empty_field(&args.host, "host")?;
    let mut parts = vec![host];
    if let Some(sess) = args.session.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(sanitize_non_empty_field(sess, "session")?);
    }
    if let Some(preset) = args.preset.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(format!(
            "preset:{}",
            sanitize_non_empty_field(preset, "preset")?
        ));
    } else if let Some(kind) = args.kind.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(sanitize_non_empty_field(kind, "kind")?);
    }
    if let Some(full) = args.full_name.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(sanitize_non_empty_field(full, "full_name")?);
    }
    Ok(Some(parts.join(" ")))
}

/// Derive a deterministic, sanitized single-line local-auth summary for `rename_agent`.
pub(super) fn rename_agent_auth_summary(args: &RenameAgentArgs) -> Result<String, PatmatError> {
    let to = sanitize_non_empty_field(&args.to, "target")?;
    let full = sanitize_non_empty_field(&args.full_name, "full_name")?;
    Ok(format!("{to} -> {full}"))
}

fn parse_start_host(raw: &str) -> Result<HostKind, PatmatError> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "herdr" => Ok(HostKind::Herdr),
        "hc" => Ok(HostKind::Hc),
        "dsh" => Err(PatmatError::new(
            ErrorCode::ClientUnsupported,
            "`dsh` is an agent kind (`--kind dsh`), not a host; choose `--host herdr` or `--host hc`.",
        )
        .with_stage("validation")
        .with_recovery(ErrorRecovery::Terminal)
        .with_retry_safe(false)
        .with_next_step("Choose `--host herdr` or `--host hc` with `--kind dsh` for formal DeepSeek ACP launch.")),
        "" => Err(
            PatmatError::new(ErrorCode::InvalidArgument, "start_agent requires host ('herdr' or 'hc')")
                .with_stage("validation"),
        ),
        other => Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("Unsupported host '{other}'; expected 'herdr' or 'hc'."),
        )
        .with_stage("validation")),
    }
}

fn map_spawn_readiness(r: HostSpawnReadiness) -> SpawnReadiness {
    match r {
        HostSpawnReadiness::Ready => SpawnReadiness::Ready,
        HostSpawnReadiness::IdentityPending => SpawnReadiness::IdentityPending,
        HostSpawnReadiness::Blocked => SpawnReadiness::Blocked,
        HostSpawnReadiness::Working => SpawnReadiness::Working,
        HostSpawnReadiness::InputBusy => SpawnReadiness::InputBusy,
        HostSpawnReadiness::Unknown => SpawnReadiness::Unknown,
    }
}

fn classify_deliver_err_certainty(err: &PatmatError) -> DeliveryState {
    if matches!(
        err.code,
        ErrorCode::DeliveryUnknown | ErrorCode::OperationUnknown | ErrorCode::IpcError
    ) {
        return DeliveryState::Unknown;
    }
    match err.delivery {
        Some(DeliveryCertainty::Failed) => DeliveryState::Failed,
        Some(DeliveryCertainty::Unknown) | Some(DeliveryCertainty::Delivered) => {
            DeliveryState::Unknown
        }
        Some(DeliveryCertainty::Queued) | Some(DeliveryCertainty::Sending) => {
            DeliveryState::Unknown
        }
        None => {
            if matches!(
                err.code,
                ErrorCode::Blocked
                    | ErrorCode::TargetNotFound
                    | ErrorCode::TargetGone
                    | ErrorCode::StaleInstance
                    | ErrorCode::CapabilityUnverified
                    | ErrorCode::MessageTooLarge
                    | ErrorCode::InvalidArgument
                    | ErrorCode::InvalidBody
                    | ErrorCode::ChildWorking
                    | ErrorCode::DeliveryFailed
            ) {
                DeliveryState::Failed
            } else {
                DeliveryState::Unknown
            }
        }
    }
}

fn discover_running_sessions_for_host(
    state: &DaemonState,
    host: HostKind,
    now_ms: i64,
) -> Result<(Vec<WorkspaceSession>, Vec<WorkspaceSession>), PatmatError> {
    match host {
        HostKind::Herdr => {
            if state.exec_env.herdr_bin.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::HostUnavailable,
                    "herdr CLI is not installed or not found on PATH.",
                )
                .with_stage("discovery")
                .with_host("herdr"));
            }
            let mut listing = state.herdr.list_all_sessions()?;
            if !listing.authoritative
                && listing.running.is_empty()
                && listing.stopped.is_empty()
                && state.paths.test_mode
            {
                let default_sock = state
                    .exec_env
                    .home
                    .as_deref()
                    .map(|h| format!("{h}/.config/herdr/herdr.sock"))
                    .unwrap_or_else(|| "default".to_string());
                let probe_session = WorkspaceSession {
                    host: HostKind::Herdr,
                    session_name: "default".into(),
                    endpoint: default_sock.clone(),
                    host_generation: patmat_host::process::endpoint_generation(&default_sock),
                };
                if state.herdr.roster(&probe_session, now_ms).is_ok() {
                    listing.running.push(probe_session);
                }
            }
            Ok((listing.running, listing.stopped))
        }
        HostKind::Hc => {
            if state.exec_env.hc_bin.is_none() {
                return Err(PatmatError::new(
                    ErrorCode::HostUnavailable,
                    "hc (Herdr app CLI) is not installed or not found on PATH.",
                )
                .with_stage("discovery")
                .with_host("hc"));
            }
            let running = state.hc.discover_sessions()?;
            Ok((running, Vec::new()))
        }
    }
}

fn resolve_target_session(
    state: &DaemonState,
    host: HostKind,
    requested: Option<&str>,
    now_ms: i64,
) -> Result<WorkspaceSession, PatmatError> {
    let (running, stopped) = discover_running_sessions_for_host(state, host, now_ms)?;
    let requested_clean = match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(sanitize_non_empty_field(s, "session")?),
        None => None,
    };

    if let Some(sel) = requested_clean {
        // Also allow selecting a running session by persisted `session_id` (`s_...`).
        let stored_endpoint_for_id: Option<String> = {
            let store = state.store();
            store.list_workspace_sessions().ok().and_then(|rows| {
                rows.into_iter()
                    .find(|r| r.host == host && r.session_id == sel)
                    .map(|r| r.endpoint)
            })
        };
        let matches: Vec<WorkspaceSession> = running
            .iter()
            .filter(|s| {
                s.session_name == sel
                    || stored_endpoint_for_id
                        .as_deref()
                        .is_some_and(|ep| s.endpoint == ep)
            })
            .cloned()
            .collect();
        match matches.len() {
            1 => Ok(matches.into_iter().next().unwrap()),
            0 => {
                if stopped.iter().any(|s| s.session_name == sel) {
                    return Err(PatmatError::new(
                        ErrorCode::HostUnavailable,
                        format!(
                            "workspace session {}/{sel} is stopped (not running); start the session before launching a Main Agent.",
                            host.as_str()
                        ),
                    )
                    .with_stage("discovery")
                    .with_host(host.as_str()));
                }
                let avail: Vec<&str> = running.iter().map(|s| s.session_name.as_str()).collect();
                let hint = if avail.is_empty() {
                    format!(
                        "No running {} workspace sessions were discovered.",
                        host.as_str()
                    )
                } else {
                    format!(
                        "Available running {} sessions: {}.",
                        host.as_str(),
                        avail.join(", ")
                    )
                };
                Err(PatmatError::new(
                    ErrorCode::TargetNotFound,
                    format!(
                        "workspace session {}/{sel} was not found among running sessions.",
                        host.as_str()
                    ),
                )
                .with_stage("discovery")
                .with_host(host.as_str())
                .with_next_step(hint))
            }
            _ => Err(PatmatError::new(
                ErrorCode::AmbiguousTarget,
                format!(
                    "multiple running {} sessions matched '{sel}'; specify the exact session_id.",
                    host.as_str()
                ),
            )
            .with_stage("discovery")
            .with_host(host.as_str())),
        }
    } else {
        match running.len() {
            1 => Ok(running.into_iter().next().unwrap()),
            0 => Err(PatmatError::new(
                ErrorCode::HostUnavailable,
                format!(
                    "No running {} workspace sessions were discovered.",
                    host.as_str()
                ),
            )
            .with_stage("discovery")
            .with_host(host.as_str())
            .with_next_step(format!(
                "Start a {} workspace session first, then re-run `start_agent`.",
                host.as_str()
            ))),
            _ => {
                let names: Vec<&str> = running.iter().map(|s| s.session_name.as_str()).collect();
                Err(PatmatError::new(
                    ErrorCode::AmbiguousTarget,
                    format!(
                        "Multiple running {} workspace sessions exist ({}); pass `session` explicitly.",
                        host.as_str(),
                        names.join(", ")
                    ),
                )
                .with_stage("discovery")
                .with_host(host.as_str())
                .with_next_step(format!(
                    "Re-run with `session` set to one of: {}.",
                    names.join(", ")
                )))
            }
        }
    }
}

fn format_start_agent_message(res: &StartAgentResult, prompt_note: Option<&str>) -> String {
    let base = format!(
        "Started independent Main Agent {} ({}, {}, {}, id={}) in {}/{} (readiness={:?}, stage={}).",
        res.full_name,
        res.kind,
        res.address,
        res.pane_id,
        res.instance_id,
        res.host.as_str(),
        res.session_name,
        res.readiness,
        res.stage.as_str()
    );
    match prompt_note {
        Some(note) if !note.is_empty() => format!("{base} {note}"),
        _ => base,
    }
}

fn derive_main_agent_base_name(
    explicit_full_name: Option<&str>,
    display_name: Option<&str>,
    canonical_kind: &str,
    host: HostKind,
) -> String {
    if let Some(explicit) = explicit_full_name {
        return explicit.to_string();
    }
    if let Some(disp) = display_name {
        let s = slug_name(disp);
        if !s.is_empty()
            && validate_full_name_for_host(&s, host).is_ok()
            && !(host == HostKind::Hc && is_hc_reserved_name(&s))
        {
            return s;
        }
    }
    let kind_slug = slug_name(canonical_kind);
    if !kind_slug.is_empty() && !(host == HostKind::Hc && is_hc_reserved_name(&kind_slug)) {
        kind_slug
    } else {
        "agent".to_string()
    }
}

/// Handle full-management `start_agent` RPC (Phase 3 Issue #36).
///
/// Launches an independent Main Agent (NOT a parent's sub-agent) on the selected host, workspace
/// session, directory, CLI or Main Agent preset, name, and optional first prompt.
pub fn handle_start_agent(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: StartAgentParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid start_agent parameters: {e}"),
        )
    })?;
    let op_id = parsed.operation_id.clone();
    if !is_id(IdKind::Operation, &op_id) {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "invalid operation_id")
                .with_stage("admission"),
        ));
    }
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    // 1. Validate basic prompt/host invariants BEFORE authorizing so obvious input errors fail
    //    fast without unnecessary prompts (while keeping `dsh` -> `ClientUnsupported` exit 12).
    let host_kind = parse_start_host(&parsed.args.host).map_err(|e| RpcError::application(&e))?;
    if parsed.args.no_prompt && parsed.args.prompt.is_some() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "start_agent: cannot combine no_prompt=true with prompt",
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }
    if parsed.args.no_prompt && parsed.args.subject.is_some() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "start_agent: cannot combine no_prompt=true with subject",
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }
    if parsed.args.subject.is_some() && parsed.args.prompt.is_none() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "start_agent: subject requires a non-empty prompt",
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }

    let expected_summary =
        start_agent_auth_summary(&parsed.args).map_err(|e| RpcError::application(&e))?;
    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::StartAgent,
            canonical_args: &canonical_args,
            expected_target_summary: expected_summary.as_deref(),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    // 2. Early `operation_id` replay/conflict check BEFORE touching any host terminal!
    //    Unknown outcomes NEVER re-dispatch or re-launch.
    {
        let store = state.store();
        if let Some(OperationReservation::Replay {
            state: op_state,
            outcome_json,
            ..
        }) = store
            .check_operation_replay(&op_id, &caller.principal_id, "start_agent", &canonical_args)
            .map_err(|e| RpcError::application(&e))?
        {
            return replay_start_agent_operation(
                &op_id,
                &op_state,
                outcome_json.as_deref(),
                host_kind,
            );
        }
    }

    // 3. Resolve Main Agent preset (`PresetScope::Main`) OR direct CLI `kind`, `cwd`, `args`,
    //    `full_name`, `name`, `role`, and `after_start`.
    let preset_name_opt = parsed
        .args
        .preset
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let explicit_kind_opt = parsed
        .args
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (
        resolved_preset,
        canonical_kind,
        short_opt,
        role_opt,
        resolved_cwd_opt,
        spawn_spec_args,
        effective_args,
        preset_after_start,
        mut warnings,
    ) = if let Some(preset_name) = preset_name_opt {
        let config_path = state.paths.config_path();
        let config_path_str = config_path.to_string_lossy().into_owned();
        let cfg = match read_config_file(&config_path) {
            Ok(None) => PatmatConfig::default(),
            Ok(Some(raw)) => parse_config_toml(&raw).map_err(|e| {
                RpcError::application(
                    &e.to_patmat_error(Some(&config_path_str))
                        .with_host(host_kind.as_str()),
                )
            })?,
            Err(io_err) => {
                return Err(RpcError::application(&io_err.with_host(host_kind.as_str())));
            }
        };
        let plan = resolve_main_agent_with_preset(
            &cfg,
            preset_name,
            explicit_kind_opt,
            parsed.args.name.as_deref(),
            parsed.args.role.as_deref(),
            parsed.args.cwd.as_deref(),
            &parsed.args.args,
            host_kind,
            Some(&config_path_str),
        )
        .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
        (
            Some(plan.preset_name),
            plan.canonical_kind,
            plan.display_name,
            plan.role,
            plan.cwd,
            plan.spawn_spec_args,
            plan.effective_args,
            plan.after_start,
            plan.warnings,
        )
    } else {
        let Some(raw_kind) = explicit_kind_opt else {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "start_agent requires `kind` or a Main Agent `preset`.",
                )
                .with_stage("validation")
                .with_host(host_kind.as_str())
                .with_next_step(
                    "Pass `kind` (e.g. `codex`, `claude`, `kimi`, `agy`) or a Main Agent preset (`--preset main` / `[main.presets.<name>]`).",
                ),
            ));
        };
        let canonical_kind = normalize_spawn_kind(raw_kind)
            .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
        let short = match parsed.args.name.as_deref().filter(|s| !s.is_empty()) {
            Some(raw) => {
                let clean = sanitize_one_line(raw)
                    .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
                if clean.is_empty() {
                    None
                } else {
                    check_display_name_width(&clean)
                        .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
                    Some(clean)
                }
            }
            None => None,
        };
        let role = match parsed.args.role.as_deref().filter(|s| !s.is_empty()) {
            Some(raw) => {
                let clean = sanitize_one_line(raw)
                    .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
                if clean.is_empty() { None } else { Some(clean) }
            }
            None => None,
        };
        for arg in &parsed.args.args {
            if arg.contains('\0') {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "CLI arguments must not contain NUL bytes",
                    )
                    .with_stage("validation")
                    .with_host(host_kind.as_str()),
                ));
            }
        }
        let effective = build_spawn_cli_args(host_kind, canonical_kind, &parsed.args.args);
        (
            None,
            canonical_kind,
            short,
            role,
            parsed.args.cwd.clone().filter(|s| !s.trim().is_empty()),
            parsed.args.args.clone(),
            effective,
            None,
            Vec::new(),
        )
    };

    // 4. Validate `cwd` strictly (must be an absolute existing directory; never daemon `/`).
    let resolved_cwd = match resolved_cwd_opt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let clean = sanitize_non_empty_field(raw, "cwd")
                .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
            let path = Path::new(&clean);
            if !path.is_absolute() {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("cwd must be an absolute directory path, got '{clean}'"),
                    )
                    .with_stage("validation")
                    .with_host(host_kind.as_str()),
                ));
            }
            if !path.is_dir() {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("cwd directory does not exist or is not a directory: {clean}"),
                    )
                    .with_stage("validation")
                    .with_host(host_kind.as_str()),
                ));
            }
            clean
        }
        None => {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "start_agent requires an absolute working directory `cwd` (or a Main Agent preset that configures `cwd`).",
                )
                .with_stage("validation")
                .with_host(host_kind.as_str()),
            ));
        }
    };

    // 5. Enforce Phase 1 `agy` safety preflight BEFORE launching any host terminal.
    if canonical_kind == "agy" {
        let agy_home = state.exec_env.home.as_deref().map(Path::new);
        if let Err(err) =
            check_agy_spawn_preflight(agy_home, Some(Path::new(&resolved_cwd)), &effective_args)
        {
            return Err(RpcError::application(&err.with_host(host_kind.as_str())));
        }
    }

    // 6. Validate explicit `full_name` against host rules (`t1` forbidden on `hc`, etc.).
    let explicit_full_name = match parsed
        .args
        .full_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            validate_full_name_for_host(raw, host_kind)
                .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
            Some(raw.to_string())
        }
        None => None,
    };

    // 7. Pre-validate `after_start` payloads and optional first prompt + envelope size BEFORE
    //    launching any host terminal!
    let preset_post_start: Option<String> = match preset_after_start.as_ref() {
        Some(cfg) if cfg.mode == AfterStartMode::PostStartOnce => Some(
            validate_after_start_payload(&cfg.text)
                .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?,
        ),
        _ => None,
    };
    let preset_first_prompt: Option<String> = match preset_after_start.as_ref() {
        Some(cfg) if cfg.mode == AfterStartMode::FirstPromptPrefix => Some(
            validate_after_start_payload(&cfg.text)
                .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?,
        ),
        _ => None,
    };

    let first_prompt_spec: Option<(String, String, SubjectSource)> =
        match parsed.args.prompt.as_deref() {
            Some(raw_prompt) => {
                let normalized = normalize_body(raw_prompt)
                    .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
                let (stored_subject, subject_source) =
                    derive_stored_subject(parsed.args.subject.as_deref(), &normalized)
                        .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
                let preview_body = match preset_first_prompt.as_deref() {
                    Some(prefix) => compose_first_prompt_body(prefix, &normalized),
                    None => normalized.clone(),
                };
                render_management_send_envelope(
                    "mgmt-00000000000000000000000000000000",
                    &caller.address,
                    &stored_subject,
                    subject_source,
                    &preview_body,
                )
                .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
                Some((normalized, stored_subject, subject_source))
            }
            None => None,
        };

    // 8. Discover and resolve the exact running workspace session on `host_kind`.
    let now = daemon_now_ms(&state.paths);
    let target_session =
        resolve_target_session(state, host_kind, parsed.args.session.as_deref(), now)
            .map_err(|e| RpcError::application(&e))?;
    let adapter = state.adapter(host_kind);

    let sess_rec = {
        let mut store = state.store();
        store
            .upsert_workspace_session(
                host_kind,
                &target_session.session_name,
                &target_session.endpoint,
                &target_session.host_generation,
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?
    };

    // Fail closed BEFORE launching if an explicit `full_name` is already taken by another live
    // agent (host or live `dsh`) in the target session.
    if let Some(ref explicit_name) = explicit_full_name {
        if let Ok(raw_roster) = adapter.roster(&target_session, now) {
            let live_roster = dsh::augment_roster(state, &target_session, raw_roster);
            if live_roster
                .iter()
                .any(|a| a.listed && a.name.as_deref() == Some(explicit_name.as_str()))
            {
                return Err(RpcError::application(
                    &PatmatError::new(
                        ErrorCode::OperationConflict,
                        format!(
                            "another live agent is already named '{explicit_name}' in {}/{}",
                            host_kind.as_str(),
                            target_session.session_name
                        ),
                    )
                    .with_stage("validation")
                    .with_host(host_kind.as_str()),
                ));
            }
        }
    }

    let base_name = derive_main_agent_base_name(
        explicit_full_name.as_deref(),
        short_opt.as_deref(),
        canonical_kind,
        host_kind,
    );

    // 9. Stage 1 admission: atomically reserve `operations` row (`state='pending'`) BEFORE
    //    invoking the host adapter so retries of `operation_id` can never launch duplicates.
    {
        let mut store = state.store();
        match store
            .reserve_operation(
                &op_id,
                &caller.principal_id,
                "start_agent",
                &canonical_args,
                now,
            )
            .map_err(|e| RpcError::application(&e))?
        {
            OperationReservation::Admitted => {}
            OperationReservation::Replay {
                state: op_state,
                outcome_json,
                ..
            } => {
                return replay_start_agent_operation(
                    &op_id,
                    &op_state,
                    outcome_json.as_deref(),
                    host_kind,
                );
            }
        }
    }

    // 10. Launch independent Main Agent on the host (NO parent, NO `spawn_relations`, NO
    //     `spawn_reservations`, NO sub-agent restriction context injected!).
    let spawn_spec = SpawnSpec {
        kind: canonical_kind.to_string(),
        base_name,
        explicit_name: explicit_full_name.clone(),
        short: short_opt.clone(),
        cwd: resolved_cwd.clone(),
        role: role_opt.clone(),
        args: spawn_spec_args,
        context_injection_args: Vec::new(),
        initial_prompt: None,
        hc_scope: None,
        cli_version: None,
    };

    let evidence = match if canonical_kind == "dsh" {
        state.dsh.launch_formal_instance(
            state,
            &target_session,
            None,
            &spawn_spec,
            patmat_core::reattach::ExecutionOwnerKind::IndependentMainAgent,
        )
    } else {
        adapter.start_main_agent(&target_session, &spawn_spec)
    } {
        Ok(ev) => ev,
        Err(err) => {
            let err = err
                .with_host(host_kind.as_str())
                .with_operation_id(&op_id)
                .normalized();
            let op_state = if err.code == ErrorCode::OperationUnknown {
                "unknown"
            } else {
                "failed"
            };
            let outcome_json = err.to_persisted_json().to_string();
            {
                let mut store = state.store();
                let _ = store.finish_operation(
                    &op_id,
                    op_state,
                    None,
                    Some(&outcome_json),
                    now_utc_ms(),
                );
            }
            state.waiters.notify_ask(&op_id);
            return Err(RpcError::application(&err));
        }
    };

    // Defense-in-depth invariant: an independent Main Agent MUST NEVER carry a native parent.
    if evidence.native_parent.is_some() {
        let err = PatmatError::new(
            ErrorCode::CapabilityUnverified,
            format!(
                "Host launched terminal {} with unexpected native parent {:?}; independent Main Agent must have no parent.",
                evidence.pane_id, evidence.native_parent
            ),
        )
        .with_stage("start_agent")
        .with_host(host_kind.as_str())
        .with_target(&evidence.pane_id)
        .with_operation_id(&op_id)
        .normalized();
        let mut store = state.store();
        let _ = store.finish_operation(
            &op_id,
            "failed",
            None,
            Some(&err.to_persisted_json().to_string()),
            now_utc_ms(),
        );
        drop(store);
        state.waiters.notify_ask(&op_id);
        return Err(RpcError::application(&err));
    }

    // 11. Extract durable incarnation (verified incarnation OR clean pre-turn-1 `herdr` `codex`
    //     terminal placeholder per Q14).
    let raw_verified_inc = evidence
        .child_agent
        .as_ref()
        .filter(|a| a.listed && a.identity_verified)
        .and_then(|a| a.incarnation.clone());
    let pre_turn1_placeholder_inc = if raw_verified_inc.is_none()
        && host_kind == HostKind::Herdr
        && canonical_kind == "codex"
        && evidence.identity_stage == StartupIdentityStage::CreatedIdentityPending
    {
        evidence
            .child_agent
            .as_ref()
            .and_then(herdr_codex_spawn_terminal_incarnation)
    } else {
        None
    };

    let Some(mut active_incarnation) = raw_verified_inc.or(pre_turn1_placeholder_inc) else {
        let err = PatmatError::new(
            ErrorCode::IdentityUnverified,
            format!(
                "Started Main Agent {} ({}), but could not verify its live instance incarnation on {}.",
                evidence.name,
                evidence.pane_id,
                host_kind.as_str()
            ),
        )
        .with_stage("start_agent")
        .with_host(host_kind.as_str())
        .with_target(&evidence.pane_id)
        .with_operation_id(&op_id)
        .with_retry_safe(false)
        .normalized();
        let mut store = state.store();
        let _ = store.finish_operation(
            &op_id,
            "failed",
            None,
            Some(&err.to_persisted_json().to_string()),
            now_utc_ms(),
        );
        drop(store);
        state.waiters.notify_ask(&op_id);
        return Err(RpcError::application(&err));
    };

    let mut readiness = map_spawn_readiness(evidence.readiness);
    let mut identity_stage = evidence.identity_stage;
    let mut safe_for_post_start = evidence.safe_for_post_start_once;
    let display_name = short_opt
        .clone()
        .unwrap_or_else(|| truncate_to_display_cols(&evidence.name, MAX_DISPLAY_COLS));
    let canonical_address = format_management_address(
        host_kind,
        &target_session.session_name,
        Some(&evidence.name),
        &evidence.pane_id,
    );

    let mut after_start_seeds = Vec::new();
    let mut initial_after_start_summary: Option<AfterStartSummary> = None;
    if let Some(ref text) = preset_post_start {
        after_start_seeds.push(NewAfterStartSeed {
            mode: AfterStartMode::PostStartOnce,
            payload: text.clone(),
        });
        initial_after_start_summary = Some(AfterStartSummary {
            mode: AfterStartMode::PostStartOnce,
            state: AfterStartState::Pending.as_str().to_string(),
            error_code: None,
        });
    }
    if let Some(ref text) = preset_first_prompt {
        after_start_seeds.push(NewAfterStartSeed {
            mode: AfterStartMode::FirstPromptPrefix,
            payload: text.clone(),
        });
        initial_after_start_summary = Some(AfterStartSummary {
            mode: AfterStartMode::FirstPromptPrefix,
            state: AfterStartState::Pending.as_str().to_string(),
            error_code: None,
        });
    }

    let has_followup_stage = preset_post_start.is_some() || first_prompt_spec.is_some();
    let stage2_op_state = if has_followup_stage {
        "pending"
    } else {
        "completed"
    };

    let mut result_template = StartAgentResult {
        operation_id: op_id.clone(),
        host: host_kind,
        session_id: sess_rec.session_id.clone(),
        session_name: target_session.session_name.clone(),
        instance_id: String::new(),
        address: canonical_address.clone(),
        full_name: evidence.name.clone(),
        display_name: display_name.clone(),
        pane_id: evidence.pane_id.clone(),
        tab_id: evidence.tab_id.clone(),
        kind: canonical_kind.to_string(),
        cwd: resolved_cwd.clone(),
        agent_role: "main".to_string(),
        parent_instance_id: None,
        readiness,
        stage: StartAgentStage::Started,
        failure_stage: None,
        initial_ask_id: None,
        initial_delivery: None,
        initial_queue_state: None,
        initial_defer_reason: None,
        initial_ask: None,
        initial_prompt_error: None,
        preset: resolved_preset.clone(),
        effective_args: effective_args.clone(),
        identity_stage: Some(identity_stage),
        input_state: Some(evidence.input_state),
        blocking_prompt: evidence.blocking_prompt,
        background_working: if evidence.background_working {
            Some(true)
        } else {
            None
        },
        update_dialog_skipped: if evidence.update_dialog_skipped {
            Some(true)
        } else {
            None
        },
        after_start: initial_after_start_summary,
        message: String::new(),
        warnings: warnings.clone(),
    };

    // 12. Stage 2 commit: atomically insert Main Agent `instances` row + optional `after_start`
    //     seeds + Stage 2 `operations` snapshot (ZERO `spawn_relations` / `spawn_reservations`!).
    let commit_now = daemon_now_ms(&state.paths);
    let inst_rec = {
        let sess_lock = state.session_reconcile_lock(&target_session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = state.store();
        store
            .commit_started_main_agent(
                &sess_rec.session_id,
                &evidence.pane_id,
                canonical_kind,
                &active_incarnation,
                Some(&evidence.name),
                &op_id,
                &after_start_seeds,
                stage2_op_state,
                commit_now,
                random_16,
                |allocated_id| {
                    let mut snap = result_template.clone();
                    snap.instance_id = allocated_id.to_string();
                    snap.message = format_start_agent_message(&snap, None);
                    serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into())
                },
            )
            .map_err(|e| RpcError::application(&e))?
    };

    if canonical_kind == "dsh" {
        state.dsh.rebind_instance_id(
            state,
            &target_session,
            &evidence.pane_id,
            &inst_rec.instance_id,
        );
    }

    result_template.instance_id = inst_rec.instance_id.clone();
    result_template.message = format_start_agent_message(&result_template, None);
    let mut result = result_template;
    state.waiters.notify_ask(&op_id);

    let target_addr = HostAddress {
        session: target_session.clone(),
        pane_id: evidence.pane_id.clone(),
    };

    // 13. Optional `post_start_once` execution (from Main Agent preset), reusing safe startup
    //     guards and Q14 `herdr` `codex` first-session upgrade.
    let mut post_start_block_err: Option<(PatmatError, bool)> = None;
    if let Some(ref post_text) = preset_post_start {
        if !safe_for_post_start {
            let reason = if evidence.blocking_prompt.is_some() {
                "target_blocked"
            } else if evidence.background_working {
                "target_working"
            } else {
                "input_not_safe"
            };
            {
                let mut store = state.store();
                let _ = store.finish_after_start_state(
                    &inst_rec.instance_id,
                    AfterStartMode::PostStartOnce,
                    AfterStartState::Failed,
                    Some(reason),
                    now_utc_ms(),
                );
            }
            warnings.push(format!(
                "Skipped after_start (post_start_once) because Main Agent {} is not safely idle ({reason}).",
                result.full_name
            ));
            result.warnings = warnings.clone();
            result.after_start = Some(AfterStartSummary {
                mode: AfterStartMode::PostStartOnce,
                state: "skipped".to_string(),
                error_code: Some(reason.to_string()),
            });
            if first_prompt_spec.is_some() {
                let err = PatmatError::new(
                    if evidence.blocking_prompt.is_some() {
                        ErrorCode::Blocked
                    } else {
                        ErrorCode::DeliveryFailed
                    },
                    format!(
                        "Main Agent {} ({}) started, but preset after_start (post_start_once) was skipped ({reason}); first prompt was not sent.",
                        result.full_name, result.address
                    ),
                )
                .with_stage("after_start")
                .with_host(host_kind.as_str())
                .with_target(&result.address)
                .with_operation_id(&op_id)
                .with_delivery(DeliveryCertainty::Failed)
                .with_retry_safe(true)
                .with_next_step(format!(
                    "Main Agent {} (id={}) is preserved. Send your prompt explicitly with `send_message` once ready.",
                    result.address, result.instance_id
                ))
                .normalized();
                post_start_block_err = Some((err, false));
            }
        } else {
            let claimed = {
                let mut store = state.store();
                store
                    .claim_after_start_sending(
                        &inst_rec.instance_id,
                        AfterStartMode::PostStartOnce,
                        now_utc_ms(),
                    )
                    .unwrap_or(false)
            };
            if claimed {
                let seq_before = evidence.child_agent.as_ref().and_then(|a| {
                    a.raw
                        .get("state_change_seq")
                        .or_else(|| a.raw.get("turn"))
                        .and_then(Value::as_i64)
                });
                let (as_state, as_err_code) = match if canonical_kind == "dsh" {
                    let verified_ps = VerifiedInstance {
                        instance_id: inst_rec.instance_id.clone(),
                        session: target_session.clone(),
                        pane_id: target_addr.pane_id.clone(),
                        kind: "dsh".to_string(),
                        incarnation: active_incarnation.clone(),
                    };
                    let ps_env = Envelope {
                        marker: format!("[pat&mat post_start {}]", inst_rec.instance_id),
                        text: post_text.to_string(),
                        seq_before,
                        target_label: evidence.name.clone(),
                    };
                    dsh::deliver_or_host(state, adapter, &verified_ps, &ps_env)
                } else {
                    adapter.send_post_start_once(
                        &target_addr,
                        &evidence.name,
                        seq_before,
                        post_text,
                    )
                } {
                    Ok(ev) => match ev.classification.delivery {
                        DeliveryState::Delivered => (AfterStartState::Confirmed, None),
                        DeliveryState::Failed => (
                            AfterStartState::Failed,
                            ev.classification
                                .host_code
                                .or_else(|| Some("delivery_failed".to_string())),
                        ),
                        _ => (
                            AfterStartState::Unknown,
                            ev.classification
                                .host_code
                                .or_else(|| Some("delivery_unknown".to_string())),
                        ),
                    },
                    Err(e) => {
                        let d = classify_deliver_err_certainty(&e);
                        let st = if d == DeliveryState::Failed {
                            AfterStartState::Failed
                        } else {
                            AfterStartState::Unknown
                        };
                        (st, Some(e.code.as_str().to_string()))
                    }
                };
                {
                    let mut store = state.store();
                    let _ = store.finish_after_start_state(
                        &inst_rec.instance_id,
                        AfterStartMode::PostStartOnce,
                        as_state,
                        as_err_code.as_deref(),
                        now_utc_ms(),
                    );
                }
                result.after_start = Some(AfterStartSummary {
                    mode: AfterStartMode::PostStartOnce,
                    state: as_state.as_str().to_string(),
                    error_code: as_err_code.clone(),
                });

                // Q14 upgrade on `herdr` `codex` if `post_start_once` initialized the Codex session.
                if host_kind == HostKind::Herdr
                    && canonical_kind == "codex"
                    && identity_stage == StartupIdentityStage::CreatedIdentityPending
                    && as_state != AfterStartState::Failed
                {
                    if let Ok(Some(upgraded)) = adapter
                        .await_herdr_codex_first_session(&target_addr, &active_incarnation.value)
                    {
                        if let Some(ref new_inc) = upgraded.incarnation {
                            let sess_lock = state.session_reconcile_lock(&target_session);
                            let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
                            let mut store = state.store();
                            let _ = store.reconcile_instance(
                                &sess_rec.session_id,
                                &evidence.pane_id,
                                canonical_kind,
                                new_inc,
                                upgraded.name.as_deref().or(Some(&evidence.name)),
                                now_utc_ms(),
                                random_16,
                            );
                            active_incarnation = new_inc.clone();
                        }
                        let screen_assessment = adapter
                            .read_screen(&target_addr, 40)
                            .ok()
                            .map(|snap| snap.assess_for_host());
                        let upgraded_verified = upgraded.listed
                            && upgraded.identity_verified
                            && upgraded.incarnation.is_some();
                        let decision = evaluate_startup_readiness(&StartupObservation {
                            identity_verified: upgraded_verified,
                            clean_pre_turn1_pending: !upgraded_verified
                                && herdr_codex_spawn_terminal_incarnation(&upgraded).is_some(),
                            host_reported: true,
                            host_status: upgraded.status.clone(),
                            host_launch_blocked: false,
                            screen: screen_assessment,
                            brief_idle_confirmed: screen_assessment
                                .is_some_and(|s| s.safe_to_submit()),
                            update_dialog_skipped: evidence.update_dialog_skipped,
                            fresh_hc_placeholder_allowed: false,
                        });
                        readiness =
                            map_spawn_readiness(HostSpawnReadiness::from(decision.readiness));
                        identity_stage = decision.identity_stage;
                        safe_for_post_start = decision.safe_for_post_start_once;
                        result.readiness = readiness;
                        result.identity_stage = Some(identity_stage);
                        result.input_state = Some(decision.input_state);
                        result.blocking_prompt = decision.blocking_prompt;
                    }
                }

                if as_state == AfterStartState::Failed || as_state == AfterStartState::Unknown {
                    let is_unknown = as_state == AfterStartState::Unknown;
                    warnings.push(format!(
                        "after_start (post_start_once) ended with {} ({}).",
                        as_state.as_str(),
                        as_err_code.as_deref().unwrap_or("unknown")
                    ));
                    result.warnings = warnings.clone();
                    if first_prompt_spec.is_some() {
                        let err = PatmatError::new(
                            if is_unknown {
                                ErrorCode::DeliveryUnknown
                            } else {
                                ErrorCode::DeliveryFailed
                            },
                            format!(
                                "Main Agent {} ({}) started, but preset after_start (post_start_once) ended in {} ({}); first prompt was not sent.",
                                result.full_name,
                                result.address,
                                as_state.as_str(),
                                as_err_code.as_deref().unwrap_or("unknown")
                            ),
                        )
                        .with_stage("after_start")
                        .with_host(host_kind.as_str())
                        .with_target(&result.address)
                        .with_operation_id(&op_id)
                        .with_delivery(if is_unknown {
                            DeliveryCertainty::Unknown
                        } else {
                            DeliveryCertainty::Failed
                        })
                        .with_retry_safe(!is_unknown)
                        .with_next_step(format!(
                            "Main Agent {} (id={}) is preserved. Inspect before sending any prompt manually.",
                            result.address, result.instance_id
                        ))
                        .normalized();
                        post_start_block_err = Some((err, is_unknown));
                    }
                }
            }
        }
    }

    if let Some((err, is_unknown)) = post_start_block_err {
        result.stage = if is_unknown {
            StartAgentStage::FirstPromptUnknown
        } else {
            StartAgentStage::FirstPromptFailed
        };
        result.failure_stage = Some("after_start".to_string());
        result.initial_delivery = Some(if is_unknown {
            DeliveryCertainty::Unknown.as_str().to_string()
        } else {
            DeliveryCertainty::Failed.as_str().to_string()
        });
        result.initial_prompt_error = Some(err);
        result.message = format_start_agent_message(
            &result,
            Some("after_start failed/unknown; original instance is preserved."),
        );
        let final_op_state = if is_unknown { "unknown" } else { "completed" };
        persist_start_agent_outcome(state, &op_id, final_op_state, None, &mut result);
        return serde_json::to_value(result)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    }

    // 14. Start-only completion (no first prompt requested): persist final state and return.
    let Some((normalized_prompt, stored_subject, subject_source)) = first_prompt_spec else {
        if has_followup_stage {
            let final_op_state = if result
                .after_start
                .as_ref()
                .is_some_and(|a| a.state == AfterStartState::Unknown.as_str())
            {
                "unknown"
            } else {
                "completed"
            };
            result.message = format_start_agent_message(&result, None);
            persist_start_agent_outcome(state, &op_id, final_op_state, None, &mut result);
        }
        return serde_json::to_value(result)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
    };

    // 15. Stage 3: dispatch optional first prompt with input protection, preserving original
    //     Main Agent identity on every failure/unknown and NEVER re-dispatching unknown ack!
    dispatch_start_agent_first_prompt(
        state,
        adapter,
        &caller,
        &target_session,
        &sess_rec.session_id,
        &inst_rec.instance_id,
        &op_id,
        canonical_kind,
        &evidence,
        &active_incarnation,
        identity_stage,
        safe_for_post_start,
        preset_first_prompt.is_some(),
        &normalized_prompt,
        &stored_subject,
        subject_source,
        &mut result,
    );

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn persist_start_agent_outcome(
    state: &DaemonState,
    op_id: &str,
    op_state: &str,
    linked_ask: Option<&str>,
    result: &mut StartAgentResult,
) {
    if let Ok(json_str) = serde_json::to_string(result) {
        let mut store = state.store();
        if let Err(se) =
            store.finish_operation(op_id, op_state, linked_ask, Some(&json_str), now_utc_ms())
        {
            result.warnings.push(format!(
                "Failed to persist final start_agent operation {op_id}: {}.",
                se.message
            ));
        }
    }
    state.waiters.notify_ask(op_id);
}

#[allow(clippy::too_many_arguments)]
fn dispatch_start_agent_first_prompt(
    state: &Arc<DaemonState>,
    adapter: &dyn HostAdapter,
    caller: &VerifiedManagementCaller,
    target_session: &WorkspaceSession,
    session_id: &str,
    instance_id: &str,
    start_op_id: &str,
    canonical_kind: &str,
    evidence: &SpawnEvidence,
    active_incarnation: &Incarnation,
    identity_stage: StartupIdentityStage,
    safe_for_direct_pre_turn1: bool,
    has_preset_first_prompt: bool,
    normalized_prompt: &str,
    stored_subject: &str,
    subject_source: SubjectSource,
    result: &mut StartAgentResult,
) {
    let host_kind = target_session.host;
    let target_pane = result.pane_id.clone();
    let target_name = result.full_name.clone();
    let target_address = result.address.clone();
    let target_host_addr = HostAddress {
        session: target_session.clone(),
        pane_id: target_pane.clone(),
    };

    let inst_lock = state.instance_locks.lock_for(instance_id);
    let target_guard = inst_lock.lock().unwrap_or_else(|e| e.into_inner());

    // Re-inspect live Main Agent immediately before admitting the first prompt.
    let fresh_agent = match match dsh::inspect_if_dsh(state, &target_host_addr) {
        Some(res) => res,
        None => adapter.inspect(&target_host_addr, daemon_now_ms(&state.paths)),
    } {
        Ok(live) => live,
        Err(e) => {
            drop(target_guard);
            let code = if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) {
                ErrorCode::TargetGone
            } else {
                ErrorCode::DeliveryFailed
            };
            let err = PatmatError::new(
                code,
                format!(
                    "Main Agent {target_name} ({target_address}) could not be inspected before first prompt dispatch: {}",
                    e.message
                ),
            )
            .with_stage("first_prompt")
            .with_host(host_kind.as_str())
            .with_target(&target_address)
            .with_operation_id(start_op_id)
            .with_delivery(DeliveryCertainty::Failed)
            .with_retry_safe(code == ErrorCode::DeliveryFailed)
            .with_next_step(format!(
                "Inspect {target_address} (id={instance_id}) with `list_agents` before sending tasks."
            ))
            .normalized();
            result.stage = StartAgentStage::FirstPromptFailed;
            result.failure_stage = Some("first_prompt".to_string());
            result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
            result.initial_prompt_error = Some(err);
            result.message = format_start_agent_message(
                result,
                Some("First prompt failed before send; instance identity is preserved."),
            );
            persist_start_agent_outcome(state, start_op_id, "completed", None, result);
            return;
        }
    };

    let same_inc = fresh_agent.incarnation.as_ref() == Some(active_incarnation)
        || (host_kind == HostKind::Herdr
            && canonical_kind == "codex"
            && herdr_codex_spawn_terminal_incarnation(&fresh_agent).as_ref()
                == Some(active_incarnation));
    if !fresh_agent.listed || fresh_agent.kind != canonical_kind || !same_inc {
        drop(target_guard);
        let err = PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "Main Agent {target_name} ({target_address}) changed instance before first prompt dispatch; first prompt was not sent."
            ),
        )
        .with_stage("first_prompt")
        .with_host(host_kind.as_str())
        .with_target(&target_address)
        .with_operation_id(start_op_id)
        .with_delivery(DeliveryCertainty::Failed)
        .with_retry_safe(false)
        .normalized();
        result.stage = StartAgentStage::FirstPromptFailed;
        result.failure_stage = Some("first_prompt".to_string());
        result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
        result.initial_prompt_error = Some(err);
        result.message = format_start_agent_message(
            result,
            Some("Instance changed before first prompt; prompt was not sent."),
        );
        persist_start_agent_outcome(state, start_op_id, "completed", None, result);
        return;
    }

    if !fresh_agent.delivery_eligible {
        drop(target_guard);
        let err = PatmatError::new(
            ErrorCode::CapabilityUnverified,
            format!(
                "Main Agent {target_name} ({target_address}) is not delivery-eligible; first prompt was not sent."
            ),
        )
        .with_stage("first_prompt")
        .with_host(host_kind.as_str())
        .with_target(&target_address)
        .with_operation_id(start_op_id)
        .with_delivery(DeliveryCertainty::Failed)
        .with_retry_safe(false)
        .with_next_step(format!(
            "Main Agent {target_address} (id={instance_id}) is preserved. Wait until it reports verified readiness before sending tasks."
        ))
        .normalized();
        result.stage = StartAgentStage::FirstPromptFailed;
        result.failure_stage = Some("first_prompt".to_string());
        result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
        result.initial_prompt_error = Some(err);
        result.message = format_start_agent_message(
            result,
            Some("Not delivery-eligible yet; original instance is preserved."),
        );
        persist_start_agent_outcome(state, start_op_id, "completed", None, result);
        return;
    }

    // Branch A: verified Main Agent -> full `delivery_queue` admission + `try_dispatch_item_now`!
    // Automatically enforces host-specific input protection (herdr draft/unknown/blocked/working
    // & hc busy/blocked -> safe Queued with daemon background delivery), atomic `first_prompt_prefix`,
    // Codex transcript baseline + auto-result, and `delivery_unknown` pause with ZERO auto-retry!
    if fresh_agent.identity_verified && fresh_agent.incarnation.is_some() {
        let admit_now = daemon_now_ms(&state.paths);
        let ask_op_id = format_id(IdKind::Operation, random_16());
        let id_prefix = derive_message_prefix(Some(&caller.principal_id), None, true);
        let auth_scope = caller.management_auth_scope();
        let target_codex_sid = auto_result::extract_transcript_session_id_from_target(
            canonical_kind,
            fresh_agent
                .incarnation
                .as_ref()
                .or(Some(active_incarnation)),
            Some(&fresh_agent.raw),
        );
        let queue_meta = QueueEnqueueMeta {
            message_kind: QueueMessageKind::SendMessage,
            origin_class: QueueOriginClass::Management,
            from_type: "management",
            from_id: &caller.principal_id,
            auth_scope: &auth_scope,
            auth_connection_id: Some(&caller.connection_id),
            auth_conversation_id: Some(&caller.conversation_id),
            target_host: host_kind,
            target_session_id: session_id,
            target_instance_id: instance_id,
            target_pane_id: &target_pane,
            target_address: &target_address,
            target_display: &target_name,
            subject: Some(stored_subject),
        };
        let task_meta = NewTaskMetaParams {
            task_kind: TaskKind::ManagementSend,
            result_mode: ResultMode::AutoResult,
            parent_instance_id: None,
            target_cwd: Some(&result.cwd),
            target_kind: Some(canonical_kind),
            target_name: Some(&target_name),
            codex_session_id: target_codex_sid.as_deref(),
            input_marker: None,
            transcript_path: None,
            transcript_baseline_offset: None,
        };
        let canonical_ask_args = serde_json::json!({
            "start_operation_id": start_op_id,
            "instance_id": instance_id,
            "subject": stored_subject,
            "prompt": normalized_prompt,
        })
        .to_string();
        let new_ask = NewAskParams {
            operation_id: &ask_op_id,
            principal_id: &caller.principal_id,
            canonical_args: canonical_ask_args.as_bytes(),
            from_type: "management",
            from_id: &caller.principal_id,
            from_connection_id: Some(&caller.connection_id),
            from_conversation_id: Some(&caller.conversation_id),
            from_address: &caller.address,
            from_session_id: None,
            from_pane_id: None,
            to_instance_id: instance_id,
            to_session_id: session_id,
            to_pane_id: &target_pane,
            to_address: &target_address,
            subject: stored_subject,
            subject_source,
            body: normalized_prompt,
            id_prefix: &id_prefix,
            now_ms: admit_now,
        };
        let render_fn = |allocated_id: &str| {
            let r = render_management_send_envelope(
                allocated_id,
                &caller.address,
                stored_subject,
                subject_source,
                normalized_prompt,
            )?;
            Ok((r.marker, r.text))
        };

        // Notice: `desktop_check` is `None` here intentionally after Stage 0 already verified
        // paired, non-revoked desktop auth, so closing the initiating client mid-launch NEVER
        // aborts admitting/delivering the new Main Agent's first prompt (#36 AC3).
        let admit_res = {
            let mut store = state.store();
            store.admit_management_task_with_queue(
                &new_ask,
                "send_message",
                None,
                &queue_meta,
                Some(&task_meta),
                || Ok(random_16()),
                render_fn,
            )
        };
        let ask_id = match admit_res {
            Ok(AskAdmission::Admitted { ask_id }) => {
                let mut store = state.store();
                let _ = store.link_spawn_operation_request_id(start_op_id, &ask_id, admit_now);
                ask_id
            }
            Ok(AskAdmission::Replay { request_id, .. }) => request_id.unwrap_or_default(),
            Err(err) => {
                drop(target_guard);
                let err = err
                    .with_stage("first_prompt")
                    .with_host(host_kind.as_str())
                    .with_target(&target_address)
                    .with_operation_id(start_op_id)
                    .with_delivery(DeliveryCertainty::Failed)
                    .normalized();
                result.stage = StartAgentStage::FirstPromptFailed;
                result.failure_stage = Some("first_prompt".to_string());
                result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
                result.initial_prompt_error = Some(err);
                result.message = format_start_agent_message(
                    result,
                    Some("Failed to admit first prompt; original instance is preserved."),
                );
                persist_start_agent_outcome(state, start_op_id, "completed", None, result);
                return;
            }
        };

        if let Some(ref gid) = caller.cli_grant_id {
            state.management.bind_ask_wait_to_grant(gid, &ask_id);
        }
        state.waiters.notify_ask(start_op_id);

        let dispatch = try_dispatch_item_now(
            state,
            instance_id,
            &ask_id,
            fresh_agent,
            Some(target_guard),
            Vec::new(),
        );

        let build_record = |delivery_str: &str,
                            exec_str: &str,
                            queue_state_str: Option<&str>,
                            defer_reason_str: Option<String>,
                            paused_reason: Option<String>| {
            RequestRecord {
                id: ask_id.clone(),
                operation_id: ask_op_id.clone(),
                from: AskFromInfo {
                    from_type: "management".to_string(),
                    id: caller.principal_id.clone(),
                    connection_id: Some(caller.connection_id.clone()),
                    conversation_id: Some(caller.conversation_id.clone()),
                    address: caller.address.clone(),
                    pane_id: None,
                    session_id: None,
                },
                to: AskToInfo {
                    instance_id: instance_id.to_string(),
                    host: host_kind,
                    session_id: session_id.to_string(),
                    pane_id: target_pane.clone(),
                    address: target_address.clone(),
                },
                subject: stored_subject.to_string(),
                subject_source,
                created_at: admit_now,
                delivery: delivery_str.to_string(),
                execution: exec_str.to_string(),
                answer: AnswerState::Pending.as_str().to_string(),
                acceptance: AcceptanceState::Unverified.as_str().to_string(),
                reply: None,
                notification: None,
                timed_out: false,
                turn: None,
                turn_state: None,
                terminal_outcome: None,
                result_status: None,
                queue_state: queue_state_str.map(str::to_string),
                defer_reason: defer_reason_str,
                last_attempt_at: None,
                target_paused_reason: paused_reason,
                task_kind: Some(TaskKind::ManagementSend.as_str().to_string()),
                result_mode: Some(ResultMode::AutoResult.as_str().to_string()),
                result_source: Some(ResultSource::None.as_str().to_string()),
                result_availability: Some(ResultAvailability::Pending.as_str().to_string()),
                auto_result: None,
                discrepancy: None,
                parent_instance_id: None,
                elapsed_ms: Some(now_utc_ms().saturating_sub(admit_now).max(0)),
                completed_at: None,
                notification_suppressed: None,
                cancel_reason: None,
                replaced_by: None,
                delivery_resolution: None,
                batch: None,
                retry_of_id: None,
            }
        };

        let (final_op_state, prompt_note) = match dispatch {
            DispatchOutcome::Delivered { execution, .. } => {
                if has_preset_first_prompt {
                    result.after_start = Some(AfterStartSummary {
                        mode: AfterStartMode::FirstPromptPrefix,
                        state: AfterStartState::Confirmed.as_str().to_string(),
                        error_code: None,
                    });
                }
                result.stage = StartAgentStage::FirstPromptDelivered;
                result.failure_stage = None;
                result.initial_ask_id = Some(ask_id.clone());
                result.initial_delivery = Some(DeliveryState::Delivered.as_str().to_string());
                result.initial_queue_state = Some(QueueItemState::Delivered.as_str().to_string());
                result.initial_ask = Some(build_record(
                    DeliveryState::Delivered.as_str(),
                    execution.as_str(),
                    Some(QueueItemState::Delivered.as_str()),
                    None,
                    None,
                ));
                (
                    "completed",
                    format!("First prompt delivered (id={ask_id})."),
                )
            }
            DispatchOutcome::AutoConfirmed {
                warnings: auto_warnings,
                ..
            } => {
                if has_preset_first_prompt {
                    result.after_start = Some(AfterStartSummary {
                        mode: AfterStartMode::FirstPromptPrefix,
                        state: AfterStartState::Unknown.as_str().to_string(),
                        error_code: None,
                    });
                }
                let rec =
                    {
                        let store = state.store();
                        store.get_ask_record(&ask_id).ok().flatten().map(|p| {
                            crate::daemon::handlers::reply::persisted_to_request_record(&p)
                        })
                    }
                    .unwrap_or_else(|| {
                        build_record(
                            DeliveryState::Unknown.as_str(),
                            ExecutionState::Unknown.as_str(),
                            Some(QueueItemState::DeliveryUnknown.as_str()),
                            None,
                            None,
                        )
                    });
                result.stage = StartAgentStage::FirstPromptDelivered;
                result.failure_stage = None;
                result.initial_ask_id = Some(ask_id.clone());
                result.initial_delivery = Some(DeliveryState::Unknown.as_str().to_string());
                result.initial_queue_state =
                    Some(QueueItemState::DeliveryUnknown.as_str().to_string());
                result.initial_ask = Some(rec);
                result.warnings.extend(auto_warnings);
                (
                    "completed",
                    format!(
                        "First prompt delivery_unknown auto-confirmed on original target (id={ask_id}); original delivery remains unknown."
                    ),
                )
            }
            DispatchOutcome::Queued {
                defer_reason,
                last_attempt_at,
                target_paused_reason,
                ..
            } => {
                let defer_str = defer_reason.map(|r| r.as_str().to_string());
                let mut rec = build_record(
                    DeliveryState::Queued.as_str(),
                    ExecutionState::Unknown.as_str(),
                    Some(QueueItemState::Queued.as_str()),
                    defer_str.clone(),
                    target_paused_reason,
                );
                rec.last_attempt_at = last_attempt_at;
                result.stage = StartAgentStage::FirstPromptQueued;
                result.failure_stage = None;
                result.initial_ask_id = Some(ask_id.clone());
                result.initial_delivery = Some(DeliveryState::Queued.as_str().to_string());
                result.initial_queue_state = Some(QueueItemState::Queued.as_str().to_string());
                result.initial_defer_reason = defer_str.clone();
                result.initial_ask = Some(rec);
                let note = match defer_str.as_deref() {
                    Some(r) => format!(
                        "First prompt queued safely under input protection (id={ask_id}, defer_reason={r}); daemon will deliver automatically once idle."
                    ),
                    None => format!(
                        "First prompt queued safely (id={ask_id}); daemon will deliver automatically once idle."
                    ),
                };
                ("completed", note)
            }
            DispatchOutcome::Failed(err) | DispatchOutcome::StoreFailure(err) => {
                let err = err
                    .with_stage("first_prompt")
                    .with_host(host_kind.as_str())
                    .with_target(&target_address)
                    .with_request_id(&ask_id)
                    .with_operation_id(start_op_id)
                    .with_delivery(DeliveryCertainty::Failed)
                    .with_next_step(format!(
                        "Main Agent {target_address} (id={instance_id}) is preserved. Retry explicitly with `send_message` once ready."
                    ))
                    .normalized();
                result.stage = StartAgentStage::FirstPromptFailed;
                result.failure_stage = Some("first_prompt".to_string());
                result.initial_ask_id = Some(ask_id.clone());
                result.initial_delivery = Some(DeliveryState::Failed.as_str().to_string());
                result.initial_queue_state = Some(QueueItemState::Failed.as_str().to_string());
                result.initial_ask = Some(build_record(
                    DeliveryState::Failed.as_str(),
                    ExecutionState::Unknown.as_str(),
                    Some(QueueItemState::Failed.as_str()),
                    None,
                    None,
                ));
                result.initial_prompt_error = Some(err);
                (
                    "completed",
                    format!(
                        "First prompt failed (id={ask_id}); original Main Agent {target_address} (id={instance_id}) is preserved."
                    ),
                )
            }
            DispatchOutcome::Unknown(err) => {
                if has_preset_first_prompt {
                    result.after_start = Some(AfterStartSummary {
                        mode: AfterStartMode::FirstPromptPrefix,
                        state: AfterStartState::Unknown.as_str().to_string(),
                        error_code: Some(err.code.as_str().to_string()),
                    });
                }
                let err = err
                    .with_stage("first_prompt")
                    .with_host(host_kind.as_str())
                    .with_target(&target_address)
                    .with_request_id(&ask_id)
                    .with_operation_id(start_op_id)
                    .with_delivery(DeliveryCertainty::Unknown)
                    .with_retry_safe(false)
                    .with_next_step(format!(
                        "Do NOT resend automatically. Main Agent {target_address} (id={instance_id}) is preserved and its queue is paused; query `get_result` for {ask_id} or inspect before acting."
                    ))
                    .normalized();
                result.stage = StartAgentStage::FirstPromptUnknown;
                result.failure_stage = Some("first_prompt".to_string());
                result.initial_ask_id = Some(ask_id.clone());
                result.initial_delivery = Some(DeliveryState::Unknown.as_str().to_string());
                result.initial_queue_state =
                    Some(QueueItemState::DeliveryUnknown.as_str().to_string());
                result.initial_ask = Some(build_record(
                    DeliveryState::Unknown.as_str(),
                    ExecutionState::Unknown.as_str(),
                    Some(QueueItemState::DeliveryUnknown.as_str()),
                    None,
                    Some("delivery_unknown".to_string()),
                ));
                result.initial_prompt_error = Some(err);
                (
                    "unknown",
                    format!(
                        "First prompt delivery is unknown (id={ask_id}); queue paused with zero auto-retry, original Main Agent {target_address} is preserved."
                    ),
                )
            }
        };

        result.message = format_start_agent_message(result, Some(&prompt_note));
        persist_start_agent_outcome(state, start_op_id, final_op_state, Some(&ask_id), result);
        return;
    }

    // Branch B: clean pre-turn-1 `herdr` `codex` (`CreatedIdentityPending`, `identity_verified == false`).
    // Enforce strict input protection before single-attempt Turn-1 delivery, then run Q14
    // `await_herdr_codex_first_session` upgrade IN PLACE!
    let pre_turn1_screen_safe = if host_kind == HostKind::Herdr {
        adapter
            .read_screen(&target_host_addr, 40)
            .ok()
            .is_some_and(|s| s.assess_for_host().safe_to_submit())
    } else {
        true
    };
    let status_idle = fresh_agent.status == "idle" || fresh_agent.status == "done";
    if !(host_kind == HostKind::Herdr
        && canonical_kind == "codex"
        && identity_stage == StartupIdentityStage::CreatedIdentityPending
        && safe_for_direct_pre_turn1
        && status_idle
        && pre_turn1_screen_safe)
    {
        drop(target_guard);
        let code = if evidence.blocking_prompt.is_some() || fresh_agent.status == "blocked" {
            ErrorCode::Blocked
        } else {
            ErrorCode::DeliveryFailed
        };
        let err = PatmatError::new(
            code,
            format!(
                "Main Agent {target_name} ({target_address}) is not input-safe for pre-turn-1 initialization (status={}, input_state={:?}); first prompt was not sent.",
                fresh_agent.status, evidence.input_state
            ),
        )
        .with_stage("first_prompt")
        .with_host(host_kind.as_str())
        .with_target(&target_address)
        .with_operation_id(start_op_id)
        .with_delivery(DeliveryCertainty::Failed)
        .with_retry_safe(true)
        .with_next_step(format!(
            "Main Agent {target_address} (id={instance_id}) is preserved. Retry explicitly once the input box is idle and empty."
        ))
        .normalized();
        result.stage = StartAgentStage::FirstPromptFailed;
        result.failure_stage = Some("first_prompt".to_string());
        result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
        result.initial_prompt_error = Some(err);
        result.message = format_start_agent_message(
            result,
            Some("Blocked by input protection before pre-turn-1 send; instance is preserved."),
        );
        persist_start_agent_outcome(state, start_op_id, "completed", None, result);
        return;
    }

    // Deterministic test-only pause hook right BEFORE Branch B atomic admit+claim so
    // revoked-auth tests can deterministically revoke the desktop pairing mid-launch.
    #[cfg(feature = "test-support")]
    if state.paths.test_mode {
        let pause_flag = state
            .paths
            .state_dir
            .join("test_pause_branch_b_before_claim.flag");
        if pause_flag.exists() {
            let _ = std::fs::remove_file(&pause_flag);
            let _ = std::fs::write(
                state
                    .paths
                    .state_dir
                    .join("test_paused_branch_b_before_claim.marker"),
                instance_id,
            );
            let release_flag = state
                .paths
                .state_dir
                .join("test_pause_branch_b_before_claim.release");
            let wait_deadline = Instant::now() + Duration::from_secs(5);
            while !release_flag.exists() && Instant::now() < wait_deadline && !state.is_stopping() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    // FIX-09: Reuse Branch A's `NewAskParams`, `QueueEnqueueMeta`, `NewTaskMetaParams`,
    // `render_management_send_envelope`, and management `auth_scope`, and atomically admit +
    // claim (`state = 'sending'`, `claim_state = 'claimed'`) + allocate `first_prompt_prefix`
    // in ONE `BEGIN IMMEDIATE` transaction so normal queue workers cannot steal turn-1 bootstrap
    // while crash recovery & `resolve_delivery` have full durable queue visibility!
    let admit_now = daemon_now_ms(&state.paths);
    let ask_op_id = format_id(IdKind::Operation, random_16());
    let id_prefix = derive_message_prefix(Some(&caller.principal_id), None, true);
    let auth_scope = caller.management_auth_scope();
    let queue_meta = QueueEnqueueMeta {
        message_kind: QueueMessageKind::SendMessage,
        origin_class: QueueOriginClass::Management,
        from_type: "management",
        from_id: &caller.principal_id,
        auth_scope: &auth_scope,
        auth_connection_id: Some(&caller.connection_id),
        auth_conversation_id: Some(&caller.conversation_id),
        target_host: host_kind,
        target_session_id: session_id,
        target_instance_id: instance_id,
        target_pane_id: &target_pane,
        target_address: &target_address,
        target_display: &target_name,
        subject: Some(stored_subject),
    };
    let task_meta = NewTaskMetaParams {
        task_kind: TaskKind::ManagementSend,
        result_mode: ResultMode::AutoResult,
        parent_instance_id: None,
        target_cwd: Some(&result.cwd),
        target_kind: Some(canonical_kind),
        target_name: Some(&target_name),
        codex_session_id: None,
        input_marker: None,
        transcript_path: None,
        transcript_baseline_offset: None,
    };
    let canonical_ask_args = serde_json::json!({
        "start_operation_id": start_op_id,
        "instance_id": instance_id,
        "subject": stored_subject,
        "prompt": normalized_prompt,
    })
    .to_string();
    let new_ask = NewAskParams {
        operation_id: &ask_op_id,
        principal_id: &caller.principal_id,
        canonical_args: canonical_ask_args.as_bytes(),
        from_type: "management",
        from_id: &caller.principal_id,
        from_connection_id: Some(&caller.connection_id),
        from_conversation_id: Some(&caller.conversation_id),
        from_address: &caller.address,
        from_session_id: None,
        from_pane_id: None,
        to_instance_id: instance_id,
        to_session_id: session_id,
        to_pane_id: &target_pane,
        to_address: &target_address,
        subject: stored_subject,
        subject_source,
        body: normalized_prompt,
        id_prefix: &id_prefix,
        now_ms: admit_now,
    };
    let render_fn = |allocated_id: &str, prefix_opt: Option<&str>| {
        let composed = prefix_opt.map(|p| compose_first_prompt_body(p, normalized_prompt));
        let effective_body = composed.as_deref().unwrap_or(normalized_prompt);
        let r = render_management_send_envelope(
            allocated_id,
            &caller.address,
            stored_subject,
            subject_source,
            effective_body,
        )?;
        Ok((r.marker, r.text))
    };

    let claim_res = {
        let mut store = state.store();
        store.admit_and_claim_pre_turn1_management_first_prompt(
            &new_ask,
            "send_message",
            Some(start_op_id),
            canonical_kind,
            &active_incarnation.kind,
            &active_incarnation.value,
            &queue_meta,
            Some(&task_meta),
            || Ok(random_16()),
            render_fn,
        )
    };
    let (claimed_item, claimed_prefix) = match claim_res {
        Ok(PreTurn1FirstPromptClaim::Claimed {
            item,
            claimed_first_prompt_prefix,
        }) => (*item, claimed_first_prompt_prefix.is_some()),
        Ok(PreTurn1FirstPromptClaim::Replay { request_id, .. }) => {
            drop(target_guard);
            let replay_ask_id = request_id.unwrap_or_default();
            let err = PatmatError::new(
                ErrorCode::OperationUnknown,
                format!("first prompt {replay_ask_id} was already claimed; not dispatching again."),
            )
            .with_stage("first_prompt")
            .with_host(host_kind.as_str())
            .with_target(&target_address)
            .with_request_id(&replay_ask_id)
            .with_operation_id(start_op_id)
            .with_delivery(DeliveryCertainty::Unknown)
            .with_retry_safe(false)
            .normalized();
            let linked_ask = (!replay_ask_id.is_empty()).then_some(replay_ask_id.as_str());
            result.stage = StartAgentStage::FirstPromptUnknown;
            result.failure_stage = Some("first_prompt".to_string());
            result.initial_ask_id = linked_ask.map(str::to_string);
            result.initial_delivery = Some(DeliveryCertainty::Unknown.as_str().to_string());
            result.initial_prompt_error = Some(err);
            persist_start_agent_outcome(state, start_op_id, "unknown", linked_ask, result);
            return;
        }
        Err(err) => {
            drop(target_guard);
            let stage = if err.code == ErrorCode::CredentialRevoked {
                "auth"
            } else {
                "first_prompt"
            };
            let err = err
                .with_stage(stage)
                .with_host(host_kind.as_str())
                .with_target(&target_address)
                .with_operation_id(start_op_id)
                .with_delivery(DeliveryCertainty::Failed)
                .normalized();
            result.stage = StartAgentStage::FirstPromptFailed;
            result.failure_stage = Some("first_prompt".to_string());
            result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
            result.initial_prompt_error = Some(err);
            result.message = format_start_agent_message(
                result,
                Some("Failed to admit/claim pre-turn-1 first prompt; instance is preserved."),
            );
            persist_start_agent_outcome(state, start_op_id, "completed", None, result);
            return;
        }
    };
    let ask_id = claimed_item.message_id.clone();

    if let Some(ref gid) = caller.cli_grant_id {
        state.management.bind_ask_wait_to_grant(gid, &ask_id);
    }
    state.waiters.notify_ask(start_op_id);

    // Deterministic test-only crash hook right AFTER SQLite atomic claim and BEFORE host send so
    // crash-recovery tests can prove Branch B `sending` -> `delivery_unknown` + target paused.
    #[cfg(feature = "test-support")]
    if state.paths.test_mode {
        let crash_flag = state.paths.state_dir.join("test_crash_after_claim.flag");
        if crash_flag.exists() {
            let _ = std::fs::remove_file(&crash_flag);
            let _ = std::fs::write(
                state
                    .paths
                    .state_dir
                    .join("test_crashed_after_claim.marker"),
                &ask_id,
            );
            std::process::exit(99);
        }
    }

    let seq_before = fresh_agent
        .raw
        .get("state_change_seq")
        .and_then(Value::as_i64);
    let turn_before = fresh_agent.raw.get("turn").and_then(Value::as_i64);
    let verified = VerifiedInstance {
        instance_id: instance_id.to_string(),
        session: target_session.clone(),
        pane_id: target_pane.clone(),
        kind: canonical_kind.to_string(),
        incarnation: fresh_agent
            .incarnation
            .clone()
            .unwrap_or_else(|| active_incarnation.clone()),
    };
    let envelope = Envelope {
        marker: claimed_item.input_marker.clone(),
        text: claimed_item.rendered_envelope.clone(),
        seq_before: seq_before.or(turn_before),
        target_label: target_name.clone(),
    };

    {
        let (sid, path, offset) = auto_result::capture_transcript_baseline_for_instance(
            state,
            Some(&verified.instance_id),
            canonical_kind,
            Some(&verified.incarnation),
            Some(&fresh_agent.raw),
        );
        let bind_now = now_utc_ms();
        let mut store = state.store();
        let _ = store.record_pre_send_baseline(
            &[ask_id.as_str()],
            seq_before,
            turn_before,
            sid.as_deref(),
            path.as_deref(),
            offset,
            bind_now,
        );
        let _ = store.update_task_transcript_binding(
            &ask_id,
            sid.as_deref(),
            Some(&envelope.marker),
            path.as_deref(),
            offset,
            bind_now,
        );
    }

    // Single host/ACP delivery attempt (ZERO auto-retry; drop `target_guard` before ACP so
    // nested MCP calls from `dsh` never deadlock!).
    let mut target_guard_opt = Some(target_guard);
    if dsh::is_dsh_target(state, &verified) {
        drop(target_guard_opt.take());
    }
    let (deliv_state, exec_state, host_code, evidence_json, mut stage_err) =
        match dsh::deliver_or_host(state, adapter, &verified, &envelope) {
            Ok(ev) => {
                let class = ev.classification;
                let ev_json =
                    serde_json::to_string(&class.evidence).unwrap_or_else(|_| "{}".into());
                let err_opt = if class.delivery == DeliveryState::Delivered {
                    None
                } else {
                    let mut err = class
                        .into_error(host_kind.as_str(), &target_address, &ask_id, start_op_id)
                        .unwrap_or_else(|| {
                            PatmatError::new(
                                if class.delivery == DeliveryState::Failed {
                                    ErrorCode::DeliveryFailed
                                } else {
                                    ErrorCode::DeliveryUnknown
                                },
                                class.message.clone(),
                            )
                            .with_stage("first_prompt")
                            .with_host(host_kind.as_str())
                            .with_target(&target_address)
                            .with_request_id(&ask_id)
                            .with_operation_id(start_op_id)
                            .with_delivery(class.delivery)
                        });
                    err = err
                        .with_stage("first_prompt")
                        .with_retry_safe(class.delivery == DeliveryState::Failed)
                        .normalized();
                    Some(err)
                };
                (
                    class.delivery,
                    class.execution,
                    class.host_code,
                    ev_json,
                    err_opt,
                )
            }
            Err(err) => {
                let d = classify_deliver_err_certainty(&err);
                let err = err
                    .with_stage("first_prompt")
                    .with_host(host_kind.as_str())
                    .with_target(&target_address)
                    .with_request_id(&ask_id)
                    .with_operation_id(start_op_id)
                    .with_delivery(d)
                    .with_retry_safe(d == DeliveryState::Failed)
                    .normalized();
                let ev_json = serde_json::json!({
                    "host": host_kind.as_str(),
                    "receipt": false,
                    "error_code": err.code.as_str(),
                    "delivery": d.as_str(),
                })
                .to_string();
                (
                    d,
                    ExecutionState::Unknown,
                    Some(err.code.as_str().to_string()),
                    ev_json,
                    Some(err),
                )
            }
        };

    let finish_now = now_utc_ms();
    let failed_term_state = if deliv_state == DeliveryState::Failed {
        let is_gone = stage_err.as_ref().is_some_and(|e| {
            matches!(
                e.code,
                ErrorCode::TargetGone | ErrorCode::TargetNotFound | ErrorCode::StaleInstance
            )
        });
        if is_gone {
            QueueItemState::EndedTargetGone
        } else {
            QueueItemState::Failed
        }
    } else {
        QueueItemState::Failed
    };
    let (queue_state_str, paused_reason_opt) = match deliv_state {
        DeliveryState::Delivered => (QueueItemState::Delivered.as_str(), None),
        DeliveryState::Failed => (failed_term_state.as_str(), None),
        _ => {
            if let Some(err) = stage_err.take() {
                stage_err = Some(
                    err.with_delivery(DeliveryCertainty::Unknown)
                        .with_retry_safe(false)
                        .with_next_step(format!(
                            "Do NOT resend automatically. Main Agent {target_address} (id={instance_id}) is preserved and its queue is paused; query `get_result` for {ask_id} or resolve with `resolve_delivery`."
                        ))
                        .normalized(),
                );
            }
            (
                QueueItemState::DeliveryUnknown.as_str(),
                Some("delivery_unknown".to_string()),
            )
        }
    };
    let ask_record = RequestRecord {
        id: ask_id.clone(),
        operation_id: ask_op_id.clone(),
        from: AskFromInfo {
            from_type: "management".to_string(),
            id: caller.principal_id.clone(),
            connection_id: Some(caller.connection_id.clone()),
            conversation_id: Some(caller.conversation_id.clone()),
            address: caller.address.clone(),
            pane_id: None,
            session_id: None,
        },
        to: AskToInfo {
            instance_id: instance_id.to_string(),
            host: host_kind,
            session_id: session_id.to_string(),
            pane_id: target_pane.clone(),
            address: target_address.clone(),
        },
        subject: stored_subject.to_string(),
        subject_source,
        created_at: admit_now,
        delivery: deliv_state.as_str().to_string(),
        execution: exec_state.as_str().to_string(),
        answer: AnswerState::Pending.as_str().to_string(),
        acceptance: AcceptanceState::Unverified.as_str().to_string(),
        reply: None,
        notification: None,
        timed_out: false,
        turn: None,
        turn_state: None,
        terminal_outcome: None,
        result_status: None,
        queue_state: Some(queue_state_str.to_string()),
        defer_reason: None,
        last_attempt_at: Some(admit_now),
        target_paused_reason: paused_reason_opt,
        task_kind: Some(TaskKind::ManagementSend.as_str().to_string()),
        result_mode: Some(ResultMode::AutoResult.as_str().to_string()),
        result_source: Some(ResultSource::None.as_str().to_string()),
        result_availability: Some(ResultAvailability::Pending.as_str().to_string()),
        auto_result: None,
        discrepancy: None,
        parent_instance_id: None,
        elapsed_ms: Some(finish_now.saturating_sub(admit_now).max(0)),
        completed_at: None,
        notification_suppressed: None,
        cancel_reason: None,
        replaced_by: None,
        delivery_resolution: None,
        batch: None,
        retry_of_id: None,
    };
    let ask_outcome_json = match stage_err.as_ref() {
        Some(err) => Some(err.to_persisted_json().to_string()),
        None => serde_json::to_string(&ask_record).ok(),
    };
    let err_msg = stage_err
        .as_ref()
        .map(|e| e.message.as_str())
        .unwrap_or("pre-turn-1 first prompt delivery failed");

    // Transaction C: commit `delivery_queue`, `deliveries`, `asks`, `operations`,
    // `first_prompt_prefix`, `delivery_resolutions`, and `target_queue_states` pause atomically!
    let tx_c_res = {
        let mut store = state.store();
        match deliv_state {
            DeliveryState::Delivered => {
                let res = store.finish_queue_item_delivered(
                    &claimed_item,
                    exec_state,
                    host_code.as_deref(),
                    &evidence_json,
                    ask_outcome_json.as_deref(),
                    claimed_prefix,
                    finish_now,
                );
                if res.is_ok() && claimed_prefix && has_preset_first_prompt {
                    result.after_start = Some(AfterStartSummary {
                        mode: AfterStartMode::FirstPromptPrefix,
                        state: AfterStartState::Confirmed.as_str().to_string(),
                        error_code: None,
                    });
                }
                res
            }
            DeliveryState::Failed => store.finish_queue_item_failed(
                &claimed_item,
                failed_term_state,
                exec_state,
                host_code.as_deref(),
                err_msg,
                &evidence_json,
                ask_outcome_json.as_deref(),
                claimed_prefix,
                finish_now,
            ),
            _ => {
                let res = store.finish_queue_item_unknown_and_pause_target(
                    &claimed_item,
                    exec_state,
                    host_code.as_deref(),
                    err_msg,
                    &evidence_json,
                    ask_outcome_json.as_deref(),
                    claimed_prefix,
                    finish_now,
                );
                if res.is_ok() && claimed_prefix && has_preset_first_prompt {
                    let reason = host_code.as_deref().or(Some("delivery_unknown"));
                    result.after_start = Some(AfterStartSummary {
                        mode: AfterStartMode::FirstPromptPrefix,
                        state: AfterStartState::Unknown.as_str().to_string(),
                        error_code: reason.map(str::to_string),
                    });
                }
                res
            }
        }
    };
    if let Err(se) = tx_c_res {
        result.warnings.push(format!(
            "Failed to persist pre-turn-1 delivery outcome for {ask_id}: {}.",
            se.message
        ));
    }
    state.waiters.notify_ask(&ask_id);

    drop(target_guard_opt.take());
    if deliv_state != DeliveryState::Failed {
        if let Ok(Some(upgraded)) =
            adapter.await_herdr_codex_first_session(&target_host_addr, &active_incarnation.value)
        {
            if let Some(ref new_inc) = upgraded.incarnation {
                let sess_lock = state.session_reconcile_lock(target_session);
                let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
                let mut store = state.store();
                let _ = store.reconcile_instance(
                    session_id,
                    &target_pane,
                    canonical_kind,
                    new_inc,
                    upgraded.name.as_deref().or(Some(&target_name)),
                    now_utc_ms(),
                    random_16,
                );
                if let Some(codex_sid) = auto_result::extract_transcript_session_id_from_target(
                    canonical_kind,
                    Some(new_inc),
                    Some(&upgraded.raw),
                ) {
                    let _ = store.update_task_transcript_binding(
                        &ask_id,
                        Some(&codex_sid),
                        None,
                        None,
                        None,
                        now_utc_ms(),
                    );
                }
                result.identity_stage = Some(StartupIdentityStage::IdentityVerifiedInputSafe);
                result.readiness = SpawnReadiness::Ready;
            }
        }
    }

    result.initial_ask_id = Some(ask_id.clone());
    result.initial_delivery = Some(deliv_state.as_str().to_string());
    result.initial_queue_state = Some(queue_state_str.to_string());
    result.initial_ask = Some(ask_record);
    let final_op_state = match deliv_state {
        DeliveryState::Delivered => {
            result.stage = StartAgentStage::FirstPromptDelivered;
            result.failure_stage = None;
            result.message = format_start_agent_message(
                result,
                Some(&format!("First prompt delivered (id={ask_id}).")),
            );
            "completed"
        }
        DeliveryState::Failed => {
            result.stage = StartAgentStage::FirstPromptFailed;
            result.failure_stage = Some("first_prompt".to_string());
            result.initial_prompt_error = stage_err;
            result.message = format_start_agent_message(
                result,
                Some(&format!(
                    "First prompt failed (id={ask_id}); original Main Agent {target_address} is preserved."
                )),
            );
            "completed"
        }
        _ => {
            result.stage = StartAgentStage::FirstPromptUnknown;
            result.failure_stage = Some("first_prompt".to_string());
            result.initial_prompt_error = stage_err;
            result.message = format_start_agent_message(
                result,
                Some(&format!(
                    "First prompt delivery is unknown (id={ask_id}); queue paused with zero auto-retry, original Main Agent {target_address} is preserved."
                )),
            );
            "unknown"
        }
    };
    persist_start_agent_outcome(state, start_op_id, final_op_state, Some(&ask_id), result);
}

fn replay_start_agent_operation(
    op_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
    host_kind: HostKind,
) -> Result<Value, RpcError> {
    match op_state {
        "completed" => {
            if let Some(raw) = outcome_json {
                if let Ok(val) = serde_json::from_str::<Value>(raw) {
                    return Ok(val);
                }
            }
            Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!("start_agent operation {op_id} completed without a stored outcome."),
                )
                .with_stage("admission")
                .with_host(host_kind.as_str())
                .with_operation_id(op_id)
                .with_retry_safe(false),
            ))
        }
        "failed" => {
            if let Some(raw) = outcome_json {
                if let Ok(err) = serde_json::from_str::<PatmatError>(raw) {
                    return Err(RpcError::application(&err));
                }
            }
            Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DeliveryFailed,
                    format!("start_agent operation {op_id} previously failed."),
                )
                .with_stage("admission")
                .with_host(host_kind.as_str())
                .with_operation_id(op_id),
            ))
        }
        "unknown" => {
            // If Stage 2 succeeded and Stage 3 went unknown, replay returns the persisted
            // `StartAgentResult` with `stage = first_prompt_unknown` without ever re-dispatching!
            if let Some(raw) = outcome_json {
                if let Ok(res) = serde_json::from_str::<StartAgentResult>(raw) {
                    return serde_json::to_value(res)
                        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
                }
            }
            Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!(
                        "start_agent operation {op_id} ended in an unknown state; inspect `list_agents` before taking any new action."
                    ),
                )
                .with_stage("admission")
                .with_host(host_kind.as_str())
                .with_operation_id(op_id)
                .with_retry_safe(false),
            ))
        }
        _ => Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::OperationUnknown,
                format!("start_agent operation {op_id} is still in progress (state={op_state})."),
            )
            .with_stage("admission")
            .with_host(host_kind.as_str())
            .with_operation_id(op_id)
            .with_retry_safe(false),
        )),
    }
}

/// Extract the expected full name from a qualified `name@pane` selector so stale qualified
/// selectors fail closed with `StaleInstance` if the live agent was already renamed.
fn expected_qualified_name(query: &ManagementTargetQuery) -> Option<String> {
    let ordinary = match query {
        ManagementTargetQuery::Herdr { ordinary, .. }
        | ManagementTargetQuery::Hc { ordinary }
        | ManagementTargetQuery::Unqualified(ordinary) => ordinary.as_str(),
        ManagementTargetQuery::Instance(_) => return None,
    };
    match parse_target(ordinary).ok()? {
        TargetQuery::Qualified { full_name, .. } => Some(full_name.to_string()),
        TargetQuery::Unqualified(_) => None,
    }
}

/// Handle Main-Agent-only safe rename (`rename_agent`, Phase 3 Issue #36).
///
/// Enforces:
/// - ONLY Main Agents may be renamed (sub-agents rejected with `NotAuthorized`).
/// - Rejects same-name impostors (`OperationConflict` on live collision, `StaleInstance` on
///   stale `name@pane` or replaced/ended instances).
/// - Preserves `instance_id`, `spawn_relations` (active sub-agents), pending `delivery_queue`
///   items, open `asks`, receive addresses, and reply paths.
/// - NEVER modifies `long_term_cards` (`long_term_card_modified: false`; explicit `card --remember`
///   is still required).
pub fn handle_rename_agent(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
    ipc_conn_id: u64,
    peer: PeerCreds,
    transport: TransportChannel,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: RenameAgentParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid rename_agent parameters: {e}"),
        )
    })?;
    let op_id = parsed.operation_id.clone();
    if !is_id(IdKind::Operation, &op_id) {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "invalid operation_id")
                .with_stage("admission"),
        ));
    }
    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    // 1. Validate target selector, new `full_name` syntax, and optional short `name` upfront.
    let target_query =
        parse_management_target(&parsed.args.to).map_err(|e| RpcError::application(&e))?;
    let new_full_name = parsed.args.full_name.trim().to_string();
    validate_full_name(&new_full_name).map_err(|e| RpcError::application(&e))?;
    let explicit_short = match parsed.args.name.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => {
            let clean = sanitize_one_line(raw).map_err(|e| RpcError::application(&e))?;
            if clean.is_empty() {
                None
            } else {
                check_display_name_width(&clean).map_err(|e| RpcError::application(&e))?;
                Some(clean)
            }
        }
        None => None,
    };

    let expected_summary =
        rename_agent_auth_summary(&parsed.args).map_err(|e| RpcError::application(&e))?;
    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let caller = authorize_management_operation(
        state,
        client_kind,
        ipc_conn_id,
        peer,
        transport,
        &parsed.auth,
        ManagementAuthRequest {
            operation: ManagementOperation::RenameAgent,
            canonical_args: &canonical_args,
            expected_target_summary: Some(&expected_summary),
            wait_ask_id: None,
            targets_subagent: false,
        },
    )
    .map_err(|e| RpcError::application(&e))?;

    // 2. Early `operation_id` replay/conflict check BEFORE discovery/host mutation.
    {
        let store = state.store();
        if let Some(OperationReservation::Replay {
            state: op_state,
            outcome_json,
            ..
        }) = store
            .check_operation_replay(
                &op_id,
                &caller.principal_id,
                "rename_agent",
                &canonical_args,
            )
            .map_err(|e| RpcError::application(&e))?
        {
            return replay_rename_agent_operation(&op_id, &op_state, outcome_json.as_deref());
        }
    }

    // 3. Cross-session discovery & target resolution (including stale-instance classification).
    let now = daemon_now_ms(&state.paths);
    let snapshot = discover_all_workspace_agents(state, now);
    let discovery_complete = snapshot.unavailable_sessions.is_empty();
    let candidates: Vec<_> = snapshot
        .agents
        .iter()
        .map(|a| a.candidate.clone())
        .collect();
    let matched_cand = match resolve_management_target(
        &parsed.args.to,
        &candidates,
        discovery_complete,
    ) {
        Ok(c) => c,
        Err(err) => {
            if let Some(classified) = classify_missing_management_target(
                &target_query,
                &parsed.args.to,
                &snapshot.sessions,
            ) {
                return Err(RpcError::application(&classified));
            }
            // If caller targeted `instance:<id>` and SQLite already recorded that instance as
            // ended (even outside recent exited cap), return `StaleInstance`!
            if let ManagementTargetQuery::Instance(ref inst_id) = target_query {
                let store = state.store();
                if let Ok(Some(rec)) = store.get_instance(inst_id) {
                    if rec.ended_at.is_some() {
                        return Err(RpcError::application(
                            &PatmatError::new(
                                ErrorCode::StaleInstance,
                                format!("target instance {inst_id} has already exited; cannot rename a stale instance."),
                            )
                            .with_stage("identity")
                            .with_target(&parsed.args.to),
                        ));
                    }
                }
            }
            return Err(RpcError::application(&err));
        }
    };

    let target_disc = snapshot
        .agents
        .iter()
        .find(|a| {
            a.session_id == matched_cand.session_id
                && a.host_agent.pane_id == matched_cand.ordinary.pane_id
        })
        .ok_or_else(|| {
            RpcError::application(
                &PatmatError::new(
                    ErrorCode::TargetNotFound,
                    format!("resolved target {} is no longer present", parsed.args.to),
                )
                .with_stage("discovery")
                .with_target(&parsed.args.to),
            )
        })?;
    let host_kind = target_disc.session.host;
    let adapter = state.adapter(host_kind);

    // Host-specific name validation (e.g. `t1` forbidden on `hc`).
    validate_full_name_for_host(&new_full_name, host_kind)
        .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;

    if target_disc.host_agent.kind == "dsh"
        && !state
            .dsh
            .has_binding_for(&target_disc.session, &target_disc.host_agent.pane_id)
    {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::ClientUnsupported,
                "Renaming unmanaged `dsh` panes without an active ACP binding is not supported.",
            )
            .with_stage("validation")
            .with_host(host_kind.as_str())
            .with_target(&parsed.args.to),
        ));
    }

    let Some(target_inst) = target_disc.instance_rec.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "target {} does not have a verified durable instance identity; rename_agent refused.",
                    parsed.args.to
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&parsed.args.to),
        ));
    };
    if target_inst.ended_at.is_some() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "target instance {} is no longer live; rename_agent refused.",
                    target_inst.instance_id
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&parsed.args.to),
        ));
    }

    // 4. Reject sub-agent rename BEFORE reserving or touching host (and re-verified inside SQLite
    //    commit tx for full TOCTOU safety).
    {
        let store = state.store();
        if store
            .is_sub_agent_instance(
                &target_inst.instance_id,
                &target_disc.session_id,
                &target_disc.host_agent.pane_id,
            )
            .map_err(|e| RpcError::application(&e))?
        {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::NotAuthorized,
                    format!(
                        "rename_agent is only permitted for Main Agents; {} ({}) is a sub-agent.",
                        target_disc.entry.address, target_inst.instance_id
                    ),
                )
                .with_stage("auth")
                .with_host(host_kind.as_str())
                .with_target(&target_disc.entry.address)
                .with_next_step("Sub-agent identities are managed by their parent Main Agent."),
            ));
        }
    }

    // 5. Reserve `operations` row (`state='pending'`).
    {
        let mut store = state.store();
        match store
            .reserve_operation(
                &op_id,
                &caller.principal_id,
                "rename_agent",
                &canonical_args,
                now,
            )
            .map_err(|e| RpcError::application(&e))?
        {
            OperationReservation::Admitted => {}
            OperationReservation::Replay {
                state: op_state,
                outcome_json,
                ..
            } => {
                return replay_rename_agent_operation(&op_id, &op_state, outcome_json.as_deref());
            }
        }
    }

    let fail_op = |err: PatmatError| -> RpcError {
        let err = err
            .with_host(host_kind.as_str())
            .with_operation_id(&op_id)
            .normalized();
        let mut store = state.store();
        let _ = store.finish_operation(
            &op_id,
            "failed",
            None,
            Some(&err.to_persisted_json().to_string()),
            now_utc_ms(),
        );
        RpcError::application(&err)
    };

    // 6. Strict deadlock-free lock hierarchy (FIX-07.2 / SPEC-4):
    //    Level 0: `client_mutation_lock(client_id)` (desktop callers only; serializes with pair/upgrade/revoke)
    //    Level 1: `instance_locks.lock_for(instance_id)`
    //    Level 2: `session_reconcile_lock(session)`
    //    Level 3: `state.store()` (brief checks/commits ONLY; NEVER held across host calls!)
    let client_lock = caller
        .desktop_client_id()
        .map(|cid| state.management.client_lock_for(cid));
    let _client_guard = client_lock
        .as_ref()
        .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()));
    let inst_lock = state.instance_locks.lock_for(&target_inst.instance_id);
    let _inst_guard = inst_lock.lock().unwrap_or_else(|e| e.into_inner());
    let sess_lock = state.session_reconcile_lock(&target_disc.session);
    let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());

    // Linearized desktop authorization re-check under client + instance + session locks
    // strictly BEFORE any host I/O (`inspect`, `roster`, `update_card`) so revocation racing
    // ahead of rename causes ZERO host mutations.
    caller
        .verify_desktop_still_active(state, "rename_agent")
        .map_err(fail_op)?;

    #[cfg(feature = "test-support")]
    if state.paths.test_mode {
        let pause_flag = state
            .paths
            .state_dir
            .join("test_pause_rename_in_client_lock.flag");
        if pause_flag.exists() {
            let _ = std::fs::remove_file(&pause_flag);
            let _ = std::fs::write(
                state
                    .paths
                    .state_dir
                    .join("test_paused_rename_in_client_lock.marker"),
                &target_inst.instance_id,
            );
            let release_flag = state
                .paths
                .state_dir
                .join("test_pause_rename_in_client_lock.release");
            let wait_deadline = Instant::now() + Duration::from_secs(5);
            while !release_flag.exists() && Instant::now() < wait_deadline && !state.is_stopping() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    let target_host_addr = HostAddress {
        session: target_disc.session.clone(),
        pane_id: target_inst.pane_id.clone(),
    };
    let live_now = daemon_now_ms(&state.paths);
    let fresh_live = match match dsh::inspect_if_dsh(state, &target_host_addr) {
        Some(res) => res,
        None => adapter.inspect(&target_host_addr, live_now),
    } {
        Ok(live) => live,
        Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "target instance {} ({}) exited before rename_agent could complete.",
                        target_inst.instance_id, target_inst.pane_id
                    ),
                )
                .with_stage("identity")
                .with_target(&parsed.args.to),
            ));
        }
        Err(e) => return Err(fail_op(e)),
    };

    let same_inc = fresh_live.incarnation.as_ref().is_some_and(|inc| {
        inc.kind == target_inst.incarnation_kind && inc.value == target_inst.incarnation_value
    });
    if !fresh_live.listed
        || !fresh_live.identity_verified
        || fresh_live.kind != target_inst.kind
        || !same_inc
    {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "target instance {} ({}) was replaced or lost verified identity before rename_agent.",
                    target_inst.instance_id, target_inst.pane_id
                ),
            )
            .with_stage("identity")
            .with_target(&parsed.args.to),
        ));
    }

    // Reject stale qualified `oldname@pane` selectors if live name already differs!
    if let Some(expected_qname) = expected_qualified_name(&target_query) {
        if fresh_live.name.as_deref() != Some(expected_qname.as_str()) {
            return Err(fail_op(
                PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "target selector '{}' no longer matches live agent name {:?} on pane {}.",
                        parsed.args.to, fresh_live.name, fresh_live.pane_id
                    ),
                )
                .with_stage("identity")
                .with_target(&parsed.args.to),
            ));
        }
    }

    // Reject same-name impostor / collision against any OTHER live agent (host + `dsh`) in the same session!
    let live_roster = dsh::augment_roster(
        state,
        &target_disc.session,
        adapter
            .roster(&target_disc.session, live_now)
            .map_err(fail_op)?,
    );
    if live_roster.iter().any(|a| {
        a.listed
            && a.pane_id != fresh_live.pane_id
            && a.name.as_deref() == Some(new_full_name.as_str())
    }) {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "another live agent is already named '{new_full_name}' in {}/{}",
                    host_kind.as_str(),
                    target_disc.session.session_name
                ),
            )
            .with_stage("card")
            .with_target(&parsed.args.to),
        ));
    }

    let previous_name = fresh_live.name.clone();
    let previous_address = format_management_address(
        host_kind,
        &target_disc.session.session_name,
        previous_name.as_deref(),
        &fresh_live.pane_id,
    );
    let new_short = explicit_short
        .unwrap_or_else(|| truncate_to_display_cols(&new_full_name, MAX_DISPLAY_COLS));
    let existing_codex_sid = fresh_live
        .raw
        .get("tokens")
        .and_then(|t| t.get("sid"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            if target_inst.incarnation_kind == "codex_thread_id" {
                Some(target_inst.incarnation_value.clone())
            } else {
                None
            }
        });

    let verified_target = VerifiedInstance {
        instance_id: target_inst.instance_id.clone(),
        session: target_disc.session.clone(),
        pane_id: fresh_live.pane_id.clone(),
        kind: fresh_live.kind.clone(),
        incarnation: fresh_live
            .incarnation
            .clone()
            .unwrap_or_else(|| Incarnation {
                kind: target_inst.incarnation_kind.clone(),
                value: target_inst.incarnation_value.clone(),
                source: format!("{}:verified", host_kind.as_str()),
            }),
    };
    // Strictly pass `role: None` and `doing: None` so existing `role`/`doing` metadata stays
    // intact while ONLY `full_name` and `short` update on the host!
    let patch = CardPatch {
        full_name: Some(new_full_name.clone()),
        current_name: previous_name.clone(),
        auto_name_candidates: Vec::new(),
        codex_thread_id: existing_codex_sid,
        short: Some(Some(new_short.clone())),
        role: None,
        doing: None,
        now_ms: live_now,
    };

    // Final linearized desktop authorization check right before mutating host card (handles
    // mid-flight IPC disconnect during `inspect`/`roster` without holding SQLite lock across I/O).
    caller
        .verify_desktop_still_active(state, "rename_agent")
        .map_err(fail_op)?;

    let updated_live = match dsh::update_card_if_dsh(state, &verified_target, &patch) {
        Some(res) => res,
        None => adapter.update_card(&verified_target, &patch),
    }
    .map_err(fail_op)?;

    let post_same_inc = updated_live.incarnation.as_ref().is_some_and(|inc| {
        inc.kind == target_inst.incarnation_kind && inc.value == target_inst.incarnation_value
    });
    if !post_same_inc || updated_live.name.as_deref() != Some(new_full_name.as_str()) {
        return Err(fail_op(
            PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "host card update did not verify renamed Main Agent '{new_full_name}' on pane {} with original incarnation.",
                    fresh_live.pane_id
                ),
            )
            .with_stage("card")
            .with_target(&parsed.args.to),
        ));
    }

    let new_address = format_management_address(
        host_kind,
        &target_disc.session.session_name,
        Some(&new_full_name),
        &fresh_live.pane_id,
    );
    let updated_role = updated_live
        .raw
        .get("tokens")
        .and_then(|t| t.get("role"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let updated_doing = updated_live
        .raw
        .get("tokens")
        .and_then(|t| t.get("doing"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let commit_now = daemon_now_ms(&state.paths);
    let desktop_check = caller.desktop_admission_check();
    let result_base = RenameAgentResult {
        operation_id: op_id.clone(),
        instance_id: target_inst.instance_id.clone(),
        host: host_kind,
        session_id: target_disc.session_id.clone(),
        session_name: target_disc.session.session_name.clone(),
        pane_id: fresh_live.pane_id.clone(),
        kind: fresh_live.kind.clone(),
        previous_name: previous_name.clone(),
        previous_address: previous_address.clone(),
        full_name: new_full_name.clone(),
        short: new_short.clone(),
        address: new_address.clone(),
        role: updated_role,
        doing: updated_doing,
        preserved_child_count: 0,
        preserved_pending_queue_count: 0,
        preserved_open_ask_count: 0,
        long_term_card_modified: false,
        message: String::new(),
        warnings: Vec::new(),
    };

    // 7. Level 3 commit: atomically update `instances.current_name`, refresh pending queue display
    //    metadata, preserve ALL IDs/sub-agents/queue items/asks, NEVER mutate `long_term_cards`,
    //    and complete `operations`.
    #[cfg(feature = "test-support")]
    let inject_commit_fault = if state.paths.test_mode {
        let fault_flag = state.paths.state_dir.join("test_rename_commit_fault.flag");
        if fault_flag.exists() {
            let _ = std::fs::remove_file(&fault_flag);
            true
        } else {
            false
        }
    } else {
        false
    };

    let commit_res = {
        let mut store = state.store();
        let build_outcome = |c: patmat_store::RenamePreservedCounts| {
            let mut out = result_base.clone();
            out.preserved_child_count = c.preserved_child_count;
            out.preserved_pending_queue_count = c.preserved_pending_queue_count;
            out.preserved_open_ask_count = c.preserved_open_ask_count;
            out.message = format_rename_agent_message(&out);
            serde_json::to_string(&out).unwrap_or_else(|_| "{}".into())
        };
        #[cfg(feature = "test-support")]
        let res = if inject_commit_fault {
            store.complete_manage_rename_agent_commit_fault(
                &op_id,
                &target_inst.instance_id,
                &target_disc.session_id,
                &fresh_live.pane_id,
                &fresh_live.kind,
                &target_inst.incarnation_kind,
                &target_inst.incarnation_value,
                &new_full_name,
                &new_address,
                desktop_check.as_ref(),
                commit_now,
                build_outcome,
            )
        } else {
            store.complete_manage_rename_agent(
                &op_id,
                &target_inst.instance_id,
                &target_disc.session_id,
                &fresh_live.pane_id,
                &fresh_live.kind,
                &target_inst.incarnation_kind,
                &target_inst.incarnation_value,
                &new_full_name,
                &new_address,
                desktop_check.as_ref(),
                commit_now,
                build_outcome,
            )
        };
        #[cfg(not(feature = "test-support"))]
        let res = store.complete_manage_rename_agent(
            &op_id,
            &target_inst.instance_id,
            &target_disc.session_id,
            &fresh_live.pane_id,
            &fresh_live.kind,
            &target_inst.incarnation_kind,
            &target_inst.incarnation_value,
            &new_full_name,
            &new_address,
            desktop_check.as_ref(),
            commit_now,
            build_outcome,
        );
        res
    };

    // FIX-07.2: Host card was ALREADY updated to `new_full_name`; if SQLite commit failed, NEVER
    // falsely report success and NEVER blindly rollback the host card to a possibly changed
    // instance — return an explicit partial-failure / reconcile error and mark op `'unknown'`.
    let counts = match commit_res {
        Ok(c) => c,
        Err(commit_err) => {
            let partial_err = PatmatError::new(
                commit_err.code,
                format!(
                    "Host card for {previous_address} ({}) was already updated to '{new_full_name}', but committing the rename in daemon state failed ({}); partial failure requires reconciliation (no automatic host rollback performed).",
                    target_inst.instance_id, commit_err.message
                ),
            )
            .with_stage("reconcile")
            .with_host(host_kind.as_str())
            .with_target(&new_address)
            .with_operation_id(&op_id)
            .with_retry_safe(false)
            .with_next_step(format!(
                "Run `list_agents` to reconcile host and daemon state for {new_address} (id={}) before taking any further action; do NOT assume the rename was rolled back.",
                target_inst.instance_id
            ))
            .normalized();
            {
                let mut store = state.store();
                let _ = store.finish_operation(
                    &op_id,
                    "unknown",
                    None,
                    Some(&partial_err.to_persisted_json().to_string()),
                    now_utc_ms(),
                );
            }
            return Err(RpcError::application(&partial_err));
        }
    };

    let mut final_res = result_base;
    final_res.preserved_child_count = counts.preserved_child_count;
    final_res.preserved_pending_queue_count = counts.preserved_pending_queue_count;
    final_res.preserved_open_ask_count = counts.preserved_open_ask_count;
    final_res.message = format_rename_agent_message(&final_res);

    // Silence unused Duration import warning when test_mode isn't branched here.
    let _ = Duration::ZERO;

    serde_json::to_value(final_res)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn format_rename_agent_message(res: &RenameAgentResult) -> String {
    format!(
        "Renamed Main Agent {} -> {} (id={}, preserved children={}, queued={}, open_asks={}; long-term card unchanged, run `patmat card --remember` to persist across restarts).",
        res.previous_address,
        res.address,
        res.instance_id,
        res.preserved_child_count,
        res.preserved_pending_queue_count,
        res.preserved_open_ask_count
    )
}

fn replay_rename_agent_operation(
    op_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
) -> Result<Value, RpcError> {
    match op_state {
        "completed" => {
            if let Some(raw) = outcome_json {
                if let Ok(val) = serde_json::from_str::<Value>(raw) {
                    return Ok(val);
                }
            }
            Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!("rename_agent operation {op_id} completed without a stored outcome."),
                )
                .with_stage("admission")
                .with_operation_id(op_id)
                .with_retry_safe(false),
            ))
        }
        "failed" => {
            if let Some(raw) = outcome_json {
                if let Ok(err) = serde_json::from_str::<PatmatError>(raw) {
                    return Err(RpcError::application(&err));
                }
            }
            Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::DeliveryFailed,
                    format!("rename_agent operation {op_id} previously failed."),
                )
                .with_stage("admission")
                .with_operation_id(op_id),
            ))
        }
        "unknown" => {
            if let Some(raw) = outcome_json {
                if let Ok(err) = serde_json::from_str::<PatmatError>(raw) {
                    return Err(RpcError::application(&err));
                }
            }
            Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!("rename_agent operation {op_id} ended in an unknown partial-failure state; run `list_agents` to reconcile."),
                )
                .with_stage("reconcile")
                .with_operation_id(op_id)
                .with_retry_safe(false),
            ))
        }
        _ => Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::OperationUnknown,
                format!("rename_agent operation {op_id} is still in progress or unknown (state={op_state})."),
            )
            .with_stage("admission")
            .with_operation_id(op_id)
            .with_retry_safe(false),
        )),
    }
}
