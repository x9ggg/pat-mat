//! `spawn` IPC handler (Issue #10; rulings Q3, Q4, Q8, Q11, Q12, Q20, Q24, Q25).
//!
//! Creates a sub-agent strictly on behalf of the live verified caller (NEVER inheriting the
//! daemon starter's terminal identity), reserves `operation_id` before host mutation, binds
//! authoritative parent-child ownership (`spawn_relations`) atomically in SQLite, and preserves
//! `dsh` exclusion (Q25).

use std::path::{Path, PathBuf};

use patmat_core::config::{PatmatConfig, parse_config_toml};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, is_id};
use patmat_core::presets::resolve_spawn_with_preset;
use patmat_core::spawn::{
    build_spawn_cli_args, check_display_name_width, derive_spawn_base, is_hc_reserved_name,
    is_valid_full_name, normalize_spawn_kind, sanitize_one_line, tilde_path,
};
use patmat_host::herdr::herdr_codex_spawn_terminal_incarnation;
use patmat_host::{HostSpawnReadiness, SpawnSpec, VerifiedInstance};
use patmat_proto::{OrdinaryParams, RpcError, SpawnArgs, SpawnReadiness, SpawnResult, rpc_code};
use patmat_store::OperationReservation;
use serde_json::{Value, json};

use crate::daemon::handlers::ask::project_codex_caller_identity_with_rule;
use crate::daemon::handlers::card::evaluate_collab_card_policy;
use crate::daemon::state::DaemonState;
use crate::paths::read_config_file;
use crate::selftest::check_agy_spawn_preflight;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

pub fn handle_spawn(
    state: &DaemonState,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<SpawnArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid spawn parameters: {e}"),
        )
    })?;

    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let Some(host_kind) = parsed.caller.host else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotInHost,
                "Not inside herdr or the Herdr app (neither HERDR_ENV=1 nor HC_TERMINAL_ID is set). Start this agent inside one of them, then try again.",
            )
            .with_stage("identity"),
        ));
    };

    let operation_id = parsed
        .operation_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "spawn requires a client-generated operation_id",
                )
                .with_stage("admission"),
            )
        })?
        .to_string();
    if !is_id(IdKind::Operation, &operation_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {operation_id}"),
            )
            .with_stage("admission"),
        ));
    }

    // 1. Validate preset/kind, names, display width, and single-line fields BEFORE any host call.
    let explicit_kind = parsed.args.kind.trim();
    let explicit_kind_opt = if explicit_kind.is_empty() {
        None
    } else {
        Some(explicit_kind)
    };
    let preset_name_opt = parsed
        .args
        .preset
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (
        resolved_preset,
        canonical_kind,
        short,
        role,
        requested_cwd,
        spawn_spec_args,
        effective_args,
        preset_warnings,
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
        let plan = resolve_spawn_with_preset(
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
            plan.warnings,
        )
    } else {
        let Some(raw_kind) = explicit_kind_opt else {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "spawn requires <kind> or --preset <name>",
                )
                .with_stage("validation")
                .with_host(host_kind.as_str())
                .with_next_step(
                    "Pass an agent kind (e.g. `patmat spawn codex`) or a sub-agent preset (`patmat spawn --preset review`).",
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

        let effective_args = build_spawn_cli_args(host_kind, canonical_kind, &parsed.args.args);
        (
            None,
            canonical_kind,
            short,
            role,
            parsed.args.cwd.clone(),
            parsed.args.args,
            effective_args,
            Vec::new(),
        )
    };

    let explicit_full_name = parsed
        .args
        .full_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref name) = explicit_full_name {
        if !is_valid_full_name(name) {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("The full name must match [a-z][a-z0-9_-]{{0,31}}: {name}"),
                )
                .with_stage("validation")
                .with_host(host_kind.as_str()),
            ));
        }
        if host_kind == HostKind::Hc && is_hc_reserved_name(name) {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("The full name {name} looks like a terminal address; pick another."),
                )
                .with_stage("validation")
                .with_host("hc"),
            ));
        }
    }

    // 2. Verify caller identity against live host evidence (NO SQLite lock held).
    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);
    let caller = adapter
        .identify_caller(&parsed.caller, peer.pid, now)
        .map_err(|e| RpcError::application(&e))?;

    let (Some(caller_pane), Some(mut caller_agent)) =
        (caller.pane_id.clone(), caller.agent.clone())
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "Cannot verify caller agent identity; spawn requires a live verified agent caller.",
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    let Some(caller_incarnation) = caller_agent
        .identity_verified
        .then(|| caller_agent.incarnation.clone())
        .flatten()
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "Caller agent at {caller_pane} lacks verified incarnation evidence (Q11); cannot establish authoritative parent ownership."
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&caller_pane),
        ));
    };

    // 3. Resolve working directory against invoking client/agent cwd (NEVER daemon's `/`, Q24).
    let agent_cwd = caller_agent
        .raw
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let client_cwd = parsed.caller.cwd.as_deref().filter(|s| !s.is_empty());
    let resolved_cwd = resolve_spawn_cwd(requested_cwd.as_deref(), client_cwd, agent_cwd)
        .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;

    // 3b. Enforce Phase 1 `agy` safety precheck BEFORE reserving or launching any host pane,
    //     ensuring presets and CLI flags can never bypass it (#23 AC2).
    if canonical_kind == "agy" {
        let agy_home = state.exec_env.home.as_deref().map(Path::new);
        if let Err(err) =
            check_agy_spawn_preflight(agy_home, Some(Path::new(&resolved_cwd)), &effective_args)
        {
            return Err(RpcError::application(&err.with_host(host_kind.as_str())));
        }
    }

    // 4. Reconcile workspace session & parent instance, then serialize per-parent mutations and
    //    reserve `operation_id` before any external host creation (rulings Q5, Q8, Q24).
    let (sess_rec, parent_rec) = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = state.store();
        let sess_rec = store
            .upsert_workspace_session(
                caller.session.host,
                &caller.session.session_name,
                &caller.session.endpoint,
                &caller.session.host_generation,
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
        let parent_rec = store
            .reconcile_instance(
                &sess_rec.session_id,
                &caller_pane,
                &caller_agent.kind,
                &caller_incarnation,
                caller_agent.name.as_deref(),
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
        (sess_rec, parent_rec)
    };

    let parent_lock = state.instance_locks.lock_for(&parent_rec.instance_id);
    let _parent_guard = parent_lock.lock().unwrap_or_else(|e| e.into_inner());

    let canonical_args = json!({
        "host": host_kind.as_str(),
        "session_id": sess_rec.session_id,
        "parent_instance_id": parent_rec.instance_id,
        "preset": resolved_preset,
        "kind": canonical_kind,
        "name": short,
        "full_name": explicit_full_name,
        "cwd": resolved_cwd,
        "role": role,
        "args": spawn_spec_args,
    });
    let canonical_bytes = serde_json::to_vec(&canonical_args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    // Check idempotent replay BEFORE projecting Codex metadata (F8) so replays never mutate
    // host cards again.
    {
        let store = state.store();
        if let Some(OperationReservation::Replay {
            state: op_state,
            outcome_json,
            ..
        }) = store
            .check_operation_replay(
                &operation_id,
                &parent_rec.instance_id,
                "spawn",
                &canonical_bytes,
            )
            .map_err(|e| RpcError::application(&e))?
        {
            return replay_spawn_outcome(
                &operation_id,
                &op_state,
                outcome_json.as_deref(),
                host_kind,
            );
        }
    }

    // 4b. Card completeness policy (#21 AC3) & verified Codex thread claim (`sid` + auto-name)
    //     on herdr before spawning (F8).
    let (cfg, card_warnings) =
        evaluate_collab_card_policy(&state.paths, &caller_agent.raw, "spawn", host_kind.as_str())
            .map_err(|e| RpcError::application(&e))?;
    let prev_name = caller_agent.name.clone();
    caller_agent = project_codex_caller_identity_with_rule(
        adapter,
        host_kind,
        &caller.session,
        &caller_pane,
        caller_agent,
        &caller_incarnation,
        &parsed.caller,
        now,
        cfg.naming.default_full_name,
    )
    .map_err(|e| RpcError::application(&e))?;
    if caller_agent.name != prev_name {
        let mut store = state.store();
        store
            .reconcile_instance(
                &sess_rec.session_id,
                &caller_pane,
                &caller_agent.kind,
                &caller_incarnation,
                caller_agent.name.as_deref(),
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
    }

    let reservation = {
        let mut store = state.store();
        store
            .reserve_operation(
                &operation_id,
                &parent_rec.instance_id,
                "spawn",
                &canonical_bytes,
                now,
            )
            .map_err(|e| RpcError::application(&e))?
    };

    if let OperationReservation::Replay {
        state: op_state,
        outcome_json,
        ..
    } = reservation
    {
        return replay_spawn_outcome(&operation_id, &op_state, outcome_json.as_deref(), host_kind);
    }

    // 5. Launch child on host (NO SQLite lock held during host subprocesses!).
    let parent_addr = caller_agent
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&caller_pane);
    let base_name = derive_spawn_base(explicit_full_name.as_deref(), parent_addr, canonical_kind);

    let parent_verified = VerifiedInstance {
        instance_id: parent_rec.instance_id.clone(),
        session: caller.session.clone(),
        pane_id: caller_pane.clone(),
        kind: caller_agent.kind.clone(),
        incarnation: caller_incarnation,
    };
    let spec = SpawnSpec {
        kind: canonical_kind.to_string(),
        explicit_name: explicit_full_name,
        base_name,
        short: short.clone(),
        cwd: resolved_cwd.clone(),
        role,
        args: spawn_spec_args,
        hc_scope: parsed.caller.hc_scope.clone(),
    };

    let evidence = match adapter.spawn(&parent_verified, &spec) {
        Ok(ev) => ev,
        Err(err) => {
            let err_json = Some(err.to_persisted_json().to_string());
            let mut store = state.store();
            let _ = store.finish_operation(
                &operation_id,
                "failed",
                None,
                err_json.as_deref(),
                now_utc_ms(),
            );
            return Err(RpcError::application(&err));
        }
    };

    // 6. Require listed + verified child incarnation to bind authoritative ownership (Q11, Q24, MF-04).
    //    Exception solely for clean pre-turn-1 `herdr` `codex` children (`agent_session` absent or
    //    JSON `null` + non-empty `terminal_id`; NEVER malformed per MF-05): bind a terminal-scoped
    //    `herdr:spawn_terminal` placeholder solely for `commit_spawn_child` while keeping
    //    `extract_herdr_incarnation` returning `None` (`identity_verified = false`, Ruling #82 §②).
    let Some(child_incarnation) = evidence
        .child_agent
        .as_ref()
        .filter(|a| a.listed && a.identity_verified)
        .and_then(|a| a.incarnation.clone())
        .or_else(|| {
            if host_kind == HostKind::Herdr && canonical_kind == "codex" {
                evidence
                    .child_agent
                    .as_ref()
                    .and_then(herdr_codex_spawn_terminal_incarnation)
            } else {
                None
            }
        })
    else {
        let reconcile = json!({
            "status": "created_unverified_incarnation",
            "pane_id": evidence.pane_id,
            "tab_id": evidence.tab_id,
            "full_name": evidence.name,
            "kind": canonical_kind,
        })
        .to_string();
        let mut store = state.store();
        let _ = store.finish_operation(
            &operation_id,
            "unknown",
            None,
            Some(&reconcile),
            now_utc_ms(),
        );
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "Sub-agent {} was created at {}, but lacks verified incarnation evidence (Q11); parent-child ownership could not be recorded.",
                    evidence.name, evidence.pane_id
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&evidence.pane_id)
            .with_next_step("Inspect the created terminal before taking further action; do not blindly spawn another."),
        ));
    };

    let readiness = match evidence.readiness {
        HostSpawnReadiness::Ready => SpawnReadiness::Ready,
        HostSpawnReadiness::Blocked => SpawnReadiness::Blocked,
        HostSpawnReadiness::Unknown => SpawnReadiness::Unknown,
    };
    let display_name = short
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&evidence.name)
        .to_string();
    let home = std::env::var("HOME").unwrap_or_default();
    let message = format_spawn_message(
        host_kind,
        readiness,
        &evidence.name,
        canonical_kind,
        resolved_preset.as_deref(),
        &display_name,
        &evidence.pane_id,
        &tilde_path(&resolved_cwd, &home),
    );

    // 7. Atomically commit child instance + authoritative `spawn_relations` row + completed op
    //    under the session reconciliation lock (MF-10) so no concurrent stale roster snapshot can
    //    mark the newly-spawned child ended.
    let commit_now = now_utc_ms();
    let mut final_result: Option<SpawnResult> = None;
    let commit_res = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = state.store();
        store.commit_spawn_child(
            &parent_rec.instance_id,
            &sess_rec.session_id,
            &evidence.pane_id,
            canonical_kind,
            &child_incarnation,
            Some(&evidence.name),
            &operation_id,
            evidence.tab_id.as_deref(),
            commit_now,
            random_16,
            |child_id| {
                let res = SpawnResult {
                    operation_id: operation_id.clone(),
                    host: host_kind,
                    session_id: sess_rec.session_id.clone(),
                    parent_instance_id: parent_rec.instance_id.clone(),
                    child_instance_id: child_id.to_string(),
                    full_name: evidence.name.clone(),
                    kind: canonical_kind.to_string(),
                    display_name: display_name.clone(),
                    pane_id: evidence.pane_id.clone(),
                    tab_id: evidence.tab_id.clone(),
                    cwd: resolved_cwd.clone(),
                    readiness,
                    message: message.clone(),
                    initial_ask_id: None,
                    preset: resolved_preset.clone(),
                    effective_args: effective_args.clone(),
                    warnings: {
                        let mut combined = card_warnings.clone();
                        combined.extend(preset_warnings.iter().cloned());
                        combined
                    },
                };
                let s = serde_json::to_string(&res).unwrap_or_else(|_| "{}".into());
                final_result = Some(res);
                s
            },
        )
    };

    if let Err(store_err) = commit_res {
        // Q24: report `store_failure` with exact created address and mark operation for reconciliation.
        let reconcile = json!({
            "status": "created_unpersisted",
            "pane_id": evidence.pane_id,
            "tab_id": evidence.tab_id,
            "full_name": evidence.name,
            "kind": canonical_kind,
        })
        .to_string();
        let mut store = state.store();
        let _ = store.finish_operation(
            &operation_id,
            "unknown",
            None,
            Some(&reconcile),
            now_utc_ms(),
        );
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "Sub-agent {} was created at {}, but persisting parent-child ownership failed: {}",
                    evidence.name, evidence.pane_id, store_err.message
                ),
            )
            .with_stage("store")
            .with_host(host_kind.as_str())
            .with_target(&evidence.pane_id)
            .with_next_step("Inspect the created terminal before taking further action; do not blindly spawn another."),
        ));
    }

    let result = final_result.expect("commit_spawn_child invoked outcome closure");
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn replay_spawn_outcome(
    operation_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
    host_kind: HostKind,
) -> Result<Value, RpcError> {
    if op_state == "completed" {
        if let Some(raw) = outcome_json {
            if let Ok(val) = serde_json::from_str::<Value>(raw) {
                return Ok(val);
            }
        }
    }
    if op_state == "failed" {
        if let Some(raw) = outcome_json {
            if let Ok(err) = serde_json::from_str::<PatmatError>(raw) {
                return Err(RpcError::application(&err));
            }
        }
    }
    Err(RpcError::application(
        &PatmatError::new(
            ErrorCode::OperationUnknown,
            format!(
                "spawn operation {operation_id} is already in state '{op_state}'; inspect the roster before retrying."
            ),
        )
        .with_stage("admission")
        .with_host(host_kind.as_str())
        .with_operation_id(operation_id),
    ))
}

/// Resolve `cwd` per rulings Q24:
/// - Explicit `--cwd`: absolute used directly; relative resolved against invoking client's cwd
///   (or agent's cwd if client cwd missing). NEVER resolved against daemon's `/`.
/// - Omitted `--cwd`: prefer verified invoking agent's cwd when it is an existing directory,
///   else invoking client's verified cwd.
fn resolve_spawn_cwd(
    requested: Option<&str>,
    client_cwd: Option<&str>,
    agent_cwd: Option<&str>,
) -> Result<String, PatmatError> {
    if let Some(raw) = requested.filter(|s| !s.is_empty()) {
        if raw.contains('\0') {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "cwd must not contain NUL bytes",
            )
            .with_stage("validation"));
        }
        let candidate: PathBuf = if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            // MF-15 (rulings Q24): only resolve relative `--cwd` against an absolute client/agent
            // working directory; never fall through to the daemon's `/` cwd.
            let base = client_cwd
                .filter(|p| Path::new(p).is_absolute())
                .or_else(|| agent_cwd.filter(|p| Path::new(p).is_absolute()))
                .ok_or_else(|| {
                    PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "Cannot resolve relative --cwd {raw} without an absolute caller working directory"
                        ),
                    )
                    .with_stage("validation")
                })?;
            Path::new(base).join(raw)
        };
        if !candidate.is_dir() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Directory does not exist: {raw}"),
            )
            .with_stage("validation"));
        }
        let canon = std::fs::canonicalize(&candidate).unwrap_or(candidate);
        return Ok(canon.to_string_lossy().into_owned());
    }

    for candidate_str in [agent_cwd, client_cwd].into_iter().flatten() {
        let p = Path::new(candidate_str);
        if p.is_absolute() && p.is_dir() {
            let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            return Ok(canon.to_string_lossy().into_owned());
        }
    }

    let missing = agent_cwd.or(client_cwd).unwrap_or("(unset)");
    Err(PatmatError::new(
        ErrorCode::InvalidArgument,
        format!("Directory does not exist: {missing}"),
    )
    .with_stage("validation"))
}

#[allow(clippy::too_many_arguments)]
fn format_spawn_message(
    host: HostKind,
    readiness: SpawnReadiness,
    started: &str,
    kind: &str,
    preset: Option<&str>,
    disp: &str,
    pane: &str,
    tilde_cwd: &str,
) -> String {
    let kind_desc = match preset {
        Some(p) => format!("{kind}, preset {p}"),
        None => kind.to_string(),
    };
    match (host, readiness) {
        (HostKind::Herdr, SpawnReadiness::Ready | SpawnReadiness::Unknown) => format!(
            "Started sub-agent {started} ({kind_desc}, new tab \"{disp}\", pane {pane}, cwd {tilde_cwd}). Give it the task with patmat ask {started}; after you accept its work, patmat dismiss {started}."
        ),
        (HostKind::Herdr, SpawnReadiness::Blocked) => format!(
            "Sub-agent {started} ({kind_desc}, new tab \"{disp}\", pane {pane}) started but is stopped at a confirmation prompt (e.g. whether to trust the directory). Ask the user to handle it in that tab, then patmat ask {started} once it is ready."
        ),
        (HostKind::Hc, SpawnReadiness::Ready) => format!(
            "Started sub-agent {started} ({kind_desc}, \"{disp}\", terminal {pane}, cwd {tilde_cwd}; listed under you in the Agents list). Give it the task with patmat ask {started}; after you accept its work, patmat dismiss {started}."
        ),
        (HostKind::Hc, SpawnReadiness::Blocked) => format!(
            "Sub-agent {started} ({kind_desc}, \"{disp}\", terminal {pane}) started but is stopped at a confirmation prompt (e.g. whether to trust the directory). Ask the user to handle it (it is listed under you in the Agents list), then patmat ask {started} once it is ready."
        ),
        (HostKind::Hc, SpawnReadiness::Unknown) => format!(
            "Started sub-agent {started} ({kind_desc}, \"{disp}\", terminal {pane}, cwd {tilde_cwd}). It reports no status, so check with hc read {pane} that it is ready before you patmat ask {started}; after you accept its work, patmat dismiss {started}."
        ),
    }
}
