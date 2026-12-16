//! `spawn` IPC handler (Issue #10; rulings Q3, Q4, Q8, Q11, Q12, Q20, Q24, Q25).
//!
//! Creates a sub-agent strictly on behalf of the live verified caller (NEVER inheriting the
//! daemon starter's terminal identity), reserves `operation_id` before host mutation, binds
//! authoritative parent-child ownership (`spawn_relations`) atomically in SQLite, and preserves
//! `dsh` exclusion (Q25).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use patmat_core::config::{AfterStartConfig, AfterStartMode, PatmatConfig, parse_config_toml};
use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::evidence::DeliveryState;
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, is_id};
use patmat_core::presets::resolve_spawn_with_preset;
use patmat_core::readiness::{
    StartupIdentityStage, StartupObservation, UserInstructionProbe, build_subagent_context_text,
    codex_config_defines_developer_instructions, combine_first_prompt_prefixes,
    evaluate_startup_readiness, plan_context_injection, validate_after_start_payload,
};
use patmat_core::screen::{InputState, ScreenPromptKind};
use patmat_core::spawn::{
    build_spawn_cli_args, check_display_name_width, derive_spawn_base, is_hc_reserved_name,
    is_valid_full_name, normalize_spawn_kind, sanitize_one_line, tilde_path,
};
use patmat_host::herdr::herdr_codex_spawn_terminal_incarnation;
use patmat_host::process::run_host_command;
use patmat_host::{HostAddress, HostSpawnReadiness, SpawnSpec, VerifiedInstance};
use patmat_proto::{
    AfterStartSummary, OrdinaryParams, RpcError, SpawnArgs, SpawnReadiness, SpawnResult, rpc_code,
};
use patmat_store::{AfterStartState, NewAfterStartSeed, OperationReservation};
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
        mut effective_args,
        preset_after_start,
        mut preset_warnings,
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
            plan.after_start,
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
            None::<AfterStartConfig>,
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
    preset_warnings.splice(0..0, card_warnings);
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

    // 5. Plan hybrid non-intrusive context injection & validate any `after_start` payloads BEFORE
    //    launching any host terminal (Phase 2 #24 AC2; read-only config/version probes only).
    let parent_addr = caller_agent
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&caller_pane);
    let base_name = derive_spawn_base(explicit_full_name.as_deref(), parent_addr, canonical_kind);

    let user_probe = if canonical_kind == "codex" {
        probe_user_codex_instructions(state.exec_env.home.as_deref())
    } else {
        UserInstructionProbe::clean()
    };
    let cli_version = if canonical_kind == "codex" {
        probe_cli_version(state, "codex")
    } else {
        None
    };
    let subagent_context = build_subagent_context_text(role.as_deref(), parent_addr)
        .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
    let context_plan = plan_context_injection(
        canonical_kind,
        &effective_args,
        user_probe,
        &subagent_context,
    );
    // Merge actual native context-injection flags into `SpawnResult.effective_args` so it matches
    // the exact final CLI arguments passed to the spawned agent binary (#24 MUST-FIX #6).
    effective_args.extend(context_plan.cli_args.iter().cloned());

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
    let combined_first_prompt = combine_first_prompt_prefixes(
        context_plan.first_prompt_context.as_deref(),
        preset_first_prompt.as_deref(),
    )
    .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;

    let mut after_start_seeds: Vec<NewAfterStartSeed> = Vec::new();
    if let Some(ref post_text) = preset_post_start {
        after_start_seeds.push(NewAfterStartSeed {
            mode: AfterStartMode::PostStartOnce,
            payload: post_text.clone(),
        });
    }
    if let Some(ref prefix_text) = combined_first_prompt {
        after_start_seeds.push(NewAfterStartSeed {
            mode: AfterStartMode::FirstPromptPrefix,
            payload: prefix_text.clone(),
        });
    }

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
        context_injection_args: context_plan.cli_args,
        initial_prompt: None,
        cli_version,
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
            "identity_stage": StartupIdentityStage::IdentityUnverifiable.as_str(),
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

    let mut readiness = map_spawn_readiness(evidence.readiness);
    let mut identity_stage = evidence.identity_stage;
    let display_name = short
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&evidence.name)
        .to_string();
    let home = std::env::var("HOME").unwrap_or_default();
    let tilde_cwd = tilde_path(&resolved_cwd, &home);
    let initial_after_start_summary = preset_after_start.as_ref().map(|cfg| AfterStartSummary {
        mode: cfg.mode,
        state: AfterStartState::Pending.as_str().to_string(),
        error_code: None,
    });
    let message = format_spawn_message(
        host_kind,
        readiness,
        evidence.reported,
        evidence.blocking_prompt,
        &evidence.name,
        canonical_kind,
        resolved_preset.as_deref(),
        &display_name,
        &evidence.pane_id,
        &tilde_cwd,
    );

    // 7. Atomically commit child instance + authoritative `spawn_relations` row + persisted
    //    `after_start_states` seeds + completed op under the session reconciliation lock (MF-10).
    let commit_now = now_utc_ms();
    let mut final_result: Option<SpawnResult> = None;
    let commit_res = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = state.store();
        store.commit_spawn_child_with_after_start(
            &parent_rec.instance_id,
            &sess_rec.session_id,
            &evidence.pane_id,
            canonical_kind,
            &child_incarnation,
            Some(&evidence.name),
            &operation_id,
            evidence.tab_id.as_deref(),
            &after_start_seeds,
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
                    context_injection: Some(context_plan.summary.clone()),
                    after_start: initial_after_start_summary.clone(),
                    warnings: preset_warnings.clone(),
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

    let mut result = final_result.expect("commit_spawn_child invoked outcome closure");

    // 8. Execute persisted `after_start` (`post_start_once`) at most once when input-safe, and
    //    handle Q14 Stage 3b `herdr` Codex first-session identity upgrade without relaxing `ask`.
    if let Some(ref post_payload) = preset_post_start {
        let child_id = result.child_instance_id.clone();
        if !evidence.safe_for_post_start_once {
            let reason = if readiness == SpawnReadiness::Blocked {
                "blocked"
            } else if evidence.background_working {
                "working"
            } else if evidence.input_state == InputState::NonEmpty {
                "input_nonempty"
            } else {
                "not_ready"
            };
            {
                let mut store = state.store();
                let _ = store.finish_after_start_state(
                    &child_id,
                    AfterStartMode::PostStartOnce,
                    AfterStartState::Failed,
                    Some(reason),
                    now_utc_ms(),
                );
            }
            preset_warnings.push(format!(
                "Skipped after_start (post_start_once) because sub-agent {} is not input-safe ({reason}).",
                evidence.name
            ));
            result.warnings = preset_warnings.clone();
            result.after_start = Some(AfterStartSummary {
                mode: AfterStartMode::PostStartOnce,
                state: AfterStartState::Failed.as_str().to_string(),
                error_code: Some(reason.to_string()),
            });
            let updated_json = serde_json::to_string(&result).unwrap_or_else(|_| "{}".into());
            let mut store = state.store();
            let _ = store.finish_operation(
                &operation_id,
                "completed",
                None,
                Some(&updated_json),
                now_utc_ms(),
            );
        } else {
            let child_addr = HostAddress {
                session: caller.session.clone(),
                pane_id: evidence.pane_id.clone(),
            };
            // Re-verify live child continuity immediately before claiming & dispatching `post_start_once`.
            let continuity_fail: Option<&str> = match adapter.inspect(&child_addr, now_utc_ms()) {
                Ok(live) => {
                    let same_inc = live.incarnation.as_ref() == Some(&child_incarnation)
                        || (host_kind == HostKind::Herdr
                            && canonical_kind == "codex"
                            && herdr_codex_spawn_terminal_incarnation(&live).as_ref()
                                == Some(&child_incarnation));
                    if !live.listed || live.kind != canonical_kind || !same_inc {
                        Some("stale_instance")
                    } else if live.status == "blocked" {
                        Some("blocked")
                    } else if live.status == "working" {
                        Some("working")
                    } else {
                        None
                    }
                }
                Err(_) => Some("target_gone"),
            };
            if let Some(reason) = continuity_fail {
                {
                    let mut store = state.store();
                    let _ = store.finish_after_start_state(
                        &child_id,
                        AfterStartMode::PostStartOnce,
                        AfterStartState::Failed,
                        Some(reason),
                        now_utc_ms(),
                    );
                }
                preset_warnings.push(format!(
                    "Skipped after_start (post_start_once) because sub-agent {} changed state before dispatch ({reason}).",
                    evidence.name
                ));
                result.warnings = preset_warnings.clone();
                result.after_start = Some(AfterStartSummary {
                    mode: AfterStartMode::PostStartOnce,
                    state: AfterStartState::Failed.as_str().to_string(),
                    error_code: Some(reason.to_string()),
                });
                let updated_json = serde_json::to_string(&result).unwrap_or_else(|_| "{}".into());
                let mut store = state.store();
                let _ = store.finish_operation(
                    &operation_id,
                    "completed",
                    None,
                    Some(&updated_json),
                    now_utc_ms(),
                );
            } else {
                let claimed = {
                    let mut store = state.store();
                    store
                        .claim_after_start_sending(
                            &child_id,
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
                    let (as_state, as_err) = match adapter.send_post_start_once(
                        &child_addr,
                        &evidence.name,
                        seq_before,
                        post_payload,
                    ) {
                        Ok(deliv) => match deliv.classification.delivery {
                            DeliveryState::Delivered => (AfterStartState::Confirmed, None),
                            DeliveryState::Failed => (
                                AfterStartState::Failed,
                                deliv
                                    .classification
                                    .host_code
                                    .or_else(|| Some("delivery_failed".to_string())),
                            ),
                            DeliveryState::Unknown => (
                                AfterStartState::Unknown,
                                deliv
                                    .classification
                                    .host_code
                                    .or_else(|| Some("delivery_unknown".to_string())),
                            ),
                            DeliveryState::Queued | DeliveryState::Sending => (
                                AfterStartState::Unknown,
                                Some("delivery_unknown".to_string()),
                            ),
                        },
                        Err(err) => {
                            let st = if err.delivery == Some(DeliveryCertainty::Failed) {
                                AfterStartState::Failed
                            } else {
                                AfterStartState::Unknown
                            };
                            (st, Some(err.code.as_str().to_string()))
                        }
                    };
                    {
                        let mut store = state.store();
                        let _ = store.finish_after_start_state(
                            &child_id,
                            AfterStartMode::PostStartOnce,
                            as_state,
                            as_err.as_deref(),
                            now_utc_ms(),
                        );
                    }

                    // Q14 Stage 3b: if `post_start_once` ran on a clean pre-turn-1 `herdr` `codex`
                    // child, poll for its verified `herdr:codex` `agent_session`, upgrade in place,
                    // and re-evaluate real readiness via `read_screen` + brief idle confirmation +
                    // `evaluate_startup_readiness` (NEVER blindly mark `Ready`!).
                    if host_kind == HostKind::Herdr
                        && canonical_kind == "codex"
                        && identity_stage == StartupIdentityStage::CreatedIdentityPending
                        && as_state != AfterStartState::Failed
                    {
                        if let Ok(Some(mut upgraded)) = adapter
                            .await_herdr_codex_first_session(&child_addr, &child_incarnation.value)
                        {
                            if let Some(ref new_inc) = upgraded.incarnation {
                                let sess_lock = state.session_reconcile_lock(&caller.session);
                                let _sess_guard =
                                    sess_lock.lock().unwrap_or_else(|e| e.into_inner());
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
                            }

                            let mut screen_assessment = adapter
                                .read_screen(&child_addr, 40)
                                .ok()
                                .map(|snap| snap.assess_for_host());
                            let mut brief_idle_confirmed = false;
                            let upgraded_idle =
                                upgraded.status == "idle" || upgraded.status == "done";
                            if upgraded_idle
                                && screen_assessment.is_some_and(|s| s.safe_to_submit())
                            {
                                let seq1 =
                                    upgraded.raw.get("state_change_seq").and_then(Value::as_i64);
                                let tid1 = upgraded
                                    .raw
                                    .get("terminal_id")
                                    .and_then(Value::as_str)
                                    .map(str::to_string);
                                let brief_delay = if state.paths.test_mode {
                                    Duration::from_millis(20)
                                } else {
                                    Duration::from_millis(250)
                                };
                                std::thread::sleep(brief_delay);
                                match adapter.inspect(&child_addr, now_utc_ms()) {
                                    Ok(agent2) => {
                                        let assess2 = adapter
                                            .read_screen(&child_addr, 40)
                                            .ok()
                                            .map(|snap| snap.assess_for_host());
                                        let seq2 = agent2
                                            .raw
                                            .get("state_change_seq")
                                            .and_then(Value::as_i64);
                                        let tid2 = agent2
                                            .raw
                                            .get("terminal_id")
                                            .and_then(Value::as_str)
                                            .map(str::to_string);
                                        let same_inc = agent2.incarnation == upgraded.incarnation;
                                        let status2_idle =
                                            agent2.status == "idle" || agent2.status == "done";
                                        let stable = same_inc
                                            && agent2.listed
                                            && agent2.identity_verified
                                            && status2_idle
                                            && seq2 == seq1
                                            && tid2 == tid1
                                            && assess2.is_some_and(|s| s.safe_to_submit());
                                        upgraded = agent2;
                                        screen_assessment = assess2;
                                        brief_idle_confirmed = stable;
                                    }
                                    Err(e) if e.code == ErrorCode::TargetNotFound => {
                                        upgraded.listed = false;
                                        upgraded.identity_verified = false;
                                        upgraded.status = "unknown".to_string();
                                        screen_assessment = None;
                                        brief_idle_confirmed = false;
                                    }
                                    Err(_) => {
                                        brief_idle_confirmed = false;
                                    }
                                }
                            }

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
                                brief_idle_confirmed,
                                update_dialog_skipped: evidence.update_dialog_skipped,
                            });
                            readiness =
                                map_spawn_readiness(HostSpawnReadiness::from(decision.readiness));
                            identity_stage = decision.identity_stage;
                            result.readiness = readiness;
                            result.identity_stage = Some(identity_stage);
                            result.input_state = Some(decision.input_state);
                            result.blocking_prompt = decision.blocking_prompt;
                            result.background_working = if decision.background_working {
                                Some(true)
                            } else {
                                None
                            };
                            result.message = format_spawn_message(
                                host_kind,
                                readiness,
                                evidence.reported,
                                result.blocking_prompt,
                                &evidence.name,
                                canonical_kind,
                                resolved_preset.as_deref(),
                                &display_name,
                                &evidence.pane_id,
                                &tilde_cwd,
                            );
                        }
                    }

                    if as_state == AfterStartState::Unknown {
                        preset_warnings.push(format!(
                            "after_start (post_start_once) delivery outcome is unknown ({}); not resending automatically.",
                            as_err.as_deref().unwrap_or("unknown")
                        ));
                        result.warnings = preset_warnings.clone();
                    } else if as_state == AfterStartState::Failed {
                        preset_warnings.push(format!(
                            "after_start (post_start_once) failed to deliver ({}).",
                            as_err.as_deref().unwrap_or("failed")
                        ));
                        result.warnings = preset_warnings.clone();
                    }

                    result.after_start = Some(AfterStartSummary {
                        mode: AfterStartMode::PostStartOnce,
                        state: as_state.as_str().to_string(),
                        error_code: as_err,
                    });
                    let updated_json =
                        serde_json::to_string(&result).unwrap_or_else(|_| "{}".into());
                    let mut store = state.store();
                    let _ = store.finish_operation(
                        &operation_id,
                        "completed",
                        None,
                        Some(&updated_json),
                        now_utc_ms(),
                    );
                }
            }
        }
    }

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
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

/// Read-only inspection of `<home>/.codex/config.toml` to avoid clobbering user
/// `developer_instructions` with `-c developer_instructions=...` (#24 AC2).
fn probe_user_codex_instructions(home: Option<&str>) -> UserInstructionProbe {
    let Some(home_dir) = home.filter(|s| !s.is_empty()) else {
        return UserInstructionProbe {
            codex_config_has_developer_instructions: None,
        };
    };
    let path = Path::new(home_dir).join(".codex").join("config.toml");
    match fs::read_to_string(&path) {
        Ok(raw) => UserInstructionProbe {
            codex_config_has_developer_instructions: codex_config_defines_developer_instructions(
                &raw,
            ),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => UserInstructionProbe::clean(),
        Err(_) => UserInstructionProbe {
            codex_config_has_developer_instructions: None,
        },
    }
}

/// Read-only CLI version probe (`<cli> --version`) bounded to 2 seconds; used strictly to gate
/// verified-version Codex update-dialog safe Skip (#24 AC3).
fn probe_cli_version(state: &DaemonState, cli_name: &str) -> Option<String> {
    let bin = state.exec_env.find_binary(cli_name)?;
    let out = run_host_command(
        &bin,
        &["--version"],
        &state.exec_env,
        &[],
        None,
        Duration::from_secs(2),
        &state.subprocess_limiter,
    )
    .ok()?;
    if out.status != Some(0) {
        return None;
    }
    let line = out
        .stdout
        .lines()
        .chain(out.stderr.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())?;
    Some(line.to_string())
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
    reported: bool,
    blocking_prompt: Option<ScreenPromptKind>,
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
    let prompt_hint = match blocking_prompt {
        Some(ScreenPromptKind::Login) => "login / authentication required",
        Some(ScreenPromptKind::DirectoryTrust) => "directory trust confirmation",
        Some(ScreenPromptKind::Hook) => "hook confirmation",
        Some(ScreenPromptKind::Approval) => "approval confirmation",
        Some(ScreenPromptKind::Update) => "version update prompt",
        Some(ScreenPromptKind::Choice) => "interactive selection menu",
        Some(ScreenPromptKind::None) | None => "e.g. whether to trust the directory",
    };
    match (host, readiness) {
        (HostKind::Herdr, SpawnReadiness::Ready) => format!(
            "Started sub-agent {started} ({kind_desc}, new tab \"{disp}\", pane {pane}, cwd {tilde_cwd}). Give it the task with patmat ask {started}; after you accept its work, patmat dismiss {started}."
        ),
        (HostKind::Herdr, SpawnReadiness::IdentityPending) => format!(
            "Started sub-agent {started} ({kind_desc}, new tab \"{disp}\", pane {pane}, cwd {tilde_cwd}). Created and awaiting first-session initialization (agent_session pending before ordinary patmat ask {started}); after you accept its work, patmat dismiss {started}."
        ),
        (HostKind::Herdr, SpawnReadiness::Blocked) => format!(
            "Sub-agent {started} ({kind_desc}, new tab \"{disp}\", pane {pane}) started but is stopped at a confirmation prompt ({prompt_hint}). Ask the user to handle it in that tab, then patmat ask {started} once it is ready."
        ),
        (HostKind::Herdr, SpawnReadiness::Working) => format!(
            "Started sub-agent {started} ({kind_desc}, new tab \"{disp}\", pane {pane}, cwd {tilde_cwd}). It is still working or running background tasks; wait until idle before patmat ask {started}."
        ),
        (HostKind::Herdr, SpawnReadiness::InputBusy) => format!(
            "Started sub-agent {started} ({kind_desc}, new tab \"{disp}\", pane {pane}, cwd {tilde_cwd}). Its input box is not empty (draft detected); inspect pane {pane} before patmat ask {started}."
        ),
        (HostKind::Herdr, SpawnReadiness::Unknown) => format!(
            "Started sub-agent {started} ({kind_desc}, new tab \"{disp}\", pane {pane}, cwd {tilde_cwd}). Input readiness is unknown; verify with herdr agent read {pane} before patmat ask {started}; after you accept its work, patmat dismiss {started}."
        ),
        (HostKind::Hc, SpawnReadiness::Ready) => format!(
            "Started sub-agent {started} ({kind_desc}, \"{disp}\", terminal {pane}, cwd {tilde_cwd}; listed under you in the Agents list). Give it the task with patmat ask {started}; after you accept its work, patmat dismiss {started}."
        ),
        (HostKind::Hc, SpawnReadiness::IdentityPending) => format!(
            "Started sub-agent {started} ({kind_desc}, \"{disp}\", terminal {pane}, cwd {tilde_cwd}). Created and awaiting first-session initialization before patmat ask {started}."
        ),
        (HostKind::Hc, SpawnReadiness::Blocked) => format!(
            "Sub-agent {started} ({kind_desc}, \"{disp}\", terminal {pane}) started but is stopped at a confirmation prompt ({prompt_hint}). Ask the user to handle it (it is listed under you in the Agents list), then patmat ask {started} once it is ready."
        ),
        (HostKind::Hc, SpawnReadiness::Working) => format!(
            "Started sub-agent {started} ({kind_desc}, \"{disp}\", terminal {pane}, cwd {tilde_cwd}; listed under you in the Agents list). It is still working or running background tasks; wait until idle before patmat ask {started}."
        ),
        (HostKind::Hc, SpawnReadiness::InputBusy) => format!(
            "Started sub-agent {started} ({kind_desc}, \"{disp}\", terminal {pane}, cwd {tilde_cwd}). Its input box is not empty (draft detected); inspect terminal {pane} before patmat ask {started}."
        ),
        (HostKind::Hc, SpawnReadiness::Unknown) if !reported => format!(
            "Started sub-agent {started} ({kind_desc}, \"{disp}\", terminal {pane}, cwd {tilde_cwd}). It reports no status, so check with hc read {pane} that it is ready before you patmat ask {started}; after you accept its work, patmat dismiss {started}."
        ),
        (HostKind::Hc, SpawnReadiness::Unknown) => format!(
            "Started sub-agent {started} ({kind_desc}, \"{disp}\", terminal {pane}, cwd {tilde_cwd}; listed under you in the Agents list). Input readiness is unknown; verify with hc read {pane} before patmat ask {started}; after you accept its work, patmat dismiss {started}."
        ),
    }
}
