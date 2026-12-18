//! `spawn` IPC handler (Issue #10; rulings Q3, Q4, Q8, Q11, Q12, Q20, Q24, Q25).
//!
//! Creates a sub-agent strictly on behalf of the live verified caller (NEVER inheriting the
//! daemon starter's terminal identity), reserves `operation_id` before host mutation, binds
//! authoritative parent-child ownership (`spawn_relations`) atomically in SQLite, and preserves
//! `dsh` exclusion (Q25).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use patmat_core::config::{
    AfterStartConfig, AfterStartMode, PatmatConfig, PermissionPolicy, parse_config_toml,
};
use patmat_core::envelope::{
    SubjectSource, derive_stored_subject, format_sender_desc, normalize_body, render_ask_envelope,
};
use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::evidence::{
    AcceptanceState, AnswerState, DeliveryState, ExecutionState, ManagedTurnState,
};
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::ids::{IdKind, derive_message_prefix, format_id, format_message_id, is_id};
use patmat_core::presets::resolve_spawn_with_preset;
use patmat_core::readiness::{
    StartupIdentityStage, StartupObservation, UserInstructionProbe, build_subagent_context_text,
    codex_config_defines_developer_instructions, combine_first_prompt_prefixes,
    compose_first_prompt_body, evaluate_startup_readiness, plan_context_injection,
    validate_after_start_payload,
};
use patmat_core::results::{ResultAvailability, ResultMode, ResultSource, TaskKind};
use patmat_core::screen::{InputState, ScreenPromptKind};
use patmat_core::spawn::{
    build_spawn_cli_args, check_display_name_width, derive_spawn_base, is_hc_reserved_name,
    is_valid_full_name, normalize_spawn_kind, sanitize_one_line, tilde_path,
};
use patmat_core::worktree::{
    ActiveWritePeer, classify_spawn_write_mode, detect_worktree_conflicts,
    format_worktree_conflict_warning,
};
use patmat_host::herdr::herdr_codex_spawn_terminal_incarnation;
use patmat_host::process::run_host_command;
use patmat_host::{
    Envelope, HostAdapter, HostAddress, HostSpawnReadiness, SpawnEvidence, SpawnSpec,
    VerifiedInstance, WorkspaceSession,
};
use patmat_proto::{
    AfterStartSummary, AskFromInfo, AskToInfo, ClientKind, OrdinaryParams, RequestRecord, RpcError,
    SpawnArgs, SpawnCapacitySummary, SpawnReadiness, SpawnResult, SpawnStage, rpc_code,
};
use patmat_store::{
    AfterStartState, AskAdmission, NewAfterStartSeed, NewAskParams, NewSpawnReservationParams,
    NewTaskMetaParams, OperationReservation, SpawnAdmission, SpawnReservationState,
};
use serde_json::{Value, json};

use std::sync::Arc;

use crate::daemon::handlers::ask::{
    classify_deliver_err_certainty, project_codex_caller_identity_with_rule,
};
use crate::daemon::handlers::card::evaluate_collab_card_policy;
use crate::daemon::handlers::isolation;
use crate::daemon::handlers::reservations::{
    resolve_worktree_identity_fs, should_release_reservation_on_spawn_error, to_capacity_summary,
};
use crate::daemon::state::DaemonState;
use crate::paths::read_config_file;
use crate::selftest::check_agy_spawn_preflight;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

pub fn handle_spawn(
    state: &Arc<DaemonState>,
    client_kind: ClientKind,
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

    // 1. Validate initial prompt flags, preset/kind, names, display width, and single-line fields
    //    BEFORE any host or store call.
    let explicit_subject = parsed.args.subject.as_deref().filter(|s| !s.is_empty());
    if parsed.args.no_prompt && parsed.args.prompt.is_some() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "Cannot pass both --no-prompt and an initial prompt to spawn.",
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }
    if parsed.args.prompt.is_none() && explicit_subject.is_some() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                "spawn --subject requires an initial prompt (--prompt or non-empty stdin).",
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }
    let initial_prompt_spec: Option<(String, String, SubjectSource)> = match parsed.args.prompt {
        Some(ref raw_prompt) => {
            let normalized = normalize_body(raw_prompt)
                .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
            let (stored_subject, subject_source) =
                derive_stored_subject(explicit_subject, &normalized)
                    .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
            Some((normalized, stored_subject, subject_source))
        }
        None => None,
    };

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
        preset_permission,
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
            Some(plan.permission),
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
            None::<PermissionPolicy>,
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

    // 2. Verify caller identity against live host (or daemon-held `dsh`) evidence (NO SQLite lock held).
    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);
    let caller = match crate::daemon::dsh::identify_caller_if_dsh(
        state,
        &parsed.caller,
        peer.pid,
        client_kind,
    ) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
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
    let worktree_identity = resolve_worktree_identity_fs(&resolved_cwd)
        .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
    let write_mode = classify_spawn_write_mode(preset_permission, canonical_kind, &effective_args);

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

    // 4. Reconcile workspace session & parent instance under `session_reconcile_lock`.
    let (sess_rec, parent_rec, archived_during_reconcile) = {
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
        let (parent_rec, archived) = store
            .reconcile_instance_with_archived_turns(
                &sess_rec.session_id,
                &caller_pane,
                &caller_agent.kind,
                &caller_incarnation,
                caller_agent.name.as_deref(),
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?;
        (sess_rec, parent_rec, archived)
    };
    for ask_id in archived_during_reconcile {
        state.waiters.notify_ask(&ask_id);
    }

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
        "prompt": initial_prompt_spec.as_ref().map(|(b, _, _)| b.as_str()),
        "subject": initial_prompt_spec.as_ref().map(|(_, s, _)| s.as_str()),
        "no_prompt": parsed.args.no_prompt,
    });
    let canonical_bytes = serde_json::to_vec(&canonical_args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    // 4b. Acquire `parent_lock` ONLY for fast replay check, ADR 0006 single-layer isolation,
    //     card policy, and Codex identity projection — then DROP `_parent_guard` strictly BEFORE
    //     external CLI probes, `adapter.spawn()` (up to 55s), and Stage 3 Turn-1 delivery!
    //     This prevents blocking concurrent spawns from the same parent AND prevents blocking
    //     child reply notifications targeting the parent (Issue #27).
    let spawn_cfg = {
        let parent_lock = state.instance_locks.lock_for(&parent_rec.instance_id);
        let _parent_guard = parent_lock.lock().unwrap_or_else(|e| e.into_inner());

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

            // ADR 0006: sub-agents are strictly forbidden from spawning further sub-agents.
            isolation::ensure_can_spawn(&store, &parent_rec.instance_id, host_kind)
                .map_err(|e| RpcError::application(&e))?;
        }

        // Card completeness policy (#21 AC3) & verified Codex thread claim (`sid` + auto-name)
        // on herdr before spawning (F8).
        let (cfg, card_warnings) = evaluate_collab_card_policy(
            &state.paths,
            &caller_agent.raw,
            "spawn",
            host_kind.as_str(),
        )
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
        cfg
    };

    // 5. Plan hybrid non-intrusive context injection, validate `after_start` payloads, AND
    //    pre-validate Turn-1 rendered envelope size (<= 98,304B including `first_prompt_prefix`)
    //    BEFORE reserving or launching any host terminal (#24 AC2 + #27 AC2).
    let parent_addr = caller_agent
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&caller_pane)
        .to_string();
    let parent_qualified = match caller_agent.name.as_deref().filter(|s| !s.is_empty()) {
        Some(n) => format!("{n}@{caller_pane}"),
        None => caller_pane.clone(),
    };
    let base_name = derive_spawn_base(explicit_full_name.as_deref(), &parent_addr, canonical_kind);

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
    let subagent_context = build_subagent_context_text(role.as_deref(), &parent_addr)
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

    let home_opt = std::env::var("HOME").ok();
    let caller_cwd = caller_agent
        .raw
        .get("cwd")
        .and_then(Value::as_str)
        .or(parsed.caller.cwd.as_deref());
    let from_desc = format_sender_desc(
        &caller_agent.kind,
        caller_cwd,
        home_opt.as_deref(),
        &caller_pane,
    )
    .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
    let id_prefix = derive_message_prefix(caller_agent.name.as_deref(), Some(&caller_pane), false);

    if let Some((ref normalized_prompt, ref stored_subject, subject_source)) = initial_prompt_spec {
        let probe_body = match combined_first_prompt.as_deref() {
            Some(prefix) => compose_first_prompt_body(prefix, normalized_prompt),
            None => normalized_prompt.clone(),
        };
        let probe_id = format_message_id(&id_prefix, [0u8; 16]);
        render_ask_envelope(
            &probe_id,
            &parent_addr,
            &from_desc,
            &parent_qualified,
            stored_subject,
            subject_source,
            &probe_body,
        )
        .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;
    }

    // 5b. Stage 1 admission (#31): atomically reserve `operation_id` AND a `spawn_reservations`
    //     concurrency slot (`max_per_parent` / `max_global`, pat&mat sub-agents only) in ONE
    //     `BEGIN IMMEDIATE` SQLite transaction (ZERO parent instance lock held), and snapshot
    //     overlapping write-task worktrees in the exact same transaction.
    let admission = {
        let mut store = state.store();
        store
            .reserve_spawn_operation_and_slot(
                &NewSpawnReservationParams {
                    operation_id: &operation_id,
                    parent_instance_id: &parent_rec.instance_id,
                    session_id: &sess_rec.session_id,
                    canonical_args: &canonical_bytes,
                    kind: canonical_kind,
                    worktree_root: Some(&worktree_identity.worktree_root),
                    is_write_task: write_mode.is_write(),
                    now_ms: now,
                },
                &spawn_cfg.concurrency,
                random_16,
            )
            .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?
    };

    let (spawn_reservation, capacity_summary, worktree_warning) = match admission {
        SpawnAdmission::Replay {
            state: op_state,
            outcome_json,
            ..
        } => {
            return replay_spawn_outcome(
                &operation_id,
                &op_state,
                outcome_json.as_deref(),
                host_kind,
            );
        }
        SpawnAdmission::Reserved {
            reservation,
            capacity,
            other_write_reservations,
        } => {
            let write_peers: Vec<ActiveWritePeer> = other_write_reservations
                .into_iter()
                .filter_map(|r| {
                    let wt = r.worktree_root?;
                    Some(ActiveWritePeer {
                        reservation_id: r.reservation_id,
                        state: r.state.as_str().to_string(),
                        kind: r.kind,
                        pane_id: r.pane_id,
                        child_instance_id: r.child_instance_id,
                        parent_instance_id: r.parent_instance_id,
                        worktree_root: wt,
                    })
                })
                .collect();
            let conflicts = detect_worktree_conflicts(
                &worktree_identity.worktree_root,
                write_mode,
                &write_peers,
            );
            let wt_warn = format_worktree_conflict_warning(
                &worktree_identity,
                &conflicts,
                canonical_kind,
                resolved_preset.as_deref(),
            );
            if let Some(ref w) = wt_warn {
                preset_warnings.push(w.clone());
            }
            {
                let mut store = state.store();
                let _ = store
                    .mark_spawn_reservation_creating(&reservation.reservation_id, now_utc_ms());
            }
            (reservation, to_capacity_summary(&capacity), wt_warn)
        }
    };
    let reservation_id = spawn_reservation.reservation_id.clone();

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

    let evidence = match if canonical_kind == "dsh" {
        state.dsh.launch_formal_instance(
            state,
            &caller.session,
            Some(&parent_verified),
            &spec,
            patmat_core::reattach::ExecutionOwnerKind::ManagedSubAgent,
        )
    } else {
        adapter.spawn(&parent_verified, &spec)
    } {
        Ok(ev) => ev,
        Err(mut err) => {
            let release_slot = should_release_reservation_on_spawn_error(&err);
            let (op_state, err_json) = if release_slot {
                let json_s = Some(err.to_persisted_json().to_string());
                ("failed", json_s)
            } else {
                let orphan_hint = format!(
                    "Reservation {reservation_id} was kept as orphan (pat&mat never auto-kills unknown terminals). Inspect the host, run `patmat who --orphans`, and release manually with `patmat dismiss --reservation {reservation_id}` once verified."
                );
                let next_step = match err.next_step.take() {
                    Some(existing) if !existing.is_empty() => format!("{existing} {orphan_hint}"),
                    _ => orphan_hint,
                };
                err = err.with_next_step(next_step);
                let json_s = Some(err.to_persisted_json().to_string());
                let state_str = if err.code == ErrorCode::OperationUnknown {
                    "unknown"
                } else {
                    "failed"
                };
                (state_str, json_s)
            };
            {
                let mut store = state.store();
                let fail_now = now_utc_ms();
                if release_slot {
                    let _ = store.release_spawn_reservation_by_id(&reservation_id, fail_now);
                } else {
                    // NEVER write the parent's own pane_id into an orphan reservation (prevents
                    // `who --orphans` / `dismiss --reservation` from pointing at the parent).
                    let orphan_pane = err
                        .target
                        .as_deref()
                        .filter(|t| !t.is_empty() && *t != caller_pane.as_str());
                    let _ = store.mark_spawn_reservation_state(
                        &reservation_id,
                        SpawnReservationState::Orphan,
                        orphan_pane,
                        fail_now,
                    );
                }
                let _ = store.finish_operation(
                    &operation_id,
                    op_state,
                    None,
                    err_json.as_deref(),
                    fail_now,
                );
            }
            state.waiters.notify_ask(&operation_id);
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
            "reservation_id": reservation_id,
            "pane_id": evidence.pane_id,
            "tab_id": evidence.tab_id,
            "full_name": evidence.name,
            "kind": canonical_kind,
        })
        .to_string();
        {
            let mut store = state.store();
            let fail_now = now_utc_ms();
            let _ = store.mark_spawn_reservation_state(
                &reservation_id,
                SpawnReservationState::UnverifiedIdentity,
                Some(&evidence.pane_id),
                fail_now,
            );
            let _ =
                store.finish_operation(&operation_id, "unknown", None, Some(&reconcile), fail_now);
        }
        state.waiters.notify_ask(&operation_id);
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "Sub-agent {} was created at {}, but lacks verified incarnation evidence (Q11); parent-child ownership could not be recorded (reservation {reservation_id} kept unreleased).",
                    evidence.name, evidence.pane_id
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&evidence.pane_id)
            .with_next_step(format!(
                "Inspect terminal {} before taking further action; do not blindly spawn another. Run `patmat who --orphans` and release quota manually with `patmat dismiss --reservation {reservation_id}` after verifying or closing it.",
                evidence.pane_id
            )),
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
    let message = append_capacity_and_worktree_notes(
        &format_spawn_message(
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
        ),
        &capacity_summary,
        worktree_warning.as_deref(),
    );

    // 7. Atomically commit child instance + authoritative `spawn_relations` row + persisted
    //    `after_start_states` seeds under the session reconciliation lock (MF-10).
    //    Keep `operations.state = 'pending'` whenever Step 8 (`post_start_once`) or Stage 3
    //    (initial prompt) still needs to run so concurrent `result --operation <spawn_op_id> --wait`
    //    waits cleanly instead of seeing a premature `completed` without Turn 1 (#27).
    let has_follow_up_stages = preset_post_start.is_some() || initial_prompt_spec.is_some();
    let stage2_op_state = if has_follow_up_stages {
        "pending"
    } else {
        "completed"
    };
    let commit_now = now_utc_ms();
    let mut final_result: Option<SpawnResult> = None;
    let commit_res = {
        let sess_lock = state.session_reconcile_lock(&caller.session);
        let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = state.store();
        store.commit_spawn_child_with_after_start_and_op_state(
            &parent_rec.instance_id,
            &sess_rec.session_id,
            &evidence.pane_id,
            canonical_kind,
            &child_incarnation,
            Some(&evidence.name),
            &operation_id,
            evidence.tab_id.as_deref(),
            &after_start_seeds,
            stage2_op_state,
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
                    stage: Some(SpawnStage::Created),
                    initial_ask_id: None,
                    initial_turn: None,
                    initial_delivery: None,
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
                    context_injection: Some(context_plan.summary.clone()),
                    after_start: initial_after_start_summary.clone(),
                    reservation_id: Some(reservation_id.clone()),
                    worktree_root: Some(worktree_identity.worktree_root.clone()),
                    is_write_task: Some(write_mode.is_write()),
                    capacity: Some(capacity_summary.clone()),
                    warnings: preset_warnings.clone(),
                };
                let s = serde_json::to_string(&res).unwrap_or_else(|_| "{}".into());
                final_result = Some(res);
                s
            },
        )
    };

    if let Err(store_err) = commit_res {
        // Q24 + #31: report `store_failure` with exact created address, mark reservation as
        // `persist_failed` (`released_at IS NULL` so quota remains occupied), and mark operation
        // for reconciliation.
        let reconcile = json!({
            "status": "created_unpersisted",
            "reservation_id": reservation_id,
            "pane_id": evidence.pane_id,
            "tab_id": evidence.tab_id,
            "full_name": evidence.name,
            "kind": canonical_kind,
        })
        .to_string();
        {
            let mut store = state.store();
            let fail_now = now_utc_ms();
            let _ = store.mark_spawn_reservation_state(
                &reservation_id,
                SpawnReservationState::PersistFailed,
                Some(&evidence.pane_id),
                fail_now,
            );
            let _ =
                store.finish_operation(&operation_id, "unknown", None, Some(&reconcile), fail_now);
        }
        state.waiters.notify_ask(&operation_id);
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "Sub-agent {} was created at {}, but persisting parent-child ownership failed (reservation {reservation_id} kept unreleased): {}",
                    evidence.name, evidence.pane_id, store_err.message
                ),
            )
            .with_stage("store")
            .with_host(host_kind.as_str())
            .with_target(&evidence.pane_id)
            .with_next_step(format!(
                "Inspect terminal {} before taking further action; do not blindly spawn another. Run `patmat who --orphans` and release quota manually with `patmat dismiss --reservation {reservation_id}` after verifying or closing it.",
                evidence.pane_id
            )),
        ));
    }

    let mut result = final_result.expect("commit_spawn_child invoked outcome closure");
    if canonical_kind == "dsh" {
        state.dsh.rebind_instance_id(
            state,
            &caller.session,
            &evidence.pane_id,
            &result.child_instance_id,
        );
    }
    let mut active_child_incarnation = child_incarnation.clone();
    let mut safe_for_initial_prompt = evidence.safe_for_post_start_once;

    // 8. Execute persisted `after_start` (`post_start_once`) at most once when input-safe, and
    //    handle Q14 Stage 3b `herdr` Codex first-session identity upgrade without relaxing `ask`.
    let step8_op_state = if initial_prompt_spec.is_some() {
        "pending"
    } else {
        "completed"
    };
    if let Some(ref post_payload) = preset_post_start {
        let child_id = result.child_instance_id.clone();
        if !evidence.safe_for_post_start_once {
            safe_for_initial_prompt = false;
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
                step8_op_state,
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
            let continuity_fail: Option<&str> =
                match match crate::daemon::dsh::inspect_if_dsh(state, &child_addr) {
                    Some(res) => res,
                    None => adapter.inspect(&child_addr, now_utc_ms()),
                } {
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
                safe_for_initial_prompt = false;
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
                    step8_op_state,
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
                    let (as_state, as_err) = match if canonical_kind == "dsh" {
                        let verified_ps = VerifiedInstance {
                            instance_id: child_id.clone(),
                            session: caller.session.clone(),
                            pane_id: child_addr.pane_id.clone(),
                            kind: "dsh".to_string(),
                            incarnation: child_incarnation.clone(),
                        };
                        let ps_env = Envelope {
                            marker: format!("[pat&mat post_start {}]", child_id),
                            text: post_payload.to_string(),
                            seq_before,
                            target_label: evidence.name.clone(),
                        };
                        crate::daemon::dsh::deliver_or_host(state, adapter, &verified_ps, &ps_env)
                    } else {
                        adapter.send_post_start_once(
                            &child_addr,
                            &evidence.name,
                            seq_before,
                            post_payload,
                        )
                    } {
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
                                active_child_incarnation = new_inc.clone();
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
                                fresh_hc_placeholder_allowed: false,
                            });
                            readiness =
                                map_spawn_readiness(HostSpawnReadiness::from(decision.readiness));
                            identity_stage = decision.identity_stage;
                            safe_for_initial_prompt = decision.safe_for_post_start_once;
                            result.readiness = readiness;
                            result.identity_stage = Some(identity_stage);
                            result.input_state = Some(decision.input_state);
                            result.blocking_prompt = decision.blocking_prompt;
                            result.background_working = if decision.background_working {
                                Some(true)
                            } else {
                                None
                            };
                            result.message = append_capacity_and_worktree_notes(
                                &format_spawn_message(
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
                                ),
                                &capacity_summary,
                                worktree_warning.as_deref(),
                            );
                        }
                    }

                    if as_state == AfterStartState::Unknown {
                        safe_for_initial_prompt = false;
                        preset_warnings.push(format!(
                            "after_start (post_start_once) delivery outcome is unknown ({}); not resending automatically.",
                            as_err.as_deref().unwrap_or("unknown")
                        ));
                        result.warnings = preset_warnings.clone();
                    } else if as_state == AfterStartState::Failed {
                        safe_for_initial_prompt = false;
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
                        step8_op_state,
                        None,
                        Some(&updated_json),
                        now_utc_ms(),
                    );
                } else if initial_prompt_spec.is_none() {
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

    // 9. Stage 3 (Issue #27): when an initial prompt was supplied (`--prompt` / non-empty stdin /
    //    MCP `prompt`), deliver Turn 1 under ONLY `child_instance_id`'s lock (NEVER `parent_lock`),
    //    integrating `first_prompt_prefix` and Q14 first-session initialization while preserving
    //    the created child address on every failure or unknown outcome.
    if let Some((normalized_prompt, stored_subject, subject_source)) = initial_prompt_spec {
        deliver_initial_prompt_turn1(
            state,
            adapter,
            &caller.session,
            &sess_rec.session_id,
            &parent_rec.instance_id,
            &caller_pane,
            &parent_addr,
            &parent_qualified,
            &from_desc,
            &id_prefix,
            &operation_id,
            canonical_kind,
            &evidence,
            &active_child_incarnation,
            identity_stage,
            safe_for_initial_prompt,
            preset_first_prompt.is_some(),
            &normalized_prompt,
            &stored_subject,
            subject_source,
            &capacity_summary,
            worktree_warning.as_deref(),
            &mut result,
        );
    }

    state.waiters.notify_ask(&operation_id);
    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn deliver_initial_prompt_turn1(
    state: &DaemonState,
    adapter: &dyn HostAdapter,
    session: &WorkspaceSession,
    session_id: &str,
    parent_instance_id: &str,
    caller_pane: &str,
    parent_addr: &str,
    parent_qualified: &str,
    from_desc: &str,
    id_prefix: &str,
    spawn_operation_id: &str,
    canonical_kind: &str,
    evidence: &SpawnEvidence,
    active_child_incarnation: &Incarnation,
    identity_stage: StartupIdentityStage,
    safe_for_initial_prompt: bool,
    has_preset_first_prompt: bool,
    normalized_prompt: &str,
    stored_subject: &str,
    subject_source: SubjectSource,
    capacity_summary: &SpawnCapacitySummary,
    worktree_warning: Option<&str>,
    result: &mut SpawnResult,
) {
    let host_kind = session.host;
    let child_id = result.child_instance_id.clone();
    let child_pane = result.pane_id.clone();
    let child_name = result.full_name.clone();
    let target_qualified = format!("{child_name}@{child_pane}");
    let child_addr = HostAddress {
        session: session.clone(),
        pane_id: child_pane.clone(),
    };

    let persist_spawn_result = |res: &mut SpawnResult, op_state: &str, linked_ask: Option<&str>| {
        let persist_err: Option<String> = match serde_json::to_string(res) {
            Ok(json_str) => {
                let mut store = state.store();
                store
                    .finish_operation(
                        spawn_operation_id,
                        op_state,
                        linked_ask,
                        Some(&json_str),
                        now_utc_ms(),
                    )
                    .err()
                    .map(|e| e.message)
            }
            Err(e) => Some(format!("serialize spawn outcome: {e}")),
        };
        if let Some(err_detail) = persist_err {
            let ask_hint = linked_ask.map_or_else(
                || format!("`patmat result --child {child_name}`"),
                |aid| {
                    format!(
                        "`patmat result {aid} --wait 60` or `patmat result --child {child_name} --wait 60`"
                    )
                },
            );
            if res.initial_prompt_error.is_none() {
                let deliv_cert = match res.initial_delivery.as_deref() {
                    Some("delivered") => DeliveryCertainty::Delivered,
                    Some("failed") => DeliveryCertainty::Failed,
                    _ => DeliveryCertainty::Unknown,
                };
                let mut err = PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!(
                        "Host acknowledged initial prompt delivery for sub-agent {child_name} ({child_pane}), but persisting final spawn operation {spawn_operation_id} failed: {err_detail}. Do NOT resend automatically."
                    ),
                )
                .with_stage("store")
                .with_host(host_kind.as_str())
                .with_target(&target_qualified)
                .with_operation_id(spawn_operation_id)
                .with_delivery(deliv_cert)
                .with_retry_safe(false)
                .with_next_step(format!(
                    "Do NOT resend automatically. Sub-agent {child_name} ({child_pane}, {child_id}) is preserved; inspect existing results with {ask_hint}."
                ));
                if let Some(aid) = linked_ask {
                    err = err.with_request_id(aid);
                }
                res.stage = Some(SpawnStage::InitialPromptUnknown);
                res.initial_prompt_error = Some(err.normalized());
                res.message = append_capacity_and_worktree_notes(
                    &format!(
                        "Started sub-agent {child_name} ({canonical_kind}, pane {child_pane}); host acknowledged turn 1 delivery, but persisting spawn operation {spawn_operation_id} failed ({err_detail}). Do NOT resend automatically; inspect with {ask_hint}."
                    ),
                    capacity_summary,
                    worktree_warning,
                );
            } else {
                if let Some(existing) = res.initial_prompt_error.as_mut() {
                    if linked_ask.is_some() {
                        existing.retry_safe = false;
                    }
                }
                res.warnings.push(format!(
                    "Failed to persist final spawn operation {spawn_operation_id} state: {err_detail}."
                ));
            }
        }
        state.waiters.notify_ask(spawn_operation_id);
    };

    let child_delivery_eligible = evidence
        .child_agent
        .as_ref()
        .is_some_and(|a| a.delivery_eligible);

    if !safe_for_initial_prompt || !child_delivery_eligible {
        let (code, retry_safe, reason) = if !evidence.reported || !child_delivery_eligible {
            (
                ErrorCode::CapabilityUnverified,
                false,
                format!(
                    "Sub-agent {child_name} ({child_pane}) was created, but does not report verified delivery readiness; initial prompt was not sent."
                ),
            )
        } else {
            match result.readiness {
                SpawnReadiness::Blocked => (
                    ErrorCode::Blocked,
                    true,
                    format!(
                        "Sub-agent {child_name} ({child_pane}) was created but is stopped at a confirmation prompt (blocked); initial prompt was not sent."
                    ),
                ),
                SpawnReadiness::InputBusy => (
                    ErrorCode::InputNotEmpty,
                    true,
                    format!(
                        "Sub-agent {child_name} ({child_pane}) was created but its input box is not empty; initial prompt was not sent."
                    ),
                ),
                SpawnReadiness::Working => (
                    ErrorCode::ChildWorking,
                    true,
                    format!(
                        "Sub-agent {child_name} ({child_pane}) was created but is still busy/working; initial prompt was not sent."
                    ),
                ),
                _ if result.input_state == Some(InputState::Unknown) => (
                    ErrorCode::DeliveryFailed,
                    true,
                    format!(
                        "Sub-agent {child_name} ({child_pane}) was created but is not ready for input (input_state=unknown; empty input box could not be verified); initial prompt was not sent."
                    ),
                ),
                _ => (
                    ErrorCode::DeliveryFailed,
                    true,
                    format!(
                        "Sub-agent {child_name} ({child_pane}) was created but is not ready for input; initial prompt was not sent."
                    ),
                ),
            }
        };
        let next_step = if retry_safe {
            format!(
                "Sub-agent {child_name} ({child_pane}, {child_id}) is preserved. Once it is ready, send the task explicitly with `patmat ask {child_name}`."
            )
        } else {
            format!(
                "Inspect sub-agent {child_name} ({child_pane}, {child_id}) manually before sending tasks."
            )
        };
        let err = PatmatError::new(code, reason.clone())
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&target_qualified)
            .with_operation_id(spawn_operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .with_retry_safe(retry_safe)
            .with_next_step(next_step)
            .normalized();
        result.stage = Some(SpawnStage::InitialPromptFailed);
        result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
        result.initial_prompt_error = Some(err);
        result.message = format!("{} {reason}", result.message);
        persist_spawn_result(result, "completed", None);
        return;
    }

    // Lock ONLY `child_instance_id` (NEVER `parent_instance_id`) for Stage 3 Turn-1 delivery,
    // and drop `_child_guard` before any post-delivery Q14 session reconciliation.
    let (linked_ask_id, final_deliv_state, final_op_state) = {
        let child_lock = state.instance_locks.lock_for(&child_id);
        let mut child_guard = Some(child_lock.lock().unwrap_or_else(|e| e.into_inner()));

        // Re-inspect live child immediately before Transaction A.
        let fresh_child = match match crate::daemon::dsh::inspect_if_dsh(state, &child_addr) {
            Some(res) => res,
            None => adapter.inspect(&child_addr, now_utc_ms()),
        } {
            Ok(live) => live,
            Err(e) => {
                let code = if e.code == ErrorCode::TargetNotFound {
                    ErrorCode::StaleInstance
                } else {
                    ErrorCode::DeliveryFailed
                };
                let retry_safe = code == ErrorCode::DeliveryFailed;
                let err = PatmatError::new(
                    code,
                    format!(
                        "Sub-agent {child_name} ({child_pane}) could not be inspected before initial prompt delivery: {}",
                        e.message
                    ),
                )
                .with_stage("delivery")
                .with_host(host_kind.as_str())
                .with_target(&target_qualified)
                .with_operation_id(spawn_operation_id)
                .with_delivery(DeliveryCertainty::Failed)
                .with_retry_safe(retry_safe)
                .with_next_step(format!(
                    "Check sub-agent {child_name} ({child_pane}) with `patmat who` before sending tasks."
                ))
                .normalized();
                result.stage = Some(SpawnStage::InitialPromptFailed);
                result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
                result.initial_prompt_error = Some(err);
                persist_spawn_result(result, "completed", None);
                return;
            }
        };

        let same_inc = fresh_child.incarnation.as_ref() == Some(active_child_incarnation)
            || (host_kind == HostKind::Herdr
                && canonical_kind == "codex"
                && herdr_codex_spawn_terminal_incarnation(&fresh_child).as_ref()
                    == Some(active_child_incarnation));
        if !fresh_child.listed || fresh_child.kind != canonical_kind || !same_inc {
            let err = PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "Sub-agent {child_name} ({child_pane}) changed instance before initial prompt delivery; initial prompt was not sent."
                ),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&target_qualified)
            .with_operation_id(spawn_operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .with_retry_safe(false)
            .normalized();
            result.stage = Some(SpawnStage::InitialPromptFailed);
            result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
            result.initial_prompt_error = Some(err);
            persist_spawn_result(result, "completed", None);
            return;
        }
        if !fresh_child.delivery_eligible {
            let err = PatmatError::new(
                ErrorCode::CapabilityUnverified,
                format!(
                    "Sub-agent {child_name} ({child_pane}) is not delivery-eligible; initial prompt was not sent."
                ),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&target_qualified)
            .with_operation_id(spawn_operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .with_retry_safe(false)
            .normalized();
            result.stage = Some(SpawnStage::InitialPromptFailed);
            result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
            result.initial_prompt_error = Some(err);
            persist_spawn_result(result, "completed", None);
            return;
        }
        if fresh_child.status == "blocked" || fresh_child.status == "working" {
            let (code, desc) = if fresh_child.status == "blocked" {
                (
                    ErrorCode::Blocked,
                    "stopped at a confirmation prompt (blocked)",
                )
            } else {
                (ErrorCode::ChildWorking, "busy/working")
            };
            let err = PatmatError::new(
                code,
                format!(
                    "Sub-agent {child_name} ({child_pane}) is {desc}; initial prompt was not sent."
                ),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&target_qualified)
            .with_operation_id(spawn_operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .with_retry_safe(true)
            .with_next_step(format!(
                "Sub-agent {child_name} ({child_pane}, {child_id}) is preserved. Send the task with `patmat ask {child_name}` once it is ready."
            ))
            .normalized();
            result.stage = Some(SpawnStage::InitialPromptFailed);
            result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
            result.initial_prompt_error = Some(err);
            persist_spawn_result(result, "completed", None);
            return;
        }

        // Load any pending `first_prompt_prefix` persisted during Stage 2 commit.
        let pending_prefix = {
            let store = state.store();
            store
                .get_pending_first_prompt_prefix(&child_id)
                .ok()
                .flatten()
        };
        let prefixed_body = pending_prefix
            .as_ref()
            .map(|rec| compose_first_prompt_body(&rec.payload, normalized_prompt));

        // Transaction A: admit Turn-1 ask under its own internal `ask_op_id`, and link
        // `spawn`'s `operations.request_id = ask_id` for `result --operation <spawn_op_id>`.
        let ask_op_id = format_id(IdKind::Operation, random_16());
        let ask_canonical = serde_json::to_vec(&json!({
            "spawn_operation_id": spawn_operation_id,
            "to": target_qualified,
            "subject": stored_subject,
            "body": normalized_prompt,
        }))
        .unwrap_or_default();
        let admit_now = now_utc_ms();

        let ask_id = {
            let mut store = state.store();
            let ask_id = match store.admit_ask(
                &NewAskParams {
                    operation_id: &ask_op_id,
                    principal_id: parent_instance_id,
                    canonical_args: &ask_canonical,
                    from_type: "agent",
                    from_id: parent_instance_id,
                    from_connection_id: None,
                    from_conversation_id: None,
                    from_address: parent_qualified,
                    from_session_id: Some(session_id),
                    from_pane_id: Some(caller_pane),
                    to_instance_id: &child_id,
                    to_session_id: session_id,
                    to_pane_id: &child_pane,
                    to_address: &target_qualified,
                    subject: stored_subject,
                    subject_source,
                    body: normalized_prompt,
                    id_prefix,
                    now_ms: admit_now,
                },
                || Ok(random_16()),
            ) {
                Ok(AskAdmission::Admitted { ask_id }) => ask_id,
                Ok(AskAdmission::Replay { .. }) => {
                    drop(store);
                    persist_spawn_result(result, "completed", None);
                    return;
                }
                Err(e) => {
                    drop(store);
                    let err = e
                        .with_host(host_kind.as_str())
                        .with_target(&target_qualified)
                        .with_operation_id(spawn_operation_id)
                        .with_delivery(DeliveryCertainty::Failed)
                        .normalized();
                    result.stage = Some(SpawnStage::InitialPromptFailed);
                    result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
                    result.initial_prompt_error = Some(err);
                    persist_spawn_result(result, "completed", None);
                    return;
                }
            };
            let _ = store.link_spawn_operation_request_id(spawn_operation_id, &ask_id, admit_now);
            let child_session_sid =
                crate::daemon::auto_result::extract_transcript_session_id_from_target(
                    canonical_kind,
                    fresh_child
                        .incarnation
                        .as_ref()
                        .or(Some(active_child_incarnation)),
                    Some(&fresh_child.raw),
                );
            let _ = store.upsert_task_results_meta(
                &ask_id,
                &NewTaskMetaParams {
                    task_kind: TaskKind::ParentSpawnPrompt,
                    result_mode: ResultMode::AutoResult,
                    parent_instance_id: Some(parent_instance_id),
                    target_cwd: Some(&result.cwd),
                    target_kind: Some(canonical_kind),
                    target_name: Some(&child_name),
                    codex_session_id: child_session_sid.as_deref(),
                    input_marker: None,
                    transcript_path: None,
                    transcript_baseline_offset: None,
                },
                admit_now,
            );
            ask_id
        };
        state.waiters.notify_ask(spawn_operation_id);

        // Transaction B: claim delivery sending & pending `first_prompt_prefix` atomically.
        let (claimed, claimed_prefix) = {
            let mut store = state.store();
            let d = store
                .claim_delivery_sending(&ask_id, now_utc_ms())
                .unwrap_or(false);
            let p = if d && pending_prefix.is_some() {
                store
                    .claim_after_start_sending(
                        &child_id,
                        AfterStartMode::FirstPromptPrefix,
                        now_utc_ms(),
                    )
                    .unwrap_or(false)
            } else {
                false
            };
            (d, p)
        };
        if !claimed {
            let err = PatmatError::new(
                ErrorCode::OperationUnknown,
                format!("initial prompt ask {ask_id} was already claimed; not dispatching again."),
            )
            .with_stage("delivery")
            .with_host(host_kind.as_str())
            .with_target(&target_qualified)
            .with_request_id(&ask_id)
            .with_operation_id(spawn_operation_id)
            .with_delivery(DeliveryCertainty::Unknown)
            .with_retry_safe(false)
            .normalized();
            result.stage = Some(SpawnStage::InitialPromptUnknown);
            result.initial_ask_id = Some(ask_id.clone());
            result.initial_turn = Some(1);
            result.initial_delivery = Some(DeliveryCertainty::Unknown.as_str().to_string());
            result.initial_prompt_error = Some(err);
            persist_spawn_result(result, "unknown", Some(&ask_id));
            return;
        }

        let final_body = if claimed_prefix {
            prefixed_body.as_deref().unwrap_or(normalized_prompt)
        } else {
            normalized_prompt
        };
        let rendered = match render_ask_envelope(
            &ask_id,
            parent_addr,
            from_desc,
            parent_qualified,
            stored_subject,
            subject_source,
            final_body,
        ) {
            Ok(r) => r,
            Err(e) => {
                let err = e
                    .with_host(host_kind.as_str())
                    .with_target(&target_qualified)
                    .with_request_id(&ask_id)
                    .with_operation_id(spawn_operation_id)
                    .with_delivery(DeliveryCertainty::Failed)
                    .with_retry_safe(false)
                    .normalized();
                {
                    let mut store = state.store();
                    if claimed_prefix {
                        let _ = store.reset_first_prompt_prefix_to_pending(
                            &child_id,
                            Some(err.code.as_str()),
                            now_utc_ms(),
                        );
                        if has_preset_first_prompt {
                            result.after_start = Some(AfterStartSummary {
                                mode: AfterStartMode::FirstPromptPrefix,
                                state: AfterStartState::Pending.as_str().to_string(),
                                error_code: Some(err.code.as_str().to_string()),
                            });
                        }
                    }
                    let record_err = store
                        .record_ask_delivery_outcome(
                            &ask_id,
                            &ask_op_id,
                            DeliveryState::Failed,
                            ExecutionState::Unknown,
                            Some(err.code.as_str()),
                            r#"{"receipt":false}"#,
                            "failed",
                            Some(&err.to_persisted_json().to_string()),
                            now_utc_ms(),
                        )
                        .err();
                    drop(store);
                    if let Some(se) = record_err {
                        result.warnings.push(format!(
                            "Failed to persist initial prompt envelope failure for ask {ask_id}: {}.",
                            se.message
                        ));
                    }
                }
                result.stage = Some(SpawnStage::InitialPromptFailed);
                result.initial_ask_id = Some(ask_id.clone());
                result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
                result.initial_prompt_error = Some(err);
                persist_spawn_result(result, "completed", Some(&ask_id));
                return;
            }
        };

        let seq_before = fresh_child
            .raw
            .get("state_change_seq")
            .or_else(|| fresh_child.raw.get("turn"))
            .and_then(Value::as_i64);
        let verified_child = VerifiedInstance {
            instance_id: child_id.clone(),
            session: session.clone(),
            pane_id: child_pane.clone(),
            kind: canonical_kind.to_string(),
            incarnation: fresh_child
                .incarnation
                .clone()
                .unwrap_or_else(|| active_child_incarnation.clone()),
        };
        let envelope = Envelope {
            marker: rendered.marker,
            text: rendered.text,
            seq_before,
            target_label: child_name.clone(),
        };

        // #43/#44/#45 AC1: Capture transcript baseline byte offset & input marker BEFORE delivery.
        {
            let (sid, path, offset) =
                crate::daemon::auto_result::capture_transcript_baseline_for_instance(
                    state,
                    Some(&verified_child.instance_id),
                    canonical_kind,
                    Some(&verified_child.incarnation),
                    Some(&fresh_child.raw),
                );
            let mut store = state.store();
            let _ = store.update_task_transcript_binding(
                &ask_id,
                sid.as_deref(),
                Some(&envelope.marker),
                path.as_deref(),
                offset,
                now_utc_ms(),
            );
        }

        // External host/ACP delivery ONCE (zero SQLite lock held, zero auto-retry; drop
        // `child_guard` before `dsh` ACP delivery so nested MCP `reply`/`who` never deadlocks!).
        if crate::daemon::dsh::is_dsh_target(state, &verified_child) {
            drop(child_guard.take());
        }
        let (deliv_state, exec_state, host_code, evidence_json, stage_err) =
            match crate::daemon::dsh::deliver_or_host(state, adapter, &verified_child, &envelope) {
                Ok(ev) => {
                    let class = ev.classification;
                    let ev_json =
                        serde_json::to_string(&class.evidence).unwrap_or_else(|_| "{}".into());
                    let err_opt = if class.delivery == DeliveryState::Delivered {
                        None
                    } else {
                        let mut err = class
                            .into_error(
                                host_kind.as_str(),
                                &target_qualified,
                                &ask_id,
                                spawn_operation_id,
                            )
                            .unwrap_or_else(|| {
                                PatmatError::new(
                                    if class.delivery == DeliveryState::Failed {
                                        ErrorCode::DeliveryFailed
                                    } else {
                                        ErrorCode::DeliveryUnknown
                                    },
                                    class.message.clone(),
                                )
                                .with_stage("delivery")
                                .with_host(host_kind.as_str())
                                .with_target(&target_qualified)
                                .with_request_id(&ask_id)
                                .with_operation_id(spawn_operation_id)
                                .with_delivery(class.delivery)
                            });
                        if class.delivery == DeliveryState::Failed {
                            let safe = !matches!(
                                err.code,
                                ErrorCode::CapabilityUnverified | ErrorCode::MessageTooLarge
                            );
                            err = err.with_retry_safe(safe).with_next_step(format!(
                                "Sub-agent {child_name} ({child_pane}, {child_id}) is preserved. Retry explicitly with `patmat ask {child_name}` once ready."
                            ));
                        } else {
                            err = err.with_retry_safe(false).with_next_step(format!(
                                "Do NOT resend automatically. Observe a late reply with `patmat result {ask_id} --wait 60` or `patmat result --child {child_name} --wait 60`."
                            ));
                        }
                        Some(err.normalized())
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
                    let mut err = err
                        .with_host(host_kind.as_str())
                        .with_target(&target_qualified)
                        .with_request_id(&ask_id)
                        .with_operation_id(spawn_operation_id)
                        .with_delivery(d);
                    if d == DeliveryState::Failed {
                        let safe = !matches!(
                            err.code,
                            ErrorCode::CapabilityUnverified | ErrorCode::MessageTooLarge
                        );
                        err = err.with_retry_safe(safe).with_next_step(format!(
                            "Sub-agent {child_name} ({child_pane}, {child_id}) is preserved. Retry explicitly with `patmat ask {child_name}` once ready."
                        ));
                    } else {
                        err = err.with_retry_safe(false).with_next_step(format!(
                            "Do NOT resend automatically. Observe a late reply with `patmat result {ask_id} --wait 60` or `patmat result --child {child_name} --wait 60`."
                        ));
                    }
                    let err = err.normalized();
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

        let ask_op_state = match deliv_state {
            DeliveryState::Delivered => "completed",
            DeliveryState::Failed => "failed",
            _ => "unknown",
        };
        let turn_opt = if deliv_state == DeliveryState::Failed {
            None
        } else {
            Some(1i64)
        };
        let turn_state_opt = if deliv_state == DeliveryState::Failed {
            None
        } else if deliv_state == DeliveryState::Delivered && exec_state == ExecutionState::TurnEnded
        {
            Some(ManagedTurnState::AwaitingReply)
        } else {
            Some(ManagedTurnState::Active)
        };

        let ask_record = RequestRecord {
            id: ask_id.clone(),
            operation_id: ask_op_id.clone(),
            from: AskFromInfo {
                from_type: "agent".to_string(),
                id: parent_instance_id.to_string(),
                connection_id: None,
                conversation_id: None,
                address: parent_qualified.to_string(),
                pane_id: Some(caller_pane.to_string()),
                session_id: Some(session_id.to_string()),
            },
            to: AskToInfo {
                instance_id: child_id.clone(),
                host: host_kind,
                session_id: session_id.to_string(),
                pane_id: child_pane.clone(),
                address: target_qualified.clone(),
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
            turn: turn_opt,
            turn_state: turn_state_opt,
            terminal_outcome: None,
            result_status: None,
            queue_state: None,
            defer_reason: None,
            last_attempt_at: None,
            target_paused_reason: None,
            replaced_by: None,
            cancel_reason: None,
            task_kind: Some(TaskKind::ParentSpawnPrompt.as_str().to_string()),
            result_mode: Some(ResultMode::AutoResult.as_str().to_string()),
            result_source: Some(ResultSource::None.as_str().to_string()),
            result_availability: Some(ResultAvailability::Pending.as_str().to_string()),
            auto_result: None,
            discrepancy: None,
            parent_instance_id: Some(parent_instance_id.to_string()),
            elapsed_ms: Some(now_utc_ms().saturating_sub(admit_now).max(0)),
            completed_at: None,
            notification_suppressed: None,
            delivery_resolution: None,
            batch: None,
            retry_of_id: None,
        };

        let ask_outcome_json = match stage_err.as_ref() {
            Some(err) => Some(err.to_persisted_json().to_string()),
            None => serde_json::to_string(&ask_record).ok(),
        };

        // Transaction C: persist ask delivery & update `first_prompt_prefix` (if claimed).
        // Definite `DeliveryState::Failed` releases the open unanswered `managed_turns` row so
        // explicit resend via `patmat ask <child>` is never blocked and starts at turn 1!
        let record_delivery_res = {
            let mut store = state.store();
            if claimed_prefix {
                let (as_state, as_err) = match deliv_state {
                    DeliveryState::Delivered => {
                        let _ = store.finish_after_start_state(
                            &child_id,
                            AfterStartMode::FirstPromptPrefix,
                            AfterStartState::Confirmed,
                            None,
                            now_utc_ms(),
                        );
                        (AfterStartState::Confirmed, None)
                    }
                    DeliveryState::Failed => {
                        let reason = host_code.as_deref().or(Some("delivery_failed"));
                        // Definite pre-delivery failure: reset `first_prompt_prefix` back to
                        // `pending` so explicit Turn-1 retry via `patmat ask` preserves preset
                        // prefix and degraded sub-agent context (#27).
                        let _ = store.reset_first_prompt_prefix_to_pending(
                            &child_id,
                            reason,
                            now_utc_ms(),
                        );
                        (AfterStartState::Pending, reason)
                    }
                    _ => {
                        let reason = host_code.as_deref().or(Some("delivery_unknown"));
                        let _ = store.finish_after_start_state(
                            &child_id,
                            AfterStartMode::FirstPromptPrefix,
                            AfterStartState::Unknown,
                            reason,
                            now_utc_ms(),
                        );
                        (AfterStartState::Unknown, reason)
                    }
                };
                if has_preset_first_prompt {
                    result.after_start = Some(AfterStartSummary {
                        mode: AfterStartMode::FirstPromptPrefix,
                        state: as_state.as_str().to_string(),
                        error_code: as_err.map(str::to_string),
                    });
                }
            }
            store.record_ask_delivery_outcome(
                &ask_id,
                &ask_op_id,
                deliv_state,
                exec_state,
                host_code.as_deref(),
                &evidence_json,
                ask_op_state,
                ask_outcome_json.as_deref(),
                now_utc_ms(),
            )
        };

        result.initial_ask_id = Some(ask_id.clone());
        let final_op_state = if let Err(store_err) = record_delivery_res {
            // X3: NEVER silently ignore `record_ask_delivery_outcome` errors or falsely claim
            // `InitialPromptDelivered`. Preserve `ask_id`, `operation_id`, and child address,
            // distinguish host delivery certainty from local SQLite persistence failure, never
            // auto-resend, and strictly set `retry_safe = false`.
            let err_msg = match deliv_state {
                DeliveryState::Delivered => format!(
                    "Host acknowledged initial prompt delivery for sub-agent {child_name} ({child_pane}, ask {ask_id}, turn 1), but persisting the delivery outcome failed: {}. Do NOT resend automatically.",
                    store_err.message
                ),
                DeliveryState::Failed => format!(
                    "Host rejected initial prompt delivery for sub-agent {child_name} ({child_pane}, ask {ask_id}), and persisting the failure outcome also failed: {}. Do NOT resend automatically before checking local state.",
                    store_err.message
                ),
                _ => format!(
                    "Initial prompt delivery for sub-agent {child_name} ({child_pane}, ask {ask_id}, turn 1) had unknown host outcome, and persisting that outcome failed: {}. Do NOT resend automatically.",
                    store_err.message
                ),
            };
            let persist_err = PatmatError::new(ErrorCode::StoreFailure, err_msg)
                .with_stage("store")
                .with_host(host_kind.as_str())
                .with_target(&target_qualified)
                .with_request_id(&ask_id)
                .with_operation_id(spawn_operation_id)
                .with_delivery(deliv_state)
                .with_retry_safe(false)
                .with_next_step(format!(
                    "Do NOT resend automatically. Sub-agent {child_name} ({child_pane}, {child_id}) and ask {ask_id} are preserved; inspect existing results with `patmat result {ask_id} --wait 60` or `patmat result --child {child_name} --wait 60`."
                ))
                .normalized();
            result.stage = Some(SpawnStage::InitialPromptUnknown);
            result.initial_turn = Some(1);
            result.initial_delivery = Some(deliv_state.as_str().to_string());
            result.initial_ask = None;
            result.initial_prompt_error = Some(persist_err);
            let summary_detail = match deliv_state {
                DeliveryState::Delivered => format!(
                    "Started sub-agent {child_name} ({canonical_kind}, pane {child_pane}); host acknowledged turn 1 delivery ({ask_id}), but local persistence failed ({}). Do NOT resend automatically; inspect with `patmat result {ask_id} --wait 60`.",
                    store_err.message
                ),
                DeliveryState::Failed => format!(
                    "Started sub-agent {child_name} ({canonical_kind}, pane {child_pane}); host rejected turn 1 delivery ({ask_id}), and local persistence failed ({}). Do NOT resend automatically before inspecting local state.",
                    store_err.message
                ),
                _ => format!(
                    "Started sub-agent {child_name} ({canonical_kind}, pane {child_pane}); turn 1 delivery ({ask_id}) outcome is unknown and local persistence failed ({}). Do NOT resend automatically; inspect with `patmat result {ask_id} --wait 60`.",
                    store_err.message
                ),
            };
            result.message = append_capacity_and_worktree_notes(
                &summary_detail,
                capacity_summary,
                worktree_warning,
            );
            "unknown"
        } else {
            result.initial_turn = turn_opt;
            match deliv_state {
                DeliveryState::Delivered => {
                    result.stage = Some(SpawnStage::InitialPromptDelivered);
                    result.initial_delivery =
                        Some(DeliveryCertainty::Delivered.as_str().to_string());
                    result.initial_ask = Some(ask_record);
                    result.initial_prompt_error = None;
                    result.message = append_capacity_and_worktree_notes(
                        &format!(
                            "Started sub-agent {child_name} ({canonical_kind}, pane {child_pane}) and delivered turn 1 ({ask_id}). Wait or inspect with `patmat result {ask_id} --wait 60` or `patmat result --child {child_name}`."
                        ),
                        capacity_summary,
                        worktree_warning,
                    );
                }
                DeliveryState::Failed => {
                    result.stage = Some(SpawnStage::InitialPromptFailed);
                    result.initial_delivery = Some(DeliveryCertainty::Failed.as_str().to_string());
                    result.initial_ask = Some(ask_record);
                    result.initial_prompt_error = stage_err;
                    result.message = append_capacity_and_worktree_notes(
                        &format!(
                            "Started sub-agent {child_name} ({canonical_kind}, pane {child_pane}), but initial prompt delivery failed ({ask_id}); sub-agent address is preserved."
                        ),
                        capacity_summary,
                        worktree_warning,
                    );
                }
                _ => {
                    result.stage = Some(SpawnStage::InitialPromptUnknown);
                    result.initial_delivery = Some(DeliveryCertainty::Unknown.as_str().to_string());
                    result.initial_ask = Some(ask_record);
                    result.initial_prompt_error = stage_err;
                    result.message = append_capacity_and_worktree_notes(
                        &format!(
                            "Started sub-agent {child_name} ({canonical_kind}, pane {child_pane}), but initial prompt delivery ({ask_id}, turn 1) could not be confirmed; no automatic retry was performed."
                        ),
                        capacity_summary,
                        worktree_warning,
                    );
                }
            }
            "completed"
        };

        // MF-2: Immediately project Turn 1 compact progress under our already-held `_child_guard`
        // (ZERO `store()` lock held across host I/O, released strictly BEFORE Stage 3b session lock).
        if deliv_state != DeliveryState::Failed {
            let proj_status = match exec_state {
                ExecutionState::Blocked => "blocked",
                ExecutionState::Started => "working",
                ExecutionState::TurnEnded => "idle",
                ExecutionState::Unknown => match result.readiness {
                    SpawnReadiness::Blocked => "blocked",
                    SpawnReadiness::Working => "working",
                    SpawnReadiness::Ready => "idle",
                    _ => "unknown",
                },
            };
            let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                state,
                adapter,
                session,
                &child_id,
                &child_pane,
                proj_status,
                None,
                None,
                None,
                now_utc_ms(),
            );
        }

        (ask_id, deliv_state, final_op_state)
    }; // <-- `_child_guard` dropped strictly BEFORE any `session_reconcile_lock` acquisition!

    // Q14 Stage 3b: if Turn 1 was sent to a clean pre-turn-1 `herdr` `codex` child, await its
    // materialized `herdr:codex` `agent_session` and upgrade `child_instance_id` IN PLACE without
    // relaxing ordinary `ask`'s `identity_unverified` gate.
    if host_kind == HostKind::Herdr
        && canonical_kind == "codex"
        && identity_stage == StartupIdentityStage::CreatedIdentityPending
        && final_deliv_state != DeliveryState::Failed
    {
        if let Ok(Some(upgraded)) =
            adapter.await_herdr_codex_first_session(&child_addr, &active_child_incarnation.value)
        {
            if let Some(ref new_inc) = upgraded.incarnation {
                let sess_lock = state.session_reconcile_lock(session);
                let _sess_guard = sess_lock.lock().unwrap_or_else(|e| e.into_inner());
                let mut store = state.store();
                let _ = store.reconcile_instance(
                    session_id,
                    &child_pane,
                    canonical_kind,
                    new_inc,
                    upgraded.name.as_deref().or(Some(&child_name)),
                    now_utc_ms(),
                    random_16,
                );
                let upgraded_sid =
                    crate::daemon::auto_result::extract_transcript_session_id_from_target(
                        canonical_kind,
                        Some(new_inc),
                        Some(&upgraded.raw),
                    );
                if upgraded_sid.is_some() {
                    let _ = store.update_task_transcript_binding(
                        &linked_ask_id,
                        upgraded_sid.as_deref(),
                        None,
                        None,
                        None,
                        now_utc_ms(),
                    );
                }
                result.identity_stage = Some(StartupIdentityStage::IdentityVerifiedNotReady);
                if result.readiness == SpawnReadiness::IdentityPending {
                    result.readiness = match upgraded.status.as_str() {
                        "working" => SpawnReadiness::Working,
                        "blocked" => SpawnReadiness::Blocked,
                        _ => SpawnReadiness::Unknown,
                    };
                }
            }
        }
    }

    persist_spawn_result(result, final_op_state, Some(&linked_ask_id));
    state.waiters.notify_ask(&linked_ask_id);
}

fn append_capacity_and_worktree_notes(
    base_message: &str,
    capacity: &SpawnCapacitySummary,
    worktree_warning: Option<&str>,
) -> String {
    let mut out = format!("{base_message} {}", capacity.summary_line());
    if let Some(w) = worktree_warning {
        out.push_str("\nWarning: ");
        out.push_str(w);
    }
    out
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
