//! `card` IPC handler (Issue #7; rulings Q5, Q8, Q11–Q13, Q19, Q20, and board #43 Q1/Q2/Q4).
//!
//! Write sequence (board #43 Q4):
//!   Verify caller (incarnation required) -> Validate CardPatch -> Reserve operation_id (pending)
//!   -> Revalidate live instance -> Execute HostAdapter::update_card (no SQLite lock held)
//!   -> Verify host projection -> Persist current_name & completed op atomically -> Return CardResult.

use patmat_core::address::{
    auto_name_candidates_with_rule, validate_display_name, validate_full_name_for_host,
};
use patmat_core::config::{CardRequirementMode, PatmatConfig, parse_config_toml};
use patmat_core::envelope::sanitize_single_line;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, is_id};
use patmat_core::roster::{
    card_incomplete_error, evaluate_card_completeness, format_missing_card_hint,
};
use patmat_host::{CardPatch, VerifiedInstance};
use patmat_proto::{
    CardArgs, CardResult, ClientKind, OrdinaryParams, RpcError, SessionSummary, rpc_code,
};
use patmat_store::OperationReservation;
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::state::DaemonState;
use crate::paths::{RuntimePaths, read_config_file};
use crate::sys::{PeerCreds, now_utc_ms, random_16};

/// Load and strictly validate `~/.config/patmat/config.toml` (or the isolated test config path
/// under `PATMAT_TEST_MODE=1`) via `#23`'s unified `paths::read_config_file` and
/// `patmat_core::config::parse_config_toml`.
pub fn load_patmat_config(paths: &RuntimePaths) -> Result<PatmatConfig, PatmatError> {
    let cfg_path = paths.config_path();
    let cfg_path_str = cfg_path.to_string_lossy().into_owned();
    let Some(raw) = read_config_file(&cfg_path)? else {
        return Ok(PatmatConfig::default());
    };
    parse_config_toml(&raw).map_err(|e| e.to_patmat_error(Some(&cfg_path_str)))
}

/// Non-blocking config loader for commands that MUST NEVER fail due to config errors
/// (`card`, `me`, `who`, `reply`, `dismiss`).
pub fn load_patmat_config_or_warn(paths: &RuntimePaths) -> (PatmatConfig, Option<String>) {
    match load_patmat_config(paths) {
        Ok(cfg) => (cfg, None),
        Err(err) => (PatmatConfig::default(), Some(err.message)),
    }
}

/// Evaluate `[card]` completeness policy before admitting a new collaboration action
/// (`ask`, `tell`, or `spawn`).
///
/// - `CardRequirementMode::Warn` (default): never blocks; returns a hint warning when `name` or
///   `role` is missing.
/// - `CardRequirementMode::Strict`: fails closed with `ErrorCode::CardIncomplete` (exit 11)
///   before any host delivery/spawn or SQLite admission.
/// - `CardRequirementMode::Off`: returns no warnings and does not block.
///
/// NEVER invoked by `reply`, `me`, `who`, `find`, `card`, `result`, `doctor`, or `dismiss`.
pub fn evaluate_collab_card_policy(
    paths: &RuntimePaths,
    caller_agent_raw: &Value,
    action: &str,
    host: &str,
) -> Result<(PatmatConfig, Vec<String>), PatmatError> {
    let cfg = load_patmat_config(paths)?;
    let card = evaluate_card_completeness(caller_agent_raw);
    if card.complete {
        return Ok((cfg, Vec::new()));
    }
    match cfg.card.require_on_collaborate {
        CardRequirementMode::Strict => Err(card_incomplete_error(&card, action, host)),
        CardRequirementMode::Warn => {
            let mut warnings = Vec::new();
            if let Some(hint) = format_missing_card_hint(&card) {
                warnings.push(hint);
            }
            Ok((cfg, warnings))
        }
        CardRequirementMode::Off => Ok((cfg, Vec::new())),
    }
}

pub fn handle_card(
    state: &DaemonState,
    client_kind: ClientKind,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<CardArgs> = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid card parameters: {e}"),
        )
    })?;

    let _mut_guard = state
        .try_enter_mutation()
        .map_err(|e| RpcError::application(&e))?;

    let Some(op_id) = parsed.operation_id.as_deref() else {
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::InvalidArgument, "card requires an operation_id")
                .with_stage("admission"),
        ));
    };
    if !is_id(IdKind::Operation, op_id) {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {op_id}"),
            )
            .with_stage("admission"),
        ));
    }

    let Some(host_kind) = parsed.caller.host else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::NotInHost,
                "Not inside herdr or the Herdr app (neither HERDR_ENV=1 nor HC_TERMINAL_ID is set). Start this agent inside one of them, then try again.",
            )
            .with_stage("identity"),
        ));
    };

    // 1. Validate CardPatch inputs before touching host or store.
    let validated_full_name = match parsed.args.full_name.as_deref() {
        Some(n) => {
            validate_full_name_for_host(n, host_kind).map_err(|e| RpcError::application(&e))?;
            Some(n.to_string())
        }
        None => None,
    };
    let validated_short = match parsed.args.name.as_deref() {
        Some(raw) => {
            let clean = sanitize_single_line(raw).map_err(|e| RpcError::application(&e))?;
            validate_display_name(&clean).map_err(|e| RpcError::application(&e))?;
            Some(if clean.is_empty() { None } else { Some(clean) })
        }
        None => None,
    };
    let validated_role = match parsed.args.role.as_deref() {
        Some(raw) => {
            let clean = sanitize_single_line(raw).map_err(|e| RpcError::application(&e))?;
            Some(if clean.is_empty() { None } else { Some(clean) })
        }
        None => None,
    };
    let validated_doing = match parsed.args.doing.as_deref() {
        Some(raw) => {
            let clean = sanitize_single_line(raw).map_err(|e| RpcError::application(&e))?;
            Some(if clean.is_empty() { None } else { Some(clean) })
        }
        None => None,
    };

    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);

    // 2. Verify caller identity & require verified incarnation (board #43 Q1).
    let caller = match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
        Some(res) => res,
        None => adapter.identify_caller(&parsed.caller, peer.pid, now),
    }
    .map_err(|e| RpcError::application(&e))?;
    let Some(caller_pane) = caller.pane_id.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "caller pane could not be verified for card update",
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    let Some(caller_agent) = caller.agent.clone() else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("no verified agent is running in {caller_pane}"),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };
    let Some(caller_inc) = caller_agent
        .identity_verified
        .then(|| caller_agent.incarnation.clone())
        .flatten()
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "caller in {caller_pane} lacks verified agent incarnation evidence; card update refused"
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str()),
        ));
    };

    // 3. Reconcile workspace session & caller instance in SQLite (no host call held).
    let caller_inst = {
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
        store
            .reconcile_instance(
                &sess_rec.session_id,
                &caller_pane,
                &caller_agent.kind,
                &caller_inc,
                caller_agent.name.as_deref(),
                now,
                random_16,
            )
            .map_err(|e| RpcError::application(&e))?
    };

    // 4. Serialize per-instance mutations without holding SQLite across host calls.
    let inst_lock = state.instance_locks.lock_for(&caller_inst.instance_id);
    let _inst_guard = inst_lock.lock().unwrap_or_else(|e| e.into_inner());

    // 5. Reserve operation_id (commit pending) before any external host mutation.
    let canonical_args = serde_json::to_vec(&parsed.args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;
    let reservation = {
        let mut store = state.store();
        store
            .reserve_operation(
                op_id,
                &caller_inst.instance_id,
                "card",
                &canonical_args,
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
        return replay_card_outcome(op_id, &op_state, outcome_json.as_deref(), host_kind);
    }

    // 6. Revalidate live caller instance immediately before mutating host metadata.
    let fresh =
        match match dsh::identify_caller_if_dsh(state, &parsed.caller, peer.pid, client_kind) {
            Some(res) => res,
            None => adapter.identify_caller(&parsed.caller, peer.pid, now),
        } {
            Ok(c) => c,
            Err(e) => {
                finish_card_error(state, op_id, "failed", &e, now);
                return Err(RpcError::application(&e));
            }
        };
    let same_live = fresh.pane_id.as_deref() == Some(caller_pane.as_str())
        && fresh.agent.as_ref().is_some_and(|a| {
            a.identity_verified
                && a.kind == caller_agent.kind
                && a.incarnation.as_ref() == Some(&caller_inc)
        });
    if !same_live {
        let err = PatmatError::new(
            ErrorCode::StaleInstance,
            format!("caller instance in {caller_pane} changed before card update"),
        )
        .with_stage("identity")
        .with_host(host_kind.as_str())
        .with_operation_id(op_id);
        finish_card_error(state, op_id, "failed", &err, now);
        return Err(RpcError::application(&err));
    }
    let live_agent = fresh.agent.unwrap();

    // 7. Execute HostAdapter::update_card (NO SQLite transaction held).
    //    `card` MUST NEVER be blocked by config errors or strict card mode (#21 AC3).
    let (cfg, cfg_warn) = load_patmat_config_or_warn(&state.paths);
    let home = std::env::var("HOME").ok();
    let agent_cwd = live_agent
        .raw
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or(parsed.caller.cwd.as_deref());
    let patch = CardPatch {
        full_name: validated_full_name.clone(),
        current_name: live_agent.name.clone(),
        short: validated_short.clone(),
        role: validated_role.clone(),
        doing: validated_doing.clone(),
        auto_name_candidates: auto_name_candidates_with_rule(
            agent_cwd,
            home.as_deref(),
            &live_agent.kind,
            cfg.naming.default_full_name,
        ),
        codex_thread_id: if host_kind == HostKind::Herdr {
            parsed.caller.thread_id.clone()
        } else {
            None
        },
        now_ms: now,
    };
    let verified = VerifiedInstance {
        instance_id: caller_inst.instance_id.clone(),
        session: caller.session.clone(),
        pane_id: caller_pane.clone(),
        kind: live_agent.kind.clone(),
        incarnation: caller_inc.clone(),
    };

    let updated = match match dsh::update_card_if_dsh(state, &verified, &patch) {
        Some(res) => res,
        None => adapter.update_card(&verified, &patch),
    } {
        Ok(a) => a,
        Err(e) => {
            let definitive_failure = matches!(
                e.code,
                ErrorCode::InvalidArgument
                    | ErrorCode::OperationConflict
                    | ErrorCode::TargetNotFound
                    | ErrorCode::Blocked
                    | ErrorCode::CapabilityUnverified
            );
            if definitive_failure {
                let err = e.with_operation_id(op_id);
                finish_card_error(state, op_id, "failed", &err, now);
                return Err(RpcError::application(&err));
            }
            let unknown_err = PatmatError::new(
                ErrorCode::OperationUnknown,
                format!("card update outcome is unknown: {}", e.message),
            )
            .with_stage("card")
            .with_host(host_kind.as_str())
            .with_operation_id(op_id)
            .with_next_step("Inspect the roster with patmat who before retrying.");
            finish_card_error(state, op_id, "unknown", &unknown_err, now);
            return Err(RpcError::application(&unknown_err));
        }
    };

    // 8. Verify host projection matches the requested update.
    let projected_name = updated
        .name
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| validated_full_name.clone())
        .unwrap_or_else(|| caller_pane.clone());
    if updated.pane_id != caller_pane
        || validated_full_name
            .as_deref()
            .is_some_and(|want| projected_name != want)
    {
        let err = PatmatError::new(
            ErrorCode::OperationUnknown,
            format!("host projection for {caller_pane} did not confirm the requested card update"),
        )
        .with_stage("card")
        .with_host(host_kind.as_str())
        .with_operation_id(op_id);
        finish_card_error(state, op_id, "unknown", &err, now);
        return Err(RpcError::application(&err));
    }

    let tokens = updated.raw.get("tokens");
    let projected_short = token_non_empty(tokens, "short");
    let projected_role = token_non_empty(tokens, "role");
    let projected_doing = token_non_empty(tokens, "doing");

    let mut warnings = Vec::new();
    if let Some(w) = cfg_warn {
        warnings.push(w);
    }

    let result = CardResult {
        operation_id: op_id.to_string(),
        instance_id: Some(caller_inst.instance_id.clone()),
        pane_id: caller_pane,
        full_name: projected_name.clone(),
        short: projected_short,
        role: projected_role,
        doing: projected_doing,
        agent: updated.raw,
        session: SessionSummary {
            host: caller.session.host,
            name: Some(caller.session.session_name),
            endpoint: Some(caller.session.endpoint),
        },
        warnings,
    };
    let outcome_json = serde_json::to_string(&result)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    // 9. Persist updated `current_name` and completed operation atomically in SQLite.
    {
        let mut store = state.store();
        if let Err(e) = store.complete_card_update(
            op_id,
            &caller_inst.instance_id,
            &projected_name,
            &outcome_json,
            now_utc_ms(),
        ) {
            let store_err = PatmatError::new(
                ErrorCode::StoreFailure,
                format!(
                    "failed to commit card update after host projection: {}",
                    e.message
                ),
            )
            .with_stage("store")
            .with_host(host_kind.as_str())
            .with_operation_id(op_id)
            .with_next_step("The host card may already be updated; check with patmat who.");
            return Err(RpcError::application(&store_err));
        }
    }

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn token_non_empty(tokens: Option<&Value>, key: &str) -> Option<String> {
    tokens?
        .get(key)?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn finish_card_error(
    state: &DaemonState,
    op_id: &str,
    op_state: &str,
    err: &PatmatError,
    now_ms: i64,
) {
    let err_json = Some(err.to_persisted_json().to_string());
    let mut store = state.store();
    let _ = store.finish_operation(op_id, op_state, None, err_json.as_deref(), now_ms);
}

fn replay_card_outcome(
    op_id: &str,
    op_state: &str,
    outcome_json: Option<&str>,
    host_kind: HostKind,
) -> Result<Value, RpcError> {
    if op_state == "completed" {
        if let Some(json) = outcome_json {
            if let Ok(res) = serde_json::from_str::<CardResult>(json) {
                return serde_json::to_value(res)
                    .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()));
            }
        }
    }
    if op_state == "failed" {
        if let Some(json) = outcome_json {
            if let Ok(err) = serde_json::from_str::<PatmatError>(json) {
                return Err(RpcError::application(&err));
            }
        }
    }
    Err(RpcError::application(
        &PatmatError::new(
            ErrorCode::OperationUnknown,
            format!("card operation {op_id} is in {op_state} state; outcome is unknown"),
        )
        .with_stage("card")
        .with_host(host_kind.as_str())
        .with_operation_id(op_id)
        .with_next_step("Check the current card with patmat who before retrying."),
    ))
}
