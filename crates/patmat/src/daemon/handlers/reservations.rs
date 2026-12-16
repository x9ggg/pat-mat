//! Spawn concurrency reservation helpers, read-only filesystem worktree probe, and manual
//! orphan reservation release handler (`release_reservation`, Phase 2 Issue #31).
//!
//! Hard safety invariants:
//! - Read-only Git worktree resolution NEVER runs `git` subprocesses and NEVER creates, modifies,
//!   or deletes any directory or worktree.
//! - Manual orphan cleanup (`handle_release_reservation`) NEVER terminates, kills, or closes any
//!   host pane/tab/terminal; it only inspects live host state read-only and releases the SQLite
//!   quota reservation once verified safe (or explicitly `--force`d for orphan/unverified states).
//! - Live peer parents CANNOT release another live parent's reservations (`NotParent`, exit 9).

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use patmat_core::error::{ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, is_id, validate_opaque_id};
use patmat_core::worktree::{GitPathProbe, WorktreeIdentity, resolve_worktree_identity};
use patmat_host::{HostAgent, TransientLiveAgent};
use patmat_proto::{
    OrdinaryParams, ReleaseReservationArgs, ReleaseReservationResult, RpcError,
    SpawnCapacitySummary, SpawnReservationSummary, rpc_code,
};
use patmat_store::{
    OperationReservation, SpawnCapacitySnapshot, SpawnReservationRecord, SpawnReservationState,
};
use serde_json::{Value, json};

use crate::daemon::handlers::card::load_patmat_config_or_warn;
use crate::daemon::handlers::isolation;
use crate::daemon::state::DaemonState;
use crate::sys::{PeerCreds, now_utc_ms, random_16};

/// Maximum bytes read from `.git` pointer or `commondir` files during read-only worktree probing.
const MAX_GIT_POINTER_BYTES: u64 = 8 * 1024;

/// Resolve canonical `(project_root, worktree_root, is_git_worktree)` from `cwd` via read-only
/// filesystem metadata & bounded file reads (ZERO subprocesses, NEVER mutates worktrees).
pub fn resolve_worktree_identity_fs(cwd: &str) -> Result<WorktreeIdentity, PatmatError> {
    let mut canon = |p: &Path| canonicalize_best_effort(p);
    let mut probe = |p: &Path| probe_git_path_readonly(p);
    resolve_worktree_identity(cwd, &mut canon, &mut probe)
}

fn lexical_normalize_fs(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if out.file_name().is_some() {
                    out.pop();
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let normalized = lexical_normalize_fs(path);
    if let Ok(canon) = fs::canonicalize(&normalized) {
        return canon;
    }
    let mut existing = normalized.as_path();
    let mut suffix: Vec<&OsStr> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(existing) {
            let mut full = canon;
            for seg in suffix.into_iter().rev() {
                full.push(seg);
            }
            return lexical_normalize_fs(&full);
        }
        match (existing.file_name(), existing.parent()) {
            (Some(name), Some(parent)) => {
                suffix.push(name);
                existing = parent;
            }
            _ => return normalized,
        }
    }
}

fn probe_git_path_readonly(path: &Path) -> GitPathProbe {
    let Ok(meta) = fs::metadata(path) else {
        return GitPathProbe::NotFound;
    };
    if meta.is_dir() {
        return GitPathProbe::Dir;
    }
    if meta.is_file() {
        if let Ok(file) = fs::File::open(path) {
            let mut limited = file.take(MAX_GIT_POINTER_BYTES);
            let mut buf = String::new();
            if limited.read_to_string(&mut buf).is_ok() {
                return GitPathProbe::File(buf);
            }
        }
    }
    GitPathProbe::NotFound
}

/// Convert a store [`SpawnCapacitySnapshot`] into the IPC [`SpawnCapacitySummary`] wire type.
pub fn to_capacity_summary(snap: &SpawnCapacitySnapshot) -> SpawnCapacitySummary {
    SpawnCapacitySummary {
        parent_used: snap.parent_used,
        parent_limit: snap.parent_limit,
        parent_remaining: snap.parent_remaining,
        global_used: snap.global_used,
        global_limit: snap.global_limit,
        global_remaining: snap.global_remaining,
        orphan_count: snap.orphan_count,
        scope: SpawnCapacitySummary::SCOPE_PATMAT_SUBAGENTS_ONLY.to_string(),
    }
}

/// Convert a store [`SpawnReservationRecord`] into a wire [`SpawnReservationSummary`], enriching
/// ownership and optional same-session live host observation without mutating host state.
pub fn to_reservation_summary(
    rec: &SpawnReservationRecord,
    parent_ended: bool,
    caller_instance_id: Option<&str>,
    caller_session_id: Option<&str>,
    live_agents: Option<&[HostAgent]>,
    transient_live: Option<&[TransientLiveAgent]>,
) -> SpawnReservationSummary {
    let owned_by_caller = caller_instance_id.is_some_and(|cid| cid == rec.parent_instance_id);
    let live_on_host = match (rec.pane_id.as_deref(), caller_session_id, live_agents) {
        (None, _, _) => Some(false),
        (Some(pane), Some(csid), Some(agents)) if csid == rec.session_id => {
            let in_agents = agents.iter().any(|a| a.pane_id == pane);
            let in_transient =
                transient_live.is_some_and(|tl| tl.iter().any(|t| t.pane_id == pane));
            Some(in_agents || in_transient)
        }
        _ => None,
    };
    SpawnReservationSummary {
        reservation_id: rec.reservation_id.clone(),
        operation_id: rec.operation_id.clone(),
        parent_instance_id: rec.parent_instance_id.clone(),
        session_id: rec.session_id.clone(),
        child_instance_id: rec.child_instance_id.clone(),
        pane_id: rec.pane_id.clone(),
        kind: rec.kind.clone(),
        worktree_root: rec.worktree_root.clone(),
        is_write_task: rec.is_write_task,
        state: rec.state.as_str().to_string(),
        created_at: rec.created_at,
        updated_at: rec.updated_at,
        owned_by_caller,
        parent_ended,
        live_on_host,
    }
}

/// Decide whether a `HostAdapter::spawn()` error proves that NO surviving sub-agent was left on
/// the host (definitely not created, confirmed exited immediately, or cleaned up mis-parented
/// terminal) so the `spawn_reservations` slot may be safely released.
///
/// Any uncertain/partial error (timeout, `OperationUnknown`, `CannotVerify` `Busy`, `hc run`
/// succeeded then read-back failed, mid-start `HostUnavailable`) returns `false` so the
/// reservation transitions to `orphan` and remains visible for manual inspection & cleanup.
pub fn should_release_reservation_on_spawn_error(err: &PatmatError) -> bool {
    // Strictly read-only queries executed BEFORE any tab/terminal creation (`herdr pane get`,
    // `hc roster`) can NEVER leave a surviving child terminal on the host — even on timeout!
    if err.message.starts_with("Failed to look up your pane:")
        || (err.message.starts_with("herdr pane get ")
            && err.message.contains("missing workspace_id"))
        || err.message.starts_with("Failed to read the roster")
    {
        return true;
    }

    let msg_lower = err.message.to_ascii_lowercase();
    if msg_lower.contains("timed out") || msg_lower.contains("timeout") {
        return false;
    }
    if err.message.starts_with("Started ")
        || err.message.contains("hc run returned malformed JSON")
        || err.message.contains("hc run response missing")
    {
        return false;
    }

    match err.code {
        // Confirmed immediate exit (host reported non-live or closed tab after immediate exit).
        ErrorCode::TargetGone => true,
        // Definite pre-creation rejection (name conflict, invalid arg/kind, binary missing).
        ErrorCode::OperationConflict
        | ErrorCode::InvalidArgument
        | ErrorCode::UnsupportedKind
        | ErrorCode::ClientUnsupported
        | ErrorCode::BinaryMissing => true,
        // `hc` native parent mismatch cleans up (`kill` + `rm`) the misparented terminal.
        ErrorCode::CapabilityUnverified => err.message.contains("native parent"),
        // `agent_pane_busy` releases ONLY when host adapter proved agent did NOT start (`retry_safe = true`).
        ErrorCode::Busy => err.retry_safe,
        // Uncertain or unknown launch outcomes MUST keep reservation occupied as `orphan`.
        ErrorCode::OperationUnknown | ErrorCode::DeliveryUnknown | ErrorCode::WaitTimeout => false,
        // Pre-launch `herdr` tab create non-timeout failures happen strictly before `agent start`.
        ErrorCode::HostUnavailable | ErrorCode::HostUnsupported => {
            err.message.starts_with("Failed to create a new tab:")
                || err.message.starts_with("herdr tab create response missing")
        }
        // Explicit host permission rejection before start.
        ErrorCode::NotAuthorized => err.message.starts_with("Failed to start "),
        _ => false,
    }
}

/// Handle IPC `release_reservation`: manual inspection and quota release for unreleased orphan /
/// `unverified_identity` / `persist_failed` / absent-child reservations (Phase 2 #31).
///
/// NEVER kills, closes, or mutates any host terminal.
pub fn handle_release_reservation(
    state: &DaemonState,
    peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: OrdinaryParams<ReleaseReservationArgs> =
        serde_json::from_value(params).map_err(|e| {
            RpcError::new(
                rpc_code::INVALID_PARAMS,
                format!("invalid release_reservation parameters: {e}"),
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
                    "release_reservation requires a client-generated operation_id",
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

    let reservation_id = parsed.args.reservation_id.trim();
    if reservation_id.is_empty() || reservation_id.starts_with('-') {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid reservation_id: {reservation_id}"),
            )
            .with_stage("validation")
            .with_host(host_kind.as_str()),
        ));
    }
    validate_opaque_id(reservation_id)
        .map_err(|e| RpcError::application(&e.with_host(host_kind.as_str())))?;

    // 1. Verify caller identity against live host evidence (NO SQLite lock held).
    let now = now_utc_ms();
    let adapter = state.adapter(host_kind);
    let caller = adapter
        .identify_caller(&parsed.caller, peer.pid, now)
        .map_err(|e| RpcError::application(&e))?;

    let (Some(caller_pane), Some(caller_agent)) = (caller.pane_id.clone(), caller.agent.clone())
    else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::IdentityUnverified,
                "Cannot verify caller agent identity; releasing a spawn reservation requires a live verified agent caller.",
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
                    "Caller agent at {caller_pane} lacks verified incarnation evidence (Q11); cannot authorize reservation cleanup."
                ),
            )
            .with_stage("identity")
            .with_host(host_kind.as_str())
            .with_target(&caller_pane),
        ));
    };

    // 2. Reconcile caller session & instance under `session_reconcile_lock`.
    let (sess_rec, caller_rec, archived_during_reconcile) = {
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
        let (caller_rec, archived) = store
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
        (sess_rec, caller_rec, archived)
    };
    for ask_id in archived_during_reconcile {
        state.waiters.notify_ask(&ask_id);
    }

    let canonical_args = json!({
        "host": host_kind.as_str(),
        "session_id": sess_rec.session_id,
        "caller_instance_id": caller_rec.instance_id,
        "reservation_id": reservation_id,
        "force": parsed.args.force,
    });
    let canonical_bytes = serde_json::to_vec(&canonical_args)
        .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

    // 3. Fast idempotent replay check & ADR 0006 sub-agent exclusion.
    {
        let store = state.store();
        if let Some(OperationReservation::Replay {
            state: op_state,
            outcome_json,
            ..
        }) = store
            .check_operation_replay(
                &operation_id,
                &caller_rec.instance_id,
                "release_reservation",
                &canonical_bytes,
            )
            .map_err(|e| RpcError::application(&e))?
        {
            return replay_release_outcome(
                &operation_id,
                &op_state,
                outcome_json.as_deref(),
                host_kind,
            );
        }

        isolation::ensure_can_spawn(&store, &caller_rec.instance_id, host_kind)
            .map_err(|e| RpcError::application(&e))?;
    }

    // 4. Inspect reservation & perform read-only host roster check (ZERO host kills/closes!).
    let detail = {
        let store = state.store();
        store
            .get_spawn_reservation(reservation_id)
            .map_err(|e| RpcError::application(&e))?
    };
    let Some(detail) = detail else {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::TargetNotFound,
                format!(
                    "Spawn reservation {reservation_id} was not found. Run `patmat who --orphans` to list unreleased reservations."
                ),
            )
            .with_stage("resolution")
            .with_host(host_kind.as_str())
            .with_target(reservation_id),
        ));
    };

    let rec = &detail.record;
    if rec.released_at.is_some() || rec.state == SpawnReservationState::Released {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::TargetGone,
                format!("Spawn reservation {reservation_id} is already released."),
            )
            .with_stage("state")
            .with_host(host_kind.as_str())
            .with_target(reservation_id),
        ));
    }

    // Authorization: a live parent's reservation can ONLY be released by that parent.
    // Once the owning parent has ended (`parent_ended == true`), a verified Main Agent may clean
    // up its orphan reservation to recover global concurrency capacity.
    let owned_by_caller = rec.parent_instance_id == caller_rec.instance_id;
    let same_session = rec.session_id == sess_rec.session_id;
    if !owned_by_caller {
        if !detail.parent_ended {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::NotParent,
                    format!(
                        "Reservation {reservation_id} belongs to another live parent agent ({}); only that parent can release it.",
                        rec.parent_instance_id
                    ),
                )
                .with_stage("authorization")
                .with_host(host_kind.as_str())
                .with_target(reservation_id),
            ));
        }
        if !rec.state.is_orphan_or_attention() && !detail.child_ended && !parsed.args.force {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "Reservation {reservation_id} (state={}) belonged to ended parent {}; inspect the host before releasing with --force.",
                        rec.state.as_str(),
                        rec.parent_instance_id
                    ),
                )
                .with_stage("state")
                .with_host(host_kind.as_str())
                .with_target(reservation_id)
                .with_recovery(ErrorRecovery::NeedsUser),
            ));
        }
    }

    if rec.state.is_in_flight() {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::ChildWorking,
                format!(
                    "Reservation {reservation_id} is currently in-flight ({}); wait for spawn to complete before releasing.",
                    rec.state.as_str()
                ),
            )
            .with_stage("state")
            .with_host(host_kind.as_str())
            .with_target(reservation_id),
        ));
    }

    // Read-only live roster snapshot observation for same-session reservations (NEVER kills anything).
    // Includes `transient_live` (e.g. `hc` agent temporarily running a foreground shell command) so
    // transient shell runs are never misclassified as absent.
    let host_pane_still_live: Option<bool> = match rec.pane_id.as_deref() {
        None => Some(false),
        Some(pane) if same_session => {
            match adapter.roster_snapshot(&caller.session, now_utc_ms()) {
                Ok(snap) => Some(
                    snap.agents.iter().any(|a| a.pane_id == pane)
                        || snap.transient_live.iter().any(|t| t.pane_id == pane),
                ),
                Err(_) => None,
            }
        }
        Some(_) => None,
    };

    // Active verified live children (whose original instance has NOT ended) MUST be closed via
    // `patmat dismiss <name>`, not quota-only release — including when host live status is
    // unobservable (`None`, e.g., cross-session or transient roster failure), so `--force` can
    // never bypass live-child protection.
    if rec.state == SpawnReservationState::Active
        && !detail.child_ended
        && host_pane_still_live != Some(false)
    {
        let target_hint = rec.pane_id.as_deref().unwrap_or(reservation_id);
        let msg = if host_pane_still_live == Some(true) {
            format!(
                "Reservation {reservation_id} tracks live sub-agent on {target_hint}; use `patmat dismiss {target_hint}` instead of releasing only the reservation."
            )
        } else {
            format!(
                "Reservation {reservation_id} tracks active sub-agent on {target_hint} whose host status could not be confirmed absent; use `patmat dismiss {target_hint}` or confirm it has exited before releasing only the reservation."
            )
        };
        return Err(RpcError::application(
            &PatmatError::new(ErrorCode::ChildWorking, msg)
                .with_stage("protection")
                .with_host(host_kind.as_str())
                .with_target(target_hint)
                .with_next_step(format!(
                    "Run `patmat dismiss {target_hint}` (or `patmat dismiss --force {target_hint}` if still working)."
                )),
        ));
    }

    // If an orphan/unverified/persist_failed pane is still present on the host (or cross-session
    // state is unobservable), require explicit `--force` so the user inspects first.
    if host_pane_still_live == Some(true) && !parsed.args.force {
        let pane = rec.pane_id.as_deref().unwrap_or("unknown");
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "Terminal {pane} for reservation {reservation_id} (state={}) is still present on the host; pat&mat never auto-kills unverified or orphan terminals.",
                    rec.state.as_str()
                ),
            )
            .with_stage("protection")
            .with_host(host_kind.as_str())
            .with_target(pane)
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false)
            .with_next_step(format!(
                "Inspect or manually close terminal {pane}, then rerun `patmat dismiss --reservation {reservation_id}` (or add `--force` to release only the quota slot without closing {pane})."
            )),
        ));
    }

    if host_pane_still_live.is_none() && !parsed.args.force {
        return Err(RpcError::application(
            &PatmatError::new(
                ErrorCode::OperationConflict,
                format!(
                    "Cannot confirm whether terminal {} for reservation {reservation_id} is still live on its host session.",
                    rec.pane_id.as_deref().unwrap_or("(unknown)")
                ),
            )
            .with_stage("protection")
            .with_host(host_kind.as_str())
            .with_target(reservation_id)
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false)
            .with_next_step(format!(
                "Inspect the target session manually, then rerun `patmat dismiss --reservation {reservation_id} --force` to release only the quota slot."
            )),
        ));
    }

    // 5. Reserve `operation_id` and atomically commit manual reservation release in SQLite.
    let (cfg, cfg_warn) = load_patmat_config_or_warn(&state.paths);
    let mut warnings = Vec::new();
    if let Some(w) = cfg_warn {
        warnings.push(w);
    }
    if host_pane_still_live == Some(true) {
        if let Some(ref pane) = rec.pane_id {
            warnings.push(format!(
                "Released quota reservation {reservation_id} without terminating host terminal {pane}; inspect or close {pane} manually if no longer needed."
            ));
        }
    }

    let op_res = {
        let mut store = state.store();
        store
            .reserve_operation(
                &operation_id,
                &caller_rec.instance_id,
                "release_reservation",
                &canonical_bytes,
                now_utc_ms(),
            )
            .map_err(|e| RpcError::application(&e))?
    };
    if let OperationReservation::Replay {
        state: op_state,
        outcome_json,
        ..
    } = op_res
    {
        return replay_release_outcome(
            &operation_id,
            &op_state,
            outcome_json.as_deref(),
            host_kind,
        );
    }

    let mark_child_ended = detail.child_ended || host_pane_still_live == Some(false);
    let release_now = now_utc_ms();

    // Compute post-release capacity preview and commit atomically.
    let (result, archived_asks) = {
        let mut store = state.store();
        let pre_cap = store
            .get_spawn_capacity(Some(&caller_rec.instance_id), &cfg.concurrency)
            .map_err(|e| RpcError::application(&e))?;
        let mut projected_cap = pre_cap.clone();
        projected_cap.global_used = projected_cap.global_used.saturating_sub(1);
        projected_cap.global_remaining = cfg
            .concurrency
            .max_global
            .saturating_sub(projected_cap.global_used);
        if owned_by_caller {
            projected_cap.parent_used = projected_cap.parent_used.saturating_sub(1);
        }
        projected_cap.parent_remaining = cfg
            .concurrency
            .max_per_parent
            .saturating_sub(projected_cap.parent_used)
            .min(projected_cap.global_remaining);
        if rec.state.is_orphan_or_attention() {
            projected_cap.orphan_count = projected_cap.orphan_count.saturating_sub(1);
        }
        let cap_summary = to_capacity_summary(&projected_cap);
        let pane_note = match (rec.pane_id.as_deref(), host_pane_still_live) {
            (Some(p), Some(true)) => {
                format!(" (host terminal {p} was NOT closed; close it manually if unneeded)")
            }
            (Some(p), Some(false)) => format!(" (pane {p} not live on host)"),
            (Some(p), None) => format!(" (pane {p} untouched on other session)"),
            (None, _) => String::new(),
        };
        let message = format!(
            "Released spawn reservation {reservation_id} (previous state: {}){pane_note}. {}",
            rec.state.as_str(),
            cap_summary.summary_line()
        );
        let mut res_payload = ReleaseReservationResult {
            operation_id: operation_id.clone(),
            reservation_id: reservation_id.to_string(),
            previous_state: rec.state.as_str().to_string(),
            pane_id: rec.pane_id.clone(),
            host_pane_still_live,
            host_terminated: false,
            capacity: cap_summary,
            message,
            warnings: warnings.clone(),
        };
        let outcome_json = serde_json::to_string(&res_payload)
            .map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))?;

        let (released, archived) = store
            .commit_manual_reservation_release(
                reservation_id,
                &operation_id,
                &outcome_json,
                mark_child_ended,
                release_now,
            )
            .map_err(|e| RpcError::application(&e))?;
        if !released {
            return Err(RpcError::application(
                &PatmatError::new(
                    ErrorCode::TargetGone,
                    format!("Spawn reservation {reservation_id} is already released."),
                )
                .with_stage("state")
                .with_host(host_kind.as_str())
                .with_target(reservation_id),
            ));
        }

        // Refresh exact post-commit capacity from SQLite.
        if let Ok(actual_cap) =
            store.get_spawn_capacity(Some(&caller_rec.instance_id), &cfg.concurrency)
        {
            let actual_summary = to_capacity_summary(&actual_cap);
            res_payload.message = format!(
                "Released spawn reservation {reservation_id} (previous state: {}){pane_note}. {}",
                rec.state.as_str(),
                actual_summary.summary_line()
            );
            res_payload.capacity = actual_summary;
            if let Ok(refreshed_json) = serde_json::to_string(&res_payload) {
                let _ = store.finish_operation(
                    &operation_id,
                    "completed",
                    None,
                    Some(&refreshed_json),
                    now_utc_ms(),
                );
            }
        }
        (res_payload, archived)
    };

    if let Some(ref child_id) = rec.child_instance_id {
        state.prompts.observe_unblocked(child_id, release_now);
    }
    for ask_id in archived_asks {
        state.waiters.notify_ask(&ask_id);
    }

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}

fn replay_release_outcome(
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
                "release_reservation operation {operation_id} is already in state '{op_state}'."
            ),
        )
        .with_stage("admission")
        .with_host(host_kind.as_str())
        .with_operation_id(operation_id),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_core::host::spawn_exited_immediately_error;

    #[test]
    fn spawn_error_release_classification_is_fail_closed_for_unknown_outcomes() {
        // Definite release cases (never created or confirmed exited/cleaned up):
        assert!(should_release_reservation_on_spawn_error(
            &spawn_exited_immediately_error(HostKind::Herdr, "claude", "w1:p9")
        ));
        assert!(should_release_reservation_on_spawn_error(
            &spawn_exited_immediately_error(HostKind::Hc, "claude", "t9")
        ));
        assert!(should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::OperationConflict,
                "Failed to start claude: agent_name_taken"
            )
        ));
        assert!(should_release_reservation_on_spawn_error(
            &PatmatError::new(ErrorCode::Busy, "Failed to start claude: agent_pane_busy")
                .with_retry_safe(true)
        ));
        assert!(should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::HostUnavailable,
                "Failed to look up your pane: herdr timed out after 5s"
            )
            .with_target("w1:p1")
        ));
        assert!(should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::HostUnsupported,
                "herdr pane get w1:p1 missing workspace_id"
            )
        ));
        assert!(should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::HostUnavailable,
                "Failed to read the roster: hc timed out after 5s"
            )
        ));
        assert!(should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::HostUnavailable,
                "Failed to create a new tab: boom"
            )
        ));
        assert!(!should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::HostUnavailable,
                "Failed to create a new tab: herdr timed out after 10s"
            )
        ));
        assert!(should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::CapabilityUnverified,
                "hc run created terminal t9 with native parent Some(\"t1\"), expected verified caller t2"
            )
        ));

        // Fail-closed orphan retention cases (may have created a terminal on host):
        assert!(!should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::OperationUnknown,
                "herdr reported agent_pane_busy on new pane w1:p9, and an agent is already present"
            )
        ));
        assert!(!should_release_reservation_on_spawn_error(
            &PatmatError::new(ErrorCode::Busy, "Failed to start claude: agent_pane_busy")
                .with_retry_safe(false)
        ));
        assert!(!should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::HostUnavailable,
                "Started child1, but cannot read it back: timeout"
            )
        ));
        assert!(!should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::HostUnavailable,
                "Failed to start codex: herdr timed out after 55s"
            )
        ));
        assert!(!should_release_reservation_on_spawn_error(
            &PatmatError::new(
                ErrorCode::HostUnsupported,
                "hc run returned malformed JSON: eof"
            )
        ));
    }

    #[test]
    fn to_reservation_summary_treats_transient_live_as_live_on_host() {
        let rec = SpawnReservationRecord {
            reservation_id: "res_00000000000000000000000000000001".into(),
            operation_id: "op_00000000000000000000000000000001".into(),
            parent_instance_id: "i_parent".into(),
            session_id: "s_hc".into(),
            child_instance_id: None,
            pane_id: Some("t9".into()),
            kind: "codex".into(),
            worktree_root: Some("/repo".into()),
            is_write_task: true,
            state: SpawnReservationState::Orphan,
            created_at: 1000,
            updated_at: 1000,
            released_at: None,
        };
        let transient = vec![TransientLiveAgent {
            pane_id: "t9".into(),
            kind: Some("codex".into()),
            incarnation: None,
            foreground_pid: Some(4242),
        }];
        let summary = to_reservation_summary(
            &rec,
            false,
            Some("i_parent"),
            Some("s_hc"),
            Some(&[]),
            Some(&transient),
        );
        assert_eq!(
            summary.live_on_host,
            Some(true),
            "transient_live foreground shell pane must be reported live_on_host=Some(true)"
        );
        let summary_absent = to_reservation_summary(
            &rec,
            false,
            Some("i_parent"),
            Some("s_hc"),
            Some(&[]),
            Some(&[]),
        );
        assert_eq!(summary_absent.live_on_host, Some(false));
    }
}
