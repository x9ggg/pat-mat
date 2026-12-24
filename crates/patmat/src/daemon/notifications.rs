//! Centralized durable, input-protected, exact-generation notification delivery engine
//! (Phase 3 FIX-10 / SPEC-7).
//!
//! Responsibilities:
//! - Single source of truth for delivering all initiator notification kinds (`success`, `refusal`,
//!   `failure`, `correction`, and `target_closed` for both `ask` and `tell`).
//! - Enforces host-specific input protection before claiming (`herdr`: live status + `read_screen` + `assess_for_host()`, deferring to `pending` with 0 host prompts on `working`/`blocked`/unknown/draft/multiline/dialog/read failure; `hc`: native status + `hc send` protection, staying `pending` on transient unreachability and never sending raw keystrokes/Enter; `dsh`: delegates to bounded ACP `DshReplyQueue` keyed by exact `NotificationJobCasKey`).
//! - Enforces exact lock order (`instance_lock -> queue_gate_lock -> store`), releases `queue_gate_lock` and SQLite locks before external host/ACP calls (never holding `instance_lock` for `dsh` ACP awaits), and performs exact-generation CAS on `(task_id, notification_kind, revision_seq)` via `Store::claim_notification_job_for_target` and `Store::finish_notification_job`.
//! - Never bypasses `target_queue_states` (`delivery_unknown`) pauses or the FIX-05 × FIX-10
//!   pre-reinstall `paused_notification_cutoff`.
//! - Never redirects notifications for ended or replaced target instances (`skipped`).
//! - Reconstructs deferred envelopes strictly from durable SQLite business records & allowlisted
//!   non-sensitive metadata (zero persisted screen text, drafts, or credentials).

use std::sync::Arc;
#[cfg(feature = "test-support")]
use std::sync::{Mutex, MutexGuard};
#[cfg(feature = "test-support")]
use std::thread;
#[cfg(feature = "test-support")]
use std::time::{Duration, Instant};

use patmat_core::envelope::{
    RenderedEnvelope, format_sender_desc, render_auto_result_notification_envelope,
    render_delivery_failure_notification_envelope, render_reply_correction_envelope,
    render_reply_envelope, render_target_closed_notification_envelope,
};
use patmat_core::error::ErrorCode;
use patmat_core::evidence::{DeliveryState, NotificationState};
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::queue::DeliveryDeferReason;
use patmat_core::results::{AutoResultKind, SUPPRESSED_BY_INITIATOR_PULL};
use patmat_host::{Envelope, HostAddress, VerifiedInstance, WorkspaceSession};
use patmat_store::{
    InstanceRecord, NotificationJobCasKey, NotificationJobClaimResult, NotificationJobRecord,
    NotificationJobState, NotificationKind, NotificationTaskKind, TargetClosedNotificationPayload,
    is_notification_seq_gated,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::ask::classify_deliver_err_certainty;
use crate::daemon::handlers::control::notification_cutoff_from_gate_state;
use crate::daemon::handlers::stop::{HcTransientCheck, check_hc_transient_live};
use crate::daemon::queue::{PreSendProtectionCheck, assess_target_input_protection};
use crate::daemon::state::DaemonState;
use crate::sys::now_utc_ms;

/// Outcome of attempting one safe delivery for a durable `notification_jobs` generation.
#[derive(Debug)]
pub enum NotificationOutcome {
    Delivered {
        brief: String,
    },
    Pending {
        brief: String,
        defer_reason: Option<DeliveryDeferReason>,
        /// True when a live `dsh` session's `DshReplyQueue` owns draining this generation.
        dsh_owned: bool,
        /// True when this call freshly pushed the item into `DshReplyQueue` (so callers draining
        /// multiple post-restart pending jobs can immediately enqueue the next one).
        dsh_newly_enqueued: bool,
    },
    Suppressed,
    NotDelivered {
        state: NotificationState,
        detail: Option<String>,
    },
    AlreadyClaimed,
}

/// Step result returned to `D/queue.rs`'s per-target worker when draining pending notifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationDrainStep {
    /// Completed, skipped, failed, unknown, or freshly handed off to `DshReplyQueue`; re-check
    /// immediately for any subsequent notification or ordinary queued delivery.
    Progressed,
    /// Target is currently busy, blocked, drafted, unknown-input, or transiently unreachable;
    /// sleep until worker backoff or next nudge.
    DeferredBackoff,
    /// Target is paused (`delivery_unknown`) or stopped; stop this worker until explicitly woken.
    TargetPaused,
    /// No ungated pending notifications remain (or all remaining ones are owned by `DshReplyQueue`).
    NoWorkOrDshOwned,
}

/// Exact-generation completion helper shared by synchronous `herdr`/`hc` delivery, deferred
/// per-target workers, and `dsh` ACP async delivery workers.
///
/// Updates ONLY the exact `(task_id, notification_kind, revision_seq)` row currently in
/// `state = 'claimed'`, and records `discrepancy_notified_at` STRICTLY when a `Correction`
/// generation actually finishes with `NotificationJobState::Delivered` (never while `pending`!).
pub(crate) fn finish_notification_job_with_hooks(
    state: &DaemonState,
    key: &NotificationJobCasKey,
    final_state: NotificationJobState,
    error_code: Option<&str>,
    finish_now: i64,
) -> bool {
    let mut store = state.store();
    let updated = store
        .finish_notification_job(key, final_state, error_code, finish_now)
        .unwrap_or(false);
    if updated
        && final_state == NotificationJobState::Delivered
        && key.notification_kind == NotificationKind::Correction
    {
        let _ = store.mark_discrepancy_notified(&key.task_id, finish_now);
    }
    updated
}

/// Deterministic test-only hooks for FIX-10.9 failure-injection concurrency & crash tests.
/// Strictly compiled under `--features test-support` AND active ONLY when `PATMAT_TEST_MODE=1`.
#[cfg(feature = "test-support")]
fn test_notif_filter_matches(filter: &str, key: &NotificationJobCasKey) -> bool {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return true;
    }
    let full = format!(
        "{}:{}:{}",
        key.task_id,
        key.notification_kind.as_str(),
        key.revision_seq
    );
    let kind_only = format!("{}:{}", key.task_id, key.notification_kind.as_str());
    trimmed == key.task_id || trimmed == kind_only || trimmed == full
}

#[cfg(feature = "test-support")]
pub(crate) fn maybe_test_crash_after_notification_claim(
    state: &DaemonState,
    key: &NotificationJobCasKey,
) {
    if !state.paths.test_mode {
        return;
    }
    let flag_path = state
        .paths
        .state_dir
        .join("test_notif_crash_after_claim.flag");
    if let Ok(filter) = std::fs::read_to_string(&flag_path) {
        if test_notif_filter_matches(&filter, key) {
            let _ = std::fs::remove_file(&flag_path);
            let _ = std::fs::write(
                state
                    .paths
                    .state_dir
                    .join("test_notif_crashed_after_claim.marker"),
                format!(
                    "{}:{}:{}",
                    key.task_id,
                    key.notification_kind.as_str(),
                    key.revision_seq
                ),
            );
            std::process::exit(99);
        }
    }
}

#[cfg(feature = "test-support")]
fn wait_test_notification_gate_unlocked(
    state: &DaemonState,
    key: &NotificationJobCasKey,
    gate_file: &str,
    marker_file: &str,
    target_guard: &mut Option<MutexGuard<'_, ()>>,
    reacquired_guard: &mut Option<MutexGuard<'_, ()>>,
) -> bool {
    if !state.paths.test_mode {
        return false;
    }
    let gate_path = state.paths.state_dir.join(gate_file);
    let Ok(filter) = std::fs::read_to_string(&gate_path) else {
        return false;
    };
    if !test_notif_filter_matches(&filter, key) {
        return false;
    }
    let marker_path = state.paths.state_dir.join(marker_file);
    let _ = std::fs::write(
        &marker_path,
        format!(
            "{}:{}:{}",
            key.task_id,
            key.notification_kind.as_str(),
            key.revision_seq
        ),
    );
    let held_initial = target_guard.take();
    let held_reacq = reacquired_guard.take();
    drop(held_initial);
    drop(held_reacq);

    let deadline = Instant::now() + Duration::from_secs(10);
    while gate_path.exists() && !state.is_stopping() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    true
}

#[cfg(feature = "test-support")]
pub(crate) fn maybe_test_pause_after_notification_claim_no_lock(
    state: &DaemonState,
    key: &NotificationJobCasKey,
) {
    if !state.paths.test_mode {
        return;
    }
    let gate_path = state
        .paths
        .state_dir
        .join("test_notif_pause_after_claim.gate");
    let Ok(filter) = std::fs::read_to_string(&gate_path) else {
        return;
    };
    if !test_notif_filter_matches(&filter, key) {
        return;
    }
    let marker_path = state
        .paths
        .state_dir
        .join("test_notif_paused_after_claim.marker");
    let _ = std::fs::write(
        &marker_path,
        format!(
            "{}:{}:{}",
            key.task_id,
            key.notification_kind.as_str(),
            key.revision_seq
        ),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while gate_path.exists() && !state.is_stopping() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
}

/// Synchronously attempt ONE safe delivery for a durable v6 `notification_jobs` generation.
///
/// Called immediately after SQLite commits the business result + `notification_jobs` row (`reply`,
/// `auto_result`, `correction`, `target_closed` for both `ask` and `tell`), and also reused by
/// `D/queue.rs`'s per-target background worker when draining deferred/recovered notifications.
///
/// If deferred for a retryable reason (working/blocked/draft/unknown-input/unreachable), nudges
/// the target's shared `D/queue.rs` worker (NEVER spawning a dedicated thread per notification).
/// If held back by `target_queue_states` (`delivery_unknown`) or `paused_notification_cutoff`,
/// stays `pending` with 0 host prompts and does NOT spin the worker.
pub fn attempt_deliver_notification_job(
    state: &Arc<DaemonState>,
    key: &NotificationJobCasKey,
    pre_rendered: Option<RenderedEnvelope>,
) -> NotificationOutcome {
    attempt_deliver_notification_job_inner(state, key, pre_rendered, true)
}

/// Drain ONE ungated pending notification job for `target_instance_id` inside `D/queue.rs`'s
/// per-target worker (caller already holds `state.try_enter_mutation()` and MUST NOT hold
/// `instance_lock` or `store()`).
pub fn drain_one_pending_notification_for_target(
    state: &Arc<DaemonState>,
    target_instance_id: &str,
) -> NotificationDrainStep {
    if state.is_stopping() {
        return NotificationDrainStep::TargetPaused;
    }
    let notif_cutoff = notification_cutoff_from_gate_state(&state.queue_resume_gate_state());
    if matches!(notif_cutoff, Some(None)) {
        return NotificationDrainStep::NoWorkOrDshOwned;
    }

    let pending_jobs = {
        let store = state.store();
        match store.get_target_queue_state(target_instance_id) {
            Ok(Some(tqs)) if tqs.paused_reason.is_some() => {
                return NotificationDrainStep::TargetPaused;
            }
            Ok(_) => {}
            Err(_) => return NotificationDrainStep::DeferredBackoff,
        }
        match store.list_pending_notification_jobs_for_target(target_instance_id, notif_cutoff, 64)
        {
            Ok(list) => list,
            Err(_) => return NotificationDrainStep::DeferredBackoff,
        }
    };

    // Pick the first ungated pending job not already tracked by a live `dsh` `DshReplyQueue`.
    let mut candidate_idx: Option<usize> = None;
    for (idx, job) in pending_jobs.iter().enumerate() {
        let key = job.cas_key();
        if !state
            .dsh
            .is_notification_queued_for_instance(target_instance_id, &key)
        {
            candidate_idx = Some(idx);
            break;
        }
    }
    let Some(idx) = candidate_idx else {
        return NotificationDrainStep::NoWorkOrDshOwned;
    };
    let job = &pending_jobs[idx];
    let has_more_unowned = pending_jobs[(idx + 1)..].iter().any(|next| {
        !state
            .dsh
            .is_notification_queued_for_instance(target_instance_id, &next.cas_key())
    });

    match attempt_deliver_notification_job_inner(state, &job.cas_key(), None, false) {
        NotificationOutcome::Delivered { .. }
        | NotificationOutcome::Suppressed
        | NotificationOutcome::NotDelivered { .. }
        | NotificationOutcome::AlreadyClaimed => NotificationDrainStep::Progressed,
        NotificationOutcome::Pending {
            defer_reason: Some(DeliveryDeferReason::TargetPaused),
            ..
        } => NotificationDrainStep::TargetPaused,
        NotificationOutcome::Pending {
            defer_reason: Some(DeliveryDeferReason::QueueResumeGatePaused),
            ..
        } => NotificationDrainStep::NoWorkOrDshOwned,
        NotificationOutcome::Pending {
            dsh_owned: true,
            dsh_newly_enqueued,
            ..
        } => {
            if dsh_newly_enqueued && has_more_unowned {
                NotificationDrainStep::Progressed
            } else {
                NotificationDrainStep::NoWorkOrDshOwned
            }
        }
        NotificationOutcome::Pending { .. } => NotificationDrainStep::DeferredBackoff,
    }
}

/// True iff `target_instance_id` currently has at least one ungated `pending` v6 notification job
/// that is NOT already owned by a live `dsh` `DshReplyQueue` worker (used by `D/queue.rs`'s
/// `worker_loop` exit re-check so concurrent nudges never strand deferred notifications).
pub fn has_actionable_pending_notifications(state: &DaemonState, target_instance_id: &str) -> bool {
    let notif_cutoff = notification_cutoff_from_gate_state(&state.queue_resume_gate_state());
    if matches!(notif_cutoff, Some(None)) {
        return false;
    }
    let jobs = {
        let store = state.store();
        match store.get_target_queue_state(target_instance_id) {
            Ok(Some(tqs)) if tqs.paused_reason.is_some() => return false,
            Ok(_) => {}
            Err(_) => return true,
        }
        match store.list_pending_notification_jobs_for_target(target_instance_id, notif_cutoff, 64)
        {
            Ok(list) => list,
            Err(_) => return true,
        }
    };
    jobs.iter().any(|job| {
        !state
            .dsh
            .is_notification_queued_for_instance(target_instance_id, &job.cas_key())
    })
}

fn attempt_deliver_notification_job_inner(
    state: &Arc<DaemonState>,
    key: &NotificationJobCasKey,
    pre_rendered: Option<RenderedEnvelope>,
    nudge_on_defer: bool,
) -> NotificationOutcome {
    // 1. Short SQLite load: verify job is `pending` and fetch target instance + workspace session.
    let (job, orig_sess, orig_inst) = {
        let store = state.store();
        let job = match store.get_notification_job(key) {
            Ok(Some(j)) => j,
            Ok(None) => return NotificationOutcome::AlreadyClaimed,
            Err(e) => {
                return NotificationOutcome::NotDelivered {
                    state: NotificationState::Unknown,
                    detail: Some(e.message),
                };
            }
        };
        if job.state != NotificationJobState::Pending {
            if job.state == NotificationJobState::Skipped
                && job.error_code.as_deref() == Some(SUPPRESSED_BY_INITIATOR_PULL)
            {
                return NotificationOutcome::Suppressed;
            }
            return NotificationOutcome::AlreadyClaimed;
        }

        let inst = store.get_instance(&job.target_instance_id).ok().flatten();
        let sess = inst
            .as_ref()
            .and_then(|i| store.get_session(&i.session_id).ok().flatten());
        match (sess, inst) {
            (Some(s), Some(i)) => (job, s, i),
            _ => {
                drop(store);
                let mut st = state.store();
                let _ =
                    st.skip_pending_notification_job(key, "requester_record_missing", now_utc_ms());
                return NotificationOutcome::NotDelivered {
                    state: NotificationState::Skipped,
                    detail: None,
                };
            }
        }
    };

    if orig_inst.ended_at.is_some() {
        let mut store = state.store();
        let _ = store.skip_pending_notification_job(key, "stale_instance", now_utc_ms());
        return NotificationOutcome::NotDelivered {
            state: NotificationState::Skipped,
            detail: Some("Original requester instance already ended; notification skipped.".into()),
        };
    }

    let req_ws = WorkspaceSession {
        host: orig_sess.host,
        session_name: orig_sess.session_name.clone(),
        endpoint: orig_sess.endpoint.clone(),
        host_generation: orig_sess.host_generation.clone(),
    };
    let req_pane = orig_inst.pane_id.as_str();
    let target_label = orig_inst
        .current_name
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| req_pane.to_string());

    // 2. Obtain rendered envelope (either freshly rendered on sync fast path or reconstructed
    //    from durable SQLite business records on deferred/post-restart recovery).
    let rendered = match pre_rendered {
        Some(r) => r,
        None => match reconstruct_notification_envelope(state, &job) {
            Ok(r) => r,
            Err((err_code, detail)) => {
                let mut store = state.store();
                let _ = store.skip_pending_notification_job(key, &err_code, now_utc_ms());
                return NotificationOutcome::NotDelivered {
                    state: NotificationState::Skipped,
                    detail: Some(detail),
                };
            }
        },
    };

    // 3. Bound `dsh` ACP targets use their bounded per-session FIFO queue keyed by exact
    //    `NotificationJobCasKey` — holding ZERO cross-instance locks or SQLite tx across ACP I/O.
    let dsh_envelope = Envelope {
        marker: rendered.marker.clone(),
        text: rendered.text.clone(),
        seq_before: None,
        target_label: target_label.clone(),
    };
    if let Some(dsh_res) = dsh::notify_or_enqueue_reply_if_dsh(
        state,
        &job,
        &orig_sess,
        &orig_inst,
        &req_ws,
        req_pane,
        dsh_envelope,
    ) {
        return match dsh_res {
            dsh::DshReplyNotifyResult::Delivered { brief } => {
                NotificationOutcome::Delivered { brief }
            }
            dsh::DshReplyNotifyResult::Pending {
                brief,
                queued_in_reply_worker,
                newly_enqueued,
            } => {
                if !queued_in_reply_worker && nudge_on_defer {
                    state.queue.nudge_target(&orig_inst.instance_id);
                }
                NotificationOutcome::Pending {
                    brief,
                    defer_reason: None,
                    dsh_owned: queued_in_reply_worker,
                    dsh_newly_enqueued: newly_enqueued,
                }
            }
            dsh::DshReplyNotifyResult::Deferred {
                brief,
                defer_reason,
            } => {
                if nudge_on_defer
                    && !matches!(
                        defer_reason,
                        DeliveryDeferReason::TargetPaused
                            | DeliveryDeferReason::QueueResumeGatePaused
                    )
                {
                    state.queue.nudge_target(&orig_inst.instance_id);
                }
                NotificationOutcome::Pending {
                    brief,
                    defer_reason: Some(defer_reason),
                    dsh_owned: false,
                    dsh_newly_enqueued: false,
                }
            }
            dsh::DshReplyNotifyResult::Suppressed => NotificationOutcome::Suppressed,
            dsh::DshReplyNotifyResult::NotDelivered { state, detail } => {
                NotificationOutcome::NotDelivered { state, detail }
            }
            dsh::DshReplyNotifyResult::AlreadyClaimed => {
                if is_notification_job_suppressed(state, key) {
                    NotificationOutcome::Suppressed
                } else {
                    NotificationOutcome::AlreadyClaimed
                }
            }
        };
    }

    // 4. Non-`dsh` targets (`herdr` / `hc`): serialize per target `instance_lock` (lock order:
    //    `instance_lock -> queue_gate_lock -> store`, releasing all locks before host delivery!).
    let target_lock = state.instance_locks.lock_for(&orig_inst.instance_id);
    let mut target_guard = Some(target_lock.lock().unwrap_or_else(|e| e.into_inner()));
    let fallback_brief = format!("{target_label} ({}, pending)", orig_inst.kind);

    // 4a. Re-verify job state, target liveness, target pause (`delivery_unknown`), and
    //     pre-reinstall notification cutoff BEFORE invoking any host command!
    {
        let notif_cutoff = notification_cutoff_from_gate_state(&state.queue_resume_gate_state());
        let mut store = state.store();
        match store.get_notification_job(key) {
            Ok(Some(fresh_job)) => {
                if fresh_job.state != NotificationJobState::Pending {
                    if fresh_job.state == NotificationJobState::Skipped
                        && fresh_job.error_code.as_deref() == Some(SUPPRESSED_BY_INITIATOR_PULL)
                    {
                        return NotificationOutcome::Suppressed;
                    }
                    return NotificationOutcome::AlreadyClaimed;
                }
            }
            Ok(None) => return NotificationOutcome::AlreadyClaimed,
            Err(e) => {
                return NotificationOutcome::NotDelivered {
                    state: NotificationState::Unknown,
                    detail: Some(e.message),
                };
            }
        }

        let still_live = store
            .get_instance(&orig_inst.instance_id)
            .ok()
            .flatten()
            .is_some_and(|rec| rec.ended_at.is_none());
        if !still_live {
            let _ = store.skip_pending_notification_job(key, "stale_instance", now_utc_ms());
            return NotificationOutcome::NotDelivered {
                state: NotificationState::Skipped,
                detail: Some(
                    "Original requester instance already ended; notification skipped.".into(),
                ),
            };
        }

        if let Ok(Some(tqs)) = store.get_target_queue_state(&orig_inst.instance_id) {
            if tqs.paused_reason.is_some() {
                return NotificationOutcome::Pending {
                    brief: fallback_brief,
                    defer_reason: Some(DeliveryDeferReason::TargetPaused),
                    dsh_owned: false,
                    dsh_newly_enqueued: false,
                };
            }
        }

        if is_notification_seq_gated(job.seq, notif_cutoff) {
            return NotificationOutcome::Pending {
                brief: fallback_brief,
                defer_reason: Some(DeliveryDeferReason::QueueResumeGatePaused),
                dsh_owned: false,
                dsh_newly_enqueued: false,
            };
        }
    }

    // 4b. Live host verification (NO SQLite lock held!).
    let req_adapter = state.adapter(orig_sess.host);
    let target_addr = HostAddress {
        session: req_ws.clone(),
        pane_id: req_pane.to_string(),
    };
    let fresh_target = match match dsh::inspect_if_dsh(state, &target_addr) {
        Some(res) => res,
        None => req_adapter.inspect(&target_addr, now_utc_ms()),
    } {
        Ok(a) => a,
        Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
            let mut store = state.store();
            let _ = store.skip_pending_notification_job(key, "requester_gone", now_utc_ms());
            return NotificationOutcome::NotDelivered {
                state: NotificationState::Skipped,
                detail: Some(e.message),
            };
        }
        Err(_e) => {
            // Transient host unreachability -> stay `pending`, 0 host prompts!
            drop(target_guard.take());
            if nudge_on_defer {
                state.queue.nudge_target(&orig_inst.instance_id);
            }
            return NotificationOutcome::Pending {
                brief: format!("{target_label} ({}, unreachable)", orig_inst.kind),
                defer_reason: Some(DeliveryDeferReason::TargetUnreachable),
                dsh_owned: false,
                dsh_newly_enqueued: false,
            };
        }
    };

    let target_display = fresh_target
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&fresh_target.pane_id)
        .to_string();
    let live_brief = format!(
        "{target_display} ({}, {})",
        fresh_target.kind, fresh_target.status
    );

    let expected_inc = Incarnation {
        kind: orig_inst.incarnation_kind.clone(),
        value: orig_inst.incarnation_value.clone(),
        source: String::new(),
    };
    let same_incarnation = fresh_target
        .incarnation
        .as_ref()
        .is_some_and(|inc| inc.kind == expected_inc.kind && inc.value == expected_inc.value);

    if !fresh_target.listed
        || !fresh_target.identity_verified
        || !fresh_target.delivery_eligible
        || fresh_target.kind != orig_inst.kind
        || !same_incarnation
    {
        if orig_sess.host == HostKind::Hc && !fresh_target.listed {
            let expected_hc_inc = Incarnation {
                kind: orig_inst.incarnation_kind.clone(),
                value: orig_inst.incarnation_value.clone(),
                source: "store".into(),
            };
            match check_hc_transient_live(
                state,
                req_adapter,
                &target_addr,
                &orig_inst.session_id,
                &orig_inst.kind,
                &expected_hc_inc,
                &orig_inst,
            ) {
                HcTransientCheck::ConfirmedTransient => {
                    drop(target_guard.take());
                    if nudge_on_defer {
                        state.queue.nudge_target(&orig_inst.instance_id);
                    }
                    return NotificationOutcome::Pending {
                        brief: format!("{target_display} ({}, working)", orig_inst.kind),
                        defer_reason: Some(DeliveryDeferReason::TargetWorking),
                        dsh_owned: false,
                        dsh_newly_enqueued: false,
                    };
                }
                HcTransientCheck::Unknown => {
                    drop(target_guard.take());
                    if nudge_on_defer {
                        state.queue.nudge_target(&orig_inst.instance_id);
                    }
                    return NotificationOutcome::Pending {
                        brief: format!("{target_display} ({}, unreachable)", orig_inst.kind),
                        defer_reason: Some(DeliveryDeferReason::TargetUnreachable),
                        dsh_owned: false,
                        dsh_newly_enqueued: false,
                    };
                }
                HcTransientCheck::NotTransient => {}
            }
        }

        let mut store = state.store();
        let _ = store.skip_pending_notification_job(key, "stale_instance", now_utc_ms());
        return NotificationOutcome::NotDelivered {
            state: NotificationState::Skipped,
            detail: Some(
                "Original requester is no longer the same live agent instance; notification skipped."
                    .into(),
            ),
        };
    }

    // 4c. Host-specific pre-send input protection (reused from `D/queue.rs`, NO SQLite lock!):
    //     - `herdr`: checks status (`working`/`blocked`/unknown -> `pending`), then `read_screen` +
    //       `assess_for_host()` (draft/multiline/confirm dialog/unknown/read_screen fail -> `pending`,
    //       0 host prompts!).
    //     - `hc`: checks native `hc get` status (`working`/`blocked`/unknown -> `pending`), relies
    //       on `hc send` native protection (never sends raw keystrokes/Enter fallback).
    match assess_target_input_protection(
        req_adapter,
        &target_addr,
        orig_sess.host,
        false,
        &fresh_target.status,
    ) {
        PreSendProtectionCheck::SafeToSend => {}
        PreSendProtectionCheck::Defer(reason) => {
            drop(target_guard.take());
            if nudge_on_defer {
                state.queue.nudge_target(&orig_inst.instance_id);
            }
            return NotificationOutcome::Pending {
                brief: live_brief,
                defer_reason: Some(reason),
                dsh_owned: false,
                dsh_newly_enqueued: false,
            };
        }
        PreSendProtectionCheck::TargetGone(e) => {
            let mut store = state.store();
            let _ = store.skip_pending_notification_job(key, "requester_gone", now_utc_ms());
            return NotificationOutcome::NotDelivered {
                state: NotificationState::Skipped,
                detail: Some(e.message),
            };
        }
        PreSendProtectionCheck::ReadFailed(_e) => {
            // `read_screen` failure fails closed to `pending` with ZERO host prompt calls!
            drop(target_guard.take());
            if nudge_on_defer {
                state.queue.nudge_target(&orig_inst.instance_id);
            }
            return NotificationOutcome::Pending {
                brief: live_brief,
                defer_reason: Some(DeliveryDeferReason::TargetUnreachable),
                dsh_owned: false,
                dsh_newly_enqueued: false,
            };
        }
    }

    #[cfg(feature = "test-support")]
    let mut _reacquired_lock: Option<Arc<Mutex<()>>> = None;
    #[cfg(feature = "test-support")]
    let mut _reacquired_guard: Option<MutexGuard<'_, ()>> = None;
    #[cfg(feature = "test-support")]
    if wait_test_notification_gate_unlocked(
        state,
        key,
        "test_notif_pause_before_claim.gate",
        "test_notif_paused_before_claim.marker",
        &mut target_guard,
        &mut _reacquired_guard,
    ) {
        _reacquired_lock = Some(state.instance_locks.lock_for(&orig_inst.instance_id));
        _reacquired_guard = Some(
            _reacquired_lock
                .as_ref()
                .expect("just stored")
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
    }

    // 4d. Confirmed safe -> acquire `queue_gate_lock`, check `notification_cutoff_from_gate_state`,
    //     and atomically CAS-claim exact `(task_id, notification_kind, revision_seq)` in SQLite
    //     (lock order: `instance_lock -> queue_gate_lock -> store`), then IMMEDIATELY release
    //     `queue_gate_lock` and `store` BEFORE invoking the host!
    let claim_res = {
        let _gate_guard = state
            .queue_gate_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let notif_cutoff = notification_cutoff_from_gate_state(&state.queue_resume_gate_state());
        let mut store = state.store();
        store.claim_notification_job_for_target(
            key,
            &orig_inst.instance_id,
            now_utc_ms(),
            notif_cutoff,
        )
    };

    match claim_res {
        Ok(NotificationJobClaimResult::Claimed(_claimed_job)) => {}
        Ok(NotificationJobClaimResult::TargetEnded) => {
            return NotificationOutcome::NotDelivered {
                state: NotificationState::Skipped,
                detail: Some(
                    "Original requester instance already ended; notification skipped.".into(),
                ),
            };
        }
        Ok(NotificationJobClaimResult::TargetPaused { .. }) => {
            return NotificationOutcome::Pending {
                brief: live_brief,
                defer_reason: Some(DeliveryDeferReason::TargetPaused),
                dsh_owned: false,
                dsh_newly_enqueued: false,
            };
        }
        Ok(NotificationJobClaimResult::GatePaused { .. }) => {
            return NotificationOutcome::Pending {
                brief: live_brief,
                defer_reason: Some(DeliveryDeferReason::QueueResumeGatePaused),
                dsh_owned: false,
                dsh_newly_enqueued: false,
            };
        }
        Ok(NotificationJobClaimResult::NotPending {
            current_state: NotificationJobState::Skipped,
            error_code,
        }) if error_code.as_deref() == Some(SUPPRESSED_BY_INITIATOR_PULL) => {
            return NotificationOutcome::Suppressed;
        }
        Ok(
            NotificationJobClaimResult::NotPending { .. }
            | NotificationJobClaimResult::NotFound
            | NotificationJobClaimResult::TargetMismatch { .. },
        ) => {
            return NotificationOutcome::AlreadyClaimed;
        }
        Err(e) => {
            return NotificationOutcome::NotDelivered {
                state: NotificationState::Unknown,
                detail: Some(e.message),
            };
        }
    }

    #[cfg(feature = "test-support")]
    let mut _post_claim_lock: Option<Arc<Mutex<()>>> = None;
    #[cfg(feature = "test-support")]
    let mut _post_claim_guard: Option<MutexGuard<'_, ()>> = None;
    #[cfg(feature = "test-support")]
    {
        maybe_test_crash_after_notification_claim(state, key);
        if wait_test_notification_gate_unlocked(
            state,
            key,
            "test_notif_pause_after_claim.gate",
            "test_notif_paused_after_claim.marker",
            &mut target_guard,
            &mut _reacquired_guard,
        ) {
            _post_claim_lock = Some(state.instance_locks.lock_for(&orig_inst.instance_id));
            _post_claim_guard = Some(
                _post_claim_lock
                    .as_ref()
                    .expect("just stored")
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            );
        }
    }

    // 4e. Call host ONCE (NO SQLite lock or `queue_gate_lock` held; NEVER auto-retry on unknown!).
    let seq_before = fresh_target
        .raw
        .get("state_change_seq")
        .and_then(Value::as_i64);
    let verified_target = VerifiedInstance {
        instance_id: orig_inst.instance_id.clone(),
        session: req_ws,
        pane_id: fresh_target.pane_id.clone(),
        kind: fresh_target.kind.clone(),
        incarnation: fresh_target.incarnation.clone().unwrap_or(expected_inc),
    };
    let envelope = Envelope {
        marker: rendered.marker,
        text: rendered.text,
        seq_before,
        target_label: target_display.clone(),
    };

    let (final_job_state, err_code, detail) =
        match dsh::deliver_or_host(state, req_adapter, &verified_target, &envelope) {
            Ok(ev) => {
                let class = ev.classification;
                match class.delivery {
                    DeliveryState::Delivered => (NotificationJobState::Delivered, None, None),
                    DeliveryState::Failed => (
                        NotificationJobState::Failed,
                        class
                            .error_code
                            .map(|c| c.as_str().to_string())
                            .or(class.host_code),
                        Some(class.message),
                    ),
                    _ => (
                        NotificationJobState::Unknown,
                        class
                            .error_code
                            .map(|c| c.as_str().to_string())
                            .or(class.host_code),
                        Some(class.message),
                    ),
                }
            }
            Err(e) => {
                // Preserve `Unknown` unless the error proves pre-dispatch refusal (`DeliveryState::Failed`).
                let jstate = if classify_deliver_err_certainty(&e) == DeliveryState::Failed {
                    NotificationJobState::Failed
                } else {
                    NotificationJobState::Unknown
                };
                (jstate, Some(e.code.as_str().to_string()), Some(e.message))
            }
        };

    // 4f. Exact-generation finish (`claimed -> delivered | failed | unknown`).
    let _ = finish_notification_job_with_hooks(
        state,
        key,
        final_job_state,
        err_code.as_deref(),
        now_utc_ms(),
    );

    drop(target_guard.take());

    if final_job_state == NotificationJobState::Delivered {
        NotificationOutcome::Delivered { brief: live_brief }
    } else {
        NotificationOutcome::NotDelivered {
            state: final_job_state.to_notification_state(),
            detail,
        }
    }
}

fn is_notification_job_suppressed(state: &DaemonState, key: &NotificationJobCasKey) -> bool {
    let store = state.store();
    store
        .get_notification_job(key)
        .ok()
        .flatten()
        .is_some_and(|j| {
            j.state == NotificationJobState::Skipped
                && j.error_code.as_deref() == Some(SUPPRESSED_BY_INITIATOR_PULL)
        })
}

/// Reconstruct a `RenderedEnvelope` for a persisted v6 `NotificationJobRecord` purely from
/// durable SQLite business records & allowlisted structured metadata (zero persisted screen text,
/// drafts, dialog inputs, or credentials).
fn reconstruct_notification_envelope(
    state: &DaemonState,
    job: &NotificationJobRecord,
) -> Result<RenderedEnvelope, (String, String)> {
    match job.notification_kind {
        NotificationKind::TargetClosed => reconstruct_target_closed_envelope(state, job),
        NotificationKind::Correction => reconstruct_ask_reply_envelope(state, job, true),
        NotificationKind::Failure => {
            let is_delivery_failure = job.task_kind == NotificationTaskKind::Tell
                || job
                    .payload_json
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                    .and_then(|v| {
                        v.get("actual_outcome")
                            .and_then(Value::as_str)
                            .map(|s| s == "delivery_failed")
                    })
                    .unwrap_or(false);
            if is_delivery_failure {
                reconstruct_delivery_failure_envelope(state, job)
            } else {
                reconstruct_ask_result_or_reply_envelope(state, job)
            }
        }
        NotificationKind::Success | NotificationKind::Refusal => {
            reconstruct_ask_result_or_reply_envelope(state, job)
        }
    }
}

fn reconstruct_delivery_failure_envelope(
    state: &DaemonState,
    job: &NotificationJobRecord,
) -> Result<RenderedEnvelope, (String, String)> {
    let payload_val: Option<Value> = job
        .payload_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
    let get_str = |key: &str| -> Option<String> {
        payload_val
            .as_ref()
            .and_then(|v| v.get(key))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let (ask_opt, target_inst_opt) = {
        let store = state.store();
        let ask = if job.task_kind == NotificationTaskKind::Ask {
            store.get_ask_record(&job.task_id).ok().flatten()
        } else {
            None
        };
        let target_inst = get_str("closed_target_instance_id")
            .as_deref()
            .and_then(|id| store.get_instance(id).ok().flatten())
            .or_else(|| {
                ask.as_ref()
                    .and_then(|a| store.get_instance(&a.to_instance_id).ok().flatten())
            });
        (ask, target_inst)
    };

    let target_address = get_str("target_address")
        .or_else(|| ask_opt.as_ref().map(|a| a.to_address.clone()))
        .unwrap_or_else(|| "target".to_string());
    let target_kind = get_str("target_kind")
        .or_else(|| target_inst_opt.as_ref().map(|i| i.kind.clone()))
        .unwrap_or_else(|| "agent".to_string());
    let target_pane_id = get_str("target_pane_id")
        .or_else(|| target_inst_opt.as_ref().map(|i| i.pane_id.clone()))
        .or_else(|| ask_opt.as_ref().map(|a| a.to_pane_id.clone()))
        .unwrap_or_else(|| "unknown".to_string());
    let subject = get_str("subject")
        .or_else(|| ask_opt.as_ref().map(|a| a.subject.clone()))
        .unwrap_or_default();
    let error_code = get_str("error_code")
        .or_else(|| job.error_code.clone())
        .or_else(|| ask_opt.as_ref().and_then(|a| a.delivery_host_code.clone()))
        .unwrap_or_else(|| "delivery_failed".to_string());
    let detail = format!(
        "Background delivery of {} {} to {target_address} failed ({error_code}); confirmed not delivered.",
        job.task_kind.as_str(),
        job.task_id,
    );
    let target_desc = format_sender_desc(
        &target_kind,
        None,
        state.exec_env.home.as_deref(),
        &target_pane_id,
    )
    .map_err(|e| ("invalid_sender_desc".to_string(), e.message))?;

    render_delivery_failure_notification_envelope(
        &job.task_id,
        job.task_kind.as_str(),
        &target_address,
        &target_desc,
        &subject,
        &error_code,
        &detail,
    )
    .map_err(|e| (e.code.as_str().to_string(), e.message))
}

fn reconstruct_target_closed_envelope(
    state: &DaemonState,
    job: &NotificationJobRecord,
) -> Result<RenderedEnvelope, (String, String)> {
    let payload: TargetClosedNotificationPayload = job
        .payload_json
        .as_deref()
        .and_then(|raw| TargetClosedNotificationPayload::from_json(raw).ok())
        .unwrap_or_default();

    let (ask_opt, closed_inst_opt) = {
        let store = state.store();
        let ask = if job.task_kind == NotificationTaskKind::Ask {
            store.get_ask_record(&job.task_id).ok().flatten()
        } else {
            None
        };
        let closed_inst = payload
            .closed_target_instance_id
            .as_deref()
            .and_then(|id| store.get_instance(id).ok().flatten())
            .or_else(|| {
                ask.as_ref()
                    .and_then(|a| store.get_instance(&a.to_instance_id).ok().flatten())
            });
        (ask, closed_inst)
    };

    let close_reason = job
        .close_reason
        .as_deref()
        .or(payload.close_reason.as_deref())
        .filter(|s| !s.is_empty())
        .unwrap_or("target_closed");

    let target_address = payload
        .target_address
        .clone()
        .or_else(|| ask_opt.as_ref().map(|a| a.to_address.clone()))
        .or_else(|| {
            closed_inst_opt.as_ref().map(|i| {
                i.current_name
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|n| format!("{n}@{}", i.pane_id))
                    .unwrap_or_else(|| i.pane_id.clone())
            })
        })
        .unwrap_or_else(|| "target".to_string());

    let target_kind = payload
        .target_kind
        .clone()
        .or_else(|| closed_inst_opt.as_ref().map(|i| i.kind.clone()))
        .unwrap_or_else(|| "agent".to_string());

    let target_pane_id = payload
        .target_pane_id
        .clone()
        .or_else(|| closed_inst_opt.as_ref().map(|i| i.pane_id.clone()))
        .or_else(|| ask_opt.as_ref().map(|a| a.to_pane_id.clone()))
        .unwrap_or_else(|| "unknown".to_string());

    let subject = payload
        .subject
        .clone()
        .or_else(|| ask_opt.as_ref().map(|a| a.subject.clone()))
        .unwrap_or_default();

    let actual_outcome = payload.actual_outcome.as_deref().unwrap_or("ask_exited");

    let detail = match actual_outcome {
        "delivery_unknown_target_closed" => format!(
            "Target {target_address} closed/exited ({close_reason}) while delivery of {} was unknown; original unknown evidence is preserved.",
            job.task_id
        ),
        "turn_exited" => format!(
            "Sub-agent {target_address} turn {} ended (exited: {close_reason}) without a reply.",
            payload
                .turn
                .or_else(|| ask_opt.as_ref().and_then(|a| a.turn))
                .unwrap_or(1)
        ),
        "queue_ended_target_gone" => format!(
            "Target {target_address} closed/exited ({close_reason}) before delivery of {}; confirmed not delivered.",
            job.task_id
        ),
        _ => format!(
            "Target {target_address} ended ({close_reason}) before replying to {}.",
            job.task_id
        ),
    };

    let target_desc = format_sender_desc(
        &target_kind,
        None,
        state.exec_env.home.as_deref(),
        &target_pane_id,
    )
    .unwrap_or_else(|_| target_pane_id.clone());

    render_target_closed_notification_envelope(
        &job.task_id,
        &target_address,
        &target_desc,
        &subject,
        actual_outcome,
        &detail,
    )
    .map_err(|e| (e.code.as_str().to_string(), e.message))
}

fn reconstruct_ask_result_or_reply_envelope(
    state: &DaemonState,
    job: &NotificationJobRecord,
) -> Result<RenderedEnvelope, (String, String)> {
    let (ask, sender_inst) = {
        let store = state.store();
        let Some(ask) = store.get_ask_record(&job.task_id).ok().flatten() else {
            return Err((
                "ask_record_missing".to_string(),
                format!(
                    "ask {} not found while reconstructing notification",
                    job.task_id
                ),
            ));
        };
        let sender_id = ask
            .reply
            .as_ref()
            .map(|r| r.by_instance_id.as_str())
            .unwrap_or(ask.to_instance_id.as_str());
        let inst = store.get_instance(sender_id).ok().flatten();
        (ask, inst)
    };

    let payload_val: Option<Value> = job
        .payload_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
    let payload_auto_kind = payload_val
        .as_ref()
        .and_then(|v| v.get("auto_result_kind"))
        .and_then(Value::as_str)
        .and_then(AutoResultKind::parse);
    let matching_rev = ask
        .result_revisions
        .iter()
        .find(|r| r.revision_seq == job.revision_seq);
    let is_auto = payload_auto_kind.is_some()
        || matching_rev.is_some_and(|r| r.source == "auto_transcript")
        || (ask.reply.is_none()
            && ask
                .task_meta
                .as_ref()
                .and_then(|m| m.auto_result_kind)
                .is_some());

    if is_auto {
        let kind = payload_auto_kind
            .or_else(|| matching_rev.and_then(|r| AutoResultKind::parse(&r.kind)))
            .or_else(|| ask.task_meta.as_ref().and_then(|m| m.auto_result_kind))
            .unwrap_or(AutoResultKind::FinalAnswer);
        let meta = ask.task_meta.as_ref();
        let target_kind = meta
            .and_then(|m| m.target_kind.as_deref())
            .or_else(|| sender_inst.as_ref().map(|i| i.kind.as_str()))
            .unwrap_or("agent");
        let sender_addr = meta
            .and_then(|m| m.target_name.as_deref())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                sender_inst
                    .as_ref()
                    .and_then(|i| i.current_name.as_deref())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(&ask.to_pane_id);
        let from_desc = format_sender_desc(
            target_kind,
            meta.and_then(|m| m.target_cwd.as_deref()),
            state.exec_env.home.as_deref(),
            &ask.to_pane_id,
        )
        .map_err(|e| ("invalid_sender_desc".to_string(), e.message))?;
        let outcome_label = match kind {
            AutoResultKind::FinalAnswer => "answered",
            AutoResultKind::Clarification => "clarification",
            AutoResultKind::NoOutput => "no_output",
            AutoResultKind::Failed => "failed",
            AutoResultKind::Refused => "refused",
            AutoResultKind::Interrupted => "interrupted",
        };
        let body = matching_rev
            .and_then(|r| r.body.as_deref())
            .or_else(|| meta.and_then(|m| m.auto_result_body.as_deref()))
            .unwrap_or(match kind {
                AutoResultKind::Failed => "Task failed without final answer text.",
                AutoResultKind::Refused => "Agent refused the task.",
                AutoResultKind::Interrupted => "Task turn was interrupted.",
                AutoResultKind::Clarification => {
                    "Agent requested clarification before completing the task."
                }
                _ => "",
            });
        return render_auto_result_notification_envelope(
            &ask.id,
            sender_addr,
            &from_desc,
            &ask.subject,
            outcome_label,
            body,
        )
        .map_err(|e| (e.code.as_str().to_string(), e.message));
    }

    reconstruct_ask_reply_envelope_loaded(state, &ask, sender_inst.as_ref(), false)
}

fn reconstruct_ask_reply_envelope(
    state: &DaemonState,
    job: &NotificationJobRecord,
    is_correction: bool,
) -> Result<RenderedEnvelope, (String, String)> {
    let (ask, sender_inst) = {
        let store = state.store();
        let Some(ask) = store.get_ask_record(&job.task_id).ok().flatten() else {
            return Err((
                "ask_record_missing".to_string(),
                format!(
                    "ask {} not found while reconstructing notification",
                    job.task_id
                ),
            ));
        };
        let sender_id = ask
            .reply
            .as_ref()
            .map(|r| r.by_instance_id.as_str())
            .unwrap_or(ask.to_instance_id.as_str());
        let inst = store.get_instance(sender_id).ok().flatten();
        (ask, inst)
    };
    reconstruct_ask_reply_envelope_loaded(state, &ask, sender_inst.as_ref(), is_correction)
}

fn reconstruct_ask_reply_envelope_loaded(
    state: &DaemonState,
    ask: &patmat_store::PersistedAskRecord,
    sender_inst: Option<&InstanceRecord>,
    is_correction: bool,
) -> Result<RenderedEnvelope, (String, String)> {
    let Some(ref reply) = ask.reply else {
        return Err((
            "reply_record_missing".to_string(),
            format!(
                "reply for ask {} not found while reconstructing notification",
                ask.id
            ),
        ));
    };
    let sender_pane = sender_inst
        .map(|i| i.pane_id.as_str())
        .unwrap_or(ask.to_pane_id.as_str());
    let sender_addr = sender_inst
        .and_then(|i| i.current_name.as_deref())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            reply
                .by_address
                .split_once('@')
                .map(|(n, _)| n)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(sender_pane);
    let sender_kind = sender_inst
        .map(|i| i.kind.as_str())
        .or_else(|| {
            ask.task_meta
                .as_ref()
                .and_then(|m| m.target_kind.as_deref())
        })
        .unwrap_or("agent");
    let sender_cwd = ask.task_meta.as_ref().and_then(|m| m.target_cwd.as_deref());
    let from_desc = format_sender_desc(
        sender_kind,
        sender_cwd,
        state.exec_env.home.as_deref(),
        sender_pane,
    )
    .map_err(|e| ("invalid_sender_desc".to_string(), e.message))?;

    let rendered = if is_correction {
        render_reply_correction_envelope(
            &ask.id,
            sender_addr,
            &from_desc,
            &ask.subject,
            reply.kind,
            &reply.body,
        )
    } else {
        render_reply_envelope(
            &ask.id,
            sender_addr,
            &from_desc,
            &ask.subject,
            reply.kind,
            &reply.body,
        )
    };
    rendered.map_err(|e| (e.code.as_str().to_string(), e.message))
}
