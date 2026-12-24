//! Per-target asynchronous delivery queue scheduler and unified host-protected dispatch engine
//! (Phase 3 Issue #39; ADR 0007, ADR 0008).
//!
//! Design invariants:
//! - Independent per-target serialization keyed by `target_instance_id` (scoped to
//!   `(target_host, target_session_id, target_instance_id)`): a busy, blocked, drafted,
//!   unreachable, or paused target NEVER delays or blocks delivery to any other target.
//! - Never holds SQLite locks across external host subprocess calls (`inspect`, `read_screen`,
//!   `deliver`).
//! - Claims send right in SQLite (`delivery_queue.state = 'sending'`, `claim_state = 'claimed'`)
//!   strictly BEFORE invoking the host once (never auto-retrying uncertain outcomes).
//! - Applies host-specific input protection: `hc` uses native host protection (`hc get` + `hc send`),
//!   while `herdr` checks BOTH live host status AND ANSI tri-state screen classification
//!   (`empty` / `nonempty` / `unknown` + blocking dialogs). NEVER sends blind Enter.
//! - Pauses ONLY the affected target upon `delivery_unknown`, preserving evidence for #42.
//! - Ends queued items as `ended_target_gone` upon confirmed target exit/replacement and NEVER
//!   redirects them to a same-name reopened instance.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread;
use std::time::Duration;

use patmat_core::envelope::{MAX_RENDERED_MESSAGE_BYTES, escape_body_for_envelope};
use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::evidence::{DeliveryState, ExecutionState, ManagedTurnState};
use patmat_core::identity::{HostKind, Incarnation};
use patmat_core::queue::{
    AutoVerificationInput, AutoVerificationReport, DeliveryDeferReason, InputProtectionDecision,
    QueueItemState, QueueMessageKind, ResolutionSource, classify_deferrable_host_rejection,
    evaluate_auto_verification, evaluate_target_input_protection, is_confirmed_target_gone_code,
};
use patmat_core::screen::inspect_screen_for_input_marker;
use patmat_host::{
    Envelope, HostAdapter, HostAddress, HostAgent, VerifiedInstance, WorkspaceSession,
};
use patmat_proto::{AskResult, SessionSummary, TellResult};
use patmat_store::{
    DeliveryQueueItem, QueueBatchClaimResult, TerminatedQueueOutcome, turns::ManagedTurnRecord,
};
use serde_json::Value;

use crate::daemon::dsh;
use crate::daemon::handlers::ask::classify_deliver_err_certainty;
use crate::daemon::handlers::reply::persisted_to_request_record;
use crate::daemon::handlers::stop::{HcTransientCheck, check_hc_transient_live};
use crate::daemon::state::DaemonState;
use crate::sys::{daemon_now_ms, now_utc_ms};

/// Wake waiters and nudge agent initiators strictly AFTER the terminating queue transaction
/// commits and the store lock is released (P-C2.1).
fn wake_terminated_queue(state: &DaemonState, outcome: &TerminatedQueueOutcome) {
    for id in &outcome.ended_ask_ids {
        state.waiters.notify_ask(id);
    }
    for id in &outcome.notification_target_ids {
        state.queue.nudge_target(id);
    }
}

fn wake_failed_batch_and_terminated_queue(
    state: &DaemonState,
    claimed_items: &[DeliveryQueueItem],
    terminated: Option<&TerminatedQueueOutcome>,
) {
    let mut notify_targets: Vec<String> = Vec::new();
    for it in claimed_items {
        if it.from_type == "agent"
            && it.from_id != it.target_instance_id
            && !notify_targets.contains(&it.from_id)
        {
            notify_targets.push(it.from_id.clone());
        }
    }
    if let Some(outcome) = terminated {
        for id in &outcome.ended_ask_ids {
            state.waiters.notify_ask(id);
        }
        for id in &outcome.notification_target_ids {
            if !notify_targets.contains(id) {
                notify_targets.push(id.clone());
            }
        }
    }
    for id in &notify_targets {
        state.queue.nudge_target(id);
    }
}

const WORKER_POLL_TEST_MS: u64 = 40;
const WORKER_POLL_PROD_MS: u64 = 350;
const HERDR_PROTECTION_READ_LINES: usize = 40;

/// One-shot test-only SQLite commit fault hook (`<state_dir>/test_queue_fault.json`) enabled ONLY
/// under `--features test-support` AND isolated `PATMAT_TEST_MODE=1` (Issue #40 AC4).
#[cfg(feature = "test-support")]
pub fn take_test_queue_commit_fault(paths: &crate::paths::RuntimePaths, expected_op: &str) -> bool {
    if !paths.test_mode {
        return false;
    }
    let fault_path = paths.state_dir.join("test_queue_fault.json");
    let Ok(raw) = std::fs::read_to_string(&fault_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    if val.get("fail_op").and_then(Value::as_str) == Some(expected_op) {
        let _ = std::fs::remove_file(&fault_path);
        return true;
    }
    false
}

struct TargetWorkerSignal {
    epoch: Mutex<u64>,
    cv: Condvar,
    active: AtomicBool,
}

impl TargetWorkerSignal {
    fn new() -> Self {
        TargetWorkerSignal {
            epoch: Mutex::new(0),
            cv: Condvar::new(),
            active: AtomicBool::new(false),
        }
    }

    fn bump(&self) {
        let mut g = self.epoch.lock().unwrap_or_else(|e| e.into_inner());
        *g = g.wrapping_add(1);
        self.cv.notify_all();
    }

    fn current_epoch(&self) -> u64 {
        *self.epoch.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wait_timeout(&self, seen_epoch: u64, timeout: Duration) -> u64 {
        let g = self.epoch.lock().unwrap_or_else(|e| e.into_inner());
        if *g != seen_epoch {
            return *g;
        }
        let (g, _) = self
            .cv
            .wait_timeout(g, timeout)
            .unwrap_or_else(|e| e.into_inner());
        *g
    }
}

/// Manages one independent background worker thread per active `target_instance_id`.
#[derive(Default)]
pub struct DeliveryQueueScheduler {
    daemon: Mutex<Option<Weak<DaemonState>>>,
    workers: Mutex<HashMap<String, Arc<TargetWorkerSignal>>>,
    active_workers: AtomicUsize,
}

impl DeliveryQueueScheduler {
    /// Attach the owning `Arc<DaemonState>` weak handle right after daemon initialization.
    pub fn attach(&self, state: Weak<DaemonState>) {
        let mut g = self.daemon.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(state);
    }

    /// Weak handle to the owning daemon (set by [`Self::attach`]) so long-lived callbacks (e.g.
    /// `dsh` ACP state listeners) can call [`Self::nudge_target`] without a strong `Arc` cycle.
    pub(crate) fn daemon_handle(&self) -> Option<Weak<DaemonState>> {
        self.daemon
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Test-only: whether the per-target background worker for `target_instance_id` is running.
    #[cfg(all(test, unix))]
    pub(crate) fn is_worker_active_for_test(&self, target_instance_id: &str) -> bool {
        self.workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(target_instance_id)
            .is_some_and(|sig| sig.active.load(Ordering::SeqCst))
    }

    /// Spawn a non-blocking one-shot verification pass for specific in-flight `delivery_unknown`
    /// item IDs (e.g., triggered post-commit by `manage revoke` per M1 / FIX-04).
    pub fn verify_unknown_items_async(&self, item_ids: Vec<String>) {
        if item_ids.is_empty() {
            return;
        }
        let state = {
            let g = self.daemon.lock().unwrap_or_else(|e| e.into_inner());
            g.as_ref().and_then(Weak::upgrade)
        };
        let Some(state) = state else {
            return;
        };
        if state.is_stopping() {
            return;
        }
        verify_pending_unknowns_for_ids(state, item_ids);
    }

    /// Wake or spawn the independent background worker for `target_instance_id`.
    pub fn nudge_target(&self, target_instance_id: &str) {
        let state = {
            let g = self.daemon.lock().unwrap_or_else(|e| e.into_inner());
            g.as_ref().and_then(Weak::upgrade)
        };
        let Some(state) = state else {
            return;
        };
        if state.is_stopping() {
            return;
        }

        let signal = {
            let mut map = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            map.entry(target_instance_id.to_string())
                .or_insert_with(|| Arc::new(TargetWorkerSignal::new()))
                .clone()
        };
        signal.bump();

        if signal
            .active
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.active_workers.fetch_add(1, Ordering::SeqCst);
            let target_id = target_instance_id.to_string();
            let worker_state = Arc::clone(&state);
            let worker_sig = Arc::clone(&signal);
            let spawn_res = thread::Builder::new()
                .name(format!("queue-{}", &target_id[..target_id.len().min(12)]))
                .spawn(move || {
                    worker_loop(worker_state, target_id, worker_sig);
                });
            if spawn_res.is_err() {
                signal.active.store(false, Ordering::SeqCst);
                self.active_workers.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    /// Resume all live, unpaused targets that have recovered `queued` items after daemon startup,
    /// and run a non-blocking automatic verification pass for any pending `delivery_unknown` items
    /// (e.g. items recovered from a mid-send crash, #42 AC2).
    ///
    /// Respects `queue-resume-gate.json` three-state semantics (FIX-05.1/5.2/5.4):
    /// - `None` (no active gate): normal restart; nudges all resumable targets and runs startup
    ///   unknown verification.
    /// - `Some(None)` (legacy `cutoff=null` or fail-closed gate load failure): returns immediately
    ///   without nudging any target or running unknown verification.
    /// - `Some(Some(max_seq))`: nudges ONLY targets whose FIFO head queued item has real
    ///   `seq > max_seq` (e.g. all new items when `max_seq == 0`, or unrelated targets with new
    ///   items after reinstall) while keeping gated heads (`seq <= max_seq`) and `delivery_unknown`
    ///   items strictly isolated.
    pub fn resume_unpaused_targets(&self, state: &Arc<DaemonState>) {
        let gate_cutoff = state.queue_resume_gate_cutoff();
        let notif_cutoff = crate::daemon::handlers::control::notification_cutoff_from_gate_state(
            &state.queue_resume_gate_state(),
        );
        let mut targets_to_nudge: Vec<String> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

        if !matches!(gate_cutoff, Some(None)) {
            let targets = {
                let store = state.store();
                store.list_resumable_queued_targets().unwrap_or_default()
            };
            for target_id in targets {
                if gate_cutoff.is_some() {
                    let head_allowed = {
                        let store = state.store();
                        match store.peek_head_queued_item(&target_id) {
                            Ok(Some(head)) => {
                                !is_queue_item_gated_by_resume_gate(&head, gate_cutoff)
                            }
                            Ok(None) | Err(_) => false,
                        }
                    };
                    if !head_allowed {
                        continue;
                    }
                }
                if seen.insert(target_id.clone()) {
                    targets_to_nudge.push(target_id);
                }
            }
        }

        // FIX-10.8: Also wake unpaused targets with ungated v6 pending `notification_jobs`
        // (respecting the independent FIX-05 × FIX-10 `paused_notification_cutoff` and NEVER
        // bypassing `delivery_unknown` target pauses).
        if !matches!(notif_cutoff, Some(None)) {
            let notif_targets = {
                let store = state.store();
                store
                    .list_pending_notification_target_ids(notif_cutoff)
                    .unwrap_or_default()
            };
            for target_id in notif_targets {
                let is_paused = {
                    let store = state.store();
                    store
                        .get_target_queue_state(&target_id)
                        .ok()
                        .flatten()
                        .is_some_and(|tqs| tqs.paused_reason.is_some())
                };
                if is_paused {
                    continue;
                }
                if seen.insert(target_id.clone()) {
                    targets_to_nudge.push(target_id);
                }
            }
        }

        for target_id in targets_to_nudge {
            self.nudge_target(&target_id);
        }
        if gate_cutoff.is_none() {
            verify_pending_unknowns_on_startup(Arc::clone(state));
        }
    }

    /// Resume ONLY explicitly confirmed eligible unpaused targets after user confirmation of
    /// `queue-resume-gate.json` (#46 AC3). NEVER auto-verifies or unpauses `delivery_unknown`
    /// targets — those remain strictly isolated for manual `resolve_delivery`.
    pub fn resume_eligible_targets_after_confirm(&self, target_ids: &[String]) {
        for target_id in target_ids {
            self.nudge_target(target_id);
        }
    }

    /// Wake all sleeping target workers immediately during graceful daemon shutdown.
    pub fn notify_shutdown(&self) {
        let signals: Vec<Arc<TargetWorkerSignal>> = {
            let map = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            map.values().cloned().collect()
        };
        for sig in signals {
            sig.bump();
        }
    }
}

/// Pure helper evaluating whether `item` is gated by a previously snapshotted
/// [`DaemonState::queue_resume_gate_cutoff`] value:
/// - `None`: no pause gate active (`false`).
/// - `Some(None)`: fail-closed legacy/corrupt gate (`true`).
/// - `Some(Some(max_seq))`: fail-closed (`true`) if `max_seq < 0`; otherwise gated iff
///   `item.seq <= max_seq`.
///
/// Callers MUST snapshot `gate_cutoff = state.queue_resume_gate_cutoff()` BEFORE locking
/// `state.store()` so lock acquisition strictly follows
/// `instance_locks -> queue_gate_lock -> queue_resume_gate -> store` (FIX-20).
pub(crate) const fn is_queue_item_gated_by_resume_gate(
    item: &DeliveryQueueItem,
    gate_cutoff: Option<Option<i64>>,
) -> bool {
    match gate_cutoff {
        None => false,
        Some(None) => true,
        Some(Some(max_seq)) => max_seq < 0 || item.seq <= max_seq,
    }
}

/// Snapshot `queue_resume_gate_cutoff` BEFORE locking `store` and check whether
/// `target_instance_id` has an unpaused, ungated queued head item requiring a worker re-nudge
/// (canonical lock order: `queue_resume_gate -> store`, FIX-20).
pub(crate) fn has_actionable_queued_work_for_target(
    state: &DaemonState,
    target_instance_id: &str,
) -> bool {
    let gate_cutoff = state.queue_resume_gate_cutoff();
    if matches!(gate_cutoff, Some(None)) {
        return false;
    }
    let store = state.store();
    match store.get_target_queue_state(target_instance_id) {
        Ok(Some(s)) if s.paused_reason.is_some() => false,
        Ok(_) => match store.peek_head_queued_item(target_instance_id) {
            Ok(Some(head)) => !is_queue_item_gated_by_resume_gate(&head, gate_cutoff),
            Ok(None) => false,
            // Transient SQLite busy/error: assume work may exist so queued items never strand.
            Err(_) => true,
        },
        Err(_) => true,
    }
}

/// Snapshot `queue_resume_gate_cutoff` BEFORE locking `store` and check whether another ungated
/// queued item is waiting behind a just-delivered direct item so the background worker should be
/// woken immediately (canonical lock order: `queue_resume_gate -> store`, FIX-20).
pub(crate) fn has_ungated_next_queued_item(state: &DaemonState, target_instance_id: &str) -> bool {
    let gate_cutoff = state.queue_resume_gate_cutoff();
    if matches!(gate_cutoff, Some(None)) {
        return false;
    }
    let store = state.store();
    store
        .peek_head_queued_item(target_instance_id)
        .ok()
        .flatten()
        .is_some_and(|next| !is_queue_item_gated_by_resume_gate(&next, gate_cutoff))
}

enum WorkerPollOutcome {
    /// Delivered or failed one head item; re-check immediately for the next FIFO item.
    ContinueImmediately,
    /// Head item stayed queued due to protection/busy/unreachable; sleep until backoff or nudge.
    Backoff,
    /// No more dispatchable queued items (queue empty, target paused, or target ended).
    StopWorker,
}

fn worker_loop(
    state: Arc<DaemonState>,
    target_instance_id: String,
    signal: Arc<TargetWorkerSignal>,
) {
    let poll_interval = Duration::from_millis(if state.paths.test_mode {
        WORKER_POLL_TEST_MS
    } else {
        WORKER_POLL_PROD_MS
    });

    while !state.is_stopping() {
        let seen_epoch = signal.current_epoch();
        match poll_target_once(&state, &target_instance_id) {
            WorkerPollOutcome::ContinueImmediately => continue,
            WorkerPollOutcome::Backoff => {
                if state.is_stopping() {
                    break;
                }
                let _ = signal.wait_timeout(seen_epoch, poll_interval);
            }
            WorkerPollOutcome::StopWorker => {
                // Re-check epoch before releasing active slot so a concurrent enqueue nudge is never lost.
                if signal.current_epoch() != seen_epoch && !state.is_stopping() {
                    continue;
                }
                break;
            }
        }
    }

    signal.active.store(false, Ordering::SeqCst);
    state.queue.active_workers.fetch_sub(1, Ordering::SeqCst);

    // If a concurrent nudge arrived right as we cleared `active`, re-nudge so no queued item
    // or pending notification job strands.
    if !state.is_stopping() {
        let has_queue_work = has_actionable_queued_work_for_target(&state, &target_instance_id);
        let has_notif_work = crate::daemon::notifications::has_actionable_pending_notifications(
            &state,
            &target_instance_id,
        );
        if has_queue_work || has_notif_work {
            state.queue.nudge_target(&target_instance_id);
        }
    }
}

fn poll_target_once(state: &Arc<DaemonState>, target_instance_id: &str) -> WorkerPollOutcome {
    if state.is_stopping() {
        return WorkerPollOutcome::StopWorker;
    }
    let _mut_guard = match state.try_enter_mutation() {
        Ok(g) => g,
        Err(_) => return WorkerPollOutcome::StopWorker,
    };

    // Fast target pause check before touching notifications or delivery_queue.
    {
        let store = state.store();
        match store.get_target_queue_state(target_instance_id) {
            Ok(Some(tqs)) if tqs.paused_reason.is_some() => {
                return WorkerPollOutcome::StopWorker;
            }
            Ok(_) => {}
            Err(_) => return WorkerPollOutcome::Backoff,
        }
    }

    // Drain ONE ungated pending notification job for this target before ordinary queue items
    // (FIX-10.2/10.8: reuses this per-target worker & backoff under `_mut_guard`!).
    match crate::daemon::notifications::drain_one_pending_notification_for_target(
        state,
        target_instance_id,
    ) {
        crate::daemon::notifications::NotificationDrainStep::Progressed => {
            return WorkerPollOutcome::ContinueImmediately;
        }
        crate::daemon::notifications::NotificationDrainStep::DeferredBackoff => {
            return WorkerPollOutcome::Backoff;
        }
        crate::daemon::notifications::NotificationDrainStep::TargetPaused => {
            return WorkerPollOutcome::StopWorker;
        }
        crate::daemon::notifications::NotificationDrainStep::NoWorkOrDshOwned => {}
    }

    let target_lock = state.instance_locks.lock_for(target_instance_id);
    let target_guard = Some(target_lock.lock().unwrap_or_else(|e| e.into_inner()));
    let gate_cutoff = state.queue_resume_gate_cutoff();

    let head = {
        let store = state.store();
        match store.get_target_queue_state(target_instance_id) {
            Ok(Some(tqs)) if tqs.paused_reason.is_some() => {
                return WorkerPollOutcome::StopWorker;
            }
            Ok(_) => {}
            Err(_) => return WorkerPollOutcome::Backoff,
        }
        match store.peek_head_queued_item(target_instance_id) {
            Ok(Some(item)) => item,
            Ok(None) => return WorkerPollOutcome::StopWorker,
            Err(_) => return WorkerPollOutcome::Backoff,
        }
    };

    if is_queue_item_gated_by_resume_gate(&head, gate_cutoff) {
        if head.defer_reason != Some(DeliveryDeferReason::QueueResumeGatePaused) {
            let mut store = state.store();
            let _ = store.defer_queue_item(
                &head.message_id,
                false,
                DeliveryDeferReason::QueueResumeGatePaused,
                Some("queue_resume_gate"),
                Some(DeliveryDeferReason::QueueResumeGatePaused.human_summary()),
                false,
                now_utc_ms(),
            );
        }
        return WorkerPollOutcome::StopWorker;
    }

    match dispatch_batch_under_lock(state, &head, None, None, target_guard, Vec::new()) {
        DispatchOutcome::Delivered { .. }
        | DispatchOutcome::AutoConfirmed { .. }
        | DispatchOutcome::Failed(_) => WorkerPollOutcome::ContinueImmediately,
        DispatchOutcome::Queued {
            target_paused_reason: Some(_),
            ..
        }
        | DispatchOutcome::Unknown(_) => WorkerPollOutcome::StopWorker,
        DispatchOutcome::Queued { .. } => WorkerPollOutcome::Backoff,
        DispatchOutcome::StoreFailure(_) => WorkerPollOutcome::Backoff,
    }
}

/// Shared pre-send input-protection evaluation result reused by BOTH ordinary `delivery_queue`
/// dispatch (`D/queue.rs`) and durable notification delivery (`D/notifications.rs`, FIX-10.2/10.5).
pub(crate) enum PreSendProtectionCheck {
    SafeToSend,
    Defer(DeliveryDeferReason),
    TargetGone(PatmatError),
    ReadFailed(PatmatError),
}

/// Evaluate host-specific pre-send input protection without holding any SQLite lock:
/// - First validates live host status (`working` / `blocked` / unknown -> `Defer`, 0 `read_screen`).
/// - On `herdr` non-`dsh`, reads the terminal screen in memory (`HERDR_PROTECTION_READ_LINES`)
///   and classifies via `snap.assess_for_host()` (strictly single-line empty input with no dialog
///   and no active work; fails closed to `Defer` / `ReadFailed` on multiline, draft, dialog,
///   unrecognizable screen, or `read_screen` error).
/// - On `hc`, preserves native `hc get` status + `hc send` native protection (never fails closed
///   on plain-text `hc read` placeholders and never sends raw keystrokes/Enter).
pub(crate) fn assess_target_input_protection(
    adapter: &dyn HostAdapter,
    target_addr: &HostAddress,
    host: HostKind,
    is_dsh: bool,
    raw_host_status: &str,
) -> PreSendProtectionCheck {
    let status_only_check =
        evaluate_target_input_protection(HostKind::Hc, is_dsh, raw_host_status, None);
    let decision = match status_only_check {
        InputProtectionDecision::Defer(reason) => InputProtectionDecision::Defer(reason),
        InputProtectionDecision::SafeToSend => {
            if host == HostKind::Herdr && !is_dsh {
                match adapter.read_screen(target_addr, HERDR_PROTECTION_READ_LINES) {
                    Ok(snap) => {
                        let assessment = snap.assess_for_host();
                        if assessment.multiline_draft {
                            InputProtectionDecision::Defer(DeliveryDeferReason::InputNotEmpty)
                        } else {
                            evaluate_target_input_protection(
                                HostKind::Herdr,
                                false,
                                raw_host_status,
                                Some(assessment),
                            )
                        }
                    }
                    Err(e)
                        if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) =>
                    {
                        return PreSendProtectionCheck::TargetGone(e);
                    }
                    Err(e) => return PreSendProtectionCheck::ReadFailed(e),
                }
            } else {
                evaluate_target_input_protection(host, is_dsh, raw_host_status, None)
            }
        }
    };
    match decision {
        InputProtectionDecision::SafeToSend => PreSendProtectionCheck::SafeToSend,
        InputProtectionDecision::Defer(reason) => PreSendProtectionCheck::Defer(reason),
    }
}

/// Result of attempting immediate or queued dispatch of one `delivery_queue` item.
#[derive(Debug)]
pub enum DispatchOutcome {
    /// Confirmed delivered to the host (`receipt = true`).
    Delivered {
        execution: ExecutionState,
        to_brief: String,
        opened_turn: Option<ManagedTurnRecord>,
    },
    /// Host ack was lost (`delivery_unknown`, `deliveries.state = 'unknown'`, `receipt = false`),
    /// but immediate automatic verification by `(original_instance, input_marker, turn)` confirmed
    /// receipt and unpaused the target queue (#42 AC2).
    AutoConfirmed {
        to_brief: String,
        warnings: Vec<String>,
    },
    /// Durably queued and deferred (protection, busy, unreachable, paused, or queue ahead).
    Queued {
        defer_reason: Option<DeliveryDeferReason>,
        last_attempt_at: Option<i64>,
        target_paused_reason: Option<String>,
        to_brief: String,
    },
    /// Confirmed NOT delivered (permanent host rejection or confirmed target exit/replacement).
    Failed(PatmatError),
    /// Uncertain post-send outcome (`delivery_unknown`); THIS target's queue is now paused.
    Unknown(PatmatError),
    /// SQLite persistence failure during Transaction C (exit 10, carries `request_id`).
    StoreFailure(PatmatError),
}

/// Record an immediately-unreachable deferral right after Transaction A (when live pre-dispatch
/// `adapter.inspect` returned transient `HostUnavailable` / `ReadFailed`), persisting
/// `defer_reason = target_unreachable` and `last_attempt_at` and waking the target worker.
pub fn defer_unreachable_after_enqueue(
    state: &DaemonState,
    target_instance_id: &str,
    message_id: &str,
    err: &PatmatError,
    target_display: &str,
    target_kind: &str,
) -> DispatchOutcome {
    let now = now_utc_ms();
    {
        let mut store = state.store();
        let _ = store.defer_queue_item(
            message_id,
            false,
            DeliveryDeferReason::TargetUnreachable,
            Some(err.code.as_str()),
            Some(&err.message),
            false,
            now,
        );
    }
    state.queue.nudge_target(target_instance_id);
    DispatchOutcome::Queued {
        defer_reason: Some(DeliveryDeferReason::TargetUnreachable),
        last_attempt_at: Some(now),
        target_paused_reason: None,
        to_brief: format!("{target_display} ({target_kind}, unreachable)"),
    }
}

/// Synchronous fast-path called right after Transaction A in `ask`, `tell`, and `ask_agent`.
///
/// Reuses `prefetched_target` (already inspected under `target_guard`) so there is no redundant
/// `adapter.inspect()` round-trip on the inline path while still enforcing full host-specific
/// input protection (`herdr` `read_screen`, `hc` native protection), FIFO ordering, per-target
/// pause isolation, and crash-safe send claiming.
pub fn try_dispatch_item_now(
    state: &DaemonState,
    target_instance_id: &str,
    message_id: &str,
    prefetched_target: HostAgent,
    target_guard: Option<MutexGuard<'_, ()>>,
    warnings: Vec<String>,
) -> DispatchOutcome {
    let now = now_utc_ms();
    let target_display = prefetched_target
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&prefetched_target.pane_id)
        .to_string();
    let to_brief = format!(
        "{target_display} ({}, {})",
        prefetched_target.kind, prefetched_target.status
    );

    // 1. Check per-target pause state, pre-reinstall queue pause gate & FIFO head order before
    //    attempting inline dispatch (snapshot `gate_cutoff` BEFORE locking `store`, FIX-20).
    let gate_cutoff = state.queue_resume_gate_cutoff();
    let (item, head_item, paused_reason, is_head) = {
        let store = state.store();
        let paused = store
            .get_target_queue_state(target_instance_id)
            .ok()
            .flatten()
            .and_then(|s| s.paused_reason);
        let pending = store
            .list_pending_queue_items_for_target(target_instance_id)
            .unwrap_or_default();
        let head_item = pending.first().cloned();
        let head_matches = head_item
            .as_ref()
            .is_some_and(|first| first.message_id == message_id);
        let ours = pending
            .into_iter()
            .find(|it| it.message_id == message_id)
            .or_else(|| store.get_queue_item(message_id).ok().flatten());
        (ours, head_item, paused, head_matches)
    };

    let Some(item) = item else {
        return DispatchOutcome::Failed(
            PatmatError::new(
                ErrorCode::OperationUnknown,
                format!("queued item {message_id} not found immediately after admission"),
            )
            .with_stage("delivery")
            .with_request_id(message_id),
        );
    };

    if is_queue_item_gated_by_resume_gate(&item, gate_cutoff) {
        let mut store = state.store();
        let _ = store.defer_queue_item(
            message_id,
            false,
            DeliveryDeferReason::QueueResumeGatePaused,
            Some("queue_resume_gate"),
            Some(DeliveryDeferReason::QueueResumeGatePaused.human_summary()),
            false,
            now,
        );
        drop(store);
        drop(target_guard);
        state.waiters.notify_ask(message_id);
        return DispatchOutcome::Queued {
            defer_reason: Some(DeliveryDeferReason::QueueResumeGatePaused),
            last_attempt_at: Some(now),
            target_paused_reason: Some("queue_resume_gate".to_string()),
            to_brief,
        };
    }

    if let Some(reason) = paused_reason {
        let mut store = state.store();
        let _ = store.defer_queue_item(
            message_id,
            false,
            DeliveryDeferReason::TargetPaused,
            Some(&reason),
            Some("target queue is paused pending uncertain delivery resolution"),
            false,
            now,
        );
        drop(store);
        drop(target_guard);
        state.waiters.notify_ask(message_id);
        return DispatchOutcome::Queued {
            defer_reason: Some(DeliveryDeferReason::TargetPaused),
            last_attempt_at: Some(now),
            target_paused_reason: Some(reason),
            to_brief,
        };
    }

    if !is_head {
        let head_gated = head_item
            .as_ref()
            .is_some_and(|h| is_queue_item_gated_by_resume_gate(h, gate_cutoff));
        let mut store = state.store();
        let _ = store.defer_queue_item(
            message_id,
            false,
            DeliveryDeferReason::QueueAhead,
            head_gated.then_some("queue_resume_gate"),
            Some(DeliveryDeferReason::QueueAhead.human_summary()),
            false,
            now,
        );
        drop(store);
        drop(target_guard);
        if !head_gated {
            state.queue.nudge_target(target_instance_id);
        }
        return DispatchOutcome::Queued {
            defer_reason: Some(DeliveryDeferReason::QueueAhead),
            last_attempt_at: Some(now),
            target_paused_reason: head_gated.then(|| "queue_resume_gate".to_string()),
            to_brief,
        };
    }

    let outcome = dispatch_batch_under_lock(
        state,
        &item,
        Some(message_id),
        Some(prefetched_target),
        target_guard,
        warnings,
    );
    match &outcome {
        DispatchOutcome::Queued {
            target_paused_reason: None,
            ..
        } => {
            state.queue.nudge_target(target_instance_id);
        }
        // If more non-gated items arrived behind this one while we dispatched, wake worker immediately.
        DispatchOutcome::Delivered { .. }
            if has_ungated_next_queued_item(state, target_instance_id) =>
        {
            state.queue.nudge_target(target_instance_id);
        }
        _ => {}
    }
    outcome
}

fn dispatch_batch_under_lock(
    state: &DaemonState,
    head: &DeliveryQueueItem,
    required_head_message_id: Option<&str>,
    prefetched_target: Option<HostAgent>,
    mut target_guard: Option<MutexGuard<'_, ()>>,
    warnings: Vec<String>,
) -> DispatchOutcome {
    let now = now_utc_ms();

    // 1. Load live instance & session metadata from SQLite.
    let (target_inst, target_sess) = {
        let store = state.store();
        let inst = match store.get_instance(&head.target_instance_id) {
            Ok(Some(i)) => i,
            Ok(None) => {
                return DispatchOutcome::Failed(
                    PatmatError::new(
                        ErrorCode::TargetGone,
                        format!("target instance {} no longer exists", head.target_address),
                    )
                    .with_stage("delivery")
                    .with_host(head.target_host.as_str())
                    .with_target(&head.target_address)
                    .with_request_id(&head.message_id)
                    .with_operation_id(&head.operation_id)
                    .with_delivery(DeliveryCertainty::Failed),
                );
            }
            Err(e) => return DispatchOutcome::StoreFailure(e),
        };
        let sess = match store.get_session(&head.target_session_id) {
            Ok(Some(s)) => s,
            Ok(None) => {
                return DispatchOutcome::Failed(
                    PatmatError::new(
                        ErrorCode::TargetGone,
                        format!(
                            "workspace session for {} no longer exists",
                            head.target_address
                        ),
                    )
                    .with_stage("delivery")
                    .with_host(head.target_host.as_str())
                    .with_target(&head.target_address)
                    .with_request_id(&head.message_id)
                    .with_operation_id(&head.operation_id)
                    .with_delivery(DeliveryCertainty::Failed),
                );
            }
            Err(e) => return DispatchOutcome::StoreFailure(e),
        };
        (inst, sess)
    };

    if target_inst.ended_at.is_some() {
        let terminated = {
            let mut store = state.store();
            store.end_target_and_terminate_queue_detailed(
                &head.target_instance_id,
                "target_gone",
                now,
            )
        };
        let outcome = match terminated {
            Ok(outcome) => outcome,
            Err(e) => return DispatchOutcome::StoreFailure(e),
        };
        drop(target_guard.take());
        wake_terminated_queue(state, &outcome);
        return DispatchOutcome::Failed(
            PatmatError::new(
                ErrorCode::TargetGone,
                format!(
                    "Target {} exited before delivery of {}; confirmed not delivered.",
                    head.target_address, head.message_id
                ),
            )
            .with_stage("delivery")
            .with_host(head.target_host.as_str())
            .with_target(&head.target_address)
            .with_request_id(&head.message_id)
            .with_operation_id(&head.operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .normalized(),
        );
    }

    // 2. For sub-agents, check if another open managed turn occupies the single turn slot BEFORE
    //    touching host I/O so queued management tasks wait cleanly without noisy screen reads.
    {
        let store = state.store();
        if let Ok(Some(open)) = store.get_open_managed_turn(&head.target_instance_id) {
            if open.ask_id != head.message_id {
                drop(store);
                let mut store = state.store();
                let _ = store.defer_queue_item(
                    &head.message_id,
                    false,
                    DeliveryDeferReason::TurnActive,
                    Some("turn_active"),
                    Some(DeliveryDeferReason::TurnActive.human_summary()),
                    false,
                    now,
                );
                return DispatchOutcome::Queued {
                    defer_reason: Some(DeliveryDeferReason::TurnActive),
                    last_attempt_at: Some(now),
                    target_paused_reason: None,
                    to_brief: format!("{} ({}, busy)", head.target_display, target_inst.kind),
                };
            }
        }
    }

    // 2b. If a Main Agent is currently in `stopping` state (unconfirmed `interrupt_agent`),
    //     defer queued items cleanly so the next turn cannot start before stop is confirmed (#37).
    if state.main_turn_stops.is_stopping(&head.target_instance_id) {
        let mut store = state.store();
        let _ = store.defer_queue_item(
            &head.message_id,
            false,
            DeliveryDeferReason::TurnActive,
            Some("turn_stopping"),
            Some("Target turn is currently stopping; queued task waiting for stop confirmation."),
            false,
            now,
        );
        return DispatchOutcome::Queued {
            defer_reason: Some(DeliveryDeferReason::TurnActive),
            last_attempt_at: Some(now),
            target_paused_reason: None,
            to_brief: format!("{} ({}, stopping)", head.target_display, target_inst.kind),
        };
    }

    let ws = WorkspaceSession {
        host: target_sess.host,
        session_name: target_sess.session_name,
        endpoint: target_sess.endpoint,
        host_generation: target_sess.host_generation,
    };
    let target_addr = HostAddress {
        session: ws.clone(),
        pane_id: target_inst.pane_id.clone(),
    };
    let adapter = state.adapter(head.target_host);
    let is_dsh = dsh::inspect_if_dsh(state, &target_addr).is_some();

    // 3. Live target verification & host-specific input protection (NO SQLite lock held!).
    let fresh_target = match prefetched_target {
        Some(t) => t,
        None => {
            let inspect_res = match dsh::inspect_if_dsh(state, &target_addr) {
                Some(res) => res,
                None => adapter.inspect(&target_addr, now),
            };
            match inspect_res {
                Ok(t) => t,
                Err(e) if matches!(e.code, ErrorCode::TargetNotFound | ErrorCode::TargetGone) => {
                    let terminated = {
                        let mut store = state.store();
                        store.end_target_and_terminate_queue_detailed(
                            &head.target_instance_id,
                            "target_gone",
                            now,
                        )
                    };
                    let outcome = match terminated {
                        Ok(outcome) => outcome,
                        Err(err) => return DispatchOutcome::StoreFailure(err),
                    };
                    drop(target_guard.take());
                    wake_terminated_queue(state, &outcome);
                    return DispatchOutcome::Failed(
                        PatmatError::new(
                            ErrorCode::TargetGone,
                            format!(
                                "Target {} exited before delivery of {}; confirmed not delivered.",
                                head.target_address, head.message_id
                            ),
                        )
                        .with_stage("delivery")
                        .with_host(head.target_host.as_str())
                        .with_target(&head.target_address)
                        .with_request_id(&head.message_id)
                        .with_operation_id(&head.operation_id)
                        .with_delivery(DeliveryCertainty::Failed)
                        .normalized(),
                    );
                }
                Err(e) => {
                    let mut store = state.store();
                    let _ = store.defer_queue_item(
                        &head.message_id,
                        false,
                        DeliveryDeferReason::TargetUnreachable,
                        Some(e.code.as_str()),
                        Some(&e.message),
                        false,
                        now,
                    );
                    return DispatchOutcome::Queued {
                        defer_reason: Some(DeliveryDeferReason::TargetUnreachable),
                        last_attempt_at: Some(now),
                        target_paused_reason: None,
                        to_brief: format!(
                            "{} ({}, unreachable)",
                            head.target_display, target_inst.kind
                        ),
                    };
                }
            }
        }
    };

    let target_display = fresh_target
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&fresh_target.pane_id)
        .to_string();
    let to_brief = format!(
        "{target_display} ({}, {})",
        fresh_target.kind, fresh_target.status
    );

    // Verify exact incarnation & delivery eligibility (replacement / exit to shell MUST terminate,
    // NEVER redirecting queued messages to a same-name reopened instance!). On `hc`, an agent
    // executing a transient foreground shell command (e.g. `bash`/`zsh`) temporarily reports
    // `listed: false, incarnation: None`; check `check_hc_transient_live` first so we defer as
    // busy instead of permanently killing a live target and terminating its queue (#39 AC1/AC4).
    let same_incarnation = fresh_target.incarnation.as_ref().is_some_and(|inc| {
        inc.kind == target_inst.incarnation_kind && inc.value == target_inst.incarnation_value
    });
    if !fresh_target.listed
        || !fresh_target.identity_verified
        || !fresh_target.delivery_eligible
        || fresh_target.kind != target_inst.kind
        || !same_incarnation
    {
        if head.target_host == HostKind::Hc && !is_dsh && !fresh_target.listed {
            let expected_inc = Incarnation {
                kind: target_inst.incarnation_kind.clone(),
                value: target_inst.incarnation_value.clone(),
                source: "store".into(),
            };
            match check_hc_transient_live(
                state,
                adapter,
                &target_addr,
                &target_inst.session_id,
                &target_inst.kind,
                &expected_inc,
                &target_inst,
            ) {
                HcTransientCheck::ConfirmedTransient => {
                    let mut store = state.store();
                    let _ = store.defer_queue_item(
                        &head.message_id,
                        false,
                        DeliveryDeferReason::TargetWorking,
                        Some("target_working"),
                        Some(
                            "Target is running a transient foreground command on hc; deferring delivery.",
                        ),
                        false,
                        now,
                    );
                    return DispatchOutcome::Queued {
                        defer_reason: Some(DeliveryDeferReason::TargetWorking),
                        last_attempt_at: Some(now),
                        target_paused_reason: None,
                        to_brief: format!(
                            "{} ({}, working)",
                            head.target_display, target_inst.kind
                        ),
                    };
                }
                HcTransientCheck::Unknown => {
                    let mut store = state.store();
                    let _ = store.defer_queue_item(
                        &head.message_id,
                        false,
                        DeliveryDeferReason::TargetUnreachable,
                        Some("host_unavailable"),
                        Some("Could not verify hc transient live status; deferring delivery."),
                        false,
                        now,
                    );
                    return DispatchOutcome::Queued {
                        defer_reason: Some(DeliveryDeferReason::TargetUnreachable),
                        last_attempt_at: Some(now),
                        target_paused_reason: None,
                        to_brief: format!(
                            "{} ({}, unreachable)",
                            head.target_display, target_inst.kind
                        ),
                    };
                }
                HcTransientCheck::NotTransient => {}
            }
        }
        let terminated = {
            let mut store = state.store();
            store.end_target_and_terminate_queue_detailed(
                &head.target_instance_id,
                "stale_instance",
                now,
            )
        };
        let outcome = match terminated {
            Ok(outcome) => outcome,
            Err(e) => return DispatchOutcome::StoreFailure(e),
        };
        drop(target_guard.take());
        wake_terminated_queue(state, &outcome);
        return DispatchOutcome::Failed(
            PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "Target {} was replaced or exited before delivery of {}; confirmed not delivered.",
                    head.target_address, head.message_id
                ),
            )
            .with_stage("delivery")
            .with_host(head.target_host.as_str())
            .with_target(&head.target_address)
            .with_request_id(&head.message_id)
            .with_operation_id(&head.operation_id)
            .with_delivery(DeliveryCertainty::Failed)
            .normalized(),
        );
    }

    // Evaluate host-specific input protection (AC2 / FIX-10.2 shared helper):
    // - Check host status first (avoids unnecessary `read_screen` subprocess when already working/blocked).
    // - On `herdr` non-`dsh`, when status is `idle`/`done`, ALSO read the real terminal screen in
    //   memory and classify via `assess_for_host()` (zero persistence!).
    // - On `hc`, rely on `hc` native status + `hc send` native protection (never failing closed on
    //   plain-text `hc read` placeholders).
    match assess_target_input_protection(
        adapter,
        &target_addr,
        head.target_host,
        is_dsh,
        &fresh_target.status,
    ) {
        PreSendProtectionCheck::SafeToSend => {}
        PreSendProtectionCheck::Defer(reason) => {
            let mut store = state.store();
            let _ = store.defer_queue_item(
                &head.message_id,
                false,
                reason,
                Some(reason.as_str()),
                Some(reason.human_summary()),
                false,
                now,
            );
            return DispatchOutcome::Queued {
                defer_reason: Some(reason),
                last_attempt_at: Some(now),
                target_paused_reason: None,
                to_brief,
            };
        }
        PreSendProtectionCheck::TargetGone(_) => {
            let terminated = {
                let mut store = state.store();
                store.end_target_and_terminate_queue_detailed(
                    &head.target_instance_id,
                    "target_gone",
                    now,
                )
            };
            let outcome = match terminated {
                Ok(outcome) => outcome,
                Err(e) => return DispatchOutcome::StoreFailure(e),
            };
            drop(target_guard.take());
            wake_terminated_queue(state, &outcome);
            return DispatchOutcome::Failed(
                PatmatError::new(
                    ErrorCode::TargetGone,
                    format!(
                        "Target {} exited before delivery of {}; confirmed not delivered.",
                        head.target_address, head.message_id
                    ),
                )
                .with_stage("delivery")
                .with_host(head.target_host.as_str())
                .with_target(&head.target_address)
                .with_request_id(&head.message_id)
                .with_operation_id(&head.operation_id)
                .with_delivery(DeliveryCertainty::Failed)
                .normalized(),
            );
        }
        PreSendProtectionCheck::ReadFailed(e) => {
            let mut store = state.store();
            let _ = store.defer_queue_item(
                &head.message_id,
                false,
                DeliveryDeferReason::TargetUnreachable,
                Some(e.code.as_str()),
                Some(&e.message),
                false,
                now,
            );
            return DispatchOutcome::Queued {
                defer_reason: Some(DeliveryDeferReason::TargetUnreachable),
                last_attempt_at: Some(now),
                target_paused_reason: None,
                to_brief,
            };
        }
    }

    // Deterministic test-only pre-claim pause gate (`<state_dir>/test_pause_before_claim.gate`) so
    // concurrency tests can deterministically run `revoke` / `cancel` / `replace` strictly AFTER
    // host input-protection returned `SafeToSend` and strictly BEFORE `claim_next_delivery_batch`
    // acquires the SQLite send claim (#40 AC2/AC4).
    #[cfg(feature = "test-support")]
    let mut _reacquired_lock: Option<Arc<Mutex<()>>> = None;
    #[cfg(feature = "test-support")]
    let mut _reacquired_guard: Option<MutexGuard<'_, ()>> = None;
    #[cfg(feature = "test-support")]
    if state.paths.test_mode {
        let gate_path = state.paths.state_dir.join("test_pause_before_claim.gate");
        if let Ok(filter) = std::fs::read_to_string(&gate_path) {
            let trimmed = filter.trim();
            if trimmed.is_empty() || trimmed == head.message_id {
                let marker_path = state
                    .paths
                    .state_dir
                    .join("test_paused_before_claim.marker");
                let _ = std::fs::write(&marker_path, &head.message_id);
                let held_guard = target_guard.take();
                drop(held_guard);
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while gate_path.exists()
                    && !state.is_stopping()
                    && std::time::Instant::now() < deadline
                {
                    thread::sleep(Duration::from_millis(10));
                }
                _reacquired_lock = Some(state.instance_locks.lock_for(&head.target_instance_id));
                _reacquired_guard = Some(
                    _reacquired_lock
                        .as_ref()
                        .unwrap()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()),
                );
            }
        }
    }

    // 4. Transaction B: atomically claim exact active compatible batch in SQLite BEFORE host call!
    //    Acquire `queue_gate_lock` strictly for the RAM gate read + SQLite claim so `prepare_uninstall`
    //    and `claim` serialize cleanly (lock order:
    //    `instance_locks -> queue_gate_lock -> queue_resume_gate -> store`),
    //    and release `queue_gate_lock` IMMEDIATELY after SQLite claim returns (never held across
    //    host `inspect`/`read_screen`/prompt/ACP/receipt waits; FIX-05.3 / FIX-20).
    let claim_now = daemon_now_ms(&state.paths);
    let claim_res = {
        let _gate_guard = state
            .queue_gate_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let gate_cutoff = state.queue_resume_gate_cutoff();
        let mut store = state.store();
        store.claim_next_delivery_batch_with_gate(
            &head.target_instance_id,
            required_head_message_id,
            gate_cutoff,
            claim_now,
        )
    };
    let (claimed_items, batch_marker, rendered_payload, opened_turn, claimed_prefix) =
        match claim_res {
            Ok(QueueBatchClaimResult::Claimed {
                items,
                batch_marker,
                rendered_payload,
                opened_turn,
                claimed_first_prompt_prefix,
                ..
            }) => (
                items,
                batch_marker,
                rendered_payload,
                opened_turn,
                claimed_first_prompt_prefix,
            ),
            Ok(QueueBatchClaimResult::TargetPaused(tqs)) => {
                let mut store = state.store();
                let _ = store.defer_queue_item(
                    &head.message_id,
                    false,
                    DeliveryDeferReason::TargetPaused,
                    tqs.paused_reason.as_deref(),
                    Some(DeliveryDeferReason::TargetPaused.human_summary()),
                    false,
                    claim_now,
                );
                return DispatchOutcome::Queued {
                    defer_reason: Some(DeliveryDeferReason::TargetPaused),
                    last_attempt_at: Some(claim_now),
                    target_paused_reason: tqs.paused_reason,
                    to_brief,
                };
            }
            Ok(QueueBatchClaimResult::QueueResumeGatePaused) => {
                let mut store = state.store();
                let _ = store.defer_queue_item(
                    &head.message_id,
                    false,
                    DeliveryDeferReason::QueueResumeGatePaused,
                    Some("queue_resume_gate"),
                    Some(DeliveryDeferReason::QueueResumeGatePaused.human_summary()),
                    false,
                    claim_now,
                );
                return DispatchOutcome::Queued {
                    defer_reason: Some(DeliveryDeferReason::QueueResumeGatePaused),
                    last_attempt_at: Some(claim_now),
                    target_paused_reason: Some("queue_resume_gate".to_string()),
                    to_brief,
                };
            }
            Ok(QueueBatchClaimResult::NotHead) => {
                let mut store = state.store();
                let _ = store.defer_queue_item(
                    &head.message_id,
                    false,
                    DeliveryDeferReason::QueueAhead,
                    None,
                    Some(DeliveryDeferReason::QueueAhead.human_summary()),
                    false,
                    claim_now,
                );
                return DispatchOutcome::Queued {
                    defer_reason: Some(DeliveryDeferReason::QueueAhead),
                    last_attempt_at: Some(claim_now),
                    target_paused_reason: None,
                    to_brief,
                };
            }
            Ok(QueueBatchClaimResult::TurnBusy(_)) => {
                let mut store = state.store();
                let _ = store.defer_queue_item(
                    &head.message_id,
                    false,
                    DeliveryDeferReason::TurnActive,
                    Some("turn_active"),
                    Some(DeliveryDeferReason::TurnActive.human_summary()),
                    false,
                    claim_now,
                );
                return DispatchOutcome::Queued {
                    defer_reason: Some(DeliveryDeferReason::TurnActive),
                    last_attempt_at: Some(claim_now),
                    target_paused_reason: None,
                    to_brief,
                };
            }
            Ok(QueueBatchClaimResult::TargetEnded {
                ended_ask_ids,
                notification_target_ids,
            }) => {
                drop(target_guard.take());
                #[cfg(feature = "test-support")]
                drop(_reacquired_guard.take());
                wake_terminated_queue(
                    state,
                    &TerminatedQueueOutcome {
                        ended_ask_ids,
                        notification_target_ids,
                    },
                );
                return DispatchOutcome::Failed(
                    PatmatError::new(
                        ErrorCode::TargetGone,
                        format!(
                            "Target {} exited before delivery of {}; confirmed not delivered.",
                            head.target_address, head.message_id
                        ),
                    )
                    .with_stage("delivery")
                    .with_host(head.target_host.as_str())
                    .with_target(&head.target_address)
                    .with_request_id(&head.message_id)
                    .with_operation_id(&head.operation_id)
                    .with_delivery(DeliveryCertainty::Failed)
                    .normalized(),
                );
            }
            Ok(QueueBatchClaimResult::AuthRevoked {
                message_id,
                client_id,
            }) => {
                drop(target_guard.take());
                #[cfg(feature = "test-support")]
                drop(_reacquired_guard.take());
                state.waiters.notify_ask(&message_id);
                if required_head_message_id.is_some_and(|req_id| req_id != message_id) {
                    state.queue.nudge_target(&head.target_instance_id);
                    return DispatchOutcome::Queued {
                        defer_reason: Some(DeliveryDeferReason::QueueAhead),
                        last_attempt_at: Some(claim_now),
                        target_paused_reason: None,
                        to_brief,
                    };
                }
                return DispatchOutcome::Failed(
                    PatmatError::new(
                        ErrorCode::CredentialRevoked,
                        format!(
                            "Management authorization for {client_id} was revoked before send claim of {message_id}; cancelled and confirmed not delivered."
                        ),
                    )
                    .with_stage("auth")
                    .with_host(head.target_host.as_str())
                    .with_target(&head.target_address)
                    .with_request_id(&message_id)
                    .with_operation_id(&head.operation_id)
                    .with_delivery(DeliveryCertainty::Failed)
                    .normalized(),
                );
            }
            Ok(QueueBatchClaimResult::SupersededByLateEvidence {
                message_id,
                original_message_id,
            }) => {
                drop(target_guard.take());
                #[cfg(feature = "test-support")]
                drop(_reacquired_guard.take());
                state.waiters.notify_ask(&message_id);
                state.waiters.notify_ask(&original_message_id);
                if required_head_message_id.is_some_and(|req_id| req_id != message_id) {
                    state.queue.nudge_target(&head.target_instance_id);
                    return DispatchOutcome::Queued {
                        defer_reason: Some(DeliveryDeferReason::QueueAhead),
                        last_attempt_at: Some(claim_now),
                        target_paused_reason: None,
                        to_brief,
                    };
                }
                return DispatchOutcome::Failed(
                    PatmatError::new(
                        ErrorCode::Cancelled,
                        format!(
                            "Queued redispatch {message_id} was cancelled before send claim because late evidence confirmed original {original_message_id} was received; zero duplicate delivery."
                        ),
                    )
                    .with_stage("delivery")
                    .with_host(head.target_host.as_str())
                    .with_target(&head.target_address)
                    .with_request_id(&message_id)
                    .with_operation_id(&head.operation_id)
                    .with_delivery(DeliveryCertainty::Failed)
                    .normalized(),
                );
            }
            Ok(QueueBatchClaimResult::NotQueued) => {
                let latest_state = {
                    let store = state.store();
                    store
                        .get_queue_item(&head.message_id)
                        .ok()
                        .flatten()
                        .map(|it| it.state)
                };
                let err = match latest_state {
                    Some(QueueItemState::Cancelled) => PatmatError::new(
                        ErrorCode::Cancelled,
                        format!(
                            "Item {} was cancelled before send claim; confirmed not delivered.",
                            head.message_id
                        ),
                    )
                    .with_delivery(DeliveryCertainty::Failed),
                    Some(QueueItemState::Replaced) => PatmatError::new(
                        ErrorCode::Replaced,
                        format!(
                            "Item {} was replaced before send claim; confirmed not delivered.",
                            head.message_id
                        ),
                    )
                    .with_delivery(DeliveryCertainty::Failed),
                    Some(QueueItemState::EndedTargetGone) => PatmatError::new(
                        ErrorCode::TargetGone,
                        format!(
                            "Target {} exited before delivery of {}; confirmed not delivered.",
                            head.target_address, head.message_id
                        ),
                    )
                    .with_delivery(DeliveryCertainty::Failed),
                    _ => PatmatError::new(
                        ErrorCode::OperationUnknown,
                        format!(
                            "item {} was already claimed or finished; not dispatching again",
                            head.message_id
                        ),
                    ),
                }
                .with_stage("delivery")
                .with_host(head.target_host.as_str())
                .with_target(&head.target_address)
                .with_request_id(&head.message_id)
                .with_operation_id(&head.operation_id)
                .normalized();
                return DispatchOutcome::Failed(err);
            }
            Err(e) => return DispatchOutcome::StoreFailure(e),
        };

    let mut claimed_items = claimed_items;
    let head_claimed = claimed_items[0].clone();

    // Deterministic test-only crash / pause hooks right AFTER SQLite send claim (and AFTER
    // `queue_gate_lock` has been released, strictly BEFORE host send) so crash-recovery and
    // bidirectional claim-vs-prepare_uninstall race tests can verify SQLite `sending` visibility
    // and lock release deterministically.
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
                &head_claimed.message_id,
            );
            std::process::exit(99);
        }
        let after_gate = state.paths.state_dir.join("test_pause_after_claim.gate");
        if let Ok(filter) = std::fs::read_to_string(&after_gate) {
            let trimmed = filter.trim();
            if trimmed.is_empty() || trimmed == head_claimed.message_id {
                let marker = state.paths.state_dir.join("test_paused_after_claim.marker");
                let _ = std::fs::write(&marker, &head_claimed.message_id);
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while after_gate.exists()
                    && !state.is_stopping()
                    && std::time::Instant::now() < deadline
                {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
        crate::daemon::state::test_wait_background_barrier(
            state,
            "queue_after_claim",
            &head_claimed.message_id,
        );
    }

    // Apply claimed `first_prompt_prefix` cleanly if present (single-item sub-agent ask only).
    let final_envelope_text = match claimed_prefix.as_deref() {
        Some(prefix) => match apply_first_prompt_prefix(&rendered_payload, prefix) {
            Ok(text) => text,
            Err(e) => {
                let err = e
                    .with_host(head_claimed.target_host.as_str())
                    .with_target(&head_claimed.target_address)
                    .with_request_id(&head_claimed.message_id)
                    .with_operation_id(&head_claimed.operation_id)
                    .with_delivery(DeliveryState::Failed);
                let tx_res = {
                    let mut store = state.store();
                    store.finish_queue_item_failed(
                        &head_claimed,
                        QueueItemState::Failed,
                        ExecutionState::Unknown,
                        Some(err.code.as_str()),
                        &err.message,
                        r#"{"receipt":false}"#,
                        Some(&err.to_persisted_json().to_string()),
                        true,
                        now_utc_ms(),
                    )
                };
                if let Err(store_err) = tx_res {
                    return DispatchOutcome::StoreFailure(tx_c_store_error(
                        &head_claimed,
                        DeliveryState::Failed,
                        &store_err.message,
                    ));
                }
                drop(target_guard.take());
                #[cfg(feature = "test-support")]
                drop(_reacquired_guard.take());
                state.waiters.notify_ask(&head_claimed.message_id);
                if head_claimed.from_type == "agent"
                    && head_claimed.from_id != head_claimed.target_instance_id
                {
                    state.queue.nudge_target(&head_claimed.from_id);
                }
                return DispatchOutcome::Failed(err);
            }
        },
        None => rendered_payload,
    };

    // 5. External host delivery ONCE (NO SQLite lock held, NEVER auto-retried on unknown!).
    let seq_before = fresh_target
        .raw
        .get("state_change_seq")
        .and_then(Value::as_i64);
    let turn_before = fresh_target.raw.get("turn").and_then(Value::as_i64);
    let verified_target = VerifiedInstance {
        instance_id: target_inst.instance_id.clone(),
        session: ws.clone(),
        pane_id: fresh_target.pane_id.clone(),
        kind: fresh_target.kind.clone(),
        incarnation: fresh_target.incarnation.clone().unwrap_or(Incarnation {
            kind: target_inst.incarnation_kind.clone(),
            value: target_inst.incarnation_value.clone(),
            source: "store".into(),
        }),
    };
    let envelope = Envelope {
        marker: batch_marker,
        text: final_envelope_text,
        seq_before,
        target_label: target_display.clone(),
    };

    if dsh::is_dsh_target(state, &verified_target) {
        drop(target_guard.take());
        #[cfg(feature = "test-support")]
        drop(_reacquired_guard.take());
    }

    // #42 AC2 & #43/#44 AC2: Persist pre-send `(seq_before, turn_before, transcript baseline)`
    // on ALL claimed `delivery_queue` rows immediately BEFORE host delivery so automatic
    // post-unknown verification and Codex/AGY/Claude auto-result matching share the exact
    // pre-send boundary.
    {
        let supports_transcript =
            crate::daemon::auto_result::supports_auto_result_kind(&fresh_target.kind);
        let (sid, path, offset) = if supports_transcript {
            crate::daemon::auto_result::capture_transcript_baseline_for_instance(
                state,
                Some(&verified_target.instance_id),
                &fresh_target.kind,
                Some(&verified_target.incarnation),
                Some(&fresh_target.raw),
            )
        } else {
            (None, None, None)
        };
        let bind_now = now_utc_ms();
        let ids: Vec<&str> = claimed_items
            .iter()
            .map(|it| it.message_id.as_str())
            .collect();
        let mut store = state.store();
        let _ = store.record_pre_send_baseline(
            &ids,
            seq_before,
            turn_before,
            sid.as_deref(),
            path.as_deref(),
            offset,
            bind_now,
        );
        if supports_transcript {
            for item in &claimed_items {
                if matches!(
                    item.message_kind,
                    QueueMessageKind::Ask | QueueMessageKind::SendMessage
                ) {
                    let _ = store.update_task_transcript_binding(
                        &item.message_id,
                        sid.as_deref(),
                        Some(&item.input_marker),
                        path.as_deref(),
                        offset,
                        bind_now,
                    );
                }
            }
        }
        for item in &mut claimed_items {
            item.pre_send_seq = seq_before;
            item.pre_send_turn = turn_before;
            item.pre_send_codex_session_id = sid.clone();
            item.pre_send_transcript_path = path.clone();
            item.pre_send_transcript_offset = offset;
        }
    }

    let delivery_result = dsh::deliver_or_host(state, adapter, &verified_target, &envelope);
    let finish_now = now_utc_ms();

    // 6. Transaction C: persist observed outcome atomically across ALL claimed batch members,
    //    pause target on `delivery_unknown`, or re-queue ONLY on explicit `receipt = false`
    //    deferrable host protection refusals.
    match delivery_result {
        Err(err) => {
            let deliv_state = classify_deliver_err_certainty(&err);
            if deliv_state == DeliveryState::Failed {
                // Explicit pre-dispatch deferrable protection refusal (proven NOT sent).
                if let Some(defer_reason) =
                    defer_reason_from_error_code(head_claimed.target_host, err.code)
                {
                    let ids: Vec<&str> = claimed_items
                        .iter()
                        .map(|it| it.message_id.as_str())
                        .collect();
                    let defer_res = {
                        let mut store = state.store();
                        store.defer_queue_batch_detailed(
                            &ids,
                            true,
                            defer_reason,
                            Some(err.code.as_str()),
                            Some(&err.message),
                            claimed_prefix.is_some(),
                            finish_now,
                        )
                    };
                    match defer_res {
                        Err(e) => {
                            return DispatchOutcome::StoreFailure(tx_c_store_error(
                                &head_claimed,
                                DeliveryState::Failed,
                                &e.message,
                            ));
                        }
                        Ok(outcome) => {
                            drop(target_guard.take());
                            #[cfg(feature = "test-support")]
                            drop(_reacquired_guard.take());
                            for cid in &outcome.cancelled_ids {
                                state.waiters.notify_ask(cid);
                            }
                            if outcome.cancelled_ids.contains(&head_claimed.message_id) {
                                return DispatchOutcome::Failed(
                                    PatmatError::new(
                                        ErrorCode::CredentialRevoked,
                                        format!(
                                            "Task {} was cancelled before delivery because its management authorization was revoked; confirmed not delivered.",
                                            head_claimed.message_id
                                        ),
                                    )
                                    .with_stage("auth")
                                    .with_host(head_claimed.target_host.as_str())
                                    .with_target(&head_claimed.target_address)
                                    .with_request_id(&head_claimed.message_id)
                                    .with_operation_id(&head_claimed.operation_id)
                                    .with_delivery(DeliveryState::Failed)
                                    .normalized(),
                                );
                            }
                            if outcome.requeued_ids.contains(&head_claimed.message_id) {
                                return DispatchOutcome::Queued {
                                    defer_reason: Some(defer_reason),
                                    last_attempt_at: Some(finish_now),
                                    target_paused_reason: None,
                                    to_brief,
                                };
                            }
                            return DispatchOutcome::Failed(
                                PatmatError::new(
                                    ErrorCode::OperationConflict,
                                    format!(
                                        "Queue item {} state changed concurrently during deferral; inspect `patmat result {}`.",
                                        head_claimed.message_id, head_claimed.message_id
                                    ),
                                )
                                .with_stage("delivery")
                                .with_request_id(&head_claimed.message_id)
                                .with_operation_id(&head_claimed.operation_id)
                                .normalized(),
                            );
                        }
                    }
                }

                let is_gone = matches!(
                    err.code,
                    ErrorCode::TargetGone | ErrorCode::TargetNotFound | ErrorCode::StaleInstance
                );
                let term_state = if is_gone {
                    QueueItemState::EndedTargetGone
                } else {
                    QueueItemState::Failed
                };
                let per_item_errs: Vec<PatmatError> = claimed_items
                    .iter()
                    .map(|it| {
                        err.clone()
                            .with_request_id(&it.message_id)
                            .with_operation_id(&it.operation_id)
                            .with_delivery(DeliveryState::Failed)
                    })
                    .collect();
                let outcome_jsons: Vec<Option<String>> = per_item_errs
                    .iter()
                    .map(|e| Some(e.to_persisted_json().to_string()))
                    .collect();
                let base_ev = serde_json::json!({
                    "host": head_claimed.target_host.as_str(),
                    "receipt": false,
                    "error_code": err.code.as_str(),
                    "delivery": DeliveryState::Failed.as_str(),
                });
                let ev_jsons = build_batch_evidence_jsons(&base_ev, &claimed_items);
                let head_err = per_item_errs[0].clone();
                let tx_res = {
                    let mut store = state.store();
                    store.finish_queue_batch_failed(
                        &claimed_items,
                        term_state,
                        ExecutionState::Unknown,
                        Some(head_err.code.as_str()),
                        &head_err.message,
                        &ev_jsons,
                        &outcome_jsons,
                        claimed_prefix.is_some(),
                        finish_now,
                    )
                };
                if let Err(e) = tx_res {
                    return DispatchOutcome::StoreFailure(tx_c_store_error(
                        &head_claimed,
                        DeliveryState::Failed,
                        &e.message,
                    ));
                }
                let terminated = if is_gone {
                    let res = {
                        let mut store = state.store();
                        store.end_target_and_terminate_queue_detailed(
                            &head_claimed.target_instance_id,
                            head_err.code.as_str(),
                            finish_now,
                        )
                    };
                    match res {
                        Ok(outcome) => Some(outcome),
                        Err(e) => {
                            drop(target_guard.take());
                            #[cfg(feature = "test-support")]
                            drop(_reacquired_guard.take());
                            for it in &claimed_items {
                                state.waiters.notify_ask(&it.message_id);
                            }
                            wake_failed_batch_and_terminated_queue(state, &claimed_items, None);
                            return DispatchOutcome::StoreFailure(e);
                        }
                    }
                } else {
                    None
                };
                drop(target_guard.take());
                #[cfg(feature = "test-support")]
                drop(_reacquired_guard.take());
                for it in &claimed_items {
                    state.waiters.notify_ask(&it.message_id);
                }
                wake_failed_batch_and_terminated_queue(state, &claimed_items, terminated.as_ref());
                return DispatchOutcome::Failed(head_err);
            }

            // Uncertain error -> delivery_unknown + PAUSE ONLY THIS TARGET!
            let per_item_errs: Vec<PatmatError> = claimed_items
                .iter()
                .map(|it| {
                    err.clone()
                        .with_request_id(&it.message_id)
                        .with_operation_id(&it.operation_id)
                        .with_delivery(DeliveryState::Unknown)
                })
                .collect();
            let outcome_jsons: Vec<Option<String>> = per_item_errs
                .iter()
                .map(|e| Some(e.to_persisted_json().to_string()))
                .collect();
            let base_ev = serde_json::json!({
                "host": head_claimed.target_host.as_str(),
                "receipt": false,
                "error_code": err.code.as_str(),
                "delivery": DeliveryState::Unknown.as_str(),
            });
            let ev_jsons = build_batch_evidence_jsons(&base_ev, &claimed_items);
            let head_err = per_item_errs[0].clone();
            let tx_res = {
                let mut store = state.store();
                store.finish_queue_batch_unknown_and_pause_target(
                    &claimed_items,
                    ExecutionState::Unknown,
                    Some(head_err.code.as_str()),
                    &head_err.message,
                    &ev_jsons,
                    &outcome_jsons,
                    claimed_prefix.is_some(),
                    finish_now,
                )
            };
            if let Err(e) = tx_res {
                return DispatchOutcome::StoreFailure(tx_c_store_error(
                    &head_claimed,
                    DeliveryState::Unknown,
                    &e.message,
                ));
            }
            let auto_confirmed_all = run_auto_verification_for_unknown_batch(state, &claimed_items);
            drop(target_guard.take());
            #[cfg(feature = "test-support")]
            drop(_reacquired_guard.take());
            for it in &claimed_items {
                state.waiters.notify_ask(&it.message_id);
            }
            if auto_confirmed_all {
                let mut out_warnings = warnings;
                out_warnings.push(
                    "Host ack was lost (delivery_unknown), but automatic verification confirmed receipt on the original target; original delivery evidence stays unknown and target queue resumed."
                        .to_string(),
                );
                state.queue.nudge_target(&head_claimed.target_instance_id);
                return DispatchOutcome::AutoConfirmed {
                    to_brief,
                    warnings: out_warnings,
                };
            }
            DispatchOutcome::Unknown(head_err)
        }
        Ok(ev) => {
            let class = ev.classification;
            let ev_jsons = build_batch_evidence_jsons(&class.evidence, &claimed_items);

            if class.delivery == DeliveryState::Delivered {
                let outcome_jsons: Vec<Option<String>> = claimed_items
                    .iter()
                    .enumerate()
                    .map(|(idx, it)| {
                        let item_warnings: &[String] = if idx == 0 { &warnings } else { &[] };
                        let item_turn = if idx == 0 { opened_turn.as_ref() } else { None };
                        build_delivered_outcome_json(
                            state,
                            it,
                            &ws,
                            class.execution,
                            &to_brief,
                            item_turn,
                            item_warnings,
                        )
                    })
                    .collect();
                let tx_res = {
                    let mut store = state.store();
                    store.finish_queue_batch_delivered(
                        &claimed_items,
                        class.execution,
                        class.host_code.as_deref(),
                        &ev_jsons,
                        &outcome_jsons,
                        claimed_prefix.is_some(),
                        finish_now,
                    )
                };
                if let Err(e) = tx_res {
                    return DispatchOutcome::StoreFailure(tx_c_store_error(
                        &head_claimed,
                        DeliveryState::Delivered,
                        &e.message,
                    ));
                }

                // Update compact sub-agent progress projection under already-held target_guard (#28).
                #[cfg(feature = "test-support")]
                let holds_target_lock = target_guard.is_some() || _reacquired_guard.is_some();
                #[cfg(not(feature = "test-support"))]
                let holds_target_lock = target_guard.is_some();
                if opened_turn.is_some() && holds_target_lock {
                    let sync_now = now_utc_ms();
                    state
                        .prompts
                        .observe_unblocked(&head_claimed.target_instance_id, sync_now);
                    let proj_status = match class.execution {
                        ExecutionState::Blocked => "blocked",
                        ExecutionState::Started => "working",
                        ExecutionState::TurnEnded => "idle",
                        ExecutionState::Unknown => fresh_target.status.as_str(),
                    };
                    let _ = crate::daemon::handlers::peek::sync_subagent_progress_under_lock(
                        state,
                        adapter,
                        &ws,
                        &head_claimed.target_instance_id,
                        &fresh_target.pane_id,
                        proj_status,
                        None,
                        None,
                        None,
                        sync_now,
                    );
                }

                drop(target_guard.take());
                #[cfg(feature = "test-support")]
                drop(_reacquired_guard.take());
                for it in &claimed_items {
                    state.waiters.notify_ask(&it.message_id);
                }

                return DispatchOutcome::Delivered {
                    execution: class.execution,
                    to_brief,
                    opened_turn,
                };
            }

            if class.delivery == DeliveryState::Failed {
                // Explicit `receipt = false` from host! Check if transient protection refusal
                // (e.g. `hc send` native busy/draft/blocked, or `herdr` `agent_blocked`).
                if let Some(defer_reason) = classify_deferrable_host_rejection(
                    head_claimed.target_host,
                    class.host_code.as_deref(),
                ) {
                    let ids: Vec<&str> = claimed_items
                        .iter()
                        .map(|it| it.message_id.as_str())
                        .collect();
                    let defer_res = {
                        let mut store = state.store();
                        store.defer_queue_batch_detailed(
                            &ids,
                            true,
                            defer_reason,
                            class.host_code.as_deref(),
                            Some(&class.message),
                            claimed_prefix.is_some(),
                            finish_now,
                        )
                    };
                    match defer_res {
                        Err(e) => {
                            return DispatchOutcome::StoreFailure(tx_c_store_error(
                                &head_claimed,
                                DeliveryState::Failed,
                                &e.message,
                            ));
                        }
                        Ok(outcome) => {
                            drop(target_guard.take());
                            #[cfg(feature = "test-support")]
                            drop(_reacquired_guard.take());
                            for cid in &outcome.cancelled_ids {
                                state.waiters.notify_ask(cid);
                            }
                            if outcome.cancelled_ids.contains(&head_claimed.message_id) {
                                return DispatchOutcome::Failed(
                                    PatmatError::new(
                                        ErrorCode::CredentialRevoked,
                                        format!(
                                            "Task {} was cancelled before delivery because its management authorization was revoked; confirmed not delivered.",
                                            head_claimed.message_id
                                        ),
                                    )
                                    .with_stage("auth")
                                    .with_host(head_claimed.target_host.as_str())
                                    .with_target(&head_claimed.target_address)
                                    .with_request_id(&head_claimed.message_id)
                                    .with_operation_id(&head_claimed.operation_id)
                                    .with_delivery(DeliveryState::Failed)
                                    .normalized(),
                                );
                            }
                            if outcome.requeued_ids.contains(&head_claimed.message_id) {
                                return DispatchOutcome::Queued {
                                    defer_reason: Some(defer_reason),
                                    last_attempt_at: Some(finish_now),
                                    target_paused_reason: None,
                                    to_brief,
                                };
                            }
                            return DispatchOutcome::Failed(
                                PatmatError::new(
                                    ErrorCode::OperationConflict,
                                    format!(
                                        "Queue item {} state changed concurrently during deferral; inspect `patmat result {}`.",
                                        head_claimed.message_id, head_claimed.message_id
                                    ),
                                )
                                .with_stage("delivery")
                                .with_request_id(&head_claimed.message_id)
                                .with_operation_id(&head_claimed.operation_id)
                                .normalized(),
                            );
                        }
                    }
                }

                let is_gone = is_confirmed_target_gone_code(class.host_code.as_deref());
                let term_state = if is_gone {
                    QueueItemState::EndedTargetGone
                } else {
                    QueueItemState::Failed
                };
                let per_item_errs: Vec<PatmatError> = claimed_items
                    .iter()
                    .map(|it| {
                        class
                            .into_error(
                                it.target_host.as_str(),
                                &it.target_address,
                                &it.message_id,
                                &it.operation_id,
                            )
                            .unwrap_or_else(|| {
                                PatmatError::new(
                                    ErrorCode::DeliveryFailed,
                                    "host rejected delivery",
                                )
                                .with_stage("delivery")
                                .with_host(it.target_host.as_str())
                                .with_target(&it.target_address)
                                .with_request_id(&it.message_id)
                                .with_operation_id(&it.operation_id)
                                .with_delivery(DeliveryState::Failed)
                            })
                    })
                    .collect();
                let outcome_jsons: Vec<Option<String>> = per_item_errs
                    .iter()
                    .map(|e| Some(e.to_persisted_json().to_string()))
                    .collect();
                let head_err = per_item_errs[0].clone();
                let tx_res = {
                    let mut store = state.store();
                    store.finish_queue_batch_failed(
                        &claimed_items,
                        term_state,
                        class.execution,
                        class.host_code.as_deref(),
                        &head_err.message,
                        &ev_jsons,
                        &outcome_jsons,
                        claimed_prefix.is_some(),
                        finish_now,
                    )
                };
                if let Err(e) = tx_res {
                    return DispatchOutcome::StoreFailure(tx_c_store_error(
                        &head_claimed,
                        DeliveryState::Failed,
                        &e.message,
                    ));
                }
                let terminated = if is_gone {
                    let res = {
                        let mut store = state.store();
                        store.end_target_and_terminate_queue_detailed(
                            &head_claimed.target_instance_id,
                            class.host_code.as_deref().unwrap_or("target_gone"),
                            finish_now,
                        )
                    };
                    match res {
                        Ok(outcome) => Some(outcome),
                        Err(e) => {
                            drop(target_guard.take());
                            #[cfg(feature = "test-support")]
                            drop(_reacquired_guard.take());
                            for it in &claimed_items {
                                state.waiters.notify_ask(&it.message_id);
                            }
                            wake_failed_batch_and_terminated_queue(state, &claimed_items, None);
                            return DispatchOutcome::StoreFailure(e);
                        }
                    }
                } else {
                    None
                };
                drop(target_guard.take());
                #[cfg(feature = "test-support")]
                drop(_reacquired_guard.take());
                for it in &claimed_items {
                    state.waiters.notify_ask(&it.message_id);
                }
                wake_failed_batch_and_terminated_queue(state, &claimed_items, terminated.as_ref());
                return DispatchOutcome::Failed(head_err);
            }

            // `DeliveryState::Unknown` -> persist evidence & PAUSE ONLY THIS TARGET!
            let per_item_errs: Vec<PatmatError> = claimed_items
                .iter()
                .map(|it| {
                    class
                        .into_error(
                            it.target_host.as_str(),
                            &it.target_address,
                            &it.message_id,
                            &it.operation_id,
                        )
                        .unwrap_or_else(|| {
                            PatmatError::new(ErrorCode::DeliveryUnknown, class.message.clone())
                                .with_stage("delivery")
                                .with_host(it.target_host.as_str())
                                .with_target(&it.target_address)
                                .with_request_id(&it.message_id)
                                .with_operation_id(&it.operation_id)
                                .with_delivery(DeliveryState::Unknown)
                        })
                })
                .collect();
            let outcome_jsons: Vec<Option<String>> = per_item_errs
                .iter()
                .map(|e| Some(e.to_persisted_json().to_string()))
                .collect();
            let head_err = per_item_errs[0].clone();
            let tx_res = {
                let mut store = state.store();
                store.finish_queue_batch_unknown_and_pause_target(
                    &claimed_items,
                    class.execution,
                    class.host_code.as_deref(),
                    &head_err.message,
                    &ev_jsons,
                    &outcome_jsons,
                    claimed_prefix.is_some(),
                    finish_now,
                )
            };
            if let Err(e) = tx_res {
                return DispatchOutcome::StoreFailure(tx_c_store_error(
                    &head_claimed,
                    DeliveryState::Unknown,
                    &e.message,
                ));
            }
            let auto_confirmed_all = run_auto_verification_for_unknown_batch(state, &claimed_items);
            drop(target_guard.take());
            #[cfg(feature = "test-support")]
            drop(_reacquired_guard.take());
            for it in &claimed_items {
                state.waiters.notify_ask(&it.message_id);
            }
            if auto_confirmed_all {
                let mut out_warnings = warnings;
                out_warnings.push(
                    "Host ack was lost (delivery_unknown), but automatic verification confirmed receipt on the original target; original delivery evidence stays unknown and target queue resumed."
                        .to_string(),
                );
                state.queue.nudge_target(&head_claimed.target_instance_id);
                return DispatchOutcome::AutoConfirmed {
                    to_brief,
                    warnings: out_warnings,
                };
            }
            DispatchOutcome::Unknown(head_err)
        }
    }
}

/// Strictly read-only live automatic verification of a `delivery_unknown` item by
/// `(original_instance, input_marker, turn)` before waiting on human decisions (#42 AC2; ADR 0008).
///
/// Guarantees:
/// - Holds ZERO SQLite locks across host subprocess calls (`inspect`, `read_screen`).
/// - NEVER persists raw or redacted terminal screen text (only zero-text `ScreenMarkerInspection`
///   booleans).
/// - NEVER marks a temporarily unreachable target exited (`TargetUnreachable` stays distinct from
///   `TargetGone`).
pub fn verify_unknown_item_live(
    state: &DaemonState,
    item: &DeliveryQueueItem,
) -> AutoVerificationReport {
    let (reply_committed, auto_result_committed, target_inst, target_sess, sub_rel_ended) = {
        let store = state.store();
        let ask = store.get_ask_record(&item.message_id).ok().flatten();
        let reply_ok = ask.as_ref().is_some_and(|a| a.reply.is_some());
        let auto_ok = ask.as_ref().is_some_and(|a| {
            a.task_meta
                .as_ref()
                .and_then(|m| m.auto_result_saved_at)
                .is_some()
        });
        let inst = store.get_instance(&item.target_instance_id).ok().flatten();
        let sess = store.get_session(&item.target_session_id).ok().flatten();
        let rel_ended = store
            .get_spawn_relation_any(&item.target_instance_id)
            .ok()
            .flatten()
            .is_some_and(|r| r.ended_at.is_some());
        (reply_ok, auto_ok, inst, sess, rel_ended)
    };

    let mut input = AutoVerificationInput {
        reply_committed,
        auto_result_committed,
        seq_before: item.pre_send_seq,
        turn_before: item.pre_send_turn,
        ..Default::default()
    };

    if reply_committed || auto_result_committed {
        return evaluate_auto_verification(&input);
    }

    // Check Codex rollout JSONL transcript first (strictly read-only, verified session + marker + baseline).
    let (codex_matched, codex_in_progress, codex_turn_id) =
        crate::daemon::auto_result::probe_codex_transcript_for_unknown_item(
            state,
            item,
            target_inst.as_ref(),
        );
    input.codex_transcript_matched = codex_matched;
    input.codex_transcript_in_progress = codex_in_progress;
    input.codex_turn_id = codex_turn_id;
    if codex_matched || codex_in_progress {
        return evaluate_auto_verification(&input);
    }

    let (Some(inst), Some(sess)) = (target_inst, target_sess) else {
        input.target_confirmed_gone = true;
        return evaluate_auto_verification(&input);
    };
    if inst.ended_at.is_some() || sub_rel_ended {
        input.target_confirmed_gone = true;
        return evaluate_auto_verification(&input);
    }

    let ws = WorkspaceSession {
        host: sess.host,
        session_name: sess.session_name,
        endpoint: sess.endpoint,
        host_generation: sess.host_generation,
    };
    let addr = HostAddress {
        session: ws.clone(),
        pane_id: item.target_pane_id.clone(),
    };
    let adapter = state.adapter(sess.host);
    let probe_now = now_utc_ms();

    let fresh = match match dsh::inspect_if_dsh(state, &addr) {
        Some(res) => res,
        None => adapter.inspect(&addr, probe_now),
    } {
        Ok(agent) => agent,
        Err(err) => {
            if matches!(
                err.code,
                ErrorCode::TargetNotFound | ErrorCode::TargetGone | ErrorCode::StaleInstance
            ) {
                input.target_confirmed_gone = true;
            } else {
                // Transient unreachable (HostUnavailable / Timeout / IpcError): NEVER mark exited!
                input.host_unreachable = true;
            }
            return evaluate_auto_verification(&input);
        }
    };

    let same_incarnation = fresh.incarnation.as_ref().is_some_and(|inc| {
        inc.kind == inst.incarnation_kind && inc.value == inst.incarnation_value
    });
    let mut hc_transient_live = false;
    if !fresh.delivery_eligible || fresh.kind != inst.kind || !same_incarnation {
        let is_dsh = dsh::inspect_if_dsh(state, &addr).is_some();
        if sess.host == HostKind::Hc && !is_dsh && !fresh.listed {
            let expected_inc = Incarnation {
                kind: inst.incarnation_kind.clone(),
                value: inst.incarnation_value.clone(),
                source: "store".into(),
            };
            match check_hc_transient_live(
                state,
                adapter,
                &addr,
                &inst.session_id,
                &inst.kind,
                &expected_inc,
                &inst,
            ) {
                HcTransientCheck::ConfirmedTransient => {
                    hc_transient_live = true;
                }
                HcTransientCheck::Unknown => {
                    input.host_unreachable = true;
                    return evaluate_auto_verification(&input);
                }
                HcTransientCheck::NotTransient => {
                    input.target_confirmed_gone = true;
                    return evaluate_auto_verification(&input);
                }
            }
        } else {
            input.target_confirmed_gone = true;
            return evaluate_auto_verification(&input);
        }
    }

    input.original_instance_verified = true;
    input.observed_status = Some(if hc_transient_live {
        "working".to_string()
    } else {
        fresh.status.clone()
    });
    let seq_after = fresh.raw.get("state_change_seq").and_then(Value::as_i64);
    let turn_after = fresh.raw.get("turn").and_then(Value::as_i64);
    input.seq_after = seq_after;
    input.turn_after = turn_after;

    let seq_advanced = item
        .pre_send_seq
        .zip(seq_after)
        .is_some_and(|(before, after)| after > before);
    let turn_advanced = item
        .pre_send_turn
        .zip(turn_after)
        .is_some_and(|(before, after)| after > before);
    input.turn_or_seq_advanced = seq_advanced || turn_advanced;

    // For non-dsh terminals, inspect in-memory terminal screen strictly for the exact `input_marker`
    // (distinguishing submitted conversation history from an unsent composer draft; zero persistence!).
    let verified_inst = VerifiedInstance {
        instance_id: inst.instance_id.clone(),
        session: ws,
        pane_id: fresh.pane_id.clone(),
        kind: inst.kind.clone(),
        incarnation: fresh.incarnation.clone().unwrap_or(Incarnation {
            kind: inst.incarnation_kind.clone(),
            value: inst.incarnation_value.clone(),
            source: "store".into(),
        }),
    };
    if !dsh::is_dsh_target(state, &verified_inst) {
        if let Ok(screen_snap) = adapter.read_screen(&addr, 80) {
            let insp = inspect_screen_for_input_marker(&screen_snap.raw_ansi, &item.input_marker);
            input.marker_on_screen = insp.marker_on_screen;
            input.marker_submitted = insp.marker_submitted;
            input.marker_only_in_draft = insp.marker_only_in_draft;
        }
    }

    evaluate_auto_verification(&input)
}

/// Immediately run automatic verification across a batch that just entered `delivery_unknown`.
/// Returns `true` iff EVERY item in the batch was automatically verified as `ConfirmedReceived`
/// (and thus the target queue was unpaused without waiting on a human).
fn run_auto_verification_for_unknown_batch(
    state: &DaemonState,
    claimed_items: &[DeliveryQueueItem],
) -> bool {
    if claimed_items.is_empty() {
        return false;
    }
    let mut all_confirmed = true;
    for item in claimed_items {
        let report = verify_unknown_item_live(state, item);
        let source = if report.reply_committed || report.auto_result_committed {
            ResolutionSource::LateEvidence
        } else {
            ResolutionSource::AutoVerified
        };
        let commit_now = now_utc_ms();
        let confirmed = {
            let mut store = state.store();
            match store.record_auto_verification_result(
                &item.message_id,
                &report,
                source,
                commit_now,
            ) {
                Ok(Some(out)) => {
                    out.resolution.resolution_state
                        == patmat_core::queue::ResolutionState::AutoConfirmedReceived
                }
                _ => false,
            }
        };
        if !confirmed {
            all_confirmed = false;
        }
    }
    all_confirmed
}

/// Spawn a non-blocking one-shot startup verification pass for any `delivery_unknown` rows that are
/// still `pending` after daemon restart (e.g. recovered from mid-send crash, #42 AC2).
///
/// Guards each individual item's verification + DB update with `state.try_enter_mutation()` so
/// graceful shutdown waits for an already-admitted item to finish and never starts new host probes
/// or DB writes once stopping is set (FIX-15).
fn verify_pending_unknowns_for_ids(state: Arc<DaemonState>, filter_ids: Vec<String>) {
    if state.is_stopping() || filter_ids.is_empty() {
        return;
    }
    let pending: Vec<DeliveryQueueItem> = {
        let store = state.store();
        store
            .list_pending_unknown_resolutions()
            .unwrap_or_default()
            .into_iter()
            .filter(|it| filter_ids.contains(&it.message_id))
            .collect()
    };
    if pending.is_empty() {
        return;
    }
    let _ = thread::Builder::new()
        .name("verify-revoke-unk".into())
        .spawn(move || {
            for item in pending {
                let Ok(_mutation) = state.try_enter_mutation() else {
                    break;
                };
                let target_lock = state.instance_locks.lock_for(&item.target_instance_id);
                let _guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());
                let report = verify_unknown_item_live(&state, &item);
                let source = if report.reply_committed || report.auto_result_committed {
                    ResolutionSource::LateEvidence
                } else {
                    ResolutionSource::AutoVerified
                };
                let outcome = {
                    let mut store = state.store();
                    store
                        .record_auto_verification_result(
                            &item.message_id,
                            &report,
                            source,
                            now_utc_ms(),
                        )
                        .ok()
                        .flatten()
                };
                drop(_guard);
                if let Some(out) = outcome {
                    if out.resolved_now {
                        state.waiters.notify_ask(&item.message_id);
                    }
                    if out.target_unpaused {
                        state.queue.nudge_target(&item.target_instance_id);
                    }
                }
            }
        });
}

fn verify_pending_unknowns_on_startup(state: Arc<DaemonState>) {
    if state.is_stopping() {
        return;
    }
    let pending = {
        let store = state.store();
        store.list_pending_unknown_resolutions().unwrap_or_default()
    };
    if pending.is_empty() {
        return;
    }
    let _ = thread::Builder::new()
        .name("verify-unknowns".into())
        .spawn(move || {
            for item in pending {
                let Ok(_mutation) = state.try_enter_mutation() else {
                    break;
                };
                #[cfg(feature = "test-support")]
                crate::daemon::state::test_wait_background_barrier(
                    &state,
                    "verify_unknowns",
                    &item.message_id,
                );
                let target_lock = state.instance_locks.lock_for(&item.target_instance_id);
                let _guard = target_lock.lock().unwrap_or_else(|e| e.into_inner());
                let report = verify_unknown_item_live(&state, &item);
                let source = if report.reply_committed || report.auto_result_committed {
                    ResolutionSource::LateEvidence
                } else {
                    ResolutionSource::AutoVerified
                };
                let outcome = {
                    let mut store = state.store();
                    store
                        .record_auto_verification_result(
                            &item.message_id,
                            &report,
                            source,
                            now_utc_ms(),
                        )
                        .ok()
                        .flatten()
                };
                drop(_guard);
                if let Some(out) = outcome {
                    if out.resolved_now {
                        state.waiters.notify_ask(&item.message_id);
                    }
                    if out.target_unpaused {
                        state.queue.nudge_target(&item.target_instance_id);
                    }
                }
            }
        });
}

fn build_batch_evidence_jsons(
    base_evidence: &Value,
    claimed_items: &[DeliveryQueueItem],
) -> Vec<String> {
    let batch_size = claimed_items.len();
    if batch_size <= 1 {
        return vec![serde_json::to_string(base_evidence).unwrap_or_else(|_| "{}".into())];
    }
    claimed_items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let mut v = base_evidence.clone();
            if let Some(obj) = v.as_object_mut() {
                obj.insert("batch_size".into(), Value::from(batch_size as i64));
                obj.insert("batch_index".into(), Value::from((idx + 1) as i64));
                if let Some(ref bid) = item.batch_id {
                    obj.insert("batch_id".into(), Value::from(bid.clone()));
                }
                if let Some(ref bm) = item.batch_marker {
                    obj.insert("batch_marker".into(), Value::from(bm.clone()));
                }
            }
            serde_json::to_string(&v).unwrap_or_else(|_| "{}".into())
        })
        .collect()
}

fn defer_reason_from_error_code(host: HostKind, code: ErrorCode) -> Option<DeliveryDeferReason> {
    match code {
        ErrorCode::Busy => Some(DeliveryDeferReason::HostBusy),
        ErrorCode::Blocked => Some(DeliveryDeferReason::TargetBlocked),
        ErrorCode::InputNotEmpty => Some(DeliveryDeferReason::InputNotEmpty),
        ErrorCode::InputStateUnknown => Some(DeliveryDeferReason::InputStateUnknown),
        _ => classify_deferrable_host_rejection(host, Some(code.as_str())),
    }
}

fn apply_first_prompt_prefix(envelope: &str, prefix: &str) -> Result<String, PatmatError> {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return Ok(envelope.to_string());
    }
    let escaped_prefix = escape_body_for_envelope(trimmed);
    let combined = if let Some(nl) = envelope.find('\n') {
        let (header, rest) = envelope.split_at(nl + 1);
        format!("{header}{escaped_prefix}\n\n{rest}")
    } else {
        format!("{envelope}\n{escaped_prefix}")
    };
    if combined.len() > MAX_RENDERED_MESSAGE_BYTES {
        return Err(PatmatError::new(
            ErrorCode::MessageTooLarge,
            format!("rendered host message exceeds {MAX_RENDERED_MESSAGE_BYTES} bytes"),
        )
        .with_stage("envelope"));
    }
    Ok(combined)
}

fn tx_c_store_error(
    item: &DeliveryQueueItem,
    deliv_state: DeliveryState,
    store_msg: &str,
) -> PatmatError {
    let kind_label = if item.message_kind == QueueMessageKind::Tell {
        "notice"
    } else {
        "ask"
    };
    PatmatError::new(
        ErrorCode::StoreFailure,
        format!(
            "failed to persist delivery outcome for {kind_label} {}: {store_msg}; host delivery may already have occurred",
            item.message_id
        ),
    )
    .with_stage("store")
    .with_host(item.target_host.as_str())
    .with_target(&item.target_address)
    .with_request_id(&item.message_id)
    .with_operation_id(&item.operation_id)
    .with_delivery(deliv_state)
    .with_next_step("Check the original target and request ID before deciding whether to resend.")
    .normalized()
}

fn build_delivered_outcome_json(
    state: &DaemonState,
    item: &DeliveryQueueItem,
    ws: &WorkspaceSession,
    execution: ExecutionState,
    to_brief: &str,
    opened_turn: Option<&ManagedTurnRecord>,
    warnings: &[String],
) -> Option<String> {
    match item.message_kind {
        QueueMessageKind::Ask | QueueMessageKind::SendMessage => {
            let store = state.store();
            let persisted = store.get_ask_record(&item.message_id).ok().flatten()?;
            let mut record = persisted_to_request_record(&persisted);
            record.delivery = DeliveryState::Delivered.as_str().to_string();
            record.execution = execution.as_str().to_string();
            record.queue_state = Some(QueueItemState::Delivered.as_str().to_string());
            record.defer_reason = None;
            if let Some(mt) = opened_turn {
                record.turn = Some(mt.turn);
                record.turn_state = Some(if execution == ExecutionState::TurnEnded {
                    ManagedTurnState::AwaitingReply
                } else {
                    mt.state
                });
            }
            let res = AskResult {
                record,
                to_brief: to_brief.to_string(),
                warnings: warnings.to_vec(),
                replaced_id: None,
            };
            serde_json::to_string(&res).ok()
        }
        QueueMessageKind::Tell => {
            let from_address = {
                let store = state.store();
                match store.get_instance(&item.from_id).ok().flatten() {
                    Some(inst) => match inst.current_name.as_deref().filter(|s| !s.is_empty()) {
                        Some(n) => format!("{n}@{}", inst.pane_id),
                        None => inst.pane_id,
                    },
                    None => item.from_id.clone(),
                }
            };
            let res = TellResult {
                id: item.message_id.clone(),
                operation_id: item.operation_id.clone(),
                from_instance_id: item.from_id.clone(),
                from_address,
                to_instance_id: item.target_instance_id.clone(),
                to_pane_id: item.target_pane_id.clone(),
                to_address: item.target_address.clone(),
                to_brief: to_brief.to_string(),
                delivery: DeliveryState::Delivered.as_str().to_string(),
                execution: execution.as_str().to_string(),
                session: SessionSummary {
                    host: ws.host,
                    name: Some(ws.session_name.clone()),
                    endpoint: Some(ws.endpoint.clone()),
                },
                warnings: warnings.to_vec(),
                queue_state: Some(QueueItemState::Delivered.as_str().to_string()),
                defer_reason: None,
                last_attempt_at: item.last_attempt_at,
                target_paused_reason: None,
                replaced_id: None,
            };
            serde_json::to_string(&res).ok()
        }
        QueueMessageKind::ReplyNotification => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_core::queue::{QueueOriginClass, SendClaimState};

    fn sample_queue_item(seq: i64) -> DeliveryQueueItem {
        DeliveryQueueItem {
            seq,
            message_id: format!("tel_seq_{seq}"),
            operation_id: format!("op_seq_{seq}"),
            message_kind: QueueMessageKind::Tell,
            origin_class: QueueOriginClass::Peer,
            from_type: "agent".into(),
            from_id: "inst_caller".into(),
            auth_scope: "agent_instance:inst_caller".into(),
            auth_connection_id: None,
            auth_conversation_id: None,
            target_host: HostKind::Herdr,
            target_session_id: "sess_1".into(),
            target_instance_id: "inst_target".into(),
            target_pane_id: "w1:p10".into(),
            target_address: "alice@w1:p10".into(),
            target_display: "alice".into(),
            input_marker: format!("pm_m_{seq}"),
            rendered_envelope: format!("[patmat tell] seq={seq}"),
            subject: None,
            state: QueueItemState::Queued,
            claim_state: SendClaimState::Unclaimed,
            attempt_count: 0,
            defer_reason: None,
            last_error_code: None,
            last_error_message: None,
            last_attempt_at: None,
            claimed_at: None,
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_000_000,
            finished_at: None,
            batch_id: None,
            batch_marker: None,
            batch_size: None,
            batch_index: None,
            pre_send_seq: None,
            pre_send_turn: None,
            pre_send_codex_session_id: None,
            pre_send_transcript_path: None,
            pre_send_transcript_offset: None,
            priority_seq: None,
            retry_of_message_id: None,
        }
    }

    #[test]
    fn is_queue_item_gated_by_resume_gate_pure_three_state_semantics() {
        let item_1 = sample_queue_item(1);
        let item_5 = sample_queue_item(5);
        let item_6 = sample_queue_item(6);
        let item_max = sample_queue_item(i64::MAX);

        // `None`: no active pause gate -> never gated.
        assert!(!is_queue_item_gated_by_resume_gate(&item_1, None));
        assert!(!is_queue_item_gated_by_resume_gate(&item_5, None));

        // `Some(None)`: fail-closed legacy/corrupt gate -> always gated.
        assert!(is_queue_item_gated_by_resume_gate(&item_1, Some(None)));
        assert!(is_queue_item_gated_by_resume_gate(&item_6, Some(None)));

        // `Some(Some(0))`: confirmed-empty queue cutoff -> all real rows (`seq >= 1`) allowed.
        assert!(!is_queue_item_gated_by_resume_gate(&item_1, Some(Some(0))));

        // `Some(Some(5))`: `seq <= 5` gated, `seq > 5` ungated.
        assert!(is_queue_item_gated_by_resume_gate(&item_1, Some(Some(5))));
        assert!(is_queue_item_gated_by_resume_gate(&item_5, Some(Some(5))));
        assert!(!is_queue_item_gated_by_resume_gate(&item_6, Some(Some(5))));

        // Negative cutoffs (`Some(Some(-1))`, `Some(Some(i64::MIN))`): fail-closed without overflow.
        assert!(is_queue_item_gated_by_resume_gate(&item_1, Some(Some(-1))));
        assert!(is_queue_item_gated_by_resume_gate(&item_6, Some(Some(-1))));
        assert!(is_queue_item_gated_by_resume_gate(
            &item_max,
            Some(Some(-1))
        ));
        assert!(is_queue_item_gated_by_resume_gate(
            &item_1,
            Some(Some(i64::MIN))
        ));
        assert!(is_queue_item_gated_by_resume_gate(
            &item_6,
            Some(Some(i64::MIN))
        ));
        assert!(is_queue_item_gated_by_resume_gate(
            &item_max,
            Some(Some(i64::MIN))
        ));
    }
}

#[cfg(all(test, unix))]
mod concurrency_tests {
    use super::*;

    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::sync::{Barrier, mpsc};
    use std::time::Instant;

    use patmat_core::queue::QueueOriginClass;
    use patmat_host::process::{HostExecEnv, endpoint_generation};
    use patmat_store::{PendingSlotPolicy, QueueEnqueueMeta, QueuedNoticeAdmission, Store};
    use serde_json::json;

    use crate::daemon::handlers::control::{handle_prepare_uninstall, handle_resume_queue};
    use crate::paths::{RuntimePaths, effective_uid};

    struct QueueMockHerdrHarness {
        tmp: tempfile::TempDir,
        state_dir: PathBuf,
        runtime_dir: PathBuf,
        config_dir: PathBuf,
        mock_state: PathBuf,
        herdr_bin: PathBuf,
        sock_path: PathBuf,
        sock_gen: String,
        next_seed: AtomicU64,
    }

    impl QueueMockHerdrHarness {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let state_dir = tmp.path().join("state");
            let runtime_dir = tmp.path().join("run");
            let config_dir = tmp.path().join("config");
            let bin_dir = tmp.path().join("bin");
            let mock_state = tmp.path().join("mock_state");
            for d in [&state_dir, &runtime_dir, &config_dir, &bin_dir, &mock_state] {
                fs::create_dir_all(d).unwrap();
                fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
            }

            let sock_file = tmp.path().join("herdr.sock");
            fs::write(&sock_file, b"").unwrap();
            let sock_path = fs::canonicalize(&sock_file).unwrap();
            let sock_gen = endpoint_generation(&sock_path.to_string_lossy());

            let agents_json = json!({
                "result": {
                    "agents": [
                        {
                            "pane_id": "w1:p10",
                            "name": "alice",
                            "agent": "claude",
                            "agent_status": "idle",
                            "terminal_id": "term_10",
                            "agent_session": {
                                "agent": "claude",
                                "source": "herdr:claude",
                                "kind": "id",
                                "value": "sess-alice-fix20"
                            },
                            "tokens": { "name": "alice" }
                        },
                        {
                            "pane_id": "w1:p11",
                            "name": "bob",
                            "agent": "claude",
                            "agent_status": "idle",
                            "terminal_id": "term_11",
                            "agent_session": {
                                "agent": "claude",
                                "source": "herdr:claude",
                                "kind": "id",
                                "value": "sess-bob-fix20"
                            },
                            "tokens": { "name": "bob" }
                        },
                        {
                            "pane_id": "w1:p12",
                            "name": "caller",
                            "agent": "claude",
                            "agent_status": "idle",
                            "terminal_id": "term_12",
                            "agent_session": {
                                "agent": "claude",
                                "source": "herdr:claude",
                                "kind": "id",
                                "value": "sess-caller-fix20"
                            },
                            "tokens": { "name": "caller" }
                        }
                    ]
                }
            });
            fs::write(mock_state.join("agents.json"), agents_json.to_string()).unwrap();

            let herdr_bin = bin_dir.join("herdr");
            let script = format!(
                r#"#!/usr/bin/env python3
import json
import sys
import time
from pathlib import Path

STATE = Path({mock_state:?})
SOCK = {sock_str:?}

def safe_pane(p):
    return p.replace(":", "_").replace("/", "_")

def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(1)
    if args[0] == "session" and len(args) >= 2 and args[1] == "list":
        print(json.dumps({{"sessions": [{{"name": "dev", "socket_path": SOCK, "running": True, "pid": 4242}}]}}))
        return
    if args[0] == "agent" and len(args) >= 2 and args[1] == "list":
        print((STATE / "agents.json").read_text())
        return
    if args[0] == "agent" and len(args) >= 3 and args[1] == "get":
        pane_id = args[2]
        agents = json.loads((STATE / "agents.json").read_text()).get("result", {{}}).get("agents", [])
        for a in agents:
            if a.get("pane_id") == pane_id:
                print(json.dumps({{"result": {{"agent": a}}}}))
                return
        print(json.dumps({{"result": {{}}}}))
        return
    if args[0] == "agent" and len(args) >= 3 and args[1] == "read":
        pane_id = args[2]
        pause_file = STATE / "pause_read_pane.txt"
        if pause_file.exists() and pause_file.read_text().strip() == pane_id:
            marker = STATE / f"read_paused_{{safe_pane(pane_id)}}.marker"
            marker.write_text(pane_id)
            deadline = time.time() + 10.0
            while pause_file.exists() and time.time() < deadline:
                time.sleep(0.01)
        print("\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n  ? for shortcuts")
        return
    if args[0] == "agent" and len(args) >= 4 and args[1] == "prompt":
        pane_id = args[2]
        text = args[3]
        pause_file = STATE / "pause_prompt_match.txt"
        if pause_file.exists():
            needle = pause_file.read_text().strip()
            if needle and needle in text:
                (STATE / "prompt_paused.marker").write_text(needle)
                deadline = time.time() + 10.0
                while pause_file.exists() and time.time() < deadline:
                    time.sleep(0.01)
        with (STATE / "prompts.log").open("a") as f:
            f.write(json.dumps({{"pane_id": pane_id, "text": text}}) + "\n")
        print(json.dumps({{"result": {{"agent_status": "working"}}}}))
        return
    print(json.dumps({{"result": {{"ok": True}}}}))

if __name__ == "__main__":
    main()
"#,
                mock_state = mock_state.to_string_lossy(),
                sock_str = sock_path.to_string_lossy(),
            );
            fs::write(&herdr_bin, script).unwrap();
            fs::set_permissions(&herdr_bin, fs::Permissions::from_mode(0o755)).unwrap();

            QueueMockHerdrHarness {
                tmp,
                state_dir,
                runtime_dir,
                config_dir,
                mock_state,
                herdr_bin,
                sock_path,
                sock_gen,
                next_seed: AtomicU64::new(1),
            }
        }

        fn build_state_and_instances(
            &self,
            daemon_id: &str,
        ) -> (
            Arc<DaemonState>,
            String,
            String,
            String,
            String,
            HostAgent,
            HostAgent,
        ) {
            let now = now_utc_ms();
            let store = Store::open(&self.state_dir, now).unwrap();
            let paths = RuntimePaths {
                daemon_lock: self.state_dir.join("daemon.lock"),
                spawn_lock: self.state_dir.join("spawn.lock"),
                log_dir: self.state_dir.join("logs"),
                backups_dir: self.state_dir.join("backups"),
                credentials_dir: self.state_dir.join("credentials"),
                config_dir: self.config_dir.clone(),
                socket_path: self.runtime_dir.join("d.sock"),
                state_dir: self.state_dir.clone(),
                runtime_dir: self.runtime_dir.clone(),
                test_mode: true,
                uid: effective_uid(),
            };
            let exec_env = HostExecEnv {
                path: "/usr/bin:/bin".into(),
                home: Some(self.tmp.path().join("home").to_string_lossy().into_owned()),
                mock_state: Some(self.mock_state.to_string_lossy().into_owned()),
                herdr_bin: Some(self.herdr_bin.clone()),
                hc_bin: None,
            };
            let state = Arc::new(DaemonState::new(
                daemon_id.into(),
                now,
                paths,
                store,
                exec_env,
            ));
            state.queue.attach(Arc::downgrade(&state));

            let ws = WorkspaceSession {
                host: HostKind::Herdr,
                session_name: "dev".into(),
                endpoint: self.sock_path.to_string_lossy().into_owned(),
                host_generation: self.sock_gen.clone(),
            };
            let inspect_pane = |pane_id: &str| {
                state
                    .herdr
                    .inspect(
                        &HostAddress {
                            session: ws.clone(),
                            pane_id: pane_id.into(),
                        },
                        now,
                    )
                    .expect("inspect mock herdr pane")
            };
            let caller_agent = inspect_pane("w1:p12");
            let t1_agent = inspect_pane("w1:p10");
            let t2_agent = inspect_pane("w1:p11");

            let (session_id, caller_id, t1_id, t2_id) = {
                let mut store = state.store();
                let sess = store
                    .upsert_workspace_session(
                        HostKind::Herdr,
                        "dev",
                        &self.sock_path.to_string_lossy(),
                        &self.sock_gen,
                        now,
                        || [0x70; 16],
                    )
                    .unwrap();
                let caller = store
                    .reconcile_instance(
                        &sess.session_id,
                        &caller_agent.pane_id,
                        &caller_agent.kind,
                        caller_agent.incarnation.as_ref().unwrap(),
                        caller_agent.name.as_deref(),
                        now,
                        || [0x71; 16],
                    )
                    .unwrap()
                    .instance_id;
                let t1 = store
                    .reconcile_instance(
                        &sess.session_id,
                        &t1_agent.pane_id,
                        &t1_agent.kind,
                        t1_agent.incarnation.as_ref().unwrap(),
                        t1_agent.name.as_deref(),
                        now,
                        || [0x72; 16],
                    )
                    .unwrap()
                    .instance_id;
                let t2 = store
                    .reconcile_instance(
                        &sess.session_id,
                        &t2_agent.pane_id,
                        &t2_agent.kind,
                        t2_agent.incarnation.as_ref().unwrap(),
                        t2_agent.name.as_deref(),
                        now,
                        || [0x73; 16],
                    )
                    .unwrap()
                    .instance_id;
                (sess.session_id, caller, t1, t2)
            };

            (
                state, session_id, caller_id, t1_id, t2_id, t1_agent, t2_agent,
            )
        }

        fn next_random_bytes(&self) -> [u8; 16] {
            let n = self.next_seed.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 16];
            buf[..8].copy_from_slice(&n.to_le_bytes());
            buf[8..].copy_from_slice(&(n ^ 0x5a5a_5a5a_5a5a_5a5a).to_le_bytes());
            buf
        }

        #[allow(clippy::too_many_arguments)]
        fn enqueue_notice(
            &self,
            state: &DaemonState,
            session_id: &str,
            caller_id: &str,
            target_id: &str,
            target_pane: &str,
            target_name: &str,
            tag: &str,
        ) -> (String, i64) {
            let op_id = format!("op_{tag}");
            let auth_scope = format!("agent_instance:{caller_id}");
            let target_addr = format!("{target_name}@{target_pane}");
            let queue_meta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::Tell,
                origin_class: QueueOriginClass::Peer,
                from_type: "agent",
                from_id: caller_id,
                auth_scope: &auth_scope,
                auth_connection_id: None,
                auth_conversation_id: None,
                target_host: HostKind::Herdr,
                target_session_id: session_id,
                target_instance_id: target_id,
                target_pane_id: target_pane,
                target_address: &target_addr,
                target_display: target_name,
                subject: None,
            };
            let slot_policy = PendingSlotPolicy {
                enforce_ordinary_slot: false,
                replace: false,
                replace_id: None,
            };
            let now = now_utc_ms();
            let mut store = state.store();
            let admission = store
                .admit_notice_with_slot(
                    &op_id,
                    caller_id,
                    tag.as_bytes(),
                    caller_id,
                    target_id,
                    "tel",
                    now,
                    &queue_meta,
                    slot_policy,
                    || Ok(self.next_random_bytes()),
                    |msg_id| {
                        Ok((
                            format!("pm_{msg_id}"),
                            format!("[patmat tell id={msg_id}] {tag}"),
                        ))
                    },
                )
                .expect("admit_notice_with_slot");
            let message_id = match admission {
                QueuedNoticeAdmission::Admitted { message_id, .. } => message_id,
                other => panic!("unexpected admission outcome for {tag}: {other:?}"),
            };
            let item = store
                .get_queue_item(&message_id)
                .unwrap()
                .expect("persisted queue item");
            (message_id, item.seq)
        }

        fn count_host_prompts_containing(&self, needle: &str) -> usize {
            fs::read_to_string(self.mock_state.join("prompts.log"))
                .map(|s| s.lines().filter(|line| line.contains(needle)).count())
                .unwrap_or(0)
        }

        fn arm_prompt_pause(&self, needle: &str) {
            let _ = fs::remove_file(self.mock_state.join("prompt_paused.marker"));
            fs::write(self.mock_state.join("pause_prompt_match.txt"), needle).unwrap();
        }

        fn wait_prompt_paused(&self, expected: &str) {
            let marker = self.mock_state.join("prompt_paused.marker");
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if fs::read_to_string(&marker).ok().as_deref() == Some(expected) {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("timed out waiting for mock prompt pause marker {expected}");
        }

        fn release_prompt_pause(&self) {
            let _ = fs::remove_file(self.mock_state.join("pause_prompt_match.txt"));
        }

        fn arm_read_pause(&self, pane_id: &str) {
            let safe = pane_id.replace([':', '/'], "_");
            let _ = fs::remove_file(self.mock_state.join(format!("read_paused_{safe}.marker")));
            fs::write(self.mock_state.join("pause_read_pane.txt"), pane_id).unwrap();
        }

        fn wait_read_paused(&self, pane_id: &str) {
            let safe = pane_id.replace([':', '/'], "_");
            let marker = self.mock_state.join(format!("read_paused_{safe}.marker"));
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if marker.exists() {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("timed out waiting for mock read pause marker on {pane_id}");
        }

        fn release_read_pause(&self) {
            let _ = fs::remove_file(self.mock_state.join("pause_read_pane.txt"));
        }

        fn wait_item_state(state: &DaemonState, message_id: &str, expected: QueueItemState) {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let cur = {
                    let store = state.store();
                    store.get_queue_item(message_id).unwrap().map(|i| i.state)
                };
                if cur == Some(expected) {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for {message_id} to reach {expected:?} (cur={cur:?})"
                );
                thread::sleep(Duration::from_millis(15));
            }
        }

        fn wait_active_workers_zero(state: &DaemonState) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while state.queue.active_workers.load(Ordering::SeqCst) != 0 {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for active_workers to drain to 0 (cur={})",
                    state.queue.active_workers.load(Ordering::SeqCst)
                );
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    #[test]
    fn fix20_worker_exit_recheck_vs_confirm_both_orderings() {
        let harness = QueueMockHerdrHarness::new();
        let (state, session_id, caller_id, t1_id, t2_id, _, _) =
            harness.build_state_and_instances("d_fix20_worker_exit");

        // =====================================================================
        // Ordering A: worker exit re-check runs BEFORE `confirm` clears the gate
        // =====================================================================
        let (msg_old_a, seq_old_a) = harness.enqueue_notice(
            &state,
            &session_id,
            &caller_id,
            &t1_id,
            "w1:p10",
            "alice",
            "BODY_2A_OLD",
        );
        let prep_a = handle_prepare_uninstall(
            &state,
            json!({ "continue_with_active_work": true, "purge_data": false }),
        )
        .expect("prepare_uninstall ordering 2A");
        assert_eq!(prep_a["allowed"], true);
        assert_eq!(prep_a["max_queue_seq"], seq_old_a);

        // Nudge `t1`: worker runs `poll_target_once` -> defers as gated -> executes exit re-check
        // (`has_actionable_queued_work_for_target` == false) -> exits cleanly.
        state.queue.nudge_target(&t1_id);
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
        assert_eq!(harness.count_host_prompts_containing("BODY_2A_OLD"), 0);
        {
            let store = state.store();
            let it = store.get_queue_item(&msg_old_a).unwrap().unwrap();
            assert_eq!(it.state, QueueItemState::Queued);
            assert_eq!(
                it.defer_reason,
                Some(DeliveryDeferReason::QueueResumeGatePaused)
            );
        }

        // New post-uninstall item (`seq > cutoff`) on `t2` MUST deliver ONCE while gate stays armed.
        let (msg_new_a, seq_new_a) = harness.enqueue_notice(
            &state,
            &session_id,
            &caller_id,
            &t2_id,
            "w1:p11",
            "bob",
            "BODY_2A_NEW",
        );
        assert!(seq_new_a > seq_old_a);
        state.queue.nudge_target(&t2_id);
        QueueMockHerdrHarness::wait_item_state(&state, &msg_new_a, QueueItemState::Delivered);
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
        assert_eq!(harness.count_host_prompts_containing("BODY_2A_NEW"), 1);
        assert_eq!(harness.count_host_prompts_containing("BODY_2A_OLD"), 0);

        // Confirm resume MUST wake `t1` and deliver `msg_old_a` ONCE (no missed wakeup).
        let conf_a = handle_resume_queue(&state, json!({ "confirm": true }))
            .expect("confirm resume ordering 2A");
        assert_eq!(conf_a["confirmed"], true);
        QueueMockHerdrHarness::wait_item_state(&state, &msg_old_a, QueueItemState::Delivered);
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
        assert_eq!(harness.count_host_prompts_containing("BODY_2A_OLD"), 1);
        assert_eq!(harness.count_host_prompts_containing("BODY_2A_NEW"), 1);

        // =====================================================================
        // Ordering B1: `confirm` runs AFTER worker breaks out of loop and BEFORE
        //              worker executes `active.store(false)` + exit re-check
        // =====================================================================
        let (msg_old_b1, seq_old_b1) = harness.enqueue_notice(
            &state,
            &session_id,
            &caller_id,
            &t1_id,
            "w1:p10",
            "alice",
            "BODY_2B1_OLD",
        );
        let prep_b1 = handle_prepare_uninstall(
            &state,
            json!({ "continue_with_active_work": true, "purge_data": false }),
        )
        .expect("prepare_uninstall ordering 2B1");
        assert_eq!(prep_b1["max_queue_seq"], seq_old_b1);

        // Hold `signal.active == true` to reproduce the exact SeqCst window where `confirm`'s
        // `nudge_target` observes the exiting worker still active and cannot spawn a replacement.
        let signal_t1 = {
            let mut map = state.queue.workers.lock().unwrap();
            map.entry(t1_id.clone())
                .or_insert_with(|| Arc::new(TargetWorkerSignal::new()))
                .clone()
        };
        signal_t1.active.store(true, Ordering::SeqCst);

        let conf_b1 = handle_resume_queue(&state, json!({ "confirm": true }))
            .expect("confirm resume ordering 2B1");
        assert_eq!(conf_b1["confirmed"], true);
        // Because `signal.active` was still true, `confirm` could not spawn a worker yet.
        assert_eq!(harness.count_host_prompts_containing("BODY_2B1_OLD"), 0);

        // Now run the exact worker exit sequence (clear `active`, snapshot gate before `store`,
        // re-nudge on actionable work).
        signal_t1.active.store(false, Ordering::SeqCst);
        let has_work = has_actionable_queued_work_for_target(&state, &t1_id);
        assert!(
            has_work,
            "worker exit re-check MUST observe cleared resume gate and detect queued work"
        );
        state.queue.nudge_target(&t1_id);
        QueueMockHerdrHarness::wait_item_state(&state, &msg_old_b1, QueueItemState::Delivered);
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
        assert_eq!(harness.count_host_prompts_containing("BODY_2B1_OLD"), 1);

        // =====================================================================
        // Ordering B2: multi-round concurrent Barrier race between worker exit
        //              re-check / nudge and `handle_resume_queue(confirm=true)`
        // =====================================================================
        for round in 0..6usize {
            let old_tag = format!("BODY_2B2_OLD_{round}");
            let new_tag = format!("BODY_2B2_NEW_{round}");
            let (msg_old, seq_old) = harness.enqueue_notice(
                &state,
                &session_id,
                &caller_id,
                &t1_id,
                "w1:p10",
                "alice",
                &old_tag,
            );
            let prep = handle_prepare_uninstall(
                &state,
                json!({ "continue_with_active_work": true, "purge_data": false }),
            )
            .expect("prepare_uninstall race round");
            assert_eq!(prep["max_queue_seq"], seq_old);

            // New item on `t2` delivers ONCE while old item on `t1` stays isolated (0 prompts).
            let (msg_new, seq_new) = harness.enqueue_notice(
                &state,
                &session_id,
                &caller_id,
                &t2_id,
                "w1:p11",
                "bob",
                &new_tag,
            );
            assert!(seq_new > seq_old);
            state.queue.nudge_target(&t2_id);
            QueueMockHerdrHarness::wait_item_state(&state, &msg_new, QueueItemState::Delivered);
            assert_eq!(harness.count_host_prompts_containing(&new_tag), 1);
            assert_eq!(harness.count_host_prompts_containing(&old_tag), 0);

            let barrier = Arc::new(Barrier::new(3));
            let (tx_done, rx_done) = mpsc::channel();
            {
                let st = Arc::clone(&state);
                let b = Arc::clone(&barrier);
                let tid = t1_id.clone();
                let tx = tx_done.clone();
                thread::spawn(move || {
                    b.wait();
                    st.queue.nudge_target(&tid);
                    let _ = tx.send("nudge");
                });
            }
            {
                let st = Arc::clone(&state);
                let b = Arc::clone(&barrier);
                let tid = t1_id.clone();
                let tx = tx_done.clone();
                thread::spawn(move || {
                    b.wait();
                    for _ in 0..16 {
                        let _ = has_actionable_queued_work_for_target(&st, &tid);
                    }
                    let _ = tx.send("recheck");
                });
            }
            {
                let st = Arc::clone(&state);
                let b = Arc::clone(&barrier);
                let tx = tx_done;
                thread::spawn(move || {
                    b.wait();
                    let res = handle_resume_queue(&st, json!({ "confirm": true }))
                        .expect("confirm resume in race round");
                    assert_eq!(res["confirmed"], true);
                    let _ = tx.send("confirm");
                });
            }

            for _ in 0..3 {
                rx_done
                    .recv_timeout(Duration::from_secs(10))
                    .expect("worker exit re-check vs confirm must not deadlock/hang");
            }
            QueueMockHerdrHarness::wait_item_state(&state, &msg_old, QueueItemState::Delivered);
            QueueMockHerdrHarness::wait_active_workers_zero(&state);
            assert_eq!(harness.count_host_prompts_containing(&old_tag), 1);
            assert_eq!(harness.count_host_prompts_containing(&new_tag), 1);
        }

        state.request_stop();
        state.queue.notify_shutdown();
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
    }

    #[test]
    fn fix20_direct_delivery_next_item_check_vs_uninstall_both_orderings() {
        let harness = QueueMockHerdrHarness::new();
        let (state, session_id, caller_id, t1_id, t2_id, t1_agent, t2_agent) =
            harness.build_state_and_instances("d_fix20_direct_next");

        // =====================================================================
        // Ordering A1: uninstall arms gate BEFORE direct-delivery next-item check
        //              (old next item MUST stay gated with 0 deliveries)
        // =====================================================================
        let (msg_a1_first, _) = harness.enqueue_notice(
            &state,
            &session_id,
            &caller_id,
            &t1_id,
            "w1:p10",
            "alice",
            "BODY_3A1_FIRST",
        );
        harness.arm_prompt_pause("BODY_3A1_FIRST");
        let (tx_a1, rx_a1) = mpsc::channel();
        {
            let st = Arc::clone(&state);
            let tid = t1_id.clone();
            let mid = msg_a1_first.clone();
            let agent = t1_agent.clone();
            thread::spawn(move || {
                let lock = st.instance_locks.lock_for(&tid);
                let guard = Some(lock.lock().unwrap());
                let out = try_dispatch_item_now(&st, &tid, &mid, agent, guard, Vec::new());
                let _ = tx_a1.send(out);
            });
        }
        harness.wait_prompt_paused("BODY_3A1_FIRST");

        // While `msg_a1_first` is in-flight at host (all locks released!), enqueue `msg_a1_old_next`
        // behind it and arm uninstall gate BEFORE `msg_a1_first` returns into next-item check.
        let (msg_a1_old_next, seq_a1_old_next) = harness.enqueue_notice(
            &state,
            &session_id,
            &caller_id,
            &t1_id,
            "w1:p10",
            "alice",
            "BODY_3A1_OLD_NEXT",
        );
        let prep_a1 = handle_prepare_uninstall(
            &state,
            json!({ "continue_with_active_work": true, "purge_data": false }),
        )
        .expect("prepare_uninstall ordering 3A1");
        assert_eq!(prep_a1["allowed"], true);
        assert_eq!(prep_a1["max_queue_seq"], seq_a1_old_next);

        harness.release_prompt_pause();
        let out_a1 = rx_a1
            .recv_timeout(Duration::from_secs(5))
            .expect("try_dispatch_item_now must not deadlock/hang in ordering 3A1");
        assert!(matches!(out_a1, DispatchOutcome::Delivered { .. }));
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
        assert_eq!(harness.count_host_prompts_containing("BODY_3A1_FIRST"), 1);
        assert_eq!(
            harness.count_host_prompts_containing("BODY_3A1_OLD_NEXT"),
            0,
            "old item behind direct delivery MUST NOT bypass uninstall gate"
        );
        assert_eq!(
            state
                .store()
                .get_queue_item(&msg_a1_old_next)
                .unwrap()
                .unwrap()
                .state,
            QueueItemState::Queued
        );

        // =====================================================================
        // Ordering A2: uninstall armed BEFORE direct-delivery next-item check,
        //              and a NEW post-uninstall item (`seq > cutoff`) arrives behind
        //              an in-flight delivery -> MUST wake worker and deliver ONCE
        // =====================================================================
        let (msg_a2_first, seq_a2_first) = harness.enqueue_notice(
            &state,
            &session_id,
            &caller_id,
            &t2_id,
            "w1:p11",
            "bob",
            "BODY_3A2_FIRST",
        );
        assert!(seq_a2_first > seq_a1_old_next);
        harness.arm_prompt_pause("BODY_3A2_FIRST");
        let (tx_a2, rx_a2) = mpsc::channel();
        {
            let st = Arc::clone(&state);
            let tid = t2_id.clone();
            let mid = msg_a2_first.clone();
            let agent = t2_agent.clone();
            thread::spawn(move || {
                let lock = st.instance_locks.lock_for(&tid);
                let guard = Some(lock.lock().unwrap());
                let out = try_dispatch_item_now(&st, &tid, &mid, agent, guard, Vec::new());
                let _ = tx_a2.send(out);
            });
        }
        harness.wait_prompt_paused("BODY_3A2_FIRST");

        // Re-arm uninstall gate while `msg_a2_first` is in-flight (`max_queue_seq == seq_a2_first`).
        let prep_a2 = handle_prepare_uninstall(
            &state,
            json!({ "continue_with_active_work": true, "purge_data": false }),
        )
        .expect("prepare_uninstall ordering 3A2");
        assert_eq!(prep_a2["max_queue_seq"], seq_a2_first);

        // Enqueue NEW item strictly AFTER uninstall (`seq > cutoff`) behind `msg_a2_first`.
        let (msg_a2_new_next, seq_a2_new_next) = harness.enqueue_notice(
            &state,
            &session_id,
            &caller_id,
            &t2_id,
            "w1:p11",
            "bob",
            "BODY_3A2_NEW_NEXT",
        );
        assert!(seq_a2_new_next > seq_a2_first);

        harness.release_prompt_pause();
        let out_a2 = rx_a2
            .recv_timeout(Duration::from_secs(5))
            .expect("try_dispatch_item_now must not deadlock/hang in ordering 3A2");
        assert!(matches!(out_a2, DispatchOutcome::Delivered { .. }));
        // Direct-delivery next-item check MUST wake `t2` worker for ungated `msg_a2_new_next`.
        QueueMockHerdrHarness::wait_item_state(&state, &msg_a2_new_next, QueueItemState::Delivered);
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
        assert_eq!(harness.count_host_prompts_containing("BODY_3A2_FIRST"), 1);
        assert_eq!(
            harness.count_host_prompts_containing("BODY_3A2_NEW_NEXT"),
            1
        );
        // Meanwhile `msg_a1_old_next` on `t1` MUST STILL have 0 deliveries until confirm!
        assert_eq!(
            harness.count_host_prompts_containing("BODY_3A1_OLD_NEXT"),
            0
        );

        handle_resume_queue(&state, json!({ "confirm": true }))
            .expect("confirm resume after ordering 3A");
        QueueMockHerdrHarness::wait_item_state(&state, &msg_a1_old_next, QueueItemState::Delivered);
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
        assert_eq!(
            harness.count_host_prompts_containing("BODY_3A1_OLD_NEXT"),
            1
        );
        assert_eq!(
            harness.count_host_prompts_containing("BODY_3A2_NEW_NEXT"),
            1
        );

        // =====================================================================
        // Ordering B1: direct-delivery next-item check runs BEFORE uninstall
        //              (nudges worker), then uninstall arms gate BEFORE worker claims
        // =====================================================================
        let (msg_b1_first, _) = harness.enqueue_notice(
            &state,
            &session_id,
            &caller_id,
            &t1_id,
            "w1:p10",
            "alice",
            "BODY_3B1_FIRST",
        );
        harness.arm_prompt_pause("BODY_3B1_FIRST");
        let (tx_b1, rx_b1) = mpsc::channel();
        {
            let st = Arc::clone(&state);
            let tid = t1_id.clone();
            let mid = msg_b1_first.clone();
            let agent = t1_agent.clone();
            thread::spawn(move || {
                let lock = st.instance_locks.lock_for(&tid);
                let guard = Some(lock.lock().unwrap());
                let out = try_dispatch_item_now(&st, &tid, &mid, agent, guard, Vec::new());
                let _ = tx_b1.send(out);
            });
        }
        harness.wait_prompt_paused("BODY_3B1_FIRST");

        let (msg_b1_old_next, seq_b1_old_next) = harness.enqueue_notice(
            &state,
            &session_id,
            &caller_id,
            &t1_id,
            "w1:p10",
            "alice",
            "BODY_3B1_OLD_NEXT",
        );
        // Pause the worker that `try_dispatch_item_now`'s next-item check wakes during pre-send
        // `herdr agent read` (strictly BEFORE Transaction B `queue_gate_lock -> claim`).
        harness.arm_read_pause("w1:p10");
        harness.release_prompt_pause();
        let out_b1 = rx_b1
            .recv_timeout(Duration::from_secs(5))
            .expect("try_dispatch_item_now must finish cleanly in ordering 3B1");
        assert!(matches!(out_b1, DispatchOutcome::Delivered { .. }));
        harness.wait_read_paused("w1:p10");

        // Now arm uninstall gate BEFORE worker enters Transaction B claim!
        let prep_b1 = handle_prepare_uninstall(
            &state,
            json!({ "continue_with_active_work": true, "purge_data": false }),
        )
        .expect("prepare_uninstall ordering 3B1");
        assert_eq!(prep_b1["max_queue_seq"], seq_b1_old_next);

        harness.release_read_pause();
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
        assert_eq!(harness.count_host_prompts_containing("BODY_3B1_FIRST"), 1);
        assert_eq!(
            harness.count_host_prompts_containing("BODY_3B1_OLD_NEXT"),
            0,
            "worker woken before uninstall MUST be blocked at Transaction B claim with zero bypass"
        );
        {
            let store = state.store();
            let it = store.get_queue_item(&msg_b1_old_next).unwrap().unwrap();
            assert_eq!(it.state, QueueItemState::Queued);
            assert_eq!(
                it.defer_reason,
                Some(DeliveryDeferReason::QueueResumeGatePaused)
            );
        }

        // New post-uninstall item delivers ONCE while old item stays gated.
        let (msg_b1_new, seq_b1_new) = harness.enqueue_notice(
            &state,
            &session_id,
            &caller_id,
            &t2_id,
            "w1:p11",
            "bob",
            "BODY_3B1_NEW",
        );
        assert!(seq_b1_new > seq_b1_old_next);
        state.queue.nudge_target(&t2_id);
        QueueMockHerdrHarness::wait_item_state(&state, &msg_b1_new, QueueItemState::Delivered);
        assert_eq!(harness.count_host_prompts_containing("BODY_3B1_NEW"), 1);
        assert_eq!(
            harness.count_host_prompts_containing("BODY_3B1_OLD_NEXT"),
            0
        );

        handle_resume_queue(&state, json!({ "confirm": true }))
            .expect("confirm resume after ordering 3B1");
        QueueMockHerdrHarness::wait_item_state(&state, &msg_b1_old_next, QueueItemState::Delivered);
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
        assert_eq!(
            harness.count_host_prompts_containing("BODY_3B1_OLD_NEXT"),
            1
        );
        assert_eq!(harness.count_host_prompts_containing("BODY_3B1_NEW"), 1);

        // =====================================================================
        // Ordering B2: multi-round live concurrent Barrier race between
        //              direct-delivery next-item check and `handle_prepare_uninstall`
        // =====================================================================
        for round in 0..6usize {
            let first_tag = format!("BODY_3B2_FIRST_{round}");
            let next_tag = format!("BODY_3B2_NEXT_{round}");
            let new_tag = format!("BODY_3B2_NEW_{round}");

            let (msg_first, _) = harness.enqueue_notice(
                &state,
                &session_id,
                &caller_id,
                &t1_id,
                "w1:p10",
                "alice",
                &first_tag,
            );
            harness.arm_prompt_pause(&first_tag);
            let (tx_disp, rx_disp) = mpsc::channel();
            {
                let st = Arc::clone(&state);
                let tid = t1_id.clone();
                let mid = msg_first.clone();
                let agent = t1_agent.clone();
                thread::spawn(move || {
                    let lock = st.instance_locks.lock_for(&tid);
                    let guard = Some(lock.lock().unwrap());
                    let out = try_dispatch_item_now(&st, &tid, &mid, agent, guard, Vec::new());
                    let _ = tx_disp.send(out);
                });
            }
            harness.wait_prompt_paused(&first_tag);

            let (msg_next, _) = harness.enqueue_notice(
                &state,
                &session_id,
                &caller_id,
                &t1_id,
                "w1:p10",
                "alice",
                &next_tag,
            );

            let barrier = Arc::new(Barrier::new(3));
            let (tx_u, rx_u) = mpsc::channel();
            let (tx_c, rx_c) = mpsc::channel();
            {
                let st = Arc::clone(&state);
                let b = Arc::clone(&barrier);
                thread::spawn(move || {
                    b.wait();
                    let res = handle_prepare_uninstall(
                        &st,
                        json!({ "continue_with_active_work": true, "purge_data": false }),
                    );
                    let _ = tx_u.send(res);
                });
            }
            {
                let st = Arc::clone(&state);
                let b = Arc::clone(&barrier);
                let tid = t1_id.clone();
                thread::spawn(move || {
                    b.wait();
                    for _ in 0..16 {
                        let _ = has_ungated_next_queued_item(&st, &tid);
                    }
                    let _ = tx_c.send(());
                });
            }
            barrier.wait();
            harness.release_prompt_pause();

            let disp_out = rx_disp
                .recv_timeout(Duration::from_secs(10))
                .expect("direct delivery deadlocked/hung in concurrent race");
            assert!(matches!(disp_out, DispatchOutcome::Delivered { .. }));
            let prep_out = rx_u
                .recv_timeout(Duration::from_secs(10))
                .expect("prepare_uninstall deadlocked/hung in concurrent race")
                .expect("prepare_uninstall succeeded");
            assert_eq!(prep_out["allowed"], true);
            rx_c.recv_timeout(Duration::from_secs(10))
                .expect("has_ungated_next_queued_item deadlocked/hung in concurrent race");

            QueueMockHerdrHarness::wait_active_workers_zero(&state);
            assert_eq!(harness.count_host_prompts_containing(&first_tag), 1);

            let next_state = state
                .store()
                .get_queue_item(&msg_next)
                .unwrap()
                .unwrap()
                .state;
            let next_prompts_before_confirm = harness.count_host_prompts_containing(&next_tag);
            match next_state {
                QueueItemState::Queued => {
                    assert_eq!(
                        next_prompts_before_confirm, 0,
                        "gated next item must have 0 deliveries before confirm (round {round})"
                    );
                }
                QueueItemState::Delivered => {
                    assert_eq!(
                        next_prompts_before_confirm, 1,
                        "next item claimed before uninstall must be delivered at most once (round {round})"
                    );
                }
                other => panic!("unexpected next item state in round {round}: {other:?}"),
            }

            // Post-uninstall new item delivers ONCE.
            let (msg_new, _) = harness.enqueue_notice(
                &state,
                &session_id,
                &caller_id,
                &t2_id,
                "w1:p11",
                "bob",
                &new_tag,
            );
            state.queue.nudge_target(&t2_id);
            QueueMockHerdrHarness::wait_item_state(&state, &msg_new, QueueItemState::Delivered);
            assert_eq!(harness.count_host_prompts_containing(&new_tag), 1);

            // Confirm resume delivers `msg_next` if it was gated, never duplicating if already sent.
            handle_resume_queue(&state, json!({ "confirm": true }))
                .expect("confirm resume after race round");
            QueueMockHerdrHarness::wait_item_state(&state, &msg_next, QueueItemState::Delivered);
            QueueMockHerdrHarness::wait_active_workers_zero(&state);
            assert_eq!(harness.count_host_prompts_containing(&next_tag), 1);
            assert_eq!(harness.count_host_prompts_containing(&new_tag), 1);
        }

        state.request_stop();
        state.queue.notify_shutdown();
        QueueMockHerdrHarness::wait_active_workers_zero(&state);
    }
}
