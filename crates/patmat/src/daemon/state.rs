//! Shared runtime state owned by the resident daemon: serialized SQLite store writer, host
//! adapters, per-instance operation locks, race-free waiter registry, connection/waiter capacity
//! tracking, and shutdown flag.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::ManagedTurnState;
use patmat_core::identity::HostKind;
use patmat_core::ids::{IdKind, format_id};
use patmat_core::projection::PEEK_MAX_LINES;
use patmat_core::reattach::ReattachDecision;
use patmat_core::screen::ScreenPromptKind;
use patmat_core::service::{
    DaemonStartMode, DaemonStopReason, LastDaemonError, QueueResumeGateRecord,
};
use patmat_host::HostAdapter;
use patmat_host::hc::HcAdapter;
use patmat_host::herdr::HerdrAdapter;
use patmat_host::process::{HostExecEnv, MAX_HOST_SUBPROCESSES, SubprocessLimiter};
use patmat_store::Store;

use crate::daemon::dsh::DshManager;
use crate::daemon::handlers::manage::ManagementRuntime;
use crate::daemon::queue::DeliveryQueueScheduler;
use crate::daemon::reattach::ExecutionReattachRegistry;
use crate::paths::RuntimePaths;

/// Maximum simultaneous IPC connections (rulings Q1).
pub const MAX_IPC_CONNECTIONS: usize = 64;
/// Capacity reserved for short control requests (`hello`, `ping`, `daemon_status`, `daemon_stop`)
/// independently of long waits (rulings Q1).
pub const RESERVED_CONTROL_SLOTS: usize = 4;
/// Maximum simultaneous long-running waits (leaves `RESERVED_CONTROL_SLOTS` free for control ops).
pub const MAX_ACTIVE_WAITERS: usize = MAX_IPC_CONNECTIONS - RESERVED_CONTROL_SLOTS;
/// Default short-lived TTL for in-memory one-time `prompt_id` credentials (Phase 2 #30: 120s).
pub const DEFAULT_PROMPT_TTL_MS: i64 = 120_000;
/// Default short-lived TTL for in-memory one-time close impact confirmation snapshots (Phase 3 #38: 120s).
pub const DEFAULT_CLOSE_SNAPSHOT_TTL_MS: i64 = 120_000;
/// Grace window for retaining consumed/expired prompt tombstones strictly in RAM so immediate
/// replay attempts get crisp diagnostics before eviction.
const PROMPT_TOMBSTONE_RETENTION_MS: i64 = 60_000;
/// Upper bound on total entries tracked inside `PromptRegistry` RAM.
const MAX_IN_MEMORY_PROMPTS: usize = 512;
/// Upper bound on total entries tracked inside `CloseSnapshotRegistry` RAM.
const MAX_IN_MEMORY_CLOSE_SNAPSHOTS: usize = 512;

/// Per-instance coordination locks so mutations targeting or originating from the same instance
/// serialize without holding a SQLite transaction across host subprocesses (rulings Q8, Q15).
#[derive(Default)]
pub struct InstanceLockTable {
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl InstanceLockTable {
    pub fn lock_for(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}

struct WaitSignal {
    epoch: Mutex<u64>,
    cv: Condvar,
}

impl WaitSignal {
    fn new() -> Self {
        WaitSignal {
            epoch: Mutex::new(0),
            cv: Condvar::new(),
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

    fn wait_for_change(&self, seen_epoch: u64, timeout: Duration) -> u64 {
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

type WaiterList = Vec<(u64, Arc<WaitSignal>)>;

#[derive(Default)]
struct InitiatorWaitTracker {
    counts: HashMap<String, usize>,
    suppression_acked: HashSet<String>,
}

/// Race-free per-ask waiter registry (rulings Q16, Q18; #43 AC4 initiator suppression handoff).
///
/// Waiters subscribe BEFORE their post-subscribe DB read so a reply committed concurrently with
/// registration is never missed, and drop automatically unregisters the waiter on completion,
/// timeout, client disconnect, or daemon shutdown.
#[derive(Default)]
pub struct WaiterRegistry {
    by_ask: Mutex<HashMap<String, WaiterList>>,
    initiators: Mutex<InitiatorWaitTracker>,
    suppression_cv: Condvar,
    next_id: AtomicU64,
}

impl WaiterRegistry {
    pub fn subscribe(&self, ask_id: &str) -> WaitSubscription<'_> {
        self.subscribe_with_role(ask_id, false)
    }

    pub fn subscribe_as_initiator(&self, ask_id: &str) -> WaitSubscription<'_> {
        self.subscribe_with_role(ask_id, true)
    }

    fn subscribe_with_role(&self, ask_id: &str, is_initiator: bool) -> WaitSubscription<'_> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let signal = Arc::new(WaitSignal::new());
        {
            let mut map = self.by_ask.lock().unwrap_or_else(|e| e.into_inner());
            map.entry(ask_id.to_string())
                .or_default()
                .push((id, Arc::clone(&signal)));
        }
        if is_initiator {
            let mut init = self.initiators.lock().unwrap_or_else(|e| e.into_inner());
            *init.counts.entry(ask_id.to_string()).or_insert(0) += 1;
            init.suppression_acked.remove(ask_id);
        }
        WaitSubscription {
            registry: self,
            ask_id: ask_id.to_string(),
            id,
            signal,
            is_initiator,
        }
    }

    pub fn has_initiator_waiter(&self, ask_id: &str) -> bool {
        let init = self.initiators.lock().unwrap_or_else(|e| e.into_inner());
        init.counts.get(ask_id).copied().unwrap_or(0) > 0
    }

    /// Signal that the active original-initiator waiter has finished suppressing (or skipping
    /// suppression of) the pending success notification for `ask_id`.
    pub fn notify_suppression_done(&self, ask_id: &str) {
        let mut init = self.initiators.lock().unwrap_or_else(|e| e.into_inner());
        if init.counts.get(ask_id).copied().unwrap_or(0) > 0 {
            init.suppression_acked.insert(ask_id.to_string());
        }
        self.suppression_cv.notify_all();
    }

    /// Wait briefly for an active original-initiator waiter on `ask_id` to consume & suppress the
    /// unstarted (`pending`) success notification before the producer claims it (#43 AC4).
    pub fn wait_for_initiator_suppression(&self, ask_id: &str, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut init = self.initiators.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let waiting = init.counts.get(ask_id).copied().unwrap_or(0) > 0;
            if !waiting || init.suppression_acked.contains(ask_id) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            let (guard, _) = self
                .suppression_cv
                .wait_timeout(init, remaining)
                .unwrap_or_else(|e| e.into_inner());
            init = guard;
        }
    }

    pub fn notify_ask(&self, ask_id: &str) {
        let targets: Vec<Arc<WaitSignal>> = {
            let map = self.by_ask.lock().unwrap_or_else(|e| e.into_inner());
            map.get(ask_id)
                .map(|v| v.iter().map(|(_, s)| Arc::clone(s)).collect())
                .unwrap_or_default()
        };
        for sig in targets {
            sig.bump();
        }
    }

    pub fn notify_all(&self) {
        let targets: Vec<Arc<WaitSignal>> = {
            let map = self.by_ask.lock().unwrap_or_else(|e| e.into_inner());
            map.values()
                .flat_map(|v| v.iter().map(|(_, s)| Arc::clone(s)))
                .collect()
        };
        for sig in targets {
            sig.bump();
        }
        self.suppression_cv.notify_all();
    }

    pub fn waiter_count(&self, ask_id: &str) -> usize {
        let map = self.by_ask.lock().unwrap_or_else(|e| e.into_inner());
        map.get(ask_id).map_or(0, Vec::len)
    }

    fn unregister(&self, ask_id: &str, id: u64, is_initiator: bool) {
        {
            let mut map = self.by_ask.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(list) = map.get_mut(ask_id) {
                list.retain(|(wid, _)| *wid != id);
                if list.is_empty() {
                    map.remove(ask_id);
                }
            }
        }
        if is_initiator {
            let mut init = self.initiators.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cnt) = init.counts.get_mut(ask_id) {
                if *cnt <= 1 {
                    init.counts.remove(ask_id);
                    init.suppression_acked.remove(ask_id);
                } else {
                    *cnt -= 1;
                }
            }
            self.suppression_cv.notify_all();
        }
    }
}

/// RAII subscription to wakeups for one ask ID.
pub struct WaitSubscription<'a> {
    registry: &'a WaiterRegistry,
    ask_id: String,
    id: u64,
    signal: Arc<WaitSignal>,
    is_initiator: bool,
}

impl WaitSubscription<'_> {
    pub fn epoch(&self) -> u64 {
        self.signal.current_epoch()
    }

    pub fn wait_timeout(&self, seen_epoch: u64, timeout: Duration) -> u64 {
        self.signal.wait_for_change(seen_epoch, timeout)
    }
}

impl Drop for WaitSubscription<'_> {
    fn drop(&mut self) {
        self.registry
            .unregister(&self.ask_id, self.id, self.is_initiator);
    }
}

/// RAII waiter capacity guard enforcing `MAX_ACTIVE_WAITERS` (`RESERVED_CONTROL_SLOTS` remain free).
pub struct WaiterSlotGuard<'a> {
    state: &'a DaemonState,
}

impl Drop for WaiterSlotGuard<'_> {
    fn drop(&mut self) {
        self.state.active_waiters.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Combined RAII guard for an active ask wait.
///
/// Field declaration order ensures `slot` drops (decrementing `active_waiters`) BEFORE `sub`
/// unregisters the per-`ask_id` subscription, so once `waiter_count(ask_id)` reaches `0`,
/// `active_waiters` has already been released too.
pub struct ActiveAskWaiter<'a> {
    _slot: WaiterSlotGuard<'a>,
    sub: WaitSubscription<'a>,
}

impl ActiveAskWaiter<'_> {
    pub fn epoch(&self) -> u64 {
        self.sub.epoch()
    }

    pub fn wait_timeout(&self, seen_epoch: u64, timeout: Duration) -> u64 {
        self.sub.wait_timeout(seen_epoch, timeout)
    }
}

/// RAII guard for in-flight mutating operations during graceful shutdown drain (rulings Q7, MF-16).
/// Increments `active_mutations` with `SeqCst` BEFORE checking `is_stopping()` so shutdown cannot
/// observe `active_mutations == 0` while a mutation is entering.
pub struct MutationGuard<'a> {
    state: &'a DaemonState,
}

impl Drop for MutationGuard<'_> {
    fn drop(&mut self) {
        self.state.release_mutation_slot();
    }
}

/// Authoritative caller identity bound to a RAM-only one-time `prompt_id` (Phase 2 #30 & Phase 3 #37).
///
/// Guarantees a `prompt_id` issued to one caller (a spawning parent agent, a specific desktop MCP
/// connection/conversation, a specific bound CLI management session, or an explicit per-op CLI
/// caller) can NEVER be consumed by another caller.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PromptOwner {
    /// Original spawning parent agent instance (`patmat peek` / `patmat answer`).
    ParentInstance(String),
    /// Authenticated Desktop MCP management session & conversation (`peek_agent` / `answer_dialog`).
    ManagementDesktop {
        principal_id: String,
        connection_id: String,
        conversation_id: String,
    },
    /// Authenticated continuous kernel-bound CLI management session (`patmat manage peek|answer`).
    ManagementCliSession {
        principal_id: String,
        session_id: String,
    },
    /// Explicit per-operation locally-authenticated management CLI (`patmat manage peek|answer`).
    ManagementCli { principal_id: String },
}

impl PromptOwner {
    pub fn is_parent(&self) -> bool {
        matches!(self, PromptOwner::ParentInstance(_))
    }
}

/// Strictly RAM-only stopping-turn mutual exclusion state for Main Agents (Phase 3 #37).
///
/// Sub-agents use SQLite `managed_turns.state = 'stopping'`; Main Agents have no `managed_turns`
/// row, so this table provides the exact same mutual exclusion during `interrupt_agent`:
/// - Defers `queue.rs` dispatches while a Main Agent stop is in-flight or unconfirmed.
/// - Prevents `peek_agent` from issuing new `prompt_id`s and `answer_dialog` from sending keys
///   while a Main Agent is `stopping`.
/// - Tracks targeted `(host_seq, ask_id)` so follow-up retries confirm stop without re-sending
///   signals and explicit `--abandon` can clear a stuck unconfirmed stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MainTurnStopEntry {
    pub host_seq: Option<i64>,
    pub ask_id: Option<String>,
    pub started_at_ms: i64,
}

#[derive(Default)]
pub struct MainTurnStopTable {
    entries: Mutex<HashMap<String, MainTurnStopEntry>>,
}

impl MainTurnStopTable {
    pub fn get(&self, instance_id: &str) -> Option<MainTurnStopEntry> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(instance_id)
            .cloned()
    }

    pub fn is_stopping(&self, instance_id: &str) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(instance_id)
    }

    /// Record `instance_id` as `stopping`. Returns `true` if it was ALREADY `stopping`.
    pub fn enter_stopping(&self, instance_id: &str, entry: MainTurnStopEntry) -> bool {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let existed = map.contains_key(instance_id);
        map.entry(instance_id.to_string()).or_insert(entry);
        existed
    }

    pub fn clear(&self, instance_id: &str) -> Option<MainTurnStopEntry> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(instance_id)
    }
}

/// Strictly in-memory binding for a short-lived one-time blocking-prompt credential (`prm_<hex>`,
/// Phase 2 Issue #30 & Phase 3 Issue #37). NEVER persisted to SQLite, WAL, logs, or backups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptBinding {
    pub prompt_id: String,
    pub owner: PromptOwner,
    pub target_instance_id: String,
    pub turn: Option<i64>,
    pub turn_state: Option<ManagedTurnState>,
    pub ask_id: Option<String>,
    pub prompt_generation: u64,
    pub prompt_kind: ScreenPromptKind,
    pub allowed_actions: Vec<String>,
    pub text_constraint: Option<patmat_core::answer::PromptTextConstraint>,
    /// SHA-256 hex digest of the exact unredacted bottom-modal screen window (RAM-only).
    pub screen_fingerprint: String,
    /// Host monotonic state counter (`state_change_seq` on `herdr`, `turn` on `hc`) when issued.
    pub host_seq: Option<i64>,
    /// Bounded `read_screen` line window that observed this prompt (reused by `answer` /
    /// `answer_dialog` so tall terminals peeked with `--lines N` never truncate the modal on
    /// pre-send/readback).
    pub read_lines: usize,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Input parameters for issuing a short-lived one-time `prompt_id` in [`PromptRegistry`].
#[derive(Clone, Debug)]
pub struct IssuePromptRequest {
    pub owner: PromptOwner,
    pub target_instance_id: String,
    pub turn: Option<i64>,
    pub turn_state: Option<ManagedTurnState>,
    pub ask_id: Option<String>,
    pub prompt_kind: ScreenPromptKind,
    pub allowed_actions: Vec<String>,
    pub text_constraint: Option<patmat_core::answer::PromptTextConstraint>,
    pub screen_fingerprint: String,
    pub host_seq: Option<i64>,
    pub read_lines: usize,
    /// Force incrementing `prompt_generation` even when the dialog text is identical (e.g.
    /// `still_blocked` after answering a consecutive identical dialog).
    pub force_new_generation: bool,
}

/// Live state snapshot verified atomically before consuming a one-time `prompt_id`.
#[derive(Clone, Copy, Debug)]
pub struct ConsumePromptCheck<'a> {
    pub prompt_id: &'a str,
    pub owner: &'a PromptOwner,
    pub target_instance_id: &'a str,
    pub canonical_choice: &'a str,
    pub is_restricted_text: bool,
    pub text_len: usize,
    pub live_turn: Option<i64>,
    pub live_turn_state: Option<ManagedTurnState>,
    pub live_ask_id: Option<&'a str>,
    pub live_prompt_kind: Option<ScreenPromptKind>,
    pub live_requires_human: bool,
    pub live_screen_fingerprint: Option<&'a str>,
    pub live_host_seq: Option<i64>,
    pub now_ms: i64,
    pub host: HostKind,
    pub target_label: &'a str,
    pub human_handoff_summary: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PromptEntryState {
    Active,
    Consumed,
    Superseded,
}

#[derive(Clone, Debug)]
struct PromptEntry {
    binding: PromptBinding,
    state: PromptEntryState,
}

type PromptObservationKey = (
    Option<i64>,
    Option<ManagedTurnState>,
    Option<String>,
    ScreenPromptKind,
    String,
    Option<i64>,
);

#[derive(Default)]
struct ChildPromptState {
    generation: u64,
    last_observation: Option<PromptObservationKey>,
}

#[derive(Default)]
struct PromptRegistryInner {
    by_id: HashMap<String, PromptEntry>,
    by_child: HashMap<String, ChildPromptState>,
}

impl PromptRegistryInner {
    fn invalidate_child_active(&mut self, target_instance_id: &str) {
        let state = self
            .by_child
            .entry(target_instance_id.to_string())
            .or_default();
        state.generation = state.generation.saturating_add(1);
        state.last_observation = None;
        for entry in self.by_id.values_mut() {
            if entry.binding.target_instance_id == target_instance_id
                && entry.state == PromptEntryState::Active
            {
                entry.state = PromptEntryState::Superseded;
            }
        }
    }

    fn prune(&mut self, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(PROMPT_TOMBSTONE_RETENTION_MS);
        self.by_id.retain(|_, entry| match entry.state {
            PromptEntryState::Active => entry.binding.expires_at >= cutoff,
            PromptEntryState::Consumed | PromptEntryState::Superseded => {
                entry.binding.expires_at >= cutoff
            }
        });
        while self.by_id.len() > MAX_IN_MEMORY_PROMPTS {
            let oldest_key = self
                .by_id
                .iter()
                .min_by_key(|(_, e)| {
                    let priority = match e.state {
                        PromptEntryState::Active => 1u8,
                        PromptEntryState::Consumed | PromptEntryState::Superseded => 0u8,
                    };
                    (priority, e.binding.issued_at)
                })
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                self.by_id.remove(&k);
            } else {
                break;
            }
        }
    }
}

/// Strictly RAM-only registry for short-lived one-time `prompt_id` credentials (Phase 2 #30).
///
/// Guarantees:
/// - Zero SQLite/WAL/log persistence.
/// - Atomic one-time consumption under mutex (replays and racing double-answers always rejected).
/// - Per-child `prompt_generation` isolation (two blocked children never interfere).
/// - Automatic invalidation on expiry, turn change, prompt disappearance, or content/cursor drift.
#[derive(Default)]
pub struct PromptRegistry {
    inner: Mutex<PromptRegistryInner>,
}

impl PromptRegistry {
    /// Issue a fresh short-lived one-time `prompt_id` bound to the observed parent-answerable
    /// dialog. Never call for `requires_human` dialogs!
    pub fn issue(
        &self,
        req: IssuePromptRequest,
        now_ms: i64,
        ttl_ms: i64,
        random_bytes: [u8; 16],
    ) -> PromptBinding {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.prune(now_ms);

        let obs_key: PromptObservationKey = (
            req.turn,
            req.turn_state,
            req.ask_id.clone(),
            req.prompt_kind,
            req.screen_fingerprint.clone(),
            req.host_seq,
        );
        let target_id = req.target_instance_id.clone();
        let generation = {
            let st = inner.by_child.entry(target_id.clone()).or_default();
            if req.force_new_generation
                || st.generation == 0
                || st.last_observation.as_ref() != Some(&obs_key)
            {
                st.generation = st.generation.saturating_add(1);
                st.last_observation = Some(obs_key);
                st.generation
            } else {
                st.generation
            }
        };

        for entry in inner.by_id.values_mut() {
            if entry.binding.target_instance_id == target_id
                && entry.state == PromptEntryState::Active
                && entry.binding.prompt_generation < generation
            {
                entry.state = PromptEntryState::Superseded;
            }
        }

        let prompt_id = format_id(IdKind::Prompt, random_bytes);
        let expires_at = now_ms.saturating_add(ttl_ms.max(1));
        let binding = PromptBinding {
            prompt_id: prompt_id.clone(),
            owner: req.owner,
            target_instance_id: req.target_instance_id,
            turn: req.turn,
            turn_state: req.turn_state,
            ask_id: req.ask_id,
            prompt_generation: generation,
            prompt_kind: req.prompt_kind,
            allowed_actions: req.allowed_actions,
            text_constraint: req.text_constraint,
            screen_fingerprint: req.screen_fingerprint,
            host_seq: req.host_seq,
            read_lines: req.read_lines.clamp(32, PEEK_MAX_LINES + 1),
            issued_at: now_ms,
            expires_at,
        };
        inner.by_id.insert(
            prompt_id,
            PromptEntry {
                binding: binding.clone(),
                state: PromptEntryState::Active,
            },
        );
        binding
    }

    /// Return the bounded `read_lines` window recorded when `prompt_id` was issued, strictly gated
    /// on matching `(owner, target_instance_id)` so non-owners learn nothing.
    pub fn read_lines_hint(
        &self,
        prompt_id: &str,
        owner: &PromptOwner,
        target_instance_id: &str,
    ) -> Option<usize> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = inner.by_id.get(prompt_id)?;
        if &entry.binding.owner == owner && entry.binding.target_instance_id == target_instance_id {
            Some(entry.binding.read_lines)
        } else {
            None
        }
    }

    /// Record that `target_instance_id` is no longer at an answerable blocking dialog
    /// (unblocked or switched to a human-only prompt), invalidating all prior active `prompt_id`s
    /// for that target and bumping its `prompt_generation`.
    pub fn observe_unblocked(&self, target_instance_id: &str, now_ms: i64) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let has_active = inner.by_id.values().any(|e| {
            e.binding.target_instance_id == target_instance_id
                && e.state == PromptEntryState::Active
        });
        let had_obs = inner
            .by_child
            .get(target_instance_id)
            .is_some_and(|s| s.last_observation.is_some());
        if has_active || had_obs {
            inner.invalidate_child_active(target_instance_id);
        }
        inner.prune(now_ms);
    }

    /// Atomically validate EVERY binding invariant and consume the one-time `prompt_id`.
    ///
    /// Ownership/target mismatches and invalid choices never consume a valid prompt; expiry,
    /// generation mismatch, turn change, disappearance, or prompt drift invalidate stale prompts
    /// and fail closed before any host keys are sent.
    pub fn validate_and_consume(
        &self,
        check: ConsumePromptCheck<'_>,
    ) -> Result<PromptBinding, PatmatError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let host_str = check.host.as_str();

        let (binding, entry_state) = match inner.by_id.get(check.prompt_id) {
            Some(entry) => (entry.binding.clone(), entry.state),
            None => {
                return Err(PatmatError::new(
                    ErrorCode::UnknownId,
                    "unknown or expired prompt_id; run `patmat peek` to inspect the current blocking prompt.",
                )
                .with_stage("answer")
                .with_host(host_str)
                .with_target(check.target_label)
                .with_retry_safe(false));
            }
        };

        // 1. Ownership & target-instance checks FIRST (never consume another caller's or target's prompt).
        if &binding.owner != check.owner {
            let (code, msg) = if check.owner.is_parent() {
                (
                    ErrorCode::NotParent,
                    "prompt_id does not belong to this parent agent; only the spawning parent can answer.",
                )
            } else {
                (
                    ErrorCode::NotAuthorized,
                    "prompt_id does not belong to this management caller; run `peek_agent` / `patmat manage peek` to obtain your own one-time prompt_id.",
                )
            };
            return Err(PatmatError::new(code, msg)
                .with_stage("auth")
                .with_host(host_str)
                .with_target(check.target_label)
                .with_retry_safe(false));
        }
        if binding.target_instance_id != check.target_instance_id {
            return Err(PatmatError::new(
                ErrorCode::TargetMismatch,
                "prompt_id belongs to a different agent instance; pass the matching target and prompt_id.",
            )
            .with_stage("auth")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_retry_safe(false));
        }

        // 2. One-time replay / supersession check.
        match entry_state {
            PromptEntryState::Consumed => {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    "prompt_id has already been consumed (one-time credential); run `patmat peek` before answering a new prompt.",
                )
                .with_stage("answer")
                .with_host(host_str)
                .with_target(check.target_label)
                .with_retry_safe(false));
            }
            PromptEntryState::Superseded => {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    "prompt_id is no longer current (prompt cleared, changed, or superseded); run `patmat peek` to inspect the current prompt.",
                )
                .with_stage("answer")
                .with_host(host_str)
                .with_target(check.target_label)
                .with_retry_safe(false));
            }
            PromptEntryState::Active => {}
        }

        // 3. Expiration check.
        if check.now_ms > binding.expires_at {
            if let Some(e) = inner.by_id.get_mut(check.prompt_id) {
                e.state = PromptEntryState::Superseded;
            }
            return Err(PatmatError::new(
                ErrorCode::RequestExpired,
                "prompt_id has expired; run `patmat peek` to obtain a fresh prompt_id.",
            )
            .with_stage("answer")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_retry_safe(false));
        }

        // 4. Generation match check.
        let current_gen = inner
            .by_child
            .get(check.target_instance_id)
            .map_or(0, |s| s.generation);
        if binding.prompt_generation != current_gen {
            if let Some(e) = inner.by_id.get_mut(check.prompt_id) {
                e.state = PromptEntryState::Superseded;
            }
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                "prompt_id generation is stale; run `patmat peek` or `peek_agent` to inspect the current prompt.",
            )
            .with_stage("answer")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_retry_safe(false));
        }

        // 5. Turn / turn_state / ask binding check (rejects Stopping/Closed or any turn transition).
        if matches!(
            check.live_turn_state,
            Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
        ) || binding.turn != check.live_turn
            || binding.turn_state != check.live_turn_state
            || binding.ask_id.as_deref() != check.live_ask_id
        {
            inner.invalidate_child_active(check.target_instance_id);
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                "target turn changed or is no longer open since prompt_id was issued; no keys were sent — inspect again before answering.",
            )
            .with_stage("answer")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_retry_safe(false));
        }

        // 6. Live blocking prompt presence, human-only escalation, and content/cursor/seq drift check.
        if check.live_requires_human {
            inner.invalidate_child_active(check.target_instance_id);
            return Err(PatmatError::new(
                ErrorCode::Blocked,
                "current blocking prompt requires direct human handling; no keys were sent.",
            )
            .with_stage("answer")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_next_step(check.human_handoff_summary)
            .with_retry_safe(false));
        }
        let (Some(live_kind), Some(live_fp)) =
            (check.live_prompt_kind, check.live_screen_fingerprint)
        else {
            inner.invalidate_child_active(check.target_instance_id);
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                "blocking prompt has disappeared since prompt_id was issued; no keys were sent.",
            )
            .with_stage("answer")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_retry_safe(false));
        };
        if binding.prompt_kind != live_kind
            || binding.screen_fingerprint != live_fp
            || binding.host_seq != check.live_host_seq
        {
            inner.invalidate_child_active(check.target_instance_id);
            return Err(PatmatError::new(
                ErrorCode::OperationConflict,
                "blocking prompt changed since prompt_id was issued; no keys were sent — inspect the new prompt before answering.",
            )
            .with_stage("answer")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_retry_safe(false));
        }

        // 7. Allowed actions / restricted-text check (never echoes raw input; does not consume unchanged prompt).
        if check.is_restricted_text {
            let Some(ref tc) = binding.text_constraint else {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "this prompt does not permit text input; pass a structured choice from allowed_actions: [{}]",
                        binding.allowed_actions.join(", ")
                    ),
                )
                .with_stage("input")
                .with_host(host_str)
                .with_target(check.target_label)
                .with_retry_safe(false));
            };
            if check.text_len == 0 || check.text_len > tc.max_bytes {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "prompt_text exceeds the prompt's allowed byte limit (max_bytes={}).",
                        tc.max_bytes
                    ),
                )
                .with_stage("input")
                .with_host(host_str)
                .with_target(check.target_label)
                .with_retry_safe(false));
            }
        } else if !binding
            .allowed_actions
            .iter()
            .any(|a| a == check.canonical_choice)
        {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "choice is not allowed for this prompt; allowed_actions: [{}]",
                    binding.allowed_actions.join(", ")
                ),
            )
            .with_stage("input")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_retry_safe(false));
        }

        // 8. Atomic one-time consumption + generation advance + supersede sibling prompts for target.
        if let Some(e) = inner.by_id.get_mut(check.prompt_id) {
            e.state = PromptEntryState::Consumed;
        }
        inner.invalidate_child_active(check.target_instance_id);
        inner.prune(check.now_ms);
        Ok(binding)
    }
}

/// Effective short-lived TTL for daemon-issued `prompt_id`s.
/// In `test-support` + `test_mode`, honors `state_dir/test_prompt_config.json` `{"prompt_ttl_ms": N}`
/// for deterministic expiry integration tests; release builds always use [`DEFAULT_PROMPT_TTL_MS`].
pub fn effective_prompt_ttl_ms(#[allow(unused_variables)] paths: &RuntimePaths) -> i64 {
    #[cfg(feature = "test-support")]
    if paths.test_mode {
        let cfg_path = paths.state_dir.join("test_prompt_config.json");
        if let Ok(raw) = std::fs::read_to_string(&cfg_path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(ms) = v.get("prompt_ttl_ms").and_then(|x| x.as_i64()) {
                    return ms.max(20);
                }
            }
        }
    }
    DEFAULT_PROMPT_TTL_MS
}

/// Strictly RAM-only binding for a short-lived one-time `close_agent` impact snapshot token
/// (`cls_<32 hex>`, Phase 3 Issue #38; ADR 0005 Q21). NEVER persisted to SQLite, WAL, logs, or
/// backups, and carries ZERO screen or draft text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseSnapshotBinding {
    pub snapshot_id: String,
    pub owner: PromptOwner,
    pub target_instance_id: String,
    pub target_incarnation_kind: String,
    pub target_incarnation_value: String,
    pub impact_digest: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Live target state verified atomically before consuming a one-time `confirm_snapshot_id`.
#[derive(Clone, Copy, Debug)]
pub struct CloseSnapshotConsumeCheck<'a> {
    pub snapshot_id: &'a str,
    pub owner: &'a PromptOwner,
    pub live_target_instance_id: &'a str,
    pub live_incarnation_kind: &'a str,
    pub live_incarnation_value: &'a str,
    pub live_impact_digest: &'a str,
    pub now_ms: i64,
    pub host: HostKind,
    pub target_label: &'a str,
}

/// Outcome of validating a caller-supplied `confirm_snapshot_id` against live target state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseSnapshotConsumeOutcome {
    /// Exact match on caller, target instance, incarnation, TTL, and impact digest; atomically consumed.
    Consumed(Box<CloseSnapshotBinding>),
    /// Caller, target instance, incarnation, and TTL matched, but the live impact scope changed;
    /// the old snapshot is superseded so the handler can issue a fresh impact preview.
    ImpactChanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseSnapshotState {
    Active,
    Consumed,
    Superseded,
}

#[derive(Clone, Debug)]
struct CloseSnapshotEntry {
    binding: CloseSnapshotBinding,
    state: CloseSnapshotState,
}

#[derive(Default)]
struct CloseSnapshotRegistryInner {
    by_id: HashMap<String, CloseSnapshotEntry>,
}

impl CloseSnapshotRegistryInner {
    fn prune(&mut self, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(PROMPT_TOMBSTONE_RETENTION_MS);
        self.by_id
            .retain(|_, entry| entry.binding.expires_at >= cutoff);
        while self.by_id.len() > MAX_IN_MEMORY_CLOSE_SNAPSHOTS {
            let oldest_key = self
                .by_id
                .iter()
                .min_by_key(|(_, e)| {
                    let prio = match e.state {
                        CloseSnapshotState::Active => 1u8,
                        CloseSnapshotState::Consumed | CloseSnapshotState::Superseded => 0u8,
                    };
                    (prio, e.binding.issued_at)
                })
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                self.by_id.remove(&k);
            } else {
                break;
            }
        }
    }
}

/// Strictly RAM-only registry for short-lived one-time `close_agent` impact confirmation snapshots
/// (`cls_<32 hex>`, Phase 3 Issue #38).
#[derive(Default)]
pub struct CloseSnapshotRegistry {
    inner: Mutex<CloseSnapshotRegistryInner>,
}

impl CloseSnapshotRegistry {
    /// Issue a fresh `cls_<32 hex>` snapshot token bound to `(owner, target_instance_id,
    /// target_incarnation, impact_digest)`, superseding any stale active snapshots for the same
    /// `(owner, target_instance_id)`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        owner: PromptOwner,
        target_instance_id: String,
        target_incarnation_kind: String,
        target_incarnation_value: String,
        impact_digest: String,
        now_ms: i64,
        ttl_ms: i64,
        random_bytes: [u8; 16],
    ) -> CloseSnapshotBinding {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.prune(now_ms);
        for entry in inner.by_id.values_mut() {
            if entry.state == CloseSnapshotState::Active
                && entry.binding.owner == owner
                && entry.binding.target_instance_id == target_instance_id
            {
                entry.state = CloseSnapshotState::Superseded;
            }
        }
        let snapshot_id = format_id(IdKind::CloseSnapshot, random_bytes);
        let binding = CloseSnapshotBinding {
            snapshot_id: snapshot_id.clone(),
            owner,
            target_instance_id,
            target_incarnation_kind,
            target_incarnation_value,
            impact_digest,
            issued_at: now_ms,
            expires_at: now_ms.saturating_add(ttl_ms.max(1)),
        };
        inner.by_id.insert(
            snapshot_id,
            CloseSnapshotEntry {
                binding: binding.clone(),
                state: CloseSnapshotState::Active,
            },
        );
        binding
    }

    /// Invalidate all active snapshots targeting `target_instance_id` (called when target closes or ends).
    pub fn invalidate_target(&self, target_instance_id: &str, now_ms: i64) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for entry in inner.by_id.values_mut() {
            if entry.state == CloseSnapshotState::Active
                && entry.binding.target_instance_id == target_instance_id
            {
                entry.state = CloseSnapshotState::Superseded;
            }
        }
        inner.prune(now_ms);
    }

    /// Atomically validate ownership, target instance, incarnation, TTL, one-time state, and
    /// live `impact_digest`. NEVER consumes another caller's snapshot and NEVER permits closing a
    /// replacement instance or a drifted impact scope.
    pub fn validate_and_consume(
        &self,
        check: CloseSnapshotConsumeCheck<'_>,
    ) -> Result<CloseSnapshotConsumeOutcome, PatmatError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let host_str = check.host.as_str();

        let (binding, entry_state) = match inner.by_id.get(check.snapshot_id) {
            Some(entry) => (entry.binding.clone(), entry.state),
            None => {
                return Err(PatmatError::new(
                    ErrorCode::UnknownId,
                    "unknown or expired confirm_snapshot_id; run close_agent without confirm_snapshot_id to inspect the current impact scope.",
                )
                .with_stage("confirmation")
                .with_host(host_str)
                .with_target(check.target_label)
                .with_retry_safe(false));
            }
        };

        // 1. Caller ownership check FIRST (never consume another caller's snapshot).
        if &binding.owner != check.owner {
            return Err(PatmatError::new(
                ErrorCode::NotAuthorized,
                "confirm_snapshot_id does not belong to this management caller; inspect the target impact scope from your own session first.",
            )
            .with_stage("auth")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_retry_safe(false));
        }

        // 2. Target instance & incarnation binding check (rejects replacement/next instances!).
        if binding.target_instance_id != check.live_target_instance_id
            || binding.target_incarnation_kind != check.live_incarnation_kind
            || binding.target_incarnation_value != check.live_incarnation_value
        {
            if let Some(e) = inner.by_id.get_mut(check.snapshot_id) {
                if e.state == CloseSnapshotState::Active {
                    e.state = CloseSnapshotState::Superseded;
                }
            }
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                "confirm_snapshot_id belongs to a different or replaced agent instance; refusing to close the replacement instance.",
            )
            .with_stage("identity")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_retry_safe(false));
        }

        // 3. One-time replay / supersession check.
        match entry_state {
            CloseSnapshotState::Consumed => {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    "confirm_snapshot_id has already been consumed; re-inspect the target before closing.",
                )
                .with_stage("confirmation")
                .with_host(host_str)
                .with_target(check.target_label)
                .with_retry_safe(false));
            }
            CloseSnapshotState::Superseded => {
                return Err(PatmatError::new(
                    ErrorCode::OperationConflict,
                    "confirm_snapshot_id is no longer current (superseded by a newer impact snapshot or state change); re-inspect before force closing.",
                )
                .with_stage("confirmation")
                .with_host(host_str)
                .with_target(check.target_label)
                .with_retry_safe(false));
            }
            CloseSnapshotState::Active => {}
        }

        // 4. Expiry check.
        if check.now_ms > binding.expires_at {
            if let Some(e) = inner.by_id.get_mut(check.snapshot_id) {
                e.state = CloseSnapshotState::Superseded;
            }
            return Err(PatmatError::new(
                ErrorCode::RequestExpired,
                "confirm_snapshot_id has expired; inspect the target impact scope again before force closing.",
            )
            .with_stage("confirmation")
            .with_host(host_str)
            .with_target(check.target_label)
            .with_retry_safe(false));
        }

        // 5. Impact scope drift check: any change invalidates the old snapshot and requires re-verification!
        if binding.impact_digest != check.live_impact_digest {
            if let Some(e) = inner.by_id.get_mut(check.snapshot_id) {
                e.state = CloseSnapshotState::Superseded;
            }
            inner.prune(check.now_ms);
            return Ok(CloseSnapshotConsumeOutcome::ImpactChanged);
        }

        // 6. Atomic one-time consumption.
        if let Some(e) = inner.by_id.get_mut(check.snapshot_id) {
            e.state = CloseSnapshotState::Consumed;
        }
        for entry in inner.by_id.values_mut() {
            if entry.state == CloseSnapshotState::Active
                && entry.binding.target_instance_id == check.live_target_instance_id
            {
                entry.state = CloseSnapshotState::Superseded;
            }
        }
        inner.prune(check.now_ms);
        Ok(CloseSnapshotConsumeOutcome::Consumed(Box::new(binding)))
    }
}

/// Effective short-lived TTL for daemon-issued `confirm_snapshot_id`s.
/// In `test-support` + `test_mode`, honors `state_dir/test_close_config.json`
/// `{"snapshot_ttl_ms": N}`; release builds always use [`DEFAULT_CLOSE_SNAPSHOT_TTL_MS`].
pub fn effective_close_snapshot_ttl_ms(#[allow(unused_variables)] paths: &RuntimePaths) -> i64 {
    #[cfg(feature = "test-support")]
    if paths.test_mode {
        let cfg_path = paths.state_dir.join("test_close_config.json");
        if let Ok(raw) = std::fs::read_to_string(&cfg_path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(ms) = v.get("snapshot_ttl_ms").and_then(|x| x.as_i64()) {
                    return ms.max(20);
                }
            }
        }
    }
    DEFAULT_CLOSE_SNAPSHOT_TTL_MS
}

/// Runtime state of `queue-resume-gate.json` in [`DaemonState`].
/// Distinguishes absent gate (`None`), a loaded valid record (`Loaded`), and a read/parse/
/// permission/size failure (`LoadFailed`, which ALWAYS fails closed to forbid dispatch).
#[derive(Clone, Debug)]
pub enum QueueResumeGateState {
    None,
    Loaded(QueueResumeGateRecord),
    LoadFailed { reason: String },
}

/// Shared wake & stop signal for the background discovery observer (S-H2 / P-A2.2).
///
/// Tracks a monotonic generation counter and dedicated stop flag behind a `Condvar` so
/// `DaemonState::request_stop()`, host event watchers, and `handle_card` commits wake the
/// discovery loop immediately without waiting for the periodic compensation interval.
#[derive(Default)]
pub struct DiscoveryWake {
    state: Mutex<DiscoveryWakeState>,
    cv: Condvar,
}

#[derive(Default)]
struct DiscoveryWakeState {
    generation: u64,
    stopped: bool,
}

impl DiscoveryWake {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn notify(&self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.generation = g.generation.wrapping_add(1);
        self.cv.notify_all();
    }

    pub fn request_stop(&self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.stopped = true;
        g.generation = g.generation.wrapping_add(1);
        self.cv.notify_all();
    }

    pub fn is_stopped(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).stopped
    }

    pub fn generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation
    }

    /// Wait until `generation != seen_generation`, `stopped == true`, or `timeout` elapses.
    /// Returns `(current_generation, stopped)`.
    pub fn wait_timeout(&self, seen_generation: u64, timeout: Duration) -> (u64, bool) {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.stopped || g.generation != seen_generation {
            return (g.generation, g.stopped);
        }
        let (g, _) = self
            .cv
            .wait_timeout(g, timeout)
            .unwrap_or_else(|e| e.into_inner());
        (g.generation, g.stopped)
    }
}

/// Daemon runtime state shared across IPC worker threads.
pub struct DaemonState {
    pub daemon_id: String,
    pub pid: u32,
    pub started_at_ms: i64,
    /// Strictly monotonic single-dispatcher generation incremented on each startup under `daemon.lock`.
    pub generation: u64,
    /// How this daemon instance was started (login auto-start, on-demand, explicit, restart, foreground).
    pub start_mode: DaemonStartMode,
    /// Opaque OS login/boot session identifier captured at startup.
    pub login_session_id: Option<String>,
    /// Immutable SQLite schema version cached at startup so `daemon_status` is lock-free.
    pub schema_version: i64,
    pub paths: RuntimePaths,
    /// Serialized database writer (rulings Q1). Never held across external host commands!
    store: Mutex<Store>,
    /// Shared host subprocess concurrency limiter (Q1: max 16 simultaneous host subprocesses).
    #[allow(dead_code)]
    // Consumed by DshManager once fix-dsh-cli wires shared subprocess limiter.
    pub subprocess_limiter: Arc<SubprocessLimiter>,
    /// Resolved host executable paths owned by the daemon (rulings Q4).
    pub exec_env: HostExecEnv,
    pub herdr: HerdrAdapter,
    pub hc: HcAdapter,
    pub instance_locks: InstanceLockTable,
    pub waiters: WaiterRegistry,
    /// Strictly RAM-only registry for short-lived one-time blocking-prompt `prompt_id`s (#30, #37).
    pub prompts: PromptRegistry,
    /// Strictly RAM-only registry for short-lived one-time `close_agent` impact snapshots (#38).
    pub close_snapshots: CloseSnapshotRegistry,
    /// Strictly RAM-only stopping-turn mutual exclusion guard for Main Agents (#37).
    pub main_turn_stops: MainTurnStopTable,
    pub management: ManagementRuntime,
    pub dsh: DshManager,
    /// Per-target durable delivery queue scheduler (#39).
    pub queue: DeliveryQueueScheduler,
    pub next_ipc_conn_id: AtomicU64,
    pub active_connections: AtomicUsize,
    pub active_waiters: AtomicUsize,
    pub active_mutations: AtomicUsize,
    pub stopping: AtomicBool,
    pub discovery_wake: Arc<DiscoveryWake>,
    stop_signal_mu: Mutex<bool>,
    stop_signal_cv: Condvar,
    mutation_drain_mu: Mutex<()>,
    mutation_drain_cv: Condvar,
    stop_reason: Mutex<Option<DaemonStopReason>>,
    last_error: Mutex<Option<LastDaemonError>>,
    /// Serializes uninstall-preparation, queue-claim cutoff checks, and post-reinstall
    /// queue-resume transitions (#46 AC3/AC4; FIX-05.3).
    /// Lock ordering: `instance_locks -> queue_gate_lock -> queue_resume_gate -> store`.
    pub queue_gate_lock: Mutex<()>,
    queue_resume_gate: Mutex<QueueResumeGateState>,
    reattach_decisions: Mutex<Vec<ReattachDecision>>,
    relay_enabled: AtomicBool,
    relay_allowed_hosts: Mutex<Vec<String>>,
    loopback_listen_addr: Mutex<Option<String>>,
}

impl DaemonState {
    pub fn new(
        daemon_id: String,
        started_at_ms: i64,
        paths: RuntimePaths,
        store: Store,
        exec_env: HostExecEnv,
    ) -> Self {
        let limiter = Arc::new(SubprocessLimiter::new(MAX_HOST_SUBPROCESSES));
        let test_mode = paths.test_mode;
        let schema_version = store.schema_version();
        DaemonState {
            daemon_id,
            pid: std::process::id(),
            started_at_ms,
            generation: 1,
            start_mode: DaemonStartMode::ForegroundDebug,
            login_session_id: None,
            schema_version,
            paths,
            store: Mutex::new(store),
            subprocess_limiter: Arc::clone(&limiter),
            herdr: HerdrAdapter::new(exec_env.clone(), Arc::clone(&limiter), test_mode),
            hc: HcAdapter::new(exec_env.clone(), Arc::clone(&limiter), test_mode),
            exec_env,
            instance_locks: InstanceLockTable::default(),
            waiters: WaiterRegistry::default(),
            prompts: PromptRegistry::default(),
            close_snapshots: CloseSnapshotRegistry::default(),
            main_turn_stops: MainTurnStopTable::default(),
            management: ManagementRuntime::default(),
            dsh: DshManager::with_limiter(limiter),
            queue: DeliveryQueueScheduler::default(),
            next_ipc_conn_id: AtomicU64::new(1),
            active_connections: AtomicUsize::new(0),
            active_waiters: AtomicUsize::new(0),
            active_mutations: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
            discovery_wake: Arc::new(DiscoveryWake::new()),
            stop_signal_mu: Mutex::new(false),
            stop_signal_cv: Condvar::new(),
            mutation_drain_mu: Mutex::new(()),
            mutation_drain_cv: Condvar::new(),
            stop_reason: Mutex::new(None),
            last_error: Mutex::new(None),
            queue_gate_lock: Mutex::new(()),
            queue_resume_gate: Mutex::new(QueueResumeGateState::None),
            reattach_decisions: Mutex::new(Vec::new()),
            relay_enabled: AtomicBool::new(false),
            relay_allowed_hosts: Mutex::new(Vec::new()),
            loopback_listen_addr: Mutex::new(None),
        }
    }

    pub fn with_lifecycle_context(
        mut self,
        generation: u64,
        start_mode: DaemonStartMode,
        login_session_id: Option<String>,
        last_error: Option<LastDaemonError>,
        queue_resume_gate: QueueResumeGateState,
        reattach_decisions: Vec<ReattachDecision>,
    ) -> Self {
        self.generation = generation.max(1);
        self.start_mode = start_mode;
        self.login_session_id = login_session_id;
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = last_error;
        *self
            .queue_resume_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = queue_resume_gate;
        *self
            .reattach_decisions
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = reattach_decisions;
        self
    }

    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn adapter(&self, host: HostKind) -> &dyn HostAdapter {
        match host {
            HostKind::Herdr => &self.herdr,
            HostKind::Hc => &self.hc,
        }
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    pub fn wake_discovery(&self) {
        self.discovery_wake.notify();
    }

    pub fn request_stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        {
            let mut stopped = self
                .stop_signal_mu
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *stopped = true;
            self.stop_signal_cv.notify_all();
        }
        self.discovery_wake.request_stop();
        self.waiters.notify_all();
        self.queue.notify_shutdown();
    }

    /// Sleep up to `timeout`, waking immediately when daemon shutdown is requested (FIX-15).
    /// Returns `true` iff daemon shutdown has been requested.
    ///
    /// Callers MUST NOT hold a [`MutationGuard`] across this wait.
    pub fn wait_stop_timeout(&self, timeout: Duration) -> bool {
        if self.is_stopping() {
            return true;
        }
        let guard = self
            .stop_signal_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *guard || self.is_stopping() {
            return true;
        }
        let (guard, _) = self
            .stop_signal_cv
            .wait_timeout(guard, timeout)
            .unwrap_or_else(|e| e.into_inner());
        *guard || self.is_stopping()
    }

    pub fn request_stop_with_reason(&self, reason: DaemonStopReason) {
        {
            let mut g = self.stop_reason.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_none()
                || matches!(
                    reason,
                    DaemonStopReason::ManualStop | DaemonStopReason::RestartHandoff
                )
            {
                *g = Some(reason);
            }
        }
        self.request_stop();
    }

    pub fn stop_reason(&self) -> Option<DaemonStopReason> {
        *self.stop_reason.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn record_last_error(&self, err: LastDaemonError) {
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(err);
    }

    pub fn last_error(&self) -> Option<LastDaemonError> {
        self.last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_queue_paused_pending_confirm(&self) -> bool {
        match &*self
            .queue_resume_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            QueueResumeGateState::None => false,
            QueueResumeGateState::Loaded(g) => g.has_pending_old_work_to_confirm(),
            QueueResumeGateState::LoadFailed { .. } => true,
        }
    }

    pub fn queue_resume_gate(&self) -> Option<QueueResumeGateRecord> {
        match &*self
            .queue_resume_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            QueueResumeGateState::Loaded(g) => Some(g.clone()),
            QueueResumeGateState::None | QueueResumeGateState::LoadFailed { .. } => None,
        }
    }

    pub fn queue_resume_gate_state(&self) -> QueueResumeGateState {
        self.queue_resume_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns `None` when no pause gate is active, `Some(None)` when paused fail-closed for all
    /// queued items (legacy `cutoff=None`, invalid negative cutoff, OR corrupt/unreadable gate
    /// file), `Some(Some(0))` when armed on a confirmed-empty queue (allowing all new `seq > 0`),
    /// or `Some(Some(max_seq))` (`max_seq > 0`) when paused for all items with `seq <= max_seq`.
    pub fn queue_resume_gate_cutoff(&self) -> Option<Option<i64>> {
        match &*self
            .queue_resume_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            QueueResumeGateState::None => None,
            QueueResumeGateState::Loaded(g) => g.paused_queue_cutoff(),
            QueueResumeGateState::LoadFailed { .. } => Some(None),
        }
    }

    pub fn set_queue_resume_gate(&self, gate: Option<QueueResumeGateRecord>) {
        *self
            .queue_resume_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = match gate {
            Some(g) => QueueResumeGateState::Loaded(g),
            None => QueueResumeGateState::None,
        };
    }

    pub fn reattach_decisions(&self) -> Vec<ReattachDecision> {
        self.reattach_decisions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_reattach_decisions(&self, decisions: Vec<ReattachDecision>) {
        *self
            .reattach_decisions
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = decisions;
    }

    pub fn upsert_reattach_decision(&self, decision: ReattachDecision) {
        let mut guard = self
            .reattach_decisions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let target_hid = match &decision {
            ReattachDecision::Reattached { handle_id, .. }
            | ReattachDecision::ContinuityGap { handle_id, .. } => handle_id.as_str(),
        };
        if let Some(slot) = guard.iter_mut().find(|existing| match existing {
            ReattachDecision::Reattached { handle_id, .. }
            | ReattachDecision::ContinuityGap { handle_id, .. } => handle_id == target_hid,
        }) {
            *slot = decision;
        } else {
            guard.push(decision);
        }
    }

    pub fn preserved_exec_handle_count(&self) -> usize {
        ExecutionReattachRegistry::count_surviving_readonly(&self.paths)
    }

    pub fn set_relay_status(&self, enabled: bool, allowed_hosts: Vec<String>) {
        self.relay_enabled.store(enabled, Ordering::SeqCst);
        *self
            .relay_allowed_hosts
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = allowed_hosts;
    }

    pub fn relay_status(&self) -> (bool, Vec<String>) {
        (
            self.relay_enabled.load(Ordering::SeqCst),
            self.relay_allowed_hosts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        )
    }

    pub fn set_loopback_listen_addr(&self, addr: Option<String>) {
        *self
            .loopback_listen_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = addr;
    }

    pub fn loopback_listen_addr(&self) -> Option<String> {
        self.loopback_listen_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn try_acquire_waiter_slot(&self) -> Result<WaiterSlotGuard<'_>, PatmatError> {
        let mut cur = self.active_waiters.load(Ordering::SeqCst);
        loop {
            if cur >= MAX_ACTIVE_WAITERS {
                return Err(PatmatError::new(
                    ErrorCode::Busy,
                    "daemon wait capacity exhausted; retry shortly",
                )
                .with_stage("wait"));
            }
            match self.active_waiters.compare_exchange(
                cur,
                cur + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Ok(WaiterSlotGuard { state: self }),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Acquire a waiter capacity slot and register a per-`ask_id` subscription atomically in
    /// consistent acquire/release order.
    pub fn enter_ask_wait(&self, ask_id: &str) -> Result<ActiveAskWaiter<'_>, PatmatError> {
        let slot = self.try_acquire_waiter_slot()?;
        let sub = self.waiters.subscribe(ask_id);
        Ok(ActiveAskWaiter { _slot: slot, sub })
    }

    /// Acquire a waiter capacity slot as the ORIGINAL initiator so concurrent success
    /// notification delivery yields briefly for atomic suppression (#43 AC4).
    pub fn enter_ask_wait_as_initiator(
        &self,
        ask_id: &str,
    ) -> Result<ActiveAskWaiter<'_>, PatmatError> {
        let slot = self.try_acquire_waiter_slot()?;
        let sub = self.waiters.subscribe_as_initiator(ask_id);
        Ok(ActiveAskWaiter { _slot: slot, sub })
    }

    fn release_mutation_slot(&self) {
        let prev = self.active_mutations.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && self.is_stopping() {
            let _g = self
                .mutation_drain_mu
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.mutation_drain_cv.notify_all();
        }
    }

    /// Race-free mutation admission guard (MF-16 / rulings Q7 / FIX-15): increments
    /// `active_mutations` with `SeqCst` BEFORE checking `is_stopping()`, decrementing immediately
    /// on shutdown.
    pub fn try_enter_mutation(&self) -> Result<MutationGuard<'_>, PatmatError> {
        self.active_mutations.fetch_add(1, Ordering::SeqCst);
        if self.is_stopping() {
            self.release_mutation_slot();
            return Err(PatmatError::new(
                ErrorCode::DaemonStopping,
                "patmat daemon is shutting down; retry after restart",
            )
            .with_stage("daemon"));
        }
        Ok(MutationGuard { state: self })
    }

    /// Wait up to `timeout` for all already-admitted `active_mutations` to drain to zero after
    /// `request_stop` has been called (FIX-15 / STD-12).
    ///
    /// Returns the remaining undrained mutation count (`0` when fully drained).
    pub fn wait_for_active_mutations_drain(&self, timeout: Duration) -> usize {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining_count = self.active_mutations.load(Ordering::SeqCst);
            if remaining_count == 0 {
                return 0;
            }
            let remaining_time = deadline.saturating_duration_since(Instant::now());
            if remaining_time.is_zero() {
                return remaining_count;
            }
            let guard = self
                .mutation_drain_mu
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.active_mutations.load(Ordering::SeqCst) == 0 {
                return 0;
            }
            let slice = remaining_time.min(Duration::from_millis(10));
            let _ = self
                .mutation_drain_cv
                .wait_timeout(guard, slice)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Per-session roster refresh & reconciliation lock shared across ordinary and management
    /// handlers (MF-10 / rulings Q11) so stale roster snapshots cannot kill newly-spawned or
    /// restarted instances.
    pub fn session_reconcile_lock(
        &self,
        session: &patmat_host::WorkspaceSession,
    ) -> Arc<Mutex<()>> {
        let key = format!(
            "session_reconcile:{}:{}:{}",
            session.host.as_str(),
            session.endpoint,
            session.host_generation
        );
        self.instance_locks.lock_for(&key)
    }
}

/// Deterministic test-only one-shot file barrier (`<state_dir>/test_barrier_<name>.arm`) enabled
/// strictly under `--features test-support` AND isolated `PATMAT_TEST_MODE=1` (FIX-15).
///
/// When `.arm` exists (and its trimmed content is either empty or equals `item_id`), atomically
/// consumes `.arm`, writes `item_id` to `.reached`, and blocks until `.release` appears (capped at
/// 15s so a crashed test can never deadlock a daemon process indefinitely).
///
/// Deliberately does NOT exit early on `state.is_stopping()` because its purpose is to hold an
/// already-admitted background mutation across `daemon_stop` and verify shutdown waits for drain.
#[cfg(feature = "test-support")]
pub fn test_wait_background_barrier(state: &DaemonState, name: &str, item_id: &str) {
    if !state.paths.test_mode {
        return;
    }
    let arm_path = state
        .paths
        .state_dir
        .join(format!("test_barrier_{name}.arm"));
    let Ok(filter) = std::fs::read_to_string(&arm_path) else {
        return;
    };
    let trimmed = filter.trim();
    if !trimmed.is_empty() && trimmed != item_id {
        return;
    }
    if std::fs::remove_file(&arm_path).is_err() {
        return;
    }
    let reached_path = state
        .paths
        .state_dir
        .join(format!("test_barrier_{name}.reached"));
    let release_path = state
        .paths
        .state_dir
        .join(format!("test_barrier_{name}.release"));
    let _ = std::fs::write(&reached_path, item_id);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !release_path.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_mf16_test_state() -> (tempfile::TempDir, Arc<DaemonState>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), 1_700_000_000_000).unwrap();
        let paths = RuntimePaths {
            state_dir: dir.path().to_path_buf(),
            config_dir: dir.path().join("config"),
            runtime_dir: dir.path().to_path_buf(),
            socket_path: dir.path().join("d.sock"),
            daemon_lock: dir.path().join("daemon.lock"),
            spawn_lock: dir.path().join("spawn.lock"),
            log_dir: dir.path().join("logs"),
            backups_dir: dir.path().join("backups"),
            credentials_dir: dir.path().join("credentials"),
            uid: crate::paths::effective_uid(),
            test_mode: true,
        };
        let exec_env = HostExecEnv::resolve("/usr/bin:/bin", None, None, false);
        let state = Arc::new(DaemonState::new(
            "d_test".into(),
            1_700_000_000_000,
            paths,
            store,
            exec_env,
        ));
        (dir, state)
    }

    #[test]
    fn mf16_try_enter_mutation_tracks_active_count_and_rejects_when_stopping() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), 1_700_000_000_000).unwrap();
        let expected_schema = store.schema_version();
        let paths = RuntimePaths {
            state_dir: dir.path().to_path_buf(),
            config_dir: dir.path().join("config"),
            runtime_dir: dir.path().to_path_buf(),
            socket_path: dir.path().join("d.sock"),
            daemon_lock: dir.path().join("daemon.lock"),
            spawn_lock: dir.path().join("spawn.lock"),
            log_dir: dir.path().join("logs"),
            backups_dir: dir.path().join("backups"),
            credentials_dir: dir.path().join("credentials"),
            uid: crate::paths::effective_uid(),
            test_mode: true,
        };
        let exec_env = HostExecEnv::resolve("/usr/bin:/bin", None, None, false);
        let state = DaemonState::new("d_test".into(), 1_700_000_000_000, paths, store, exec_env);
        assert!(
            Arc::ptr_eq(&state.subprocess_limiter, state.dsh.subprocess_limiter()),
            "MF-17: DshManager MUST share DaemonState's 16-subprocess limiter"
        );
        assert_eq!(state.schema_version, expected_schema);
        assert_eq!(state.active_mutations.load(Ordering::SeqCst), 0);

        {
            let _g1 = state.try_enter_mutation().unwrap();
            assert_eq!(state.active_mutations.load(Ordering::SeqCst), 1);
            let _g2 = state.try_enter_mutation().unwrap();
            assert_eq!(state.active_mutations.load(Ordering::SeqCst), 2);
        }
        assert_eq!(state.active_mutations.load(Ordering::SeqCst), 0);

        state.request_stop();
        let err = state
            .try_enter_mutation()
            .err()
            .expect("must reject when stopping");
        assert_eq!(err.code, ErrorCode::DaemonStopping);
        assert_eq!(state.active_mutations.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn mf16_try_enter_mutation_drain_waits_for_admitted_background_work_and_wakes_loops() {
        use std::sync::Barrier;

        let (_dir, state) = make_mf16_test_state();

        // 1. Sleeping background loop wakes immediately on `request_stop_with_reason`.
        let loop_started = Arc::new(Barrier::new(2));
        let loop_state = Arc::clone(&state);
        let loop_bar = Arc::clone(&loop_started);
        let bg_sleeper = std::thread::spawn(move || {
            loop_bar.wait();
            let t0 = Instant::now();
            let stopped = loop_state.wait_stop_timeout(Duration::from_secs(10));
            (stopped, t0.elapsed())
        });
        loop_started.wait();
        std::thread::sleep(Duration::from_millis(20));

        // 2. An already-admitted background work unit parks inside its `MutationGuard`.
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let completed_before_drain = Arc::new(AtomicBool::new(false));
        let post_stop_entered = Arc::new(AtomicBool::new(false));
        let worker_state = Arc::clone(&state);
        let entered_w = Arc::clone(&entered);
        let release_w = Arc::clone(&release);
        let completed_w = Arc::clone(&completed_before_drain);
        let post_stop_w = Arc::clone(&post_stop_entered);
        let worker = std::thread::spawn(move || {
            let guard = worker_state
                .try_enter_mutation()
                .expect("work unit before stop must be admitted");
            entered_w.wait();
            release_w.wait();
            completed_w.store(true, Ordering::SeqCst);
            drop(guard);

            // Any subsequent unit after stop MUST be rejected immediately.
            if worker_state.try_enter_mutation().is_ok() {
                post_stop_w.store(true, Ordering::SeqCst);
            }
        });

        entered.wait();
        assert_eq!(state.active_mutations.load(Ordering::SeqCst), 1);

        // Request stop: sleeper wakes immediately, while drain MUST wait for `worker`.
        state.request_stop_with_reason(DaemonStopReason::ManualStop);
        let (sleeper_stopped, sleeper_elapsed) = bg_sleeper.join().unwrap();
        assert!(sleeper_stopped, "wait_stop_timeout must observe stop");
        assert!(
            sleeper_elapsed < Duration::from_secs(2),
            "background sleeper must wake immediately on request_stop, took {sleeper_elapsed:?}"
        );

        // Short drain timeout while worker still holds its guard returns exact undrained count = 1.
        assert_eq!(
            state.wait_for_active_mutations_drain(Duration::from_millis(40)),
            1,
            "drain timeout must report exact undrained mutation count without returning 0 early"
        );
        assert!(
            !completed_before_drain.load(Ordering::SeqCst),
            "worker must still be parked before release"
        );

        // Start full drain on a dedicated thread, then release the worker; drain must unblock
        // strictly AFTER the worker completes and drops its guard.
        let drain_state = Arc::clone(&state);
        let drain_completed_observed = Arc::clone(&completed_before_drain);
        let drainer = std::thread::spawn(move || {
            let rem = drain_state.wait_for_active_mutations_drain(Duration::from_secs(5));
            let saw_done = drain_completed_observed.load(Ordering::SeqCst);
            (rem, saw_done)
        });
        std::thread::sleep(Duration::from_millis(30));
        release.wait();

        let (remaining, saw_done) = drainer.join().unwrap();
        worker.join().unwrap();
        assert_eq!(
            remaining, 0,
            "drain must return 0 once admitted mutation finishes"
        );
        assert!(
            saw_done,
            "drain must not return until admitted background mutation finished"
        );
        assert!(
            !post_stop_entered.load(Ordering::SeqCst),
            "zero new mutations may enter after stopping is set"
        );
        assert_eq!(state.active_mutations.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn mf16_try_enter_mutation_dekker_race_never_admits_after_drain_completes() {
        use std::sync::Barrier;

        for _ in 0..25 {
            let (_dir, state) = make_mf16_test_state();
            let in_critical = Arc::new(AtomicUsize::new(0));
            let violated = Arc::new(AtomicBool::new(false));
            let start = Arc::new(Barrier::new(5));

            let mut workers = Vec::new();
            for _ in 0..4 {
                let st = Arc::clone(&state);
                let bar = Arc::clone(&start);
                let crit = Arc::clone(&in_critical);
                workers.push(std::thread::spawn(move || {
                    bar.wait();
                    for _ in 0..50 {
                        let Ok(_g) = st.try_enter_mutation() else {
                            break;
                        };
                        crit.fetch_add(1, Ordering::SeqCst);
                        std::thread::yield_now();
                        crit.fetch_sub(1, Ordering::SeqCst);
                    }
                }));
            }

            start.wait();
            std::thread::yield_now();
            state.request_stop();
            let rem = state.wait_for_active_mutations_drain(Duration::from_secs(5));
            assert_eq!(rem, 0);
            if in_critical.load(Ordering::SeqCst) != 0 {
                violated.store(true, Ordering::SeqCst);
            }
            for w in workers {
                w.join().unwrap();
            }
            assert!(
                !violated.load(Ordering::SeqCst),
                "no mutation may remain in critical section after drain returns 0"
            );
            assert_eq!(state.active_mutations.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn prompt_registry_enforces_one_time_expiry_generation_drift_and_two_child_isolation() {
        let reg = PromptRegistry::default();
        let now = 1_700_000_000_000i64;

        let owner_parent = PromptOwner::ParentInstance("i_parent".into());
        let owner_other_parent = PromptOwner::ParentInstance("i_other_parent".into());
        let owner_desktop = PromptOwner::ManagementDesktop {
            principal_id: "mgr:claude-desktop".into(),
            connection_id: "c_1".into(),
            conversation_id: "v_1".into(),
        };
        let owner_cli = PromptOwner::ManagementCli {
            principal_id: "mgr:cli:501".into(),
        };

        let p_a1 = reg.issue(
            IssuePromptRequest {
                owner: owner_parent.clone(),
                target_instance_id: "i_child_a".into(),
                turn: Some(1),
                turn_state: Some(ManagedTurnState::Active),
                ask_id: Some("ask-a1".into()),
                prompt_kind: ScreenPromptKind::Approval,
                allowed_actions: vec!["1".into(), "2".into(), "cancel".into()],
                text_constraint: None,
                screen_fingerprint: "fp_a1".into(),
                host_seq: Some(10),
                read_lines: 51,
                force_new_generation: false,
            },
            now,
            5_000,
            [0x11; 16],
        );
        assert_eq!(p_a1.prompt_generation, 1);
        assert_eq!(p_a1.expires_at, now + 5_000);
        assert_eq!(p_a1.read_lines, 51);
        assert_eq!(
            reg.read_lines_hint(&p_a1.prompt_id, &owner_parent, "i_child_a"),
            Some(51)
        );
        assert_eq!(
            reg.read_lines_hint(&p_a1.prompt_id, &owner_other_parent, "i_child_a"),
            None
        );
        assert_eq!(
            reg.read_lines_hint(&p_a1.prompt_id, &owner_desktop, "i_child_a"),
            None
        );
        assert_eq!(
            reg.read_lines_hint(&p_a1.prompt_id, &owner_parent, "i_child_b"),
            None
        );

        // Dual-entry observation on the SAME unchanged dialog issues a distinct prompt_id for
        // management at the SAME generation WITHOUT superseding the parent's prompt_id, while
        // preventing cross-caller theft and guaranteeing at-most-one winner on concurrent race!
        let p_a1_mgmt = reg.issue(
            IssuePromptRequest {
                owner: owner_desktop.clone(),
                target_instance_id: "i_child_a".into(),
                turn: Some(1),
                turn_state: Some(ManagedTurnState::Active),
                ask_id: Some("ask-a1".into()),
                prompt_kind: ScreenPromptKind::Approval,
                allowed_actions: vec!["1".into(), "2".into(), "cancel".into()],
                text_constraint: None,
                screen_fingerprint: "fp_a1".into(),
                host_seq: Some(10),
                read_lines: 51,
                force_new_generation: false,
            },
            now + 50,
            5_000,
            [0x12; 16],
        );
        assert_eq!(p_a1_mgmt.prompt_generation, 1);

        let p_b1 = reg.issue(
            IssuePromptRequest {
                owner: owner_parent.clone(),
                target_instance_id: "i_child_b".into(),
                turn: Some(1),
                turn_state: Some(ManagedTurnState::Active),
                ask_id: Some("ask-b1".into()),
                prompt_kind: ScreenPromptKind::Approval,
                allowed_actions: vec!["1".into(), "2".into(), "cancel".into()],
                text_constraint: None,
                screen_fingerprint: "fp_b1".into(),
                host_seq: Some(20),
                read_lines: 32,
                force_new_generation: false,
            },
            now,
            5_000,
            [0x22; 16],
        );
        assert_eq!(p_b1.prompt_generation, 1);

        // Wrong parent, wrong management caller, or cross-child target fails WITHOUT consuming `p_a1`.
        let err_parent = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_a1.prompt_id,
                owner: &owner_other_parent,
                target_instance_id: "i_child_a",
                canonical_choice: "1",
                is_restricted_text: false,
                text_len: 0,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-a1"),
                live_prompt_kind: Some(ScreenPromptKind::Approval),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_a1"),
                live_host_seq: Some(10),
                now_ms: now + 100,
                host: HostKind::Herdr,
                target_label: "child-a",
                human_handoff_summary: "handoff",
            })
            .unwrap_err();
        assert_eq!(err_parent.code, ErrorCode::NotParent);

        let err_mgmt_steal = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_a1_mgmt.prompt_id,
                owner: &owner_cli,
                target_instance_id: "i_child_a",
                canonical_choice: "1",
                is_restricted_text: false,
                text_len: 0,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-a1"),
                live_prompt_kind: Some(ScreenPromptKind::Approval),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_a1"),
                live_host_seq: Some(10),
                now_ms: now + 100,
                host: HostKind::Herdr,
                target_label: "child-a",
                human_handoff_summary: "handoff",
            })
            .unwrap_err();
        assert_eq!(err_mgmt_steal.code, ErrorCode::NotAuthorized);

        let err_cross = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_a1.prompt_id,
                owner: &owner_parent,
                target_instance_id: "i_child_b",
                canonical_choice: "1",
                is_restricted_text: false,
                text_len: 0,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-b1"),
                live_prompt_kind: Some(ScreenPromptKind::Approval),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_b1"),
                live_host_seq: Some(20),
                now_ms: now + 100,
                host: HostKind::Herdr,
                target_label: "child-b",
                human_handoff_summary: "handoff",
            })
            .unwrap_err();
        assert_eq!(err_cross.code, ErrorCode::TargetMismatch);

        // Valid consumption succeeds ONCE, bumps generation, and supersedes sibling caller's prompt!
        let consumed = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_a1.prompt_id,
                owner: &owner_parent,
                target_instance_id: "i_child_a",
                canonical_choice: "1",
                is_restricted_text: false,
                text_len: 0,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-a1"),
                live_prompt_kind: Some(ScreenPromptKind::Approval),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_a1"),
                live_host_seq: Some(10),
                now_ms: now + 200,
                host: HostKind::Herdr,
                target_label: "child-a",
                human_handoff_summary: "handoff",
            })
            .unwrap();
        assert_eq!(consumed.prompt_id, p_a1.prompt_id);

        // Sibling management prompt from the same generation is now superseded!
        let sibling_loser = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_a1_mgmt.prompt_id,
                owner: &owner_desktop,
                target_instance_id: "i_child_a",
                canonical_choice: "1",
                is_restricted_text: false,
                text_len: 0,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-a1"),
                live_prompt_kind: Some(ScreenPromptKind::Approval),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_a1"),
                live_host_seq: Some(10),
                now_ms: now + 210,
                host: HostKind::Herdr,
                target_label: "child-a",
                human_handoff_summary: "handoff",
            })
            .unwrap_err();
        assert_eq!(sibling_loser.code, ErrorCode::OperationConflict);

        let replay = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_a1.prompt_id,
                owner: &owner_parent,
                target_instance_id: "i_child_a",
                canonical_choice: "1",
                is_restricted_text: false,
                text_len: 0,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-a1"),
                live_prompt_kind: Some(ScreenPromptKind::Approval),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_a1"),
                live_host_seq: Some(10),
                now_ms: now + 250,
                host: HostKind::Herdr,
                target_label: "child-a",
                human_handoff_summary: "handoff",
            })
            .unwrap_err();
        assert_eq!(replay.code, ErrorCode::OperationConflict);

        // Child B remains completely untouched and still consumable!
        let consumed_b = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_b1.prompt_id,
                owner: &owner_parent,
                target_instance_id: "i_child_b",
                canonical_choice: "2",
                is_restricted_text: false,
                text_len: 0,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-b1"),
                live_prompt_kind: Some(ScreenPromptKind::Approval),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_b1"),
                live_host_seq: Some(20),
                now_ms: now + 300,
                host: HostKind::Herdr,
                target_label: "child-b",
                human_handoff_summary: "handoff",
            })
            .unwrap();
        assert_eq!(consumed_b.prompt_id, p_b1.prompt_id);

        // Expiry rejects cleanly with RequestExpired (exit 5).
        let p_exp = reg.issue(
            IssuePromptRequest {
                owner: owner_parent.clone(),
                target_instance_id: "i_child_a".into(),
                turn: Some(1),
                turn_state: Some(ManagedTurnState::Active),
                ask_id: Some("ask-a1".into()),
                prompt_kind: ScreenPromptKind::Approval,
                allowed_actions: vec!["1".into(), "cancel".into()],
                text_constraint: None,
                screen_fingerprint: "fp_a2".into(),
                host_seq: Some(11),
                read_lines: 32,
                force_new_generation: true,
            },
            now + 400,
            100,
            [0x33; 16],
        );
        assert!(p_exp.prompt_generation > p_a1.prompt_generation);
        let expired = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_exp.prompt_id,
                owner: &owner_parent,
                target_instance_id: "i_child_a",
                canonical_choice: "1",
                is_restricted_text: false,
                text_len: 0,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-a1"),
                live_prompt_kind: Some(ScreenPromptKind::Approval),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_a2"),
                live_host_seq: Some(11),
                now_ms: now + 600,
                host: HostKind::Herdr,
                target_label: "child-a",
                human_handoff_summary: "handoff",
            })
            .unwrap_err();
        assert_eq!(expired.code, ErrorCode::RequestExpired);

        // MF-1: Turn transitioning Active -> Closed or Active -> Stopping MUST reject and invalidate!
        for target_state in [ManagedTurnState::Stopping, ManagedTurnState::Closed] {
            let p_ts = reg.issue(
                IssuePromptRequest {
                    owner: owner_parent.clone(),
                    target_instance_id: "i_child_a".into(),
                    turn: Some(1),
                    turn_state: Some(ManagedTurnState::Active),
                    ask_id: Some("ask-a1".into()),
                    prompt_kind: ScreenPromptKind::Approval,
                    allowed_actions: vec!["1".into(), "cancel".into()],
                    text_constraint: None,
                    screen_fingerprint: "fp_a3".into(),
                    host_seq: Some(12),
                    read_lines: 32,
                    force_new_generation: true,
                },
                now + 700,
                5_000,
                [if target_state == ManagedTurnState::Stopping {
                    0x44
                } else {
                    0x55
                }; 16],
            );
            let err = reg
                .validate_and_consume(ConsumePromptCheck {
                    prompt_id: &p_ts.prompt_id,
                    owner: &owner_parent,
                    target_instance_id: "i_child_a",
                    canonical_choice: "1",
                    is_restricted_text: false,
                    text_len: 0,
                    live_turn: Some(1),
                    live_turn_state: Some(target_state),
                    live_ask_id: Some("ask-a1"),
                    live_prompt_kind: Some(ScreenPromptKind::Approval),
                    live_requires_human: false,
                    live_screen_fingerprint: Some("fp_a3"),
                    live_host_seq: Some(12),
                    now_ms: now + 710,
                    host: HostKind::Herdr,
                    target_label: "child-a",
                    human_handoff_summary: "handoff",
                })
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::OperationConflict);
        }
    }

    #[test]
    fn prompt_registry_enforces_parent_restricted_text_constraints_and_single_consumption() {
        let reg = PromptRegistry::default();
        let now = 1_750_000_000_000i64;
        let parent = PromptOwner::ParentInstance("i_parent".into());

        // 1. Choice-only prompt rejects restricted text WITHOUT consuming prompt_id.
        let p_choice = reg.issue(
            IssuePromptRequest {
                owner: parent.clone(),
                target_instance_id: "i_child".into(),
                turn: Some(1),
                turn_state: Some(ManagedTurnState::Active),
                ask_id: Some("ask-1".into()),
                prompt_kind: ScreenPromptKind::Approval,
                allowed_actions: vec!["1".into(), "2".into(), "cancel".into()],
                text_constraint: None,
                screen_fingerprint: "fp_choice".into(),
                host_seq: Some(1),
                read_lines: 32,
                force_new_generation: false,
            },
            now,
            5_000,
            [0x61; 16],
        );
        let err_choice = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_choice.prompt_id,
                owner: &parent,
                target_instance_id: "i_child",
                canonical_choice: "",
                is_restricted_text: true,
                text_len: 5,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-1"),
                live_prompt_kind: Some(ScreenPromptKind::Approval),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_choice"),
                live_host_seq: Some(1),
                now_ms: now + 10,
                host: HostKind::Herdr,
                target_label: "child",
                human_handoff_summary: "handoff",
            })
            .unwrap_err();
        assert_eq!(err_choice.code, ErrorCode::InvalidArgument);

        // Prompt is still consumable via valid choice after rejected text attempt.
        let consumed_choice = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_choice.prompt_id,
                owner: &parent,
                target_instance_id: "i_child",
                canonical_choice: "1",
                is_restricted_text: false,
                text_len: 0,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-1"),
                live_prompt_kind: Some(ScreenPromptKind::Approval),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_choice"),
                live_host_seq: Some(1),
                now_ms: now + 20,
                host: HostKind::Herdr,
                target_label: "child",
                human_handoff_summary: "handoff",
            })
            .unwrap();
        assert_eq!(consumed_choice.prompt_id, p_choice.prompt_id);

        // 2. Prompt with bounded text_constraint rejects oversized text without consuming, then
        //    consumes ONCE on valid length and rejects replay.
        let tc = patmat_core::answer::PromptTextConstraint {
            max_bytes: 16,
            policy_id: "single_line_no_control".into(),
        };
        let p_text = reg.issue(
            IssuePromptRequest {
                owner: parent.clone(),
                target_instance_id: "i_child".into(),
                turn: Some(1),
                turn_state: Some(ManagedTurnState::Active),
                ask_id: Some("ask-1".into()),
                prompt_kind: ScreenPromptKind::Choice,
                allowed_actions: vec!["cancel".into()],
                text_constraint: Some(tc.clone()),
                screen_fingerprint: "fp_text".into(),
                host_seq: Some(2),
                read_lines: 32,
                force_new_generation: true,
            },
            now + 50,
            5_000,
            [0x62; 16],
        );
        assert_eq!(p_text.text_constraint, Some(tc.clone()));

        let err_oversized = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_text.prompt_id,
                owner: &parent,
                target_instance_id: "i_child",
                canonical_choice: "",
                is_restricted_text: true,
                text_len: 17,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-1"),
                live_prompt_kind: Some(ScreenPromptKind::Choice),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_text"),
                live_host_seq: Some(2),
                now_ms: now + 60,
                host: HostKind::Herdr,
                target_label: "child",
                human_handoff_summary: "handoff",
            })
            .unwrap_err();
        assert_eq!(err_oversized.code, ErrorCode::InvalidArgument);

        let consumed_text = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_text.prompt_id,
                owner: &parent,
                target_instance_id: "i_child",
                canonical_choice: "",
                is_restricted_text: true,
                text_len: 16,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-1"),
                live_prompt_kind: Some(ScreenPromptKind::Choice),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_text"),
                live_host_seq: Some(2),
                now_ms: now + 70,
                host: HostKind::Herdr,
                target_label: "child",
                human_handoff_summary: "handoff",
            })
            .unwrap();
        assert_eq!(consumed_text.text_constraint, Some(tc));

        let replay_err = reg
            .validate_and_consume(ConsumePromptCheck {
                prompt_id: &p_text.prompt_id,
                owner: &parent,
                target_instance_id: "i_child",
                canonical_choice: "",
                is_restricted_text: true,
                text_len: 4,
                live_turn: Some(1),
                live_turn_state: Some(ManagedTurnState::Active),
                live_ask_id: Some("ask-1"),
                live_prompt_kind: Some(ScreenPromptKind::Choice),
                live_requires_human: false,
                live_screen_fingerprint: Some("fp_text"),
                live_host_seq: Some(2),
                now_ms: now + 80,
                host: HostKind::Herdr,
                target_label: "child",
                human_handoff_summary: "handoff",
            })
            .unwrap_err();
        assert_eq!(replay_err.code, ErrorCode::OperationConflict);
    }

    #[test]
    fn close_snapshot_registry_enforces_owner_single_use_expiry_and_digest_match() {
        let reg = CloseSnapshotRegistry::default();
        let owner_a = PromptOwner::ManagementDesktop {
            principal_id: "claude-desktop".into(),
            connection_id: "conn_a".into(),
            conversation_id: "conv_a".into(),
        };
        let owner_b = PromptOwner::ManagementDesktop {
            principal_id: "codex-desktop".into(),
            connection_id: "conn_b".into(),
            conversation_id: "conv_b".into(),
        };
        let now = 2_000_000;

        let s1 = reg.issue(
            owner_a.clone(),
            "i_target_1".into(),
            "pane_pid".into(),
            "101".into(),
            "digest_v1".into(),
            now,
            10_000,
            [0x11; 16],
        );
        assert!(s1.snapshot_id.starts_with("cls_"));

        // Different owner cannot consume `s1`.
        let err_owner = reg
            .validate_and_consume(CloseSnapshotConsumeCheck {
                snapshot_id: &s1.snapshot_id,
                owner: &owner_b,
                live_target_instance_id: "i_target_1",
                live_incarnation_kind: "pane_pid",
                live_incarnation_value: "101",
                live_impact_digest: "digest_v1",
                now_ms: now + 100,
                host: HostKind::Herdr,
                target_label: "lead",
            })
            .unwrap_err();
        assert_eq!(err_owner.code, ErrorCode::NotAuthorized);

        // Replacement incarnation MUST be rejected as stale instance.
        let err_stale = reg
            .validate_and_consume(CloseSnapshotConsumeCheck {
                snapshot_id: &s1.snapshot_id,
                owner: &owner_a,
                live_target_instance_id: "i_target_1",
                live_incarnation_kind: "pane_pid",
                live_incarnation_value: "202",
                live_impact_digest: "digest_v1",
                now_ms: now + 200,
                host: HostKind::Herdr,
                target_label: "lead",
            })
            .unwrap_err();
        assert_eq!(err_stale.code, ErrorCode::StaleInstance);

        // Re-issue for owner_a; test impact digest drift returns ImpactChanged & supersedes snapshot.
        let s2 = reg.issue(
            owner_a.clone(),
            "i_target_1".into(),
            "pane_pid".into(),
            "101".into(),
            "digest_v1".into(),
            now + 300,
            10_000,
            [0x22; 16],
        );
        assert_eq!(
            reg.validate_and_consume(CloseSnapshotConsumeCheck {
                snapshot_id: &s2.snapshot_id,
                owner: &owner_a,
                live_target_instance_id: "i_target_1",
                live_incarnation_kind: "pane_pid",
                live_incarnation_value: "101",
                live_impact_digest: "digest_v2",
                now_ms: now + 400,
                host: HostKind::Herdr,
                target_label: "lead",
            })
            .unwrap(),
            CloseSnapshotConsumeOutcome::ImpactChanged
        );
        // Once superseded by drift, even matching digest later is rejected.
        let err_sup = reg
            .validate_and_consume(CloseSnapshotConsumeCheck {
                snapshot_id: &s2.snapshot_id,
                owner: &owner_a,
                live_target_instance_id: "i_target_1",
                live_incarnation_kind: "pane_pid",
                live_incarnation_value: "101",
                live_impact_digest: "digest_v1",
                now_ms: now + 450,
                host: HostKind::Herdr,
                target_label: "lead",
            })
            .unwrap_err();
        assert_eq!(err_sup.code, ErrorCode::OperationConflict);

        // Matching snapshot succeeds exactly once; replay is rejected.
        let s3 = reg.issue(
            owner_a.clone(),
            "i_target_1".into(),
            "pane_pid".into(),
            "101".into(),
            "digest_v2".into(),
            now + 500,
            10_000,
            [0x33; 16],
        );
        let consumed = reg
            .validate_and_consume(CloseSnapshotConsumeCheck {
                snapshot_id: &s3.snapshot_id,
                owner: &owner_a,
                live_target_instance_id: "i_target_1",
                live_incarnation_kind: "pane_pid",
                live_incarnation_value: "101",
                live_impact_digest: "digest_v2",
                now_ms: now + 600,
                host: HostKind::Herdr,
                target_label: "lead",
            })
            .unwrap();
        assert!(matches!(consumed, CloseSnapshotConsumeOutcome::Consumed(_)));

        let err_replay = reg
            .validate_and_consume(CloseSnapshotConsumeCheck {
                snapshot_id: &s3.snapshot_id,
                owner: &owner_a,
                live_target_instance_id: "i_target_1",
                live_incarnation_kind: "pane_pid",
                live_incarnation_value: "101",
                live_impact_digest: "digest_v2",
                now_ms: now + 700,
                host: HostKind::Herdr,
                target_label: "lead",
            })
            .unwrap_err();
        assert_eq!(err_replay.code, ErrorCode::OperationConflict);

        // Expiry is strictly enforced.
        let s4 = reg.issue(
            owner_a.clone(),
            "i_target_1".into(),
            "pane_pid".into(),
            "101".into(),
            "digest_v3".into(),
            now + 800,
            100,
            [0x44; 16],
        );
        let err_exp = reg
            .validate_and_consume(CloseSnapshotConsumeCheck {
                snapshot_id: &s4.snapshot_id,
                owner: &owner_a,
                live_target_instance_id: "i_target_1",
                live_incarnation_kind: "pane_pid",
                live_incarnation_value: "101",
                live_impact_digest: "digest_v3",
                now_ms: now + 950,
                host: HostKind::Herdr,
                target_label: "lead",
            })
            .unwrap_err();
        assert_eq!(err_exp.code, ErrorCode::RequestExpired);
    }

    #[test]
    fn queue_resume_gate_cutoff_delegates_to_domain_semantics_and_fails_closed_on_negative() {
        use patmat_core::service::{QueuePauseReason, UninstallWorkSummary};

        let (_dir, state) = make_mf16_test_state();

        // 1. No gate armed -> `None`.
        assert_eq!(state.queue_resume_gate_cutoff(), None);

        // 2. Load failure -> fail-closed `Some(None)`.
        *state
            .queue_resume_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = QueueResumeGateState::LoadFailed {
            reason: "corrupt gate file".into(),
        };
        assert_eq!(state.queue_resume_gate_cutoff(), Some(None));

        // 3. Armed legacy (`None`), confirmed-empty (`Some(0)`), and bounded (`Some(5)`).
        let mk_gate = |max_paused_queue_seq: Option<i64>| {
            QueueResumeGateRecord::armed_with_cutoff(
                QueuePauseReason::UninstallPreservedData,
                1_700_000_000_000,
                Some("0.1.0".into()),
                UninstallWorkSummary::default(),
                max_paused_queue_seq,
            )
        };

        state.set_queue_resume_gate(Some(mk_gate(None)));
        assert_eq!(state.queue_resume_gate_cutoff(), Some(None));

        state.set_queue_resume_gate(Some(mk_gate(Some(0))));
        assert_eq!(state.queue_resume_gate_cutoff(), Some(Some(0)));

        state.set_queue_resume_gate(Some(mk_gate(Some(5))));
        assert_eq!(state.queue_resume_gate_cutoff(), Some(Some(5)));

        // 4. Directly inject un-deserialized invalid negative cutoffs via `set_queue_resume_gate`:
        //    must fail closed as `Some(None)` (never leaking `Some(Some(-1))` / `Some(Some(MIN))`).
        state.set_queue_resume_gate(Some(mk_gate(Some(-1))));
        assert_eq!(state.queue_resume_gate_cutoff(), Some(None));

        state.set_queue_resume_gate(Some(mk_gate(Some(i64::MIN))));
        assert_eq!(state.queue_resume_gate_cutoff(), Some(None));

        // 5. Unpaused record (even with a negative raw field) -> `None`.
        let mut confirmed = mk_gate(Some(-1));
        confirmed.paused = false;
        state.set_queue_resume_gate(Some(confirmed));
        assert_eq!(state.queue_resume_gate_cutoff(), None);

        // 6. Clearing gate returns to `None`.
        state.set_queue_resume_gate(None);
        assert_eq!(state.queue_resume_gate_cutoff(), None);
    }
}
