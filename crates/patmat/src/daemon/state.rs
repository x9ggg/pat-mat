//! Shared runtime state owned by the resident daemon: serialized SQLite store writer, host
//! adapters, per-instance operation locks, race-free waiter registry, connection/waiter capacity
//! tracking, and shutdown flag.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::HostKind;
use patmat_host::HostAdapter;
use patmat_host::hc::HcAdapter;
use patmat_host::herdr::HerdrAdapter;
use patmat_host::process::{HostExecEnv, MAX_HOST_SUBPROCESSES, SubprocessLimiter};
use patmat_store::Store;

use crate::daemon::dsh::DshManager;
use crate::daemon::handlers::manage::ManagementRuntime;
use crate::paths::RuntimePaths;

/// Maximum simultaneous IPC connections (rulings Q1).
pub const MAX_IPC_CONNECTIONS: usize = 64;
/// Capacity reserved for short control requests (`hello`, `ping`, `daemon_status`, `daemon_stop`)
/// independently of long waits (rulings Q1).
pub const RESERVED_CONTROL_SLOTS: usize = 4;
/// Maximum simultaneous long-running waits (leaves `RESERVED_CONTROL_SLOTS` free for control ops).
pub const MAX_ACTIVE_WAITERS: usize = MAX_IPC_CONNECTIONS - RESERVED_CONTROL_SLOTS;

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

/// Race-free per-ask waiter registry (rulings Q16, Q18).
///
/// Waiters subscribe BEFORE their post-subscribe DB read so a reply committed concurrently with
/// registration is never missed, and drop automatically unregisters the waiter on completion,
/// timeout, client disconnect, or daemon shutdown.
#[derive(Default)]
pub struct WaiterRegistry {
    by_ask: Mutex<HashMap<String, WaiterList>>,
    next_id: AtomicU64,
}

impl WaiterRegistry {
    pub fn subscribe(&self, ask_id: &str) -> WaitSubscription<'_> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let signal = Arc::new(WaitSignal::new());
        let mut map = self.by_ask.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(ask_id.to_string())
            .or_default()
            .push((id, Arc::clone(&signal)));
        WaitSubscription {
            registry: self,
            ask_id: ask_id.to_string(),
            id,
            signal,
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
    }

    pub fn waiter_count(&self, ask_id: &str) -> usize {
        let map = self.by_ask.lock().unwrap_or_else(|e| e.into_inner());
        map.get(ask_id).map_or(0, Vec::len)
    }

    fn unregister(&self, ask_id: &str, id: u64) {
        let mut map = self.by_ask.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = map.get_mut(ask_id) {
            list.retain(|(wid, _)| *wid != id);
            if list.is_empty() {
                map.remove(ask_id);
            }
        }
    }
}

/// RAII subscription to wakeups for one ask ID.
pub struct WaitSubscription<'a> {
    registry: &'a WaiterRegistry,
    ask_id: String,
    id: u64,
    signal: Arc<WaitSignal>,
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
        self.registry.unregister(&self.ask_id, self.id);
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
        self.state.active_mutations.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Daemon runtime state shared across IPC worker threads.
pub struct DaemonState {
    pub daemon_id: String,
    pub pid: u32,
    pub started_at_ms: i64,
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
    pub management: ManagementRuntime,
    pub dsh: DshManager,
    pub next_ipc_conn_id: AtomicU64,
    pub active_connections: AtomicUsize,
    pub active_waiters: AtomicUsize,
    pub active_mutations: AtomicUsize,
    pub stopping: AtomicBool,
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
            schema_version,
            paths,
            store: Mutex::new(store),
            subprocess_limiter: Arc::clone(&limiter),
            herdr: HerdrAdapter::new(exec_env.clone(), Arc::clone(&limiter), test_mode),
            hc: HcAdapter::new(exec_env.clone(), Arc::clone(&limiter), test_mode),
            exec_env,
            instance_locks: InstanceLockTable::default(),
            waiters: WaiterRegistry::default(),
            management: ManagementRuntime::default(),
            dsh: DshManager::with_limiter(limiter),
            next_ipc_conn_id: AtomicU64::new(1),
            active_connections: AtomicUsize::new(0),
            active_waiters: AtomicUsize::new(0),
            active_mutations: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
        }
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

    pub fn request_stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.waiters.notify_all();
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

    /// Race-free mutation admission guard (MF-16 / rulings Q7): increments `active_mutations`
    /// with `SeqCst` BEFORE checking `is_stopping()`, decrementing immediately on shutdown.
    pub fn try_enter_mutation(&self) -> Result<MutationGuard<'_>, PatmatError> {
        self.active_mutations.fetch_add(1, Ordering::SeqCst);
        if self.is_stopping() {
            self.active_mutations.fetch_sub(1, Ordering::SeqCst);
            return Err(PatmatError::new(
                ErrorCode::DaemonStopping,
                "patmat daemon is shutting down; retry after restart",
            )
            .with_stage("daemon"));
        }
        Ok(MutationGuard { state: self })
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

#[cfg(test)]
mod tests {
    use super::*;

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
            uid: unsafe { libc::geteuid() },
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
}
