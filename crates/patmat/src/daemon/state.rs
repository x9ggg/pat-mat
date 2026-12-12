//! Shared runtime state owned by the resident daemon: serialized SQLite store writer, host
//! adapters, per-instance operation locks, connection capacity tracking, and shutdown flag.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::HostKind;
use patmat_host::HostAdapter;
use patmat_host::hc::HcAdapter;
use patmat_host::herdr::HerdrAdapter;
use patmat_host::process::{HostExecEnv, MAX_HOST_SUBPROCESSES, SubprocessLimiter};
use patmat_store::Store;

use crate::paths::RuntimePaths;

/// Maximum simultaneous IPC connections (rulings Q1).
pub const MAX_IPC_CONNECTIONS: usize = 64;
/// Capacity reserved for short control requests (`hello`, `ping`, `daemon_status`, `daemon_stop`)
/// independently of long waits (rulings Q1).
#[allow(dead_code)] // Enforced when long-running `get_result --wait` arrives in #9.
pub const RESERVED_CONTROL_SLOTS: usize = 4;

/// Per-instance coordination locks so mutations targeting or originating from the same instance
/// serialize without holding a SQLite transaction across host subprocesses (rulings Q8, Q15).
#[allow(dead_code)] // Used by #7 (card/tell), #8 (ask/reply), and #10 (spawn/dismiss).
#[derive(Default)]
pub struct InstanceLockTable {
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

#[allow(dead_code)]
impl InstanceLockTable {
    pub fn lock_for(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}

/// Daemon runtime state shared across IPC worker threads.
pub struct DaemonState {
    pub daemon_id: String,
    pub pid: u32,
    pub started_at_ms: i64,
    pub paths: RuntimePaths,
    /// Serialized database writer (rulings Q1). Never held across external host commands!
    store: Mutex<Store>,
    /// Resolved host executable paths owned by the daemon (rulings Q4).
    pub exec_env: HostExecEnv,
    pub herdr: HerdrAdapter,
    pub hc: HcAdapter,
    #[allow(dead_code)] // Consumed by mutating handlers in #7–#10.
    pub instance_locks: InstanceLockTable,
    pub active_connections: AtomicUsize,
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
        DaemonState {
            daemon_id,
            pid: std::process::id(),
            started_at_ms,
            paths,
            store: Mutex::new(store),
            herdr: HerdrAdapter::new(exec_env.clone(), Arc::clone(&limiter), test_mode),
            hc: HcAdapter::new(exec_env.clone(), limiter, test_mode),
            exec_env,
            instance_locks: InstanceLockTable::default(),
            active_connections: AtomicUsize::new(0),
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
    }

    #[allow(dead_code)] // Called by mutating handlers in #7–#10 before reserving operation_id.
    pub fn check_accepting_mutations(&self) -> Result<(), PatmatError> {
        if self.is_stopping() {
            return Err(PatmatError::new(
                ErrorCode::DaemonStopping,
                "patmat daemon is shutting down; retry after restart",
            )
            .with_stage("daemon"));
        }
        Ok(())
    }
}
