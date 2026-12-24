//! Daemon-side registry for cross-service-switch execution handles (Issue #47; seam for #45 & #46).
//!
//! Persists strictly redacted [`ExecutionReattachDescriptor`] metadata files (`0600`) inside
//! `state_dir/exec-handles/` (`0700`):
//! - On manual `daemon stop`, restart, or upgrade: independent Main Agents and managed sub-agents
//!   are DETACHED (preserved running), NEVER killed. Ephemeral selftest runs shut down separately.
//! - On daemon startup: reconciles persisted handles against live process identity + pluggable
//!   [`ExecutionReattachVerifier`] (#45/#46 plug in live ACP reconnect & host verification),
//!   enforcing monotonic single-dispatcher generation fencing and reporting explicit
//!   [`ContinuityGap`] outcomes without ever silently recreating or redispatching work.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::reattach::{
    DetachedTaskStatus, ExecutionReattachDescriptor, ExecutionTransportKind, ReattachDecision,
    ReattachObservation, verify_reattach_continuity,
};
use patmat_host::process::process_start_time_and_ppid;

use crate::paths::{RuntimePaths, ensure_private_dir};
use crate::service::{is_pid_alive, read_private_json_readonly, write_private_json_atomic};

/// Pluggable live verifier consumed by [`ExecutionReattachRegistry::reconcile_on_startup_with`].
///
/// `#45` (formal `dsh` ACP execution) and `#46` (full in-flight recovery) implement this trait
/// to probe live host panes, reconnect to detached ACP bridge sockets, verify `acp_session_id`
/// + turn + request continuity, and fetch buffered events produced while the Daemon was stopped.
pub trait ExecutionReattachVerifier {
    fn observe_handle(&self, desc: &ExecutionReattachDescriptor) -> ReattachObservation;
}

/// Default local verifier inspecting OS process identity (`exec_pid` + start time, optional
/// `wrapper_pid` + start time) and private bridge socket safety (`0600`, non-symlink, same UID).
pub struct DefaultLocalReattachVerifier {
    pub expected_uid: u32,
}

impl ExecutionReattachVerifier for DefaultLocalReattachVerifier {
    fn observe_handle(&self, desc: &ExecutionReattachDescriptor) -> ReattachObservation {
        let exec_alive = is_pid_alive(desc.exec_pid);
        let observed_exec_start = if exec_alive {
            i32::try_from(desc.exec_pid)
                .ok()
                .and_then(process_start_time_and_ppid)
                .and_then(|(st, _)| i64::try_from(st).ok())
        } else {
            None
        };

        let (observed_wrapper_alive, observed_wrapper_start) = match desc.wrapper_pid {
            Some(wpid) => {
                let alive = is_pid_alive(wpid);
                let start = if alive {
                    i32::try_from(wpid)
                        .ok()
                        .and_then(process_start_time_and_ppid)
                        .and_then(|(st, _)| i64::try_from(st).ok())
                } else {
                    None
                };
                (Some(alive), start)
            }
            None => (None, None),
        };

        let mut observed_acp_session_id = desc.acp_session_id.clone();
        let mut observed_turn = desc.active_turn;
        let mut observed_request_id = desc.active_request_id.clone();
        let mut latest_event_seq = desc.last_event_seq;
        let mut task_status = if exec_alive {
            if desc.active_turn.is_some() {
                DetachedTaskStatus::StillRunning
            } else {
                DetachedTaskStatus::Idle
            }
        } else {
            DetachedTaskStatus::Idle
        };

        let (bridge_socket_safe, bridge_reachable) =
            if desc.transport == ExecutionTransportKind::DetachedAcpBridge {
                match desc.reattach_socket.as_deref() {
                    Some(sock) => {
                        let sock_path = Path::new(sock);
                        let safe = crate::daemon::dsh::bridge::verify_bridge_socket_safe(
                            sock_path,
                            self.expected_uid,
                        );
                        if !safe {
                            (false, false)
                        } else {
                            match crate::daemon::dsh::bridge::probe_detached_bridge(
                                sock_path,
                                self.expected_uid,
                            ) {
                                Ok(probe) if probe.ok => {
                                    observed_acp_session_id = if probe.acp_session_id.is_empty() {
                                        None
                                    } else {
                                        Some(probe.acp_session_id)
                                    };
                                    observed_turn = probe.active_turn;
                                    observed_request_id = probe.active_request_id;
                                    latest_event_seq = probe.latest_event_seq;
                                    task_status = probe.task_status;
                                    (true, true)
                                }
                                Ok(_) | Err(_) => (true, false),
                            }
                        }
                    }
                    None => (false, false),
                }
            } else {
                (true, true)
            };

        ReattachObservation {
            host: desc.host,
            endpoint: desc.endpoint.clone(),
            host_generation: desc.host_generation.clone(),
            pane_id: desc.pane_id.clone(),
            exec_alive,
            observed_exec_start_time_us: observed_exec_start,
            observed_wrapper_alive,
            observed_wrapper_start_time_us: observed_wrapper_start,
            observed_acp_session_id,
            observed_turn,
            observed_request_id,
            bridge_socket_safe,
            bridge_reachable,
            latest_event_seq,
            task_status,
        }
    }
}

/// Persisted registry for cross-service-switch execution handles (`state_dir/exec-handles/`).
pub struct ExecutionReattachRegistry;

impl ExecutionReattachRegistry {
    fn descriptor_path(paths: &RuntimePaths, handle_id: &str) -> PathBuf {
        paths.exec_handles_dir().join(format!("{handle_id}.json"))
    }

    /// Persist a validated execution handle descriptor atomically (`0600` in `0700` dir).
    #[allow(dead_code)] // Called by #45/#46 and unit/integration tests.
    pub fn register(
        paths: &RuntimePaths,
        desc: &ExecutionReattachDescriptor,
    ) -> Result<PathBuf, PatmatError> {
        desc.validate().map_err(|msg| {
            PatmatError::new(ErrorCode::InvalidArgument, msg).with_stage("reattach")
        })?;
        ensure_private_dir(&paths.exec_handles_dir(), paths.uid)?;
        let path = Self::descriptor_path(paths, &desc.handle_id);
        write_private_json_atomic(&path, paths.uid, desc)?;
        Ok(path)
    }

    /// Remove a closed/cleaned-up execution handle descriptor.
    #[allow(dead_code)] // Called by #45/#46 and unit/integration tests.
    pub fn unregister(paths: &RuntimePaths, handle_id: &str) -> Result<(), PatmatError> {
        let path = Self::descriptor_path(paths, handle_id);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to remove exec handle {}: {e}", path.display()),
            )
            .with_stage("reattach")),
        }
    }

    /// Strictly read-only, zero-write list of persisted execution descriptors (used by
    /// `daemon status`, `doctor --no-start`, and startup reconciliation).
    pub fn list_readonly(paths: &RuntimePaths) -> Vec<ExecutionReattachDescriptor> {
        let dir = paths.exec_handles_dir();
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            return Vec::new();
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Vec::new();
        }
        #[cfg(unix)]
        if meta.uid() != paths.uid {
            return Vec::new();
        }
        #[cfg(windows)]
        if patmat::sys_windows::verify_owner_only_path(&dir, "reattach").is_err() {
            return Vec::new();
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(Some(desc)) =
                read_private_json_readonly::<ExecutionReattachDescriptor>(&p, paths.uid)
            {
                if desc.validate().is_ok() {
                    out.push(desc);
                }
            }
        }
        out.sort_by(|a, b| a.handle_id.cmp(&b.handle_id));
        out
    }

    /// Count surviving independent execution handles strictly read-only.
    pub fn count_surviving_readonly(paths: &RuntimePaths) -> usize {
        Self::list_readonly(paths)
            .into_iter()
            .filter(|d| d.owner_kind.survives_daemon_stop())
            .count()
    }

    /// Mark all surviving independent execution handles as detached on daemon stop/restart/upgrade
    /// WITHOUT killing or signaling their processes (ADR 0009, Q16, Q23).
    pub fn detach_surviving_on_stop(
        paths: &RuntimePaths,
        daemon_generation: u64,
        now_ms: i64,
    ) -> usize {
        let descriptors = Self::list_readonly(paths);
        let mut preserved = 0;
        for mut desc in descriptors {
            if !desc.owner_kind.survives_daemon_stop() {
                let _ = Self::unregister(paths, &desc.handle_id);
                continue;
            }
            desc.detached_at_ms = Some(now_ms);
            desc.updated_at_ms = now_ms;
            if daemon_generation > desc.last_daemon_generation {
                desc.last_daemon_generation = daemon_generation;
            }
            let _ = write_private_json_atomic(
                &Self::descriptor_path(paths, &desc.handle_id),
                paths.uid,
                &desc,
            );
            preserved += 1;
        }
        preserved
    }

    /// Reconcile persisted surviving execution handles on daemon startup using `verifier`,
    /// advancing `last_daemon_generation` on verified reattach and preserving explicit
    /// `ContinuityGap` reports (never silently restarting or redispatching).
    pub fn reconcile_on_startup_with(
        paths: &RuntimePaths,
        new_daemon_generation: u64,
        now_ms: i64,
        verifier: &dyn ExecutionReattachVerifier,
    ) -> Vec<ReattachDecision> {
        let descriptors = Self::list_readonly(paths);
        let mut decisions = Vec::new();
        for mut desc in descriptors {
            if !desc.owner_kind.survives_daemon_stop() {
                let _ = Self::unregister(paths, &desc.handle_id);
                continue;
            }
            let obs = verifier.observe_handle(&desc);
            let decision = verify_reattach_continuity(&desc, new_daemon_generation, &obs);
            if let ReattachDecision::Reattached {
                latest_event_seq, ..
            } = &decision
            {
                desc.last_daemon_generation = new_daemon_generation;
                desc.last_event_seq = *latest_event_seq;
                desc.detached_at_ms = None;
                desc.updated_at_ms = now_ms;
                let _ = write_private_json_atomic(
                    &Self::descriptor_path(paths, &desc.handle_id),
                    paths.uid,
                    &desc,
                );
            }
            decisions.push(decision);
        }
        decisions
    }

    /// Reconcile on startup using [`DefaultLocalReattachVerifier`].
    #[cfg(test)]
    pub fn reconcile_on_startup(
        paths: &RuntimePaths,
        new_daemon_generation: u64,
        now_ms: i64,
    ) -> Vec<ReattachDecision> {
        let verifier = DefaultLocalReattachVerifier {
            expected_uid: paths.uid,
        };
        Self::reconcile_on_startup_with(paths, new_daemon_generation, now_ms, &verifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_core::identity::HostKind;
    use patmat_core::reattach::{
        ContinuityGapKind, ExecutionOwnerKind, ExecutionSideInvariants,
        REATTACH_DESCRIPTOR_SCHEMA_VERSION,
    };
    use tempfile::TempDir;

    fn test_paths(dir: &TempDir) -> RuntimePaths {
        let state_dir = dir.path().join("state");
        let rt_dir = dir.path().join("rt");
        let uid = crate::paths::effective_uid();
        crate::paths::ensure_private_dir(&state_dir, uid).unwrap();
        RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: rt_dir.join("d.sock"),
            state_dir,
            runtime_dir: rt_dir,
            test_mode: true,
            uid,
        }
    }

    #[test]
    fn detach_preserves_independent_handle_and_startup_reattaches_live_process() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        // Use our own test process as a guaranteed-live independent process with real start time.
        let pid = std::process::id();
        let (start_us_u64, _) = process_start_time_and_ppid(i32::try_from(pid).unwrap())
            .expect("current pid start time");
        let start_us = i64::try_from(start_us_u64).unwrap();

        let independent = ExecutionReattachDescriptor {
            schema_version: REATTACH_DESCRIPTOR_SCHEMA_VERSION,
            handle_id: "exec_main_1".into(),
            instance_id: "i_main_1".into(),
            owner_kind: ExecutionOwnerKind::IndependentMainAgent,
            transport: ExecutionTransportKind::HostTerminal,
            host: HostKind::Herdr,
            session_name: "dev".into(),
            endpoint: "/tmp/herdr.sock".into(),
            host_generation: "g1".into(),
            pane_id: "w1:p2".into(),
            agent_kind: "codex".into(),
            wrapper_pid: None,
            wrapper_start_time_us: None,
            exec_pid: pid,
            exec_start_time_us: start_us,
            acp_session_id: None,
            active_turn: Some(1),
            active_request_id: Some("req-1".into()),
            reattach_socket: None,
            last_event_seq: 3,
            last_daemon_generation: 1,
            detached_at_ms: None,
            updated_at_ms: 1000,
            invariants: ExecutionSideInvariants::REQUIRED,
        };
        let ephemeral = ExecutionReattachDescriptor {
            handle_id: "exec_selftest_1".into(),
            instance_id: "i_st_1".into(),
            owner_kind: ExecutionOwnerKind::EphemeralSelftest,
            ..independent.clone()
        };

        ExecutionReattachRegistry::register(&paths, &independent).unwrap();
        ExecutionReattachRegistry::register(&paths, &ephemeral).unwrap();

        // Manual stop detaches independent handle (preserved!) and cleans up ephemeral selftest handle.
        let preserved = ExecutionReattachRegistry::detach_surviving_on_stop(&paths, 1, 2000);
        assert_eq!(preserved, 1);
        let after_stop = ExecutionReattachRegistry::list_readonly(&paths);
        assert_eq!(after_stop.len(), 1);
        assert_eq!(after_stop[0].handle_id, "exec_main_1");
        assert_eq!(after_stop[0].detached_at_ms, Some(2000));

        // New daemon generation 2 reconciles and reattaches cleanly to the exact live process.
        let decisions = ExecutionReattachRegistry::reconcile_on_startup(&paths, 2, 3000);
        assert_eq!(decisions.len(), 1);
        assert!(matches!(
            &decisions[0],
            ReattachDecision::Reattached {
                handle_id,
                new_daemon_generation: 2,
                ..
            } if handle_id == "exec_main_1"
        ));

        // Stale daemon generation 2 cannot reattach again (fenced out!).
        let stale = ExecutionReattachRegistry::reconcile_on_startup(&paths, 2, 4000);
        assert!(matches!(
            &stale[0],
            ReattachDecision::ContinuityGap {
                gap: ContinuityGapKind::GenerationFencedOut,
                allow_silent_redispatch: false,
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn s5_default_reattach_verifier_rejects_regular_file_masquerading_as_detached_bridge_socket() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let sock_dir = tmp.path().join("sockdir");
        fs::create_dir_all(&sock_dir).unwrap();
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let fake_sock = sock_dir.join("bridge.sock");
        fs::write(&fake_sock, "not a unix socket").unwrap();
        fs::set_permissions(&fake_sock, fs::Permissions::from_mode(0o600)).unwrap();

        let desc = ExecutionReattachDescriptor {
            schema_version: REATTACH_DESCRIPTOR_SCHEMA_VERSION,
            handle_id: "exec_fake_sock".into(),
            instance_id: "i_dsh_fake".into(),
            owner_kind: ExecutionOwnerKind::IndependentMainAgent,
            transport: ExecutionTransportKind::DetachedAcpBridge,
            host: HostKind::Herdr,
            session_name: "s1".into(),
            endpoint: "/tmp/herdr.sock".into(),
            host_generation: "g1".into(),
            pane_id: "w1:p9".into(),
            agent_kind: "dsh".into(),
            wrapper_pid: Some(std::process::id()),
            wrapper_start_time_us: None,
            exec_pid: std::process::id(),
            exec_start_time_us: 1_000,
            acp_session_id: Some("acp-1".into()),
            active_turn: None,
            active_request_id: None,
            reattach_socket: Some(fake_sock.to_string_lossy().into_owned()),
            last_event_seq: 1,
            last_daemon_generation: 1,
            detached_at_ms: Some(1_000),
            updated_at_ms: 1_000,
            invariants: ExecutionSideInvariants::REQUIRED,
        };
        let obs = DefaultLocalReattachVerifier {
            expected_uid: crate::paths::effective_uid(),
        }
        .observe_handle(&desc);
        assert!(
            !obs.bridge_reachable && !obs.bridge_socket_safe,
            "regular file masquerading as detached bridge socket must fail closed: {obs:?}"
        );
    }
}
