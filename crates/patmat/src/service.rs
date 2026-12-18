//! Per-user resident service lifecycle storage, passive login-item inspection, redacted
//! last-error lookup, pre-reinstall queue pause gate persistence, and generic service manager
//! abstraction (Issue #47; ADR 0004, ADR 0009).
//!
//! Platform-specific OS registration (`launchctl`, `systemctl --user`, Windows Run/Startup) is
//! implemented by #49, #50, and #51 against [`ServiceManagerBackend`].

#[cfg(unix)]
use std::fs::{self, OpenOptions};
#[cfg(not(unix))]
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::service::{
    LastDaemonError, LaunchdKeepAlivePolicy, LoginAutostartStatus, LoginItemState,
    PassiveHostSummary, QueuePauseReason, QueueResumeGateRecord, ServiceInstallPlan,
    ServiceLifecycleRecord, ServiceManagerKind, ServiceUnitPolicy, TargetPlatform,
    UninstallWorkSummary, parse_launchd_plist_policy,
};
use patmat_host::process::HostExecEnv;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::paths::{RuntimePaths, ensure_private_dir};

const MAX_STATE_JSON_BYTES: u64 = 256 * 1024;
const MAX_DAEMON_LOG_TAIL_BYTES: u64 = 16 * 1024;

/// Strictly read-only, zero-write loader for private 0600 JSON files inside `state_dir`.
/// Refuses symlinks, non-regular files, wrong UID, and oversized files.
pub fn read_private_json_readonly<T: DeserializeOwned>(
    path: &Path,
    expected_uid: u32,
) -> Result<Option<T>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlinked state file {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    #[cfg(unix)]
    if meta.uid() != expected_uid {
        return Err(format!(
            "{} is owned by uid {}, expected {expected_uid}",
            path.display(),
            meta.uid()
        ));
    }
    #[cfg(windows)]
    {
        let _ = expected_uid;
        patmat::sys_windows::verify_owner_only_path(path, "daemon").map_err(|e| e.message)?;
    }
    if meta.len() > MAX_STATE_JSON_BYTES {
        return Err(format!(
            "{} exceeds max size ({MAX_STATE_JSON_BYTES} bytes)",
            path.display()
        ));
    }
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let parsed = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    Ok(Some(parsed))
}

/// Atomically write a private `0600` JSON file (temp file + rename) inside an already-verified
/// `0700` parent directory, refusing symlinks at both parent and target.
pub fn write_private_json_atomic<T: Serialize>(
    path: &Path,
    expected_uid: u32,
    value: &T,
) -> Result<(), PatmatError> {
    let parent = path.parent().ok_or_else(|| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("no parent directory for {}", path.display()),
        )
        .with_stage("daemon")
    })?;
    ensure_private_dir(parent, expected_uid)?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("refusing symlinked state file {}", path.display()),
            )
            .with_stage("daemon"));
        }
        #[cfg(unix)]
        if meta.uid() != expected_uid {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("state file {} is owned by another user", path.display()),
            )
            .with_stage("daemon"));
        }
        #[cfg(windows)]
        patmat::sys_windows::verify_owner_only_path(path, "daemon")?;
    }

    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("serialize {}: {e}", path.display()),
        )
        .with_stage("daemon")
    })?;
    bytes.push(b'\n');

    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("state"),
        std::process::id(),
        crate::sys::now_utc_ms()
    );
    let tmp_path = parent.join(tmp_name);
    #[cfg(unix)]
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to create temp file {}: {e}", tmp_path.display()),
            )
            .with_stage("daemon")
        })?;
    #[cfg(windows)]
    let mut f = patmat::sys_windows::open_private_file_windows(
        &tmp_path, false, true, false, true, false,
    )
    .map_err(|e| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to create temp file {}: {e}", tmp_path.display()),
        )
        .with_stage("daemon")
    })?;
    if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to write {}: {e}", tmp_path.display()),
        )
        .with_stage("daemon"));
    }
    drop(f);
    #[cfg(unix)]
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    #[cfg(windows)]
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!(
                "failed to rename {} -> {}: {e}",
                tmp_path.display(),
                path.display()
            ),
        )
        .with_stage("daemon"));
    }
    Ok(())
}

/// Persisted `service-state.json` store.
pub struct ServiceStateStore;

impl ServiceStateStore {
    pub fn load_readonly(paths: &RuntimePaths) -> Result<Option<ServiceLifecycleRecord>, String> {
        read_private_json_readonly(&paths.service_state_path(), paths.uid)
    }

    pub fn save_atomic(
        paths: &RuntimePaths,
        record: &ServiceLifecycleRecord,
    ) -> Result<(), PatmatError> {
        write_private_json_atomic(&paths.service_state_path(), paths.uid, record)
    }
}

/// Persisted `queue-resume-gate.json` store (pre-reinstall queue pause hook; ADR 0009, Q31).
pub struct QueueResumeGateStore;

impl QueueResumeGateStore {
    pub fn path_in(state_dir: &Path) -> PathBuf {
        state_dir.join("queue-resume-gate.json")
    }

    pub fn load_readonly(
        state_dir: &Path,
        expected_uid: u32,
    ) -> Result<Option<QueueResumeGateRecord>, String> {
        read_private_json_readonly(&Self::path_in(state_dir), expected_uid)
    }

    /// Arm the pre-reinstall queue pause gate inside `state_dir` without following symlinks.
    #[cfg(test)]
    pub fn arm(
        state_dir: &Path,
        expected_uid: u32,
        reason: QueuePauseReason,
        now_ms: i64,
        source_version: Option<String>,
        pending_snapshot: UninstallWorkSummary,
    ) -> Result<QueueResumeGateRecord, PatmatError> {
        Self::arm_with_cutoff(
            state_dir,
            expected_uid,
            reason,
            now_ms,
            source_version,
            pending_snapshot,
            None,
        )
    }

    /// Arm the pre-reinstall queue pause gate with an explicit monotonic `delivery_queue.seq`
    /// cutoff so all pre-uninstall/reinstall queued items stay paused until explicit confirmation.
    pub fn arm_with_cutoff(
        state_dir: &Path,
        expected_uid: u32,
        reason: QueuePauseReason,
        now_ms: i64,
        source_version: Option<String>,
        pending_snapshot: UninstallWorkSummary,
        max_paused_queue_seq: Option<i64>,
    ) -> Result<QueueResumeGateRecord, PatmatError> {
        let rec = QueueResumeGateRecord::armed_with_cutoff(
            reason,
            now_ms,
            source_version,
            pending_snapshot,
            max_paused_queue_seq,
        );
        write_private_json_atomic(&Self::path_in(state_dir), expected_uid, &rec)?;
        Ok(rec)
    }

    /// Confirm resumption of eligible confirmed-unsent queued items (never skips `delivery_unknown`).
    pub fn confirm_resume(
        state_dir: &Path,
        expected_uid: u32,
        now_ms: i64,
        confirmed_by: &str,
    ) -> Result<Option<QueueResumeGateRecord>, PatmatError> {
        let Some(mut rec) = Self::load_readonly(state_dir, expected_uid).map_err(|msg| {
            PatmatError::new(ErrorCode::DaemonUnavailable, msg).with_stage("daemon")
        })?
        else {
            return Ok(None);
        };
        rec.confirm_resume(now_ms, confirmed_by);
        write_private_json_atomic(&Self::path_in(state_dir), expected_uid, &rec)?;
        Ok(Some(rec))
    }
}

/// Resolve the current OS boot/login session identifier strictly read-only without spawning
/// subprocesses, so manual `daemon stop` suppresses immediate service-manager relaunch within the
/// same login session while allowing re-login auto-start (ADR 0009, Q23).
pub fn current_login_session_id(#[allow(unused_variables)] test_mode: bool) -> Option<String> {
    #[cfg(feature = "test-support")]
    if test_mode {
        if let Ok(val) = std::env::var("PATMAT_LOGIN_SESSION_ID") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; 128];
        let mut len = buf.len();
        let name = c"kern.bootsessionuuid";
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && len > 0 {
            let slice = &buf[..len];
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            if let Ok(s) = std::str::from_utf8(&slice[..end]) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(id) = crate::service_linux::current_linux_login_session_id() {
            return Some(id);
        }
    }

    #[cfg(windows)]
    {
        if let Some(id) = patmat::sys_windows::current_logon_session_id() {
            return Some(id);
        }
    }

    None
}

/// Check whether a process with `pid` currently exists.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        err.raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        patmat::sys_windows::is_pid_alive_windows(pid)
    }
}

/// Strictly read-only passive inspection of the per-user login auto-start unit file for the
/// current target platform. Never starts any service, never creates directories, and never invokes
/// `launchctl`/`systemctl`.
pub fn probe_login_autostart_readonly(paths: &RuntimePaths) -> LoginAutostartStatus {
    let platform = TargetPlatform::current().unwrap_or(TargetPlatform::MacosArm64);
    probe_login_autostart_for_platform(paths, platform)
}

/// Strictly read-only passive inspection of the per-user login auto-start unit file for an
/// explicit [`TargetPlatform`], enabling deterministic cross-platform service tests.
pub fn probe_login_autostart_for_platform(
    paths: &RuntimePaths,
    platform: TargetPlatform,
) -> LoginAutostartStatus {
    let manager = platform.service_manager_kind();
    let unit_path = if platform == TargetPlatform::WindowsX64 && !paths.test_mode {
        #[cfg(windows)]
        {
            let home = std::env::var("USERPROFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()))
                .map(PathBuf::from);
            match home {
                Some(h) => patmat::service_windows::resolve_windows_login_unit_path(&h, None),
                None => paths.service_unit_path(platform),
            }
        }
        #[cfg(not(windows))]
        {
            paths.service_unit_path(platform)
        }
    } else {
        paths.service_unit_path(platform)
    };

    match manager {
        ServiceManagerKind::SystemdUser => {
            #[cfg(unix)]
            {
                crate::service_linux::inspect_systemd_unit_readonly(&unit_path, platform)
            }
            #[cfg(not(unix))]
            {
                let _ = unit_path;
                LoginAutostartStatus {
                    platform,
                    manager,
                    state: LoginItemState::NotInstalled,
                    enabled: false,
                    unit_path: None,
                    restart_on_failure_only: true,
                    summary: "systemd user service is not applicable on this platform".to_string(),
                    next_step: None,
                }
            }
        }
        ServiceManagerKind::WindowsLoginItem => {
            patmat::service_windows::probe_windows_login_item_readonly(&unit_path)
        }
        ServiceManagerKind::Launchd => {
            let unit_str = unit_path.to_string_lossy().into_owned();
            let meta = match fs::symlink_metadata(&unit_path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return LoginAutostartStatus {
                        platform,
                        manager,
                        state: LoginItemState::NotInstalled,
                        enabled: false,
                        unit_path: Some(unit_str),
                        restart_on_failure_only: true,
                        summary: format!(
                            "{} login auto-start item is not installed yet ({}).",
                            manager.as_str(),
                            unit_path.display()
                        ),
                        next_step: Some(
                            "Run `patmat install` (or the platform service setup) to install login auto-start."
                                .to_string(),
                        ),
                    };
                }
                Err(e) => {
                    return LoginAutostartStatus {
                        platform,
                        manager,
                        state: LoginItemState::Degraded,
                        enabled: false,
                        unit_path: Some(unit_str),
                        restart_on_failure_only: false,
                        summary: format!(
                            "cannot inspect {} login auto-start unit {}: {e}",
                            manager.as_str(),
                            unit_path.display()
                        ),
                        next_step: Some(format!(
                            "Check permissions on {} and rerun `patmat doctor --no-start`.",
                            unit_path.display()
                        )),
                    };
                }
            };

            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return LoginAutostartStatus {
                    platform,
                    manager,
                    state: LoginItemState::Degraded,
                    enabled: false,
                    unit_path: Some(unit_str),
                    restart_on_failure_only: false,
                    summary: format!(
                        "login auto-start path {} is a symlink or non-regular file",
                        unit_path.display()
                    ),
                    next_step: Some(format!(
                        "Replace {} with a regular service definition generated by `patmat install`.",
                        unit_path.display()
                    )),
                };
            }

            let raw = match fs::read_to_string(&unit_path) {
                Ok(s) => s,
                Err(e) => {
                    return LoginAutostartStatus {
                        platform,
                        manager,
                        state: LoginItemState::Degraded,
                        enabled: false,
                        unit_path: Some(unit_str),
                        restart_on_failure_only: false,
                        summary: format!("failed to read {}: {e}", unit_path.display()),
                        next_step: Some(format!("Check readability of {}.", unit_path.display())),
                    };
                }
            };

            let parsed = match parse_launchd_plist_policy(&raw) {
                Ok(p) => p,
                Err(reason) => {
                    return LoginAutostartStatus {
                        platform,
                        manager,
                        state: LoginItemState::Degraded,
                        enabled: false,
                        unit_path: Some(unit_str),
                        restart_on_failure_only: false,
                        summary: format!(
                            "launchd unit {} has unrecognizable plist structure ({reason})",
                            unit_path.display()
                        ),
                        next_step: Some(
                            "Reinstall the launchd service unit via `patmat install`.".to_string(),
                        ),
                    };
                }
            };

            if parsed.keep_alive == LaunchdKeepAlivePolicy::AlwaysTrue {
                return LoginAutostartStatus {
                    platform,
                    manager,
                    state: LoginItemState::Degraded,
                    enabled: false,
                    unit_path: Some(unit_str),
                    restart_on_failure_only: false,
                    summary: format!(
                        "launchd unit {} sets KeepAlive=true, which would relaunch after manual `patmat daemon stop`",
                        unit_path.display()
                    ),
                    next_step: Some(
                        "Update KeepAlive to `<dict><key>SuccessfulExit</key><false/></dict>` so manual `daemon stop` pauses scheduling."
                            .to_string(),
                    ),
                };
            }

            let safe_manual_stop =
                parsed.keep_alive == LaunchdKeepAlivePolicy::RestartOnFailureOnly;
            let label_ok = parsed.label.as_deref() == Some("com.patmat.daemon");
            if !label_ok || !safe_manual_stop {
                return LoginAutostartStatus {
                    platform,
                    manager,
                    state: LoginItemState::Degraded,
                    enabled: false,
                    unit_path: Some(unit_str),
                    restart_on_failure_only: safe_manual_stop,
                    summary: format!(
                        "launchd unit {} is missing required patmat daemon/SuccessfulExit policy keys",
                        unit_path.display()
                    ),
                    next_step: Some(
                        "Reinstall the launchd service unit via `patmat install`.".to_string(),
                    ),
                };
            }

            if parsed.run_at_load_malformed {
                return LoginAutostartStatus {
                    platform,
                    manager,
                    state: LoginItemState::Degraded,
                    enabled: false,
                    unit_path: Some(unit_str),
                    restart_on_failure_only: true,
                    summary: format!(
                        "launchd unit {} has a non-boolean RunAtLoad value",
                        unit_path.display()
                    ),
                    next_step: Some(
                        "Reinstall the launchd service unit via `patmat install`.".to_string(),
                    ),
                };
            }

            match parsed.run_at_load {
                Some(true) => LoginAutostartStatus {
                    platform,
                    manager,
                    state: LoginItemState::Enabled,
                    enabled: true,
                    unit_path: Some(unit_str),
                    restart_on_failure_only: true,
                    summary: format!(
                        "launchd login auto-start enabled ({}; manual stop does not relaunch)",
                        unit_path.display()
                    ),
                    next_step: None,
                },
                Some(false) => LoginAutostartStatus {
                    platform,
                    manager,
                    state: LoginItemState::Disabled,
                    enabled: false,
                    unit_path: Some(unit_str),
                    restart_on_failure_only: true,
                    summary: format!(
                        "launchd unit {} is installed with RunAtLoad=false (login auto-start disabled)",
                        unit_path.display()
                    ),
                    next_step: Some(
                        "Enable RunAtLoad=true or rerun `patmat install` to enable login auto-start."
                            .to_string(),
                    ),
                },
                None => LoginAutostartStatus {
                    platform,
                    manager,
                    state: LoginItemState::Degraded,
                    enabled: false,
                    unit_path: Some(unit_str),
                    restart_on_failure_only: true,
                    summary: format!(
                        "launchd unit {} is missing boolean RunAtLoad key",
                        unit_path.display()
                    ),
                    next_step: Some(
                        "Reinstall the launchd service unit via `patmat install`.".to_string(),
                    ),
                },
            }
        }
    }
}

/// Passively read the most recent strictly redacted daemon error from `service-state.json` or
/// the bounded tail of `logs/daemon.log` (zero writes, refuses symlinks).
pub fn read_last_daemon_error_readonly(
    paths: &RuntimePaths,
    state_rec: Option<&ServiceLifecycleRecord>,
) -> Option<LastDaemonError> {
    if let Some(err) = state_rec.and_then(|r| r.last_error.clone()) {
        return Some(err);
    }

    let log_path = paths.log_dir.join("daemon.log");
    let meta = fs::symlink_metadata(&log_path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    if meta.uid() != paths.uid {
        return None;
    }
    #[cfg(windows)]
    if patmat::sys_windows::verify_owner_only_path(&log_path, "daemon").is_err() {
        return None;
    }
    let mut file = fs::File::open(&log_path).ok()?;
    let len = meta.len();
    if len > MAX_DAEMON_LOG_TAIL_BYTES {
        let _ = file.seek(SeekFrom::Start(len - MAX_DAEMON_LOG_TAIL_BYTES));
    }
    let mut buf = String::new();
    file.read_to_string(&mut buf).ok()?;

    for line in buf.lines().rev() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(code) = v.get("error_code").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let ts = v
            .get("timestamp")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let method = v
            .get("method")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let stage = v
            .get("stage")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let summary = match (&method, &stage) {
            (Some(m), Some(s)) => format!("daemon logged error '{code}' during {m} (stage={s})"),
            (Some(m), None) => format!("daemon logged error '{code}' during {m}"),
            _ => format!("daemon logged error '{code}'"),
        };
        return Some(LastDaemonError::redacted(
            ts,
            code,
            stage,
            method,
            &summary,
            Some(
                "Run `patmat doctor --no-start` or inspect daemon logs for remediation."
                    .to_string(),
            ),
        ));
    }
    None
}

/// Passively scan PATH for `herdr` and `hc` without executing any host subprocess (zero wake).
pub fn probe_available_hosts_readonly(
    path_env: &str,
    home: Option<&str>,
    allow_prod_dirs: bool,
) -> Vec<PassiveHostSummary> {
    let exec_env = HostExecEnv::resolve(path_env, home, None, allow_prod_dirs);
    available_hosts_from_exec_env(&exec_env)
}

/// Convert a daemon's already-resolved [`HostExecEnv`] into zero-wake [`PassiveHostSummary`] items.
pub fn available_hosts_from_exec_env(exec_env: &HostExecEnv) -> Vec<PassiveHostSummary> {
    vec![
        PassiveHostSummary {
            host: "herdr".to_string(),
            installed: exec_env.herdr_bin.is_some(),
            path: exec_env
                .herdr_bin
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            live_probe_skipped: true,
        },
        PassiveHostSummary {
            host: "hc".to_string(),
            installed: exec_env.hc_bin.is_some(),
            path: exec_env
                .hc_bin
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            live_probe_skipped: true,
        },
    ]
}

/// Pluggable per-platform user service manager seam implemented by #49 (launchd), #50 (systemd
/// user), and #51 (Windows login startup item).
#[allow(dead_code)] // Trait methods are invoked by #49/#50/#51 backends and #47 planner/tests.
pub trait ServiceManagerBackend {
    fn platform(&self) -> TargetPlatform;
    fn unit_path(&self, home: &Path, paths_override: Option<&Path>) -> PathBuf;
    fn inspect_login_item(&self, paths: &RuntimePaths) -> LoginAutostartStatus;
    fn plan_install(
        &self,
        executable_path: &str,
        home: &Path,
        service_dir_override: Option<&Path>,
        enable_login_autostart: bool,
    ) -> ServiceInstallPlan;
}

/// Generic cross-platform service manager plan & passive inspector delivered in Issue #47.
pub struct GenericServiceManager {
    platform: TargetPlatform,
}

impl GenericServiceManager {
    pub fn current() -> Self {
        Self {
            platform: TargetPlatform::current().unwrap_or(TargetPlatform::MacosArm64),
        }
    }

    #[allow(dead_code)]
    pub fn for_platform(platform: TargetPlatform) -> Self {
        Self { platform }
    }
}

impl ServiceManagerBackend for GenericServiceManager {
    fn platform(&self) -> TargetPlatform {
        self.platform
    }

    fn unit_path(&self, home: &Path, service_dir_override: Option<&Path>) -> PathBuf {
        if self.platform == TargetPlatform::WindowsX64 {
            return patmat::service_windows::resolve_windows_login_unit_path(
                home,
                service_dir_override,
            );
        }
        let rel = self.platform.default_service_unit_rel_path();
        if let Some(dir) = service_dir_override {
            let fname = Path::new(rel)
                .file_name()
                .unwrap_or_else(|| std::ffi::OsStr::new("patmatd.service"));
            return dir.join(fname);
        }
        home.join(rel)
    }

    fn inspect_login_item(&self, paths: &RuntimePaths) -> LoginAutostartStatus {
        probe_login_autostart_for_platform(paths, self.platform)
    }

    fn plan_install(
        &self,
        executable_path: &str,
        home: &Path,
        service_dir_override: Option<&Path>,
        enable_login_autostart: bool,
    ) -> ServiceInstallPlan {
        if self.platform == TargetPlatform::WindowsX64 {
            let install_root = Path::new(executable_path)
                .parent()
                .and_then(Path::parent)
                .unwrap_or_else(|| Path::new(executable_path));
            return patmat::service_windows::build_windows_service_install_plan(
                install_root,
                executable_path,
                home,
                service_dir_override,
                enable_login_autostart,
            );
        }
        let unit = self.unit_path(home, service_dir_override);
        let policy = ServiceUnitPolicy {
            run_at_login: enable_login_autostart,
            ..ServiceUnitPolicy::default()
        };
        let preview = policy.render_unit_preview(self.platform, executable_path);
        let owner = match self.platform {
            TargetPlatform::MacosArm64 => "platform_registration_ticket_49_launchd",
            TargetPlatform::LinuxX64 | TargetPlatform::LinuxArm64 => "systemd_user_service_manager",
            TargetPlatform::WindowsX64 => "platform_registration_ticket_51_windows_login",
        };
        ServiceInstallPlan {
            platform: self.platform,
            service_manager: self.platform.service_manager_kind(),
            include_service: true,
            login_autostart_enabled: enable_login_autostart,
            unit_path: unit.to_string_lossy().into_owned(),
            action: if enable_login_autostart {
                "plan_login_autostart".to_string()
            } else {
                "service_on_demand_only".to_string()
            },
            policy,
            registration_owner: owner.to_string(),
            unit_preview: preview,
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use patmat_core::service::{DaemonStartMode, DaemonStopReason, ServiceRunState};
    use tempfile::TempDir;

    fn test_paths(dir: &TempDir) -> RuntimePaths {
        let state_dir = dir.path().join("state");
        let rt_dir = dir.path().join("rt");
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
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
            uid: crate::paths::effective_uid(),
        }
    }

    #[test]
    fn service_state_and_queue_gate_round_trip_with_0600_and_reject_symlinks() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        assert!(ServiceStateStore::load_readonly(&paths).unwrap().is_none());

        let rec = ServiceLifecycleRecord {
            generation: 2,
            state: ServiceRunState::Stopped,
            daemon_id: Some("d_test".into()),
            pid: Some(1234),
            version: Some("0.1.0".into()),
            start_mode: Some(DaemonStartMode::ExplicitStart),
            stop_reason: Some(DaemonStopReason::ManualStop),
            paused_by_manual_stop: true,
            login_session_id: Some("sess-a".into()),
            ..ServiceLifecycleRecord::default()
        };
        ServiceStateStore::save_atomic(&paths, &rec).unwrap();
        let mode = fs::metadata(paths.service_state_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            ServiceStateStore::load_readonly(&paths).unwrap().unwrap(),
            rec
        );

        let gate = QueueResumeGateStore::arm(
            &paths.state_dir,
            paths.uid,
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            Some("0.1.0".into()),
            UninstallWorkSummary {
                running_count: 0,
                queued_count: 2,
                delivery_unknown_count: 1,
                items: Vec::new(),
                source: "unit".into(),
            },
        )
        .unwrap();
        assert!(gate.paused);
        let confirmed = QueueResumeGateStore::confirm_resume(
            &paths.state_dir,
            paths.uid,
            1_700_000_010_000,
            "user",
        )
        .unwrap()
        .unwrap();
        assert!(!confirmed.paused);
        assert!(confirmed.unknown_deliveries_remain_isolated);

        // Symlinked service-state.json rejected on read & write.
        fs::remove_file(paths.service_state_path()).unwrap();
        let target = dir.path().join("other.json");
        fs::write(&target, "{}").unwrap();
        std::os::unix::fs::symlink(&target, paths.service_state_path()).unwrap();
        assert!(ServiceStateStore::load_readonly(&paths).is_err());
        assert!(ServiceStateStore::save_atomic(&paths, &rec).is_err());
    }

    #[test]
    fn login_autostart_probe_detects_not_installed_enabled_and_unsafe_keepalive() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        // Absent -> NotInstalled, zero writes.
        let s0 = probe_login_autostart_readonly(&paths);
        assert_eq!(s0.state, LoginItemState::NotInstalled);
        assert!(!paths.service_unit_dir().exists());

        // Valid unit preview -> Enabled (on Linux, requires actual default.target.wants symlink).
        let platform = TargetPlatform::current().unwrap_or(TargetPlatform::MacosArm64);
        let unit_path = paths.service_unit_path(platform);
        fs::create_dir_all(unit_path.parent().unwrap()).unwrap();
        let valid_spec =
            ServiceUnitPolicy::default().render_unit_preview(platform, "/usr/local/bin/patmat-rs");
        fs::write(&unit_path, valid_spec).unwrap();
        if platform.service_manager_kind() == ServiceManagerKind::SystemdUser {
            let without_wants = probe_login_autostart_readonly(&paths);
            assert_eq!(without_wants.state, LoginItemState::Disabled);
            assert!(!without_wants.enabled);
            let wants_dir = unit_path.parent().unwrap().join("default.target.wants");
            fs::create_dir_all(&wants_dir).unwrap();
            std::os::unix::fs::symlink(
                "../patmatd.service",
                wants_dir.join(unit_path.file_name().unwrap()),
            )
            .unwrap();
        }
        let s1 = probe_login_autostart_readonly(&paths);
        assert_eq!(s1.state, LoginItemState::Enabled);
        assert!(s1.enabled);
        assert!(s1.restart_on_failure_only);

        // Unsafe always-restart unit -> Degraded!
        let bad_spec = match platform.service_manager_kind() {
            ServiceManagerKind::Launchd => {
                "<plist><dict><key>Label</key><string>com.patmat.daemon</string><key>KeepAlive</key><true/></dict></plist>"
            }
            ServiceManagerKind::SystemdUser => "[Service]\nRestart=always\n",
            ServiceManagerKind::WindowsLoginItem => "@echo off\n",
        };
        fs::write(&unit_path, bad_spec).unwrap();
        let s2 = probe_login_autostart_readonly(&paths);
        assert_eq!(s2.state, LoginItemState::Degraded);
        assert!(!s2.enabled);
    }

    #[test]
    fn probe_login_autostart_for_platform_works_cross_platform_for_launchd_systemd_and_windows() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        fs::create_dir_all(paths.service_unit_dir()).unwrap();

        // 1. Explicit macOS launchd probe (even on Linux/Windows hosts)
        let mac_unit = paths.service_unit_path(TargetPlatform::MacosArm64);
        fs::write(
            &mac_unit,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.patmat.daemon</string>
  <key>OtherFlag</key><true/>
  <key>RunAtLoad</key><false/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
</dict></plist>"#,
        )
        .unwrap();
        let mac_disabled = probe_login_autostart_for_platform(&paths, TargetPlatform::MacosArm64);
        assert_eq!(mac_disabled.state, LoginItemState::Disabled);
        assert!(!mac_disabled.enabled);

        fs::write(&mac_unit, "<plist><dict><key>Label</key><string>broken").unwrap();
        let mac_bad = probe_login_autostart_for_platform(&paths, TargetPlatform::MacosArm64);
        assert_eq!(mac_bad.state, LoginItemState::Degraded);

        // 2. Explicit Linux systemd probe requires wants symlink evidence
        let linux_unit = paths.service_unit_path(TargetPlatform::LinuxX64);
        let sd_content = ServiceUnitPolicy::default()
            .render_unit_preview(TargetPlatform::LinuxX64, "/opt/patmat/bin/patmat-rs");
        fs::write(&linux_unit, sd_content).unwrap();
        let linux_no_wants = probe_login_autostart_for_platform(&paths, TargetPlatform::LinuxX64);
        assert_eq!(linux_no_wants.state, LoginItemState::Disabled);
        assert!(!linux_no_wants.enabled);

        let wants_dir = linux_unit.parent().unwrap().join("default.target.wants");
        fs::create_dir_all(&wants_dir).unwrap();
        std::os::unix::fs::symlink("../patmatd.service", wants_dir.join("patmatd.service"))
            .unwrap();
        let linux_enabled = probe_login_autostart_for_platform(&paths, TargetPlatform::LinuxX64);
        assert_eq!(linux_enabled.state, LoginItemState::Enabled);
        assert!(linux_enabled.enabled);

        // 3. Explicit Windows login item probe
        let win_unit = paths.service_unit_path(TargetPlatform::WindowsX64);
        let win_missing = probe_login_autostart_for_platform(&paths, TargetPlatform::WindowsX64);
        assert_eq!(win_missing.state, LoginItemState::NotInstalled);

        let win_cmd = patmat::service_windows::render_windows_login_item_cmd(
            Path::new(r"C:\patmat"),
            r"C:\patmat\bin\patmat-rs.exe",
            true,
        )
        .unwrap();
        fs::write(&win_unit, win_cmd).unwrap();
        let win_enabled = probe_login_autostart_for_platform(&paths, TargetPlatform::WindowsX64);
        assert_eq!(win_enabled.state, LoginItemState::Enabled);
        assert!(win_enabled.enabled);
    }
}
