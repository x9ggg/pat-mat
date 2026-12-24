//! Per-user resident service lifecycle storage, passive login-item inspection, redacted
//! last-error lookup, pre-reinstall queue pause gate persistence, and generic service manager
//! abstraction (Issue #47; ADR 0004, ADR 0009).
//!
//! Platform-specific OS registration (`launchctl`, `systemctl --user`, Windows Run/Startup) is
//! implemented by #49, #50, and #51 against [`ServiceManagerBackend`].

#[cfg(windows)]
use std::fs;
#[cfg(not(windows))]
use std::fs::{self, OpenOptions};
#[cfg(windows)]
use std::io::{Read, Seek, SeekFrom};
#[cfg(not(windows))]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
const QUEUE_GATE_CONFIRM_HEADROOM_BYTES: u64 = 1024;
const QUEUE_GATE_MAX_ARM_BYTES: u64 = MAX_STATE_JSON_BYTES - QUEUE_GATE_CONFIRM_HEADROOM_BYTES;
const MAX_DAEMON_LOG_TAIL_BYTES: u64 = 16 * 1024;

/// Strictly read-only, zero-write loader for private 0600 JSON files inside `state_dir`.
/// Refuses symlinks/reparse points, non-regular files, wrong owner/broad DACL, and oversized files.
/// On Windows, opens and reads strictly bound to the opened handle's kernel identity and
/// handle-bound `GetSecurityInfo` owner-only DACL audit (FIX-21).
pub fn read_private_json_readonly<T: DeserializeOwned>(
    path: &Path,
    expected_uid: u32,
) -> Result<Option<T>, String> {
    #[cfg(windows)]
    {
        let _ = expected_uid;
        let Some((buf, _inspected)) =
            patmat::sys_windows::read_existing_private_file_bounded_windows(
                path,
                MAX_STATE_JSON_BYTES,
                "daemon",
            )
            .map_err(|e| e.message)?
        else {
            return Ok(None);
        };
        let raw = String::from_utf8(buf)
            .map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))?;
        let parsed = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
        Ok(Some(parsed))
    }
    #[cfg(not(windows))]
    {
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
        if meta.len() > MAX_STATE_JSON_BYTES {
            return Err(format!(
                "{} exceeds max size ({MAX_STATE_JSON_BYTES} bytes)",
                path.display()
            ));
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW);
        let file = opts
            .open(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let fmeta = file
            .metadata()
            .map_err(|e| format!("cannot fstat {}: {e}", path.display()))?;
        if !fmeta.file_type().is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        #[cfg(unix)]
        if fmeta.uid() != expected_uid {
            return Err(format!(
                "{} is owned by uid {}, expected {expected_uid}",
                path.display(),
                fmeta.uid()
            ));
        }
        let mut buf = Vec::with_capacity(fmeta.len().min(MAX_STATE_JSON_BYTES) as usize);
        file.take(MAX_STATE_JSON_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if (buf.len() as u64) > MAX_STATE_JSON_BYTES {
            return Err(format!(
                "{} exceeds max size ({MAX_STATE_JSON_BYTES} bytes)",
                path.display()
            ));
        }
        let raw = String::from_utf8(buf)
            .map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))?;
        let parsed = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
        Ok(Some(parsed))
    }
}

#[cfg(windows)]
fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    patmat::sys_windows::replace_file_atomic_windows(src, dst)
}

#[cfg(not(windows))]
fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

/// Atomically write a private `0600` JSON file (temp file + atomic replace) inside an
/// already-verified `0700` (or owner-only DACL) parent directory, refusing symlinks/reparse points
/// at both parent and target and never deleting an existing target prior to atomic replacement.
pub fn write_private_json_atomic<T: Serialize>(
    path: &Path,
    expected_uid: u32,
    value: &T,
) -> Result<(), PatmatError> {
    write_private_json_atomic_with_replacer(path, expected_uid, value, replace_file_atomic)
}

fn write_private_json_atomic_with_replacer<T, F>(
    path: &Path,
    expected_uid: u32,
    value: &T,
    replace_fn: F,
) -> Result<(), PatmatError>
where
    T: Serialize,
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let parent = path.parent().ok_or_else(|| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("no parent directory for {}", path.display()),
        )
        .with_stage("daemon")
    })?;
    ensure_private_dir(parent, expected_uid)?;

    #[cfg(windows)]
    {
        // Verify any existing target is a non-reparse regular file with strict owner-only DACL
        // bound to its opened handle (returns Ok(None) when absent).
        let _ = patmat::sys_windows::open_existing_private_file_windows(path, "daemon")?;
    }
    #[cfg(not(windows))]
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
    }

    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("serialize {}: {e}", path.display()),
        )
        .with_stage("daemon")
    })?;
    bytes.push(b'\n');
    if (bytes.len() as u64) > MAX_STATE_JSON_BYTES {
        return Err(PatmatError::new(
            ErrorCode::InternalError,
            format!(
                "serialized {} ({} bytes) exceeds max state JSON size ({MAX_STATE_JSON_BYTES} bytes)",
                path.display(),
                bytes.len()
            ),
        )
        .with_stage("daemon"));
    }

    let tmp_name = format!(
        ".{}.tmp.{}.{}.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("state"),
        std::process::id(),
        crate::sys::now_utc_ms(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let tmp_path = parent.join(tmp_name);
    #[cfg(unix)]
    {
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
        if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to write {}: {e}", tmp_path.display()),
            )
            .with_stage("daemon"));
        }
        drop(f);
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    let tmp_identity = patmat::sys_windows::write_private_file_exclusive_windows(
        &tmp_path, &bytes, true, "daemon",
    )?
    .identity;
    if let Err(e) = replace_fn(&tmp_path, path) {
        #[cfg(windows)]
        let _ = patmat_core::windows_file_identity::remove_regular_file_if_identity_matches(
            &tmp_path,
            Some(tmp_identity),
        );
        #[cfg(not(windows))]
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

fn serialized_json_line_len<T: Serialize>(value: &T) -> Option<u64> {
    serde_json::to_vec_pretty(value)
        .ok()
        .map(|b| (b.len() as u64).saturating_add(1))
}

fn truncate_utf8_chars(s: &mut String, max_chars: usize) {
    if let Some((idx, _)) = s.char_indices().nth(max_chars) {
        s.truncate(idx);
    }
}

/// Ensure a persisted [`QueueResumeGateRecord`] NEVER exceeds `max_bytes` (staying strictly within
/// [`read_private_json_readonly`]'s 256 KiB reader cap) while preserving 100% accurate
/// `running_count`, `queued_count`, `delivery_unknown_count`, `max_paused_queue_seq`,
/// `max_paused_notification_seq`, and `pending_notification_count`.
fn bound_queue_resume_gate_for_storage(rec: &mut QueueResumeGateRecord, max_bytes: u64) {
    if serialized_json_line_len(rec).is_some_and(|len| len <= max_bytes) {
        return;
    }

    if let Some(ref mut v) = rec.source_version {
        truncate_utf8_chars(v, 128);
    }
    if let Some(ref mut by) = rec.confirmed_by {
        truncate_utf8_chars(by, 128);
    }
    truncate_utf8_chars(&mut rec.pending_snapshot.source, 192);

    for item in &mut rec.pending_snapshot.items {
        truncate_utf8_chars(&mut item.task_id, 128);
        truncate_utf8_chars(&mut item.summary, 160);
        if let Some(ref mut t) = item.target {
            truncate_utf8_chars(t, 128);
        }
    }

    if serialized_json_line_len(rec).is_some_and(|len| len <= max_bytes) {
        return;
    }

    if !rec.pending_snapshot.source.ends_with(";items_truncated") {
        rec.pending_snapshot.source.push_str(";items_truncated");
    }

    let all_items = std::mem::take(&mut rec.pending_snapshot.items);
    let mut lo = 0usize;
    let mut hi = all_items.len();
    let mut best = 0usize;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        rec.pending_snapshot.items = all_items[..mid].to_vec();
        if serialized_json_line_len(rec).is_some_and(|len| len <= max_bytes) {
            best = mid;
            lo = mid.saturating_add(1);
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    rec.pending_snapshot.items = all_items.into_iter().take(best).collect();

    if !serialized_json_line_len(rec).is_some_and(|len| len <= max_bytes) {
        rec.pending_snapshot.items.clear();
        rec.pending_snapshot.source = "truncated".to_string();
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
        let Some(record) = read_private_json_readonly::<QueueResumeGateRecord>(
            &Self::path_in(state_dir),
            expected_uid,
        )?
        else {
            return Ok(None);
        };
        record.validate()?;
        Ok(Some(record))
    }

    /// Arm the pre-reinstall queue pause gate inside `state_dir` without following symlinks.
    #[cfg(all(test, unix))]
    pub fn arm(
        state_dir: &Path,
        expected_uid: u32,
        reason: QueuePauseReason,
        now_ms: i64,
        source_version: Option<String>,
        pending_snapshot: UninstallWorkSummary,
    ) -> Result<QueueResumeGateRecord, PatmatError> {
        Self::arm_with_cutoffs(
            state_dir,
            expected_uid,
            reason,
            now_ms,
            source_version,
            pending_snapshot,
            None,
            None,
            None,
        )
    }

    /// Arm the pre-reinstall queue pause gate with a `delivery_queue.seq` cutoff only
    /// (leaves `max_paused_notification_seq = None`, failing closed for notifications).
    #[cfg(all(test, unix))]
    pub fn arm_with_cutoff(
        state_dir: &Path,
        expected_uid: u32,
        reason: QueuePauseReason,
        now_ms: i64,
        source_version: Option<String>,
        pending_snapshot: UninstallWorkSummary,
        max_paused_queue_seq: Option<i64>,
    ) -> Result<QueueResumeGateRecord, PatmatError> {
        Self::arm_with_cutoffs(
            state_dir,
            expected_uid,
            reason,
            now_ms,
            source_version,
            pending_snapshot,
            max_paused_queue_seq,
            None,
            None,
        )
    }

    /// Arm the pre-reinstall queue pause gate with independent monotonic `delivery_queue.seq`
    /// and `notification_jobs.seq` cutoffs plus captured `pending_notification_count` so all
    /// pre-uninstall/reinstall queued items and pending notifications stay paused until explicit
    /// confirmation (FIX-05 × FIX-10). Automatically bounds `pending_snapshot.items` while
    /// preserving accurate counts and both cutoffs so the serialized gate NEVER exceeds
    /// `MAX_STATE_JSON_BYTES` (256 KiB).
    #[allow(clippy::too_many_arguments)]
    pub fn arm_with_cutoffs(
        state_dir: &Path,
        expected_uid: u32,
        reason: QueuePauseReason,
        now_ms: i64,
        source_version: Option<String>,
        pending_snapshot: UninstallWorkSummary,
        max_paused_queue_seq: Option<i64>,
        max_paused_notification_seq: Option<i64>,
        pending_notification_count: Option<usize>,
    ) -> Result<QueueResumeGateRecord, PatmatError> {
        let mut rec = QueueResumeGateRecord::armed_with_cutoffs(
            reason,
            now_ms,
            source_version,
            pending_snapshot,
            max_paused_queue_seq,
            max_paused_notification_seq,
            pending_notification_count,
        );
        rec.validate().map_err(|msg| {
            PatmatError::new(ErrorCode::InvalidArgument, msg).with_stage("daemon")
        })?;
        bound_queue_resume_gate_for_storage(&mut rec, QUEUE_GATE_MAX_ARM_BYTES);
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
        bound_queue_resume_gate_for_storage(&mut rec, MAX_STATE_JSON_BYTES);
        write_private_json_atomic(&Self::path_in(state_dir), expected_uid, &rec)?;
        Ok(Some(rec))
    }

    /// Persist a confirmed gate record atomically (used when an in-memory paused gate must be
    /// persisted as confirmed even if the on-disk file was absent).
    pub fn save_confirmed(
        state_dir: &Path,
        expected_uid: u32,
        record: &QueueResumeGateRecord,
    ) -> Result<QueueResumeGateRecord, PatmatError> {
        let mut rec = record.clone();
        rec.validate().map_err(|msg| {
            PatmatError::new(ErrorCode::InvalidArgument, msg).with_stage("daemon")
        })?;
        bound_queue_resume_gate_for_storage(&mut rec, MAX_STATE_JSON_BYTES);
        write_private_json_atomic(&Self::path_in(state_dir), expected_uid, &rec)?;
        Ok(rec)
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
        // P7 / FIX-12: Combine `kern.bootsessionuuid` with macOS BSM audit session ID (`ai_asid`
        // via `getaudit_addr`) so logout + re-login WITHOUT reboot produces a fresh login session
        // ID (allowing `--login-autostart` to wake a manually stopped daemon), while CLI and
        // launchd Aqua LaunchAgent within the same GUI login session observe the exact same ID.
        #[repr(C)]
        struct AuMask {
            am_success: u32,
            am_failure: u32,
        }
        #[repr(C)]
        struct AuTidAddr {
            at_port: u32,
            at_type: u32,
            at_addr: [u32; 4],
        }
        #[repr(C)]
        struct AuditInfoAddr {
            ai_auid: u32,
            ai_mask: AuMask,
            ai_termid: AuTidAddr,
            ai_asid: i32,
            ai_flags: u64,
        }
        unsafe extern "C" {
            fn getaudit_addr(
                auditinfo_addr: *mut AuditInfoAddr,
                length: libc::c_int,
            ) -> libc::c_int;
        }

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
        let boot_uuid = if rc == 0 && len > 0 {
            let slice = &buf[..len];
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            std::str::from_utf8(&slice[..end])
                .ok()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        } else {
            None
        };

        let mut audit = AuditInfoAddr {
            ai_auid: 0,
            ai_mask: AuMask {
                am_success: 0,
                am_failure: 0,
            },
            ai_termid: AuTidAddr {
                at_port: 0,
                at_type: 0,
                at_addr: [0; 4],
            },
            ai_asid: 0,
            ai_flags: 0,
        };
        let audit_rc = unsafe {
            getaudit_addr(
                &mut audit as *mut AuditInfoAddr,
                std::mem::size_of::<AuditInfoAddr>() as libc::c_int,
            )
        };
        let asid = (audit_rc == 0 && audit.ai_asid > 0).then_some(audit.ai_asid);

        match (boot_uuid, asid) {
            (Some(boot), Some(sid)) => return Some(format!("macos:{boot}:{sid}")),
            (Some(boot), None) => return Some(format!("macos:{boot}")),
            (None, Some(sid)) => return Some(format!("macos:asid:{sid}")),
            (None, None) => {}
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
/// the bounded tail of `logs/daemon.log` (zero writes, `O_NOFOLLOW | O_NONBLOCK`, bounded tail,
/// byte-safe UTF-8 slicing; S4 / FIX-11).
pub fn read_last_daemon_error_readonly(
    paths: &RuntimePaths,
    state_rec: Option<&ServiceLifecycleRecord>,
) -> Option<LastDaemonError> {
    if let Some(err) = state_rec.and_then(|r| r.last_error.clone()) {
        return Some(LastDaemonError::redacted(
            err.timestamp_ms,
            err.code,
            err.stage,
            err.method,
            &err.summary,
            err.next_step,
        ));
    }

    let log_path = paths.log_dir.join("daemon.log");
    #[cfg(windows)]
    let (mut file, len) = {
        let verified = patmat::sys_windows::open_existing_private_file_windows(&log_path, "daemon")
            .ok()
            .flatten()?;
        (verified.file, verified.inspected.file_size)
    };
    #[cfg(unix)]
    let (mut file, len) = {
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&log_path)
            .ok()?;
        let meta = f.metadata().ok()?;
        if !meta.file_type().is_file() || meta.uid() != paths.uid {
            return None;
        }
        (f, meta.len())
    };
    #[cfg(not(any(unix, windows)))]
    let (mut file, len) = {
        let meta = fs::symlink_metadata(&log_path).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        (fs::File::open(&log_path).ok()?, meta.len())
    };

    let sought_into_middle = len > MAX_DAEMON_LOG_TAIL_BYTES;
    if sought_into_middle {
        file.seek(SeekFrom::Start(len - MAX_DAEMON_LOG_TAIL_BYTES))
            .ok()?;
    }
    let mut raw_bytes = Vec::new();
    file.take(MAX_DAEMON_LOG_TAIL_BYTES)
        .read_to_end(&mut raw_bytes)
        .ok()?;
    let slice: &[u8] = if sought_into_middle {
        // Drop any partial UTF-8 sequence or half JSON line at the seek boundary.
        let pos = raw_bytes.iter().position(|&b| b == b'\n')?;
        &raw_bytes[pos + 1..]
    } else {
        &raw_bytes
    };
    let buf = String::from_utf8_lossy(slice);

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
    fn queue_gate_bounds_huge_snapshot_within_256kib_limit_and_rejects_oversized_writes_and_reads()
    {
        use patmat_core::service::{UninstallWorkCategory, UninstallWorkItem};

        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        // 1. Construct a huge snapshot (>500 KiB raw JSON) with exact counts.
        let mut items = Vec::new();
        for i in 0..3_000usize {
            items.push(UninstallWorkItem {
                task_id: format!("mgmt_{i:06}"),
                category: UninstallWorkCategory::Queued,
                target: Some(format!("herdr/main/worker-{i}@w1:p2")),
                summary: format!(
                    "[queued] management send_message item {i} with padding {}",
                    "x".repeat(80)
                ),
            });
        }
        let huge_summary = UninstallWorkSummary {
            running_count: 7,
            queued_count: 3_000,
            delivery_unknown_count: 2,
            items,
            source: "live_daemon_store".to_string(),
        };
        let armed = QueueResumeGateStore::arm_with_cutoff(
            &paths.state_dir,
            paths.uid,
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            Some("0.1.0".to_string()),
            huge_summary,
            Some(3_009),
        )
        .unwrap();

        let gate_path = QueueResumeGateStore::path_in(&paths.state_dir);
        let written_len = fs::metadata(&gate_path).unwrap().len();
        assert!(
            written_len <= MAX_STATE_JSON_BYTES,
            "written gate ({written_len}B) MUST NOT exceed MAX_STATE_JSON_BYTES ({MAX_STATE_JSON_BYTES}B)"
        );
        assert_eq!(armed.pending_snapshot.running_count, 7);
        assert_eq!(armed.pending_snapshot.queued_count, 3_000);
        assert_eq!(armed.pending_snapshot.delivery_unknown_count, 2);
        assert_eq!(armed.max_paused_queue_seq, Some(3_009));
        assert!(armed.pending_snapshot.items.len() < 3_000);
        assert!(armed.pending_snapshot.source.contains("items_truncated"));

        // Must round-trip cleanly through reader AND confirm_resume without exceeding 256 KiB!
        let loaded = QueueResumeGateStore::load_readonly(&paths.state_dir, paths.uid)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, armed);
        let confirmed = QueueResumeGateStore::confirm_resume(
            &paths.state_dir,
            paths.uid,
            1_700_000_050_000,
            "cli:explicit_user_confirm",
        )
        .unwrap()
        .unwrap();
        assert!(!confirmed.paused);
        assert_eq!(confirmed.pending_snapshot.queued_count, 3_000);
        assert!(fs::metadata(&gate_path).unwrap().len() <= MAX_STATE_JSON_BYTES);

        // 2. Direct `write_private_json_atomic` MUST reject any payload > 256 KiB before writing!
        let huge_path = paths.state_dir.join("oversized.json");
        let huge_val =
            serde_json::json!({ "blob": "a".repeat((MAX_STATE_JSON_BYTES as usize) + 1024) });
        let write_err = write_private_json_atomic(&huge_path, paths.uid, &huge_val).unwrap_err();
        assert!(write_err.message.contains("exceeds max state JSON size"));
        assert!(!huge_path.exists());

        // 3. Oversized / corrupt / unreadable gate files MUST return Err (not Ok(None))!
        fs::write(&gate_path, "x".repeat((MAX_STATE_JSON_BYTES as usize) + 16)).unwrap();
        let oversized_err =
            QueueResumeGateStore::load_readonly(&paths.state_dir, paths.uid).unwrap_err();
        assert!(oversized_err.contains("exceeds max size"));

        fs::write(&gate_path, "{corrupt json").unwrap();
        let corrupt_err =
            QueueResumeGateStore::load_readonly(&paths.state_dir, paths.uid).unwrap_err();
        assert!(corrupt_err.contains("invalid JSON"));

        #[cfg(unix)]
        {
            fs::write(&gate_path, "{}").unwrap();
            fs::set_permissions(&gate_path, fs::Permissions::from_mode(0o000)).unwrap();
            let perm_res = QueueResumeGateStore::load_readonly(&paths.state_dir, paths.uid);
            fs::set_permissions(&gate_path, fs::Permissions::from_mode(0o600)).unwrap();
            // Note: running as non-root denies read; root bypasses 0000 mode bits.
            if unsafe { libc::geteuid() } != 0 {
                assert!(perm_res.is_err(), "unreadable gate file must return Err");
            }
        }
    }

    #[test]
    fn queue_gate_arm_with_cutoffs_preserves_notification_cutoff_across_truncation_and_legacy_read()
    {
        use patmat_core::service::{UninstallWorkCategory, UninstallWorkItem};

        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        // 1. Huge snapshot (>500 KiB) armed with independent queue & notification cutoffs keeps
        //    both cutoffs and `pending_notification_count` intact after truncation and confirm.
        let mut items = Vec::new();
        for i in 0..3_000usize {
            items.push(UninstallWorkItem {
                task_id: format!("notif_trunc_{i:06}"),
                category: UninstallWorkCategory::Queued,
                target: Some(format!("herdr/main/worker-{i}@w1:p2")),
                summary: format!("[queued] padding {}", "y".repeat(80)),
            });
        }
        let huge_summary = UninstallWorkSummary {
            running_count: 1,
            queued_count: 3_000,
            delivery_unknown_count: 0,
            items,
            source: "live_daemon_store".to_string(),
        };
        let armed = QueueResumeGateStore::arm_with_cutoffs(
            &paths.state_dir,
            paths.uid,
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            Some("0.1.0".to_string()),
            huge_summary,
            Some(3_009),
            Some(77),
            Some(4),
        )
        .unwrap();

        let gate_path = QueueResumeGateStore::path_in(&paths.state_dir);
        assert!(fs::metadata(&gate_path).unwrap().len() <= MAX_STATE_JSON_BYTES);
        assert_eq!(armed.max_paused_queue_seq, Some(3_009));
        assert_eq!(armed.max_paused_notification_seq, Some(77));
        assert_eq!(armed.pending_notification_count, Some(4));
        assert_eq!(armed.paused_notification_cutoff(), Some(Some(77)));

        let loaded = QueueResumeGateStore::load_readonly(&paths.state_dir, paths.uid)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, armed);

        let confirmed = QueueResumeGateStore::confirm_resume(
            &paths.state_dir,
            paths.uid,
            1_700_000_050_000,
            "cli:explicit_user_confirm",
        )
        .unwrap()
        .unwrap();
        assert!(!confirmed.paused);
        assert_eq!(confirmed.max_paused_notification_seq, Some(77));
        assert_eq!(confirmed.pending_notification_count, Some(4));
        assert_eq!(confirmed.paused_notification_cutoff(), None);
        assert!(fs::metadata(&gate_path).unwrap().len() <= MAX_STATE_JSON_BYTES);

        // 2. Confirmed-empty `(Some(0), Some(0), Some(0))` round-trips cleanly.
        let empty = QueueResumeGateStore::arm_with_cutoffs(
            &paths.state_dir,
            paths.uid,
            QueuePauseReason::UninstallPreservedData,
            1_700_000_060_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary::default(),
            Some(0),
            Some(0),
            Some(0),
        )
        .unwrap();
        let loaded_empty = QueueResumeGateStore::load_readonly(&paths.state_dir, paths.uid)
            .unwrap()
            .unwrap();
        assert_eq!(loaded_empty, empty);
        assert!(loaded_empty.is_confirmed_empty_all());
        assert!(!loaded_empty.has_pending_old_work_to_confirm());

        // 3. Legacy gate JSON on disk without `max_paused_notification_seq` loads fail-closed.
        let legacy_json = r#"{
            "schema_version": 1,
            "paused": true,
            "reason": "uninstall_preserved_data",
            "paused_at_ms": 1700000070000,
            "requires_user_confirmation": true,
            "unknown_deliveries_remain_isolated": true,
            "pending_snapshot": {
                "running_count": 0,
                "queued_count": 0,
                "delivery_unknown_count": 0,
                "source": "legacy"
            },
            "max_paused_queue_seq": 0
        }"#;
        fs::write(&gate_path, legacy_json).unwrap();
        let legacy_loaded = QueueResumeGateStore::load_readonly(&paths.state_dir, paths.uid)
            .unwrap()
            .unwrap();
        assert_eq!(legacy_loaded.max_paused_queue_seq, Some(0));
        assert_eq!(legacy_loaded.max_paused_notification_seq, None);
        assert_eq!(legacy_loaded.paused_notification_cutoff(), Some(None));
        assert!(legacy_loaded.has_pending_old_work_to_confirm());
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

#[cfg(test)]
mod atomic_replace_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn write_private_json_atomic_preserves_existing_queue_resume_gate_on_replace_failure() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        let uid = crate::paths::effective_uid();
        ensure_private_dir(&state_dir, uid).unwrap();

        // 1. Arm a paused queue-resume-gate.json with explicit cutoffs.
        let armed = QueueResumeGateStore::arm_with_cutoffs(
            &state_dir,
            uid,
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary {
                running_count: 1,
                queued_count: 3,
                delivery_unknown_count: 0,
                items: Vec::new(),
                source: "unit".to_string(),
            },
            Some(42),
            Some(9),
            Some(2),
        )
        .unwrap();
        let gate_path = QueueResumeGateStore::path_in(&state_dir);
        assert!(armed.paused);
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&gate_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        #[cfg(windows)]
        patmat::sys_windows::verify_owner_only_path(&gate_path, "daemon").unwrap();

        // 2. Simulate an atomic-replace failure while attempting to overwrite the gate.
        //    The existing paused gate file MUST remain intact (never deleted pre-rename into a
        //    fail-open NotFound window), and the temp file MUST be cleaned up.
        let mut attempted_unpause = armed.clone();
        attempted_unpause.paused = false;
        let err = write_private_json_atomic_with_replacer(
            &gate_path,
            uid,
            &attempted_unpause,
            |_src, _dst| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected replace failure",
                ))
            },
        )
        .expect_err("injected replace failure must return error");
        assert_eq!(err.code, ErrorCode::DaemonUnavailable);

        let preserved = QueueResumeGateStore::load_readonly(&state_dir, uid)
            .unwrap()
            .expect("existing queue-resume-gate.json must survive replace failure");
        assert!(preserved.paused);
        assert_eq!(preserved.max_paused_queue_seq, Some(42));
        assert_eq!(preserved.max_paused_notification_seq, Some(9));
        assert_eq!(preserved.pending_notification_count, Some(2));

        let stray_temps: Vec<_> = fs::read_dir(&state_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            stray_temps.is_empty(),
            "failed atomic replace must clean up temp file: {stray_temps:?}"
        );

        // 3. Real atomic replace overwrites the existing gate cleanly without stray temps.
        let confirmed = QueueResumeGateStore::confirm_resume(
            &state_dir,
            uid,
            1_700_000_050_000,
            "unit:explicit_confirm",
        )
        .unwrap()
        .unwrap();
        assert!(!confirmed.paused);
        assert_eq!(confirmed.max_paused_queue_seq, Some(42));
        #[cfg(windows)]
        patmat::sys_windows::verify_owner_only_path(&gate_path, "daemon").unwrap();

        let stray_after: Vec<_> = fs::read_dir(&state_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(stray_after.is_empty());
    }

    fn write_raw_private_gate_file(gate_path: &Path, raw: &str) {
        #[cfg(unix)]
        {
            fs::write(gate_path, raw).unwrap();
            fs::set_permissions(gate_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(windows)]
        {
            let _ = fs::remove_file(gate_path);
            patmat::sys_windows::write_private_file_exclusive_windows(
                gate_path,
                raw.as_bytes(),
                true,
                "daemon",
            )
            .unwrap();
        }
    }

    #[test]
    fn negative_queue_or_notification_cutoff_routes_to_load_failed_conservative_pause() {
        use crate::daemon::handlers::control::notification_cutoff_from_gate_state;
        use crate::daemon::state::{DaemonState, QueueResumeGateState};
        use patmat_core::service::DaemonStartMode;

        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        let rt_dir = dir.path().join("rt");
        let uid = crate::paths::effective_uid();
        ensure_private_dir(&state_dir, uid).unwrap();
        ensure_private_dir(&rt_dir, uid).unwrap();

        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: state_dir.join("logs"),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: rt_dir.join("d.sock"),
            state_dir: state_dir.clone(),
            runtime_dir: rt_dir,
            test_mode: true,
            uid,
        };
        let gate_path = QueueResumeGateStore::path_in(&state_dir);

        // 1. Both negative `max_paused_queue_seq` and negative `max_paused_notification_seq`
        //    (whether `paused` is true or false) MUST fail `load_readonly` and enter `LoadFailed`
        //    conservative pause (`Some(None)` on both queue & notification cutoffs).
        for (field, bad_val, paused) in [
            ("max_paused_queue_seq", "-1", true),
            ("max_paused_queue_seq", "-9223372036854775808", true),
            ("max_paused_queue_seq", "-1", false),
            ("max_paused_notification_seq", "-1", true),
            ("max_paused_notification_seq", "-42", false),
        ] {
            let raw = format!(
                r#"{{
                    "schema_version": 1,
                    "paused": {paused},
                    "reason": "uninstall_preserved_data",
                    "paused_at_ms": 1700000000000,
                    "requires_user_confirmation": true,
                    "unknown_deliveries_remain_isolated": true,
                    "pending_snapshot": {{
                        "running_count": 0,
                        "queued_count": 0,
                        "delivery_unknown_count": 0,
                        "source": "tampered"
                    }},
                    "{field}": {bad_val}
                }}"#
            );
            write_raw_private_gate_file(&gate_path, &raw);

            let load_err = QueueResumeGateStore::load_readonly(&state_dir, uid)
                .expect_err("negative cutoff must fail QueueResumeGateStore::load_readonly");
            assert!(
                load_err.contains("non-negative") || load_err.contains("must be >= 0"),
                "unexpected error for {field}={bad_val}: {load_err}"
            );

            // Mirror daemon startup routing (`daemon/mod.rs:454-489`): Err -> LoadFailed!
            let gate_state = QueueResumeGateState::LoadFailed { reason: load_err };
            assert_eq!(
                notification_cutoff_from_gate_state(&gate_state),
                Some(None),
                "LoadFailed must conservatively pause all notifications"
            );

            let store = patmat_store::Store::open(&state_dir, 1_700_000_000_000).unwrap();
            let exec_env = HostExecEnv::resolve("", None, None, false);
            let daemon_state = DaemonState::new(
                "d_neg_cutoff".to_string(),
                1_700_000_000_000,
                paths.clone(),
                store,
                exec_env,
            )
            .with_lifecycle_context(
                1,
                DaemonStartMode::ExplicitStart,
                None,
                None,
                gate_state,
                Vec::new(),
            );
            assert!(
                daemon_state.is_queue_paused_pending_confirm(),
                "LoadFailed must keep daemon paused pending confirmation"
            );
            assert_eq!(
                daemon_state.queue_resume_gate_cutoff(),
                Some(None),
                "LoadFailed must conservatively pause all queued items"
            );
            assert!(daemon_state.queue_resume_gate().is_none());

            // confirm_resume MUST also refuse while the negative-cutoff gate file is on disk.
            assert!(
                QueueResumeGateStore::confirm_resume(&state_dir, uid, 1_700_000_010_000, "user")
                    .is_err()
            );
        }

        // 2. Programmatic persistence entrypoints ALSO reject negative cutoffs before writing.
        let arm_err = QueueResumeGateStore::arm_with_cutoffs(
            &state_dir,
            uid,
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            None,
            UninstallWorkSummary::default(),
            Some(-1),
            Some(0),
            Some(0),
        )
        .expect_err("arm_with_cutoffs must reject negative queue cutoff");
        assert_eq!(arm_err.code, ErrorCode::InvalidArgument);

        let arm_notif_err = QueueResumeGateStore::arm_with_cutoffs(
            &state_dir,
            uid,
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            None,
            UninstallWorkSummary::default(),
            Some(0),
            Some(-5),
            Some(0),
        )
        .expect_err("arm_with_cutoffs must reject negative notification cutoff");
        assert_eq!(arm_notif_err.code, ErrorCode::InvalidArgument);

        let mut bad_confirmed = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            None,
            UninstallWorkSummary::default(),
            Some(-3),
            Some(0),
            Some(0),
        );
        bad_confirmed.confirm_resume(1_700_000_010_000, "user");
        assert_eq!(
            QueueResumeGateStore::save_confirmed(&state_dir, uid, &bad_confirmed)
                .expect_err("save_confirmed must reject negative cutoff")
                .code,
            ErrorCode::InvalidArgument
        );

        // 3. Valid existing private gate file remains readable across platforms.
        let valid = QueueResumeGateStore::arm_with_cutoffs(
            &state_dir,
            uid,
            QueuePauseReason::UninstallPreservedData,
            1_700_000_020_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary::default(),
            Some(12),
            Some(7),
            Some(1),
        )
        .unwrap();
        let loaded = QueueResumeGateStore::load_readonly(&state_dir, uid)
            .unwrap()
            .expect("valid private gate file must load cleanly");
        assert_eq!(loaded, valid);

        // 4. Native Windows: broad ACL or NTFS junction on queue-resume-gate.json fails closed
        //    during handle-bound read (routing uniformly into LoadFailed).
        #[cfg(windows)]
        {
            use std::process::Command;

            let icacls = Command::new("icacls")
                .args([gate_path.to_str().unwrap(), "/grant", "*S-1-1-0:R"])
                .output();
            if icacls.is_ok_and(|out| out.status.success()) {
                assert!(
                    QueueResumeGateStore::load_readonly(&state_dir, uid).is_err(),
                    "broad-ACL queue-resume-gate.json must fail closed"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn s4_read_last_daemon_error_readonly_rejects_symlink_and_bounds_tail_utf8_safely() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let rt_dir = tmp.path().join("rt");
        let log_dir = state_dir.join("logs");
        fs::create_dir_all(&log_dir).unwrap();
        fs::create_dir_all(&rt_dir).unwrap();
        let uid = crate::paths::effective_uid();
        let paths = RuntimePaths {
            daemon_lock: state_dir.join("daemon.lock"),
            spawn_lock: state_dir.join("spawn.lock"),
            log_dir: log_dir.clone(),
            backups_dir: state_dir.join("backups"),
            credentials_dir: state_dir.join("credentials"),
            config_dir: state_dir.join("config"),
            socket_path: rt_dir.join("d.sock"),
            state_dir,
            runtime_dir: rt_dir,
            test_mode: true,
            uid,
        };
        let log_path = log_dir.join("daemon.log");

        // 1. Symlinked daemon.log MUST fail closed (returns None, never follows symlink!).
        let outside = tmp.path().join("outside-secret.log");
        fs::write(
            &outside,
            r#"{"timestamp":1700000000000,"error_code":"secret_leaked","method":"ask","stage":"daemon"}"#,
        )
        .unwrap();
        symlink(&outside, &log_path).unwrap();
        assert!(
            read_last_daemon_error_readonly(&paths, None).is_none(),
            "symlinked daemon.log must never be read"
        );
        fs::remove_file(&log_path).unwrap();

        // 2. Oversized daemon.log with multi-byte UTF-8 characters near tail boundary reads safely
        //    within MAX_DAEMON_LOG_TAIL_BYTES and extracts the sanitized final JSON error entry!
        let mut big = String::new();
        for _ in 0..3_000 {
            big.push_str("{\"msg\":\"日志信息测试填充行 multi-byte-utf8-padding-0123456789\"}\n");
        }
        big.push_str(
            "{\"timestamp\":1700000000123,\"error_code\":\"\\u001b[31mfinal_bounded_failure\\u001b[0m\",\"method\":\"ask\",\"stage\":\"daemon\"}\n",
        );
        fs::write(&log_path, &big).unwrap();
        let found = read_last_daemon_error_readonly(&paths, None)
            .expect("must extract bounded tail error from large UTF-8 daemon.log");
        assert!(found.summary.contains("final_bounded_failure"));
        assert!(!found.summary.contains("[31m"));
        assert!(!found.summary.contains('\x1b'));
        assert!(!found.code.contains("[31m"));
    }
}
