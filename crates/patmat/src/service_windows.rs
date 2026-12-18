//! Windows per-user login startup item registration, ownership verification, passive zero-wake
//! inspection, and selective uninstall (Issue #51; ADR 0004, ADR 0009, Q23, Q31).
//!
//! Design invariants:
//! - Uses a per-user Startup folder launcher (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\patmat-daemon.cmd`)
//!   tagged with an explicit installation ownership header (`patmat-install-id`, `patmat-install-root`,
//!   `patmat-executable`). Requires zero administrator elevation and works cleanly in isolated user
//!   profiles.
//! - Manual `patmat daemon stop` exits `0` and is NEVER immediately relaunched (the launcher invokes
//!   `start "" /B "<exe>" daemon run --login-autostart` once with zero restart loop, and the daemon
//!   suppresses same-logon-session `--login-autostart` via Windows `AuthenticationId` LUID).
//! - Passive inspection (`probe_windows_login_item_readonly`) is strictly read-only and zero-wake:
//!   never creates directories, never spawns subprocesses, and never starts the daemon.
//! - Selective uninstall removes ONLY the startup item (and optional HKCU `Run` entry) verified to
//!   belong to THIS exact installation and unmodified by the user; foreign or user-edited startup
//!   entries are preserved untouched.

use std::fs;
use std::path::{Path, PathBuf};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::ids::hex;
use patmat_core::service::{
    LoginAutostartStatus, LoginItemState, ServiceInstallPlan, ServiceManagerKind,
    ServiceUnitPolicy, TargetPlatform,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sys_windows::normalize_windows_key_path;

/// Ownership marker written at the top of every patmat-managed Windows login startup `.cmd`.
pub const WINDOWS_LOGIN_ITEM_MARKER: &str = "REM patmat-managed-login-item: v1";
pub const WINDOWS_LOGIN_ITEM_INSTALL_ID_PREFIX: &str = "REM patmat-install-id: ";
pub const WINDOWS_LOGIN_ITEM_INSTALL_ROOT_PREFIX: &str = "REM patmat-install-root: ";
pub const WINDOWS_LOGIN_ITEM_EXECUTABLE_PREFIX: &str = "REM patmat-executable: ";
pub const WINDOWS_LOGIN_ITEM_DISABLED_MARKER: &str = "REM patmat-login-autostart: disabled";

/// Per-user Windows Registry Run subkey (`HKCU\...`) for optional ownership-scoped cleanup.
pub const WINDOWS_HKCU_RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// Filename of the per-user Startup folder login launcher.
pub const WINDOWS_STARTUP_LAUNCHER_FILENAME: &str = "patmat-daemon.cmd";

/// Deterministic 16-hex installation ownership ID derived from the normalized install root path.
pub fn compute_windows_install_id(install_root: &Path) -> String {
    let norm = normalize_windows_key_path(install_root);
    let mut hasher = Sha256::new();
    hasher.update(b"patmat-win-install-id-v1\0");
    hasher.update(norm.as_bytes());
    let digest = hex(&hasher.finalize());
    digest[..16].to_string()
}

/// Ownership-scoped HKCU `Run` value name (`PatmatDaemon-<install_id>`) so multiple installs or
/// user-managed Run entries never collide.
pub fn windows_hkcu_run_value_name(install_root: &Path) -> String {
    format!("PatmatDaemon-{}", compute_windows_install_id(install_root))
}

/// Reject batch-file control/injection metacharacters in paths embedded into `patmat-daemon.cmd`.
pub fn validate_windows_cmd_path(path: &str) -> Result<(), String> {
    if path.trim().is_empty() {
        return Err("Windows executable or install path must not be empty".to_string());
    }
    const FORBIDDEN: &[char] = &['\r', '\n', '\0', '"', '&', '|', '<', '>', '^', '%', '!'];
    if let Some(ch) = path.chars().find(|c| FORBIDDEN.contains(c)) {
        return Err(format!(
            "refusing unsafe character {:?} in Windows startup launcher path '{path}'",
            ch
        ));
    }
    Ok(())
}

/// Render a deterministic, credential-free Windows Startup folder `.cmd` launcher tagged with
/// installation ownership metadata.
pub fn render_windows_login_item_cmd(
    install_root: &Path,
    executable_path: &str,
    enable_login_autostart: bool,
) -> Result<String, String> {
    let root_str = install_root.to_string_lossy();
    validate_windows_cmd_path(&root_str)?;
    validate_windows_cmd_path(executable_path)?;
    let install_id = compute_windows_install_id(install_root);

    if enable_login_autostart {
        Ok(format!(
            "@echo off\r\n\
             {WINDOWS_LOGIN_ITEM_MARKER}\r\n\
             {WINDOWS_LOGIN_ITEM_INSTALL_ID_PREFIX}{install_id}\r\n\
             {WINDOWS_LOGIN_ITEM_INSTALL_ROOT_PREFIX}{root_str}\r\n\
             {WINDOWS_LOGIN_ITEM_EXECUTABLE_PREFIX}{executable_path}\r\n\
             REM Manual `patmat daemon stop` exits 0 and is never relaunched automatically.\r\n\
             start \"\" /B \"{executable_path}\" daemon run --login-autostart\r\n"
        ))
    } else {
        Ok(format!(
            "@echo off\r\n\
             {WINDOWS_LOGIN_ITEM_MARKER}\r\n\
             {WINDOWS_LOGIN_ITEM_INSTALL_ID_PREFIX}{install_id}\r\n\
             {WINDOWS_LOGIN_ITEM_INSTALL_ROOT_PREFIX}{root_str}\r\n\
             {WINDOWS_LOGIN_ITEM_EXECUTABLE_PREFIX}{executable_path}\r\n\
             {WINDOWS_LOGIN_ITEM_DISABLED_MARKER}\r\n\
             REM Login auto-start disabled (--no-login-autostart); daemon starts on demand.\r\n"
        ))
    }
}

/// Parsed ownership metadata extracted from a `patmat-daemon.cmd` login item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedWindowsLoginItem {
    pub managed: bool,
    pub install_id: Option<String>,
    pub install_root: Option<String>,
    pub executable: Option<String>,
    pub has_login_autostart_command: bool,
    pub explicitly_disabled: bool,
    pub has_unsafe_restart_loop: bool,
}

/// Parse a Windows Startup `.cmd` file strictly read-only without executing it.
pub fn parse_windows_login_item(raw: &str) -> ParsedWindowsLoginItem {
    let mut managed = false;
    let mut install_id = None;
    let mut install_root = None;
    let mut executable = None;
    let mut has_login_autostart_command = false;
    let mut explicitly_disabled = false;
    let mut has_unsafe_restart_loop = false;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line == WINDOWS_LOGIN_ITEM_MARKER {
            managed = true;
            continue;
        }
        if let Some(id) = line.strip_prefix(WINDOWS_LOGIN_ITEM_INSTALL_ID_PREFIX) {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                install_id = Some(trimmed.to_string());
            }
            continue;
        }
        if let Some(root) = line.strip_prefix(WINDOWS_LOGIN_ITEM_INSTALL_ROOT_PREFIX) {
            let trimmed = root.trim();
            if !trimmed.is_empty() {
                install_root = Some(trimmed.to_string());
            }
            continue;
        }
        if let Some(exe) = line.strip_prefix(WINDOWS_LOGIN_ITEM_EXECUTABLE_PREFIX) {
            let trimmed = exe.trim();
            if !trimmed.is_empty() {
                executable = Some(trimmed.to_string());
            }
            continue;
        }
        if line == WINDOWS_LOGIN_ITEM_DISABLED_MARKER {
            explicitly_disabled = true;
            continue;
        }

        let lower = line.to_ascii_lowercase();
        if !lower.starts_with("rem ") && !lower.starts_with("::") {
            if lower.contains("goto ")
                || lower.starts_with("goto:")
                || lower.contains("for /l")
                || lower.contains("while ")
            {
                has_unsafe_restart_loop = true;
            }
            if lower.contains("daemon run --login-autostart") || lower.contains("--login-autostart")
            {
                has_login_autostart_command = true;
            }
        }
    }

    ParsedWindowsLoginItem {
        managed,
        install_id,
        install_root,
        executable,
        has_login_autostart_command,
        explicitly_disabled,
        has_unsafe_restart_loop,
    }
}

/// Strictly read-only, zero-wake passive inspection of a Windows login startup item `.cmd`.
pub fn probe_windows_login_item_readonly(unit_path: &Path) -> LoginAutostartStatus {
    let unit_str = unit_path.to_string_lossy().into_owned();
    let meta = match fs::symlink_metadata(unit_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return LoginAutostartStatus {
                platform: TargetPlatform::WindowsX64,
                manager: ServiceManagerKind::WindowsLoginItem,
                state: LoginItemState::NotInstalled,
                enabled: false,
                unit_path: Some(unit_str),
                restart_on_failure_only: true,
                summary: format!(
                    "windows_login_item login auto-start item is not installed yet ({}).",
                    unit_path.display()
                ),
                next_step: Some(
                    "Run `patmat install` (or `install.ps1`) to register the per-user Windows login startup item."
                        .to_string(),
                ),
            };
        }
        Err(e) => {
            return LoginAutostartStatus {
                platform: TargetPlatform::WindowsX64,
                manager: ServiceManagerKind::WindowsLoginItem,
                state: LoginItemState::Degraded,
                enabled: false,
                unit_path: Some(unit_str),
                restart_on_failure_only: false,
                summary: format!(
                    "cannot inspect Windows login startup item {}: {e}",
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
            platform: TargetPlatform::WindowsX64,
            manager: ServiceManagerKind::WindowsLoginItem,
            state: LoginItemState::Degraded,
            enabled: false,
            unit_path: Some(unit_str),
            restart_on_failure_only: false,
            summary: format!(
                "Windows login startup item {} is a symlink or non-regular file",
                unit_path.display()
            ),
            next_step: Some(format!(
                "Replace {} with a regular startup launcher generated by `patmat install`.",
                unit_path.display()
            )),
        };
    }

    let raw = match fs::read_to_string(unit_path) {
        Ok(s) => s,
        Err(e) => {
            return LoginAutostartStatus {
                platform: TargetPlatform::WindowsX64,
                manager: ServiceManagerKind::WindowsLoginItem,
                state: LoginItemState::Degraded,
                enabled: false,
                unit_path: Some(unit_str),
                restart_on_failure_only: false,
                summary: format!("failed to read {}: {e}", unit_path.display()),
                next_step: Some(format!("Check readability of {}.", unit_path.display())),
            };
        }
    };

    let parsed = parse_windows_login_item(&raw);
    if parsed.has_unsafe_restart_loop {
        return LoginAutostartStatus {
            platform: TargetPlatform::WindowsX64,
            manager: ServiceManagerKind::WindowsLoginItem,
            state: LoginItemState::Degraded,
            enabled: false,
            unit_path: Some(unit_str),
            restart_on_failure_only: false,
            summary: format!(
                "Windows login startup item {} contains an auto-restart loop that would relaunch after manual `patmat daemon stop`",
                unit_path.display()
            ),
            next_step: Some(
                "Reinstall the login startup item via `patmat install` so manual `daemon stop` pauses scheduling."
                    .to_string(),
            ),
        };
    }

    if parsed.explicitly_disabled && !parsed.has_login_autostart_command {
        return LoginAutostartStatus {
            platform: TargetPlatform::WindowsX64,
            manager: ServiceManagerKind::WindowsLoginItem,
            state: LoginItemState::Disabled,
            enabled: false,
            unit_path: Some(unit_str),
            restart_on_failure_only: true,
            summary: format!(
                "Windows login startup item {} is installed with login auto-start disabled (on-demand mode)",
                unit_path.display()
            ),
            next_step: Some(
                "Run `patmat install` without `--no-login-autostart` to enable login auto-start."
                    .to_string(),
            ),
        };
    }

    if parsed.has_login_autostart_command {
        let ownership_note = if parsed.managed {
            "owned by patmat; manual stop does not relaunch"
        } else {
            "present without patmat ownership header; manual stop does not relaunch"
        };
        return LoginAutostartStatus {
            platform: TargetPlatform::WindowsX64,
            manager: ServiceManagerKind::WindowsLoginItem,
            state: if parsed.managed {
                LoginItemState::Enabled
            } else {
                LoginItemState::Unmanaged
            },
            enabled: true,
            unit_path: Some(unit_str),
            restart_on_failure_only: true,
            summary: format!(
                "Windows login startup item enabled ({}; {ownership_note})",
                unit_path.display()
            ),
            next_step: (!parsed.managed).then(|| {
                "Run `patmat install` to tag the Windows login startup item with installation ownership."
                    .to_string()
            }),
        };
    }

    LoginAutostartStatus {
        platform: TargetPlatform::WindowsX64,
        manager: ServiceManagerKind::WindowsLoginItem,
        state: LoginItemState::Degraded,
        enabled: false,
        unit_path: Some(unit_str),
        restart_on_failure_only: true,
        summary: format!(
            "Windows login startup item {} is missing `daemon run --login-autostart`",
            unit_path.display()
        ),
        next_step: Some("Reinstall the login startup item via `patmat install`.".to_string()),
    }
}

/// Decision produced by the selective Windows login startup item uninstall guard (Issue #51 AC4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum WindowsLoginItemRemovalDecision {
    NotPresent,
    RemoveOwned { install_id: String, sha256: String },
    PreserveForeignOrModified { reason: String },
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Evaluate whether `unit_path` belongs exclusively to THIS installation and is unmodified so
/// uninstall removes ONLY its own login startup item (never foreign installs or user edits).
pub fn evaluate_windows_login_item_removal(
    unit_path: &Path,
    expected_install_root: &Path,
    expected_executable: &Path,
    recorded_sha256: Option<&str>,
) -> WindowsLoginItemRemovalDecision {
    let meta = match fs::symlink_metadata(unit_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return WindowsLoginItemRemovalDecision::NotPresent;
        }
        Err(e) => {
            return WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
                reason: format!("cannot inspect {}: {e}", unit_path.display()),
            };
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
            reason: format!(
                "{} is a symlink or non-regular file (refusing removal)",
                unit_path.display()
            ),
        };
    }
    let bytes = match fs::read(unit_path) {
        Ok(b) => b,
        Err(e) => {
            return WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
                reason: format!("cannot read {}: {e}", unit_path.display()),
            };
        }
    };
    let actual_sha = sha256_bytes_hex(&bytes);
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        return WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
            reason: format!(
                "{} is not valid UTF-8 (preserved as unmanaged user file)",
                unit_path.display()
            ),
        };
    };

    let parsed = parse_windows_login_item(raw);
    let expected_id = compute_windows_install_id(expected_install_root);
    if !parsed.managed {
        return WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
            reason: format!(
                "{} lacks patmat installation ownership header (preserved unchanged)",
                unit_path.display()
            ),
        };
    }
    if parsed.install_id.as_deref() != Some(expected_id.as_str()) {
        return WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
            reason: format!(
                "{} belongs to a different patmat installation (found id={}, expected id={expected_id}; preserved unchanged)",
                unit_path.display(),
                parsed.install_id.as_deref().unwrap_or("none")
            ),
        };
    }
    if let Some(ref found_exe) = parsed.executable {
        if normalize_windows_key_path(Path::new(found_exe))
            != normalize_windows_key_path(expected_executable)
        {
            return WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
                reason: format!(
                    "{} points to a different executable ({found_exe}); preserved unchanged",
                    unit_path.display()
                ),
            };
        }
    } else {
        return WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
            reason: format!(
                "{} is missing executable ownership tag; preserved unchanged",
                unit_path.display()
            ),
        };
    }
    if let Some(expected_sha) = recorded_sha256 {
        if actual_sha != expected_sha {
            return WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
                reason: format!(
                    "{} was modified after installation (SHA-256 mismatch); preserved unchanged",
                    unit_path.display()
                ),
            };
        }
    }

    WindowsLoginItemRemovalDecision::RemoveOwned {
        install_id: expected_id,
        sha256: actual_sha,
    }
}

/// Decision for selective ownership-checked HKCU `Run` registry value cleanup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum WindowsHkcuRunDecision {
    RemoveOwned,
    Preserve { reason: String },
}

/// Verify that an HKCU `Software\Microsoft\Windows\CurrentVersion\Run` value name and data belong
/// strictly to THIS installation before removing it.
pub fn evaluate_hkcu_run_value_removal(
    value_name: &str,
    value_data: &str,
    expected_install_root: &Path,
    expected_executable: &Path,
) -> WindowsHkcuRunDecision {
    let expected_name = windows_hkcu_run_value_name(expected_install_root);
    if !value_name.eq_ignore_ascii_case(&expected_name) {
        return WindowsHkcuRunDecision::Preserve {
            reason: format!(
                "HKCU Run value '{value_name}' does not match this installation's value name '{expected_name}'"
            ),
        };
    }
    let norm_data = value_data.replace('\\', "/").to_ascii_lowercase();
    let norm_exe = normalize_windows_key_path(expected_executable);
    if !norm_data.contains(&norm_exe) || !norm_data.contains("daemon run --login-autostart") {
        return WindowsHkcuRunDecision::Preserve {
            reason: format!(
                "HKCU Run value '{value_name}' command does not match this installation's executable and --login-autostart invocation"
            ),
        };
    }
    WindowsHkcuRunDecision::RemoveOwned
}

/// Build a [`ServiceInstallPlan`] for `TargetPlatform::WindowsX64` using tagged ownership preview.
pub fn build_windows_service_install_plan(
    install_root: &Path,
    executable_path: &str,
    home: &Path,
    service_dir_override: Option<&Path>,
    enable_login_autostart: bool,
) -> ServiceInstallPlan {
    let unit_path = resolve_windows_login_unit_path(home, service_dir_override);
    let policy = ServiceUnitPolicy {
        run_at_login: enable_login_autostart,
        ..ServiceUnitPolicy::default()
    };
    let preview =
        render_windows_login_item_cmd(install_root, executable_path, enable_login_autostart)
            .unwrap_or_else(|_| {
                policy.render_unit_preview(TargetPlatform::WindowsX64, executable_path)
            });
    ServiceInstallPlan {
        platform: TargetPlatform::WindowsX64,
        service_manager: ServiceManagerKind::WindowsLoginItem,
        include_service: true,
        login_autostart_enabled: enable_login_autostart,
        unit_path: unit_path.to_string_lossy().into_owned(),
        action: if enable_login_autostart {
            "install_windows_login_item".to_string()
        } else {
            "install_windows_on_demand_only".to_string()
        },
        policy,
        registration_owner: "windows_startup_login_item_v1".to_string(),
        unit_preview: preview,
    }
}

/// Resolve the Windows Startup folder unit path (`patmat-daemon.cmd`), honoring an isolated
/// `service_dir_override` for tests.
pub fn resolve_windows_login_unit_path(
    home: &Path,
    service_dir_override: Option<&Path>,
) -> PathBuf {
    if let Some(dir) = service_dir_override {
        return dir.join(WINDOWS_STARTUP_LAUNCHER_FILENAME);
    }
    home.join(TargetPlatform::WindowsX64.default_service_unit_rel_path())
}

/// Outcome of installing or updating a Windows login startup item atomically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledWindowsLoginItem {
    pub unit_path: PathBuf,
    pub install_id: String,
    pub content_sha256: String,
    pub created_new: bool,
}

/// Atomically write the owned Windows login startup `.cmd` file, refusing symlinks at target and
/// refusing to overwrite a foreign installation's or user-modified startup item without ownership.
pub fn install_windows_login_item(
    unit_path: &Path,
    install_root: &Path,
    executable_path: &str,
    enable_login_autostart: bool,
) -> Result<InstalledWindowsLoginItem, PatmatError> {
    let content =
        render_windows_login_item_cmd(install_root, executable_path, enable_login_autostart)
            .map_err(|msg| PatmatError::new(ErrorCode::InstallFailed, msg).with_stage("install"))?;

    let mut created_new = true;
    match fs::symlink_metadata(unit_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(PatmatError::new(
                    ErrorCode::InstallFailed,
                    format!(
                        "refusing to overwrite symlink or non-regular Windows startup entry {}",
                        unit_path.display()
                    ),
                )
                .with_stage("install"));
            }
            let existing = fs::read_to_string(unit_path).unwrap_or_default();
            let parsed = parse_windows_login_item(&existing);
            let expected_id = compute_windows_install_id(install_root);
            if !parsed.managed || parsed.install_id.as_deref() != Some(expected_id.as_str()) {
                return Err(PatmatError::new(
                    ErrorCode::InstallFailed,
                    format!(
                        "existing Windows startup entry {} is not owned by this patmat installation (install_id={expected_id}); refusing overwrite",
                        unit_path.display()
                    ),
                )
                .with_stage("install"));
            }
            created_new = false;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(PatmatError::new(
                ErrorCode::InstallFailed,
                format!("cannot inspect {}: {e}", unit_path.display()),
            )
            .with_stage("install"));
        }
    }

    let parent = unit_path.parent().ok_or_else(|| {
        PatmatError::new(
            ErrorCode::InstallFailed,
            format!("no parent directory for {}", unit_path.display()),
        )
        .with_stage("install")
    })?;
    fs::create_dir_all(parent).map_err(|e| {
        PatmatError::new(
            ErrorCode::InstallFailed,
            format!(
                "failed to create Startup directory {}: {e}",
                parent.display()
            ),
        )
        .with_stage("install")
    })?;

    let tmp_path = parent.join(format!(
        ".{WINDOWS_STARTUP_LAUNCHER_FILENAME}.tmp.{}",
        std::process::id()
    ));
    fs::write(&tmp_path, content.as_bytes()).map_err(|e| {
        PatmatError::new(
            ErrorCode::InstallFailed,
            format!(
                "failed to write temp startup item {}: {e}",
                tmp_path.display()
            ),
        )
        .with_stage("install")
    })?;
    if let Err(e) = fs::rename(&tmp_path, unit_path) {
        // Windows `MoveFile` may fail if target exists; fall back to replace after validating non-symlink.
        #[cfg(windows)]
        {
            let _ = fs::remove_file(unit_path);
            if let Err(e2) = fs::rename(&tmp_path, unit_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(PatmatError::new(
                    ErrorCode::InstallFailed,
                    format!(
                        "failed to install startup item {}: {e2}",
                        unit_path.display()
                    ),
                )
                .with_stage("install"));
            }
        }
        #[cfg(not(windows))]
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(PatmatError::new(
                ErrorCode::InstallFailed,
                format!(
                    "failed to rename temp startup item into {}: {e}",
                    unit_path.display()
                ),
            )
            .with_stage("install"));
        }
    }

    Ok(InstalledWindowsLoginItem {
        unit_path: unit_path.to_path_buf(),
        install_id: compute_windows_install_id(install_root),
        content_sha256: sha256_bytes_hex(content.as_bytes()),
        created_new,
    })
}

/// Selectively remove a Windows login startup item ONLY if verified owned by THIS installation and
/// unmodified by the user.
pub fn uninstall_windows_login_item_selective(
    unit_path: &Path,
    expected_install_root: &Path,
    expected_executable: &Path,
    recorded_sha256: Option<&str>,
) -> Result<WindowsLoginItemRemovalDecision, PatmatError> {
    let decision = evaluate_windows_login_item_removal(
        unit_path,
        expected_install_root,
        expected_executable,
        recorded_sha256,
    );
    if let WindowsLoginItemRemovalDecision::RemoveOwned { .. } = decision {
        fs::remove_file(unit_path).map_err(|e| {
            PatmatError::new(
                ErrorCode::InstallFailed,
                format!(
                    "failed to remove owned Windows login item {}: {e}",
                    unit_path.display()
                ),
            )
            .with_stage("uninstall")
        })?;
    }
    Ok(decision)
}

/// Optional native HKCU `Run` registry cleanup on Windows, strictly gated by ownership check
/// (`evaluate_hkcu_run_value_removal`) so foreign or user-created Run values are NEVER removed.
#[cfg(windows)]
pub fn cleanup_owned_hkcu_run_value(
    expected_install_root: &Path,
    expected_executable: &Path,
) -> Result<WindowsHkcuRunDecision, PatmatError> {
    use std::ffi::c_void;
    use std::ptr;

    use crate::sys_windows::to_wide_null;

    const HKEY_CURRENT_USER: *mut c_void = 0x8000_0001usize as *mut c_void;
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            h_key: *mut c_void,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut *mut c_void,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: *mut c_void,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegDeleteValueW(h_key: *mut c_void, lp_value_name: *const u16) -> i32;
        fn RegCloseKey(h_key: *mut c_void) -> i32;
    }

    struct OwnedRegKey(*mut c_void);
    impl Drop for OwnedRegKey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    let subkey_w = to_wide_null(WINDOWS_HKCU_RUN_SUBKEY);
    let mut hkey: *mut c_void = ptr::null_mut();
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_READ | KEY_SET_VALUE,
            &raw mut hkey,
        )
    };
    if open_rc == ERROR_FILE_NOT_FOUND {
        return Ok(WindowsHkcuRunDecision::Preserve {
            reason: "HKCU Run key not present".to_string(),
        });
    }
    if open_rc != 0 || hkey.is_null() {
        return Err(PatmatError::new(
            ErrorCode::InstallFailed,
            format!("RegOpenKeyExW(HKCU\\...\\Run) failed (win32 error {open_rc})"),
        )
        .with_stage("uninstall"));
    }
    let key = OwnedRegKey(hkey);

    let value_name = windows_hkcu_run_value_name(expected_install_root);
    let value_name_w = to_wide_null(&value_name);
    let mut reg_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let q_rc = unsafe {
        RegQueryValueExW(
            key.0,
            value_name_w.as_ptr(),
            ptr::null_mut(),
            &raw mut reg_type,
            ptr::null_mut(),
            &raw mut byte_len,
        )
    };
    if q_rc == ERROR_FILE_NOT_FOUND {
        return Ok(WindowsHkcuRunDecision::Preserve {
            reason: format!("HKCU Run value '{value_name}' is not present"),
        });
    }
    if q_rc != 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) || byte_len == 0 {
        return Ok(WindowsHkcuRunDecision::Preserve {
            reason: format!("HKCU Run value '{value_name}' is not a readable REG_SZ string"),
        });
    }
    let mut raw_bytes = vec![0u8; byte_len as usize];
    let q2_rc = unsafe {
        RegQueryValueExW(
            key.0,
            value_name_w.as_ptr(),
            ptr::null_mut(),
            &raw mut reg_type,
            raw_bytes.as_mut_ptr(),
            &raw mut byte_len,
        )
    };
    if q2_rc != 0 {
        return Ok(WindowsHkcuRunDecision::Preserve {
            reason: format!("failed to read HKCU Run value '{value_name}' (error {q2_rc})"),
        });
    }
    let wide: Vec<u16> = raw_bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&w| w != 0)
        .collect();
    let value_data = String::from_utf16_lossy(&wide);
    let decision = evaluate_hkcu_run_value_removal(
        &value_name,
        &value_data,
        expected_install_root,
        expected_executable,
    );
    if decision == WindowsHkcuRunDecision::RemoveOwned {
        let del_rc = unsafe { RegDeleteValueW(key.0, value_name_w.as_ptr()) };
        if del_rc != 0 && del_rc != ERROR_FILE_NOT_FOUND {
            return Err(PatmatError::new(
                ErrorCode::InstallFailed,
                format!("RegDeleteValueW('{value_name}') failed (win32 error {del_rc})"),
            )
            .with_stage("uninstall"));
        }
    }
    Ok(decision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn windows_login_item_install_probe_and_selective_uninstall_protect_foreign_and_edited_entries()
    {
        let dir = TempDir::new().unwrap();
        let startup_dir = dir.path().join("Startup");
        let unit_path = startup_dir.join(WINDOWS_STARTUP_LAUNCHER_FILENAME);
        let install_a = Path::new(r"C:\Users\Alice\pat-mat");
        let exe_a = Path::new(r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe");
        let install_b = Path::new(r"C:\Users\Alice\pat-mat-other");
        let exe_b = Path::new(r"C:\Users\Alice\pat-mat-other\bin\patmat-rs.exe");

        // 1. Missing item -> NotInstalled (zero-write)
        let absent = probe_windows_login_item_readonly(&unit_path);
        assert_eq!(absent.state, LoginItemState::NotInstalled);
        assert!(!startup_dir.exists());

        // 2. Install owned item -> Enabled, restart_on_failure_only=true
        let installed =
            install_windows_login_item(&unit_path, install_a, &exe_a.to_string_lossy(), true)
                .unwrap();
        assert!(installed.created_new);
        let active = probe_windows_login_item_readonly(&unit_path);
        assert_eq!(active.state, LoginItemState::Enabled);
        assert!(active.enabled);
        assert!(active.restart_on_failure_only);

        // 3. Another installation MUST NOT remove install_a's startup item!
        let foreign_dec =
            uninstall_windows_login_item_selective(&unit_path, install_b, exe_b, None).unwrap();
        assert!(matches!(
            foreign_dec,
            WindowsLoginItemRemovalDecision::PreserveForeignOrModified { .. }
        ));
        assert!(unit_path.exists());

        // 4. User-modified startup item MUST NOT be deleted when digest mismatches!
        let mut modified = fs::read_to_string(&unit_path).unwrap();
        modified.push_str("REM custom user note\r\n");
        fs::write(&unit_path, modified).unwrap();
        let mod_dec = uninstall_windows_login_item_selective(
            &unit_path,
            install_a,
            exe_a,
            Some(&installed.content_sha256),
        )
        .unwrap();
        assert!(matches!(
            mod_dec,
            WindowsLoginItemRemovalDecision::PreserveForeignOrModified { .. }
        ));
        assert!(unit_path.exists());

        // 5. Reinstall exact owned content & selectively uninstall -> removed cleanly!
        let refreshed =
            install_windows_login_item(&unit_path, install_a, &exe_a.to_string_lossy(), true)
                .unwrap();
        assert!(!refreshed.created_new);
        let removed = uninstall_windows_login_item_selective(
            &unit_path,
            install_a,
            exe_a,
            Some(&refreshed.content_sha256),
        )
        .unwrap();
        assert!(matches!(
            removed,
            WindowsLoginItemRemovalDecision::RemoveOwned { .. }
        ));
        assert!(!unit_path.exists());
    }

    #[test]
    fn windows_login_item_probe_flags_restart_loop_as_degraded_and_disabled_mode_as_disabled() {
        let dir = TempDir::new().unwrap();
        let unit = dir.path().join("patmat-daemon.cmd");

        // Unsafe restart loop would override manual `daemon stop` -> Degraded
        fs::write(
            &unit,
            "@echo off\r\n:loop\r\npatmat-rs.exe daemon run --login-autostart\r\ngoto loop\r\n",
        )
        .unwrap();
        let degraded = probe_windows_login_item_readonly(&unit);
        assert_eq!(degraded.state, LoginItemState::Degraded);
        assert!(!degraded.restart_on_failure_only);

        // Disabled mode -> Disabled
        let disabled_cmd = render_windows_login_item_cmd(
            Path::new(r"C:\Users\Alice\pat-mat"),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
            false,
        )
        .unwrap();
        fs::write(&unit, disabled_cmd).unwrap();
        let disabled = probe_windows_login_item_readonly(&unit);
        assert_eq!(disabled.state, LoginItemState::Disabled);
        assert!(!disabled.enabled);
    }

    #[test]
    fn hkcu_run_cleanup_removes_only_matching_owned_entry() {
        let root_a = Path::new(r"C:\Users\Alice\pat-mat");
        let exe_a = Path::new(r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe");
        let name_a = windows_hkcu_run_value_name(root_a);

        assert_eq!(
            evaluate_hkcu_run_value_removal(
                &name_a,
                r#""C:\Users\Alice\pat-mat\bin\patmat-rs.exe" daemon run --login-autostart"#,
                root_a,
                exe_a,
            ),
            WindowsHkcuRunDecision::RemoveOwned
        );

        // Unrelated user startup entry preserved
        assert!(matches!(
            evaluate_hkcu_run_value_removal(
                "OneDrive",
                r#""C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background"#,
                root_a,
                exe_a,
            ),
            WindowsHkcuRunDecision::Preserve { .. }
        ));

        // Different patmat install preserved
        assert!(matches!(
            evaluate_hkcu_run_value_removal(
                &name_a,
                r#""C:\Other\pat-mat\bin\patmat-rs.exe" daemon run --login-autostart"#,
                root_a,
                exe_a,
            ),
            WindowsHkcuRunDecision::Preserve { .. }
        ));
    }
}
