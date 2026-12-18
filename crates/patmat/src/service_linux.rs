//! Linux `systemd --user` service management (`patmatd.service`) for `linux-x64` and
//! `linux-arm64` (Issue #50; ADR 0004, ADR 0009, Q7, Q23, Q31).
//!
//! Guarantees:
//! - Generates credential-free `patmatd.service` unit files with `Restart=on-failure`,
//!   `SuccessExitStatus=0`, `UMask=0077`, `KillMode=process` (so independent Main Agents and
//!   detached `dsh-bridge` ACP execution processes survive `daemon stop`, `daemon restart`, and
//!   upgrades!), `TimeoutStopSec=65`, and optional `[Install]\nWantedBy=default.target` for
//!   login auto-start.
//! - Strictly read-only, zero-wake passive inspection (`inspect_systemd_unit_readonly`) that
//!   NEVER invokes `systemctl`, NEVER creates directories, and detects unsafe `Restart=always`,
//!   symlinked units, missing directives, and dangling `default.target.wants/patmatd.service`.
//! - Selective ownership-checked uninstall: removes `patmatd.service` and disables login
//!   auto-start ONLY when installer-owned & unmodified, preserving user-edited unit files and
//!   personal data (`~/.config/patmat`, `~/.local/state/patmat`) unless `--purge-data` is passed.
//! - Pluggable [`SystemdCtlRunner`] seam so install, enable, disable, reload, upgrade handoff,
//!   bus-unavailable degradation, and selective uninstall are deterministically tested on every OS.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::service::{
    LoginAutostartStatus, LoginItemState, ServiceInstallPlan, ServiceManagerKind,
    ServiceUnitPolicy, TargetPlatform,
};

use crate::install::config::sha256_hex;
use crate::paths::RuntimePaths;
use crate::service::ServiceManagerBackend;

/// Canonical systemd user service unit filename on Linux (`linux-x64` and `linux-arm64`).
pub const SYSTEMD_USER_UNIT_NAME: &str = "patmatd.service";

/// Legacy unit filename checked during passive diagnostics/cleanup hints if present.
#[allow(dead_code)] // Used by Linux diagnostics and migration checks.
pub const LEGACY_SYSTEMD_UNIT_NAME: &str = "patmat.service";

/// Escape an executable path for a double-quoted systemd `ExecStart=` argument.
/// Rejects empty strings, NUL bytes, newlines, and control characters fail-closed.
pub fn escape_systemd_exec_arg(raw: &str) -> Result<String, String> {
    patmat_core::service::escape_systemd_exec_arg(raw)
}

/// Render the canonical, credential-free Linux `systemd --user` unit file (`patmatd.service`).
pub fn render_systemd_unit(
    executable_path: &str,
    policy: &ServiceUnitPolicy,
) -> Result<String, String> {
    let escaped = escape_systemd_exec_arg(executable_path)?;
    let install_section = if policy.run_at_login {
        "\n[Install]\nWantedBy=default.target\n"
    } else {
        ""
    };
    let unit = format!(
        "# Managed by patmat install (Linux systemd --user service)\n\
         # Credentials are never stored in service definitions.\n\
         [Unit]\n\
         Description=patmat per-user resident collaboration daemon\n\
         After=default.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart=\"{escaped}\" daemon run --login-autostart\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         SuccessExitStatus=0\n\
         UMask=0077\n\
         KillMode=process\n\
         TimeoutStopSec=65\n\
         {install_section}"
    );
    Ok(unit)
}

/// Strictly read-only, zero-wake passive inspection of a Linux `systemd --user` unit file
/// (`patmatd.service`) and any companion `default.target.wants/patmatd.service` symlink.
/// NEVER invokes `systemctl`, NEVER creates directories, and NEVER mutates files.
pub fn inspect_systemd_unit_readonly(
    unit_path: &Path,
    platform: TargetPlatform,
) -> LoginAutostartStatus {
    let manager = ServiceManagerKind::SystemdUser;
    let unit_str = unit_path.to_string_lossy().into_owned();

    let meta = match fs::symlink_metadata(unit_path) {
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
                    "systemd_user login auto-start unit is not installed yet ({}).",
                    unit_path.display()
                ),
                next_step: Some(
                    "Run `patmat install` to install and enable `patmatd.service` under `systemd --user`."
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
                    "cannot inspect systemd_user unit {}: {e}",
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
                "systemd user unit {} is a symlink or non-regular file",
                unit_path.display()
            ),
            next_step: Some(format!(
                "Replace {} with a regular unit file generated by `patmat install`.",
                unit_path.display()
            )),
        };
    }

    let raw = match fs::read_to_string(unit_path) {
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

    let restart_always = raw.lines().any(|l| l.trim() == "Restart=always");
    let restart_on_failure = raw.lines().any(|l| l.trim() == "Restart=on-failure");
    let has_exec_start = raw
        .lines()
        .any(|l| l.trim().starts_with("ExecStart=") && l.trim().len() > "ExecStart=".len());
    let wanted_login = raw.lines().any(|l| l.trim() == "WantedBy=default.target");

    if restart_always {
        return LoginAutostartStatus {
            platform,
            manager,
            state: LoginItemState::Degraded,
            enabled: false,
            unit_path: Some(unit_str),
            restart_on_failure_only: false,
            summary: format!(
                "systemd user unit {} sets Restart=always, which would relaunch after manual `patmat daemon stop`",
                unit_path.display()
            ),
            next_step: Some(
                "Set `Restart=on-failure`, `SuccessExitStatus=0`, and `KillMode=process` (or rerun `patmat install`)."
                    .to_string(),
            ),
        };
    }

    if !restart_on_failure || !has_exec_start {
        return LoginAutostartStatus {
            platform,
            manager,
            state: LoginItemState::Degraded,
            enabled: false,
            unit_path: Some(unit_str),
            restart_on_failure_only: restart_on_failure,
            summary: format!(
                "systemd user unit {} is missing required ExecStart or Restart=on-failure directives",
                unit_path.display()
            ),
            next_step: Some("Regenerate the systemd user unit via `patmat install`.".to_string()),
        };
    }

    // Check companion `default.target.wants/<unit>` symlink passively: `WantedBy=default.target`
    // alone is only configuration intent, not evidence that `systemctl --user enable` is active.
    let expected_wants_link = unit_path
        .parent()
        .zip(unit_path.file_name())
        .map(|(parent, fname)| parent.join("default.target.wants").join(fname));
    let mut wants_valid = false;
    if let Some(ref wants_link) = expected_wants_link {
        match fs::symlink_metadata(wants_link) {
            Ok(wmeta) => {
                if !wmeta.file_type().is_symlink() {
                    return LoginAutostartStatus {
                        platform,
                        manager,
                        state: LoginItemState::Degraded,
                        enabled: false,
                        unit_path: Some(unit_str),
                        restart_on_failure_only: true,
                        summary: format!(
                            "systemd wants entry {} is not a symlink",
                            wants_link.display()
                        ),
                        next_step: Some(
                            "Re-enable via `systemctl --user enable patmatd.service`.".into(),
                        ),
                    };
                }
                let resolved_wants = fs::canonicalize(wants_link).ok();
                let resolved_unit = fs::canonicalize(unit_path).ok();
                if resolved_wants.is_none() || resolved_wants != resolved_unit {
                    return LoginAutostartStatus {
                        platform,
                        manager,
                        state: LoginItemState::Degraded,
                        enabled: false,
                        unit_path: Some(unit_str),
                        restart_on_failure_only: true,
                        summary: format!(
                            "systemd wants symlink {} is dangling or points to a different unit",
                            wants_link.display()
                        ),
                        next_step: Some(
                            "Re-enable via `systemctl --user reenable patmatd.service`.".into(),
                        ),
                    };
                }
                wants_valid = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return LoginAutostartStatus {
                    platform,
                    manager,
                    state: LoginItemState::Degraded,
                    enabled: false,
                    unit_path: Some(unit_str),
                    restart_on_failure_only: true,
                    summary: format!(
                        "cannot inspect systemd wants entry {}: {e}",
                        wants_link.display()
                    ),
                    next_step: Some(format!(
                        "Check permissions on {} and rerun `patmat doctor --no-start`.",
                        wants_link.display()
                    )),
                };
            }
        }
    }

    match (wanted_login, wants_valid) {
        (true, true) => LoginAutostartStatus {
            platform,
            manager,
            state: LoginItemState::Enabled,
            enabled: true,
            unit_path: Some(unit_str),
            restart_on_failure_only: true,
            summary: format!(
                "systemd user login auto-start enabled ({}; default.target.wants symlink verified, Restart=on-failure, KillMode=process)",
                unit_path.display()
            ),
            next_step: None,
        },
        (false, true) => LoginAutostartStatus {
            platform,
            manager,
            state: LoginItemState::Degraded,
            enabled: false,
            unit_path: Some(unit_str),
            restart_on_failure_only: true,
            summary: format!(
                "systemd user unit {} lacks WantedBy=default.target while enable symlink {} still exists",
                unit_path.display(),
                expected_wants_link
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "default.target.wants/patmatd.service".to_string())
            ),
            next_step: Some(
                "Run `systemctl --user disable patmatd.service` or rerun `patmat install` to reconcile."
                    .to_string(),
            ),
        },
        (true, false) => LoginAutostartStatus {
            platform,
            manager,
            state: LoginItemState::Disabled,
            enabled: false,
            unit_path: Some(unit_str),
            restart_on_failure_only: true,
            summary: format!(
                "systemd user unit {} declares WantedBy=default.target, but login auto-start is not confirmed enabled (no enable symlink at {})",
                unit_path.display(),
                expected_wants_link
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "default.target.wants/patmatd.service".to_string())
            ),
            next_step: Some(
                "Run `systemctl --user enable patmatd.service` (or rerun `patmat install`) to enable login auto-start."
                    .to_string(),
            ),
        },
        (false, false) => LoginAutostartStatus {
            platform,
            manager,
            state: LoginItemState::Disabled,
            enabled: false,
            unit_path: Some(unit_str),
            restart_on_failure_only: true,
            summary: format!(
                "systemd user unit {} is installed in on-demand mode (login auto-start disabled)",
                unit_path.display()
            ),
            next_step: Some(
                "Run `patmat install` without `--no-login-autostart` to enable login auto-start."
                    .to_string(),
            ),
        },
    }
}

/// Strictly read-only Linux login-session identifier combining `/proc/sys/kernel/random/boot_id`
/// with the user's `systemd/private` manager socket `(dev, ino)` when present.
///
/// Identical across daemon and CLI processes within the same user login session (suppressing
/// immediate service-manager relaunch after manual `patmat daemon stop`), while changing on BOTH
/// user re-login (new `systemd --user` instance) AND machine reboot (new `boot_id`).
pub fn resolve_linux_login_session_id(
    boot_id_path: &Path,
    systemd_private_sock: Option<&Path>,
) -> Option<String> {
    let boot_id = fs::read_to_string(boot_id_path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    if let Some(sock_path) = systemd_private_sock {
        if let Ok(meta) = fs::symlink_metadata(sock_path) {
            return Some(format!("boot:{boot_id}:sd:{}:{}", meta.dev(), meta.ino()));
        }
    }
    Some(format!("boot:{boot_id}"))
}

#[cfg(target_os = "linux")]
pub fn current_linux_login_session_id() -> Option<String> {
    let uid = crate::paths::effective_uid();
    let sd_sock = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|d| PathBuf::from(d).join("systemd/private"))
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}/systemd/private")));
    resolve_linux_login_session_id(Path::new("/proc/sys/kernel/random/boot_id"), Some(&sd_sock))
}

/// Outcome of one `systemctl --user <args>` invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemdCmdResult {
    pub ok: bool,
    #[allow(dead_code)] // Inspected by tests and diagnostics.
    pub status_code: Option<i32>,
    #[allow(dead_code)] // Inspected by tests and diagnostics.
    pub stdout: String,
    pub stderr: String,
    pub bus_unavailable: bool,
}

/// Injectable `systemctl --user` execution seam for deterministic cross-host lifecycle testing.
pub trait SystemdCtlRunner {
    fn run_user_systemctl(&self, args: &[&str]) -> SystemdCmdResult;
}

/// Real OS `systemctl --user` runner (used on Linux hosts during `install`/`uninstall`/upgrade).
#[allow(dead_code)] // Constructed on Linux install/uninstall and upgrade handoff paths.
pub struct OsSystemdCtlRunner;

impl SystemdCtlRunner for OsSystemdCtlRunner {
    fn run_user_systemctl(&self, args: &[&str]) -> SystemdCmdResult {
        let bin = ["/usr/bin/systemctl", "/bin/systemctl"]
            .into_iter()
            .map(Path::new)
            .find(|p| {
                fs::metadata(p)
                    .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
                    .unwrap_or(false)
            });
        let Some(systemctl) = bin else {
            return SystemdCmdResult {
                ok: false,
                status_code: None,
                stdout: String::new(),
                stderr: "systemctl not found".to_string(),
                bus_unavailable: true,
            };
        };
        let out = match Command::new(systemctl)
            .arg("--user")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                return SystemdCmdResult {
                    ok: false,
                    status_code: None,
                    stdout: String::new(),
                    stderr: format!("failed executing systemctl --user: {e}"),
                    bus_unavailable: true,
                };
            }
        };
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let lower = stderr.to_ascii_lowercase();
        let bus_unavailable = !out.status.success()
            && (lower.contains("failed to connect to bus")
                || lower.contains("system has not been booted with systemd")
                || lower.contains("no medium found")
                || lower.contains("failed to connect to user scope bus"));
        SystemdCmdResult {
            ok: out.status.success(),
            status_code: out.status.code(),
            stdout,
            stderr,
            bus_unavailable,
        }
    }
}

/// Outcome of installing or updating `patmatd.service` under `systemd --user`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemdInstallOutcome {
    pub unit_path: PathBuf,
    pub unit_sha256: String,
    pub login_autostart_enabled: bool,
    pub systemctl_applied: bool,
    pub warnings: Vec<String>,
}

/// Outcome of uninstalling `patmatd.service`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemdUninstallOutcome {
    pub unit_path: PathBuf,
    pub removed_unit: bool,
    pub removed_wants_symlink: bool,
    pub preserved_user_modified: bool,
    pub systemctl_applied: bool,
    pub warnings: Vec<String>,
}

/// Outcome of reloading `systemd --user` after an upgrade.
#[allow(dead_code)] // Used by Linux upgrade handoff flows and unit tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemdUpgradeHandoffOutcome {
    pub daemon_reloaded: bool,
    pub bus_unavailable: bool,
    pub warning: Option<String>,
}

fn write_unit_file_atomic(unit_path: &Path, content: &str) -> Result<(), PatmatError> {
    let parent = unit_path.parent().ok_or_else(|| {
        PatmatError::new(
            ErrorCode::InstallFailed,
            format!(
                "systemd unit {} has no parent directory",
                unit_path.display()
            ),
        )
        .with_stage("install")
    })?;
    if let Ok(pmeta) = fs::symlink_metadata(parent) {
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err(PatmatError::new(
                ErrorCode::InstallFailed,
                format!(
                    "refusing symlinked or non-directory systemd user unit dir {}",
                    parent.display()
                ),
            )
            .with_stage("install"));
        }
    } else {
        fs::create_dir_all(parent).map_err(|e| {
            PatmatError::new(
                ErrorCode::InstallFailed,
                format!(
                    "failed to create systemd user unit dir {}: {e}",
                    parent.display()
                ),
            )
            .with_stage("install")
        })?;
    }

    if let Ok(meta) = fs::symlink_metadata(unit_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PatmatError::new(
                ErrorCode::InstallFailed,
                format!(
                    "refusing symlinked or non-regular systemd unit {}",
                    unit_path.display()
                ),
            )
            .with_stage("install"));
        }
    }

    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        unit_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(SYSTEMD_USER_UNIT_NAME),
        std::process::id(),
        crate::sys::now_utc_ms()
    );
    let tmp_path = parent.join(tmp_name);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::InstallFailed,
                format!(
                    "failed to create temp systemd unit {}: {e}",
                    tmp_path.display()
                ),
            )
            .with_stage("install")
        })?;
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PatmatError::new(
            ErrorCode::InstallFailed,
            format!("failed to write systemd unit {}: {e}", tmp_path.display()),
        )
        .with_stage("install"));
    }
    drop(f);
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644));
    if let Err(e) = fs::rename(&tmp_path, unit_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PatmatError::new(
            ErrorCode::InstallFailed,
            format!(
                "failed to install systemd unit {}: {e}",
                unit_path.display()
            ),
        )
        .with_stage("install"));
    }
    Ok(())
}

/// Concrete Linux `systemd --user` service manager implementing [`ServiceManagerBackend`].
pub struct SystemdUserServiceManager {
    platform: TargetPlatform,
}

impl SystemdUserServiceManager {
    /// Construct a `systemd --user` backend for the current Linux architecture (`linux-x64` or
    /// `linux-arm64`), or default cleanly to `LinuxX64` if constructed in cross-host tests.
    #[allow(dead_code)] // Used by Linux installer and cross-host tests.
    pub fn current() -> Self {
        let platform = match TargetPlatform::current() {
            Some(p @ (TargetPlatform::LinuxX64 | TargetPlatform::LinuxArm64)) => p,
            _ => TargetPlatform::LinuxX64,
        };
        Self { platform }
    }

    #[allow(dead_code)] // Used by target-explicit unit tests for linux-x64 and linux-arm64.
    pub fn for_linux_target(platform: TargetPlatform) -> Result<Self, String> {
        match platform {
            TargetPlatform::LinuxX64 | TargetPlatform::LinuxArm64 => Ok(Self { platform }),
            other => Err(format!(
                "SystemdUserServiceManager only supports linux-x64 and linux-arm64 (got {other})"
            )),
        }
    }

    /// Atomically install or update `patmatd.service` and synchronize `systemctl --user`.
    pub fn install_or_update_unit(
        &self,
        unit_path: &Path,
        executable_path: &str,
        enable_login_autostart: bool,
        runner: &dyn SystemdCtlRunner,
    ) -> Result<SystemdInstallOutcome, PatmatError> {
        let policy = ServiceUnitPolicy {
            run_at_login: enable_login_autostart,
            ..ServiceUnitPolicy::default()
        };
        let rendered = render_systemd_unit(executable_path, &policy)
            .map_err(|msg| PatmatError::new(ErrorCode::InstallFailed, msg).with_stage("install"))?;
        write_unit_file_atomic(unit_path, &rendered)?;
        let unit_sha256 = sha256_hex(rendered.as_bytes());

        let mut warnings = Vec::new();
        let reload = runner.run_user_systemctl(&["daemon-reload"]);
        let mut systemctl_applied = reload.ok;
        if reload.bus_unavailable {
            systemctl_applied = false;
            warnings.push(format!(
                "systemd --user bus unavailable while installing {}; unit file was written, run `systemctl --user daemon-reload && systemctl --user {} {}` inside your login session.",
                unit_path.display(),
                if enable_login_autostart { "enable" } else { "disable" },
                SYSTEMD_USER_UNIT_NAME
            ));
        } else if !reload.ok {
            systemctl_applied = false;
            warnings.push(format!(
                "`systemctl --user daemon-reload` failed ({}); verify systemd user session and rerun.",
                reload.stderr.trim()
            ));
        } else if enable_login_autostart {
            let en = runner.run_user_systemctl(&["enable", SYSTEMD_USER_UNIT_NAME]);
            if !en.ok {
                systemctl_applied = false;
                warnings.push(format!(
                    "`systemctl --user enable {SYSTEMD_USER_UNIT_NAME}` failed ({}); rerun inside your user session.",
                    en.stderr.trim()
                ));
            }
        } else {
            // Best-effort disable when user explicitly chose `--no-login-autostart`.
            let dis = runner.run_user_systemctl(&["disable", SYSTEMD_USER_UNIT_NAME]);
            if !dis.ok && !dis.stderr.to_ascii_lowercase().contains("does not exist") {
                warnings.push(format!(
                    "`systemctl --user disable {SYSTEMD_USER_UNIT_NAME}` reported: {}",
                    dis.stderr.trim()
                ));
            }
        }

        Ok(SystemdInstallOutcome {
            unit_path: unit_path.to_path_buf(),
            unit_sha256,
            login_autostart_enabled: enable_login_autostart,
            systemctl_applied,
            warnings,
        })
    }

    /// Cleanly disable and remove `patmatd.service` ONLY when installer-owned & unmodified.
    /// Preserves user-edited units and never touches personal data (`~/.config/patmat`,
    /// `~/.local/state/patmat`).
    pub fn uninstall_unit(
        &self,
        unit_path: &Path,
        owned_and_unmodified: bool,
        runner: &dyn SystemdCtlRunner,
    ) -> Result<SystemdUninstallOutcome, PatmatError> {
        let mut warnings = Vec::new();
        if !owned_and_unmodified {
            return Ok(SystemdUninstallOutcome {
                unit_path: unit_path.to_path_buf(),
                removed_unit: false,
                removed_wants_symlink: false,
                preserved_user_modified: fs::symlink_metadata(unit_path).is_ok(),
                systemctl_applied: false,
                warnings,
            });
        }

        let dis = runner.run_user_systemctl(&["disable", SYSTEMD_USER_UNIT_NAME]);
        let mut systemctl_applied = dis.ok;
        if dis.bus_unavailable {
            systemctl_applied = false;
            warnings.push(
                "systemd --user bus unavailable during uninstall; unit file will be cleaned locally (run `systemctl --user daemon-reload` on next login)."
                    .to_string(),
            );
        }

        let mut removed_wants_symlink = false;
        if let (Some(parent), Some(fname)) = (unit_path.parent(), unit_path.file_name()) {
            let wants_link = parent.join("default.target.wants").join(fname);
            if let Ok(wmeta) = fs::symlink_metadata(&wants_link) {
                if wmeta.file_type().is_symlink() {
                    let expected_rel = format!("../{}", fname.to_string_lossy());
                    let points_to_unit = fs::canonicalize(&wants_link).ok()
                        == fs::canonicalize(unit_path).ok()
                        || fs::read_link(&wants_link)
                            .ok()
                            .is_some_and(|raw| raw == Path::new(&expected_rel) || raw == unit_path);
                    if points_to_unit && fs::remove_file(&wants_link).is_ok() {
                        removed_wants_symlink = true;
                    }
                }
            }
        }

        let mut removed_unit = false;
        if let Ok(meta) = fs::symlink_metadata(unit_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(PatmatError::new(
                    ErrorCode::InstallFailed,
                    format!(
                        "refusing to unlink symlinked or non-regular systemd unit {}",
                        unit_path.display()
                    ),
                )
                .with_stage("install"));
            }
            fs::remove_file(unit_path).map_err(|e| {
                PatmatError::new(
                    ErrorCode::InstallFailed,
                    format!("failed to remove systemd unit {}: {e}", unit_path.display()),
                )
                .with_stage("install")
            })?;
            removed_unit = true;
        }

        if !dis.bus_unavailable {
            let reload = runner.run_user_systemctl(&["daemon-reload"]);
            systemctl_applied = systemctl_applied && reload.ok;
        }

        Ok(SystemdUninstallOutcome {
            unit_path: unit_path.to_path_buf(),
            removed_unit,
            removed_wants_symlink,
            preserved_user_modified: false,
            systemctl_applied,
            warnings,
        })
    }

    /// Reload `systemd --user` unit definitions during an upgrade handoff.
    #[allow(dead_code)] // Invoked by Linux upgrade handoff flows and unit tests.
    pub fn reload_after_upgrade(
        &self,
        runner: &dyn SystemdCtlRunner,
    ) -> SystemdUpgradeHandoffOutcome {
        let res = runner.run_user_systemctl(&["daemon-reload"]);
        if res.ok {
            SystemdUpgradeHandoffOutcome {
                daemon_reloaded: true,
                bus_unavailable: false,
                warning: None,
            }
        } else if res.bus_unavailable {
            SystemdUpgradeHandoffOutcome {
                daemon_reloaded: false,
                bus_unavailable: true,
                warning: Some(
                    "systemd --user bus unavailable during upgrade; run `systemctl --user daemon-reload` in your user session."
                        .to_string(),
                ),
            }
        } else {
            SystemdUpgradeHandoffOutcome {
                daemon_reloaded: false,
                bus_unavailable: false,
                warning: Some(format!(
                    "`systemctl --user daemon-reload` failed during upgrade: {}",
                    res.stderr.trim()
                )),
            }
        }
    }
}

impl ServiceManagerBackend for SystemdUserServiceManager {
    fn platform(&self) -> TargetPlatform {
        self.platform
    }

    fn unit_path(&self, home: &Path, service_dir_override: Option<&Path>) -> PathBuf {
        if let Some(dir) = service_dir_override {
            return dir.join(SYSTEMD_USER_UNIT_NAME);
        }
        home.join(self.platform.default_service_unit_rel_path())
    }

    fn inspect_login_item(&self, paths: &RuntimePaths) -> LoginAutostartStatus {
        inspect_systemd_unit_readonly(&paths.service_unit_path(self.platform), self.platform)
    }

    fn plan_install(
        &self,
        executable_path: &str,
        home: &Path,
        service_dir_override: Option<&Path>,
        enable_login_autostart: bool,
    ) -> ServiceInstallPlan {
        let unit = self.unit_path(home, service_dir_override);
        let policy = ServiceUnitPolicy {
            run_at_login: enable_login_autostart,
            ..ServiceUnitPolicy::default()
        };
        let preview = render_systemd_unit(executable_path, &policy)
            .unwrap_or_else(|_| policy.render_unit_preview(self.platform, executable_path));
        ServiceInstallPlan {
            platform: self.platform,
            service_manager: ServiceManagerKind::SystemdUser,
            include_service: true,
            login_autostart_enabled: enable_login_autostart,
            unit_path: unit.to_string_lossy().into_owned(),
            action: if enable_login_autostart {
                "install_systemd_user_unit".to_string()
            } else {
                "install_systemd_user_unit_on_demand".to_string()
            },
            policy,
            registration_owner: "systemd_user_service_manager".to_string(),
            unit_preview: preview,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    struct FakeSystemdRunner {
        calls: RefCell<Vec<Vec<String>>>,
        bus_unavailable: bool,
    }

    impl FakeSystemdRunner {
        fn ok() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                bus_unavailable: false,
            }
        }

        fn bus_down() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                bus_unavailable: true,
            }
        }
    }

    impl SystemdCtlRunner for FakeSystemdRunner {
        fn run_user_systemctl(&self, args: &[&str]) -> SystemdCmdResult {
            self.calls
                .borrow_mut()
                .push(args.iter().map(|s| (*s).to_string()).collect());
            if self.bus_unavailable {
                SystemdCmdResult {
                    ok: false,
                    status_code: Some(1),
                    stdout: String::new(),
                    stderr: "Failed to connect to bus: No medium found".to_string(),
                    bus_unavailable: true,
                }
            } else {
                SystemdCmdResult {
                    ok: true,
                    status_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                    bus_unavailable: false,
                }
            }
        }
    }

    #[test]
    fn systemd_unit_rendering_escapes_paths_enforces_manual_stop_policy_and_has_zero_secrets() {
        let policy = ServiceUnitPolicy::default();
        let unit = render_systemd_unit("/opt/pat mat/100%/bin/patmat-rs", &policy).unwrap();
        assert!(unit.contains(
            "ExecStart=\"/opt/pat mat/100%%/bin/patmat-rs\" daemon run --login-autostart"
        ));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("SuccessExitStatus=0"));
        assert!(unit.contains("KillMode=process"));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("TimeoutStopSec=65"));
        assert!(unit.contains("[Install]\nWantedBy=default.target"));
        assert!(!unit.contains("Restart=always"));

        let lower = unit.to_ascii_lowercase();
        for forbidden in ["token", "secret", "password", "bearer", "api_key"] {
            assert!(
                !lower.contains(forbidden),
                "unit must not contain {forbidden}"
            );
        }

        // Control chars / newlines rejected fail-closed (prevents directive injection).
        assert!(render_systemd_unit("/opt/bin/patmat-rs\nRestart=always", &policy).is_err());

        // On-demand mode omits `[Install] WantedBy=default.target`.
        let on_demand = ServiceUnitPolicy {
            run_at_login: false,
            ..ServiceUnitPolicy::default()
        };
        let unit_od = render_systemd_unit("/opt/patmat/bin/patmat-rs", &on_demand).unwrap();
        assert!(unit_od.contains("Restart=on-failure"));
        assert!(!unit_od.contains("WantedBy=default.target"));
    }

    #[test]
    fn systemd_user_manager_install_inspect_upgrade_and_selective_uninstall_both_linux_arches() {
        for target in [TargetPlatform::LinuxX64, TargetPlatform::LinuxArm64] {
            let dir = TempDir::new().unwrap();
            let unit_dir = dir.path().join(".config/systemd/user");
            let mgr = SystemdUserServiceManager::for_linux_target(target).unwrap();
            let unit_path = mgr.unit_path(dir.path(), None);
            assert_eq!(unit_path, unit_dir.join(SYSTEMD_USER_UNIT_NAME));

            // 1. Passive probe before install -> NotInstalled, zero directory creation.
            let before = inspect_systemd_unit_readonly(&unit_path, target);
            assert_eq!(before.state, LoginItemState::NotInstalled);
            assert!(!unit_dir.exists());

            // 2. Install with login auto-start enabled.
            let runner = FakeSystemdRunner::ok();
            let installed = mgr
                .install_or_update_unit(&unit_path, "/home/u/pat-mat/bin/patmat-rs", true, &runner)
                .unwrap();
            assert!(installed.systemctl_applied);
            assert!(installed.warnings.is_empty());
            assert_eq!(
                *runner.calls.borrow(),
                vec![
                    vec!["daemon-reload".to_string()],
                    vec!["enable".to_string(), SYSTEMD_USER_UNIT_NAME.to_string()],
                ]
            );
            let mode = fs::metadata(&unit_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644);

            // Simulate systemd wants symlink created by `systemctl --user enable`.
            let wants_dir = unit_dir.join("default.target.wants");
            fs::create_dir_all(&wants_dir).unwrap();
            let wants_link = wants_dir.join(SYSTEMD_USER_UNIT_NAME);
            symlink("../patmatd.service", &wants_link).unwrap();

            let after_install = inspect_systemd_unit_readonly(&unit_path, target);
            assert_eq!(after_install.state, LoginItemState::Enabled);
            assert!(after_install.enabled);
            assert!(after_install.restart_on_failure_only);
            assert_eq!(after_install.platform, target);

            // 3. Upgrade handoff triggers `systemctl --user daemon-reload`.
            let upg_runner = FakeSystemdRunner::ok();
            let upg = mgr.reload_after_upgrade(&upg_runner);
            assert!(upg.daemon_reloaded);
            assert!(!upg.bus_unavailable);

            // 4. Selective uninstall preserves user-modified unit when `owned_and_unmodified == false`.
            let user_runner = FakeSystemdRunner::ok();
            let kept = mgr.uninstall_unit(&unit_path, false, &user_runner).unwrap();
            assert!(!kept.removed_unit);
            assert!(kept.preserved_user_modified);
            assert!(unit_path.is_file());

            // 5. Owned unmodified uninstall disables, cleans wants symlink, removes unit, reloads.
            let un_runner = FakeSystemdRunner::ok();
            let removed = mgr.uninstall_unit(&unit_path, true, &un_runner).unwrap();
            assert!(removed.removed_unit);
            assert!(removed.removed_wants_symlink);
            assert!(removed.systemctl_applied);
            assert!(!unit_path.exists());
            assert!(!wants_link.exists());
            assert_eq!(
                *un_runner.calls.borrow(),
                vec![
                    vec!["disable".to_string(), SYSTEMD_USER_UNIT_NAME.to_string()],
                    vec!["daemon-reload".to_string()],
                ]
            );

            // 6. Bus-unavailable environment (container / non-systemd host) writes unit honestly
            //    with warning instead of claiming systemctl applied!
            let bus_down = FakeSystemdRunner::bus_down();
            let degraded_install = mgr
                .install_or_update_unit(
                    &unit_path,
                    "/home/u/pat-mat/bin/patmat-rs",
                    false,
                    &bus_down,
                )
                .unwrap();
            assert!(!degraded_install.systemctl_applied);
            assert!(!degraded_install.warnings.is_empty());
            let od_status = inspect_systemd_unit_readonly(&unit_path, target);
            assert_eq!(od_status.state, LoginItemState::Disabled);
            assert!(!od_status.enabled);
            assert!(od_status.restart_on_failure_only);
        }
    }

    #[test]
    fn passive_inspector_flags_restart_always_and_dangling_wants_as_degraded() {
        let dir = TempDir::new().unwrap();
        let unit_path = dir.path().join(SYSTEMD_USER_UNIT_NAME);

        // `Restart=always` violates manual-stop pause contract -> Degraded.
        fs::write(
            &unit_path,
            "[Service]\nExecStart=/bin/patmat-rs daemon run\nRestart=always\n[Install]\nWantedBy=default.target\n",
        )
        .unwrap();
        let st = inspect_systemd_unit_readonly(&unit_path, TargetPlatform::LinuxX64);
        assert_eq!(st.state, LoginItemState::Degraded);
        assert!(!st.restart_on_failure_only);

        // Valid unit + missing wants symlink -> Disabled (not confirmed enabled).
        let valid = render_systemd_unit("/opt/patmat/bin/patmat-rs", &ServiceUnitPolicy::default())
            .unwrap();
        fs::write(&unit_path, &valid).unwrap();
        let st_no_wants = inspect_systemd_unit_readonly(&unit_path, TargetPlatform::LinuxX64);
        assert_eq!(st_no_wants.state, LoginItemState::Disabled);
        assert!(!st_no_wants.enabled);
        assert!(st_no_wants.summary.contains("not confirmed enabled"));

        // Valid unit + valid wants symlink -> Enabled.
        let wants_dir = dir.path().join("default.target.wants");
        fs::create_dir_all(&wants_dir).unwrap();
        let wants_link = wants_dir.join(SYSTEMD_USER_UNIT_NAME);
        symlink("../patmatd.service", &wants_link).unwrap();
        let st_enabled = inspect_systemd_unit_readonly(&unit_path, TargetPlatform::LinuxX64);
        assert_eq!(st_enabled.state, LoginItemState::Enabled);
        assert!(st_enabled.enabled);

        // Removing wants symlink (simulating `systemctl --user disable`) -> back to Disabled!
        fs::remove_file(&wants_link).unwrap();
        let st_after_disable = inspect_systemd_unit_readonly(&unit_path, TargetPlatform::LinuxX64);
        assert_eq!(st_after_disable.state, LoginItemState::Disabled);
        assert!(!st_after_disable.enabled);

        // Non-symlink regular file in default.target.wants -> Degraded.
        fs::write(&wants_link, "not a symlink").unwrap();
        let st_non_symlink = inspect_systemd_unit_readonly(&unit_path, TargetPlatform::LinuxX64);
        assert_eq!(st_non_symlink.state, LoginItemState::Degraded);
        assert!(!st_non_symlink.enabled);
        fs::remove_file(&wants_link).unwrap();

        // Valid unit + dangling `default.target.wants/patmatd.service` -> Degraded.
        symlink("/nonexistent/other.service", &wants_link).unwrap();
        let st_dangling = inspect_systemd_unit_readonly(&unit_path, TargetPlatform::LinuxArm64);
        assert_eq!(st_dangling.state, LoginItemState::Degraded);

        // On-demand unit (no WantedBy) with lingering wants symlink -> Degraded.
        fs::remove_file(&wants_link).unwrap();
        let on_demand = render_systemd_unit(
            "/opt/patmat/bin/patmat-rs",
            &ServiceUnitPolicy {
                run_at_login: false,
                ..ServiceUnitPolicy::default()
            },
        )
        .unwrap();
        fs::write(&unit_path, on_demand).unwrap();
        symlink("../patmatd.service", &wants_link).unwrap();
        let st_stale_wants = inspect_systemd_unit_readonly(&unit_path, TargetPlatform::LinuxX64);
        assert_eq!(st_stale_wants.state, LoginItemState::Degraded);
        assert!(!st_stale_wants.enabled);
    }

    #[test]
    fn linux_login_session_id_changes_on_relogin_and_reboot() {
        let dir = TempDir::new().unwrap();
        let boot_file = dir.path().join("boot_id");
        let sd_sock = dir.path().join("systemd_private");
        fs::write(&boot_file, "11111111-2222-3333-4444-555555555555\n").unwrap();
        fs::write(&sd_sock, "").unwrap();

        let s1 = resolve_linux_login_session_id(&boot_file, Some(&sd_sock)).unwrap();
        let s1_again = resolve_linux_login_session_id(&boot_file, Some(&sd_sock)).unwrap();
        assert_eq!(s1, s1_again);

        // Simulated re-login (new systemd user manager private socket inode) -> different ID!
        let sd_sock2 = dir.path().join("systemd_private_2");
        fs::write(&sd_sock2, "").unwrap();
        let s2 = resolve_linux_login_session_id(&boot_file, Some(&sd_sock2)).unwrap();
        assert_ne!(s1, s2);

        // Simulated reboot (new boot_id) -> different ID!
        fs::write(&boot_file, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n").unwrap();
        let s3 = resolve_linux_login_session_id(&boot_file, None).unwrap();
        assert_ne!(s1, s3);
    }
}
