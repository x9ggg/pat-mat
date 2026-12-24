//! Strictly zero-write planner for `patmat install [--dry-run]` and
//! `patmat uninstall [--dry-run]` (Issue #32).
//!
//! Performs full pre-parse validation of all target configs, conflict/version/ref inspection,
//! symlink & permission analysis, restart impact analysis, and builds an execution plan that
//! `apply` can execute against the exact captured pre-parse snapshots.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use patmat_core::VERSION;
use patmat_core::config::{CONFIG_FILE_NAME, validate_config_toml};
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::service::{
    DesktopClientInstallPlan, DesktopConfigStrategy, QueueResumeGateRecord, ServiceInstallPlan,
    TargetPlatform, UninstallImpactPreview, UninstallWorkSummary,
};
use patmat_proto::ManagementScope;
use patmat_store::{
    SnapshotCompleteness, inspect_active_work_readonly, inspect_personal_data_readonly,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::DaemonClient;
use crate::daemon::handlers::control::merge_surviving_exec_handles_into_summary;
use crate::install::config::{
    AGY_ALLOW_RULE, AgyInstallPatch, AgyUninstallPatch, CodexMcpInstallPatch, InstallOwnership,
    KNOWN_CLIS, PointerInstallPatch, PointerUninstallPatch, SidebarInstallPatch,
    TomlUninstallPatch, UninstallOwnership, inspect_codex_mcp, inspect_herdr_sidebar,
    is_known_phase1_mod_file, is_known_phase1_pointer_sha256, is_legacy_phase1_codex_mcp_config,
    patch_agy_settings_install, patch_agy_settings_uninstall, patch_codex_mcp_install,
    patch_codex_mcp_uninstall, patch_herdr_sidebar_install, patch_herdr_sidebar_uninstall,
    patch_pointer_install, patch_pointer_uninstall, sha256_hex,
};
use crate::install::desktop_setup::{
    build_desktop_client_plans, desktop_config_logical_path, desktop_manifest_id,
    prevalidate_desktop_config_readonly,
};
use crate::install::fs_safe::FileSnapshot;
use crate::install::manifest::{
    EntryKind, EntryOwnership, InstallManifest, LoadedManifest, OwnershipEvidence,
    logical_paths_match,
};
use crate::paths::{RuntimePaths, effective_uid};
use crate::service::{GenericServiceManager, QueueResumeGateStore, ServiceManagerBackend};
#[cfg(target_os = "macos")]
use crate::service_macos::MacosLaunchdServiceManager;

/// Resolved install/personal-data directories shared by `InstallEnv::from_process` and `doctor`
/// (SPEC-SC1).
///
/// In production builds (without `feature = "test-support"`), or when `PATMAT_TEST_MODE != "1"`,
/// `PATMAT_INSTALL_STATE_DIR`, `PATMAT_STATE_DIR`, and `PATMAT_CONFIG_DIR` are ALWAYS ignored and
/// all paths resolve strictly under `home`. Any ignored non-empty `PATMAT_INSTALL_STATE_DIR` is
/// recorded in `ignored_install_state_dir_env` so `--purge-data` fails closed explicitly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedInstallPaths {
    pub install_state_dir: PathBuf,
    pub patmat_config_dir: PathBuf,
    pub patmat_state_dir: PathBuf,
    pub ignored_install_state_dir_env: Option<String>,
}

/// Resolve install and personal-data directories from the current process environment.
pub fn resolve_install_paths_from_process(
    home: &Path,
) -> Result<ResolvedInstallPaths, PatmatError> {
    resolve_install_paths_with(home, |k| std::env::var(k).ok())
}

/// Shared install-state directory resolver used by both `InstallEnv::from_process` and `doctor`.
pub fn resolve_install_state_dir_from_process(home: &Path) -> Result<PathBuf, PatmatError> {
    resolve_install_paths_from_process(home).map(|p| p.install_state_dir)
}

pub(crate) fn resolve_install_paths_with<F>(
    home: &Path,
    env_get: F,
) -> Result<ResolvedInstallPaths, PatmatError>
where
    F: Fn(&str) -> Option<String>,
{
    let raw_install_override = env_get("PATMAT_INSTALL_STATE_DIR").filter(|s| !s.is_empty());
    #[cfg(windows)]
    let (default_config_dir, default_state_dir) = {
        let home_str = home.to_string_lossy().into_owned();
        let appdata = env_get("APPDATA");
        let localappdata = env_get("LOCALAPPDATA");
        patmat::sys_windows::windows_user_dirs_from_env(
            Some(&home_str),
            appdata.as_deref(),
            localappdata.as_deref(),
        )
        .map(|d| (d.config_dir, d.state_dir))
        .unwrap_or_else(|| {
            (
                home.join("AppData").join("Roaming").join("patmat"),
                home.join("AppData")
                    .join("Local")
                    .join("patmat")
                    .join("state"),
            )
        })
    };
    #[cfg(not(windows))]
    let (default_config_dir, default_state_dir) = (
        home.join(".config/patmat"),
        home.join(".local/state/patmat"),
    );

    #[cfg(feature = "test-support")]
    {
        let test_mode = env_get("PATMAT_TEST_MODE").as_deref() == Some("1");
        if test_mode {
            let install_state_dir = match raw_install_override {
                Some(raw) => crate::paths::normalize_tmp_path(Path::new(&raw)),
                None => default_state_dir.clone(),
            };
            let patmat_config_dir = match env_get("PATMAT_CONFIG_DIR").filter(|s| !s.is_empty()) {
                Some(raw) => crate::paths::normalize_tmp_path(Path::new(&raw)),
                None => default_config_dir,
            };
            // Resolve `patmat_state_dir` independently of `install_state_dir`.
            let patmat_state_dir = match env_get("PATMAT_STATE_DIR").filter(|s| !s.is_empty()) {
                Some(raw) => crate::paths::normalize_tmp_path(Path::new(&raw)),
                None => default_state_dir,
            };

            for (label, cand) in [
                ("PATMAT_CONFIG_DIR", patmat_config_dir.as_path()),
                ("PATMAT_STATE_DIR", patmat_state_dir.as_path()),
                ("PATMAT_INSTALL_STATE_DIR", install_state_dir.as_path()),
            ] {
                validate_isolated_test_install_path(label, cand)?;
            }

            return Ok(ResolvedInstallPaths {
                install_state_dir,
                patmat_config_dir,
                patmat_state_dir,
                ignored_install_state_dir_env: None,
            });
        }
    }

    Ok(ResolvedInstallPaths {
        install_state_dir: default_state_dir.clone(),
        patmat_config_dir: default_config_dir,
        patmat_state_dir: default_state_dir,
        ignored_install_state_dir_env: raw_install_override,
    })
}

#[cfg(feature = "test-support")]
fn validate_isolated_test_install_path(label: &str, cand: &Path) -> Result<(), PatmatError> {
    use std::path::Component;

    let norm = crate::paths::normalize_tmp_path(cand);
    if !norm.is_absolute()
        || norm.parent().is_none()
        || norm.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "PATMAT_TEST_MODE=1 refuses relative, root, or traversal {label}: {}",
                cand.display()
            ),
        )
        .with_stage("install"));
    }
    if crate::paths::is_real_user_patmat_path(&norm) || is_real_user_home_or_ancestor(&norm) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "PATMAT_TEST_MODE=1 refuses real user home or production {label}: {}",
                cand.display()
            ),
        )
        .with_stage("install"));
    }
    Ok(())
}

#[cfg(all(feature = "test-support", unix))]
fn is_real_user_home_or_ancestor(norm: &Path) -> bool {
    let uid = crate::paths::effective_uid();
    let Some(real_home) = real_user_home_from_passwd(uid) else {
        return true;
    };
    let prod_cfg = real_home.join(".config/patmat");
    let prod_state = real_home.join(".local/state/patmat");
    let canon_norm = fs::canonicalize(norm).unwrap_or_else(|_| norm.to_path_buf());
    let canon_home = fs::canonicalize(&real_home).unwrap_or_else(|_| real_home.clone());
    let canon_cfg = fs::canonicalize(&prod_cfg).unwrap_or_else(|_| prod_cfg.clone());
    let canon_state = fs::canonicalize(&prod_state).unwrap_or_else(|_| prod_state.clone());

    norm == real_home
        || canon_norm == canon_home
        || prod_cfg.starts_with(norm)
        || canon_cfg.starts_with(&canon_norm)
        || prod_state.starts_with(norm)
        || canon_state.starts_with(&canon_norm)
}

#[cfg(all(feature = "test-support", not(unix)))]
fn is_real_user_home_or_ancestor(norm: &Path) -> bool {
    let userprofile = std::env::var("USERPROFILE").ok().filter(|s| !s.is_empty());
    let appdata = std::env::var("APPDATA").ok().filter(|s| !s.is_empty());
    let localappdata = std::env::var("LOCALAPPDATA").ok().filter(|s| !s.is_empty());
    let Some(ref home_str) = userprofile else {
        return false;
    };
    let real_home = PathBuf::from(home_str);
    let Some(dirs) = patmat::sys_windows::windows_user_dirs_from_env(
        userprofile.as_deref(),
        appdata.as_deref(),
        localappdata.as_deref(),
    ) else {
        return true;
    };
    let canon_norm = fs::canonicalize(norm).unwrap_or_else(|_| norm.to_path_buf());
    let canon_home = fs::canonicalize(&real_home).unwrap_or_else(|_| real_home.clone());
    let canon_cfg = fs::canonicalize(&dirs.config_dir).unwrap_or_else(|_| dirs.config_dir.clone());
    let canon_state = fs::canonicalize(&dirs.state_dir).unwrap_or_else(|_| dirs.state_dir.clone());
    norm == real_home
        || canon_norm == canon_home
        || dirs.config_dir.starts_with(norm)
        || canon_cfg.starts_with(&canon_norm)
        || dirs.state_dir.starts_with(norm)
        || canon_state.starts_with(&canon_norm)
}

#[cfg(all(feature = "test-support", unix))]
fn real_user_home_from_passwd(uid: u32) -> Option<PathBuf> {
    crate::paths::passwd_home_dir_for_uid(uid)
}

/// Resolved environment snapshot for install/uninstall planning & execution.
/// Strictly derived from explicit env vars (`HOME`, `PATH`, `HERDR_CONFIG_PATH`,
/// `HERDR_APP_HOME`, `PATMAT_SHIM_PATH`, `PATMAT_BIN`, `PATMAT_REF`, plus `test-support`
/// isolated overrides when `PATMAT_TEST_MODE=1`).
#[derive(Clone, Debug)]
pub struct InstallEnv {
    pub home: PathBuf,
    pub path_env: String,
    pub shim_path: PathBuf,
    pub repo_root: PathBuf,
    pub binary_path: Option<PathBuf>,
    pub binary_override: Option<PathBuf>,
    pub herdr_config_path: PathBuf,
    pub herdr_app_home: PathBuf,
    pub install_state_dir: PathBuf,
    pub patmat_config_dir: PathBuf,
    pub patmat_state_dir: PathBuf,
    pub ignored_install_state_dir_env: Option<String>,
    pub pinned_ref: Option<String>,
    pub has_herdr: bool,
    pub has_hc: bool,
    pub herdr_app_cli: bool,
}

pub(crate) fn normalize_pinned_ref(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Resolve the effective user home directory from process environment variables.
/// On Windows, `USERPROFILE` takes precedence over `HOME` so isolated profiles and CI runs never
/// inherit an unrelated Git Bash/MSYS `HOME`.
pub(crate) fn resolve_home_dir_from_env<F>(is_windows: bool, env_get: F) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    let non_empty = |key: &str| {
        env_get(key)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    if is_windows {
        non_empty("USERPROFILE").or_else(|| non_empty("HOME"))
    } else {
        non_empty("HOME")
    }
    .map(PathBuf::from)
}

/// Candidate prebuilt release-bundle `patmat-rs` binary paths inside `repo_root`.
pub fn bundle_binary_candidates_for_platform(repo_root: &Path, is_windows: bool) -> Vec<PathBuf> {
    if is_windows {
        vec![
            repo_root.join("bin/patmat-rs.exe"),
            repo_root.join("bin/patmat-rs"),
        ]
    } else {
        vec![repo_root.join("bin/patmat-rs")]
    }
}

/// Candidate local Cargo release `patmat-rs` binary paths inside `repo_root`.
pub fn release_binary_candidates_for_platform(repo_root: &Path, is_windows: bool) -> Vec<PathBuf> {
    if is_windows {
        vec![
            repo_root.join("target/release/patmat-rs.exe"),
            repo_root.join("target/release/patmat-rs"),
        ]
    } else {
        vec![repo_root.join("target/release/patmat-rs")]
    }
}

/// All candidate `patmat-rs` binary paths inside `repo_root`, ordered from prebuilt bundle to
/// local Cargo release output.
pub fn repo_binary_candidates_for_platform(repo_root: &Path, is_windows: bool) -> Vec<PathBuf> {
    let mut out = bundle_binary_candidates_for_platform(repo_root, is_windows);
    out.extend(release_binary_candidates_for_platform(
        repo_root, is_windows,
    ));
    out
}

/// Locate the best available executable `patmat-rs` binary inside `repo_root`.
pub fn find_repo_binary_for_platform(repo_root: &Path, is_windows: bool) -> Option<PathBuf> {
    repo_binary_candidates_for_platform(repo_root, is_windows)
        .into_iter()
        .find(|p| is_executable_file(p))
}

/// Candidate CLI launcher shim paths inside `repo_root` (`bin/patmat.cmd` on Windows,
/// `scripts/patmat` on Unix).
pub fn launcher_candidates_for_platform(repo_root: &Path, is_windows: bool) -> Vec<PathBuf> {
    if is_windows {
        vec![
            repo_root.join("bin/patmat.cmd"),
            repo_root.join("scripts/patmat.cmd"),
            repo_root.join("scripts/patmat"),
        ]
    } else {
        vec![
            repo_root.join("scripts/patmat"),
            repo_root.join("bin/patmat.cmd"),
        ]
    }
}

/// Locate the launcher shim inside `repo_root` for the target OS.
pub fn find_launcher_for_platform(repo_root: &Path, is_windows: bool) -> Option<PathBuf> {
    launcher_candidates_for_platform(repo_root, is_windows)
        .into_iter()
        .find(|p| p.is_file())
}

/// Return `"error"` vs `"warn"` severity for missing hosts (`herdr`/`hc`).
/// On Windows, base installation proceeds with a warning while collaboration remains unavailable
/// until a host is installed.
pub(crate) fn host_missing_severity(dry_run: bool, is_windows: bool) -> &'static str {
    let host_missing_is_error = !dry_run && !is_windows;
    if host_missing_is_error {
        "error"
    } else {
        "warn"
    }
}

impl InstallEnv {
    pub fn from_process() -> Result<Self, PatmatError> {
        let home = resolve_home_dir_from_env(cfg!(windows), |k| std::env::var(k).ok()).ok_or_else(
            || {
                PatmatError::new(
                    ErrorCode::InstallFailed,
                    "HOME (or USERPROFILE on Windows) environment variable is not set; cannot determine target config paths.",
                )
                .with_stage("install")
            },
        )?;
        let path_env = std::env::var("PATH").unwrap_or_default();

        let (shim_path, repo_root) = resolve_shim_and_repo_root().ok_or_else(|| {
            PatmatError::new(
                ErrorCode::InstallFailed,
                "could not locate pat-mat repository root (set PATMAT_SHIM_PATH or run via scripts/patmat).",
            )
            .with_stage("install")
        })?;

        let binary_override = std::env::var("PATMAT_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let binary_path = match &binary_override {
            Some(p) => Some(p.clone()),
            None => find_repo_binary_for_platform(&repo_root, cfg!(windows))
                .or_else(|| std::env::current_exe().ok()),
        };

        let herdr_config_path = std::env::var("HERDR_CONFIG_PATH")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config/herdr/config.toml"));
        let herdr_app_home = std::env::var("HERDR_APP_HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config/herdr-app"));

        let resolved_paths = resolve_install_paths_from_process(&home)?;

        let pinned_ref = normalize_pinned_ref(std::env::var("PATMAT_REF").ok().as_deref());

        let has_herdr = find_on_path(&path_env, "herdr").is_some();
        let has_hc = find_on_path(&path_env, "hc").is_some();
        let herdr_app_cli = find_on_path(&path_env, "herdr-app").is_some();

        Ok(Self {
            home,
            path_env,
            shim_path,
            repo_root,
            binary_path,
            binary_override,
            herdr_config_path,
            herdr_app_home,
            install_state_dir: resolved_paths.install_state_dir,
            patmat_config_dir: resolved_paths.patmat_config_dir,
            patmat_state_dir: resolved_paths.patmat_state_dir,
            ignored_install_state_dir_env: resolved_paths.ignored_install_state_dir_env,
            pinned_ref,
            has_herdr,
            has_hc,
            herdr_app_cli,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanItem {
    pub id: String,
    pub kind: String,
    pub component: String,
    pub action: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub preserves_symlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<String>,
    pub backup_planned: bool,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartImpact {
    pub component: String,
    pub required: bool,
    pub reason: String,
    pub action: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictItem {
    pub component: String,
    pub kind: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseErrorItem {
    pub path: String,
    pub format: String,
    pub reason: String,
    pub next_step: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncompleteCheck {
    pub check: String,
    pub reason: String,
}

/// One categorized item left untouched on disk by `patmat uninstall` (Issue #33 AC2; SPEC-W2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftInPlaceEntry {
    pub category: String,
    pub label: String,
    pub path: String,
    pub present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<SnapshotCompleteness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationPlan {
    pub mode: String,
    pub dry_run: bool,
    #[serde(default)]
    pub purge_data: bool,
    pub preview_level: String,
    pub patmat_version: String,
    pub repo_root: String,
    pub shim_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_ref: Option<String>,
    pub manifest_path: String,
    pub backup_root: String,
    pub items: Vec<PlanItem>,
    pub restarts: Vec<RestartImpact>,
    pub conflicts: Vec<ConflictItem>,
    pub parse_errors: Vec<ParseErrorItem>,
    pub incomplete_checks: Vec<IncompleteCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_in_place: Vec<LeftInPlaceEntry>,
    /// Per-user resident service & login auto-start plan (Issue #47 AC4; default included).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_plan: Option<ServiceInstallPlan>,
    /// 4-desktop-client selection, isolation strategy, and auth/verification steps (Issue #47 AC4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub desktop_clients: Vec<DesktopClientInstallPlan>,
    /// Uninstall work-impact preview & default pause guard (Issue #47 AC4; live task status via #46).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_impact: Option<UninstallImpactPreview>,
    /// Persisted pre-reinstall queue pause gate status (Issue #47 AC4; ADR 0009, Q31).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_resume_gate: Option<QueueResumeGateRecord>,
}

impl OperationPlan {
    pub fn has_blocking_errors(&self) -> bool {
        !self.parse_errors.is_empty() || self.conflicts.iter().any(|c| c.severity == "error")
    }

    pub fn exit_code(&self) -> i32 {
        if self.has_blocking_errors() { 1 } else { 0 }
    }

    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for c in &self.conflicts {
            if c.severity != "error" {
                out.push(format!("{}/{}: {}", c.component, c.kind, c.message));
            }
        }
        for ic in &self.incomplete_checks {
            out.push(format!("incomplete/{}: {}", ic.check, ic.reason));
        }
        out
    }

    pub fn to_json_envelope(&self) -> Value {
        let warnings = self.warnings();
        if self.has_blocking_errors() {
            let msg = if let Some(pe) = self.parse_errors.first() {
                format!(
                    "{} config parse error(s) blocked {}; first at {}: {}",
                    self.parse_errors.len(),
                    self.mode,
                    pe.path,
                    pe.reason
                )
            } else if let Some(ce) = self.conflicts.iter().find(|c| c.severity == "error") {
                ce.message.clone()
            } else {
                format!("{} plan has blocking errors", self.mode)
            };
            let mut err = PatmatError::new(ErrorCode::InstallFailed, msg).with_stage("install");
            if let Some(pe) = self.parse_errors.first() {
                err = err
                    .with_target(pe.path.clone())
                    .with_next_step(pe.next_step.clone());
            } else if let Some(ce) = self.conflicts.iter().find(|c| c.severity == "error") {
                if let Some(ref p) = ce.path {
                    err = err.with_target(p.clone());
                }
                if let Some(ref ns) = ce.next_step {
                    err = err.with_next_step(ns.clone());
                }
            }
            json!({
                "ok": false,
                "error": err.normalized(),
                "data": self,
                "warnings": warnings,
            })
        } else {
            json!({
                "ok": true,
                "data": self,
                "warnings": warnings,
            })
        }
    }

    pub fn render_preview_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "patmat {} --dry-run (preview_level={}, zero writes performed):",
            self.mode, self.preview_level
        ));
        lines.push(format!("  version     : {}", self.patmat_version));
        lines.push(format!("  repo_root   : {}", self.repo_root));
        if let Some(ref c) = self.git_commit {
            let r = self.git_ref.as_deref().unwrap_or("detached");
            lines.push(format!("  git_head    : {c} ({r})"));
        }
        if let Some(ref pref) = self.pinned_ref {
            lines.push(format!("  PATMAT_REF  : {pref}"));
        }
        lines.push(format!("  manifest    : {} (0600)", self.manifest_path));
        let will_backup = self.items.iter().any(|i| i.backup_planned);
        if will_backup {
            lines.push(format!(
                "  backups     : {}/<timestamp>/ (0700 dir, 0600 non-overwritable files)",
                self.backup_root
            ));
        } else {
            lines.push(
                "  backups     : none needed (no existing files will be modified)".to_string(),
            );
        }

        lines.push(String::new());
        lines.push("Planned files, links & permissions:".to_string());
        if self.items.is_empty() {
            lines.push("  (no target items)".to_string());
        } else {
            for item in &self.items {
                let mut attrs = Vec::new();
                if let Some(ref t) = item.target {
                    attrs.push(format!("target={t}"));
                }
                if item.preserves_symlink {
                    attrs.push("preserve_symlink=true".to_string());
                }
                if let Some(ref p) = item.permissions {
                    attrs.push(format!("mode={p}"));
                }
                if item.backup_planned {
                    attrs.push("backup=timestamped".to_string());
                }
                let suffix = if attrs.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", attrs.join(", "))
                };
                lines.push(format!(
                    "  {:<11} {:<12} {} — {}{}",
                    item.action, item.kind, item.path, item.summary, suffix
                ));
            }
        }

        lines.push(String::new());
        lines.push("Restart & reload impacts:".to_string());
        if self.restarts.is_empty() {
            lines.push("  none (no component changes requiring restart)".to_string());
        } else {
            for r in &self.restarts {
                let tag = if r.required { "required" } else { "optional" };
                lines.push(format!(
                    "  [{tag}] {}: {} -> {}",
                    r.component, r.reason, r.action
                ));
            }
        }

        if !self.conflicts.is_empty() {
            lines.push(String::new());
            lines.push("Version & installation conflicts:".to_string());
            for c in &self.conflicts {
                lines.push(format!(
                    "  [{}] {}/{}: {}",
                    c.severity, c.component, c.kind, c.message
                ));
                if let Some(ref ns) = c.next_step {
                    lines.push(format!("    next: {ns}"));
                }
            }
        }

        if !self.parse_errors.is_empty() {
            lines.push(String::new());
            lines.push(
                "Config parse errors (original files will be preserved untouched):".to_string(),
            );
            for pe in &self.parse_errors {
                lines.push(format!(
                    "  [error] {} ({}): {}",
                    pe.path, pe.format, pe.reason
                ));
                lines.push(format!("    next: {}", pe.next_step));
            }
        }

        if !self.incomplete_checks.is_empty() {
            lines.push(String::new());
            lines.push("Incomplete checks (skipped in zero-write preview):".to_string());
            for ic in &self.incomplete_checks {
                lines.push(format!("  - {}: {}", ic.check, ic.reason));
            }
        }

        if !self.left_in_place.is_empty() {
            lines.push(String::new());
            lines.extend(render_left_in_place_lines(
                &self.left_in_place,
                self.purge_data,
            ));
        }

        if let Some(ref sp) = self.service_plan {
            lines.push(String::new());
            lines.push("Per-user service & login auto-start plan:".to_string());
            lines.push(format!(
                "  platform    : {} ({})",
                sp.platform.as_str(),
                sp.service_manager.as_str()
            ));
            lines.push(format!(
                "  autostart   : {} (unit: {}; manual `daemon stop` does not auto-relaunch)",
                if sp.login_autostart_enabled {
                    "enabled (default)"
                } else {
                    "disabled (--no-login-autostart; on-demand start remains active)"
                },
                sp.unit_path
            ));
            lines.push(format!("  owner       : {}", sp.registration_owner));
        }

        if !self.desktop_clients.is_empty() {
            lines.push(String::new());
            lines.push("Desktop management clients (4-client plan; credentials are NEVER written to config):".to_string());
            for dc in &self.desktop_clients {
                let strat = match dc.config_strategy {
                    DesktopConfigStrategy::BackupAndMergeIndependent => "independent_backup_merge",
                    DesktopConfigStrategy::RequireCliIsolationProofBeforeMerge => {
                        "shared_cli_isolation_proof_required"
                    }
                    DesktopConfigStrategy::InAppSettingsGuidanceOnly => "in_app_settings_guidance",
                };
                lines.push(format!(
                    "  {:<20} detected={:<5} selected={:<5} strategy={} status={:?}",
                    dc.client_id, dc.detected, dc.selected, strat, dc.status
                ));
            }
        }

        if let Some(ref ui) = self.uninstall_impact {
            lines.push(String::new());
            lines.push("Uninstall impact preview:".to_string());
            lines.push(format!(
                "  active work : running={}, queued={}, delivery_unknown={} (source: {})",
                ui.work.running_count,
                ui.work.queued_count,
                ui.work.delivery_unknown_count,
                ui.work.source
            ));
            for item in &ui.work.items {
                let target_txt = item.target.as_deref().unwrap_or("-");
                lines.push(format!(
                    "    - [{:?}] {} ({}): {}",
                    item.category, item.task_id, target_txt, item.summary
                ));
            }
            lines.push(format!(
                "  pause guard : pause_by_default={}, pause_enforced={}, continue_flag={}",
                ui.pause_by_default, ui.pause_enforced, ui.continue_flag
            ));
            if ui.pre_reinstall_queue_pause_planned {
                lines.push(
                    "  queue hook  : will arm queue-resume-gate.json so old queued items stay paused until explicit user confirmation after reinstall"
                        .to_string(),
                );
            }
            if !ui.service_items.is_empty() {
                lines.push(format!("  service     : {}", ui.service_items.join("; ")));
            }
        }

        if let Some(ref gate) = self.queue_resume_gate {
            lines.push(String::new());
            let mut details = format!(
                "Pre-reinstall queue resume gate: paused={} reason={} (unknown_deliveries_remain_isolated={})",
                gate.paused,
                gate.reason.as_str(),
                gate.unknown_deliveries_remain_isolated
            );
            if gate.max_paused_queue_seq.is_some()
                || gate.max_paused_notification_seq.is_some()
                || gate.pending_notification_count.is_some()
            {
                details.push_str(&format!(
                    " [queue_cutoff={}, notification_cutoff={}, pending_notifications={}]",
                    gate.max_paused_queue_seq
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "fail_closed".to_string()),
                    gate.max_paused_notification_seq
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "fail_closed".to_string()),
                    gate.pending_notification_count
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "unknown".to_string()),
                ));
            }
            lines.push(details);
        }

        lines.join("\n")
    }
}

/// Render the `Left in place:` summary lines shared by `uninstall` and `uninstall --dry-run`.
pub fn render_left_in_place_lines(entries: &[LeftInPlaceEntry], purge_data: bool) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("Left in place:".to_string());
    for entry in entries {
        lines.push(format!(
            "  {:<23} : {} — {}",
            entry.label, entry.path, entry.summary
        ));
        if !entry.items.is_empty() {
            lines.push(format!("    items: {}", entry.items.join(", ")));
        }
        if let Some(ref ns) = entry.next_step {
            lines.push(format!("    next : {ns}"));
        }
    }
    if !purge_data {
        lines.push(
            "  note                    : To preview removing patmat personal data, run `patmat uninstall --purge-data --dry-run`."
                .to_string(),
        );
    }
    lines
}

/// Concrete executable step bundled alongside [`OperationPlan`] so `apply` executes against the
/// exact pre-parsed snapshots captured before any write occurred.
#[derive(Clone, Debug)]
pub enum PlannedOp {
    EnsureSymlink {
        id: String,
        component: String,
        cli_header: Option<String>,
        link_path: PathBuf,
        target: PathBuf,
    },
    RemoveSymlink {
        id: String,
        cli_header: Option<String>,
        link_path: PathBuf,
        expected_target: PathBuf,
    },
    WriteConfigFile {
        id: String,
        entry_kind: EntryKind,
        component: String,
        cli_header: Option<String>,
        managed_section: Option<String>,
        backup_label: String,
        snapshot: FileSnapshot,
        new_bytes: Vec<u8>,
        create_mode: u32,
        validation_kind: ValidationKind,
        section_sha256: Option<String>,
        section_preexisting: bool,
        status_message: String,
        is_uninstall_removal: bool,
    },
    HerdrIntegrationInstall {
        id: String,
        cli_bin: String,
        herdr_id: String,
    },
    CopyCardsMod {
        mod_dir: PathBuf,
        fresh_dir: bool,
        files: Vec<PlannedModCopy>,
    },
    RemoveCardsModDir {
        mod_dir: PathBuf,
        files: Vec<PlannedModRemove>,
    },
    RecordNoop {
        id: String,
        entry_kind: EntryKind,
        component: String,
        cli_header: Option<String>,
        path: PathBuf,
        target: Option<PathBuf>,
        managed_section: Option<String>,
        content_sha256: Option<String>,
        section_sha256: Option<String>,
        status_message: String,
        preserve_existing_ownership: bool,
        adopt_legacy_ownership: bool,
    },
    PrintNote {
        cli_header: Option<String>,
        message: String,
    },
    InstallMacosLaunchdService {
        id: String,
        unit_path: PathBuf,
        enable_login_autostart: bool,
        snapshot: FileSnapshot,
        new_bytes: Vec<u8>,
        changed: bool,
        preserve_user_modified: bool,
        preserve_reason: Option<String>,
        adopt_legacy_ownership: bool,
    },
    UninstallMacosLaunchdService {
        id: String,
        unit_path: PathBuf,
        snapshot: Option<FileSnapshot>,
        remove_file: bool,
        preserve_reason: Option<String>,
    },
    SetupDesktopClient {
        client_id: String,
        display_name: String,
        detected_app_path: Option<PathBuf>,
        requested_scope: Option<ManagementScope>,
        executable_path: PathBuf,
        strategy: DesktopConfigStrategy,
    },
    RemoveDesktopConfig {
        client_id: String,
        expected_section_sha: Option<String>,
    },
    PurgePersonalData {
        config_dir: PathBuf,
        state_dir: PathBuf,
        install_state_dir: PathBuf,
    },
    #[cfg_attr(not(windows), allow(dead_code))]
    CopySkillFile {
        id: String,
        cli_header: Option<String>,
        skill_dir: PathBuf,
        src_path: PathBuf,
        snapshot: FileSnapshot,
        new_bytes: Vec<u8>,
        changed: bool,
        preserve_user_modified: bool,
        preserve_reason: Option<String>,
        track_in_manifest: bool,
        shared_skill_dir: bool,
    },
    RemoveSkillFile {
        id: String,
        cli_header: Option<String>,
        skill_dir: PathBuf,
        snapshot: FileSnapshot,
        owned_and_unmodified: bool,
        preserve_reason: Option<String>,
    },
    InstallWindowsLoginItem {
        id: String,
        unit_path: PathBuf,
        install_root: PathBuf,
        executable_path: String,
        action: WindowsLoginItemInstallOp,
    },
    UninstallWindowsLoginItem {
        id: String,
        unit_path: PathBuf,
        install_root: PathBuf,
        expected_executable: PathBuf,
        recorded_sha256: Option<String>,
        remove_file: bool,
        preserve_reason: Option<String>,
    },
    #[cfg(target_os = "linux")]
    InstallLinuxSystemdUnit {
        unit_path: PathBuf,
        executable_path: String,
        enable_login_autostart: bool,
        preserve_user_modified: bool,
    },
    #[cfg(target_os = "linux")]
    RemoveLinuxSystemdUnit {
        unit_path: PathBuf,
        owned_and_unmodified: bool,
    },
}

/// Concrete Windows per-user login startup item action scheduled inside `apply_execution_plan`
/// BEFORE `install-manifest.json` is persisted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsLoginItemInstallOp {
    WriteEnabled {
        expected_prev_sha256: Option<String>,
        adopted_legacy: bool,
    },
    RemoveOwnedDisabled {
        recorded_sha256: Option<String>,
        expected_executable: PathBuf,
    },
    Preserve {
        reason: String,
    },
    NoopDisabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationKind {
    Toml,
    JsonAgy,
    Utf8Markdown,
    RawBytes,
}

#[derive(Clone, Debug)]
pub struct PlannedModCopy {
    pub id: String,
    pub filename: String,
    pub snapshot: FileSnapshot,
    pub new_bytes: Vec<u8>,
    pub changed: bool,
    pub preserve_user_modified: bool,
    pub preserve_reason: Option<String>,
    pub adopt_legacy_ownership: bool,
    pub track_in_manifest: bool,
}

#[derive(Clone, Debug)]
pub struct PlannedModRemove {
    pub id: String,
    pub filename: String,
    pub snapshot: FileSnapshot,
    pub owned_and_unmodified: bool,
    pub preserve_reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ExecutionPlan {
    pub plan: OperationPlan,
    pub existing_manifest: Option<InstallManifest>,
    pub ops: Vec<PlannedOp>,
    pub found_any_cli: bool,
    pub sidebar_changed: bool,
}

#[derive(Clone, Debug, Default)]
pub struct GitState {
    pub commit: Option<String>,
    pub branch_or_ref: Option<String>,
}

/// Read-only git metadata inspection using `--no-optional-locks` so `.git/` is never modified.
pub fn read_git_state_readonly(repo_root: &Path) -> GitState {
    if !repo_root.join(".git").exists() {
        return GitState::default();
    }
    let commit = run_git_readonly(repo_root, &["rev-parse", "--short", "HEAD"]);
    let branch_or_ref = run_git_readonly(repo_root, &["rev-parse", "--abbrev-ref", "HEAD"]);
    GitState {
        commit,
        branch_or_ref,
    }
}

pub fn resolve_git_ref_readonly(repo_root: &Path, git_ref: &str) -> Option<String> {
    if !repo_root.join(".git").exists() {
        return None;
    }
    let exact = format!("{git_ref}^{{commit}}");
    if let Some(rev) = run_git_readonly(repo_root, &["rev-parse", "--short", "--verify", &exact]) {
        return Some(rev);
    }
    let remote = format!("origin/{git_ref}^{{commit}}");
    run_git_readonly(repo_root, &["rev-parse", "--short", "--verify", &remote])
}

fn run_git_readonly(repo_root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

/// Options for generic multi-platform installation planning (Issue #47 AC4; extended by #49).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallPlanOptions {
    /// Include login auto-start by default (`--no-login-autostart` sets `false`).
    pub include_login_autostart: bool,
    /// Optional explicit subset of the 4 desktop management clients (`--desktop <client_id>`).
    pub selected_desktop_clients: Vec<String>,
    /// Optional explicit `.app` bundle path overrides (`--desktop-app <client_id>=<abs_path>`).
    pub desktop_app_overrides: HashMap<String, PathBuf>,
    /// Optional explicit scope requested for selected desktop clients (`--desktop-scope`).
    pub desktop_scope: Option<ManagementScope>,
    /// Arm the pre-reinstall old-queue pause hook (`--pause-old-queue`).
    pub pause_old_queue: bool,
}

impl Default for InstallPlanOptions {
    fn default() -> Self {
        Self {
            include_login_autostart: true,
            selected_desktop_clients: Vec::new(),
            desktop_app_overrides: HashMap::new(),
            desktop_scope: None,
            pause_old_queue: false,
        }
    }
}

/// Options for uninstall impact preview and active-work pause guard (Issue #46, #47 AC4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallPlanOptions {
    pub purge_data: bool,
    pub continue_with_active_work: bool,
    /// Enforce pause-by-default when running, queued, or `delivery_unknown` work is detected (#46 AC3).
    pub enforce_active_work_pause: bool,
}

impl Default for UninstallPlanOptions {
    fn default() -> Self {
        Self {
            purge_data: false,
            continue_with_active_work: false,
            enforce_active_work_pause: true,
        }
    }
}

/// Explicit active-work & independent queue/notification cutoff completeness (FIX-05.4 × FIX-10.8):
/// distinguishes a verified complete DB/WAL snapshot (`Complete { work, cutoff,
/// max_notification_seq, pending_notification_count }`), confirmed absent database (`Absent`),
/// and an incomplete/degraded snapshot (`Incomplete { work, reason }`) that may only be used for
/// degraded display and NEVER as a precise allow cutoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum QueueInventory {
    Complete {
        work: UninstallWorkSummary,
        cutoff: i64,
        max_notification_seq: Option<i64>,
        pending_notification_count: usize,
    },
    Absent {
        work: UninstallWorkSummary,
    },
    Incomplete {
        work: UninstallWorkSummary,
        reason: String,
    },
}

/// Wire shape for `daemon_work_inventory` that reads additive FIX-10 notification cutoff fields
/// while remaining backward-compatible with older daemons that omit them (`None` -> fail-closed).
#[derive(Deserialize)]
struct LiveDaemonWorkInventoryWire {
    work: UninstallWorkSummary,
    #[serde(default)]
    max_queue_seq: Option<i64>,
    #[serde(default)]
    max_notification_seq: Option<i64>,
    #[serde(default)]
    pending_notification_count: usize,
}

impl QueueInventory {
    pub(crate) fn into_work(self) -> UninstallWorkSummary {
        match self {
            Self::Complete { work, .. } | Self::Absent { work } | Self::Incomplete { work, .. } => {
                work
            }
        }
    }
}

/// Pluggable read-only work-impact provider for uninstall preview (Issue #47 AC4; #46 wires live
/// durable-queue and in-flight task inventory).
pub trait UninstallWorkImpactProvider {
    fn inspect_active_work(&self, env: &InstallEnv) -> UninstallWorkSummary;

    /// Returns active-work summary together with an optional incompleteness reason when the
    /// underlying SQLite/WAL snapshot could not be verified completely.
    fn inspect_active_work_with_completeness(
        &self,
        env: &InstallEnv,
    ) -> (UninstallWorkSummary, Option<String>) {
        (self.inspect_active_work(env), None)
    }
}

/// Resolve process `RuntimePaths` ONLY when its `state_dir` matches `env.patmat_state_dir`,
/// ensuring isolated unit tests with custom `InstallEnv` never talk to an unrelated daemon.
pub(crate) fn resolve_matching_live_daemon_paths(env: &InstallEnv) -> Option<RuntimePaths> {
    let rt = RuntimePaths::resolve().ok()?;
    let norm_rt = crate::paths::normalize_tmp_path(&rt.state_dir);
    let norm_env = crate::paths::normalize_tmp_path(&env.patmat_state_dir);
    if norm_rt == norm_env { Some(rt) } else { None }
}

/// Strictly zero-write, zero-wake inspection of running, queued, and `delivery_unknown` work
/// plus the monotonic `delivery_queue.seq` upper bound and snapshot completeness (#46 AC3/AC4;
/// FIX-05.4):
/// - If a live daemon matching `env.patmat_state_dir` is already accepting connections, queries
///   `daemon_work_inventory` (zero-wake, sees 100% of live committed WAL state).
/// - Otherwise reads `state.sqlite3` via zero-mutation `inspect_active_work_readonly` (preserving
///   DB/-wal/-shm bytes and mtimes even when WAL is uncheckpointed) and merges surviving active
///   `exec-handles/*.json` without double-counting, preserving snapshot completeness/warnings so
///   degraded main-DB fallbacks are NEVER treated as a safe allow cutoff.
pub(crate) fn inspect_queue_inventory(env: &InstallEnv) -> QueueInventory {
    let uid = effective_uid();
    if let Some(rt_paths) = resolve_matching_live_daemon_paths(env) {
        if rt_paths.socket_path.exists() {
            if let Ok(mut client) =
                DaemonClient::connect_existing(&rt_paths, patmat_proto::ClientKind::Doctor)
            {
                match client.call::<_, LiveDaemonWorkInventoryWire>(
                    "daemon_work_inventory",
                    &serde_json::json!({}),
                ) {
                    Ok(inv) => {
                        return match inv.max_queue_seq {
                            Some(cutoff) => QueueInventory::Complete {
                                work: inv.work,
                                cutoff,
                                max_notification_seq: inv.max_notification_seq,
                                pending_notification_count: inv.pending_notification_count,
                            },
                            None => QueueInventory::Incomplete {
                                work: inv.work,
                                reason: "live daemon work inventory did not report a monotonic queue cutoff"
                                    .to_string(),
                            },
                        };
                    }
                    Err(err) if err.code == ErrorCode::IpcError => {
                        if let Ok(inv) = client.daemon_work_inventory() {
                            return match inv.max_queue_seq {
                                Some(cutoff) => QueueInventory::Complete {
                                    work: inv.work,
                                    cutoff,
                                    max_notification_seq: None,
                                    pending_notification_count: 0,
                                },
                                None => QueueInventory::Incomplete {
                                    work: inv.work,
                                    reason: "live daemon work inventory did not report a monotonic queue cutoff"
                                        .to_string(),
                                },
                            };
                        }
                    }
                    Err(_) => {}
                }
            }
        }
    }

    let probe_paths = RuntimePaths {
        daemon_lock: env.patmat_state_dir.join("daemon.lock"),
        spawn_lock: env.patmat_state_dir.join("spawn.lock"),
        log_dir: env.patmat_state_dir.join("logs"),
        backups_dir: env.patmat_state_dir.join("backups"),
        credentials_dir: env.patmat_state_dir.join("credentials"),
        config_dir: env.patmat_config_dir.clone(),
        socket_path: env.patmat_state_dir.join("d.sock"),
        state_dir: env.patmat_state_dir.clone(),
        runtime_dir: env.patmat_state_dir.clone(),
        test_mode: cfg!(feature = "test-support")
            && std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1"),
        uid,
    };

    let active = inspect_active_work_readonly(&env.patmat_state_dir);
    let mut summary = active.summary;
    merge_surviving_exec_handles_into_summary(&probe_paths, &mut summary);

    if !active.db_exists {
        summary.source = format!("{}+exec_handles", summary.source);
        return QueueInventory::Absent { work: summary };
    }

    if active.db_readable && active.warning.is_none() {
        if let (Some(cutoff), Some(max_notification_seq)) =
            (active.max_queue_seq, active.max_notification_seq)
        {
            summary.source = format!("{}+exec_handles", summary.source);
            return QueueInventory::Complete {
                work: summary,
                cutoff,
                max_notification_seq: Some(max_notification_seq),
                pending_notification_count: active.pending_notification_count,
            };
        }
    }

    // Incomplete/degraded snapshot: preserve any best-effort display counts (merging persisted
    // gate snapshot ONLY when SQLite itself was unreadable), NEVER synthesize an allow cutoff.
    if !active.db_readable {
        if let Ok(Some(gate)) = QueueResumeGateStore::load_readonly(&env.patmat_state_dir, uid) {
            if gate.paused {
                summary.queued_count = summary
                    .queued_count
                    .saturating_add(gate.pending_snapshot.queued_count);
                summary.delivery_unknown_count = summary
                    .delivery_unknown_count
                    .saturating_add(gate.pending_snapshot.delivery_unknown_count);
                summary.items.extend(gate.pending_snapshot.items);
            }
        }
        summary.source = "passive_state_and_exec_handles".to_string();
    } else {
        summary.source = format!("{}+exec_handles", summary.source);
    }

    let reason = active.warning.unwrap_or_else(|| {
        "state.sqlite3 active-work snapshot is incomplete and cannot provide a safe queue cutoff"
            .to_string()
    });
    QueueInventory::Incomplete {
        work: summary,
        reason,
    }
}

/// Default strictly zero-write, zero-wake work-impact provider (#46 AC3): inspects live daemon
/// inventory (when already running) or read-only SQLite + surviving `exec-handles/*.json`
/// without ever waking a stopped daemon or mutating `state_dir`.
pub struct DefaultUninstallWorkImpactProvider;

impl UninstallWorkImpactProvider for DefaultUninstallWorkImpactProvider {
    fn inspect_active_work(&self, env: &InstallEnv) -> UninstallWorkSummary {
        inspect_queue_inventory(env).into_work()
    }

    fn inspect_active_work_with_completeness(
        &self,
        env: &InstallEnv,
    ) -> (UninstallWorkSummary, Option<String>) {
        match inspect_queue_inventory(env) {
            QueueInventory::Complete { work, .. } | QueueInventory::Absent { work } => (work, None),
            QueueInventory::Incomplete { work, reason } => (work, Some(reason)),
        }
    }
}

fn isolated_service_dir_override(env: &InstallEnv) -> Option<PathBuf> {
    #[cfg(feature = "test-support")]
    if std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1") {
        if let Ok(raw) = std::env::var("PATMAT_SERVICE_DIR") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(crate::paths::normalize_tmp_path(Path::new(trimmed)));
            }
        }
        return Some(env.patmat_state_dir.join("service"));
    }
    let _ = env;
    None
}

fn build_service_install_plan(
    env: &InstallEnv,
    include_login_autostart: bool,
) -> ServiceInstallPlan {
    let exe = env
        .binary_path
        .as_ref()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| env.shim_path.to_string_lossy().into_owned());
    let dir_override = isolated_service_dir_override(env);
    #[cfg(target_os = "linux")]
    {
        let mgr = crate::service_linux::SystemdUserServiceManager::current();
        mgr.plan_install(
            &exe,
            &env.home,
            dir_override.as_deref(),
            include_login_autostart,
        )
    }
    #[cfg(target_os = "macos")]
    {
        if TargetPlatform::current() == Some(TargetPlatform::MacosArm64) {
            let mgr = MacosLaunchdServiceManager::planner();
            return mgr.plan_install(
                &exe,
                &env.home,
                dir_override.as_deref(),
                include_login_autostart,
            );
        }
        let mgr = GenericServiceManager::current();
        mgr.plan_install(
            &exe,
            &env.home,
            dir_override.as_deref(),
            include_login_autostart,
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        if TargetPlatform::current() == Some(TargetPlatform::WindowsX64) {
            return patmat::service_windows::build_windows_service_install_plan(
                &env.repo_root,
                &exe,
                &env.home,
                dir_override.as_deref(),
                include_login_autostart,
            );
        }
        let mgr = GenericServiceManager::current();
        mgr.plan_install(
            &exe,
            &env.home,
            dir_override.as_deref(),
            include_login_autostart,
        )
    }
}

/// Build a complete, strictly zero-write plan for `patmat install [--dry-run]`.
#[allow(dead_code)]
pub fn plan_install(env: &InstallEnv, dry_run: bool) -> ExecutionPlan {
    plan_install_with_options(env, dry_run, &InstallPlanOptions::default())
}

/// Build a complete, strictly zero-write plan for `patmat install` with service/desktop/queue options.
pub fn plan_install_with_options(
    env: &InstallEnv,
    dry_run: bool,
    opts: &InstallPlanOptions,
) -> ExecutionPlan {
    let git = read_git_state_readonly(&env.repo_root);
    let manifest_path = InstallManifest::manifest_path(&env.install_state_dir);
    let backup_root = env.install_state_dir.join("backups/install");
    let service_plan = build_service_install_plan(env, opts.include_login_autostart);
    let desktop_clients = build_desktop_client_plans(
        env,
        &opts.selected_desktop_clients,
        &opts.desktop_app_overrides,
    );
    let (existing_queue_gate, existing_gate_warning) =
        match QueueResumeGateStore::load_readonly(&env.patmat_state_dir, effective_uid()) {
            Ok(gate) => (gate, None),
            Err(reason) => (None, Some(reason)),
        };

    let mut plan = OperationPlan {
        mode: "install".to_string(),
        dry_run,
        purge_data: false,
        preview_level: "full".to_string(),
        patmat_version: VERSION.to_string(),
        repo_root: env.repo_root.to_string_lossy().into_owned(),
        shim_path: env.shim_path.to_string_lossy().into_owned(),
        git_commit: git.commit.clone(),
        git_ref: git.branch_or_ref.clone(),
        pinned_ref: normalize_pinned_ref(env.pinned_ref.as_deref()),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        backup_root: backup_root.to_string_lossy().into_owned(),
        items: Vec::new(),
        restarts: Vec::new(),
        conflicts: Vec::new(),
        parse_errors: Vec::new(),
        incomplete_checks: Vec::new(),
        left_in_place: Vec::new(),
        service_plan: Some(service_plan.clone()),
        desktop_clients,
        uninstall_impact: None,
        queue_resume_gate: existing_queue_gate,
    };
    if let Some(reason) = existing_gate_warning {
        plan.incomplete_checks.push(IncompleteCheck {
            check: "queue_resume_gate".to_string(),
            reason,
        });
    }
    plan.items.push(PlanItem {
        id: "service:login_autostart".to_string(),
        kind: "service".to_string(),
        component: "service".to_string(),
        action: service_plan.action.clone(),
        path: service_plan.unit_path.clone(),
        target: env
            .binary_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        preserves_symlink: false,
        permissions: Some("0644".to_string()),
        backup_planned: false,
        summary: if service_plan.login_autostart_enabled {
            format!(
                "per-user {} service with login auto-start enabled (manual stop pauses scheduling; OS registration via {})",
                service_plan.service_manager.as_str(),
                service_plan.registration_owner
            )
        } else {
            format!(
                "per-user {} service in on-demand mode (--no-login-autostart)",
                service_plan.service_manager.as_str()
            )
        },
    });
    let mut ops = Vec::new();

    // 0. Repository & host prerequisite checks
    if !env.repo_root.join("SKILL.md").is_file() {
        plan.conflicts.push(ConflictItem {
            component: "repository".to_string(),
            kind: "missing_skill_md".to_string(),
            severity: "error".to_string(),
            path: Some(
                env.repo_root
                    .join("SKILL.md")
                    .to_string_lossy()
                    .into_owned(),
            ),
            actual_source: None,
            actual_version: None,
            expected_source: Some(env.repo_root.to_string_lossy().into_owned()),
            expected_version: Some(VERSION.to_string()),
            message: format!(
                "SKILL.md not found under {}; run this from a complete pat-mat repository.",
                env.repo_root.display()
            ),
            next_step: Some("Clone or switch to a complete pat-mat checkout.".to_string()),
        });
    }

    if !env.has_herdr && !env.has_hc {
        let severity = host_missing_severity(dry_run, cfg!(windows));
        let message = if cfg!(windows) {
            "neither herdr nor the Herdr app (hc) found on PATH; base installation will proceed, but agent collaboration is not ready until a host is installed: https://herdr.dev".to_string()
        } else {
            "neither herdr nor the Herdr app (hc) found on PATH; install one first: https://herdr.dev".to_string()
        };
        plan.conflicts.push(ConflictItem {
            component: "host".to_string(),
            kind: "host_missing".to_string(),
            severity: severity.to_string(),
            path: None,
            actual_source: None,
            actual_version: None,
            expected_source: None,
            expected_version: None,
            message,
            next_step: Some(
                "Install herdr or the Herdr app from https://herdr.dev, then rerun patmat install."
                    .to_string(),
            ),
        });
    }

    // Load existing ownership manifest purely read-only (distinguishing Absent vs Present vs Corrupt).
    let (existing_manifest, manifest_corrupt) = match InstallManifest::load_readonly(
        &env.install_state_dir,
    ) {
        Ok(m) => (m, false),
        Err(reason) => {
            plan.parse_errors.push(ParseErrorItem {
                    path: manifest_path.to_string_lossy().into_owned(),
                    format: "manifest".to_string(),
                    reason,
                    next_step: format!(
                        "Inspect or move aside the corrupted manifest at {}, then rerun patmat install.",
                        manifest_path.display()
                    ),
                });
            (None, true)
        }
    };
    let loaded_manifest = if manifest_corrupt {
        LoadedManifest::Corrupt
    } else if let Some(ref m) = existing_manifest {
        LoadedManifest::Present(m)
    } else {
        LoadedManifest::Absent
    };

    // Detect PATH, shim/binary version, and PATMAT_REF conflicts (strictly read-only).
    detect_global_conflicts(env, &git, loaded_manifest.as_manifest(), &mut plan, dry_run);

    // 1. Binary item (unified platform candidate lookup: `.exe` on Windows, native on Unix)
    let bundle_bin = bundle_binary_candidates_for_platform(&env.repo_root, cfg!(windows))
        .into_iter()
        .find(|p| is_executable_file(p));
    let release_bin_found = release_binary_candidates_for_platform(&env.repo_root, cfg!(windows))
        .into_iter()
        .find(|p| is_executable_file(p));
    let default_release_bin = if cfg!(windows) {
        env.repo_root.join("target/release/patmat-rs.exe")
    } else {
        env.repo_root.join("target/release/patmat-rs")
    };
    if let Some(ref ov) = env.binary_override {
        let valid = ov.is_absolute() && is_executable_file(ov);
        plan.items.push(PlanItem {
            id: "binary:patmat-rs".to_string(),
            kind: "binary_build".to_string(),
            component: "binary".to_string(),
            action: if valid { "keep" } else { "conflict" }.to_string(),
            path: ov.to_string_lossy().into_owned(),
            target: None,
            preserves_symlink: false,
            permissions: Some("0755".to_string()),
            backup_planned: false,
            summary: if valid {
                "PATMAT_BIN override ready".to_string()
            } else {
                "PATMAT_BIN override is missing or not executable".to_string()
            },
        });
        if !valid {
            plan.conflicts.push(ConflictItem {
                component: "binary".to_string(),
                kind: "invalid_patmat_bin".to_string(),
                severity: "error".to_string(),
                path: Some(ov.to_string_lossy().into_owned()),
                actual_source: None,
                actual_version: None,
                expected_source: Some(default_release_bin.to_string_lossy().into_owned()),
                expected_version: Some(VERSION.to_string()),
                message: format!(
                    "PATMAT_BIN ({}) must be an absolute executable path.",
                    ov.display()
                ),
                next_step: Some(
                    "Unset PATMAT_BIN or point it to an executable patmat-rs binary.".to_string(),
                ),
            });
        }
    } else if let Some(ref bbin) = bundle_bin {
        plan.items.push(PlanItem {
            id: "binary:patmat-rs".to_string(),
            kind: "release_bundle".to_string(),
            component: "binary".to_string(),
            action: "keep".to_string(),
            path: bbin.to_string_lossy().into_owned(),
            target: None,
            preserves_symlink: false,
            permissions: Some("0755".to_string()),
            backup_planned: false,
            summary: "prebuilt release bundle binary ready".to_string(),
        });
    } else if let Some(ref rbin) = release_bin_found {
        plan.items.push(PlanItem {
            id: "binary:patmat-rs".to_string(),
            kind: "binary_build".to_string(),
            component: "binary".to_string(),
            action: "update".to_string(),
            path: rbin.to_string_lossy().into_owned(),
            target: None,
            preserves_symlink: false,
            permissions: Some("0755".to_string()),
            backup_planned: false,
            summary: "cargo build --locked --release (skipped in --dry-run)".to_string(),
        });
    } else {
        plan.items.push(PlanItem {
            id: "binary:patmat-rs".to_string(),
            kind: "binary_build".to_string(),
            component: "binary".to_string(),
            action: "create".to_string(),
            path: default_release_bin.to_string_lossy().into_owned(),
            target: None,
            preserves_symlink: false,
            permissions: Some("0755".to_string()),
            backup_planned: false,
            summary: format!(
                "would build {} via cargo build --locked --release",
                default_release_bin.display()
            ),
        });
    }

    // 2. PATH launcher entrypoint (Unix: `~/.local/bin/patmat` symlink; Windows: native `bin\patmat.cmd`)
    #[cfg(not(windows))]
    let (bin_link, codex_cmd_path, adopt_legacy_links) = {
        let bin_link = env.home.join(".local/bin/patmat");
        let adopt_legacy_links = matches!(loaded_manifest, LoadedManifest::Absent);
        plan_symlink_install(
            "bin:patmat",
            "path",
            None,
            &bin_link,
            &env.shim_path,
            adopt_legacy_links,
            &mut plan,
            &mut ops,
        );

        let local_bin_dir = env.home.join(".local/bin");
        let bin_on_path = std::env::split_paths(&env.path_env).any(|p| p == local_bin_dir);
        if !bin_on_path {
            ops.push(PlannedOp::PrintNote {
                cli_header: None,
                message: "  note       ~/.local/bin is not on PATH; add it in your shell config"
                    .to_string(),
            });
        }

        // Determine command path for Codex MCP config (same rule as Phase 1).
        let bin_link_will_point_to_self = match fs::symlink_metadata(&bin_link) {
            Ok(m) if m.file_type().is_symlink() => {
                fs::read_link(&bin_link).ok().as_deref() == Some(env.shim_path.as_path())
            }
            Ok(_) => false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        let codex_cmd_path = if bin_link_will_point_to_self {
            bin_link.clone()
        } else {
            env.shim_path.clone()
        };
        (bin_link, codex_cmd_path, adopt_legacy_links)
    };
    #[cfg(windows)]
    let (bin_link, codex_cmd_path) = {
        let launcher_path = env.shim_path.clone();
        plan.items.push(PlanItem {
            id: "bin:patmat".to_string(),
            kind: "launcher".to_string(),
            component: "path".to_string(),
            action: "keep".to_string(),
            path: launcher_path.to_string_lossy().into_owned(),
            target: env
                .binary_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            preserves_symlink: false,
            permissions: None,
            backup_planned: false,
            summary:
                "Windows native launcher ready (no symlink required; install.ps1 adds bin to PATH)"
                    .to_string(),
        });
        if let Some(bin_dir) = launcher_path.parent() {
            let expected_norm = patmat::sys_windows::normalize_windows_key_path(bin_dir);
            let bin_on_path = std::env::split_paths(&env.path_env)
                .any(|p| patmat::sys_windows::normalize_windows_key_path(&p) == expected_norm);
            if !bin_on_path {
                ops.push(PlannedOp::PrintNote {
                    cli_header: None,
                    message: format!(
                        "  note       {} is not on PATH; add it to user PATH (or run install.ps1 without -SkipPathUpdate)",
                        bin_dir.display()
                    ),
                });
            }
        }
        (launcher_path.clone(), launcher_path)
    };

    // 3. Per-CLI skill install, card pointer, herdr integration, Codex MCP, Agy allow rule
    let mut found_any_cli = false;
    let mut seen_skill_links: HashSet<PathBuf> = HashSet::new();
    let mut affected_clis: Vec<&'static str> = Vec::new();
    #[cfg(windows)]
    let shared_agents_skill_dir = env.home.join(".agents/skills/pat-mat");

    for cli in KNOWN_CLIS {
        if find_on_path(&env.path_env, cli.bin).is_none() {
            continue;
        }
        found_any_cli = true;
        let cli_header = Some(cli.bin.to_string());
        let mut cli_changed = false;

        // Skill install (Unix: symlink to repo root; Windows: copy managed SKILL.md without
        // requiring symlink privileges or copying the whole repo).
        let skill_link = env.home.join(cli.skills_rel).join("pat-mat");
        let skill_id = format!("skill:{}", cli.bin);
        let first_for_path = seen_skill_links.insert(skill_link.clone());
        #[cfg(not(windows))]
        let skill_changed = plan_symlink_install(
            &skill_id,
            "skill",
            cli_header.clone(),
            &skill_link,
            &env.repo_root,
            adopt_legacy_links,
            &mut plan,
            &mut ops,
        );
        #[cfg(windows)]
        let skill_changed = plan_skill_copy_install(
            &skill_id,
            cli_header.clone(),
            &skill_link,
            &env.repo_root,
            skill_link == shared_agents_skill_dir,
            loaded_manifest,
            &mut plan,
            &mut ops,
        );
        if skill_changed && first_for_path {
            cli_changed = true;
        }

        // Card pointer in global instruction file
        let instr_path = env.home.join(cli.instructions_rel);
        let ptr_id = format!("pointer:{}", cli.bin);
        let ptr_ev =
            loaded_manifest.classify(&[ptr_id.as_str()], EntryKind::MarkdownSection, &instr_path);
        let ptr_inst_own = match ptr_ev {
            OwnershipEvidence::LegacyWithoutManifest => InstallOwnership::LegacyWithoutManifest,
            OwnershipEvidence::Untracked => InstallOwnership::Untracked,
            OwnershipEvidence::Preexisting => InstallOwnership::Preexisting,
            OwnershipEvidence::Managed(e) => InstallOwnership::Managed {
                expected_sha: e.section_sha256.as_deref(),
            },
        };
        match FileSnapshot::capture(&instr_path) {
            Ok(snap) => {
                let utf8_res = if snap.existed {
                    snap.orig_utf8().map(Some)
                } else {
                    Ok(None)
                };
                match utf8_res {
                    Err(reason) => {
                        plan.parse_errors.push(ParseErrorItem {
                            path: instr_path.to_string_lossy().into_owned(),
                            format: "utf8".to_string(),
                            reason,
                            next_step: format!(
                                "Fix non-UTF-8 content in {} before rerunning patmat install.",
                                instr_path.display()
                            ),
                        });
                        plan.items.push(PlanItem {
                            id: ptr_id,
                            kind: "config_file".to_string(),
                            component: "pointer".to_string(),
                            action: "parse_error".to_string(),
                            path: instr_path.to_string_lossy().into_owned(),
                            target: snap
                                .is_symlink
                                .then(|| snap.real_target.to_string_lossy().into_owned()),
                            preserves_symlink: snap.is_symlink,
                            permissions: snap.mode.map(fmt_mode),
                            backup_planned: false,
                            summary: "invalid UTF-8; original preserved".to_string(),
                        });
                    }
                    Ok(src_opt) => match patch_pointer_install(src_opt, ptr_inst_own) {
                        PointerInstallPatch::Ready { section_sha256 } => {
                            let content_sha = snap.orig_sha256.clone();
                            let adopt_legacy_ptr =
                                matches!(ptr_ev, OwnershipEvidence::LegacyWithoutManifest)
                                    && is_known_phase1_pointer_sha256(section_sha256.as_deref());
                            let record_section_sha256 = match ptr_ev {
                                OwnershipEvidence::Managed(e) => {
                                    // Never backfill a missing removal digest or overwrite a
                                    // mismatched digest on an existing Managed entry during a
                                    // no-op install.
                                    if e.section_sha256.is_some()
                                        && e.section_sha256.as_deref() == section_sha256.as_deref()
                                    {
                                        e.section_sha256.clone()
                                    } else {
                                        None
                                    }
                                }
                                OwnershipEvidence::LegacyWithoutManifest => {
                                    if adopt_legacy_ptr {
                                        section_sha256
                                    } else {
                                        None
                                    }
                                }
                                OwnershipEvidence::Preexisting | OwnershipEvidence::Untracked => {
                                    None
                                }
                            };
                            plan.items.push(PlanItem {
                                id: ptr_id.clone(),
                                kind: "config_file".to_string(),
                                component: "pointer".to_string(),
                                action: "keep".to_string(),
                                path: instr_path.to_string_lossy().into_owned(),
                                target: snap
                                    .is_symlink
                                    .then(|| snap.real_target.to_string_lossy().into_owned()),
                                preserves_symlink: snap.is_symlink,
                                permissions: snap.mode.map(fmt_mode),
                                backup_planned: false,
                                summary: "card pointer already current".to_string(),
                            });
                            ops.push(PlannedOp::RecordNoop {
                                id: ptr_id,
                                entry_kind: EntryKind::MarkdownSection,
                                component: "pointer".to_string(),
                                cli_header: cli_header.clone(),
                                path: instr_path.clone(),
                                target: Some(snap.real_target.clone()),
                                managed_section: Some("## pat&mat".to_string()),
                                content_sha256: content_sha,
                                section_sha256: record_section_sha256,
                                status_message: format!(
                                    "  ready      {} has the card pointer",
                                    instr_path.display()
                                ),
                                preserve_existing_ownership: true,
                                adopt_legacy_ownership: adopt_legacy_ptr,
                            });
                        }
                        PointerInstallPatch::PreservedUserModified => {
                            let (conflict_message, item_summary, note_message) = match ptr_ev {
                                OwnershipEvidence::LegacyWithoutManifest => (
                                    format!(
                                        "{} already has a custom ## pat&mat section (not a known Phase 1 pointer); left unchanged",
                                        instr_path.display()
                                    ),
                                    "custom ## pat&mat section does not match a known Phase 1 pointer; preserved"
                                        .to_string(),
                                    format!(
                                        "  skipped    {} already has a custom ## pat&mat section; left unchanged",
                                        instr_path.display()
                                    ),
                                ),
                                OwnershipEvidence::Preexisting => (
                                    format!(
                                        "{} ## pat&mat section existed before patmat install; left unchanged",
                                        instr_path.display()
                                    ),
                                    "## pat&mat existed before install; preserved".to_string(),
                                    format!(
                                        "  skipped    {} ## pat&mat existed before patmat install; left unchanged",
                                        instr_path.display()
                                    ),
                                ),
                                OwnershipEvidence::Untracked => (
                                    format!(
                                        "{} ## pat&mat section is not tracked in ownership manifest; left unchanged",
                                        instr_path.display()
                                    ),
                                    "## pat&mat is not tracked in ownership manifest; preserved"
                                        .to_string(),
                                    format!(
                                        "  skipped    {} ## pat&mat is not tracked in install-manifest.json; left unchanged",
                                        instr_path.display()
                                    ),
                                ),
                                OwnershipEvidence::Managed(e) if e.section_sha256.is_none() => (
                                    format!(
                                        "{} ## pat&mat manifest entry lacks section digest; left unchanged",
                                        instr_path.display()
                                    ),
                                    "## pat&mat manifest entry lacks required digest; preserved"
                                        .to_string(),
                                    format!(
                                        "  skipped    {} ## pat&mat lacks digest evidence in install-manifest.json; left unchanged",
                                        instr_path.display()
                                    ),
                                ),
                                OwnershipEvidence::Managed(_) => (
                                    format!(
                                        "{} ## pat&mat section was modified by user since install; left unchanged",
                                        instr_path.display()
                                    ),
                                    "user modified ## pat&mat since install; preserved".to_string(),
                                    format!(
                                        "  skipped    {} has user-modified ## pat&mat section; left unchanged",
                                        instr_path.display()
                                    ),
                                ),
                            };
                            plan.conflicts.push(ConflictItem {
                                component: format!("pointer_{}", cli.bin),
                                kind: "user_modified_section".to_string(),
                                severity: "warn".to_string(),
                                path: Some(instr_path.to_string_lossy().into_owned()),
                                actual_source: Some(snap.real_target.to_string_lossy().into_owned()),
                                actual_version: None,
                                expected_source: None,
                                expected_version: None,
                                message: conflict_message,
                                next_step: Some(
                                    "Review your custom ## pat&mat section or run `patmat pointer` to compare with the canonical pointer.".to_string(),
                                ),
                            });
                            plan.items.push(PlanItem {
                                id: ptr_id.clone(),
                                kind: "config_file".to_string(),
                                component: "pointer".to_string(),
                                action: "skip".to_string(),
                                path: instr_path.to_string_lossy().into_owned(),
                                target: snap
                                    .is_symlink
                                    .then(|| snap.real_target.to_string_lossy().into_owned()),
                                preserves_symlink: snap.is_symlink,
                                permissions: snap.mode.map(fmt_mode),
                                backup_planned: false,
                                summary: item_summary,
                            });
                            ops.push(PlannedOp::PrintNote {
                                cli_header: cli_header.clone(),
                                message: note_message,
                            });
                        }
                        PointerInstallPatch::Wrote {
                            new_content,
                            section_sha256,
                        } => {
                            cli_changed = true;
                            let action = if snap.existed { "update" } else { "create" };
                            let backup_planned = snap.existed;
                            let perm = snap
                                .mode
                                .map(|m| format!("preserve {}", fmt_mode(m)))
                                .unwrap_or_else(|| "0644".to_string());
                            plan.items.push(PlanItem {
                                id: ptr_id.clone(),
                                kind: "config_file".to_string(),
                                component: "pointer".to_string(),
                                action: action.to_string(),
                                path: instr_path.to_string_lossy().into_owned(),
                                target: snap
                                    .is_symlink
                                    .then(|| snap.real_target.to_string_lossy().into_owned()),
                                preserves_symlink: snap.is_symlink,
                                permissions: Some(perm),
                                backup_planned,
                                summary: "write ## pat&mat card pointer".to_string(),
                            });
                            ops.push(PlannedOp::WriteConfigFile {
                                id: ptr_id,
                                entry_kind: EntryKind::MarkdownSection,
                                component: "pointer".to_string(),
                                cli_header: cli_header.clone(),
                                managed_section: Some("## pat&mat".to_string()),
                                backup_label: format!("{}-pointer.md", cli.bin),
                                snapshot: snap,
                                new_bytes: new_content.into_bytes(),
                                create_mode: 0o644,
                                validation_kind: ValidationKind::Utf8Markdown,
                                section_sha256: Some(section_sha256),
                                section_preexisting: false,
                                status_message: format!(
                                    "  wrote      card pointer -> {}",
                                    instr_path.display()
                                ),
                                is_uninstall_removal: false,
                            });
                        }
                        PointerInstallPatch::Updated {
                            new_content,
                            section_sha256,
                        } => {
                            cli_changed = true;
                            let perm = snap
                                .mode
                                .map(|m| format!("preserve {}", fmt_mode(m)))
                                .unwrap_or_else(|| "0644".to_string());
                            plan.items.push(PlanItem {
                                id: ptr_id.clone(),
                                kind: "config_file".to_string(),
                                component: "pointer".to_string(),
                                action: "update".to_string(),
                                path: instr_path.to_string_lossy().into_owned(),
                                target: snap
                                    .is_symlink
                                    .then(|| snap.real_target.to_string_lossy().into_owned()),
                                preserves_symlink: snap.is_symlink,
                                permissions: Some(perm),
                                backup_planned: snap.existed,
                                summary: "update outdated ## pat&mat card pointer".to_string(),
                            });
                            ops.push(PlannedOp::WriteConfigFile {
                                id: ptr_id,
                                entry_kind: EntryKind::MarkdownSection,
                                component: "pointer".to_string(),
                                cli_header: cli_header.clone(),
                                managed_section: Some("## pat&mat".to_string()),
                                backup_label: format!("{}-pointer.md", cli.bin),
                                snapshot: snap,
                                new_bytes: new_content.into_bytes(),
                                create_mode: 0o644,
                                validation_kind: ValidationKind::Utf8Markdown,
                                section_sha256: Some(section_sha256),
                                section_preexisting: false,
                                status_message: format!(
                                    "  updated    card pointer -> {}",
                                    instr_path.display()
                                ),
                                is_uninstall_removal: false,
                            });
                        }
                    },
                }
            }
            Err(e) => {
                plan.parse_errors.push(ParseErrorItem {
                    path: instr_path.to_string_lossy().into_owned(),
                    format: "filesystem".to_string(),
                    reason: e.to_string(),
                    next_step: format!(
                        "Fix {} before rerunning patmat install.",
                        instr_path.display()
                    ),
                });
            }
        }

        // Herdr integration (do NOT invoke herdr in dry-run to guarantee zero daemon wake!)
        if env.has_herdr {
            let int_id = format!("herdr_integration:{}", cli.herdr_id);
            plan.items.push(PlanItem {
                id: int_id.clone(),
                kind: "herdr_integration".to_string(),
                component: "herdr_integration".to_string(),
                action: "ensure".to_string(),
                path: format!("herdr integration {}", cli.herdr_id),
                target: None,
                preserves_symlink: false,
                permissions: None,
                backup_planned: false,
                summary: format!("ensure herdr integration {} is installed", cli.herdr_id),
            });
            ops.push(PlannedOp::HerdrIntegrationInstall {
                id: int_id,
                cli_bin: cli.bin.to_string(),
                herdr_id: cli.herdr_id.to_string(),
            });
        }

        // Codex MCP registration
        if cli.bin == "codex" {
            let cxcfg = env.home.join(".codex/config.toml");
            let mcp_id = "mcp:codex".to_string();
            let mcp_ev =
                loaded_manifest.classify(&[mcp_id.as_str()], EntryKind::TomlSection, &cxcfg);
            let bin_link_str = bin_link.to_string_lossy().into_owned();
            let shim_str = env.shim_path.to_string_lossy().into_owned();
            let legacy_codex_cmds = [bin_link_str.as_str(), shim_str.as_str()];
            match FileSnapshot::capture(&cxcfg) {
                Ok(snap) => {
                    let utf8_res = if snap.existed {
                        snap.orig_utf8().map(Some)
                    } else {
                        Ok(None)
                    };
                    match utf8_res {
                        Err(reason) => {
                            plan.parse_errors.push(ParseErrorItem {
                                path: cxcfg.to_string_lossy().into_owned(),
                                format: "utf8".to_string(),
                                reason,
                                next_step: format!("Fix non-UTF-8 bytes in {}.", cxcfg.display()),
                            });
                        }
                        Ok(src_opt) => {
                            // Check if existing [mcp_servers.patmat].command points to another checkout
                            if let Some(src) = src_opt {
                                if let Ok(info) = inspect_codex_mcp(src) {
                                    if let Some(ref cmd_s) = info.command {
                                        check_mcp_command_conflict(
                                            cmd_s,
                                            &cxcfg,
                                            env,
                                            &mut plan.conflicts,
                                        );
                                    }
                                }
                            }
                            let matches_legacy_codex =
                                matches!(mcp_ev, OwnershipEvidence::LegacyWithoutManifest)
                                    && src_opt.is_some_and(|s| {
                                        is_legacy_phase1_codex_mcp_config(s, &legacy_codex_cmds)
                                    });
                            match patch_codex_mcp_install(
                                src_opt,
                                &codex_cmd_path.to_string_lossy(),
                            ) {
                                Err(pe) => {
                                    plan.parse_errors.push(ParseErrorItem {
                                        path: cxcfg.to_string_lossy().into_owned(),
                                        format: pe.format.to_string(),
                                        reason: pe.to_string(),
                                        next_step: format!(
                                            "Fix TOML syntax in {} (original file was preserved untouched), then rerun patmat install.",
                                            cxcfg.display()
                                        ),
                                    });
                                    plan.items.push(PlanItem {
                                        id: mcp_id,
                                        kind: "config_file".to_string(),
                                        component: "mcp".to_string(),
                                        action: "parse_error".to_string(),
                                        path: cxcfg.to_string_lossy().into_owned(),
                                        target: snap.is_symlink.then(|| {
                                            snap.real_target.to_string_lossy().into_owned()
                                        }),
                                        preserves_symlink: snap.is_symlink,
                                        permissions: snap.mode.map(fmt_mode),
                                        backup_planned: false,
                                        summary: format!("parse failed ({pe}); original preserved"),
                                    });
                                }
                                Ok(CodexMcpInstallPatch::Ready { section_sha256 }) => {
                                    plan.items.push(PlanItem {
                                        id: mcp_id.clone(),
                                        kind: "config_file".to_string(),
                                        component: "mcp".to_string(),
                                        action: "keep".to_string(),
                                        path: cxcfg.to_string_lossy().into_owned(),
                                        target: snap.is_symlink.then(|| {
                                            snap.real_target.to_string_lossy().into_owned()
                                        }),
                                        preserves_symlink: snap.is_symlink,
                                        permissions: snap.mode.map(fmt_mode),
                                        backup_planned: false,
                                        summary: "[mcp_servers.patmat] already configured"
                                            .to_string(),
                                    });
                                    ops.push(PlannedOp::RecordNoop {
                                        id: mcp_id,
                                        entry_kind: EntryKind::TomlSection,
                                        component: "mcp".to_string(),
                                        cli_header: cli_header.clone(),
                                        path: cxcfg.clone(),
                                        target: Some(snap.real_target.clone()),
                                        managed_section: Some("[mcp_servers.patmat]".to_string()),
                                        content_sha256: snap.orig_sha256.clone(),
                                        section_sha256,
                                        status_message: format!(
                                            "  ready      {} has the patmat MCP server",
                                            cxcfg.display()
                                        ),
                                        preserve_existing_ownership: true,
                                        adopt_legacy_ownership: matches_legacy_codex,
                                    });
                                }
                                Ok(CodexMcpInstallPatch::Wrote {
                                    new_content,
                                    section_sha256,
                                }) => {
                                    cli_changed = true;
                                    let action = if snap.existed { "update" } else { "create" };
                                    let perm = snap
                                        .mode
                                        .map(|m| format!("preserve {}", fmt_mode(m)))
                                        .unwrap_or_else(|| "0644".to_string());
                                    plan.items.push(PlanItem {
                                        id: mcp_id.clone(),
                                        kind: "config_file".to_string(),
                                        component: "mcp".to_string(),
                                        action: action.to_string(),
                                        path: cxcfg.to_string_lossy().into_owned(),
                                        target: snap.is_symlink.then(|| {
                                            snap.real_target.to_string_lossy().into_owned()
                                        }),
                                        preserves_symlink: snap.is_symlink,
                                        permissions: Some(perm),
                                        backup_planned: snap.existed,
                                        summary: "add [mcp_servers.patmat]".to_string(),
                                    });
                                    ops.push(PlannedOp::WriteConfigFile {
                                        id: mcp_id,
                                        entry_kind: EntryKind::TomlSection,
                                        component: "mcp".to_string(),
                                        cli_header: cli_header.clone(),
                                        managed_section: Some("[mcp_servers.patmat]".to_string()),
                                        backup_label: "codex-config.toml".to_string(),
                                        snapshot: snap,
                                        new_bytes: new_content.into_bytes(),
                                        create_mode: 0o644,
                                        validation_kind: ValidationKind::Toml,
                                        section_sha256: Some(section_sha256),
                                        section_preexisting: false,
                                        status_message: format!(
                                            "  wrote      patmat MCP server -> {}",
                                            cxcfg.display()
                                        ),
                                        is_uninstall_removal: false,
                                    });
                                }
                                Ok(CodexMcpInstallPatch::UpdatedEnvVars {
                                    new_content,
                                    section_sha256,
                                }) => {
                                    cli_changed = true;
                                    // Distinguish patching env_vars on a user's pre-existing
                                    // [mcp_servers.patmat] section from upgrading an installer-owned
                                    // or standard Phase 1 section so uninstall never deletes a
                                    // user's pre-existing table.
                                    let prev_owned =
                                        matches!(mcp_ev, OwnershipEvidence::Managed(_))
                                            || matches_legacy_codex;
                                    let section_preexisting = !prev_owned;
                                    let perm = snap
                                        .mode
                                        .map(|m| format!("preserve {}", fmt_mode(m)))
                                        .unwrap_or_else(|| "0644".to_string());
                                    plan.items.push(PlanItem {
                                        id: mcp_id.clone(),
                                        kind: "config_file".to_string(),
                                        component: "mcp".to_string(),
                                        action: "update".to_string(),
                                        path: cxcfg.to_string_lossy().into_owned(),
                                        target: snap.is_symlink.then(|| snap.real_target.to_string_lossy().into_owned()),
                                        preserves_symlink: snap.is_symlink,
                                        permissions: Some(perm),
                                        backup_planned: snap.existed,
                                        summary: "update [mcp_servers.patmat].env_vars (add missing HERDR/HC vars)".to_string(),
                                    });
                                    ops.push(PlannedOp::WriteConfigFile {
                                        id: mcp_id,
                                        entry_kind: EntryKind::TomlSection,
                                        component: "mcp".to_string(),
                                        cli_header: cli_header.clone(),
                                        managed_section: Some("[mcp_servers.patmat]".to_string()),
                                        backup_label: "codex-config.toml".to_string(),
                                        snapshot: snap,
                                        new_bytes: new_content.into_bytes(),
                                        create_mode: 0o644,
                                        validation_kind: ValidationKind::Toml,
                                        section_sha256: Some(section_sha256),
                                        section_preexisting,
                                        status_message: format!(
                                            "  updated    patmat MCP server env_vars -> {}",
                                            cxcfg.display()
                                        ),
                                        is_uninstall_removal: false,
                                    });
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    plan.parse_errors.push(ParseErrorItem {
                        path: cxcfg.to_string_lossy().into_owned(),
                        format: "filesystem".to_string(),
                        reason: e.to_string(),
                        next_step: format!(
                            "Fix {} before rerunning patmat install.",
                            cxcfg.display()
                        ),
                    });
                }
            }
        }

        // Antigravity sandbox allow rule
        if cli.bin == "agy" {
            let agyset = env.home.join(".gemini/antigravity-cli/settings.json");
            let agy_id = "permission:agy".to_string();
            match FileSnapshot::capture(&agyset) {
                Ok(snap) => {
                    let utf8_res = if snap.existed {
                        snap.orig_utf8().map(Some)
                    } else {
                        Ok(None)
                    };
                    match utf8_res {
                        Err(reason) => {
                            plan.parse_errors.push(ParseErrorItem {
                                path: agyset.to_string_lossy().into_owned(),
                                format: "utf8".to_string(),
                                reason,
                                next_step: format!("Fix non-UTF-8 bytes in {}.", agyset.display()),
                            });
                        }
                        Ok(src_opt) => match patch_agy_settings_install(src_opt) {
                            Err(pe) => {
                                plan.parse_errors.push(ParseErrorItem {
                                    path: agyset.to_string_lossy().into_owned(),
                                    format: pe.format.to_string(),
                                    reason: pe.to_string(),
                                    next_step: format!(
                                        "Fix JSON syntax in {} (original file was preserved untouched), then rerun patmat install.",
                                        agyset.display()
                                    ),
                                });
                                plan.items.push(PlanItem {
                                    id: agy_id,
                                    kind: "config_file".to_string(),
                                    component: "permission".to_string(),
                                    action: "parse_error".to_string(),
                                    path: agyset.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: format!("parse failed ({pe}); original preserved"),
                                });
                            }
                            Ok(AgyInstallPatch::Ready) => {
                                plan.items.push(PlanItem {
                                    id: agy_id.clone(),
                                    kind: "config_file".to_string(),
                                    component: "permission".to_string(),
                                    action: "keep".to_string(),
                                    path: agyset.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: "command(patmat) already allowed".to_string(),
                                });
                                ops.push(PlannedOp::RecordNoop {
                                    id: agy_id,
                                    entry_kind: EntryKind::JsonRule,
                                    component: "permission".to_string(),
                                    cli_header: cli_header.clone(),
                                    path: agyset.clone(),
                                    target: Some(snap.real_target.clone()),
                                    managed_section: Some(AGY_ALLOW_RULE.to_string()),
                                    content_sha256: snap.orig_sha256.clone(),
                                    section_sha256: Some(sha256_hex(AGY_ALLOW_RULE.as_bytes())),
                                    status_message: format!(
                                        "  ready      {} allows patmat",
                                        agyset.display()
                                    ),
                                    preserve_existing_ownership: true,
                                    adopt_legacy_ownership: false,
                                });
                            }
                            Ok(AgyInstallPatch::Wrote { new_content }) => {
                                cli_changed = true;
                                let action = if snap.existed { "update" } else { "create" };
                                let perm = snap
                                    .mode
                                    .map(|m| format!("preserve {}", fmt_mode(m)))
                                    .unwrap_or_else(|| "0600".to_string());
                                plan.items.push(PlanItem {
                                    id: agy_id.clone(),
                                    kind: "config_file".to_string(),
                                    component: "permission".to_string(),
                                    action: action.to_string(),
                                    path: agyset.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: Some(perm),
                                    backup_planned: snap.existed,
                                    summary: "add command(patmat) to permissions.allow".to_string(),
                                });
                                ops.push(PlannedOp::WriteConfigFile {
                                    id: agy_id,
                                    entry_kind: EntryKind::JsonRule,
                                    component: "permission".to_string(),
                                    cli_header: cli_header.clone(),
                                    managed_section: Some(AGY_ALLOW_RULE.to_string()),
                                    backup_label: "agy-settings.json".to_string(),
                                    snapshot: snap,
                                    new_bytes: new_content.into_bytes(),
                                    create_mode: 0o600,
                                    validation_kind: ValidationKind::JsonAgy,
                                    section_sha256: Some(sha256_hex(AGY_ALLOW_RULE.as_bytes())),
                                    section_preexisting: false,
                                    status_message: format!(
                                        "  wrote      command(patmat) allow rule -> {}",
                                        agyset.display()
                                    ),
                                    is_uninstall_removal: false,
                                });
                            }
                        },
                    }
                }
                Err(e) => {
                    plan.parse_errors.push(ParseErrorItem {
                        path: agyset.to_string_lossy().into_owned(),
                        format: "filesystem".to_string(),
                        reason: e.to_string(),
                        next_step: format!(
                            "Fix {} before rerunning patmat install.",
                            agyset.display()
                        ),
                    });
                }
            }
        }

        if cli_changed {
            affected_clis.push(cli.bin);
        }
    }

    // 4. Herdr sidebar config
    let mut sidebar_changed = false;
    if env.has_herdr {
        let cfg = &env.herdr_config_path;
        let sb_id = "sidebar:herdr".to_string();
        let sb_ev = loaded_manifest.classify(&[sb_id.as_str()], EntryKind::TomlSection, cfg);
        match FileSnapshot::capture(cfg) {
            Ok(snap) => {
                let utf8_res = if snap.existed {
                    snap.orig_utf8().map(Some)
                } else {
                    Ok(None)
                };
                match utf8_res {
                    Err(reason) => {
                        plan.parse_errors.push(ParseErrorItem {
                            path: cfg.to_string_lossy().into_owned(),
                            format: "utf8".to_string(),
                            reason,
                            next_step: format!("Fix non-UTF-8 bytes in {}.", cfg.display()),
                        });
                    }
                    Ok(src_opt) => {
                        // Do not overwrite an untracked, preexisting, or missing-digest legacy
                        // sidebar block when a manifest already exists (SPEC-W1).
                        let preserve_unowned_legacy_sidebar = src_opt.and_then(|src| {
                            let sinfo = inspect_herdr_sidebar(src).ok()?;
                            if !sinfo.is_legacy_default {
                                return None;
                            }
                            let allowed_to_upgrade = match sb_ev {
                                OwnershipEvidence::LegacyWithoutManifest => true,
                                OwnershipEvidence::Managed(e) => {
                                    e.section_sha256.is_some()
                                        && e.section_sha256.as_deref()
                                            == sinfo.section_sha256.as_deref()
                                }
                                OwnershipEvidence::Untracked | OwnershipEvidence::Preexisting => {
                                    false
                                }
                            };
                            if allowed_to_upgrade {
                                None
                            } else {
                                Some(sinfo.section_sha256)
                            }
                        });
                        let patch_res = if let Some(sec_sha) = preserve_unowned_legacy_sidebar {
                            Ok(SidebarInstallPatch::Ready {
                                section_sha256: sec_sha,
                            })
                        } else {
                            patch_herdr_sidebar_install(src_opt)
                        };
                        match patch_res {
                            Err(pe) => {
                                plan.parse_errors.push(ParseErrorItem {
                                    path: cfg.to_string_lossy().into_owned(),
                                    format: pe.format.to_string(),
                                    reason: pe.to_string(),
                                    next_step: format!(
                                        "Fix TOML syntax in {} (original file was preserved untouched), then rerun patmat install.",
                                        cfg.display()
                                    ),
                                });
                                plan.items.push(PlanItem {
                                    id: sb_id,
                                    kind: "config_file".to_string(),
                                    component: "cards".to_string(),
                                    action: "parse_error".to_string(),
                                    path: cfg.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: format!("parse failed ({pe}); original preserved"),
                                });
                            }
                            Ok(SidebarInstallPatch::Ready { section_sha256 }) => {
                                plan.items.push(PlanItem {
                                    id: sb_id.clone(),
                                    kind: "config_file".to_string(),
                                    component: "cards".to_string(),
                                    action: "keep".to_string(),
                                    path: cfg.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: "herdr sidebar already shows $short / $role / $doing"
                                        .to_string(),
                                });
                                ops.push(PlannedOp::RecordNoop {
                                    id: sb_id,
                                    entry_kind: EntryKind::TomlSection,
                                    component: "cards".to_string(),
                                    cli_header: Some("herdr sidebar".to_string()),
                                    path: cfg.clone(),
                                    target: Some(snap.real_target.clone()),
                                    managed_section: Some("[ui.sidebar.agents]".to_string()),
                                    content_sha256: snap.orig_sha256.clone(),
                                    section_sha256,
                                    status_message: format!("  ready      {}", cfg.display()),
                                    preserve_existing_ownership: true,
                                    adopt_legacy_ownership: false,
                                });
                            }
                            Ok(SidebarInstallPatch::CustomTodo) => {
                                plan.items.push(PlanItem {
                                    id: sb_id,
                                    kind: "config_file".to_string(),
                                    component: "cards".to_string(),
                                    action: "todo".to_string(),
                                    path: cfg.to_string_lossy().into_owned(),
                                    target: snap.is_symlink.then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: "custom [ui.sidebar.agents] preserved; add $short, $role, $doing by hand".to_string(),
                                });
                                ops.push(PlannedOp::PrintNote {
                                    cli_header: Some("herdr sidebar".to_string()),
                                    message: format!(
                                        "  todo       {} already has a custom [ui.sidebar.agents]; add $short, $role, $doing to its rows by hand",
                                        cfg.display()
                                    ),
                                });
                            }
                            Ok(SidebarInstallPatch::Wrote {
                                new_content,
                                section_sha256,
                            }) => {
                                sidebar_changed = true;
                                let action = if snap.existed { "update" } else { "create" };
                                let perm = snap
                                    .mode
                                    .map(|m| format!("preserve {}", fmt_mode(m)))
                                    .unwrap_or_else(|| "0644".to_string());
                                plan.items.push(PlanItem {
                                    id: sb_id.clone(),
                                    kind: "config_file".to_string(),
                                    component: "cards".to_string(),
                                    action: action.to_string(),
                                    path: cfg.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: Some(perm),
                                    backup_planned: snap.existed,
                                    summary: "add [ui.sidebar.agents] card rows".to_string(),
                                });
                                ops.push(PlannedOp::WriteConfigFile {
                                    id: sb_id,
                                    entry_kind: EntryKind::TomlSection,
                                    component: "cards".to_string(),
                                    cli_header: Some("herdr sidebar".to_string()),
                                    managed_section: Some("[ui.sidebar.agents]".to_string()),
                                    backup_label: "herdr-config.toml".to_string(),
                                    snapshot: snap,
                                    new_bytes: new_content.into_bytes(),
                                    create_mode: 0o644,
                                    validation_kind: ValidationKind::Toml,
                                    section_sha256: Some(section_sha256),
                                    section_preexisting: false,
                                    status_message: format!(
                                        "  wrote      card rows -> {}",
                                        cfg.display()
                                    ),
                                    is_uninstall_removal: false,
                                });
                            }
                        }
                    }
                }
            }
            Err(e) => {
                plan.parse_errors.push(ParseErrorItem {
                    path: cfg.to_string_lossy().into_owned(),
                    format: "filesystem".to_string(),
                    reason: e.to_string(),
                    next_step: format!("Fix {} before rerunning patmat install.", cfg.display()),
                });
            }
        }
    }

    // 5. Herdr app cards mod
    let mut cards_mod_changed = false;
    if env.herdr_app_home.is_dir() {
        let mod_dir = env.herdr_app_home.join("mods/patmat");
        let cards_mod_fresh = !mod_dir.is_dir();
        let mut mod_copies = Vec::new();
        for fname in ["main.js", "mod.json"] {
            let src_file = env.repo_root.join("mods/patmat").join(fname);
            let dst_file = mod_dir.join(fname);
            let id = format!("cards_mod:{fname}");
            let new_bytes = match fs::read(&src_file) {
                Ok(b) => b,
                Err(e) => {
                    plan.parse_errors.push(ParseErrorItem {
                        path: src_file.to_string_lossy().into_owned(),
                        format: "filesystem".to_string(),
                        reason: format!("missing repository mod file: {e}"),
                        next_step: "Run patmat install from a complete pat-mat repository."
                            .to_string(),
                    });
                    continue;
                }
            };
            match FileSnapshot::capture(&dst_file) {
                Ok(snap) => {
                    let changed = !snap.existed || snap.orig_bytes != new_bytes;
                    // SPEC-W1: Explicit ownership check before overwriting or adopting an existing
                    // cards mod file. Untracked, preexisting, missing-digest, or non-Phase-1 files
                    // are NEVER overwritten and NEVER adopted as `Created`.
                    let mod_ev =
                        loaded_manifest.classify(&[id.as_str()], EntryKind::CopiedFile, &dst_file);
                    let (can_overwrite, preserve_reason, adopt_legacy_ownership, track_in_manifest) =
                        if !snap.existed {
                            (true, None, false, true)
                        } else {
                            match mod_ev {
                                OwnershipEvidence::Managed(e) => {
                                    match e.content_sha256.as_deref() {
                                        None => (
                                            false,
                                            Some(format!(
                                                "{} manifest entry lacks content digest; left unchanged",
                                                dst_file.display()
                                            )),
                                            false,
                                            false,
                                        ),
                                        Some(prev) if snap.orig_sha256.as_deref() != Some(prev) => {
                                            (
                                                false,
                                                Some(format!(
                                                    "{} was modified by user since install; left unchanged",
                                                    dst_file.display()
                                                )),
                                                false,
                                                false,
                                            )
                                        }
                                        Some(_) => (true, None, false, true),
                                    }
                                }
                                OwnershipEvidence::Preexisting => (
                                    false,
                                    Some(format!(
                                        "{} existed before patmat install; left unchanged",
                                        dst_file.display()
                                    )),
                                    false,
                                    true,
                                ),
                                OwnershipEvidence::Untracked => (
                                    false,
                                    Some(format!(
                                        "{} is not tracked in ownership manifest; left unchanged",
                                        dst_file.display()
                                    )),
                                    false,
                                    false,
                                ),
                                OwnershipEvidence::LegacyWithoutManifest => {
                                    if is_known_phase1_mod_file(fname, snap.orig_sha256.as_deref())
                                    {
                                        (true, None, true, true)
                                    } else {
                                        (
                                            false,
                                            Some(format!(
                                                "{} already exists and does not match a known Phase 1 cards mod; left unchanged",
                                                dst_file.display()
                                            )),
                                            false,
                                            !changed,
                                        )
                                    }
                                }
                            }
                        };
                    let preserve_user_modified = snap.existed && changed && !can_overwrite;
                    if preserve_user_modified {
                        plan.conflicts.push(ConflictItem {
                            component: "cards_mod".to_string(),
                            kind: "user_modified_file".to_string(),
                            severity: "warn".to_string(),
                            path: Some(dst_file.to_string_lossy().into_owned()),
                            actual_source: Some(dst_file.to_string_lossy().into_owned()),
                            actual_version: None,
                            expected_source: Some(src_file.to_string_lossy().into_owned()),
                            expected_version: Some(VERSION.to_string()),
                            message: preserve_reason.clone().unwrap_or_else(|| {
                                format!(
                                    "{} was modified locally since install; left unchanged",
                                    dst_file.display()
                                )
                            }),
                            next_step: Some(format!(
                                "Review local edits in {} or remove it and rerun `patmat install` to reinstall the bundled cards mod.",
                                dst_file.display()
                            )),
                        });
                    }
                    let will_write = changed && !preserve_user_modified;
                    if will_write {
                        cards_mod_changed = true;
                    }
                    let action = if preserve_user_modified {
                        "skip"
                    } else if !changed {
                        "keep"
                    } else if snap.existed {
                        "update"
                    } else {
                        "create"
                    };
                    let perm = snap
                        .mode
                        .map(|m| format!("preserve {}", fmt_mode(m)))
                        .unwrap_or_else(|| "0644".to_string());
                    plan.items.push(PlanItem {
                        id: id.clone(),
                        kind: "copied_file".to_string(),
                        component: "cards".to_string(),
                        action: action.to_string(),
                        path: dst_file.to_string_lossy().into_owned(),
                        target: Some(src_file.to_string_lossy().into_owned()),
                        preserves_symlink: snap.is_symlink,
                        permissions: Some(perm),
                        backup_planned: snap.existed && will_write,
                        summary: if preserve_user_modified {
                            preserve_reason.clone().unwrap_or_else(|| {
                                format!(
                                    "Herdr app cards mod {fname} was modified by user since install; preserved"
                                )
                            })
                        } else if will_write {
                            format!("install Herdr app cards mod {fname}")
                        } else {
                            format!("Herdr app cards mod {fname} already up to date")
                        },
                    });
                    mod_copies.push(PlannedModCopy {
                        id,
                        filename: fname.to_string(),
                        snapshot: snap,
                        new_bytes,
                        changed: will_write,
                        preserve_user_modified,
                        preserve_reason,
                        adopt_legacy_ownership,
                        track_in_manifest,
                    });
                }
                Err(e) => {
                    plan.parse_errors.push(ParseErrorItem {
                        path: dst_file.to_string_lossy().into_owned(),
                        format: "filesystem".to_string(),
                        reason: e.to_string(),
                        next_step: format!(
                            "Fix {} before rerunning patmat install.",
                            dst_file.display()
                        ),
                    });
                }
            }
        }
        ops.push(PlannedOp::CopyCardsMod {
            mod_dir,
            fresh_dir: cards_mod_fresh,
            files: mod_copies,
        });
    } else if env.has_hc {
        ops.push(PlannedOp::PrintNote {
            cli_header: Some("Herdr app".to_string()),
            message: format!(
                "  note       {} does not exist yet; open the Herdr app once, then rerun patmat install",
                env.herdr_app_home.display()
            ),
        });
    }

    // 5b. macOS launchd per-user LaunchAgent service installation (Issue #49 AC1).
    if service_plan.platform == TargetPlatform::MacosArm64 {
        let unit_path = PathBuf::from(&service_plan.unit_path);
        let new_bytes = service_plan.unit_preview.as_bytes().to_vec();
        if let Ok(meta) = fs::symlink_metadata(&unit_path) {
            if meta.file_type().is_symlink() {
                plan.parse_errors.push(ParseErrorItem {
                    path: unit_path.to_string_lossy().into_owned(),
                    format: "plist".to_string(),
                    reason: "launchd unit path is a symlink; refusing to overwrite symlinked LaunchAgent plist".to_string(),
                    next_step: format!(
                        "Remove or replace the symlink at {} with a regular plist file, then rerun `patmat install`.",
                        unit_path.display()
                    ),
                });
            }
        }
        if !plan
            .parse_errors
            .iter()
            .any(|pe| pe.path == service_plan.unit_path)
        {
            match FileSnapshot::capture(&unit_path) {
                Ok(snap) => {
                    let svc_ev = loaded_manifest.classify(
                        &["service:login_autostart"],
                        EntryKind::ServiceUnit,
                        &unit_path,
                    );
                    let mut preserve_user_modified = false;
                    let mut preserve_reason = None;
                    let mut adopt_legacy_ownership = false;
                    if snap.existed {
                        let cur_sha = snap.orig_sha256.as_deref();
                        match svc_ev {
                            OwnershipEvidence::Managed(entry) => {
                                if let Some(exp_sha) = entry.content_sha256.as_deref() {
                                    if cur_sha != Some(exp_sha) && snap.orig_bytes != new_bytes {
                                        preserve_user_modified = true;
                                        preserve_reason = Some(format!(
                                            "launchd plist {} was modified by user since install; preserved",
                                            unit_path.display()
                                        ));
                                    }
                                }
                            }
                            OwnershipEvidence::LegacyWithoutManifest => {
                                if crate::service_macos::validate_launchd_plist(&snap.orig_bytes)
                                    .is_ok()
                                {
                                    adopt_legacy_ownership = true;
                                } else {
                                    preserve_user_modified = true;
                                    preserve_reason = Some(format!(
                                        "pre-existing launchd plist {} is not a standard patmat plist; preserved",
                                        unit_path.display()
                                    ));
                                }
                            }
                            OwnershipEvidence::Preexisting | OwnershipEvidence::Untracked => {
                                if snap.orig_bytes != new_bytes {
                                    preserve_user_modified = true;
                                    preserve_reason = Some(format!(
                                        "pre-existing launchd plist {} is not owned by patmat install; preserved",
                                        unit_path.display()
                                    ));
                                }
                            }
                        }
                    }
                    let changed =
                        !preserve_user_modified && (!snap.existed || snap.orig_bytes != new_bytes);
                    if let Some(svc_item) = plan
                        .items
                        .iter_mut()
                        .find(|i| i.id == "service:login_autostart")
                    {
                        svc_item.backup_planned = snap.existed && changed;
                    }
                    ops.push(PlannedOp::InstallMacosLaunchdService {
                        id: "service:login_autostart".to_string(),
                        unit_path,
                        enable_login_autostart: service_plan.login_autostart_enabled,
                        snapshot: snap,
                        new_bytes,
                        changed,
                        preserve_user_modified,
                        preserve_reason,
                        adopt_legacy_ownership,
                    });
                }
                Err(e) => {
                    plan.parse_errors.push(ParseErrorItem {
                        path: unit_path.to_string_lossy().into_owned(),
                        format: "filesystem".to_string(),
                        reason: e.to_string(),
                        next_step: format!(
                            "Fix {} before rerunning patmat install.",
                            unit_path.display()
                        ),
                    });
                }
            }
        }
    }

    // 5b-win. Windows per-user login startup item (`patmat-daemon.cmd`) planned into `PlannedOp`
    //         so installation, upgrade, `--no-login-autostart` removal, digest preservation, and
    //         manifest persistence execute atomically before `install-manifest.json` is saved.
    if service_plan.platform == TargetPlatform::WindowsX64 {
        let unit_path = PathBuf::from(&service_plan.unit_path);
        let exe_path = env
            .binary_path
            .as_ref()
            .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
            .unwrap_or_else(|| env.shim_path.clone());
        plan_windows_login_item_install(
            &unit_path,
            &env.repo_root,
            &exe_path,
            service_plan.login_autostart_enabled,
            loaded_manifest,
            &mut plan,
            &mut ops,
        );
    }

    // 5c. Selected desktop management client setup (Issue #49 AC2).
    if !opts.selected_desktop_clients.is_empty() {
        let desktop_exe = env
            .binary_path
            .clone()
            .unwrap_or_else(|| env.shim_path.clone());
        for selected_id in &opts.selected_desktop_clients {
            let Some(dc) = plan
                .desktop_clients
                .iter()
                .find(|d| d.client_id == *selected_id)
                .cloned()
            else {
                continue;
            };
            match prevalidate_desktop_config_readonly(&dc.client_id, &env.home) {
                Ok(cfg_opt) => {
                    let (cfg_str, is_sym, existed) = if let Some(ref cp) = cfg_opt {
                        let snap = FileSnapshot::capture(cp).ok();
                        (
                            cp.to_string_lossy().into_owned(),
                            snap.as_ref().is_some_and(|s| s.is_symlink),
                            snap.as_ref().is_some_and(|s| s.existed),
                        )
                    } else {
                        ("in-app-connectors-ui".to_string(), false, false)
                    };
                    let backup_planned = existed
                        && dc.config_strategy != DesktopConfigStrategy::InAppSettingsGuidanceOnly;
                    plan.items.push(PlanItem {
                        id: desktop_manifest_id(&dc.client_id),
                        kind: "desktop_mcp".to_string(),
                        component: "desktop".to_string(),
                        action: match dc.config_strategy {
                            DesktopConfigStrategy::InAppSettingsGuidanceOnly => {
                                "guide_in_app".to_string()
                            }
                            DesktopConfigStrategy::BackupAndMergeIndependent => {
                                "backup_and_merge".to_string()
                            }
                            DesktopConfigStrategy::RequireCliIsolationProofBeforeMerge => {
                                "prove_isolation_and_merge".to_string()
                            }
                        },
                        path: cfg_str,
                        target: dc.detected_app_path.clone(),
                        preserves_symlink: is_sym,
                        permissions: None,
                        backup_planned,
                        summary: format!(
                            "selective desktop management setup for {} (zero credentials in client config; pending until verified connected)",
                            dc.display_name
                        ),
                    });
                    ops.push(PlannedOp::SetupDesktopClient {
                        client_id: dc.client_id.clone(),
                        display_name: dc.display_name.clone(),
                        detected_app_path: dc.detected_app_path.as_deref().map(PathBuf::from),
                        requested_scope: opts.desktop_scope,
                        executable_path: desktop_exe.clone(),
                        strategy: dc.config_strategy,
                    });
                }
                Err((bad_path, fmt, reason)) => {
                    plan.parse_errors.push(ParseErrorItem {
                        path: bad_path.to_string_lossy().into_owned(),
                        format: fmt.to_string(),
                        reason,
                        next_step: format!(
                            "Fix malformed desktop config at {} before rerunning `patmat install --desktop {}` (original preserved untouched).",
                            bad_path.display(),
                            dc.client_id
                        ),
                    });
                }
            }
        }
    }

    // 6. Manifest item
    plan.items.push(PlanItem {
        id: "manifest:install".to_string(),
        kind: "manifest".to_string(),
        component: "manifest".to_string(),
        action: if manifest_path.exists() {
            "update"
        } else {
            "create"
        }
        .to_string(),
        path: manifest_path.to_string_lossy().into_owned(),
        target: None,
        preserves_symlink: false,
        permissions: Some("0600".to_string()),
        backup_planned: false,
        summary: "record installer ownership entries and SHA-256 digests".to_string(),
    });

    // 7. Restart impacts
    plan.restarts.push(RestartImpact {
        component: "patmat_daemon".to_string(),
        required: false,
        reason: "if a patmat daemon from an older build is already running, restart it so it runs the installed binary".to_string(),
        action: "patmat daemon restart".to_string(),
    });
    if sidebar_changed {
        plan.restarts.push(RestartImpact {
            component: "herdr".to_string(),
            required: true,
            reason: "herdr sidebar config will be updated".to_string(),
            action: "herdr server reload-config (or restart herdr)".to_string(),
        });
    }
    if cards_mod_changed {
        plan.restarts.push(RestartImpact {
            component: "herdr_app".to_string(),
            required: true,
            reason: "Herdr app cards mod will be installed/updated".to_string(),
            action: "open or reload 'pat&mat cards' in Herdr.app".to_string(),
        });
    }
    if !affected_clis.is_empty() {
        plan.restarts.push(RestartImpact {
            component: format!("cli_agents ({})", affected_clis.join(", ")),
            required: true,
            reason: "skill, card pointer, MCP, or allow-rule configs will change".to_string(),
            action: "start or restart affected CLI agents inside herdr / Herdr.app".to_string(),
        });
    }

    // 7b. Linux `systemd --user` service unit (`patmatd.service`) install/update op (Issue #50).
    #[cfg(target_os = "linux")]
    {
        let unit_path = PathBuf::from(&service_plan.unit_path);
        let exe = env
            .binary_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| env.shim_path.to_string_lossy().into_owned());
        let preserve_user_modified = match fs::symlink_metadata(&unit_path) {
            Ok(meta) if meta.file_type().is_file() => {
                let ev = loaded_manifest.classify(
                    &["service:systemd_user"],
                    EntryKind::CopiedFile,
                    &unit_path,
                );
                match ev {
                    OwnershipEvidence::Managed(entry) => {
                        let cur_sha = fs::read(&unit_path).ok().map(|b| sha256_hex(&b));
                        cur_sha.is_some() && entry.content_sha256 != cur_sha
                    }
                    _ => true,
                }
            }
            _ => false,
        };
        ops.push(PlannedOp::InstallLinuxSystemdUnit {
            unit_path,
            executable_path: exe,
            enable_login_autostart: opts.include_login_autostart,
            preserve_user_modified,
        });
    }

    // 8. Incomplete checks in --dry-run (never wake herdr or daemon!)
    if dry_run {
        if env.has_herdr {
            plan.incomplete_checks.push(IncompleteCheck {
                check: "herdr_integration_status".to_string(),
                reason: "skipped live `herdr integration status` in --dry-run to avoid waking the herdr daemon".to_string(),
            });
        }
        plan.incomplete_checks.push(IncompleteCheck {
            check: "live_daemon_status".to_string(),
            reason: "skipped live daemon IPC version check in --dry-run to avoid waking or contacting the daemon".to_string(),
        });
        if let Some(ref pref) = plan.pinned_ref {
            if resolve_git_ref_readonly(&env.repo_root, pref).is_none() {
                plan.incomplete_checks.push(IncompleteCheck {
                    check: "patmat_ref_remote_resolution".to_string(),
                    reason: format!(
                        "PATMAT_REF={pref} is not resolved locally; remote git fetch is skipped in --dry-run"
                    ),
                });
            }
        }
    }

    ExecutionPlan {
        plan,
        existing_manifest,
        ops,
        found_any_cli,
        sidebar_changed,
    }
}

/// Build a complete, strictly zero-write plan for `patmat uninstall [--dry-run]`.
/// By default, NEVER deletes personal data (`purge_data = false`).
#[allow(dead_code)]
pub fn plan_uninstall(env: &InstallEnv, dry_run: bool) -> ExecutionPlan {
    plan_uninstall_with_options(env, dry_run, false)
}

/// Build a complete, strictly zero-write plan for
/// `patmat uninstall [--dry-run] [--purge-data]`.
pub fn plan_uninstall_with_options(
    env: &InstallEnv,
    dry_run: bool,
    purge_data: bool,
) -> ExecutionPlan {
    plan_uninstall_with_provider(
        env,
        dry_run,
        &UninstallPlanOptions {
            purge_data,
            ..UninstallPlanOptions::default()
        },
        &DefaultUninstallWorkImpactProvider,
    )
}

fn new_uninstall_operation_plan(
    env: &InstallEnv,
    dry_run: bool,
    purge_data: bool,
    git: &GitState,
    manifest_path: &Path,
    backup_root: &Path,
) -> OperationPlan {
    OperationPlan {
        mode: "uninstall".to_string(),
        dry_run,
        purge_data,
        preview_level: "full".to_string(),
        patmat_version: VERSION.to_string(),
        repo_root: env.repo_root.to_string_lossy().into_owned(),
        shim_path: env.shim_path.to_string_lossy().into_owned(),
        git_commit: git.commit.clone(),
        git_ref: git.branch_or_ref.clone(),
        pinned_ref: normalize_pinned_ref(env.pinned_ref.as_deref()),
        manifest_path: manifest_path.to_string_lossy().into_owned(),
        backup_root: backup_root.to_string_lossy().into_owned(),
        items: Vec::new(),
        restarts: Vec::new(),
        conflicts: Vec::new(),
        parse_errors: Vec::new(),
        incomplete_checks: Vec::new(),
        left_in_place: Vec::new(),
        service_plan: None,
        desktop_clients: Vec::new(),
        uninstall_impact: None,
        queue_resume_gate: None,
    }
}

fn blocked_unsafe_state_dir_uninstall_plan_with_meta(
    env: &InstallEnv,
    dry_run: bool,
    git: &GitState,
    manifest_path: &Path,
    backup_root: &Path,
    err: super::PurgePreconditionError,
) -> ExecutionPlan {
    let (_step, failed_path, reason) = err;
    let mut plan =
        new_uninstall_operation_plan(env, dry_run, true, git, manifest_path, backup_root);
    plan.conflicts.push(ConflictItem {
        component: "personal:daemon_lock".to_string(),
        kind: "unsafe_state_directory".to_string(),
        severity: "error".to_string(),
        path: Some(
            failed_path
                .unwrap_or_else(|| env.patmat_state_dir.clone())
                .to_string_lossy()
                .into_owned(),
        ),
        actual_source: None,
        actual_version: None,
        expected_source: None,
        expected_version: None,
        message: reason,
        next_step: Some(
            "Restore the patmat state directory and its ancestors to regular trusted directories (without symlinks, junctions, mount points, or other reparse points) and stop the daemon before rerunning `patmat uninstall --purge-data`."
                .to_string(),
        ),
    });
    ExecutionPlan {
        plan,
        existing_manifest: None,
        ops: Vec::new(),
        found_any_cli: false,
        sidebar_changed: false,
    }
}

/// Build a blocked, empty `--purge-data` uninstall plan when Windows `state_dir` (or any ancestor)
/// fails read-only safety validation. Never fabricates zero active work/pairings and never enters
/// `build_purged_left_in_place`.
pub(crate) fn blocked_unsafe_state_dir_uninstall_plan(
    env: &InstallEnv,
    dry_run: bool,
    err: super::PurgePreconditionError,
) -> ExecutionPlan {
    let git = read_git_state_readonly(&env.repo_root);
    let manifest_path = InstallManifest::manifest_path(&env.install_state_dir);
    let backup_root = env.install_state_dir.join("backups/install");
    blocked_unsafe_state_dir_uninstall_plan_with_meta(
        env,
        dry_run,
        &git,
        &manifest_path,
        &backup_root,
        err,
    )
}

/// Build a strictly zero-write uninstall plan with a pluggable [`UninstallWorkImpactProvider`]
/// (seam for #46 live task & queue status) and active-work pause guard.
pub fn plan_uninstall_with_provider(
    env: &InstallEnv,
    dry_run: bool,
    opts: &UninstallPlanOptions,
    work_provider: &dyn UninstallWorkImpactProvider,
) -> ExecutionPlan {
    plan_uninstall_with_provider_and_purge_state_dir_check(
        env,
        dry_run,
        opts,
        work_provider,
        super::verify_windows_purge_state_dir_for_platform,
    )
}

fn plan_uninstall_with_provider_and_purge_state_dir_check<CheckStateDir>(
    env: &InstallEnv,
    dry_run: bool,
    opts: &UninstallPlanOptions,
    work_provider: &dyn UninstallWorkImpactProvider,
    check_windows_purge_state_dir: CheckStateDir,
) -> ExecutionPlan
where
    CheckStateDir: FnOnce(&Path) -> Result<(), super::PurgePreconditionError>,
{
    let purge_data = opts.purge_data;
    let git = read_git_state_readonly(&env.repo_root);
    let manifest_path = InstallManifest::manifest_path(&env.install_state_dir);
    let backup_root = env.install_state_dir.join("backups/install");
    if purge_data {
        if let Err(err) = check_windows_purge_state_dir(&env.patmat_state_dir) {
            return blocked_unsafe_state_dir_uninstall_plan_with_meta(
                env,
                dry_run,
                &git,
                &manifest_path,
                &backup_root,
                err,
            );
        }
    }
    let (existing_queue_gate, existing_gate_warning) =
        match QueueResumeGateStore::load_readonly(&env.patmat_state_dir, effective_uid()) {
            Ok(gate) => (gate, None),
            Err(reason) => (None, Some(reason)),
        };

    let state_dir_meta = fs::symlink_metadata(&env.patmat_state_dir).ok();
    let state_dir_unsafe_reparse = state_dir_meta.as_ref().is_some_and(is_reparse_point_meta);
    let state_dir_regular = state_dir_meta
        .as_ref()
        .is_some_and(|m| !is_reparse_point_meta(m) && m.file_type().is_dir());
    let db_path = env.patmat_state_dir.join("state.sqlite3");
    let db_meta = if state_dir_regular {
        fs::symlink_metadata(&db_path).ok()
    } else {
        None
    };
    let db_unsafe_reparse = db_meta.as_ref().is_some_and(is_reparse_point_meta);
    let db_regular = state_dir_regular
        && db_meta
            .as_ref()
            .is_some_and(|m| !is_reparse_point_meta(m) && m.file_type().is_file());

    let (work, mut inventory_incomplete_reason) =
        work_provider.inspect_active_work_with_completeness(env);
    if inventory_incomplete_reason.is_none() {
        if cfg!(windows) && state_dir_unsafe_reparse {
            inventory_incomplete_reason = Some(format!(
                "state directory {} is a symlink or Windows reparse point/junction; active work inventory cannot be verified",
                env.patmat_state_dir.display()
            ));
        } else if db_unsafe_reparse {
            inventory_incomplete_reason = Some(format!(
                "state database {} is a symlink or Windows reparse point; active work inventory cannot be verified",
                db_path.display()
            ));
        }
    }
    let pause_by_default = (work.has_blocking_work() || inventory_incomplete_reason.is_some())
        && !opts.continue_with_active_work;
    let pause_enforced = opts.enforce_active_work_pause && pause_by_default;
    let platform = TargetPlatform::current().unwrap_or(TargetPlatform::MacosArm64);
    let svc_mgr = GenericServiceManager::current();
    let unit_path = svc_mgr.unit_path(&env.home, isolated_service_dir_override(env).as_deref());
    let uninstall_impact = UninstallImpactPreview {
        work: work.clone(),
        pause_by_default,
        pause_enforced,
        continue_explicitly: opts.continue_with_active_work,
        wait_guidance: "Wait for active tasks with `patmat uninstall --wait` (or `--wait-timeout <seconds>`) or inspect `patmat doctor --no-start`; resolve any `delivery_unknown` tasks via `patmat manage resolve-delivery`. Independent agents are not killed by stopping the daemon.".to_string(),
        continue_flag: "--continue-with-active-work".to_string(),
        personal_data_preserved: !purge_data,
        pre_reinstall_queue_pause_planned: !purge_data
            && (db_regular || inventory_incomplete_reason.is_some()),
        service_items: vec![
            "patmat daemon stop (graceful drain; preserves independent execution side)".to_string(),
            format!(
                "remove/disable {} login auto-start unit ({})",
                platform.service_manager_kind().as_str(),
                unit_path.display()
            ),
        ],
    };

    let mut plan =
        new_uninstall_operation_plan(env, dry_run, purge_data, &git, &manifest_path, &backup_root);
    plan.uninstall_impact = Some(uninstall_impact);
    plan.queue_resume_gate = existing_queue_gate;
    if let Some(reason) = existing_gate_warning {
        plan.incomplete_checks.push(IncompleteCheck {
            check: "queue_resume_gate".to_string(),
            reason,
        });
    }
    if let Some(ref reason) = inventory_incomplete_reason {
        plan.incomplete_checks.push(IncompleteCheck {
            check: "active_work_inventory".to_string(),
            reason: reason.clone(),
        });
    }
    if pause_enforced {
        if let Some(ref reason) = inventory_incomplete_reason {
            plan.conflicts.push(ConflictItem {
                component: "uninstall_work_guard".to_string(),
                kind: "incomplete_active_work_inventory".to_string(),
                severity: "error".to_string(),
                path: Some(env.patmat_state_dir.to_string_lossy().into_owned()),
                actual_source: None,
                actual_version: None,
                expected_source: None,
                expected_version: None,
                message: format!(
                    "uninstall paused by default: active-work inventory is incomplete ({reason}); cannot verify whether queued or running tasks exist in state.sqlite3/WAL."
                ),
                next_step: Some(
                    "Start the daemon cleanly or inspect state.sqlite3/state.sqlite3-wal before uninstalling, or pass `patmat uninstall --continue-with-active-work` to proceed with a conservative full-pause gate (cutoff=null) requiring explicit confirmation after reinstall."
                        .to_string(),
                ),
            });
        }
        if work.has_blocking_work() {
            plan.conflicts.push(ConflictItem {
                component: "uninstall_work_guard".to_string(),
                kind: "active_work_pause_guard".to_string(),
                severity: "error".to_string(),
                path: Some(env.patmat_state_dir.to_string_lossy().into_owned()),
                actual_source: None,
                actual_version: None,
                expected_source: None,
                expected_version: None,
                message: format!(
                    "uninstall paused by default: detected active/pending work (running={}, queued={}, delivery_unknown={}); wait with `patmat uninstall --wait` or rerun with --continue-with-active-work.",
                    work.running_count, work.queued_count, work.delivery_unknown_count
                ),
                next_step: Some(
                    "Wait for tasks to complete (`patmat uninstall --wait`), resolve any `delivery_unknown` items via `patmat manage resolve-delivery`, or pass `patmat uninstall --continue-with-active-work` to proceed while keeping old queued items paused for reinstall."
                        .to_string(),
                ),
            });
        }
    }
    let mut ops = Vec::new();

    let (existing_manifest, manifest_corrupt) =
        match InstallManifest::load_readonly(&env.install_state_dir) {
            Ok(m) => (m, false),
            Err(reason) => {
                plan.parse_errors.push(ParseErrorItem {
                    path: manifest_path.to_string_lossy().into_owned(),
                    format: "manifest".to_string(),
                    reason,
                    next_step: format!(
                        "Inspect or repair {} before running patmat uninstall.",
                        manifest_path.display()
                    ),
                });
                (None, true)
            }
        };
    let loaded_manifest = if manifest_corrupt {
        LoadedManifest::Corrupt
    } else if let Some(ref m) = existing_manifest {
        LoadedManifest::Present(m)
    } else {
        LoadedManifest::Absent
    };

    // SPEC-SC1: Explicitly refuse `--purge-data` when a non-empty `PATMAT_INSTALL_STATE_DIR` was
    // passed outside an active `test-support` + `PATMAT_TEST_MODE=1` session so purge can never
    // silently delete default `~/.local/state/patmat` or an out-of-bounds directory.
    if purge_data {
        if let Some(ref raw) = env.ignored_install_state_dir_env {
            plan.conflicts.push(ConflictItem {
                component: "install_state_dir".to_string(),
                kind: "unsupported_env_override".to_string(),
                severity: "error".to_string(),
                path: Some(raw.clone()),
                actual_source: Some(raw.clone()),
                actual_version: None,
                expected_source: Some(env.install_state_dir.to_string_lossy().into_owned()),
                expected_version: None,
                message: format!(
                    "PATMAT_INSTALL_STATE_DIR ({raw}) is ignored outside test-support PATMAT_TEST_MODE=1; refusing `patmat uninstall --purge-data` so default or unintended directories cannot be deleted."
                ),
                next_step: Some(
                    "Unset PATMAT_INSTALL_STATE_DIR and rerun if you intend to purge ~/.local/state/patmat."
                        .to_string(),
                ),
            });
        }
    }

    detect_global_conflicts(env, &git, loaded_manifest.as_manifest(), &mut plan, dry_run);

    // 1. `~/.local/bin/patmat` symlink (Unix default; on Windows only clean up if a legacy symlink exists)
    let bin_link = env.home.join(".local/bin/patmat");
    let should_check_bin_symlink =
        !cfg!(windows) || fs::symlink_metadata(&bin_link).is_ok_and(|m| m.file_type().is_symlink());
    if should_check_bin_symlink {
        let bin_ev = loaded_manifest.classify(&["bin:patmat"], EntryKind::Symlink, &bin_link);
        plan_symlink_uninstall(
            "bin:patmat",
            "path",
            None,
            &bin_link,
            &env.shim_path,
            bin_ev,
            &mut plan,
            &mut ops,
        );
    }

    // 2. Per-CLI skill links/copies, pointers, Codex MCP, Agy allow rule
    let mut affected_clis: Vec<&'static str> = Vec::new();
    let mut seen_skill_links: HashSet<PathBuf> = HashSet::new();
    let shared_agents_skill_link = env.home.join(".agents/skills/pat-mat");
    let bin_link_str = bin_link.to_string_lossy().into_owned();
    let shim_str = env.shim_path.to_string_lossy().into_owned();
    let legacy_codex_cmds = [bin_link_str.as_str(), shim_str.as_str()];

    for cli in KNOWN_CLIS {
        let cli_header = Some(cli.bin.to_string());
        let mut cli_changed = false;

        // Skill symlink (Unix) or managed copied `SKILL.md` directory (Windows / CopiedFile manifest entry)
        let skill_link = env.home.join(cli.skills_rel).join("pat-mat");
        let skill_id = format!("skill:{}", cli.bin);
        if seen_skill_links.insert(skill_link.clone()) {
            if let Ok(meta) = fs::symlink_metadata(&skill_link) {
                let is_shared = skill_link == shared_agents_skill_link;
                let skill_file = skill_link.join("SKILL.md");
                let has_copied_skill_manifest = {
                    let ids: &[&str] = if is_shared {
                        &["skill:codex", "skill:agy"]
                    } else {
                        &[skill_id.as_str()]
                    };
                    matches!(
                        loaded_manifest.classify(ids, EntryKind::CopiedFile, &skill_file),
                        OwnershipEvidence::Managed(_)
                    )
                };
                if !meta.file_type().is_symlink()
                    && meta.file_type().is_dir()
                    && !is_reparse_point_meta(&meta)
                    && (cfg!(windows) || has_copied_skill_manifest)
                    && fs::symlink_metadata(&skill_file).is_ok()
                {
                    if plan_skill_copy_uninstall(
                        &skill_id,
                        cli_header.clone(),
                        &skill_link,
                        is_shared,
                        loaded_manifest,
                        &mut plan,
                        &mut ops,
                    ) {
                        cli_changed = true;
                    }
                } else {
                    let skill_ev = if is_shared {
                        loaded_manifest.classify(
                            &["skill:codex", "skill:agy"],
                            EntryKind::Symlink,
                            &skill_link,
                        )
                    } else {
                        loaded_manifest.classify(
                            &[skill_id.as_str()],
                            EntryKind::Symlink,
                            &skill_link,
                        )
                    };
                    if plan_symlink_uninstall(
                        &skill_id,
                        "skill",
                        cli_header.clone(),
                        &skill_link,
                        &env.repo_root,
                        skill_ev,
                        &mut plan,
                        &mut ops,
                    ) {
                        cli_changed = true;
                    }
                }
            }
        }

        // Card pointer
        let instr_path = env.home.join(cli.instructions_rel);
        let ptr_id = format!("pointer:{}", cli.bin);
        if fs::symlink_metadata(&instr_path).is_ok() {
            let ptr_ev = loaded_manifest.classify(
                &[ptr_id.as_str()],
                EntryKind::MarkdownSection,
                &instr_path,
            );
            let ptr_own = match ptr_ev {
                OwnershipEvidence::LegacyWithoutManifest => {
                    UninstallOwnership::LegacyWithoutManifest
                }
                OwnershipEvidence::Untracked => UninstallOwnership::Untracked,
                OwnershipEvidence::Preexisting => UninstallOwnership::Preexisting,
                OwnershipEvidence::Managed(e) => UninstallOwnership::Managed {
                    expected_sha: e.section_sha256.as_deref(),
                },
            };
            match FileSnapshot::capture(&instr_path) {
                Ok(snap) => match snap.orig_utf8() {
                    Err(reason) => {
                        plan.parse_errors.push(ParseErrorItem {
                            path: instr_path.to_string_lossy().into_owned(),
                            format: "utf8".to_string(),
                            reason,
                            next_step: format!(
                                "Fix non-UTF-8 content in {} before uninstall.",
                                instr_path.display()
                            ),
                        });
                    }
                    Ok(src) => match patch_pointer_uninstall(src, ptr_own) {
                        PointerUninstallPatch::AlreadyAbsent => {}
                        PointerUninstallPatch::Removed { new_content } => {
                            cli_changed = true;
                            let perm = snap
                                .mode
                                .map(|m| format!("preserve {}", fmt_mode(m)))
                                .unwrap_or_else(|| "0644".to_string());
                            plan.items.push(PlanItem {
                                id: ptr_id.clone(),
                                kind: "config_file".to_string(),
                                component: "pointer".to_string(),
                                action: "update".to_string(),
                                path: instr_path.to_string_lossy().into_owned(),
                                target: snap
                                    .is_symlink
                                    .then(|| snap.real_target.to_string_lossy().into_owned()),
                                preserves_symlink: snap.is_symlink,
                                permissions: Some(perm),
                                backup_planned: true,
                                summary: "remove ## pat&mat card pointer section".to_string(),
                            });
                            ops.push(PlannedOp::WriteConfigFile {
                                id: ptr_id,
                                entry_kind: EntryKind::MarkdownSection,
                                component: "pointer".to_string(),
                                cli_header: cli_header.clone(),
                                managed_section: Some("## pat&mat".to_string()),
                                backup_label: format!("{}-pointer.md", cli.bin),
                                snapshot: snap,
                                new_bytes: new_content.into_bytes(),
                                create_mode: 0o644,
                                validation_kind: ValidationKind::Utf8Markdown,
                                section_sha256: None,
                                section_preexisting: false,
                                status_message: format!(
                                    "  cleaned    removed card pointer from {}",
                                    instr_path.display()
                                ),
                                is_uninstall_removal: true,
                            });
                        }
                        PointerUninstallPatch::PreservedUserModified => {
                            plan.items.push(PlanItem {
                                id: ptr_id,
                                kind: "config_file".to_string(),
                                component: "pointer".to_string(),
                                action: "skip".to_string(),
                                path: instr_path.to_string_lossy().into_owned(),
                                target: snap
                                    .is_symlink
                                    .then(|| snap.real_target.to_string_lossy().into_owned()),
                                preserves_symlink: snap.is_symlink,
                                permissions: snap.mode.map(fmt_mode),
                                backup_planned: false,
                                summary: "## pat&mat modified by user since install; preserved"
                                    .to_string(),
                            });
                            ops.push(PlannedOp::PrintNote {
                                cli_header: cli_header.clone(),
                                message: format!(
                                    "  skipped    {} ## pat&mat was modified by user since install; left unchanged",
                                    instr_path.display()
                                ),
                            });
                        }
                        PointerUninstallPatch::PreservedPreexisting => {
                            plan.items.push(PlanItem {
                                id: ptr_id,
                                kind: "config_file".to_string(),
                                component: "pointer".to_string(),
                                action: "skip".to_string(),
                                path: instr_path.to_string_lossy().into_owned(),
                                target: snap
                                    .is_symlink
                                    .then(|| snap.real_target.to_string_lossy().into_owned()),
                                preserves_symlink: snap.is_symlink,
                                permissions: snap.mode.map(fmt_mode),
                                backup_planned: false,
                                summary: "## pat&mat existed before install; preserved".to_string(),
                            });
                            ops.push(PlannedOp::PrintNote {
                                cli_header: cli_header.clone(),
                                message: format!(
                                    "  skipped    {} ## pat&mat existed before patmat install; left unchanged",
                                    instr_path.display()
                                ),
                            });
                        }
                        PointerUninstallPatch::PreservedUntracked => {
                            plan.items.push(PlanItem {
                                id: ptr_id,
                                kind: "config_file".to_string(),
                                component: "pointer".to_string(),
                                action: "skip".to_string(),
                                path: instr_path.to_string_lossy().into_owned(),
                                target: snap
                                    .is_symlink
                                    .then(|| snap.real_target.to_string_lossy().into_owned()),
                                preserves_symlink: snap.is_symlink,
                                permissions: snap.mode.map(fmt_mode),
                                backup_planned: false,
                                summary:
                                    "## pat&mat is not tracked in ownership manifest; preserved"
                                        .to_string(),
                            });
                            ops.push(PlannedOp::PrintNote {
                                cli_header: cli_header.clone(),
                                message: format!(
                                    "  skipped    {} ## pat&mat is not tracked in install-manifest.json; left unchanged",
                                    instr_path.display()
                                ),
                            });
                        }
                        PointerUninstallPatch::PreservedInsufficientEvidence => {
                            plan.items.push(PlanItem {
                                id: ptr_id,
                                kind: "config_file".to_string(),
                                component: "pointer".to_string(),
                                action: "skip".to_string(),
                                path: instr_path.to_string_lossy().into_owned(),
                                target: snap
                                    .is_symlink
                                    .then(|| snap.real_target.to_string_lossy().into_owned()),
                                preserves_symlink: snap.is_symlink,
                                permissions: snap.mode.map(fmt_mode),
                                backup_planned: false,
                                summary:
                                    "## pat&mat manifest entry lacks required digest; preserved"
                                        .to_string(),
                            });
                            ops.push(PlannedOp::PrintNote {
                                cli_header: cli_header.clone(),
                                message: format!(
                                    "  skipped    {} ## pat&mat lacks digest evidence in install-manifest.json; left unchanged",
                                    instr_path.display()
                                ),
                            });
                        }
                        PointerUninstallPatch::PreservedCustomPointer => {
                            plan.items.push(PlanItem {
                                id: ptr_id,
                                kind: "config_file".to_string(),
                                component: "pointer".to_string(),
                                action: "skip".to_string(),
                                path: instr_path.to_string_lossy().into_owned(),
                                target: snap
                                    .is_symlink
                                    .then(|| snap.real_target.to_string_lossy().into_owned()),
                                preserves_symlink: snap.is_symlink,
                                permissions: snap.mode.map(fmt_mode),
                                backup_planned: false,
                                summary: "custom patmat card pointer; remove by hand".to_string(),
                            });
                            ops.push(PlannedOp::PrintNote {
                                cli_header: cli_header.clone(),
                                message: format!(
                                    "  skipped    {} has a custom patmat card pointer; remove it by hand",
                                    instr_path.display()
                                ),
                            });
                        }
                    },
                },
                Err(e) => {
                    plan.parse_errors.push(ParseErrorItem {
                        path: instr_path.to_string_lossy().into_owned(),
                        format: "filesystem".to_string(),
                        reason: e.to_string(),
                        next_step: format!(
                            "Fix {} before rerunning patmat uninstall.",
                            instr_path.display()
                        ),
                    });
                }
            }
        }

        // Codex MCP section
        if cli.bin == "codex" {
            let cxcfg = env.home.join(".codex/config.toml");
            let mcp_id = "mcp:codex".to_string();
            if fs::symlink_metadata(&cxcfg).is_ok() {
                let mcp_ev =
                    loaded_manifest.classify(&[mcp_id.as_str()], EntryKind::TomlSection, &cxcfg);
                let mcp_own = match mcp_ev {
                    OwnershipEvidence::LegacyWithoutManifest => {
                        UninstallOwnership::LegacyWithoutManifest
                    }
                    OwnershipEvidence::Untracked => UninstallOwnership::Untracked,
                    OwnershipEvidence::Preexisting => UninstallOwnership::Preexisting,
                    OwnershipEvidence::Managed(e) => UninstallOwnership::Managed {
                        expected_sha: e.section_sha256.as_deref(),
                    },
                };
                match FileSnapshot::capture(&cxcfg) {
                    Ok(snap) => match snap.orig_utf8() {
                        Err(reason) => {
                            plan.parse_errors.push(ParseErrorItem {
                                path: cxcfg.to_string_lossy().into_owned(),
                                format: "utf8".to_string(),
                                reason,
                                next_step: format!("Fix non-UTF-8 bytes in {}.", cxcfg.display()),
                            });
                        }
                        Ok(src) => {
                            match patch_codex_mcp_uninstall(src, mcp_own, &legacy_codex_cmds) {
                                Err(pe) => {
                                    plan.parse_errors.push(ParseErrorItem {
                                    path: cxcfg.to_string_lossy().into_owned(),
                                    format: pe.format.to_string(),
                                    reason: pe.to_string(),
                                    next_step: format!(
                                        "Fix TOML syntax in {} (original file preserved), then rerun patmat uninstall.",
                                        cxcfg.display()
                                    ),
                                });
                                }
                                Ok(TomlUninstallPatch::AlreadyAbsent) => {}
                                Ok(TomlUninstallPatch::Removed { new_content }) => {
                                    cli_changed = true;
                                    let perm = snap
                                        .mode
                                        .map(|m| format!("preserve {}", fmt_mode(m)))
                                        .unwrap_or_else(|| "0644".to_string());
                                    plan.items.push(PlanItem {
                                        id: mcp_id.clone(),
                                        kind: "config_file".to_string(),
                                        component: "mcp".to_string(),
                                        action: "update".to_string(),
                                        path: cxcfg.to_string_lossy().into_owned(),
                                        target: snap.is_symlink.then(|| {
                                            snap.real_target.to_string_lossy().into_owned()
                                        }),
                                        preserves_symlink: snap.is_symlink,
                                        permissions: Some(perm),
                                        backup_planned: true,
                                        summary: "remove [mcp_servers.patmat]".to_string(),
                                    });
                                    ops.push(PlannedOp::WriteConfigFile {
                                        id: mcp_id,
                                        entry_kind: EntryKind::TomlSection,
                                        component: "mcp".to_string(),
                                        cli_header: cli_header.clone(),
                                        managed_section: Some("[mcp_servers.patmat]".to_string()),
                                        backup_label: "codex-config.toml".to_string(),
                                        snapshot: snap,
                                        new_bytes: new_content.into_bytes(),
                                        create_mode: 0o644,
                                        validation_kind: ValidationKind::Toml,
                                        section_sha256: None,
                                        section_preexisting: false,
                                        status_message: format!(
                                            "  cleaned    removed [mcp_servers.patmat] from {}",
                                            cxcfg.display()
                                        ),
                                        is_uninstall_removal: true,
                                    });
                                }
                                Ok(TomlUninstallPatch::PreservedUserModified) => {
                                    plan.items.push(PlanItem {
                                    id: mcp_id,
                                    kind: "config_file".to_string(),
                                    component: "mcp".to_string(),
                                    action: "skip".to_string(),
                                    path: cxcfg.to_string_lossy().into_owned(),
                                    target: snap.is_symlink.then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: "[mcp_servers.patmat] modified by user since install; preserved".to_string(),
                                });
                                    ops.push(PlannedOp::PrintNote {
                                    cli_header: cli_header.clone(),
                                    message: format!(
                                        "  skipped    {} [mcp_servers.patmat] was modified by user since install; left unchanged",
                                        cxcfg.display()
                                    ),
                                });
                                }
                                Ok(TomlUninstallPatch::PreservedUntracked) => {
                                    plan.items.push(PlanItem {
                                    id: mcp_id,
                                    kind: "config_file".to_string(),
                                    component: "mcp".to_string(),
                                    action: "skip".to_string(),
                                    path: cxcfg.to_string_lossy().into_owned(),
                                    target: snap.is_symlink.then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: "[mcp_servers.patmat] is not tracked in ownership manifest; preserved".to_string(),
                                });
                                    ops.push(PlannedOp::PrintNote {
                                    cli_header: cli_header.clone(),
                                    message: format!(
                                        "  skipped    {} [mcp_servers.patmat] is not tracked in install-manifest.json; left unchanged",
                                        cxcfg.display()
                                    ),
                                });
                                }
                                Ok(TomlUninstallPatch::PreservedInsufficientEvidence) => {
                                    plan.items.push(PlanItem {
                                    id: mcp_id,
                                    kind: "config_file".to_string(),
                                    component: "mcp".to_string(),
                                    action: "skip".to_string(),
                                    path: cxcfg.to_string_lossy().into_owned(),
                                    target: snap.is_symlink.then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: "[mcp_servers.patmat] manifest entry lacks required digest; preserved".to_string(),
                                });
                                    ops.push(PlannedOp::PrintNote {
                                    cli_header: cli_header.clone(),
                                    message: format!(
                                        "  skipped    {} [mcp_servers.patmat] lacks digest evidence in install-manifest.json; left unchanged",
                                        cxcfg.display()
                                    ),
                                });
                                }
                                Ok(
                                    TomlUninstallPatch::PreservedPreexisting
                                    | TomlUninstallPatch::PreservedCustom,
                                ) => {
                                    plan.items.push(PlanItem {
                                        id: mcp_id,
                                        kind: "config_file".to_string(),
                                        component: "mcp".to_string(),
                                        action: "skip".to_string(),
                                        path: cxcfg.to_string_lossy().into_owned(),
                                        target: snap.is_symlink.then(|| {
                                            snap.real_target.to_string_lossy().into_owned()
                                        }),
                                        preserves_symlink: snap.is_symlink,
                                        permissions: snap.mode.map(fmt_mode),
                                        backup_planned: false,
                                        summary:
                                            "[mcp_servers.patmat] pre-existing or custom; preserved"
                                                .to_string(),
                                    });
                                    ops.push(PlannedOp::PrintNote {
                                    cli_header: cli_header.clone(),
                                    message: format!(
                                        "  skipped    {} [mcp_servers.patmat] was not created by patmat install; left unchanged",
                                        cxcfg.display()
                                    ),
                                });
                                }
                            }
                        }
                    },
                    Err(e) => {
                        plan.parse_errors.push(ParseErrorItem {
                            path: cxcfg.to_string_lossy().into_owned(),
                            format: "filesystem".to_string(),
                            reason: e.to_string(),
                            next_step: format!(
                                "Fix {} before rerunning patmat uninstall.",
                                cxcfg.display()
                            ),
                        });
                    }
                }
            }
        }

        // Antigravity settings.json
        if cli.bin == "agy" {
            let agyset = env.home.join(".gemini/antigravity-cli/settings.json");
            let agy_id = "permission:agy".to_string();
            if fs::symlink_metadata(&agyset).is_ok() {
                let agy_ev =
                    loaded_manifest.classify(&[agy_id.as_str()], EntryKind::JsonRule, &agyset);
                let agy_own = match agy_ev {
                    OwnershipEvidence::LegacyWithoutManifest => {
                        UninstallOwnership::LegacyWithoutManifest
                    }
                    OwnershipEvidence::Untracked => UninstallOwnership::Untracked,
                    OwnershipEvidence::Preexisting => UninstallOwnership::Preexisting,
                    OwnershipEvidence::Managed(e) => {
                        let expected_sha = if e.managed_section.as_deref() == Some(AGY_ALLOW_RULE) {
                            e.section_sha256.as_deref()
                        } else {
                            None
                        };
                        UninstallOwnership::Managed { expected_sha }
                    }
                };
                match FileSnapshot::capture(&agyset) {
                    Ok(snap) => match snap.orig_utf8() {
                        Err(reason) => {
                            plan.parse_errors.push(ParseErrorItem {
                                path: agyset.to_string_lossy().into_owned(),
                                format: "utf8".to_string(),
                                reason,
                                next_step: format!("Fix non-UTF-8 bytes in {}.", agyset.display()),
                            });
                        }
                        Ok(src) => match patch_agy_settings_uninstall(src, agy_own) {
                            Err(pe) => {
                                plan.parse_errors.push(ParseErrorItem {
                                    path: agyset.to_string_lossy().into_owned(),
                                    format: pe.format.to_string(),
                                    reason: pe.to_string(),
                                    next_step: format!(
                                        "Fix JSON syntax in {} (original file preserved), then rerun patmat uninstall.",
                                        agyset.display()
                                    ),
                                });
                            }
                            Ok(AgyUninstallPatch::AlreadyAbsent) => {}
                            Ok(AgyUninstallPatch::Removed { new_content }) => {
                                cli_changed = true;
                                let perm = snap
                                    .mode
                                    .map(|m| format!("preserve {}", fmt_mode(m)))
                                    .unwrap_or_else(|| "0600".to_string());
                                plan.items.push(PlanItem {
                                    id: agy_id.clone(),
                                    kind: "config_file".to_string(),
                                    component: "permission".to_string(),
                                    action: "update".to_string(),
                                    path: agyset.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: Some(perm),
                                    backup_planned: true,
                                    summary: "remove command(patmat) allow rule".to_string(),
                                });
                                ops.push(PlannedOp::WriteConfigFile {
                                    id: agy_id,
                                    entry_kind: EntryKind::JsonRule,
                                    component: "permission".to_string(),
                                    cli_header: cli_header.clone(),
                                    managed_section: Some(AGY_ALLOW_RULE.to_string()),
                                    backup_label: "agy-settings.json".to_string(),
                                    snapshot: snap,
                                    new_bytes: new_content.into_bytes(),
                                    create_mode: 0o600,
                                    validation_kind: ValidationKind::JsonAgy,
                                    section_sha256: None,
                                    section_preexisting: false,
                                    status_message: format!(
                                        "  cleaned    removed command(patmat) allow rule from {}",
                                        agyset.display()
                                    ),
                                    is_uninstall_removal: true,
                                });
                            }
                            Ok(AgyUninstallPatch::PreservedPreexisting) => {
                                plan.items.push(PlanItem {
                                    id: agy_id,
                                    kind: "config_file".to_string(),
                                    component: "permission".to_string(),
                                    action: "skip".to_string(),
                                    path: agyset.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: "command(patmat) existed before install; preserved"
                                        .to_string(),
                                });
                                ops.push(PlannedOp::PrintNote {
                                    cli_header: cli_header.clone(),
                                    message: format!(
                                        "  skipped    {} command(patmat) existed before patmat install; left unchanged",
                                        agyset.display()
                                    ),
                                });
                            }
                            Ok(AgyUninstallPatch::PreservedUntracked) => {
                                plan.items.push(PlanItem {
                                    id: agy_id,
                                    kind: "config_file".to_string(),
                                    component: "permission".to_string(),
                                    action: "skip".to_string(),
                                    path: agyset.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: "command(patmat) is not tracked in ownership manifest; preserved".to_string(),
                                });
                                ops.push(PlannedOp::PrintNote {
                                    cli_header: cli_header.clone(),
                                    message: format!(
                                        "  skipped    {} command(patmat) is not tracked in install-manifest.json; left unchanged",
                                        agyset.display()
                                    ),
                                });
                            }
                            Ok(AgyUninstallPatch::PreservedInsufficientEvidence) => {
                                plan.items.push(PlanItem {
                                    id: agy_id,
                                    kind: "config_file".to_string(),
                                    component: "permission".to_string(),
                                    action: "skip".to_string(),
                                    path: agyset.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: "command(patmat) lacks ownership evidence; preserved (remove by hand if desired)".to_string(),
                                });
                                ops.push(PlannedOp::PrintNote {
                                    cli_header: cli_header.clone(),
                                    message: format!(
                                        "  skipped    {} command(patmat) lacks verified ownership evidence; remove it by hand if patmat added it",
                                        agyset.display()
                                    ),
                                });
                            }
                            Ok(AgyUninstallPatch::PreservedAmbiguousDuplicate) => {
                                plan.items.push(PlanItem {
                                    id: agy_id,
                                    kind: "config_file".to_string(),
                                    component: "permission".to_string(),
                                    action: "skip".to_string(),
                                    path: agyset.to_string_lossy().into_owned(),
                                    target: snap
                                        .is_symlink
                                        .then(|| snap.real_target.to_string_lossy().into_owned()),
                                    preserves_symlink: snap.is_symlink,
                                    permissions: snap.mode.map(fmt_mode),
                                    backup_planned: false,
                                    summary: "duplicate command(patmat) rules found; preserved conservatively".to_string(),
                                });
                                ops.push(PlannedOp::PrintNote {
                                    cli_header: cli_header.clone(),
                                    message: format!(
                                        "  skipped    {} has duplicate command(patmat) allow rules; left unchanged (remove by hand if desired)",
                                        agyset.display()
                                    ),
                                });
                            }
                        },
                    },
                    Err(e) => {
                        plan.parse_errors.push(ParseErrorItem {
                            path: agyset.to_string_lossy().into_owned(),
                            format: "filesystem".to_string(),
                            reason: e.to_string(),
                            next_step: format!(
                                "Fix {} before rerunning patmat uninstall.",
                                agyset.display()
                            ),
                        });
                    }
                }
            }
        }

        if cli_changed {
            affected_clis.push(cli.bin);
        }
    }

    // 3. Herdr sidebar
    let mut sidebar_changed = false;
    let cfg = &env.herdr_config_path;
    let sb_id = "sidebar:herdr".to_string();
    if fs::symlink_metadata(cfg).is_ok() {
        let sb_ev = loaded_manifest.classify(&[sb_id.as_str()], EntryKind::TomlSection, cfg);
        let sb_own = match sb_ev {
            OwnershipEvidence::LegacyWithoutManifest => UninstallOwnership::LegacyWithoutManifest,
            OwnershipEvidence::Untracked => UninstallOwnership::Untracked,
            OwnershipEvidence::Preexisting => UninstallOwnership::Preexisting,
            OwnershipEvidence::Managed(e) => UninstallOwnership::Managed {
                expected_sha: e.section_sha256.as_deref(),
            },
        };
        match FileSnapshot::capture(cfg) {
            Ok(snap) => match snap.orig_utf8() {
                Err(reason) => {
                    plan.parse_errors.push(ParseErrorItem {
                        path: cfg.to_string_lossy().into_owned(),
                        format: "utf8".to_string(),
                        reason,
                        next_step: format!("Fix non-UTF-8 bytes in {}.", cfg.display()),
                    });
                }
                Ok(src) => match patch_herdr_sidebar_uninstall(src, sb_own) {
                    Err(pe) => {
                        plan.parse_errors.push(ParseErrorItem {
                            path: cfg.to_string_lossy().into_owned(),
                            format: pe.format.to_string(),
                            reason: pe.to_string(),
                            next_step: format!(
                                "Fix TOML syntax in {} (original file preserved), then rerun patmat uninstall.",
                                cfg.display()
                            ),
                        });
                    }
                    Ok(TomlUninstallPatch::AlreadyAbsent) => {}
                    Ok(TomlUninstallPatch::Removed { new_content }) => {
                        sidebar_changed = true;
                        let perm = snap
                            .mode
                            .map(|m| format!("preserve {}", fmt_mode(m)))
                            .unwrap_or_else(|| "0644".to_string());
                        plan.items.push(PlanItem {
                            id: sb_id.clone(),
                            kind: "config_file".to_string(),
                            component: "cards".to_string(),
                            action: "update".to_string(),
                            path: cfg.to_string_lossy().into_owned(),
                            target: snap
                                .is_symlink
                                .then(|| snap.real_target.to_string_lossy().into_owned()),
                            preserves_symlink: snap.is_symlink,
                            permissions: Some(perm),
                            backup_planned: true,
                            summary: "remove default [ui.sidebar.agents] card rows".to_string(),
                        });
                        ops.push(PlannedOp::WriteConfigFile {
                            id: sb_id,
                            entry_kind: EntryKind::TomlSection,
                            component: "cards".to_string(),
                            cli_header: Some("herdr sidebar".to_string()),
                            managed_section: Some("[ui.sidebar.agents]".to_string()),
                            backup_label: "herdr-config.toml".to_string(),
                            snapshot: snap,
                            new_bytes: new_content.into_bytes(),
                            create_mode: 0o644,
                            validation_kind: ValidationKind::Toml,
                            section_sha256: None,
                            section_preexisting: false,
                            status_message: format!(
                                "  cleaned    removed default card rows from {}",
                                cfg.display()
                            ),
                            is_uninstall_removal: true,
                        });
                    }
                    Ok(TomlUninstallPatch::PreservedUntracked) => {
                        plan.items.push(PlanItem {
                            id: sb_id,
                            kind: "config_file".to_string(),
                            component: "cards".to_string(),
                            action: "skip".to_string(),
                            path: cfg.to_string_lossy().into_owned(),
                            target: snap
                                .is_symlink
                                .then(|| snap.real_target.to_string_lossy().into_owned()),
                            preserves_symlink: snap.is_symlink,
                            permissions: snap.mode.map(fmt_mode),
                            backup_planned: false,
                            summary: "[ui.sidebar.agents] is not tracked in ownership manifest; preserved".to_string(),
                        });
                        ops.push(PlannedOp::PrintNote {
                            cli_header: Some("herdr sidebar".to_string()),
                            message: format!(
                                "  skipped    {} [ui.sidebar.agents] is not tracked in install-manifest.json; left unchanged",
                                cfg.display()
                            ),
                        });
                    }
                    Ok(TomlUninstallPatch::PreservedInsufficientEvidence) => {
                        plan.items.push(PlanItem {
                            id: sb_id,
                            kind: "config_file".to_string(),
                            component: "cards".to_string(),
                            action: "skip".to_string(),
                            path: cfg.to_string_lossy().into_owned(),
                            target: snap
                                .is_symlink
                                .then(|| snap.real_target.to_string_lossy().into_owned()),
                            preserves_symlink: snap.is_symlink,
                            permissions: snap.mode.map(fmt_mode),
                            backup_planned: false,
                            summary: "[ui.sidebar.agents] manifest entry lacks required digest; preserved".to_string(),
                        });
                        ops.push(PlannedOp::PrintNote {
                            cli_header: Some("herdr sidebar".to_string()),
                            message: format!(
                                "  skipped    {} [ui.sidebar.agents] lacks digest evidence in install-manifest.json; left unchanged",
                                cfg.display()
                            ),
                        });
                    }
                    Ok(
                        TomlUninstallPatch::PreservedCustom
                        | TomlUninstallPatch::PreservedUserModified
                        | TomlUninstallPatch::PreservedPreexisting,
                    ) => {
                        plan.items.push(PlanItem {
                            id: sb_id,
                            kind: "config_file".to_string(),
                            component: "cards".to_string(),
                            action: "skip".to_string(),
                            path: cfg.to_string_lossy().into_owned(),
                            target: snap
                                .is_symlink
                                .then(|| snap.real_target.to_string_lossy().into_owned()),
                            preserves_symlink: snap.is_symlink,
                            permissions: snap.mode.map(fmt_mode),
                            backup_planned: false,
                            summary: "custom/user-modified [ui.sidebar.agents] preserved"
                                .to_string(),
                        });
                        ops.push(PlannedOp::PrintNote {
                            cli_header: Some("herdr sidebar".to_string()),
                            message: format!(
                                "  skipped    {} has a custom [ui.sidebar.agents]; remove $short, $role, $doing by hand",
                                cfg.display()
                            ),
                        });
                    }
                },
            },
            Err(e) => {
                plan.parse_errors.push(ParseErrorItem {
                    path: cfg.to_string_lossy().into_owned(),
                    format: "filesystem".to_string(),
                    reason: e.to_string(),
                    next_step: format!("Fix {} before rerunning patmat uninstall.", cfg.display()),
                });
            }
        }
    }

    // 4. Herdr app cards mod
    let mut cards_mod_changed = false;
    let mod_dir = env.herdr_app_home.join("mods/patmat");
    let has_mod_entry = mod_dir.is_dir()
        && ["main.js", "mod.json"]
            .iter()
            .any(|fname| fs::symlink_metadata(mod_dir.join(fname)).is_ok());
    if has_mod_entry {
        let mut removals = Vec::new();
        for fname in ["main.js", "mod.json"] {
            let fpath = mod_dir.join(fname);
            let id = format!("cards_mod:{fname}");
            match FileSnapshot::capture(&fpath) {
                Ok(snap) => {
                    if !snap.existed {
                        continue;
                    }
                    let mod_ev =
                        loaded_manifest.classify(&[id.as_str()], EntryKind::CopiedFile, &fpath);
                    let (owned_and_unmodified, preserve_reason) = match mod_ev {
                        OwnershipEvidence::Managed(e) => match e.content_sha256.as_deref() {
                            None => (
                                false,
                                Some(
                                    "manifest entry lacks content digest; left unchanged"
                                        .to_string(),
                                ),
                            ),
                            Some(exp) if snap.orig_sha256.as_deref() == Some(exp) => (true, None),
                            Some(_) => (
                                false,
                                Some(
                                    "was modified by user since install; left unchanged"
                                        .to_string(),
                                ),
                            ),
                        },
                        OwnershipEvidence::Preexisting => (
                            false,
                            Some("existed before patmat install; left unchanged".to_string()),
                        ),
                        OwnershipEvidence::Untracked => (
                            false,
                            Some(
                                "is not tracked in install-manifest.json; left unchanged"
                                    .to_string(),
                            ),
                        ),
                        OwnershipEvidence::LegacyWithoutManifest => {
                            if is_known_phase1_mod_file(fname, snap.orig_sha256.as_deref()) {
                                (true, None)
                            } else {
                                (
                                    false,
                                    Some(
                                        "does not match a known Phase 1 cards mod; left unchanged"
                                            .to_string(),
                                    ),
                                )
                            }
                        }
                    };
                    if owned_and_unmodified {
                        cards_mod_changed = true;
                    }
                    plan.items.push(PlanItem {
                        id: id.clone(),
                        kind: "copied_file".to_string(),
                        component: "cards".to_string(),
                        action: if owned_and_unmodified {
                            "remove"
                        } else {
                            "skip"
                        }
                        .to_string(),
                        path: fpath.to_string_lossy().into_owned(),
                        target: snap
                            .is_symlink
                            .then(|| snap.real_target.to_string_lossy().into_owned()),
                        preserves_symlink: snap.is_symlink,
                        permissions: snap.mode.map(fmt_mode),
                        backup_planned: owned_and_unmodified,
                        summary: if owned_and_unmodified {
                            format!("remove installed cards mod {fname}")
                        } else {
                            format!(
                                "{fname} {}",
                                preserve_reason
                                    .as_deref()
                                    .unwrap_or("was modified by user since install; preserved")
                            )
                        },
                    });
                    removals.push(PlannedModRemove {
                        id,
                        filename: fname.to_string(),
                        snapshot: snap,
                        owned_and_unmodified,
                        preserve_reason,
                    });
                }
                Err(e) => {
                    plan.parse_errors.push(ParseErrorItem {
                        path: fpath.to_string_lossy().into_owned(),
                        format: "filesystem".to_string(),
                        reason: e.to_string(),
                        next_step: format!(
                            "Fix {} before rerunning patmat uninstall.",
                            fpath.display()
                        ),
                    });
                    plan.items.push(PlanItem {
                        id,
                        kind: "copied_file".to_string(),
                        component: "cards".to_string(),
                        action: "parse_error".to_string(),
                        path: fpath.to_string_lossy().into_owned(),
                        target: None,
                        preserves_symlink: false,
                        permissions: None,
                        backup_planned: false,
                        summary: format!("inspection failed ({e}); original preserved"),
                    });
                }
            }
        }
        if !removals.is_empty() {
            ops.push(PlannedOp::RemoveCardsModDir {
                mod_dir,
                files: removals,
            });
        }
    }

    // 4b. macOS launchd per-user LaunchAgent uninstall (unload + remove owned plist, preserving
    //     any user-modified plist; Issue #49 AC1).
    if platform == TargetPlatform::MacosArm64 {
        let plist_exists = fs::symlink_metadata(&unit_path).is_ok();
        let plist_is_symlink =
            fs::symlink_metadata(&unit_path).is_ok_and(|m| m.file_type().is_symlink());
        if plist_exists && !plist_is_symlink {
            match FileSnapshot::capture(&unit_path) {
                Ok(snap) => {
                    let svc_ev = loaded_manifest.classify(
                        &["service:login_autostart"],
                        EntryKind::ServiceUnit,
                        &unit_path,
                    );
                    let mut remove_file = false;
                    let mut preserve_reason = None;
                    match svc_ev {
                        OwnershipEvidence::Managed(entry) => {
                            if entry.content_sha256.as_deref() == snap.orig_sha256.as_deref() {
                                remove_file = true;
                            } else {
                                preserve_reason = Some(format!(
                                    "launchd plist {} was modified by user since install; preserved on disk",
                                    unit_path.display()
                                ));
                            }
                        }
                        OwnershipEvidence::LegacyWithoutManifest => {
                            if crate::service_macos::validate_launchd_plist(&snap.orig_bytes)
                                .is_ok()
                            {
                                remove_file = true;
                            } else {
                                preserve_reason = Some(format!(
                                    "launchd plist {} is not a standard patmat plist; preserved",
                                    unit_path.display()
                                ));
                            }
                        }
                        OwnershipEvidence::Preexisting | OwnershipEvidence::Untracked => {
                            preserve_reason = Some(format!(
                                "launchd plist {} is not owned by patmat install; preserved",
                                unit_path.display()
                            ));
                        }
                    }
                    plan.items.push(PlanItem {
                        id: "service:login_autostart".to_string(),
                        kind: "service".to_string(),
                        component: "service".to_string(),
                        action: if remove_file { "remove" } else { "skip" }.to_string(),
                        path: unit_path.to_string_lossy().into_owned(),
                        target: None,
                        preserves_symlink: false,
                        permissions: None,
                        backup_planned: remove_file,
                        summary: if remove_file {
                            "unload launchd LaunchAgent and remove installer-owned plist"
                                .to_string()
                        } else {
                            preserve_reason.clone().unwrap_or_else(|| {
                                "unload launchd LaunchAgent and preserve user-owned plist"
                                    .to_string()
                            })
                        },
                    });
                    ops.push(PlannedOp::UninstallMacosLaunchdService {
                        id: "service:login_autostart".to_string(),
                        unit_path: unit_path.clone(),
                        snapshot: Some(snap),
                        remove_file,
                        preserve_reason,
                    });
                }
                Err(e) => {
                    plan.parse_errors.push(ParseErrorItem {
                        path: unit_path.to_string_lossy().into_owned(),
                        format: "filesystem".to_string(),
                        reason: e.to_string(),
                        next_step: format!(
                            "Fix {} before rerunning patmat uninstall.",
                            unit_path.display()
                        ),
                    });
                }
            }
        }
    }

    // 4c. Installer-owned desktop MCP config cleanup (only `patmat-manage`, preserving symlinks,
    //     unrelated servers/keys, and user edits; never touches DeepSeek internal files).
    if let Some(m) = loaded_manifest.as_manifest() {
        for client_id in ["claude-desktop", "antigravity-desktop", "codex-desktop"] {
            let entry_id = desktop_manifest_id(client_id);
            let Some(entry) = m.find_entry(&entry_id) else {
                continue;
            };
            if !matches!(
                entry.ownership,
                EntryOwnership::Created | EntryOwnership::Modified
            ) {
                continue;
            }
            match desktop_config_logical_path(client_id, &env.home) {
                Ok(Some(cfg_path)) if fs::symlink_metadata(&cfg_path).is_ok() => {
                    match prevalidate_desktop_config_readonly(client_id, &env.home) {
                        Ok(_) => {
                            let is_sym = fs::symlink_metadata(&cfg_path)
                                .is_ok_and(|meta| meta.file_type().is_symlink());
                            plan.items.push(PlanItem {
                                id: entry_id,
                                kind: "desktop_mcp".to_string(),
                                component: "desktop".to_string(),
                                action: "clean".to_string(),
                                path: cfg_path.to_string_lossy().into_owned(),
                                target: None,
                                preserves_symlink: is_sym,
                                permissions: None,
                                backup_planned: true,
                                summary: format!(
                                    "remove installer-owned `patmat-manage` from {client_id} config (preserving symlinks and unrelated entries)"
                                ),
                            });
                            ops.push(PlannedOp::RemoveDesktopConfig {
                                client_id: client_id.to_string(),
                                expected_section_sha: entry.section_sha256.clone(),
                            });
                        }
                        Err((bad_path, fmt, reason)) => {
                            plan.parse_errors.push(ParseErrorItem {
                                path: bad_path.to_string_lossy().into_owned(),
                                format: fmt.to_string(),
                                reason,
                                next_step: format!(
                                    "Fix malformed desktop config at {} before rerunning `patmat uninstall` (original preserved untouched).",
                                    bad_path.display()
                                ),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 5. Personal data inventory (`Left in place:` by default; explicit purge with `--purge-data`)
    let inventory = inspect_personal_data_for_uninstall(env);
    if purge_data {
        let cfg_meta = fs::symlink_metadata(&env.patmat_config_dir).ok();
        let cfg_is_symlink = cfg_meta
            .as_ref()
            .is_some_and(|m| m.file_type().is_symlink());
        let cfg_exists = cfg_meta.is_some();
        if cfg_exists {
            plan.items.push(PlanItem {
                id: "personal:config".to_string(),
                kind: "personal_data".to_string(),
                component: "personal_data".to_string(),
                action: "purge".to_string(),
                path: env.patmat_config_dir.to_string_lossy().into_owned(),
                target: cfg_is_symlink.then(|| {
                    fs::read_link(&env.patmat_config_dir)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default()
                }),
                preserves_symlink: cfg_is_symlink,
                permissions: None,
                backup_planned: false,
                summary: if cfg_is_symlink {
                    "unlink symlinked patmat config directory (dotfiles target preserved)"
                        .to_string()
                } else {
                    format!(
                        "permanently remove personal config & presets ({})",
                        inventory.config_summary
                    )
                },
            });
        }

        let state_meta = fs::symlink_metadata(&env.patmat_state_dir).ok();
        let state_is_symlink = !cfg!(windows)
            && state_meta
                .as_ref()
                .is_some_and(|m| m.file_type().is_symlink());
        let cred_is_symlink = !state_is_symlink
            && fs::symlink_metadata(env.patmat_state_dir.join("credentials"))
                .is_ok_and(|m| m.file_type().is_symlink());
        let state_exists = state_meta.is_some();
        if state_exists {
            let mut detail_parts = Vec::new();
            match inventory.db_completeness {
                SnapshotCompleteness::Complete => {
                    if inventory.long_term_card_count > 0 {
                        detail_parts.push(format!(
                            "{} long-term card(s)",
                            inventory.long_term_card_count
                        ));
                    }
                    if !inventory.active_pairings.is_empty() {
                        detail_parts.push(format!(
                            "{} confirmed active management pairing credential(s): {}",
                            inventory.active_pairings.len(),
                            inventory.active_pairings.join(", ")
                        ));
                    }
                }
                SnapshotCompleteness::MainDatabaseOnly => {
                    if inventory.long_term_card_count > 0 {
                        detail_parts.push(format!(
                            "at least {} long-term card(s) in main DB (uncheckpointed WAL excluded)",
                            inventory.long_term_card_count
                        ));
                    } else {
                        detail_parts.push(
                            "long-term cards not fully verified (uncheckpointed WAL excluded)"
                                .to_string(),
                        );
                    }
                    if !inventory.active_pairings.is_empty() {
                        detail_parts.push(format!(
                            "{} unverified management pairing candidate(s) (main DB / credential files; WAL uncheckpointed): {}",
                            inventory.active_pairings.len(),
                            inventory.active_pairings.join(", ")
                        ));
                    } else {
                        detail_parts.push(
                            "management pairings not fully verified (uncheckpointed WAL excluded)"
                                .to_string(),
                        );
                    }
                }
                SnapshotCompleteness::Unavailable => {
                    if inventory.db_incomplete {
                        detail_parts.push(
                            "database contents not fully verified (database unavailable)"
                                .to_string(),
                        );
                    }
                    if !inventory.active_pairings.is_empty() {
                        detail_parts.push(format!(
                            "{} unverified management pairing credential file(s): {}",
                            inventory.active_pairings.len(),
                            inventory.active_pairings.join(", ")
                        ));
                    } else if !inventory.db_incomplete
                        && inventory.pairings_completeness != SnapshotCompleteness::Complete
                    {
                        detail_parts.push(
                            "management pairings not fully verified (credentials directory could not be scanned)"
                                .to_string(),
                        );
                    }
                }
            }
            detail_parts.push(inventory.state_summary.clone());
            plan.items.push(PlanItem {
                id: "personal:state".to_string(),
                kind: "personal_data".to_string(),
                component: "personal_data".to_string(),
                action: "purge".to_string(),
                path: env.patmat_state_dir.to_string_lossy().into_owned(),
                target: state_is_symlink.then(|| {
                    fs::read_link(&env.patmat_state_dir)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default()
                }),
                preserves_symlink: state_is_symlink,
                permissions: None,
                backup_planned: false,
                summary: if state_is_symlink {
                    "unlink symlinked patmat state directory (symlink target preserved)".to_string()
                } else if cred_is_symlink {
                    format!(
                        "permanently remove local patmat state directory (long-term cards, history, logs & backups) and unlink symlinked credentials entry (any external credentials target outside the state directory preserved; {})",
                        detail_parts.join("; ")
                    )
                } else {
                    format!(
                        "permanently remove patmat state, long-term cards, history, logs, backups & credentials ({})",
                        detail_parts.join("; ")
                    )
                },
            });
        }

        if env.install_state_dir != env.patmat_state_dir
            && fs::symlink_metadata(&env.install_state_dir).is_ok()
        {
            plan.items.push(PlanItem {
                id: "personal:install_state".to_string(),
                kind: "personal_data".to_string(),
                component: "personal_data".to_string(),
                action: "purge".to_string(),
                path: env.install_state_dir.to_string_lossy().into_owned(),
                target: None,
                preserves_symlink: false,
                permissions: None,
                backup_planned: false,
                summary: "remove installer manifest and install backup directory".to_string(),
            });
        }

        ops.push(PlannedOp::PurgePersonalData {
            config_dir: env.patmat_config_dir.clone(),
            state_dir: env.patmat_state_dir.clone(),
            install_state_dir: env.install_state_dir.clone(),
        });

        plan.left_in_place = build_purged_left_in_place(
            env,
            &inventory.active_pairings,
            inventory.pairings_completeness,
        );
    } else {
        plan.left_in_place = inventory.entries;
    }

    // 5b. Linux `systemd --user` service unit (`patmatd.service`) selective uninstall (Issue #50).
    #[cfg(target_os = "linux")]
    {
        let unit_path = PathBuf::from(&unit_path);
        if fs::symlink_metadata(&unit_path).is_ok() {
            let ev = loaded_manifest.classify(
                &["service:systemd_user"],
                EntryKind::CopiedFile,
                &unit_path,
            );
            let owned_and_unmodified = match ev {
                OwnershipEvidence::Managed(entry) => {
                    let cur_sha = fs::read(&unit_path).ok().map(|b| sha256_hex(&b));
                    cur_sha.is_some() && entry.content_sha256 == cur_sha
                }
                _ => false,
            };
            plan.items.push(PlanItem {
                id: "service:systemd_user".to_string(),
                kind: "service".to_string(),
                component: "service".to_string(),
                action: if owned_and_unmodified {
                    "remove_systemd_user_unit".to_string()
                } else {
                    "preserve_user_modified".to_string()
                },
                path: unit_path.to_string_lossy().into_owned(),
                target: None,
                preserves_symlink: false,
                permissions: None,
                backup_planned: false,
                summary: if owned_and_unmodified {
                    "disable and remove installer-owned patmatd.service under systemd --user"
                        .to_string()
                } else {
                    "systemd unit was customized by user; leave untouched".to_string()
                },
            });
            ops.push(PlannedOp::RemoveLinuxSystemdUnit {
                unit_path,
                owned_and_unmodified,
            });
        }
    }

    // 5c. Windows per-user login startup item selective uninstall (appended AFTER `plan.left_in_place`
    //     is populated so preserved modified `.cmd` entries are never overwritten).
    if platform == TargetPlatform::WindowsX64 {
        let exe_path = env
            .binary_path
            .as_ref()
            .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
            .unwrap_or_else(|| env.shim_path.clone());
        plan_windows_login_item_uninstall(
            &unit_path,
            &env.repo_root,
            &exe_path,
            loaded_manifest,
            &mut plan,
            &mut ops,
        );
    }

    // 6. Restart impacts
    plan.restarts.push(RestartImpact {
        component: "patmat_daemon".to_string(),
        required: purge_data,
        reason: if purge_data {
            "stop any running patmat daemon BEFORE purging state.sqlite3 and management credentials"
                .to_string()
        } else {
            "stop any running patmat daemon if you no longer need background coordination"
                .to_string()
        },
        action: "patmat daemon stop".to_string(),
    });
    if sidebar_changed {
        plan.restarts.push(RestartImpact {
            component: "herdr".to_string(),
            required: true,
            reason: "herdr sidebar config will be updated".to_string(),
            action: "herdr server reload-config (or restart herdr)".to_string(),
        });
    }
    if cards_mod_changed {
        plan.restarts.push(RestartImpact {
            component: "herdr_app".to_string(),
            required: false,
            reason: "Herdr app cards mod will be removed".to_string(),
            action: "close or reload Herdr.app cards window".to_string(),
        });
    }
    if !affected_clis.is_empty() {
        plan.restarts.push(RestartImpact {
            component: format!("cli_agents ({})", affected_clis.join(", ")),
            required: false,
            reason: "CLI skill, pointer, MCP, or allow-rule configs will change".to_string(),
            action: "restart running CLI sessions so removed integrations take effect".to_string(),
        });
    }

    if dry_run {
        plan.incomplete_checks.push(IncompleteCheck {
            check: "live_daemon_status".to_string(),
            reason: "skipped live daemon inspection in --dry-run to avoid waking or contacting the daemon".to_string(),
        });
    }

    ExecutionPlan {
        plan,
        existing_manifest,
        ops,
        found_any_cli: true,
        sidebar_changed,
    }
}

/// Strictly read-only personal data summary collected for `uninstall` / `uninstall --dry-run`.
pub(crate) struct PersonalDataInventory {
    pub entries: Vec<LeftInPlaceEntry>,
    pub config_summary: String,
    pub state_summary: String,
    pub long_term_card_count: usize,
    pub active_pairings: Vec<String>,
    pub db_completeness: SnapshotCompleteness,
    pub db_incomplete: bool,
    pub pairings_completeness: SnapshotCompleteness,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CredentialScanResult {
    candidates: Vec<String>,
    complete: bool,
    warning: Option<String>,
}

/// Strictly metadata-only scan of `credentials/` for valid credential filenames (`.token`,
/// `.cred`, `.key`). NEVER opens or reads credential file contents; ignores hidden dotfiles,
/// `.tmp`, `.prev`, subdirectories, and symlinks (SPEC-W2).
///
/// ONLY directory `ErrorKind::NotFound` counts as a clean empty directory (`complete = true`).
/// Failures opening/iterating `cred_dir`, symlink/non-directory `cred_dir`, or reading entry
/// metadata retain any already-discovered candidates and mark `complete = false`.
fn scan_credential_candidates_metadata_only(cred_dir: &Path) -> CredentialScanResult {
    match fs::symlink_metadata(cred_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CredentialScanResult {
                candidates: Vec::new(),
                complete: true,
                warning: None,
            };
        }
        Err(e) => {
            return CredentialScanResult {
                candidates: Vec::new(),
                complete: false,
                warning: Some(format!(
                    "could not inspect credentials directory {}: {e}",
                    cred_dir.display()
                )),
            };
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            return CredentialScanResult {
                candidates: Vec::new(),
                complete: false,
                warning: Some(format!(
                    "refused symlinked credentials directory {}",
                    cred_dir.display()
                )),
            };
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            return CredentialScanResult {
                candidates: Vec::new(),
                complete: false,
                warning: Some(format!("{} is not a directory", cred_dir.display())),
            };
        }
        Ok(_) => {}
    }

    let rd = match fs::read_dir(cred_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return CredentialScanResult {
                candidates: Vec::new(),
                complete: true,
                warning: None,
            };
        }
        Err(e) => {
            return CredentialScanResult {
                candidates: Vec::new(),
                complete: false,
                warning: Some(format!(
                    "could not read credentials directory {}: {e}",
                    cred_dir.display()
                )),
            };
        }
    };

    collect_credential_candidates_from_entries(
        cred_dir,
        rd.map(|res| res.map(|e| (e.path(), e.file_name()))),
        |p| fs::symlink_metadata(p),
    )
}

fn collect_credential_candidates_from_entries<I, F>(
    cred_dir: &Path,
    entries: I,
    mut stat_fn: F,
) -> CredentialScanResult
where
    I: IntoIterator<Item = std::io::Result<(PathBuf, std::ffi::OsString)>>,
    F: FnMut(&Path) -> std::io::Result<fs::Metadata>,
{
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut complete = true;
    let mut warning: Option<String> = None;

    for entry_res in entries {
        let (path, file_name) = match entry_res {
            Ok(pair) => pair,
            Err(e) => {
                complete = false;
                warning.get_or_insert_with(|| {
                    format!(
                        "could not read entry in credentials directory {}: {e}",
                        cred_dir.display()
                    )
                });
                continue;
            }
        };
        let meta = match stat_fn(&path) {
            Ok(m) => m,
            Err(e) => {
                complete = false;
                warning.get_or_insert_with(|| {
                    format!("could not inspect credential entry {}: {e}", path.display())
                });
                continue;
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = file_name.to_str() else {
            complete = false;
            warning.get_or_insert_with(|| {
                format!(
                    "unrecognized non-UTF-8 entry in credentials directory {}",
                    cred_dir.display()
                )
            });
            continue;
        };
        if name.starts_with('.') || name.ends_with(".tmp") || name.ends_with(".prev") {
            continue;
        }
        let Some(cid) = name
            .strip_suffix(".token")
            .or_else(|| name.strip_suffix(".cred"))
            .or_else(|| name.strip_suffix(".key"))
        else {
            continue;
        };
        if !cid.is_empty() {
            ids.insert(cid.to_string());
        }
    }

    CredentialScanResult {
        candidates: ids.into_iter().collect(),
        complete,
        warning,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StateDirPurgePolicy {
    Normal,
    #[cfg_attr(windows, allow(dead_code))]
    UnixSymlinkUnlink,
    #[cfg_attr(not(windows), allow(dead_code))]
    WindowsRefuseUnsafe,
}

fn classify_state_dir_purge_policy(state_dir: &Path) -> StateDirPurgePolicy {
    #[cfg(windows)]
    {
        if super::verify_windows_purge_state_dir_readonly(state_dir).is_err() {
            StateDirPurgePolicy::WindowsRefuseUnsafe
        } else {
            StateDirPurgePolicy::Normal
        }
    }
    #[cfg(not(windows))]
    {
        if fs::symlink_metadata(state_dir).is_ok_and(|m| m.file_type().is_symlink()) {
            StateDirPurgePolicy::UnixSymlinkUnlink
        } else {
            StateDirPurgePolicy::Normal
        }
    }
}

/// Inspect `~/.config/patmat`, `long_term_cards`, `~/.local/state/patmat`, and active management
/// pairings strictly read-only without creating files, `-wal`/`-shm`, or contacting the daemon.
pub(crate) fn inspect_personal_data_for_uninstall(env: &InstallEnv) -> PersonalDataInventory {
    let state_policy = classify_state_dir_purge_policy(&env.patmat_state_dir);
    inspect_personal_data_for_uninstall_with_policy(env, state_policy)
}

fn inspect_personal_data_for_uninstall_with_policy(
    env: &InstallEnv,
    state_policy: StateDirPurgePolicy,
) -> PersonalDataInventory {
    // 1. Config & presets (`~/.config/patmat/`)
    let cfg_dir = &env.patmat_config_dir;
    let cfg_file = cfg_dir.join(CONFIG_FILE_NAME);
    let mut cfg_items: Vec<String> = Vec::new();
    let mut cfg_present = false;
    let mut cfg_note_parts: Vec<String> = Vec::new();

    if let Ok(meta) = fs::symlink_metadata(cfg_dir) {
        if meta.file_type().is_symlink() {
            cfg_present = true;
            cfg_note_parts.push("symlinked directory".to_string());
        }
        if let Ok(rd) = fs::read_dir(cfg_dir) {
            let mut file_names: Vec<String> = rd
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .collect();
            file_names.sort();
            if !file_names.is_empty() {
                cfg_present = true;
            }
            for fname in &file_names {
                if fname == CONFIG_FILE_NAME {
                    match fs::read_to_string(&cfg_file) {
                        Ok(raw) => {
                            let rep = validate_config_toml(&raw);
                            if let Some(parsed) = rep.config {
                                let preset_names: Vec<String> =
                                    parsed.presets.keys().cloned().collect();
                                if preset_names.is_empty() {
                                    cfg_note_parts
                                        .push("config.toml (no custom presets)".to_string());
                                } else {
                                    cfg_note_parts.push(format!(
                                        "config.toml ({} custom preset(s))",
                                        preset_names.len()
                                    ));
                                    for pn in preset_names {
                                        cfg_items.push(format!("preset:{pn}"));
                                    }
                                }
                            } else {
                                cfg_note_parts.push(
                                    "config.toml (has parse/validation errors; preserved untouched)"
                                        .to_string(),
                                );
                                cfg_items.push(CONFIG_FILE_NAME.to_string());
                            }
                        }
                        Err(_) => {
                            cfg_note_parts.push("config.toml (unreadable; preserved)".to_string());
                            cfg_items.push(CONFIG_FILE_NAME.to_string());
                        }
                    }
                } else {
                    cfg_items.push(fname.clone());
                }
            }
            let extra_count = file_names
                .iter()
                .filter(|f| f.as_str() != CONFIG_FILE_NAME)
                .count();
            if extra_count > 0 {
                cfg_note_parts.push(format!("{extra_count} additional file(s)"));
            }
        }
    }

    let config_summary = if !cfg_present {
        "none found".to_string()
    } else if cfg_note_parts.is_empty() {
        "directory present".to_string()
    } else {
        cfg_note_parts.join("; ")
    };

    let config_entry = LeftInPlaceEntry {
        category: "config_presets".to_string(),
        label: "config & presets".to_string(),
        path: cfg_dir.to_string_lossy().into_owned(),
        present: cfg_present,
        completeness: None,
        count: (!cfg_items.is_empty()).then_some(cfg_items.len()),
        summary: config_summary.clone(),
        items: cfg_items,
        next_step: None,
    };

    // 2. Read-only SQLite snapshot (`long_term_cards`, history counts, active pairings)
    let state_dir_symlink_issue: Option<String> = match fs::symlink_metadata(&env.patmat_state_dir)
    {
        Ok(meta) if meta.file_type().is_symlink() => match fs::metadata(&env.patmat_state_dir) {
            Ok(target_meta) if target_meta.is_dir() => None,
            Ok(_) => Some("state directory symlink points to a non-directory".to_string()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Some("state directory symlink is dangling".to_string())
            }
            Err(err) => Some(format!("state directory symlink target unavailable: {err}")),
        },
        _ => None,
    };
    let db_snap = inspect_personal_data_readonly(&env.patmat_state_dir);
    let db_path = env.patmat_state_dir.join("state.sqlite3");
    let effective_db_completeness = if state_dir_symlink_issue.is_some() {
        SnapshotCompleteness::Unavailable
    } else {
        db_snap.completeness
    };
    let effective_db_warning = state_dir_symlink_issue
        .as_deref()
        .or(db_snap.warning.as_deref());
    let db_incomplete = match effective_db_completeness {
        SnapshotCompleteness::Complete => false,
        SnapshotCompleteness::MainDatabaseOnly => true,
        SnapshotCompleteness::Unavailable => db_snap.db_exists || effective_db_warning.is_some(),
    };

    let card_items: Vec<String> = db_snap
        .long_term_cards
        .iter()
        .map(|c| match c.short.as_deref().filter(|s| !s.is_empty()) {
            Some(short) => format!("{} [{}] ({})", c.full_name, short, c.kind),
            None => format!("{} ({})", c.full_name, c.kind),
        })
        .collect();
    let long_term_card_count = db_snap.long_term_cards.len();
    let (cards_present, cards_count, cards_completeness, cards_summary) =
        match effective_db_completeness {
            SnapshotCompleteness::Complete => (
                long_term_card_count > 0,
                Some(long_term_card_count),
                Some(SnapshotCompleteness::Complete),
                if long_term_card_count > 0 {
                    format!(
                        "{long_term_card_count} saved Main Agent long-term card(s) (never auto-expired)"
                    )
                } else {
                    "none found".to_string()
                },
            ),
            SnapshotCompleteness::MainDatabaseOnly => (
                long_term_card_count > 0,
                None,
                Some(SnapshotCompleteness::MainDatabaseOnly),
                if long_term_card_count > 0 {
                    format!(
                        "at least {long_term_card_count} saved Main Agent long-term card(s) in main DB (may be incomplete; excludes uncheckpointed WAL)"
                    )
                } else {
                    "not fully verified (0 in main DB pages; may be incomplete because database inspection excludes uncheckpointed WAL)"
                        .to_string()
                },
            ),
            SnapshotCompleteness::Unavailable => {
                if db_incomplete {
                    let w = effective_db_warning.unwrap_or("database unavailable");
                    (
                        false,
                        None,
                        Some(SnapshotCompleteness::Unavailable),
                        format!("not verified ({w})"),
                    )
                } else {
                    (
                        false,
                        Some(0),
                        Some(SnapshotCompleteness::Complete),
                        "none found".to_string(),
                    )
                }
            }
        };

    let cards_entry = LeftInPlaceEntry {
        category: "long_term_cards".to_string(),
        label: "long-term cards".to_string(),
        path: db_path.to_string_lossy().into_owned(),
        present: cards_present,
        completeness: cards_completeness,
        count: cards_count,
        summary: cards_summary,
        items: card_items,
        next_step: None,
    };

    // 3. History, logs & backups (`~/.local/state/patmat/`)
    let mut state_parts: Vec<String> = Vec::new();
    let mut state_items: Vec<String> = Vec::new();
    if let Some(ref issue) = state_dir_symlink_issue {
        state_parts.push(format!("symlinked directory ({issue})"));
    } else if db_snap.db_exists {
        state_items.push("state.sqlite3".to_string());
        match db_snap.completeness {
            SnapshotCompleteness::Complete => {
                state_parts.push(format!(
                    "state.sqlite3 ({} ask(s), {} reply(ies), {} notice(s))",
                    db_snap.ask_count, db_snap.reply_count, db_snap.notice_count
                ));
            }
            SnapshotCompleteness::MainDatabaseOnly => {
                state_parts.push(format!(
                    "state.sqlite3 (main DB pages only: {} ask(s), {} reply(ies), {} notice(s); may be incomplete, excludes uncheckpointed WAL)",
                    db_snap.ask_count, db_snap.reply_count, db_snap.notice_count
                ));
            }
            SnapshotCompleteness::Unavailable => {
                if let Some(ref w) = db_snap.warning {
                    state_parts.push(format!("state.sqlite3 ({w})"));
                } else {
                    state_parts.push("state.sqlite3 (unavailable)".to_string());
                }
            }
        }
    } else if let Some(ref w) = db_snap.warning {
        state_items.push("state.sqlite3-wal".to_string());
        state_parts.push(w.clone());
    }
    let logs_dir = env.patmat_state_dir.join("logs");
    let log_count = count_dir_entries_ro(&logs_dir);
    if log_count > 0 {
        state_items.push("logs/".to_string());
        state_parts.push(format!("logs/ ({log_count} file(s))"));
    }
    let backups_dir = env.patmat_state_dir.join("backups");
    let backup_count = count_dir_entries_ro(&backups_dir);
    if backup_count > 0 {
        state_items.push("backups/".to_string());
        state_parts.push(format!("backups/ ({backup_count} entry/entries)"));
    }
    if env.install_state_dir != env.patmat_state_dir {
        let inst_backups = env.install_state_dir.join("backups");
        let inst_bak_count = count_dir_entries_ro(&inst_backups);
        if inst_bak_count > 0 {
            state_items.push(inst_backups.to_string_lossy().into_owned());
            state_parts.push(format!(
                "install backups at {} ({inst_bak_count} entry/entries)",
                inst_backups.display()
            ));
        }
    }
    let state_present = !state_parts.is_empty();
    let state_summary = if state_present {
        state_parts.join("; ")
    } else {
        "none found".to_string()
    };

    let history_entry = LeftInPlaceEntry {
        category: "history_and_logs".to_string(),
        label: "history, logs & state".to_string(),
        path: env.patmat_state_dir.to_string_lossy().into_owned(),
        present: state_present,
        completeness: (db_snap.db_exists || effective_db_warning.is_some())
            .then_some(effective_db_completeness),
        count: if db_incomplete {
            None
        } else {
            (!state_items.is_empty()).then_some(state_items.len())
        },
        summary: state_summary.clone(),
        items: state_items,
        next_step: None,
    };

    // 4. Active management pairings (non-revoked clients + metadata-only credential filename scan
    //    whenever snapshot is not Complete; NEVER reads credential file contents! SPEC-W2).
    let cred_dir = env.patmat_state_dir.join("credentials");
    let mut seen_clients: BTreeSet<String> = BTreeSet::new();
    let mut pairing_items: Vec<String> = Vec::new();
    let mut active_client_ids: Vec<String> = Vec::new();

    let mut cred_scan = CredentialScanResult {
        candidates: Vec::new(),
        complete: true,
        warning: None,
    };

    if effective_db_completeness == SnapshotCompleteness::Complete {
        for client in &db_snap.active_management_pairings {
            if seen_clients.insert(client.client_id.clone()) {
                active_client_ids.push(client.client_id.clone());
                pairing_items.push(format!("{} ({})", client.client_id, client.display_name));
            }
        }
    } else {
        if state_dir_symlink_issue.is_none() {
            cred_scan = scan_credential_candidates_metadata_only(&cred_dir);
        }
        let cred_set: BTreeSet<&str> = cred_scan.candidates.iter().map(String::as_str).collect();
        for client in &db_snap.active_management_pairings {
            if seen_clients.insert(client.client_id.clone()) {
                active_client_ids.push(client.client_id.clone());
                let suffix = match effective_db_completeness {
                    SnapshotCompleteness::MainDatabaseOnly => {
                        if cred_set.contains(client.client_id.as_str()) {
                            "main DB + credential file present; unverified due to uncheckpointed WAL"
                        } else {
                            "main DB only; unverified due to uncheckpointed WAL"
                        }
                    }
                    _ => {
                        if cred_set.contains(client.client_id.as_str()) {
                            "main DB + credential file present; database inspection incomplete"
                        } else {
                            "main DB only; database inspection incomplete"
                        }
                    }
                };
                pairing_items.push(format!(
                    "{} ({}; {suffix})",
                    client.client_id, client.display_name
                ));
            }
        }
        for cid in &cred_scan.candidates {
            if seen_clients.insert(cid.clone()) {
                active_client_ids.push(cid.clone());
                pairing_items.push(format!("{cid} (credential file present)"));
            }
        }
    }

    let cred_is_symlink = state_policy == StateDirPurgePolicy::Normal
        && fs::symlink_metadata(&cred_dir).is_ok_and(|m| m.file_type().is_symlink());
    let purge_clause = match state_policy {
        StateDirPurgePolicy::UnixSymlinkUnlink => {
            "(note: `patmat uninstall --purge-data` only unlinks the state directory symlink and leaves any external target directory intact)"
        }
        StateDirPurgePolicy::WindowsRefuseUnsafe => {
            "(note: on Windows, `patmat uninstall --purge-data` refuses an unsafe state directory or reparse-point ancestor fail-closed and preserves both the link and external target; restore the state directory to a regular trusted directory and stop the daemon before retrying)"
        }
        StateDirPurgePolicy::Normal if cred_is_symlink => {
            "(note: `patmat uninstall --purge-data` removes local state and unlinks the `credentials` symlink, preserving any external target outside the state directory)"
        }
        StateDirPurgePolicy::Normal => {
            "(or `patmat uninstall --purge-data` after stopping the daemon)"
        }
    };

    let pairings_present = !pairing_items.is_empty();
    let (pairings_count, pairings_completeness, pairings_summary, pairings_next) =
        match effective_db_completeness {
            SnapshotCompleteness::Complete => {
                let summary = if pairings_present {
                    format!(
                        "{} active management pairing(s) remain authorized",
                        pairing_items.len()
                    )
                } else {
                    "no active pairings found".to_string()
                };
                let next = if pairings_present {
                    let example = active_client_ids
                        .first()
                        .map(String::as_str)
                        .unwrap_or("<client-id>");
                    Some(format!(
                        "Run `patmat manage revoke {example}` to revoke authorization {purge_clause}."
                    ))
                } else {
                    None
                };
                (
                    Some(pairing_items.len()),
                    SnapshotCompleteness::Complete,
                    summary,
                    next,
                )
            }
            SnapshotCompleteness::MainDatabaseOnly => {
                let cred_note = cred_scan
                    .warning
                    .as_deref()
                    .map(|w| format!("; {w}"))
                    .unwrap_or_default();
                let summary = if pairings_present {
                    let quant = if cred_scan.complete {
                        "possibly present"
                    } else {
                        "at least"
                    };
                    format!(
                        "current authorization could not be fully verified ({quant}: {} candidate(s); database inspection excludes uncheckpointed WAL{cred_note})",
                        pairing_items.len()
                    )
                } else {
                    format!(
                        "current authorization could not be fully verified (database inspection excludes uncheckpointed WAL; pairings may exist in uncheckpointed WAL{cred_note})"
                    )
                };
                let next = if pairings_present {
                    let example = active_client_ids
                        .first()
                        .map(String::as_str)
                        .unwrap_or("<client-id>");
                    Some(format!(
                        "Verify with `patmat manage connections` or run `patmat manage revoke {example}` to revoke authorization {purge_clause}."
                    ))
                } else {
                    Some(
                        "Run `patmat manage connections` (or stop the daemon so SQLite checkpoints WAL) to verify whether active pairings exist."
                            .to_string(),
                    )
                };
                (None, SnapshotCompleteness::MainDatabaseOnly, summary, next)
            }
            SnapshotCompleteness::Unavailable => {
                let mut reasons: Vec<&str> = Vec::new();
                if db_incomplete {
                    reasons.push(effective_db_warning.unwrap_or("database unavailable"));
                } else if pairings_present {
                    reasons.push("state.sqlite3 absent");
                }
                if !cred_scan.complete {
                    reasons.push(
                        cred_scan
                            .warning
                            .as_deref()
                            .unwrap_or("credentials directory could not be scanned"),
                    );
                }

                if pairings_present {
                    let example = active_client_ids
                        .first()
                        .map(String::as_str)
                        .unwrap_or("<client-id>");
                    let reason = reasons.join("; ");
                    let quant = if cred_scan.complete {
                        "possibly present"
                    } else {
                        "at least"
                    };
                    (
                        None,
                        SnapshotCompleteness::Unavailable,
                        format!(
                            "current authorization could not be fully verified ({quant}: {} candidate(s); {reason})",
                            pairing_items.len()
                        ),
                        Some(format!(
                            "Run `patmat manage revoke {example}` to revoke authorization {purge_clause}."
                        )),
                    )
                } else if !reasons.is_empty() {
                    let reason = reasons.join("; ");
                    let next = match state_policy {
                        StateDirPurgePolicy::UnixSymlinkUnlink => {
                            if db_incomplete {
                                format!(
                                    "Inspect the external state target directory (state.sqlite3 and credentials/) manually {purge_clause}."
                                )
                            } else {
                                format!(
                                    "Inspect the external state target directory (credentials/) manually {purge_clause}."
                                )
                            }
                        }
                        StateDirPurgePolicy::WindowsRefuseUnsafe => {
                            if db_incomplete {
                                format!(
                                    "Inspect the state directory (state.sqlite3 and credentials/) manually {purge_clause}."
                                )
                            } else {
                                format!(
                                    "Inspect the state directory (credentials/) manually {purge_clause}."
                                )
                            }
                        }
                        StateDirPurgePolicy::Normal if cred_is_symlink => {
                            if db_incomplete {
                                format!(
                                    "Inspect state.sqlite3 and any external credentials target directory manually {purge_clause}."
                                )
                            } else {
                                format!(
                                    "Inspect any external credentials target directory manually {purge_clause}."
                                )
                            }
                        }
                        StateDirPurgePolicy::Normal if db_incomplete => {
                            "Inspect state.sqlite3 and credentials/ manually, or run `patmat uninstall --purge-data` after stopping the daemon."
                                .to_string()
                        }
                        StateDirPurgePolicy::Normal => {
                            "Inspect credentials/ manually, or run `patmat uninstall --purge-data` after stopping the daemon."
                                .to_string()
                        }
                    };
                    (
                        None,
                        SnapshotCompleteness::Unavailable,
                        format!("current authorization could not be fully verified ({reason})"),
                        Some(next),
                    )
                } else {
                    (
                        Some(0),
                        SnapshotCompleteness::Complete,
                        "no active pairings found".to_string(),
                        None,
                    )
                }
            }
        };

    let pairings_entry = LeftInPlaceEntry {
        category: "active_management_pairings".to_string(),
        label: "management pairings".to_string(),
        path: cred_dir.to_string_lossy().into_owned(),
        present: pairings_present,
        completeness: Some(pairings_completeness),
        count: pairings_count,
        summary: pairings_summary,
        items: pairing_items,
        next_step: pairings_next,
    };

    // 5. Repository checkout
    let repo_entry = LeftInPlaceEntry {
        category: "repository".to_string(),
        label: "repository checkout".to_string(),
        path: env.repo_root.to_string_lossy().into_owned(),
        present: env.repo_root.exists(),
        completeness: None,
        count: None,
        summary: "left intact; remove manually if no longer needed".to_string(),
        items: Vec::new(),
        next_step: None,
    };

    PersonalDataInventory {
        entries: vec![
            config_entry,
            cards_entry,
            history_entry,
            pairings_entry,
            repo_entry,
        ],
        config_summary,
        state_summary,
        long_term_card_count,
        active_pairings: active_client_ids,
        db_completeness: effective_db_completeness,
        db_incomplete,
        pairings_completeness,
    }
}

pub(crate) fn build_purged_left_in_place(
    env: &InstallEnv,
    active_pairings: &[String],
    pairings_completeness: SnapshotCompleteness,
) -> Vec<LeftInPlaceEntry> {
    let state_policy = classify_state_dir_purge_policy(&env.patmat_state_dir);
    build_purged_left_in_place_with_policy(
        env,
        active_pairings,
        pairings_completeness,
        state_policy,
    )
}

fn build_purged_left_in_place_with_policy(
    env: &InstallEnv,
    active_pairings: &[String],
    pairings_completeness: SnapshotCompleteness,
    state_policy: StateDirPurgePolicy,
) -> Vec<LeftInPlaceEntry> {
    let mut entries = Vec::new();
    let pairings_verified = pairings_completeness == SnapshotCompleteness::Complete;
    if !active_pairings.is_empty() || !pairings_verified {
        let cred_is_symlink = state_policy == StateDirPurgePolicy::Normal
            && fs::symlink_metadata(env.patmat_state_dir.join("credentials"))
                .is_ok_and(|m| m.file_type().is_symlink());
        let summary = match (state_policy, cred_is_symlink, pairings_completeness) {
            (StateDirPurgePolicy::UnixSymlinkUnlink, _, SnapshotCompleteness::Complete) => {
                "only the state directory symlink is unlinked (external target directory and its pairing credentials are preserved), and external Desktop app MCP entries are not edited by patmat"
            }
            (StateDirPurgePolicy::UnixSymlinkUnlink, _, SnapshotCompleteness::MainDatabaseOnly) => {
                "only the state directory symlink is unlinked (external target directory and its pairing credentials are preserved; authorization state could not be fully verified offline because uncheckpointed WAL exists), and external Desktop app MCP entries are not edited by patmat"
            }
            (StateDirPurgePolicy::UnixSymlinkUnlink, _, SnapshotCompleteness::Unavailable) => {
                "only the state directory symlink is unlinked (external target directory and its pairing credentials are preserved; authorization state could not be fully verified offline), and external Desktop app MCP entries are not edited by patmat"
            }
            (StateDirPurgePolicy::WindowsRefuseUnsafe, _, SnapshotCompleteness::Complete) => {
                "state directory purge is refused fail-closed on Windows for symlinks, junctions, or reparse points (both the link and external target are preserved), and external Desktop app MCP entries are not edited by patmat"
            }
            (
                StateDirPurgePolicy::WindowsRefuseUnsafe,
                _,
                SnapshotCompleteness::MainDatabaseOnly,
            ) => {
                "state directory purge is refused fail-closed on Windows for symlinks, junctions, or reparse points (both the link and external target are preserved; authorization state could not be fully verified offline because uncheckpointed WAL exists), and external Desktop app MCP entries are not edited by patmat"
            }
            (StateDirPurgePolicy::WindowsRefuseUnsafe, _, SnapshotCompleteness::Unavailable) => {
                "state directory purge is refused fail-closed on Windows for symlinks, junctions, or reparse points (both the link and external target are preserved; authorization state could not be fully verified offline), and external Desktop app MCP entries are not edited by patmat"
            }
            (StateDirPurgePolicy::Normal, true, SnapshotCompleteness::Complete) => {
                "local state directory will be purged while the credentials symlink is unlinked only (any external target outside the state directory is preserved), and external Desktop app MCP entries are not edited by patmat"
            }
            (StateDirPurgePolicy::Normal, true, SnapshotCompleteness::MainDatabaseOnly) => {
                "local state directory will be purged while the credentials symlink is unlinked only (any external target outside the state directory is preserved; authorization state could not be fully verified offline because uncheckpointed WAL exists), and external Desktop app MCP entries are not edited by patmat"
            }
            (StateDirPurgePolicy::Normal, true, SnapshotCompleteness::Unavailable) => {
                "local state directory will be purged while the credentials symlink is unlinked only (any external target outside the state directory is preserved; authorization state could not be fully verified offline), and external Desktop app MCP entries are not edited by patmat"
            }
            (StateDirPurgePolicy::Normal, false, SnapshotCompleteness::Complete) => {
                "pairing credentials will be purged, but external Desktop app MCP entries are not edited by patmat"
            }
            (StateDirPurgePolicy::Normal, false, SnapshotCompleteness::MainDatabaseOnly) => {
                "pairing credentials will be purged (authorization state could not be fully verified offline; excludes uncheckpointed WAL), and external Desktop app MCP entries are not edited by patmat"
            }
            (StateDirPurgePolicy::Normal, false, SnapshotCompleteness::Unavailable) => {
                "pairing credentials will be purged (authorization state could not be fully verified offline), and external Desktop app MCP entries are not edited by patmat"
            }
        };
        let next_step = match state_policy {
            StateDirPurgePolicy::UnixSymlinkUnlink => {
                "Inspect or remove preserved credentials in the external state target directory and remove any manual `patmat-manage` entries from your Desktop app MCP settings if desired."
            }
            StateDirPurgePolicy::WindowsRefuseUnsafe => {
                "Restore the patmat state directory and its ancestors to regular trusted directories, stop the daemon before retrying `patmat uninstall --purge-data`, and remove any manual `patmat-manage` entries from your Desktop app MCP settings if desired."
            }
            StateDirPurgePolicy::Normal if cred_is_symlink => {
                "Inspect or remove any preserved credentials in an external credentials target directory (if outside the state directory) and remove any manual `patmat-manage` entries from your Desktop app MCP settings if desired."
            }
            StateDirPurgePolicy::Normal => {
                "Remove any manual `patmat-manage` entries from your Desktop app MCP settings if desired."
            }
        };
        entries.push(LeftInPlaceEntry {
            category: "desktop_app_configs".to_string(),
            label: "desktop app configs".to_string(),
            path: "external Desktop MCP configs".to_string(),
            present: !active_pairings.is_empty(),
            completeness: (!pairings_verified).then_some(pairings_completeness),
            count: pairings_verified.then_some(active_pairings.len()),
            summary: summary.to_string(),
            items: active_pairings.to_vec(),
            next_step: Some(next_step.to_string()),
        });
    }
    entries.push(LeftInPlaceEntry {
        category: "repository".to_string(),
        label: "repository checkout".to_string(),
        path: env.repo_root.to_string_lossy().into_owned(),
        present: env.repo_root.exists(),
        completeness: None,
        count: None,
        summary: "left intact; remove manually if no longer needed".to_string(),
        items: Vec::new(),
        next_step: None,
    });
    entries
}

fn count_dir_entries_ro(dir: &Path) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten().count()
}

fn is_reparse_point_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Construct a structured `LeftInPlaceEntry` for a preserved Windows login startup item.
pub(crate) fn windows_login_item_left_in_place(
    unit_path: &Path,
    reason: String,
) -> LeftInPlaceEntry {
    let path_str = unit_path.to_string_lossy().into_owned();
    LeftInPlaceEntry {
        category: "service_login_item".to_string(),
        label: "Windows login startup item (preserved)".to_string(),
        path: path_str.clone(),
        present: true,
        completeness: None,
        count: Some(1),
        summary: reason,
        items: vec![path_str],
        next_step: Some(format!(
            "Inspect {} manually or remove it and rerun `patmat install` if you want patmat to manage login auto-start.",
            unit_path.display()
        )),
    }
}

/// Plan installation, upgrade, or `--no-login-autostart` disable/removal of the Windows per-user
/// login startup item (`patmat-daemon.cmd`), enforcing ownership + SHA-256 preservation and
/// refusing symlinks/reparse points.
pub(crate) fn plan_windows_login_item_install(
    unit_path: &Path,
    install_root: &Path,
    exe_path: &Path,
    enable_login_autostart: bool,
    loaded_manifest: LoadedManifest<'_>,
    plan: &mut OperationPlan,
    ops: &mut Vec<PlannedOp>,
) {
    let exe_str = exe_path.to_string_lossy().into_owned();
    if let Err(msg) = patmat::service_windows::validate_windows_cmd_path(&exe_str).and_then(|()| {
        patmat::service_windows::validate_windows_cmd_path(&install_root.to_string_lossy())
    }) {
        plan.parse_errors.push(ParseErrorItem {
            path: unit_path.to_string_lossy().into_owned(),
            format: "windows_cmd".to_string(),
            reason: msg,
            next_step: "Install patmat into a directory path without cmd.exe metacharacters."
                .to_string(),
        });
        return;
    }

    let svc_ev = loaded_manifest.classify(
        &["service:windows_login_item"],
        EntryKind::ServiceUnit,
        unit_path,
    );
    let (recorded_target, recorded_sha, allow_legacy, is_preexisting_or_corrupt) = match svc_ev {
        OwnershipEvidence::Managed(entry) => (
            entry.target.as_deref().map(PathBuf::from),
            entry.content_sha256.clone(),
            entry.content_sha256.is_none(),
            false,
        ),
        OwnershipEvidence::LegacyWithoutManifest => (None, None, true, false),
        OwnershipEvidence::Untracked => {
            if matches!(loaded_manifest, LoadedManifest::Corrupt) {
                (None, None, false, true)
            } else {
                // Allow exact canonical template adoption for historical installs that had a
                // manifest predating `service:windows_login_item` tracking.
                (None, None, true, false)
            }
        }
        OwnershipEvidence::Preexisting => (None, None, false, true),
    };

    let decision = patmat::service_windows::evaluate_windows_login_item_install(
        unit_path,
        install_root,
        exe_path,
        recorded_target.as_deref(),
        recorded_sha.as_deref(),
        allow_legacy,
        is_preexisting_or_corrupt,
        enable_login_autostart,
    );

    let (item_action, item_summary, op_action) = match decision {
        patmat::service_windows::WindowsLoginItemInstallDecision::CreateNew => (
            "create",
            "create owned Windows per-user login startup item".to_string(),
            WindowsLoginItemInstallOp::WriteEnabled {
                expected_prev_sha256: None,
                adopted_legacy: false,
            },
        ),
        patmat::service_windows::WindowsLoginItemInstallDecision::NoopAbsentDisabled => (
            "keep",
            "Windows login auto-start disabled (--no-login-autostart); no startup item present"
                .to_string(),
            WindowsLoginItemInstallOp::NoopDisabled,
        ),
        patmat::service_windows::WindowsLoginItemInstallDecision::UpdateOrDisableOwned {
            current_sha256,
            adopted_legacy,
            ..
        } => {
            if enable_login_autostart {
                (
                    "update",
                    "update owned Windows per-user login startup item".to_string(),
                    WindowsLoginItemInstallOp::WriteEnabled {
                        expected_prev_sha256: Some(current_sha256),
                        adopted_legacy,
                    },
                )
            } else {
                let target_exe = recorded_target.unwrap_or_else(|| exe_path.to_path_buf());
                (
                    "remove",
                    "remove unmodified owned Windows login startup item (--no-login-autostart)"
                        .to_string(),
                    WindowsLoginItemInstallOp::RemoveOwnedDisabled {
                        recorded_sha256: Some(current_sha256),
                        expected_executable: target_exe,
                    },
                )
            }
        }
        patmat::service_windows::WindowsLoginItemInstallDecision::Preserve { reason } => {
            plan.conflicts.push(ConflictItem {
                component: "service".to_string(),
                kind: "user_modified_login_item".to_string(),
                severity: "warn".to_string(),
                path: Some(unit_path.to_string_lossy().into_owned()),
                actual_source: Some(unit_path.to_string_lossy().into_owned()),
                actual_version: None,
                expected_source: Some(exe_str.clone()),
                expected_version: Some(VERSION.to_string()),
                message: reason.clone(),
                next_step: Some(format!(
                    "Review local edits in {} or remove it and rerun `patmat install`.",
                    unit_path.display()
                )),
            });
            plan.left_in_place
                .push(windows_login_item_left_in_place(unit_path, reason.clone()));
            (
                "skip",
                reason.clone(),
                WindowsLoginItemInstallOp::Preserve { reason },
            )
        }
        patmat::service_windows::WindowsLoginItemInstallDecision::RefuseUnsafe { reason } => {
            plan.parse_errors.push(ParseErrorItem {
                path: unit_path.to_string_lossy().into_owned(),
                format: "filesystem".to_string(),
                reason,
                next_step: format!(
                    "Replace symlink/reparse point at {} with a regular startup file or remove it before rerunning `patmat install`.",
                    unit_path.display()
                ),
            });
            return;
        }
    };

    if let Some(svc_item) = plan
        .items
        .iter_mut()
        .find(|i| i.id == "service:login_autostart" || i.id == "service:windows_login_item")
    {
        svc_item.action = item_action.to_string();
        svc_item.summary = item_summary;
        svc_item.path = unit_path.to_string_lossy().into_owned();
        svc_item.target = Some(exe_str.clone());
    } else {
        plan.items.push(PlanItem {
            id: "service:windows_login_item".to_string(),
            kind: "service".to_string(),
            component: "service".to_string(),
            action: item_action.to_string(),
            path: unit_path.to_string_lossy().into_owned(),
            target: Some(exe_str.clone()),
            preserves_symlink: false,
            permissions: None,
            backup_planned: false,
            summary: item_summary,
        });
    }

    ops.push(PlannedOp::InstallWindowsLoginItem {
        id: "service:windows_login_item".to_string(),
        unit_path: unit_path.to_path_buf(),
        install_root: install_root.to_path_buf(),
        executable_path: exe_str,
        action: op_action,
    });
}

/// Plan selective uninstall of the Windows per-user login startup item (`patmat-daemon.cmd`),
/// preserving user-edited, foreign-owned, or reparse-point entries and recording them in
/// `plan.left_in_place`.
pub(crate) fn plan_windows_login_item_uninstall(
    unit_path: &Path,
    install_root: &Path,
    exe_path: &Path,
    loaded_manifest: LoadedManifest<'_>,
    plan: &mut OperationPlan,
    ops: &mut Vec<PlannedOp>,
) {
    let svc_ev = loaded_manifest.classify(
        &["service:windows_login_item"],
        EntryKind::ServiceUnit,
        unit_path,
    );
    let (expected_exe, recorded_sha, force_preserve_reason) = match svc_ev {
        OwnershipEvidence::Managed(entry) => (
            entry
                .target
                .as_deref()
                .map(PathBuf::from)
                .unwrap_or_else(|| exe_path.to_path_buf()),
            entry.content_sha256.clone(),
            None,
        ),
        OwnershipEvidence::LegacyWithoutManifest => (exe_path.to_path_buf(), None, None),
        OwnershipEvidence::Untracked => {
            if matches!(loaded_manifest, LoadedManifest::Corrupt) {
                (
                    exe_path.to_path_buf(),
                    None,
                    Some(format!(
                        "{} cannot be verified because install-manifest.json is corrupted; preserved unchanged",
                        unit_path.display()
                    )),
                )
            } else {
                // Historical install without manifest entry: `evaluate_windows_login_item_removal`
                // with `recorded_sha256 = None` ONLY removes exact canonical template matches.
                (exe_path.to_path_buf(), None, None)
            }
        }
        OwnershipEvidence::Preexisting => (
            exe_path.to_path_buf(),
            None,
            Some(format!(
                "{} existed before patmat install; preserved unchanged",
                unit_path.display()
            )),
        ),
    };

    if let Some(reason) = force_preserve_reason {
        if fs::symlink_metadata(unit_path).is_ok() {
            plan.items.push(PlanItem {
                id: "service:windows_login_item".to_string(),
                kind: "service".to_string(),
                component: "service".to_string(),
                action: "skip".to_string(),
                path: unit_path.to_string_lossy().into_owned(),
                target: None,
                preserves_symlink: false,
                permissions: None,
                backup_planned: false,
                summary: reason.clone(),
            });
            plan.left_in_place
                .push(windows_login_item_left_in_place(unit_path, reason.clone()));
            ops.push(PlannedOp::UninstallWindowsLoginItem {
                id: "service:windows_login_item".to_string(),
                unit_path: unit_path.to_path_buf(),
                install_root: install_root.to_path_buf(),
                expected_executable: expected_exe,
                recorded_sha256: None,
                remove_file: false,
                preserve_reason: Some(reason),
            });
        }
        return;
    }

    match patmat::service_windows::evaluate_windows_login_item_removal(
        unit_path,
        install_root,
        &expected_exe,
        recorded_sha.as_deref(),
    ) {
        patmat::service_windows::WindowsLoginItemRemovalDecision::NotPresent => {
            // Still schedule HKCU cleanup check (no-op if absent or in test mode).
            ops.push(PlannedOp::UninstallWindowsLoginItem {
                id: "service:windows_login_item".to_string(),
                unit_path: unit_path.to_path_buf(),
                install_root: install_root.to_path_buf(),
                expected_executable: expected_exe,
                recorded_sha256: recorded_sha,
                remove_file: false,
                preserve_reason: None,
            });
        }
        patmat::service_windows::WindowsLoginItemRemovalDecision::RemoveOwned {
            sha256, ..
        } => {
            plan.items.push(PlanItem {
                id: "service:windows_login_item".to_string(),
                kind: "service".to_string(),
                component: "service".to_string(),
                action: "remove".to_string(),
                path: unit_path.to_string_lossy().into_owned(),
                target: Some(expected_exe.to_string_lossy().into_owned()),
                preserves_symlink: false,
                permissions: None,
                backup_planned: false,
                summary: "remove installer-owned Windows login startup item".to_string(),
            });
            ops.push(PlannedOp::UninstallWindowsLoginItem {
                id: "service:windows_login_item".to_string(),
                unit_path: unit_path.to_path_buf(),
                install_root: install_root.to_path_buf(),
                expected_executable: expected_exe,
                recorded_sha256: Some(recorded_sha.unwrap_or(sha256)),
                remove_file: true,
                preserve_reason: None,
            });
        }
        patmat::service_windows::WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
            reason,
        } => {
            plan.items.push(PlanItem {
                id: "service:windows_login_item".to_string(),
                kind: "service".to_string(),
                component: "service".to_string(),
                action: "skip".to_string(),
                path: unit_path.to_string_lossy().into_owned(),
                target: None,
                preserves_symlink: false,
                permissions: None,
                backup_planned: false,
                summary: reason.clone(),
            });
            plan.left_in_place
                .push(windows_login_item_left_in_place(unit_path, reason.clone()));
            ops.push(PlannedOp::UninstallWindowsLoginItem {
                id: "service:windows_login_item".to_string(),
                unit_path: unit_path.to_path_buf(),
                install_root: install_root.to_path_buf(),
                expected_executable: expected_exe,
                recorded_sha256: recorded_sha,
                remove_file: false,
                preserve_reason: Some(reason),
            });
        }
    }
}

/// Plan symlink-free managed skill file copy (`SKILL.md` only, recorded with `EntryKind::CopiedFile`)
/// for Windows installs without requiring `SeCreateSymbolicLinkPrivilege` or copying the repository.
#[cfg_attr(not(windows), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_skill_copy_install(
    id: &str,
    cli_header: Option<String>,
    skill_dir: &Path,
    repo_root: &Path,
    shared_skill_dir: bool,
    loaded_manifest: LoadedManifest<'_>,
    plan: &mut OperationPlan,
    ops: &mut Vec<PlannedOp>,
) -> bool {
    let src_path = repo_root.join("SKILL.md");
    let dst_file = skill_dir.join("SKILL.md");
    let new_bytes = match fs::read(&src_path) {
        Ok(b) => b,
        Err(e) => {
            plan.parse_errors.push(ParseErrorItem {
                path: src_path.to_string_lossy().into_owned(),
                format: "filesystem".to_string(),
                reason: format!("missing repository SKILL.md: {e}"),
                next_step:
                    "Run patmat install from a complete pat-mat repository or release bundle."
                        .to_string(),
            });
            return false;
        }
    };

    // Never overwrite or traverse a symlink, reparse point, or regular file occupying `skill_dir`.
    if let Ok(dir_meta) = fs::symlink_metadata(skill_dir) {
        if is_reparse_point_meta(&dir_meta) || !dir_meta.file_type().is_dir() {
            let msg = format!(
                "{} already exists as a symlink, reparse point, or non-directory; preserved untouched",
                skill_dir.display()
            );
            plan.conflicts.push(ConflictItem {
                component: "skill".to_string(),
                kind: "existing_skill_path".to_string(),
                severity: "warn".to_string(),
                path: Some(skill_dir.to_string_lossy().into_owned()),
                actual_source: Some(skill_dir.to_string_lossy().into_owned()),
                actual_version: None,
                expected_source: Some(src_path.to_string_lossy().into_owned()),
                expected_version: Some(VERSION.to_string()),
                message: msg.clone(),
                next_step: Some(format!(
                    "Manual setup: move {} aside and rerun `patmat install`, or copy {} manually.",
                    skill_dir.display(),
                    src_path.display()
                )),
            });
            plan.items.push(PlanItem {
                id: id.to_string(),
                kind: "copied_file".to_string(),
                component: "skill".to_string(),
                action: "skip".to_string(),
                path: dst_file.to_string_lossy().into_owned(),
                target: Some(src_path.to_string_lossy().into_owned()),
                preserves_symlink: dir_meta.file_type().is_symlink(),
                permissions: None,
                backup_planned: false,
                summary: msg.clone(),
            });
            ops.push(PlannedOp::PrintNote {
                cli_header,
                message: format!(
                    "  skipped    {msg} (manual setup: copy {} into {})",
                    src_path.display(),
                    dst_file.display()
                ),
            });
            return false;
        }
    }

    // Refuse symlinks/reparse points at `dst_file`.
    if let Ok(file_meta) = fs::symlink_metadata(&dst_file) {
        if is_reparse_point_meta(&file_meta) || !file_meta.file_type().is_file() {
            let msg = format!(
                "{} is a symlink, reparse point, or non-regular file; preserved untouched",
                dst_file.display()
            );
            plan.conflicts.push(ConflictItem {
                component: "skill".to_string(),
                kind: "existing_skill_path".to_string(),
                severity: "warn".to_string(),
                path: Some(dst_file.to_string_lossy().into_owned()),
                actual_source: Some(dst_file.to_string_lossy().into_owned()),
                actual_version: None,
                expected_source: Some(src_path.to_string_lossy().into_owned()),
                expected_version: Some(VERSION.to_string()),
                message: msg.clone(),
                next_step: Some(format!(
                    "Manual setup: replace {} with a regular file copied from {}.",
                    dst_file.display(),
                    src_path.display()
                )),
            });
            plan.items.push(PlanItem {
                id: id.to_string(),
                kind: "copied_file".to_string(),
                component: "skill".to_string(),
                action: "skip".to_string(),
                path: dst_file.to_string_lossy().into_owned(),
                target: Some(src_path.to_string_lossy().into_owned()),
                preserves_symlink: file_meta.file_type().is_symlink(),
                permissions: None,
                backup_planned: false,
                summary: msg.clone(),
            });
            ops.push(PlannedOp::PrintNote {
                cli_header,
                message: format!("  skipped    {msg}"),
            });
            return false;
        }
    }

    let snap = match FileSnapshot::capture(&dst_file) {
        Ok(s) => s,
        Err(e) => {
            plan.parse_errors.push(ParseErrorItem {
                path: dst_file.to_string_lossy().into_owned(),
                format: "filesystem".to_string(),
                reason: e.to_string(),
                next_step: format!(
                    "Fix {} before rerunning patmat install.",
                    dst_file.display()
                ),
            });
            return false;
        }
    };

    let candidate_ids: &[&str] = if shared_skill_dir {
        &["skill:codex", "skill:agy"]
    } else {
        &[id]
    };
    let skill_ev = loaded_manifest.classify(candidate_ids, EntryKind::CopiedFile, &dst_file);
    let bytes_differ = !snap.existed || snap.orig_bytes != new_bytes;

    // If `skill_dir` already exists without `SKILL.md` and isn't owned by us, check whether it has
    // unrelated user files: never claim or overwrite existing user files.
    let (can_write, preserve_reason, track_in_manifest) = if !snap.existed {
        let dir_has_existing_user_files = skill_dir.is_dir()
            && fs::read_dir(skill_dir)
                .map(|mut rd| rd.next().is_some())
                .unwrap_or(true);
        if dir_has_existing_user_files {
            (
                false,
                Some(format!(
                    "{} already exists with user files; left unchanged (manual setup: copy {} into {})",
                    skill_dir.display(),
                    src_path.display(),
                    dst_file.display()
                )),
                false,
            )
        } else {
            (true, None, true)
        }
    } else {
        match skill_ev {
            OwnershipEvidence::Managed(e) => match e.content_sha256.as_deref() {
                None => (
                    false,
                    Some(format!(
                        "{} manifest entry lacks content digest; preserved untouched",
                        dst_file.display()
                    )),
                    false,
                ),
                Some(prev) if snap.orig_sha256.as_deref() != Some(prev) => (
                    false,
                    Some(format!(
                        "{} was modified by user since install; preserved untouched",
                        dst_file.display()
                    )),
                    false,
                ),
                Some(_) => (true, None, true),
            },
            OwnershipEvidence::Preexisting => (
                false,
                Some(format!(
                    "{} existed before patmat install; preserved untouched",
                    dst_file.display()
                )),
                true,
            ),
            OwnershipEvidence::Untracked | OwnershipEvidence::LegacyWithoutManifest => (
                false,
                Some(format!(
                    "{} already exists and ownership cannot be confirmed; preserved untouched",
                    dst_file.display()
                )),
                false,
            ),
        }
    };

    let preserve_user_modified = !can_write;
    if preserve_user_modified {
        let msg = preserve_reason.clone().unwrap_or_else(|| {
            format!(
                "{} cannot be safely overwritten; preserved untouched",
                dst_file.display()
            )
        });
        plan.conflicts.push(ConflictItem {
            component: "skill".to_string(),
            kind: "user_modified_skill".to_string(),
            severity: "warn".to_string(),
            path: Some(dst_file.to_string_lossy().into_owned()),
            actual_source: Some(dst_file.to_string_lossy().into_owned()),
            actual_version: None,
            expected_source: Some(src_path.to_string_lossy().into_owned()),
            expected_version: Some(VERSION.to_string()),
            message: msg.clone(),
            next_step: Some(format!(
                "Manual setup: review {} or move it aside and rerun `patmat install`, or copy {} manually.",
                dst_file.display(),
                src_path.display()
            )),
        });
    }

    let will_write = bytes_differ && !preserve_user_modified;
    let action = if preserve_user_modified {
        "skip"
    } else if !bytes_differ {
        "keep"
    } else if snap.existed {
        "update"
    } else {
        "create"
    };

    plan.items.push(PlanItem {
        id: id.to_string(),
        kind: "copied_file".to_string(),
        component: "skill".to_string(),
        action: action.to_string(),
        path: dst_file.to_string_lossy().into_owned(),
        target: Some(src_path.to_string_lossy().into_owned()),
        preserves_symlink: false,
        permissions: Some("0644".to_string()),
        backup_planned: snap.existed && will_write,
        summary: if preserve_user_modified {
            preserve_reason
                .clone()
                .unwrap_or_else(|| "existing user skill preserved".to_string())
        } else if will_write {
            format!("copy managed SKILL.md -> {}", dst_file.display())
        } else {
            "managed SKILL.md already up to date".to_string()
        },
    });

    ops.push(PlannedOp::CopySkillFile {
        id: id.to_string(),
        cli_header,
        skill_dir: skill_dir.to_path_buf(),
        src_path,
        snapshot: snap,
        new_bytes,
        changed: will_write,
        preserve_user_modified,
        preserve_reason,
        track_in_manifest,
        shared_skill_dir,
    });
    will_write
}

/// Plan selective uninstall of a managed copied `SKILL.md` file (and empty `pat-mat` directory).
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_skill_copy_uninstall(
    id: &str,
    cli_header: Option<String>,
    skill_dir: &Path,
    shared_skill_dir: bool,
    loaded_manifest: LoadedManifest<'_>,
    plan: &mut OperationPlan,
    ops: &mut Vec<PlannedOp>,
) -> bool {
    let dst_file = skill_dir.join("SKILL.md");
    if let Ok(meta) = fs::symlink_metadata(&dst_file) {
        if is_reparse_point_meta(&meta) || !meta.file_type().is_file() {
            let reason = format!(
                "{} is a symlink, reparse point, or non-regular file; preserved unchanged",
                dst_file.display()
            );
            plan.items.push(PlanItem {
                id: id.to_string(),
                kind: "copied_file".to_string(),
                component: "skill".to_string(),
                action: "skip".to_string(),
                path: dst_file.to_string_lossy().into_owned(),
                target: None,
                preserves_symlink: meta.file_type().is_symlink(),
                permissions: None,
                backup_planned: false,
                summary: reason.clone(),
            });
            ops.push(PlannedOp::PrintNote {
                cli_header,
                message: format!("  skipped    {reason}"),
            });
            return false;
        }
    }

    let snap = match FileSnapshot::capture(&dst_file) {
        Ok(s) if s.existed => s,
        Ok(_) => return false,
        Err(e) => {
            plan.parse_errors.push(ParseErrorItem {
                path: dst_file.to_string_lossy().into_owned(),
                format: "filesystem".to_string(),
                reason: e.to_string(),
                next_step: format!(
                    "Fix {} before rerunning patmat uninstall.",
                    dst_file.display()
                ),
            });
            return false;
        }
    };

    let candidate_ids: &[&str] = if shared_skill_dir {
        &["skill:codex", "skill:agy"]
    } else {
        &[id]
    };
    let skill_ev = loaded_manifest.classify(candidate_ids, EntryKind::CopiedFile, &dst_file);
    let (owned_and_unmodified, preserve_reason) = match skill_ev {
        OwnershipEvidence::Managed(e) => match e.content_sha256.as_deref() {
            None => (
                false,
                Some("manifest entry lacks content digest; left unchanged".to_string()),
            ),
            Some(exp) if snap.orig_sha256.as_deref() == Some(exp) => (true, None),
            Some(_) => (
                false,
                Some("was modified by user since install; left unchanged".to_string()),
            ),
        },
        OwnershipEvidence::Preexisting => (
            false,
            Some("existed before patmat install; left unchanged".to_string()),
        ),
        OwnershipEvidence::Untracked | OwnershipEvidence::LegacyWithoutManifest => (
            false,
            Some("is not tracked as a managed skill copy; left unchanged".to_string()),
        ),
    };

    plan.items.push(PlanItem {
        id: id.to_string(),
        kind: "copied_file".to_string(),
        component: "skill".to_string(),
        action: if owned_and_unmodified {
            "remove"
        } else {
            "skip"
        }
        .to_string(),
        path: dst_file.to_string_lossy().into_owned(),
        target: None,
        preserves_symlink: false,
        permissions: snap.mode.map(fmt_mode),
        backup_planned: owned_and_unmodified,
        summary: if owned_and_unmodified {
            "remove managed SKILL.md copy".to_string()
        } else {
            preserve_reason
                .clone()
                .unwrap_or_else(|| "modified or untracked SKILL.md; preserved".to_string())
        },
    });

    ops.push(PlannedOp::RemoveSkillFile {
        id: id.to_string(),
        cli_header,
        skill_dir: skill_dir.to_path_buf(),
        snapshot: snap,
        owned_and_unmodified,
        preserve_reason,
    });
    owned_and_unmodified
}

#[cfg_attr(windows, allow(dead_code))]
#[allow(clippy::too_many_arguments)]
fn plan_symlink_install(
    id: &str,
    component: &str,
    cli_header: Option<String>,
    link_path: &Path,
    target: &Path,
    adopt_legacy_ownership: bool,
    plan: &mut OperationPlan,
    ops: &mut Vec<PlannedOp>,
) -> bool {
    let target_str = target.to_string_lossy().into_owned();
    let link_str = link_path.to_string_lossy().into_owned();
    match fs::symlink_metadata(link_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let cur = fs::read_link(link_path).ok();
            if cur.as_deref() == Some(target) {
                plan.items.push(PlanItem {
                    id: id.to_string(),
                    kind: "symlink".to_string(),
                    component: component.to_string(),
                    action: "keep".to_string(),
                    path: link_str,
                    target: Some(target_str),
                    preserves_symlink: true,
                    permissions: None,
                    backup_planned: false,
                    summary: "symlink already points to current checkout".to_string(),
                });
                ops.push(PlannedOp::RecordNoop {
                    id: id.to_string(),
                    entry_kind: EntryKind::Symlink,
                    component: component.to_string(),
                    cli_header,
                    path: link_path.to_path_buf(),
                    target: Some(target.to_path_buf()),
                    managed_section: None,
                    content_sha256: None,
                    section_sha256: None,
                    status_message: format!("  ready      {}", link_path.display()),
                    preserve_existing_ownership: true,
                    adopt_legacy_ownership,
                });
                false
            } else {
                let cur_display = cur
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "<unreadable>".to_string());
                let other_ver = cur.as_deref().and_then(read_version_for_source_path);
                plan.conflicts.push(ConflictItem {
                    component: component.to_string(),
                    kind: "symlink_conflict".to_string(),
                    severity: "warn".to_string(),
                    path: Some(link_str.clone()),
                    actual_source: Some(cur_display.clone()),
                    actual_version: other_ver,
                    expected_source: Some(target_str.clone()),
                    expected_version: Some(VERSION.to_string()),
                    message: format!(
                        "{} already points to {} (expected {}); left unchanged",
                        link_path.display(),
                        cur_display,
                        target.display()
                    ),
                    next_step: Some(format!(
                        "Remove or repoint {} if you want to switch installations.",
                        link_path.display()
                    )),
                });
                plan.items.push(PlanItem {
                    id: id.to_string(),
                    kind: "symlink".to_string(),
                    component: component.to_string(),
                    action: "skip".to_string(),
                    path: link_str,
                    target: Some(cur_display.clone()),
                    preserves_symlink: true,
                    permissions: None,
                    backup_planned: false,
                    summary: format!("already points to {cur_display}; left unchanged"),
                });
                ops.push(PlannedOp::PrintNote {
                    cli_header,
                    message: format!(
                        "  skipped    {} already points to {}; left unchanged",
                        link_path.display(),
                        cur_display
                    ),
                });
                false
            }
        }
        Ok(_) => {
            plan.conflicts.push(ConflictItem {
                component: component.to_string(),
                kind: "non_symlink_conflict".to_string(),
                severity: "warn".to_string(),
                path: Some(link_str.clone()),
                actual_source: Some(link_str.clone()),
                actual_version: read_version_for_source_path(link_path),
                expected_source: Some(target_str),
                expected_version: Some(VERSION.to_string()),
                message: format!(
                    "{} exists and is not a symlink; left unchanged",
                    link_path.display()
                ),
                next_step: Some(format!(
                    "Remove or rename {} if you want patmat install to manage it.",
                    link_path.display()
                )),
            });
            plan.items.push(PlanItem {
                id: id.to_string(),
                kind: "symlink".to_string(),
                component: component.to_string(),
                action: "skip".to_string(),
                path: link_str,
                target: None,
                preserves_symlink: false,
                permissions: None,
                backup_planned: false,
                summary: "exists and is not a symlink; left unchanged".to_string(),
            });
            ops.push(PlannedOp::PrintNote {
                cli_header,
                message: format!(
                    "  skipped    {} exists and is not a symlink; left unchanged",
                    link_path.display()
                ),
            });
            false
        }
        Err(_) => {
            plan.items.push(PlanItem {
                id: id.to_string(),
                kind: "symlink".to_string(),
                component: component.to_string(),
                action: "create".to_string(),
                path: link_str,
                target: Some(target_str.clone()),
                preserves_symlink: false,
                permissions: None,
                backup_planned: false,
                summary: format!("link -> {target_str}"),
            });
            ops.push(PlannedOp::EnsureSymlink {
                id: id.to_string(),
                component: component.to_string(),
                cli_header,
                link_path: link_path.to_path_buf(),
                target: target.to_path_buf(),
            });
            true
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_symlink_uninstall(
    id: &str,
    component: &str,
    cli_header: Option<String>,
    link_path: &Path,
    expected_target: &Path,
    ownership: OwnershipEvidence<'_>,
    plan: &mut OperationPlan,
    ops: &mut Vec<PlannedOp>,
) -> bool {
    let link_str = link_path.to_string_lossy().into_owned();
    match fs::symlink_metadata(link_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let cur = fs::read_link(link_path).ok();
            if cur.as_deref() == Some(expected_target) {
                let preserve_reason = match ownership {
                    OwnershipEvidence::LegacyWithoutManifest => None,
                    OwnershipEvidence::Managed(entry) => {
                        let target_ok = entry
                            .target
                            .as_deref()
                            .is_some_and(|t| logical_paths_match(Path::new(t), expected_target));
                        if target_ok {
                            None
                        } else {
                            Some(
                                "manifest entry lacks matching symlink target; left unchanged"
                                    .to_string(),
                            )
                        }
                    }
                    OwnershipEvidence::Preexisting => {
                        Some("existed before patmat install; left unchanged".to_string())
                    }
                    OwnershipEvidence::Untracked => {
                        Some("is not tracked in install-manifest.json; left unchanged".to_string())
                    }
                };
                if let Some(reason) = preserve_reason {
                    plan.items.push(PlanItem {
                        id: id.to_string(),
                        kind: "symlink".to_string(),
                        component: component.to_string(),
                        action: "skip".to_string(),
                        path: link_str,
                        target: Some(expected_target.to_string_lossy().into_owned()),
                        preserves_symlink: true,
                        permissions: None,
                        backup_planned: false,
                        summary: reason.clone(),
                    });
                    ops.push(PlannedOp::PrintNote {
                        cli_header,
                        message: format!("  skipped    {} {reason}", link_path.display()),
                    });
                    return false;
                }
                plan.items.push(PlanItem {
                    id: id.to_string(),
                    kind: "symlink".to_string(),
                    component: component.to_string(),
                    action: "remove".to_string(),
                    path: link_str,
                    target: Some(expected_target.to_string_lossy().into_owned()),
                    preserves_symlink: false,
                    permissions: None,
                    backup_planned: false,
                    summary: "remove installer-owned symlink".to_string(),
                });
                ops.push(PlannedOp::RemoveSymlink {
                    id: id.to_string(),
                    cli_header,
                    link_path: link_path.to_path_buf(),
                    expected_target: expected_target.to_path_buf(),
                });
                true
            } else {
                let cur_display = cur
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "<unreadable>".to_string());
                plan.items.push(PlanItem {
                    id: id.to_string(),
                    kind: "symlink".to_string(),
                    component: component.to_string(),
                    action: "skip".to_string(),
                    path: link_str,
                    target: Some(cur_display.clone()),
                    preserves_symlink: true,
                    permissions: None,
                    backup_planned: false,
                    summary: format!("points to {cur_display}; left unchanged"),
                });
                ops.push(PlannedOp::PrintNote {
                    cli_header,
                    message: format!(
                        "  skipped    {} points to {}; left unchanged",
                        link_path.display(),
                        cur_display
                    ),
                });
                false
            }
        }
        Ok(_) => {
            plan.items.push(PlanItem {
                id: id.to_string(),
                kind: "symlink".to_string(),
                component: component.to_string(),
                action: "skip".to_string(),
                path: link_str,
                target: None,
                preserves_symlink: false,
                permissions: None,
                backup_planned: false,
                summary: "not a symlink; left unchanged".to_string(),
            });
            ops.push(PlannedOp::PrintNote {
                cli_header,
                message: format!(
                    "  skipped    {} is not a symlink; left unchanged",
                    link_path.display()
                ),
            });
            false
        }
        Err(_) => false,
    }
}

fn detect_global_conflicts(
    env: &InstallEnv,
    git: &GitState,
    existing_manifest: Option<&InstallManifest>,
    plan: &mut OperationPlan,
    _dry_run: bool,
) {
    // 1. Multiple patmat copies on PATH or PATH pointing to another checkout
    let hits = find_all_on_path(&env.path_env, "patmat");
    let mut distinct: Vec<(PathBuf, PathBuf, Option<String>)> = Vec::new();
    let mut seen = HashSet::new();
    for hit in &hits {
        let canon = fs::canonicalize(hit).unwrap_or_else(|_| hit.clone());
        if seen.insert(canon.clone()) {
            let ver = read_version_for_source_path(&canon);
            distinct.push((hit.clone(), canon, ver));
        }
    }
    if distinct.len() > 1 {
        let desc = distinct
            .iter()
            .map(|(h, c, v)| {
                let v_s = v.as_deref().unwrap_or("unknown");
                format!("{} -> {} ({})", h.display(), c.display(), v_s)
            })
            .collect::<Vec<_>>()
            .join("; ");
        plan.conflicts.push(ConflictItem {
            component: "path".to_string(),
            kind: "duplicate_install".to_string(),
            severity: "warn".to_string(),
            path: Some(distinct[0].0.to_string_lossy().into_owned()),
            actual_source: Some(distinct[0].1.to_string_lossy().into_owned()),
            actual_version: distinct[0].2.clone(),
            expected_source: Some(env.shim_path.to_string_lossy().into_owned()),
            expected_version: Some(VERSION.to_string()),
            message: format!("multiple distinct patmat installations found on PATH: {desc}"),
            next_step: Some(
                "Remove older patmat copies from PATH so only one installation is active."
                    .to_string(),
            ),
        });
    } else if let Some((first_hit, first_canon, first_ver)) = distinct.first() {
        let canon_self = fs::canonicalize(&env.shim_path).unwrap_or_else(|_| env.shim_path.clone());
        if *first_canon != canon_self {
            plan.conflicts.push(ConflictItem {
                component: "path".to_string(),
                kind: "source_conflict".to_string(),
                severity: "warn".to_string(),
                path: Some(first_hit.to_string_lossy().into_owned()),
                actual_source: Some(first_canon.to_string_lossy().into_owned()),
                actual_version: first_ver.clone(),
                expected_source: Some(canon_self.to_string_lossy().into_owned()),
                expected_version: Some(VERSION.to_string()),
                message: format!(
                    "PATH resolves patmat to {} ({}), which differs from this checkout ({})",
                    first_canon.display(),
                    first_ver.as_deref().unwrap_or("unknown"),
                    canon_self.display()
                ),
                next_step: Some(
                    "Check PATH precedence or remove the conflicting patmat binary.".to_string(),
                ),
            });
        }
    }

    // 2. Shim vs Rust binary version mismatch
    if let Some(sv) = read_shim_version_from_file(&env.shim_path) {
        if sv != VERSION {
            plan.conflicts.push(ConflictItem {
                component: "patmat".to_string(),
                kind: "version_mismatch".to_string(),
                severity: "warn".to_string(),
                path: Some(env.shim_path.to_string_lossy().into_owned()),
                actual_source: Some(env.shim_path.to_string_lossy().into_owned()),
                actual_version: Some(sv.clone()),
                expected_source: env
                    .binary_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                expected_version: Some(VERSION.to_string()),
                message: format!(
                    "scripts/patmat VERSION={sv} differs from patmat-rs binary version {VERSION}"
                ),
                next_step: Some("Rebuild patmat-rs via `patmat install`.".to_string()),
            });
        }
    }

    // 3. PATMAT_REF vs checkout HEAD mismatch (read-only)
    if let Some(ref pref) = plan.pinned_ref {
        if let Some(resolved) = resolve_git_ref_readonly(&env.repo_root, pref) {
            if git.commit.as_deref() != Some(resolved.as_str()) {
                plan.conflicts.push(ConflictItem {
                    component: "patmat_ref".to_string(),
                    kind: "ref_mismatch".to_string(),
                    severity: "warn".to_string(),
                    path: Some(env.repo_root.to_string_lossy().into_owned()),
                    actual_source: git.commit.clone(),
                    actual_version: git.branch_or_ref.clone(),
                    expected_source: Some(resolved.clone()),
                    expected_version: Some(pref.clone()),
                    message: format!(
                        "PATMAT_REF={pref} resolves to {resolved}, while checkout HEAD is {}",
                        git.commit.as_deref().unwrap_or("unknown")
                    ),
                    next_step: Some(format!(
                        "Run install.sh with PATMAT_REF={pref} or check out {pref} in {}.",
                        env.repo_root.display()
                    )),
                });
            }
        }
    }

    // 4. Existing manifest points to a different checkout
    if let Some(m) = existing_manifest {
        let cur_root = fs::canonicalize(&env.repo_root).unwrap_or_else(|_| env.repo_root.clone());
        let prev_root =
            fs::canonicalize(&m.repo_root).unwrap_or_else(|_| PathBuf::from(&m.repo_root));
        if cur_root != prev_root {
            plan.conflicts.push(ConflictItem {
                component: "manifest".to_string(),
                kind: "checkout_switch".to_string(),
                severity: "warn".to_string(),
                path: Some(InstallManifest::manifest_path(&env.install_state_dir).to_string_lossy().into_owned()),
                actual_source: Some(m.repo_root.clone()),
                actual_version: Some(m.patmat_version.clone()),
                expected_source: Some(env.repo_root.to_string_lossy().into_owned()),
                expected_version: Some(VERSION.to_string()),
                message: format!(
                    "previous install manifest came from {} (v{}), current checkout is {} (v{})",
                    m.repo_root, m.patmat_version, env.repo_root.display(), VERSION
                ),
                next_step: Some(
                    "Existing symlinks pointing to the previous checkout are left unchanged unless you uninstall the old checkout first.".to_string(),
                ),
            });
        }
    }
}

fn check_mcp_command_conflict(
    cmd: &str,
    cxcfg: &Path,
    env: &InstallEnv,
    conflicts: &mut Vec<ConflictItem>,
) {
    let resolved = if Path::new(cmd).is_absolute() {
        PathBuf::from(cmd)
    } else if let Some(found) = find_on_path(&env.path_env, cmd) {
        found
    } else {
        return;
    };
    if let Ok(canon) = fs::canonicalize(&resolved) {
        let canon_self = fs::canonicalize(&env.shim_path).unwrap_or_else(|_| env.shim_path.clone());
        if canon != canon_self {
            conflicts.push(ConflictItem {
                component: "mcp_codex".to_string(),
                kind: "mcp_source_conflict".to_string(),
                severity: "warn".to_string(),
                path: Some(cxcfg.to_string_lossy().into_owned()),
                actual_source: Some(canon.to_string_lossy().into_owned()),
                actual_version: read_version_for_source_path(&canon),
                expected_source: Some(canon_self.to_string_lossy().into_owned()),
                expected_version: Some(VERSION.to_string()),
                message: format!(
                    "[mcp_servers.patmat].command points to {} instead of {}",
                    canon.display(),
                    canon_self.display()
                ),
                next_step: Some(format!(
                    "Update command in {} if you want Codex MCP to use this checkout.",
                    cxcfg.display()
                )),
            });
        }
    }
}

pub fn fmt_mode(mode: u32) -> String {
    format!("{:04o}", mode & 0o777)
}

pub fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        fs::metadata(path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
    }
}

pub fn find_on_path(path_env: &str, name: &str) -> Option<PathBuf> {
    find_all_on_path(path_env, name).into_iter().next()
}

pub fn find_all_on_path(path_env: &str, name: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        #[cfg(windows)]
        {
            for ext in ["", ".exe", ".cmd", ".bat"] {
                let cand = dir.join(format!("{name}{ext}"));
                if is_executable_file(&cand) {
                    out.push(cand);
                    break;
                }
            }
        }
        #[cfg(not(windows))]
        {
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

pub fn resolve_shim_and_repo_root() -> Option<(PathBuf, PathBuf)> {
    if let Ok(shim) = std::env::var("PATMAT_SHIM_PATH") {
        if !shim.is_empty() {
            let p = PathBuf::from(shim);
            let root = p.parent().and_then(Path::parent).map(Path::to_path_buf)?;
            return Some((p, root));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        while let Some(dir) = cur {
            if dir.join("SKILL.md").is_file() {
                if let Some(launcher) = find_launcher_for_platform(dir, cfg!(windows)) {
                    return Some((launcher, dir.to_path_buf()));
                }
            }
            cur = dir.parent();
        }
    }
    None
}

pub fn read_shim_version_from_file(shim: &Path) -> Option<String> {
    let content = fs::read_to_string(shim).ok()?;
    for line in content.lines().take(40) {
        let trimmed = line.trim();
        let rest_opt = trimmed
            .strip_prefix("VERSION=")
            .or_else(|| trimmed.strip_prefix("PATMAT_VERSION="))
            .or_else(|| {
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("set \"version=") {
                    Some(&trimmed["set \"version=".len()..])
                } else if lower.starts_with("set \"patmat_version=") {
                    Some(&trimmed["set \"patmat_version=".len()..])
                } else if lower.starts_with("set version=") {
                    Some(&trimmed["set version=".len()..])
                } else if lower.starts_with("set patmat_version=") {
                    Some(&trimmed["set patmat_version=".len()..])
                } else {
                    None
                }
            });
        if let Some(rest) = rest_opt {
            let v = rest
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Infer a patmat version (plus optional short git commit) from either a shim path
/// (`<repo>/scripts/patmat` or `<repo>/bin/patmat.cmd`) or a repo root directory (`<repo>`).
pub fn read_version_for_source_path(path: &Path) -> Option<String> {
    let (shim, root) = if path.is_dir() {
        let cand = if path.join("scripts/patmat").is_file() {
            path.join("scripts/patmat")
        } else {
            path.join("bin/patmat.cmd")
        };
        (cand, path.to_path_buf())
    } else if matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("patmat" | "patmat.cmd")
    ) {
        let r = path
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| path.parent().unwrap_or(path).to_path_buf());
        (path.to_path_buf(), r)
    } else {
        return None;
    };
    let ver = read_shim_version_from_file(&shim)?;
    let git = read_git_state_readonly(&root);
    match git.commit {
        Some(c) => Some(format!("{ver} ({c})")),
        None => Some(ver),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn make_fake_repo(dir: &Path) -> (PathBuf, PathBuf) {
        let repo = dir.join("repo");
        fs::create_dir_all(repo.join("scripts")).unwrap();
        fs::create_dir_all(repo.join("mods/patmat")).unwrap();
        fs::write(
            repo.join("SKILL.md"),
            "---\nname: pat-mat\ndescription: test\n---\n",
        )
        .unwrap();
        fs::write(
            repo.join("scripts/patmat"),
            "#!/usr/bin/env bash\nVERSION=0.1.0\n",
        )
        .unwrap();
        fs::set_permissions(
            repo.join("scripts/patmat"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(repo.join("mods/patmat/main.js"), "// mod\n").unwrap();
        fs::write(
            repo.join("mods/patmat/mod.json"),
            "{\"title\":\"pat&mat\"}\n",
        )
        .unwrap();
        (repo.join("scripts/patmat"), repo)
    }

    fn make_exec(path: &Path) {
        fs::write(path, "#!/usr/bin/env bash\nexit 0\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn dry_run_plan_performs_zero_writes_and_catches_parse_errors_and_conflicts() {
        let dir = TempDir::new().unwrap();
        let (shim, repo) = make_fake_repo(dir.path());
        let home = dir.path().join("home");
        let bin_dir = dir.path().join("bin");
        let alt_bin = dir.path().join("alt-bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&alt_bin).unwrap();
        make_exec(&bin_dir.join("herdr"));
        make_exec(&bin_dir.join("codex"));
        make_exec(&bin_dir.join("agy"));
        // Create two conflicting patmat entries on PATH
        fs::write(
            bin_dir.join("patmat"),
            "#!/usr/bin/env bash\nVERSION=0.0.9\n",
        )
        .unwrap();
        fs::set_permissions(bin_dir.join("patmat"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&shim, alt_bin.join("patmat")).unwrap();

        // Corrupt settings.json
        fs::create_dir_all(home.join(".gemini/antigravity-cli")).unwrap();
        let bad_json = "{ broken json";
        fs::write(home.join(".gemini/antigravity-cli/settings.json"), bad_json).unwrap();

        let env = InstallEnv {
            home: home.clone(),
            path_env: format!("{}:{}", bin_dir.display(), alt_bin.display()),
            shim_path: shim,
            repo_root: repo,
            binary_path: None,
            binary_override: None,
            herdr_config_path: home.join(".config/herdr/config.toml"),
            herdr_app_home: home.join(".config/herdr-app"),
            install_state_dir: home.join(".local/state/patmat"),
            patmat_config_dir: home.join(".config/patmat"),
            patmat_state_dir: home.join(".local/state/patmat"),
            ignored_install_state_dir_env: None,
            pinned_ref: Some("v0.2.0".to_string()),
            has_herdr: true,
            has_hc: false,
            herdr_app_cli: false,
        };

        let exec_plan = plan_install(&env, true);
        assert!(exec_plan.plan.has_blocking_errors());
        assert_eq!(exec_plan.plan.parse_errors.len(), 1);
        assert!(
            exec_plan.plan.parse_errors[0]
                .path
                .ends_with("settings.json")
        );
        assert!(
            exec_plan
                .plan
                .conflicts
                .iter()
                .any(|c| c.kind == "duplicate_install")
        );
        assert_eq!(exec_plan.plan.pinned_ref.as_deref(), Some("v0.2.0"));
        assert!(!exec_plan.plan.restarts.is_empty());
        assert!(
            exec_plan
                .plan
                .incomplete_checks
                .iter()
                .any(|c| c.check == "herdr_integration_status")
        );

        // Strictly zero writes!
        assert!(!home.join(".local").exists());
        assert!(!home.join(".codex").exists());
        assert!(!home.join(".config").exists());
        assert_eq!(
            fs::read_to_string(home.join(".gemini/antigravity-cli/settings.json")).unwrap(),
            bad_json
        );
    }

    #[test]
    fn spec_sc1_non_test_mode_ignores_install_state_dir_and_refuses_purge_data() {
        use crate::install::apply_execution_plan;

        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let override_dir = dir.path().join("override-canary");
        let default_state = home.join(".local/state/patmat");
        let default_cfg = home.join(".config/patmat");
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("scripts")).unwrap();
        fs::create_dir_all(&default_state).unwrap();
        fs::create_dir_all(&default_cfg).unwrap();
        fs::create_dir_all(&override_dir).unwrap();
        fs::write(default_state.join("keep-default.txt"), "default-canary").unwrap();
        fs::write(default_cfg.join("config.toml"), "# user config\n").unwrap();
        fs::write(override_dir.join("keep-override.txt"), "override-canary").unwrap();

        let override_str = override_dir.to_string_lossy().into_owned();
        let resolved = resolve_install_paths_with(&home, |key| match key {
            "PATMAT_INSTALL_STATE_DIR" => Some(override_str.clone()),
            "PATMAT_STATE_DIR" => Some(
                dir.path()
                    .join("ignored-state")
                    .to_string_lossy()
                    .into_owned(),
            ),
            "PATMAT_CONFIG_DIR" => Some(
                dir.path()
                    .join("ignored-cfg")
                    .to_string_lossy()
                    .into_owned(),
            ),
            _ => None,
        })
        .expect("non-test-mode path resolution must succeed and ignore env overrides");

        assert_eq!(resolved.install_state_dir, default_state);
        assert_eq!(resolved.patmat_state_dir, default_state);
        assert_eq!(resolved.patmat_config_dir, default_cfg);
        assert_eq!(
            resolved.ignored_install_state_dir_env.as_deref(),
            Some(override_str.as_str())
        );

        let env = InstallEnv {
            home: home.clone(),
            path_env: "/usr/bin:/bin".to_string(),
            shim_path: repo.join("scripts/patmat"),
            repo_root: repo,
            binary_path: None,
            binary_override: None,
            herdr_config_path: home.join(".config/herdr/config.toml"),
            herdr_app_home: home.join(".config/herdr-app"),
            install_state_dir: resolved.install_state_dir,
            patmat_config_dir: resolved.patmat_config_dir,
            patmat_state_dir: resolved.patmat_state_dir,
            ignored_install_state_dir_env: resolved.ignored_install_state_dir_env,
            pinned_ref: None,
            has_herdr: false,
            has_hc: false,
            herdr_app_cli: false,
        };

        // Both --purge-data --dry-run and direct apply_execution_plan MUST refuse with zero deletions!
        let dry_plan = plan_uninstall_with_options(&env, true, true);
        assert!(dry_plan.plan.has_blocking_errors());
        assert!(
            dry_plan
                .plan
                .conflicts
                .iter()
                .any(|c| { c.kind == "unsupported_env_override" && c.severity == "error" })
        );

        let apply_plan = plan_uninstall_with_options(&env, false, true);
        let failure = apply_execution_plan(&env, apply_plan, None)
            .expect_err("--purge-data MUST fail closed when PATMAT_INSTALL_STATE_DIR was ignored");
        assert_eq!(
            failure.recovery.failed_step,
            "personal:unsupported_env_override"
        );
        assert!(failure.recovery.applied_steps.is_empty());
        assert!(failure.recovery.saved_manifest_path.is_none());

        // Neither the default dirs nor the override canary dir were touched!
        assert_eq!(
            fs::read_to_string(default_state.join("keep-default.txt")).unwrap(),
            "default-canary"
        );
        assert_eq!(
            fs::read_to_string(default_cfg.join("config.toml")).unwrap(),
            "# user config\n"
        );
        assert_eq!(
            fs::read_to_string(override_dir.join("keep-override.txt")).unwrap(),
            "override-canary"
        );
    }

    #[cfg(not(feature = "test-support"))]
    #[test]
    fn spec_sc1_production_build_ignores_install_state_dir_even_with_test_mode_and_refuses_purge() {
        use crate::install::apply_execution_plan;

        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let override_dir = dir.path().join("prod-override");
        let default_state = home.join(".local/state/patmat");
        let default_cfg = home.join(".config/patmat");
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("scripts")).unwrap();
        fs::create_dir_all(&default_state).unwrap();
        fs::create_dir_all(&default_cfg).unwrap();
        fs::create_dir_all(&override_dir).unwrap();
        fs::write(default_state.join("keep.txt"), "stay-default").unwrap();
        fs::write(override_dir.join("keep.txt"), "stay-override").unwrap();

        let override_str = override_dir.to_string_lossy().into_owned();
        let resolved = resolve_install_paths_with(&home, |key| match key {
            "PATMAT_TEST_MODE" => Some("1".to_string()),
            "PATMAT_INSTALL_STATE_DIR" => Some(override_str.clone()),
            "PATMAT_STATE_DIR" => Some(
                dir.path()
                    .join("custom-state")
                    .to_string_lossy()
                    .into_owned(),
            ),
            "PATMAT_CONFIG_DIR" => {
                Some(dir.path().join("custom-cfg").to_string_lossy().into_owned())
            }
            _ => None,
        })
        .expect("production build must ignore test-only overrides");

        assert_eq!(resolved.install_state_dir, default_state);
        assert_eq!(resolved.patmat_state_dir, default_state);
        assert_eq!(resolved.patmat_config_dir, default_cfg);
        assert_eq!(
            resolved.ignored_install_state_dir_env.as_deref(),
            Some(override_str.as_str())
        );

        let env = InstallEnv {
            home: home.clone(),
            path_env: "/usr/bin:/bin".to_string(),
            shim_path: repo.join("scripts/patmat"),
            repo_root: repo,
            binary_path: None,
            binary_override: None,
            herdr_config_path: home.join(".config/herdr/config.toml"),
            herdr_app_home: home.join(".config/herdr-app"),
            install_state_dir: resolved.install_state_dir,
            patmat_config_dir: resolved.patmat_config_dir,
            patmat_state_dir: resolved.patmat_state_dir,
            ignored_install_state_dir_env: resolved.ignored_install_state_dir_env,
            pinned_ref: None,
            has_herdr: false,
            has_hc: false,
            herdr_app_cli: false,
        };

        let purge_plan = plan_uninstall_with_options(&env, false, true);
        assert!(purge_plan.plan.has_blocking_errors());
        assert!(
            purge_plan
                .plan
                .conflicts
                .iter()
                .any(|c| { c.kind == "unsupported_env_override" && c.severity == "error" })
        );
        let err = apply_execution_plan(&env, purge_plan, None).expect_err(
            "production build MUST refuse --purge-data when PATMAT_INSTALL_STATE_DIR is set",
        );
        assert_eq!(
            err.recovery.failed_step,
            "personal:unsupported_env_override"
        );
        assert_eq!(
            fs::read_to_string(default_state.join("keep.txt")).unwrap(),
            "stay-default"
        );
        assert_eq!(
            fs::read_to_string(override_dir.join("keep.txt")).unwrap(),
            "stay-override"
        );
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn spec_sc1_test_support_isolates_install_state_dir_and_rejects_unsafe_paths() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("sandbox-home");
        let custom_install = dir.path().join("custom-install-state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&custom_install).unwrap();

        // 1. Valid isolated PATMAT_INSTALL_STATE_DIR does NOT overwrite patmat_state_dir!
        let custom_str = custom_install.to_string_lossy().into_owned();
        let resolved = resolve_install_paths_with(&home, |key| match key {
            "PATMAT_TEST_MODE" => Some("1".to_string()),
            "PATMAT_INSTALL_STATE_DIR" => Some(custom_str.clone()),
            _ => None,
        })
        .expect("isolated PATMAT_INSTALL_STATE_DIR should be accepted under test-support + PATMAT_TEST_MODE=1");

        assert_eq!(resolved.install_state_dir, custom_install);
        assert_eq!(
            resolved.patmat_state_dir,
            home.join(".local/state/patmat"),
            "patmat_state_dir must resolve independently of PATMAT_INSTALL_STATE_DIR"
        );
        assert_eq!(resolved.patmat_config_dir, home.join(".config/patmat"));
        assert!(resolved.ignored_install_state_dir_env.is_none());

        // 2. Relative, parent-traversal, and root paths MUST be rejected.
        for bad in ["relative/state", "/tmp/../etc", "/"] {
            let err = resolve_install_paths_with(&home, |key| match key {
                "PATMAT_TEST_MODE" => Some("1".to_string()),
                "PATMAT_INSTALL_STATE_DIR" => Some(bad.to_string()),
                _ => None,
            })
            .expect_err(&format!(
                "must reject unsafe PATMAT_INSTALL_STATE_DIR={bad}"
            ));
            assert_eq!(err.code, ErrorCode::InvalidArgument);
        }

        // 3. Real user home & real ~/.local/state/patmat & real ~/.config/patmat MUST be rejected.
        if let Some(real_home) = real_user_home_from_passwd(unsafe { libc::getuid() }) {
            for bad in [
                real_home.clone(),
                real_home.join(".local"),
                real_home.join(".local/state/patmat"),
                real_home.join(".config/patmat"),
            ] {
                let bad_str = bad.to_string_lossy().into_owned();
                let err = resolve_install_paths_with(&home, |key| match key {
                    "PATMAT_TEST_MODE" => Some("1".to_string()),
                    "PATMAT_INSTALL_STATE_DIR" => Some(bad_str.clone()),
                    _ => None,
                })
                .expect_err(&format!("must reject real user path {bad_str}"));
                assert_eq!(err.code, ErrorCode::InvalidArgument);
            }
        }
    }

    #[test]
    fn credential_scan_marks_errors_incomplete_retains_candidates_and_never_reads_contents() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("does-not-exist");

        // 1. ONLY directory NotFound counts as a clean empty directory.
        let missing_res = scan_credential_candidates_metadata_only(&missing);
        assert!(missing_res.complete);
        assert!(missing_res.candidates.is_empty());
        assert!(missing_res.warning.is_none());

        // 2. Valid metadata-only scan discovers .token/.cred/.key (even chmod 000 files, proving
        //    contents are never read) and ignores dotfiles, .tmp, .prev, subdirs, and symlinks.
        let cred_dir = dir.path().join("credentials");
        fs::create_dir_all(&cred_dir).unwrap();
        fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let empty_res = scan_credential_candidates_metadata_only(&cred_dir);
        assert!(empty_res.complete);
        assert!(empty_res.candidates.is_empty());

        let alpha = cred_dir.join("alpha.token");
        let beta = cred_dir.join("beta.cred");
        let gamma = cred_dir.join("gamma.key");
        fs::write(&alpha, b"never-read-secret").unwrap();
        fs::set_permissions(&alpha, fs::Permissions::from_mode(0o000)).unwrap();
        fs::write(&beta, b"never-read-secret").unwrap();
        fs::write(&gamma, b"never-read-secret").unwrap();
        fs::write(cred_dir.join(".hidden.token"), b"ignored").unwrap();
        fs::write(cred_dir.join("alpha.token.tmp"), b"ignored").unwrap();
        fs::write(cred_dir.join("alpha.token.prev"), b"ignored").unwrap();
        fs::write(cred_dir.join("notes.txt"), b"ignored").unwrap();
        fs::create_dir_all(cred_dir.join("subdir.token")).unwrap();
        let ext = dir.path().join("ext.token");
        fs::write(&ext, b"ignored").unwrap();
        symlink(&ext, cred_dir.join("sym.token")).unwrap();

        let clean_res = scan_credential_candidates_metadata_only(&cred_dir);
        assert!(clean_res.complete);
        assert!(clean_res.warning.is_none());
        assert_eq!(clean_res.candidates, vec!["alpha", "beta", "gamma"]);

        // 3. Mid-iteration read_dir error AND entry symlink_metadata error MUST retain all
        //    already-discovered candidates while marking complete = false.
        let iter_err_res = collect_credential_candidates_from_entries(
            &cred_dir,
            vec![
                Ok((alpha.clone(), std::ffi::OsString::from("alpha.token"))),
                Err(std::io::Error::other("simulated read_dir failure")),
                Ok((beta.clone(), std::ffi::OsString::from("beta.cred"))),
            ],
            |p| fs::symlink_metadata(p),
        );
        assert!(!iter_err_res.complete);
        assert!(iter_err_res.warning.is_some());
        assert_eq!(iter_err_res.candidates, vec!["alpha", "beta"]);

        let missing_entry = cred_dir.join("vanished.token");
        let stat_err_res = collect_credential_candidates_from_entries(
            &cred_dir,
            vec![
                Ok((alpha.clone(), std::ffi::OsString::from("alpha.token"))),
                Ok((
                    missing_entry.clone(),
                    std::ffi::OsString::from("vanished.token"),
                )),
                Ok((gamma.clone(), std::ffi::OsString::from("gamma.key"))),
            ],
            |p| {
                if p == missing_entry {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated stat failure",
                    ))
                } else {
                    fs::symlink_metadata(p)
                }
            },
        );
        assert!(!stat_err_res.complete);
        assert!(stat_err_res.warning.is_some());
        assert_eq!(stat_err_res.candidates, vec!["alpha", "gamma"]);

        // 4. Non-directory, symlinked, and unreadable cred_dir MUST mark complete = false.
        let file_cred = dir.path().join("cred-as-file");
        fs::write(&file_cred, b"not-a-dir").unwrap();
        let file_res = scan_credential_candidates_metadata_only(&file_cred);
        assert!(!file_res.complete);
        assert!(file_res.warning.is_some());

        let sym_cred = dir.path().join("cred-symlink");
        symlink(&cred_dir, &sym_cred).unwrap();
        let sym_res = scan_credential_candidates_metadata_only(&sym_cred);
        assert!(!sym_res.complete);
        assert!(sym_res.warning.is_some());

        fs::set_permissions(&alpha, fs::Permissions::from_mode(0o600)).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o000)).unwrap();
            let denied_res = scan_credential_candidates_metadata_only(&cred_dir);
            fs::set_permissions(&cred_dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(!denied_res.complete);
            assert!(denied_res.warning.is_some());
        }
    }

    #[test]
    fn build_purged_left_in_place_reflects_completeness_and_state_symlink_truthfully() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let repo = dir.path().join("repo");
        let state_dir = home.join(".local/state/patmat");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let make_env = |st: PathBuf| InstallEnv {
            home: home.clone(),
            path_env: "/usr/bin:/bin".to_string(),
            shim_path: repo.join("scripts/patmat"),
            repo_root: repo.clone(),
            binary_path: None,
            binary_override: None,
            herdr_config_path: home.join(".config/herdr/config.toml"),
            herdr_app_home: home.join(".config/herdr-app"),
            install_state_dir: st.clone(),
            patmat_config_dir: home.join(".config/patmat"),
            patmat_state_dir: st,
            ignored_install_state_dir_env: None,
            pinned_ref: None,
            has_herdr: false,
            has_hc: false,
            herdr_app_cli: false,
        };

        let env = make_env(state_dir.clone());

        // 1. Clean empty environment: NO desktop_app_configs false alarm.
        let clean = build_purged_left_in_place(&env, &[], SnapshotCompleteness::Complete);
        assert_eq!(clean.len(), 1);
        assert_eq!(clean[0].category, "repository");

        // 2. Verified active pairings: keep success-state JSON shape (completeness=None, count=Some).
        let active = build_purged_left_in_place(
            &env,
            &["claude-desktop".to_string()],
            SnapshotCompleteness::Complete,
        );
        let d_active = active
            .iter()
            .find(|e| e.category == "desktop_app_configs")
            .unwrap();
        assert!(d_active.present);
        assert_eq!(d_active.completeness, None);
        assert_eq!(d_active.count, Some(1));
        assert!(d_active.summary.contains("will be purged"));

        // 3. MainDatabaseOnly vs Unavailable emitted accurately with count=None.
        let wal = build_purged_left_in_place(
            &env,
            &["wal-app".to_string()],
            SnapshotCompleteness::MainDatabaseOnly,
        );
        let d_wal = wal
            .iter()
            .find(|e| e.category == "desktop_app_configs")
            .unwrap();
        assert_eq!(
            d_wal.completeness,
            Some(SnapshotCompleteness::MainDatabaseOnly)
        );
        assert_eq!(d_wal.count, None);

        let unavail = build_purged_left_in_place(&env, &[], SnapshotCompleteness::Unavailable);
        let d_unavail = unavail
            .iter()
            .find(|e| e.category == "desktop_app_configs")
            .unwrap();
        assert!(!d_unavail.present);
        assert_eq!(
            d_unavail.completeness,
            Some(SnapshotCompleteness::Unavailable)
        );
        assert_eq!(d_unavail.count, None);

        // 4. Symlinked patmat_state_dir: MUST NOT claim credentials are purged/deleted.
        let ext_target = dir.path().join("external-state-target");
        fs::create_dir_all(&ext_target).unwrap();
        let sym_state = home.join(".local/state/patmat-symlink");
        symlink(&ext_target, &sym_state).unwrap();
        let sym_env = make_env(sym_state);
        for (pairings, comp) in [
            (
                vec!["claude-desktop".to_string()],
                SnapshotCompleteness::Complete,
            ),
            (
                vec!["wal-app".to_string()],
                SnapshotCompleteness::MainDatabaseOnly,
            ),
            (vec![], SnapshotCompleteness::Unavailable),
        ] {
            let entries = build_purged_left_in_place(&sym_env, &pairings, comp);
            let d = entries
                .iter()
                .find(|e| e.category == "desktop_app_configs")
                .expect("expected desktop_app_configs entry");
            assert!(
                !d.summary.contains("will be purged") && !d.summary.contains("will be deleted"),
                "symlink state_dir summary must not claim credentials are deleted/purged: {}",
                d.summary
            );
            assert!(
                d.summary.contains("symlink")
                    && d.summary.contains("unlinked")
                    && d.summary.contains("preserved"),
                "symlink state_dir summary must clarify unlink & target preservation: {}",
                d.summary
            );
        }

        // 5. Regular patmat_state_dir with nested `credentials` symlink: MUST distinguish
        //    purging local state from unlinking the credentials symlink (external target outside
        //    state dir preserved), and NEVER claim pairing credentials will be purged/deleted.
        let ext_creds = dir.path().join("external-creds-target");
        fs::create_dir_all(&ext_creds).unwrap();
        let nested_state = home.join(".local/state/patmat-nested-cred-sym");
        fs::create_dir_all(&nested_state).unwrap();
        symlink(&ext_creds, nested_state.join("credentials")).unwrap();
        let nested_env = make_env(nested_state);
        for (pairings, comp) in [
            (
                vec!["claude-desktop".to_string()],
                SnapshotCompleteness::Complete,
            ),
            (
                vec!["wal-app".to_string()],
                SnapshotCompleteness::MainDatabaseOnly,
            ),
            (vec![], SnapshotCompleteness::Unavailable),
        ] {
            let entries = build_purged_left_in_place(&nested_env, &pairings, comp);
            let d = entries
                .iter()
                .find(|e| e.category == "desktop_app_configs")
                .expect("expected desktop_app_configs entry");
            assert!(
                !d.summary.contains("pairing credentials will be purged")
                    && !d.summary.contains("will be deleted"),
                "nested credentials symlink summary must not claim pairing credentials are purged/deleted: {}",
                d.summary
            );
            assert!(
                d.summary.contains("local state directory will be purged")
                    && d.summary.contains("credentials symlink is unlinked only")
                    && d.summary
                        .contains("outside the state directory is preserved"),
                "nested credentials symlink summary must distinguish local state purge vs external credentials preservation: {}",
                d.summary
            );
            let next = d.next_step.as_deref().unwrap_or_default();
            assert!(
                next.contains("external credentials target directory")
                    && next.contains("outside the state directory")
                    && next.contains("patmat-manage"),
                "nested credentials symlink next_step must mention external credentials target & patmat-manage: {next}"
            );
        }
    }

    #[test]
    fn windows_home_binary_launcher_and_host_missing_policy_helpers_behave_consistently() {
        // 1. Windows prefers USERPROFILE over inherited Git Bash HOME; Unix uses HOME.
        let win_home = resolve_home_dir_from_env(true, |k| match k {
            "HOME" => Some("/c/Users/runneradmin".to_string()),
            "USERPROFILE" => Some(r"C:\Temp\iso-user".to_string()),
            _ => None,
        });
        assert_eq!(win_home, Some(PathBuf::from(r"C:\Temp\iso-user")));

        let win_fallback = resolve_home_dir_from_env(true, |k| match k {
            "HOME" => Some(r"C:\Fallback".to_string()),
            _ => None,
        });
        assert_eq!(win_fallback, Some(PathBuf::from(r"C:\Fallback")));

        let unix_home = resolve_home_dir_from_env(false, |k| match k {
            "HOME" => Some("/home/alice".to_string()),
            "USERPROFILE" => Some("/wrong".to_string()),
            _ => None,
        });
        assert_eq!(unix_home, Some(PathBuf::from("/home/alice")));

        // 2. Host missing severity: Windows warns on real install & dry-run; Unix errors on real install.
        assert_eq!(host_missing_severity(false, true), "warn");
        assert_eq!(host_missing_severity(true, true), "warn");
        assert_eq!(host_missing_severity(true, false), "warn");
        assert_eq!(host_missing_severity(false, false), "error");

        // 3. Unified binary & launcher candidate lookup for Windows bundle vs Unix checkout.
        let dir = TempDir::new().unwrap();
        let win_repo = dir.path().join("win-bundle");
        fs::create_dir_all(win_repo.join("bin")).unwrap();
        fs::write(win_repo.join("SKILL.md"), "# skill\n").unwrap();
        let win_exe = win_repo.join("bin/patmat-rs.exe");
        let win_cmd = win_repo.join("bin/patmat.cmd");
        fs::write(&win_exe, b"MZ").unwrap();
        fs::set_permissions(&win_exe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&win_cmd, "@echo off\r\nset \"VERSION=0.1.0\"\r\n").unwrap();

        assert_eq!(
            find_repo_binary_for_platform(&win_repo, true),
            Some(win_exe.clone())
        );
        assert_eq!(
            find_launcher_for_platform(&win_repo, true),
            Some(win_cmd.clone())
        );
        assert_eq!(
            read_shim_version_from_file(&win_cmd).as_deref(),
            Some("0.1.0")
        );

        let unix_repo = dir.path().join("unix-repo");
        fs::create_dir_all(unix_repo.join("bin")).unwrap();
        fs::create_dir_all(unix_repo.join("scripts")).unwrap();
        let unix_bin = unix_repo.join("bin/patmat-rs");
        let unix_shim = unix_repo.join("scripts/patmat");
        fs::write(&unix_bin, b"ELF").unwrap();
        fs::set_permissions(&unix_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&unix_shim, "#!/usr/bin/env bash\nVERSION=0.1.0\n").unwrap();
        assert_eq!(
            find_repo_binary_for_platform(&unix_repo, false),
            Some(unix_bin)
        );
        assert_eq!(
            find_launcher_for_platform(&unix_repo, false),
            Some(unix_shim)
        );
    }

    #[test]
    fn inspect_queue_inventory_captures_independent_notification_cutoff_and_fails_closed_on_incomplete()
     {
        use patmat_core::identity::{HostKind, Incarnation};
        use patmat_store::{
            EnqueueNotificationJobParams, NotificationJobCasKey, NotificationJobEnqueueOutcome,
            NotificationJobState, NotificationKind, NotificationTaskKind, Store,
        };

        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let repo = dir.path().join("repo");
        let state_dir = home.join(".local/state/patmat");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let env = InstallEnv {
            home: home.clone(),
            path_env: "/usr/bin:/bin".to_string(),
            shim_path: repo.join("scripts/patmat"),
            repo_root: repo.clone(),
            binary_path: None,
            binary_override: None,
            herdr_config_path: home.join(".config/herdr/config.toml"),
            herdr_app_home: home.join(".config/herdr-app"),
            install_state_dir: state_dir.clone(),
            patmat_config_dir: home.join(".config/patmat"),
            patmat_state_dir: state_dir.clone(),
            ignored_install_state_dir_env: None,
            pinned_ref: None,
            has_herdr: false,
            has_hc: false,
            herdr_app_cli: false,
        };

        // 1. Absent DB -> QueueInventory::Absent.
        assert!(matches!(
            inspect_queue_inventory(&env),
            QueueInventory::Absent { .. }
        ));

        // 2. Clean empty v6 DB -> Complete { cutoff: 0, max_notification_seq: Some(0), pending: 0 }.
        let now = 1_700_000_000_000i64;
        {
            let store = Store::open(&state_dir, now).unwrap();
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        match inspect_queue_inventory(&env) {
            QueueInventory::Complete {
                cutoff,
                max_notification_seq,
                pending_notification_count,
                ..
            } => {
                assert_eq!(cutoff, 0);
                assert_eq!(max_notification_seq, Some(0));
                assert_eq!(pending_notification_count, 0);
            }
            other => panic!("expected Complete for empty DB, got {other:?}"),
        }

        // 3. Empty delivery_queue + 2 notification_jobs (1 pending, 1 skipped) -> Complete with
        //    independent `cutoff == 0`, `max_notification_seq == Some(2)`, `pending == 1`.
        {
            let mut store = Store::open(&state_dir, now).unwrap();
            let sess = store
                .upsert_workspace_session(
                    HostKind::Herdr,
                    "plan-ws",
                    "/tmp/plan.sock",
                    "g-plan",
                    now,
                    || [0x31; 16],
                )
                .unwrap();
            let inst = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "claude",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "sess-plan-notif".into(),
                        source: "herdr".into(),
                    },
                    Some("worker"),
                    now,
                    || [0x32; 16],
                )
                .unwrap();
            let first = match store
                .enqueue_notification_job(&EnqueueNotificationJobParams {
                    task_id: "ask_plan_1",
                    task_kind: NotificationTaskKind::Ask,
                    notification_kind: NotificationKind::Success,
                    revision_seq: 1,
                    target_instance_id: &inst.instance_id,
                    close_reason: None,
                    payload_json: None,
                    now_ms: now + 1,
                })
                .unwrap()
            {
                NotificationJobEnqueueOutcome::Enqueued(r)
                | NotificationJobEnqueueOutcome::AlreadyExists(r) => r,
            };
            let second = match store
                .enqueue_notification_job(&EnqueueNotificationJobParams {
                    task_id: "ask_plan_2",
                    task_kind: NotificationTaskKind::Ask,
                    notification_kind: NotificationKind::Correction,
                    revision_seq: 2,
                    target_instance_id: &inst.instance_id,
                    close_reason: None,
                    payload_json: None,
                    now_ms: now + 2,
                })
                .unwrap()
            {
                NotificationJobEnqueueOutcome::Enqueued(r)
                | NotificationJobEnqueueOutcome::AlreadyExists(r) => r,
            };
            assert!(
                store
                    .skip_pending_notification_job(
                        &NotificationJobCasKey::new(
                            first.task_id,
                            NotificationKind::Success,
                            first.revision_seq
                        ),
                        "superseded_by_correction",
                        now + 3,
                    )
                    .unwrap()
            );
            assert_eq!(
                store
                    .get_notification_job_by_seq(second.seq)
                    .unwrap()
                    .unwrap()
                    .state,
                NotificationJobState::Pending
            );
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        match inspect_queue_inventory(&env) {
            QueueInventory::Complete {
                cutoff,
                max_notification_seq,
                pending_notification_count,
                ..
            } => {
                assert_eq!(cutoff, 0);
                assert_eq!(max_notification_seq, Some(2));
                assert_eq!(pending_notification_count, 1);
            }
            other => panic!("expected Complete for populated notification_jobs, got {other:?}"),
        }

        // 4. Truncated WAL sidecar -> QueueInventory::Incomplete (NEVER returns stale Complete!).
        let wal_path = state_dir.join("state.sqlite3-wal");
        fs::write(&wal_path, b"short-wal").unwrap();
        assert!(
            matches!(
                inspect_queue_inventory(&env),
                QueueInventory::Incomplete { .. }
            ),
            "truncated WAL MUST produce QueueInventory::Incomplete so both cutoffs fail closed"
        );
    }

    #[test]
    fn fix25_unix_symlink_state_dir_purge_plan_preserves_unlink_contract() {
        use crate::install::apply_execution_plan;

        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let (repo, shim) = make_fake_repo(dir.path());
        let ext_target = dir.path().join("dotfiles-state");
        fs::create_dir_all(&ext_target).unwrap();
        let sentinel = ext_target.join("KEEP_ME.txt");
        fs::write(&sentinel, "unix-dotfiles-intact").unwrap();

        let state_link = home.join(".local/state/patmat");
        fs::create_dir_all(state_link.parent().unwrap()).unwrap();
        symlink(&ext_target, &state_link).unwrap();

        let env = InstallEnv {
            home: home.clone(),
            path_env: "/usr/bin:/bin".to_string(),
            shim_path: shim,
            repo_root: repo,
            binary_path: None,
            binary_override: None,
            herdr_config_path: home.join(".config/herdr/config.toml"),
            herdr_app_home: home.join(".config/herdr-app"),
            install_state_dir: state_link.clone(),
            patmat_config_dir: home.join(".config/patmat"),
            patmat_state_dir: state_link.clone(),
            ignored_install_state_dir_env: None,
            pinned_ref: None,
            has_herdr: false,
            has_hc: false,
            herdr_app_cli: false,
        };

        let dry = plan_uninstall_with_options(&env, true, true);
        assert!(
            !dry.plan.has_blocking_errors(),
            "Unix symlinked state_dir must remain allowed for --purge-data --dry-run: {:?}",
            dry.plan.conflicts
        );
        let state_item = dry
            .plan
            .items
            .iter()
            .find(|i| i.id == "personal:state")
            .expect("expected personal:state plan item");
        assert!(state_item.preserves_symlink);
        assert!(
            state_item
                .summary
                .contains("unlink symlinked patmat state directory (symlink target preserved)")
        );

        let real_plan = plan_uninstall_with_options(&env, false, true);
        assert!(!real_plan.plan.has_blocking_errors());
        let applied = apply_execution_plan(&env, real_plan, None)
            .expect("Unix symlinked state_dir purge should unlink only symlink");
        assert!(
            applied
                .applied_steps
                .iter()
                .any(|s| s.step == "personal:state" && s.action == "unlink_personal_symlink")
        );
        assert!(
            fs::symlink_metadata(&state_link).is_err(),
            "symlink itself should be removed"
        );
        assert_eq!(
            fs::read_to_string(&sentinel).unwrap(),
            "unix-dotfiles-intact",
            "external dotfiles target must remain untouched"
        );
    }
}

#[cfg(test)]
mod fix25_windows_purge_tests {
    use super::*;
    use tempfile::TempDir;

    struct PanicOnCallWorkProvider;

    impl UninstallWorkImpactProvider for PanicOnCallWorkProvider {
        fn inspect_active_work(&self, _env: &InstallEnv) -> UninstallWorkSummary {
            panic!(
                "UninstallWorkImpactProvider::inspect_active_work must NOT be called when state_dir is unsafe"
            );
        }

        fn inspect_active_work_with_completeness(
            &self,
            _env: &InstallEnv,
        ) -> (UninstallWorkSummary, Option<String>) {
            panic!(
                "UninstallWorkImpactProvider::inspect_active_work_with_completeness must NOT be called when state_dir is unsafe"
            );
        }
    }

    fn make_isolated_plan_env(dir: &Path, state_dir: PathBuf) -> InstallEnv {
        let home = dir.join("home");
        let repo = dir.join("repo");
        fs::create_dir_all(repo.join("scripts")).unwrap();
        InstallEnv {
            home: home.clone(),
            path_env: String::new(),
            shim_path: repo.join("scripts/patmat"),
            repo_root: repo,
            binary_path: None,
            binary_override: None,
            herdr_config_path: home.join(".config/herdr/config.toml"),
            herdr_app_home: home.join(".config/herdr-app"),
            install_state_dir: state_dir.clone(),
            patmat_config_dir: home.join(".config/patmat"),
            patmat_state_dir: state_dir,
            ignored_install_state_dir_env: None,
            pinned_ref: None,
            has_herdr: false,
            has_hc: false,
            herdr_app_cli: false,
        }
    }

    #[test]
    fn fix25_purge_plan_short_circuits_unsafe_state_dir_before_manifest_and_work_provider() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("external-state");
        fs::create_dir_all(&state_dir).unwrap();
        // Place deliberately corrupted files in state_dir to prove NONE of them are read.
        fs::write(
            InstallManifest::manifest_path(&state_dir),
            "{not-valid-manifest-json",
        )
        .unwrap();
        fs::write(
            QueueResumeGateStore::path_in(&state_dir),
            "{not-valid-gate-json",
        )
        .unwrap();
        fs::write(state_dir.join("state.sqlite3"), b"corrupt-sqlite-bytes").unwrap();

        let env = make_isolated_plan_env(dir.path(), state_dir.clone());
        let opts = UninstallPlanOptions {
            purge_data: true,
            continue_with_active_work: false,
            enforce_active_work_pause: true,
        };

        for dry_run in [true, false] {
            let exec_plan = plan_uninstall_with_provider_and_purge_state_dir_check(
                &env,
                dry_run,
                &opts,
                &PanicOnCallWorkProvider,
                |p| {
                    assert_eq!(p, state_dir.as_path());
                    Err((
                        "personal:daemon_lock",
                        Some(p.to_path_buf()),
                        "patmat state directory or ancestor is a symlink, junction, or reparse point; refusing `patmat uninstall --purge-data` fail-closed"
                            .to_string(),
                    ))
                },
            );

            assert_eq!(exec_plan.plan.mode, "uninstall");
            assert_eq!(exec_plan.plan.dry_run, dry_run);
            assert!(exec_plan.plan.purge_data);
            assert!(exec_plan.plan.has_blocking_errors());
            assert_eq!(exec_plan.plan.exit_code(), 1);
            assert!(exec_plan.plan.items.is_empty());
            assert!(exec_plan.ops.is_empty());
            assert!(exec_plan.existing_manifest.is_none());
            assert!(exec_plan.plan.queue_resume_gate.is_none());
            assert!(exec_plan.plan.uninstall_impact.is_none());
            assert!(exec_plan.plan.left_in_place.is_empty());
            assert!(
                exec_plan.plan.parse_errors.is_empty(),
                "corrupt install-manifest.json must NEVER be read when state_dir is unsafe: {:?}",
                exec_plan.plan.parse_errors
            );
            assert!(
                exec_plan.plan.incomplete_checks.is_empty(),
                "corrupt queue-resume-gate.json / DB must NEVER be read when state_dir is unsafe: {:?}",
                exec_plan.plan.incomplete_checks
            );

            assert_eq!(exec_plan.plan.conflicts.len(), 1);
            let conflict = &exec_plan.plan.conflicts[0];
            assert_eq!(conflict.severity, "error");
            assert_eq!(conflict.component, "personal:daemon_lock");
            assert_eq!(conflict.kind, "unsafe_state_directory");
            assert_eq!(
                conflict.path.as_deref(),
                Some(state_dir.to_string_lossy().as_ref())
            );
            assert!(conflict.next_step.is_some());

            let envelope = exec_plan.plan.to_json_envelope();
            assert_eq!(envelope["ok"], false);
            assert_eq!(envelope["error"]["code"], "install_failed");
            assert_eq!(envelope["data"]["mode"], "uninstall");
            assert_eq!(envelope["data"]["purge_data"], true);
            assert_eq!(envelope["data"]["items"], json!([]));
            assert_eq!(envelope["data"]["parse_errors"], json!([]));
            assert_eq!(
                envelope["data"]["conflicts"][0]["component"],
                "personal:daemon_lock"
            );
            assert_eq!(
                envelope["data"]["conflicts"][0]["kind"],
                "unsafe_state_directory"
            );
            assert!(envelope["data"].get("uninstall_impact").is_none());
            assert!(envelope["data"].get("queue_resume_gate").is_none());
            assert!(envelope["data"].get("left_in_place").is_none());

            let preview = exec_plan.plan.render_preview_text();
            assert!(preview.contains("personal:daemon_lock/unsafe_state_directory"));
            assert!(!preview.contains("Left in place:"));
            assert!(!preview.contains("unlink"));
        }

        // Non-purge uninstall (`purge_data = false`) MUST NOT invoke the Windows purge state_dir check.
        let non_purge_opts = UninstallPlanOptions {
            purge_data: false,
            continue_with_active_work: true,
            enforce_active_work_pause: false,
        };
        let non_purge = plan_uninstall_with_provider_and_purge_state_dir_check(
            &env,
            true,
            &non_purge_opts,
            &DefaultUninstallWorkImpactProvider,
            |_| panic!("Windows purge state_dir check must NOT run when purge_data=false"),
        );
        assert!(
            !non_purge
                .plan
                .conflicts
                .iter()
                .any(|c| c.kind == "unsafe_state_directory")
        );
    }

    #[test]
    fn fix25_windows_unsafe_state_dir_guidance_never_promises_symlink_unlink() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(state_dir.join("credentials")).unwrap();
        fs::write(
            state_dir.join("credentials").join("claude-desktop.token"),
            "stub",
        )
        .unwrap();
        let env = make_isolated_plan_env(dir.path(), state_dir.clone());

        // 1. Non-purge guidance with pairing candidates under WindowsRefuseUnsafe.
        let inv_candidates = inspect_personal_data_for_uninstall_with_policy(
            &env,
            StateDirPurgePolicy::WindowsRefuseUnsafe,
        );
        let p_cand = inv_candidates
            .entries
            .iter()
            .find(|e| e.category == "active_management_pairings")
            .unwrap();
        let next_cand = p_cand.next_step.as_deref().unwrap_or_default();
        assert!(
            !next_cand.contains("only unlinks")
                && !next_cand.contains("unlinks the state directory symlink"),
            "Windows unsafe state_dir guidance must NOT promise symlink-only unlink: {next_cand}"
        );
        assert!(
            next_cand.contains("refuses") && next_cand.contains("fail-closed"),
            "Windows unsafe state_dir guidance should explain fail-closed refusal: {next_cand}"
        );

        // 2. Non-purge guidance when DB is unavailable and no pairing candidates found.
        let state_db_err = dir.path().join("state-db-err");
        fs::create_dir_all(&state_db_err).unwrap();
        fs::write(state_db_err.join("state.sqlite3"), b"not-a-sqlite-db").unwrap();
        let env_db_err = make_isolated_plan_env(dir.path(), state_db_err);
        let inv_unavail = inspect_personal_data_for_uninstall_with_policy(
            &env_db_err,
            StateDirPurgePolicy::WindowsRefuseUnsafe,
        );
        let p_unavail = inv_unavail
            .entries
            .iter()
            .find(|e| e.category == "active_management_pairings")
            .unwrap();
        let next_unavail = p_unavail.next_step.as_deref().unwrap_or_default();
        assert!(
            !next_unavail.contains("only unlinks")
                && !next_unavail.contains("unlinks the state directory symlink")
                && !next_unavail.contains("or run `patmat uninstall --purge-data`"),
            "Windows unsafe state_dir unavailable guidance must NOT promise unlink or direct purge: {next_unavail}"
        );
        assert!(
            next_unavail.contains("refuses") && next_unavail.contains("regular trusted directory"),
            "Windows unsafe state_dir unavailable guidance must instruct restoring regular dir: {next_unavail}"
        );

        // 3. `build_purged_left_in_place_with_policy` under WindowsRefuseUnsafe across all completeness modes.
        for (pairings, comp) in [
            (
                vec!["claude-desktop".to_string()],
                SnapshotCompleteness::Complete,
            ),
            (
                vec!["wal-app".to_string()],
                SnapshotCompleteness::MainDatabaseOnly,
            ),
            (vec![], SnapshotCompleteness::Unavailable),
        ] {
            let entries = build_purged_left_in_place_with_policy(
                &env,
                &pairings,
                comp,
                StateDirPurgePolicy::WindowsRefuseUnsafe,
            );
            let d = entries
                .iter()
                .find(|e| e.category == "desktop_app_configs")
                .expect("expected desktop_app_configs entry");
            assert!(
                !d.summary
                    .contains("only the state directory symlink is unlinked")
                    && !d.summary.contains("will be purged"),
                "WindowsRefuseUnsafe left_in_place must NOT promise unlink or purge: {}",
                d.summary
            );
            assert!(
                d.summary.contains("refused fail-closed on Windows")
                    && d.summary
                        .contains("both the link and external target are preserved"),
                "WindowsRefuseUnsafe left_in_place must state fail-closed preservation: {}",
                d.summary
            );
            let next = d.next_step.as_deref().unwrap_or_default();
            assert!(
                next.contains("regular trusted directories") && next.contains("patmat-manage"),
                "WindowsRefuseUnsafe next_step must guide recovery + desktop MCP cleanup: {next}"
            );
        }

        // 4. UnixSymlinkUnlink keeps the Unix dotfiles symlink-unlink wording intact.
        let unix_entries = build_purged_left_in_place_with_policy(
            &env,
            &["claude-desktop".to_string()],
            SnapshotCompleteness::Complete,
            StateDirPurgePolicy::UnixSymlinkUnlink,
        );
        let d_unix = unix_entries
            .iter()
            .find(|e| e.category == "desktop_app_configs")
            .unwrap();
        assert!(
            d_unix
                .summary
                .contains("only the state directory symlink is unlinked")
        );
    }

    #[cfg(windows)]
    #[test]
    fn fix25_windows_native_plan_rejects_unsafe_state_dir_and_allows_absent_or_normal() {
        let dir = TempDir::new().unwrap();
        let purge_opts = UninstallPlanOptions {
            purge_data: true,
            continue_with_active_work: false,
            enforce_active_work_pause: true,
        };

        // 1. Real NTFS junction state_dir pointing to external target with corrupted install-manifest.json
        //    MUST return blocked empty plan BEFORE reading manifest or invoking work_provider.
        let ext_junc_target = dir.path().join("ext-junc-target");
        fs::create_dir_all(&ext_junc_target).unwrap();
        fs::write(
            InstallManifest::manifest_path(&ext_junc_target),
            "{corrupt-external-manifest",
        )
        .unwrap();
        fs::write(ext_junc_target.join("SENTINEL.txt"), "keep-junc").unwrap();
        let state_junc = dir.path().join("state-junc");
        let mk_junc = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                state_junc.to_str().unwrap(),
                ext_junc_target.to_str().unwrap(),
            ])
            .status()
            .expect("invoke mklink /J");
        assert!(mk_junc.success(), "mklink /J failed");

        let env_junc = make_isolated_plan_env(dir.path(), state_junc.clone());
        let plan_junc =
            plan_uninstall_with_provider(&env_junc, true, &purge_opts, &PanicOnCallWorkProvider);
        assert!(plan_junc.plan.has_blocking_errors());
        assert!(plan_junc.plan.parse_errors.is_empty());
        assert!(plan_junc.plan.items.is_empty());
        assert!(plan_junc.ops.is_empty());
        assert!(plan_junc.plan.uninstall_impact.is_none());
        assert!(plan_junc.plan.queue_resume_gate.is_none());
        assert!(plan_junc.plan.left_in_place.is_empty());
        assert_eq!(
            plan_junc.plan.conflicts[0].component,
            "personal:daemon_lock"
        );
        assert_eq!(plan_junc.plan.conflicts[0].kind, "unsafe_state_directory");
        assert_eq!(
            fs::read_to_string(ext_junc_target.join("SENTINEL.txt")).unwrap(),
            "keep-junc"
        );

        // 2. Dangling NTFS junction (target deleted) -> still rejected fail-closed.
        fs::remove_dir_all(&ext_junc_target).unwrap();
        let plan_dangling =
            plan_uninstall_with_provider(&env_junc, true, &purge_opts, &PanicOnCallWorkProvider);
        assert!(plan_dangling.plan.has_blocking_errors());
        assert_eq!(
            plan_dangling.plan.conflicts[0].kind,
            "unsafe_state_directory"
        );
        let _ = fs::remove_dir(&state_junc);

        // 3. Ancestor NTFS junction -> rejected fail-closed before reading nested manifest or work provider.
        let ext_anc = dir.path().join("ext-anc");
        fs::create_dir_all(ext_anc.join("state")).unwrap();
        fs::write(
            InstallManifest::manifest_path(&ext_anc.join("state")),
            "{corrupt-ancestor-manifest",
        )
        .unwrap();
        let anc_junc = dir.path().join("anc-junc");
        let mk_anc = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                anc_junc.to_str().unwrap(),
                ext_anc.to_str().unwrap(),
            ])
            .status()
            .expect("invoke mklink /J for ancestor");
        assert!(mk_anc.success(), "mklink /J for ancestor failed");
        let env_anc = make_isolated_plan_env(dir.path(), anc_junc.join("state"));
        let plan_anc =
            plan_uninstall_with_provider(&env_anc, true, &purge_opts, &PanicOnCallWorkProvider);
        assert!(plan_anc.plan.has_blocking_errors());
        assert!(plan_anc.plan.parse_errors.is_empty());
        assert_eq!(plan_anc.plan.conflicts[0].kind, "unsafe_state_directory");
        let _ = fs::remove_dir(&anc_junc);

        // 4. Non-existent state_dir -> allowed, zero files/locks created.
        let missing_state = dir.path().join("missing").join("state");
        let env_missing = make_isolated_plan_env(dir.path(), missing_state.clone());
        let plan_missing = plan_uninstall_with_provider(
            &env_missing,
            true,
            &purge_opts,
            &DefaultUninstallWorkImpactProvider,
        );
        assert!(!plan_missing.plan.has_blocking_errors());
        assert!(!missing_state.exists());
        assert!(!missing_state.join("daemon.lock").exists());

        // 5. Normal state_dir -> allowed and plans personal:state purge cleanly.
        let normal_state = dir.path().join("normal-state");
        fs::create_dir_all(&normal_state).unwrap();
        let env_normal = make_isolated_plan_env(dir.path(), normal_state);
        let plan_normal = plan_uninstall_with_provider(
            &env_normal,
            true,
            &purge_opts,
            &DefaultUninstallWorkImpactProvider,
        );
        assert!(!plan_normal.plan.has_blocking_errors());
        assert!(
            plan_normal
                .plan
                .items
                .iter()
                .any(|i| i.id == "personal:state" && i.action == "purge")
        );
    }
}
