//! macOS `launchd` per-user LaunchAgent service integration (Issue #49; ADR 0004, ADR 0009, Q23).
//!
//! Responsibilities:
//! - Generate and strictly validate Apple XML `com.patmat.daemon.plist` with `RunAtLoad` and
//!   `KeepAlive = { SuccessfulExit = false }` so manual `patmat daemon stop` (exit 0) pauses
//!   scheduling without triggering an immediate `launchd` relaunch while re-login auto-starts.
//! - Provide a clean injectable [`LaunchctlRunner`] seam so unit and integration tests NEVER
//!   invoke real `/bin/launchctl` against the host user's `gui/<uid>` domain.
//! - Support install/upgrade (`bootout` + `enable` + `bootstrap`), `--no-login-autostart`
//!   (`bootout` + `disable`), uninstall (`bootout` + ownership-checked plist removal), status
//!   (`print`), start (`kickstart`), stop (`SIGTERM` clean exit), and single-instance restart.

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::fs;
#[cfg(all(unix, any(test, target_os = "macos", feature = "test-support")))]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", feature = "test-support"))]
use std::process::Command;

use patmat_core::service::{
    LaunchdKeepAlivePolicy, LoginAutostartStatus, ServiceInstallPlan, ServiceUnitPolicy,
    TargetPlatform, escape_xml_text, parse_launchd_plist_policy,
};
use serde::{Deserialize, Serialize};

use crate::paths::RuntimePaths;
use crate::service::{ServiceManagerBackend, probe_login_autostart_for_platform};

/// Canonical `launchd` user LaunchAgent label for pat&mat.
pub const LAUNCHD_LABEL: &str = "com.patmat.daemon";
/// Canonical plist filename under `~/Library/LaunchAgents/`.
pub const LAUNCHD_PLIST_FILENAME: &str = "com.patmat.daemon.plist";

/// Format the per-user macOS Aqua GUI domain (`gui/<uid>`).
pub fn launchd_domain(uid: u32) -> String {
    format!("gui/{uid}")
}

/// Format the full `launchd` service target (`gui/<uid>/com.patmat.daemon`).
pub fn launchd_service_target(uid: u32) -> String {
    format!("gui/{uid}/{LAUNCHD_LABEL}")
}

/// Escape text safely for XML element content inside Apple property lists.
pub fn xml_escape(raw: &str) -> String {
    escape_xml_text(raw)
}

/// Render a valid Apple XML 1.0 LaunchAgent plist for `com.patmat.daemon`.
///
/// Invariants (ADR 0009, Q23):
/// - `KeepAlive` is NEVER `<true/>`; it uses `<dict><key>SuccessfulExit</key><false/></dict>` so
///   clean manual `patmat daemon stop` (exit 0) is never immediately relaunched by `launchd`.
/// - `ProgramArguments` invokes `[executable_path, "daemon", "run", "--login-autostart"]` with zero
///   credentials and zero inherited terminal identity variables.
/// - `LimitLoadToSessionType` pins the agent to the user's `Aqua` GUI login session.
pub fn render_launchd_plist(executable_path: &str, policy: &ServiceUnitPolicy) -> String {
    let exe_escaped = xml_escape(executable_path);
    let run_at_load = if policy.run_at_login {
        "<true/>"
    } else {
        "<false/>"
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe_escaped}</string>
    <string>daemon</string>
    <string>run</string>
    <string>--login-autostart</string>
  </array>
  <key>RunAtLoad</key>
  {run_at_load}
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Background</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
</dict>
</plist>
"#
    )
}

/// Validate a generated or read-back LaunchAgent plist before accepting it on disk.
pub fn validate_launchd_plist(bytes: &[u8]) -> Result<(), String> {
    let raw =
        std::str::from_utf8(bytes).map_err(|e| format!("launchd plist is not valid UTF-8: {e}"))?;
    let parsed = parse_launchd_plist_policy(raw)?;
    if !parsed.has_version_1_0 {
        return Err("launchd plist is missing <plist version=\"1.0\"> envelope".to_string());
    }
    if parsed.label.as_deref() != Some(LAUNCHD_LABEL) {
        return Err(format!("launchd plist is missing Label {LAUNCHD_LABEL}"));
    }
    let Some(args) = parsed.program_arguments.as_deref() else {
        return Err("launchd plist is missing ProgramArguments array".to_string());
    };
    let has_valid_prog_args = args.len() >= 4
        && !args[0].is_empty()
        && !args[0].chars().any(|c| c.is_control())
        && args[1..] == ["daemon", "run", "--login-autostart"];
    if !has_valid_prog_args {
        return Err(
            "launchd plist is missing daemon run --login-autostart ProgramArguments".to_string(),
        );
    }
    if parsed.run_at_load_malformed || parsed.run_at_load.is_none() {
        return Err("launchd plist is missing a valid boolean RunAtLoad key".to_string());
    }
    match parsed.keep_alive {
        LaunchdKeepAlivePolicy::RestartOnFailureOnly => Ok(()),
        LaunchdKeepAlivePolicy::AlwaysTrue => Err(
            "launchd plist must NEVER set KeepAlive=true (would relaunch after manual daemon stop)"
                .to_string(),
        ),
        LaunchdKeepAlivePolicy::UnsupportedOrInvalid(reason) => Err(format!(
            "launchd plist has invalid KeepAlive.SuccessfulExit=false policy: {reason}"
        )),
    }
}

/// Captured output from invoking `launchctl` (real or sandbox/mock).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchctlOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl LaunchctlOutput {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }
}

/// Injectable `launchctl` execution seam so tests never mutate host user `launchd`.
pub trait LaunchctlRunner: Send + Sync {
    fn kind(&self) -> &'static str;
    fn run(&self, args: &[String]) -> Result<LaunchctlOutput, String>;
}

/// Real macOS `/bin/launchctl` runner — ONLY constructed when confirmed outside test mode and
/// targeting the real OS user's `~/Library/LaunchAgents`.
#[cfg(target_os = "macos")]
#[derive(Clone, Debug)]
pub struct SystemLaunchctlRunner {
    bin: PathBuf,
}

#[cfg(target_os = "macos")]
impl SystemLaunchctlRunner {
    fn system_default() -> Self {
        Self {
            bin: PathBuf::from("/bin/launchctl"),
        }
    }
}

#[cfg(target_os = "macos")]
impl LaunchctlRunner for SystemLaunchctlRunner {
    fn kind(&self) -> &'static str {
        "system_launchctl"
    }

    fn run(&self, args: &[String]) -> Result<LaunchctlOutput, String> {
        let mut cmd = Command::new(&self.bin);
        cmd.args(args);
        cmd.env_clear();
        cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
        if let Ok(home) = std::env::var("HOME") {
            cmd.env("HOME", home);
        }
        let out = cmd
            .output()
            .map_err(|e| format!("failed to execute {}: {e}", self.bin.display()))?;
        Ok(LaunchctlOutput {
            exit_code: out.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Isolated test-only sandbox `launchctl` executable runner (`PATMAT_LAUNCHCTL_BIN`), guaranteed
/// to refuse `/bin/launchctl` and `/usr/bin/launchctl`.
#[cfg(feature = "test-support")]
#[derive(Clone, Debug)]
pub struct SandboxLaunchctlRunner {
    bin: PathBuf,
}

#[cfg(feature = "test-support")]
impl SandboxLaunchctlRunner {
    pub fn from_env_checked() -> Option<Self> {
        if std::env::var("PATMAT_TEST_MODE").as_deref() != Ok("1") {
            return None;
        }
        let raw = std::env::var("PATMAT_LAUNCHCTL_BIN").ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let path = PathBuf::from(trimmed);
        if !path.is_absolute() {
            return None;
        }
        let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if canon == Path::new("/bin/launchctl") || canon == Path::new("/usr/bin/launchctl") {
            return None;
        }
        let meta = fs::metadata(&path).ok()?;
        #[cfg(unix)]
        let exec = meta.file_type().is_file() && (meta.permissions().mode() & 0o111) != 0;
        #[cfg(not(unix))]
        let exec = meta.file_type().is_file();
        if !exec {
            return None;
        }
        Some(Self { bin: path })
    }
}

#[cfg(feature = "test-support")]
impl LaunchctlRunner for SandboxLaunchctlRunner {
    fn kind(&self) -> &'static str {
        "sandbox_launchctl"
    }

    fn run(&self, args: &[String]) -> Result<LaunchctlOutput, String> {
        let out = Command::new(&self.bin).args(args).output().map_err(|e| {
            format!(
                "failed to execute sandbox launchctl {}: {e}",
                self.bin.display()
            )
        })?;
        Ok(LaunchctlOutput {
            exit_code: out.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Safe no-op runner used in unit tests and temp-`HOME` sandboxes when no sandbox launchctl binary
/// is configured, preventing ANY mutation of the host user's `gui/<uid>` launchd domain.
#[derive(Clone, Debug, Default)]
pub struct NoopLaunchctlRunner;

impl LaunchctlRunner for NoopLaunchctlRunner {
    fn kind(&self) -> &'static str {
        "noop_sandbox"
    }

    fn run(&self, _args: &[String]) -> Result<LaunchctlOutput, String> {
        Ok(LaunchctlOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

#[cfg(unix)]
fn passwd_home_dir(uid: u32) -> Option<PathBuf> {
    crate::paths::passwd_home_dir_for_uid(uid)
}

#[cfg(not(unix))]
fn passwd_home_dir(_uid: u32) -> Option<PathBuf> {
    None
}

/// True ONLY when `plist_path` targets the real OS user's `~/Library/LaunchAgents/` directory
/// derived from `getpwuid(uid)` (never a temp `HOME` or test sandbox directory).
pub fn is_real_user_launch_agents_path(plist_path: &Path, uid: u32) -> bool {
    let Some(real_home) = passwd_home_dir(uid) else {
        return false;
    };
    let real_launch_agents = real_home.join("Library/LaunchAgents");
    let Some(parent) = plist_path.parent() else {
        return false;
    };
    let norm_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let norm_real =
        fs::canonicalize(&real_launch_agents).unwrap_or_else(|_| real_launch_agents.clone());
    norm_parent == norm_real
}

/// Select the safe [`LaunchctlRunner`] for `plist_path` and `uid`.
///
/// Safety guarantees:
/// 1. In `#[cfg(test)]` or whenever `PATMAT_TEST_MODE=1`, NEVER selects real `/bin/launchctl`.
/// 2. When `PATMAT_TEST_MODE=1` under `test-support` with `PATMAT_LAUNCHCTL_BIN`, selects
///    [`SandboxLaunchctlRunner`].
/// 3. Whenever `plist_path` is NOT inside the real OS user's `~/Library/LaunchAgents` (for
///    example, running a production release binary under a temp `HOME`), selects
///    [`NoopLaunchctlRunner`] so host `gui/<uid>` launchd is NEVER mutated.
pub fn select_launchctl_runner(plist_path: &Path, uid: u32) -> Box<dyn LaunchctlRunner> {
    if cfg!(test) {
        return Box::new(NoopLaunchctlRunner);
    }

    if std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1") {
        #[cfg(feature = "test-support")]
        if let Some(sb) = SandboxLaunchctlRunner::from_env_checked() {
            return Box::new(sb);
        }
        return Box::new(NoopLaunchctlRunner);
    }

    if !is_real_user_launch_agents_path(plist_path, uid) {
        return Box::new(NoopLaunchctlRunner);
    }

    #[cfg(target_os = "macos")]
    {
        let sys = SystemLaunchctlRunner::system_default();
        if fs::metadata(&sys.bin)
            .map(|m| m.file_type().is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
        {
            return Box::new(sys);
        }
    }

    Box::new(NoopLaunchctlRunner)
}

/// One recorded `launchctl` command execution step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchdCommandOutcome {
    pub args: Vec<String>,
    pub exit_code: i32,
    pub ok: bool,
    pub ignored_not_loaded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

/// Structured outcome of a `launchd` service lifecycle operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchdOperationReport {
    pub runner_kind: String,
    pub action: String,
    pub domain: String,
    pub service_target: String,
    pub plist_path: String,
    pub ok: bool,
    pub commands: Vec<LaunchdCommandOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Result of querying `launchctl print gui/<uid>/com.patmat.daemon`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LaunchdLoadedStatus {
    Loaded {
        pid: Option<u32>,
        state: Option<String>,
    },
    NotLoaded,
    Unavailable {
        reason: String,
    },
}

fn is_not_loaded_error(out: &LaunchctlOutput) -> bool {
    if out.success() {
        return false;
    }
    let lc = out.stderr.to_ascii_lowercase();
    matches!(out.exit_code, 3 | 5 | 113)
        || lc.contains("could not find service")
        || lc.contains("no such process")
        || lc.contains("not loaded")
        || lc.contains("bootstrap failed: 5")
        || lc.contains("boot-out failed: 3")
        || lc.contains("boot-out failed: 5")
}

/// Real macOS `launchd` user LaunchAgent service manager implementing [`ServiceManagerBackend`]
/// plus full lifecycle operations (`install`/`upgrade`, `uninstall`, `status`, `start`, `stop`,
/// `restart`) over an injectable [`LaunchctlRunner`].
pub struct MacosLaunchdServiceManager<R: LaunchctlRunner> {
    runner: R,
}

impl MacosLaunchdServiceManager<NoopLaunchctlRunner> {
    /// Passive planner/inspector instance (never invokes `launchctl`).
    pub fn planner() -> Self {
        Self {
            runner: NoopLaunchctlRunner,
        }
    }
}

impl<R: LaunchctlRunner> MacosLaunchdServiceManager<R> {
    pub fn new(runner: R) -> Self {
        Self { runner }
    }

    fn exec_step(
        &self,
        args: Vec<String>,
        ignore_not_loaded: bool,
    ) -> Result<LaunchdCommandOutcome, String> {
        let out = self.runner.run(&args)?;
        let not_loaded = ignore_not_loaded && is_not_loaded_error(&out);
        let ok = out.success() || not_loaded;
        let stderr = {
            let trimmed = out.stderr.trim();
            (!trimmed.is_empty()).then(|| trimmed.chars().take(240).collect())
        };
        Ok(LaunchdCommandOutcome {
            args,
            exit_code: out.exit_code,
            ok,
            ignored_not_loaded: not_loaded,
            stderr,
        })
    }

    /// Register or upgrade the LaunchAgent plist with `launchd`:
    /// - When `enable_login_autostart == true`: `bootout` (best-effort) -> `enable` -> `bootstrap`.
    /// - When `enable_login_autostart == false`: `bootout` (best-effort) -> `disable`.
    pub fn register_installed_unit(
        &self,
        uid: u32,
        plist_path: &Path,
        enable_login_autostart: bool,
    ) -> LaunchdOperationReport {
        let domain = launchd_domain(uid);
        let target = launchd_service_target(uid);
        let plist_str = plist_path.to_string_lossy().into_owned();
        let mut commands = Vec::new();
        let mut warning = None;
        let mut ok = true;

        if self.runner.kind() == "noop_sandbox" {
            return LaunchdOperationReport {
                runner_kind: self.runner.kind().to_string(),
                action: if enable_login_autostart {
                    "install_login_autostart_plist_only".to_string()
                } else {
                    "install_on_demand_plist_only".to_string()
                },
                domain,
                service_target: target,
                plist_path: plist_str,
                ok: true,
                commands,
                warning: Some(
                    "skipped host launchctl mutation in isolated/non-GUI environment (plist written only)"
                        .to_string(),
                ),
            };
        }

        // 1. Best-effort bootout of any previously loaded LaunchAgent for single-instance upgrade.
        match self.exec_step(
            vec!["bootout".to_string(), domain.clone(), plist_str.clone()],
            true,
        ) {
            Ok(step) => commands.push(step),
            Err(e) => {
                ok = false;
                warning = Some(e);
            }
        }

        if enable_login_autostart {
            // 2. Re-enable service in case a previous install used `--no-login-autostart`.
            match self.exec_step(vec!["enable".to_string(), target.clone()], false) {
                Ok(step) => {
                    if !step.ok {
                        ok = false;
                        warning = step
                            .stderr
                            .clone()
                            .or_else(|| Some("launchctl enable failed".to_string()));
                    }
                    commands.push(step);
                }
                Err(e) => {
                    ok = false;
                    warning = Some(e);
                }
            }
            // 3. Bootstrap the LaunchAgent plist into `gui/<uid>`.
            match self.exec_step(
                vec!["bootstrap".to_string(), domain.clone(), plist_str.clone()],
                false,
            ) {
                Ok(step) => {
                    if !step.ok {
                        ok = false;
                        warning = Some(format!(
                            "launchctl bootstrap {domain} failed (exit {}); if running outside a macOS GUI login session, re-login or run `launchctl bootstrap {domain} \"{plist_str}\"` from a GUI session ({})",
                            step.exit_code,
                            step.stderr.as_deref().unwrap_or("no details")
                        ));
                    }
                    commands.push(step);
                }
                Err(e) => {
                    ok = false;
                    warning = Some(e);
                }
            }
        } else {
            // `--no-login-autostart`: disable LaunchAgent login loading while keeping on-demand CLI start.
            match self.exec_step(vec!["disable".to_string(), target.clone()], false) {
                Ok(step) => {
                    if !step.ok {
                        ok = false;
                        warning = step
                            .stderr
                            .clone()
                            .or_else(|| Some("launchctl disable failed".to_string()));
                    }
                    commands.push(step);
                }
                Err(e) => {
                    ok = false;
                    warning = Some(e);
                }
            }
        }

        LaunchdOperationReport {
            runner_kind: self.runner.kind().to_string(),
            action: if enable_login_autostart {
                "install_login_autostart".to_string()
            } else {
                "disable_login_autostart".to_string()
            },
            domain,
            service_target: target,
            plist_path: plist_str,
            ok,
            commands,
            warning,
        }
    }

    /// Unload the LaunchAgent from `gui/<uid>` before removing the plist during `patmat uninstall`.
    pub fn unregister_unit(&self, uid: u32, plist_path: &Path) -> LaunchdOperationReport {
        let domain = launchd_domain(uid);
        let target = launchd_service_target(uid);
        let plist_str = plist_path.to_string_lossy().into_owned();
        let mut commands = Vec::new();
        let mut ok = true;
        let mut warning = None;

        if self.runner.kind() == "noop_sandbox" {
            return LaunchdOperationReport {
                runner_kind: self.runner.kind().to_string(),
                action: "uninstall_plist_only".to_string(),
                domain,
                service_target: target,
                plist_path: plist_str,
                ok: true,
                commands,
                warning: None,
            };
        }

        match self.exec_step(
            vec!["bootout".to_string(), domain.clone(), plist_str.clone()],
            true,
        ) {
            Ok(step) => {
                if !step.ok {
                    ok = false;
                    warning = step.stderr.clone();
                }
                commands.push(step);
            }
            Err(e) => {
                ok = false;
                warning = Some(e);
            }
        }

        LaunchdOperationReport {
            runner_kind: self.runner.kind().to_string(),
            action: "uninstall_launchd_service".to_string(),
            domain,
            service_target: target,
            plist_path: plist_str,
            ok,
            commands,
            warning,
        }
    }

    /// Query whether `com.patmat.daemon` is currently loaded in `gui/<uid>` via read-only
    /// `launchctl print` (never wakes or loads the job).
    #[allow(dead_code)] // Used by service lifecycle diagnostics and integration tests.
    pub fn inspect_loaded_status(&self, uid: u32) -> LaunchdLoadedStatus {
        if self.runner.kind() == "noop_sandbox" {
            return LaunchdLoadedStatus::Unavailable {
                reason: "noop_sandbox".to_string(),
            };
        }
        let target = launchd_service_target(uid);
        match self.runner.run(&["print".to_string(), target]) {
            Ok(out) if out.success() => {
                let mut pid = None;
                let mut state = None;
                for line in out.stdout.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("pid =") {
                        pid = rest.trim().parse::<u32>().ok();
                    } else if let Some(rest) = trimmed.strip_prefix("state =") {
                        let s = rest.trim();
                        if !s.is_empty() {
                            state = Some(s.to_string());
                        }
                    }
                }
                LaunchdLoadedStatus::Loaded { pid, state }
            }
            Ok(out) if is_not_loaded_error(&out) => LaunchdLoadedStatus::NotLoaded,
            Ok(out) => LaunchdLoadedStatus::Unavailable {
                reason: format!(
                    "launchctl print exited {} ({})",
                    out.exit_code,
                    out.stderr.trim()
                ),
            },
            Err(reason) => LaunchdLoadedStatus::Unavailable { reason },
        }
    }

    /// Start the LaunchAgent via `launchctl` (bootstraps if not loaded, then `kickstart`).
    #[allow(dead_code)] // Exposed for macOS service lifecycle control and unit/integration tests.
    pub fn start_service(&self, uid: u32, plist_path: &Path) -> LaunchdOperationReport {
        let domain = launchd_domain(uid);
        let target = launchd_service_target(uid);
        let plist_str = plist_path.to_string_lossy().into_owned();
        let mut commands = Vec::new();
        let mut ok = true;
        let mut warning = None;

        if matches!(
            self.inspect_loaded_status(uid),
            LaunchdLoadedStatus::NotLoaded
        ) {
            if let Ok(step) = self.exec_step(vec!["enable".to_string(), target.clone()], false) {
                commands.push(step);
            }
            match self.exec_step(
                vec!["bootstrap".to_string(), domain.clone(), plist_str.clone()],
                false,
            ) {
                Ok(step) => {
                    if !step.ok {
                        ok = false;
                        warning = step.stderr.clone();
                    }
                    commands.push(step);
                }
                Err(e) => {
                    ok = false;
                    warning = Some(e);
                }
            }
        }

        if ok {
            match self.exec_step(vec!["kickstart".to_string(), target.clone()], false) {
                Ok(step) => {
                    if !step.ok {
                        ok = false;
                        warning = step.stderr.clone();
                    }
                    commands.push(step);
                }
                Err(e) => {
                    ok = false;
                    warning = Some(e);
                }
            }
        }

        LaunchdOperationReport {
            runner_kind: self.runner.kind().to_string(),
            action: "start_launchd_service".to_string(),
            domain,
            service_target: target,
            plist_path: plist_str,
            ok,
            commands,
            warning,
        }
    }

    /// Request graceful stop via `launchctl kill SIGTERM` (paired with `KeepAlive.SuccessfulExit=false`
    /// so exit 0 NEVER triggers an immediate relaunch).
    #[allow(dead_code)] // Exposed for macOS service lifecycle control and unit/integration tests.
    pub fn stop_service(&self, uid: u32, plist_path: &Path) -> LaunchdOperationReport {
        let domain = launchd_domain(uid);
        let target = launchd_service_target(uid);
        let plist_str = plist_path.to_string_lossy().into_owned();
        let mut commands = Vec::new();
        let mut ok = true;
        let mut warning = None;

        match self.exec_step(
            vec!["kill".to_string(), "SIGTERM".to_string(), target.clone()],
            true,
        ) {
            Ok(step) => {
                if !step.ok {
                    ok = false;
                    warning = step.stderr.clone();
                }
                commands.push(step);
            }
            Err(e) => {
                ok = false;
                warning = Some(e);
            }
        }

        LaunchdOperationReport {
            runner_kind: self.runner.kind().to_string(),
            action: "stop_launchd_service".to_string(),
            domain,
            service_target: target,
            plist_path: plist_str,
            ok,
            commands,
            warning,
        }
    }

    /// Single-instance service restart via `bootout` + `enable` + `bootstrap` + `kickstart`.
    #[allow(dead_code)] // Exposed for macOS service lifecycle control and unit/integration tests.
    pub fn restart_service(&self, uid: u32, plist_path: &Path) -> LaunchdOperationReport {
        let mut reg = self.register_installed_unit(uid, plist_path, true);
        reg.action = "restart_launchd_service".to_string();
        if reg.ok && self.runner.kind() != "noop_sandbox" {
            match self.exec_step(
                vec!["kickstart".to_string(), reg.service_target.clone()],
                false,
            ) {
                Ok(step) => {
                    if !step.ok {
                        reg.ok = false;
                        reg.warning = step.stderr.clone();
                    }
                    reg.commands.push(step);
                }
                Err(e) => {
                    reg.ok = false;
                    reg.warning = Some(e);
                }
            }
        }
        reg
    }
}

impl<R: LaunchctlRunner> ServiceManagerBackend for MacosLaunchdServiceManager<R> {
    fn platform(&self) -> TargetPlatform {
        TargetPlatform::MacosArm64
    }

    fn unit_path(&self, home: &Path, service_dir_override: Option<&Path>) -> PathBuf {
        if let Some(dir) = service_dir_override {
            return dir.join(LAUNCHD_PLIST_FILENAME);
        }
        home.join(TargetPlatform::MacosArm64.default_service_unit_rel_path())
    }

    fn inspect_login_item(&self, paths: &RuntimePaths) -> LoginAutostartStatus {
        probe_login_autostart_for_platform(paths, TargetPlatform::MacosArm64)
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
        let preview = render_launchd_plist(executable_path, &policy);
        ServiceInstallPlan {
            platform: TargetPlatform::MacosArm64,
            service_manager: TargetPlatform::MacosArm64.service_manager_kind(),
            include_service: true,
            login_autostart_enabled: enable_login_autostart,
            unit_path: unit.to_string_lossy().into_owned(),
            action: if enable_login_autostart {
                "install_login_autostart".to_string()
            } else {
                "service_on_demand_only".to_string()
            },
            policy,
            registration_owner: "macos_launchd".to_string(),
            unit_preview: preview,
        }
    }
}

/// Allow boxed [`LaunchctlRunner`] to be wrapped in [`MacosLaunchdServiceManager`].
impl LaunchctlRunner for Box<dyn LaunchctlRunner> {
    fn kind(&self) -> &'static str {
        (**self).kind()
    }

    fn run(&self, args: &[String]) -> Result<LaunchctlOutput, String> {
        (**self).run(args)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use patmat_core::service::LoginItemState;
    use tempfile::TempDir;

    use super::*;

    #[derive(Clone, Default)]
    struct RecordingRunner {
        calls: Arc<Mutex<Vec<Vec<String>>>>,
        responses: Arc<Mutex<Vec<LaunchctlOutput>>>,
    }

    impl RecordingRunner {
        fn with_responses(responses: Vec<LaunchctlOutput>) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                responses: Arc::new(Mutex::new(responses)),
            }
        }

        fn recorded_calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl LaunchctlRunner for RecordingRunner {
        fn kind(&self) -> &'static str {
            "mock_recording"
        }

        fn run(&self, args: &[String]) -> Result<LaunchctlOutput, String> {
            self.calls.lock().unwrap().push(args.to_vec());
            let mut guard = self.responses.lock().unwrap();
            if guard.is_empty() {
                Ok(LaunchctlOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            } else {
                Ok(guard.remove(0))
            }
        }
    }

    #[test]
    fn rendered_plist_escapes_xml_passes_plutil_and_matches_passive_inspector() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        let rt_dir = dir.path().join("rt");
        let svc_dir = dir.path().join("state/service");
        fs::create_dir_all(&svc_dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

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
            uid: crate::paths::effective_uid(),
        };

        let exe = "/Users/a&b/pat-mat/bin/patmat-rs";
        let enabled_plist = render_launchd_plist(exe, &ServiceUnitPolicy::default());
        assert!(enabled_plist.contains("/Users/a&amp;b/pat-mat/bin/patmat-rs"));
        assert!(enabled_plist.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(enabled_plist.contains("<key>SuccessfulExit</key>\n    <false/>"));
        assert!(!enabled_plist.contains("<key>KeepAlive</key><true/>"));
        validate_launchd_plist(enabled_plist.as_bytes()).unwrap();

        let unit_path = paths.service_unit_path(TargetPlatform::MacosArm64);
        fs::write(&unit_path, &enabled_plist).unwrap();

        #[cfg(target_os = "macos")]
        {
            let plutil = Command::new("/usr/bin/plutil")
                .args(["-lint", unit_path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(
                plutil.status.success(),
                "plutil -lint rejected enabled plist: stdout={} stderr={}",
                String::from_utf8_lossy(&plutil.stdout),
                String::from_utf8_lossy(&plutil.stderr)
            );
        }

        let status_enabled =
            probe_login_autostart_for_platform(&paths, TargetPlatform::MacosArm64);
        assert_eq!(status_enabled.state, LoginItemState::Enabled);
        assert!(status_enabled.enabled);
        assert!(status_enabled.restart_on_failure_only);

        // Disabled login auto-start (`--no-login-autostart`)
        let disabled_plist = render_launchd_plist(
            exe,
            &ServiceUnitPolicy {
                run_at_login: false,
                ..ServiceUnitPolicy::default()
            },
        );
        validate_launchd_plist(disabled_plist.as_bytes()).unwrap();
        fs::write(&unit_path, &disabled_plist).unwrap();

        #[cfg(target_os = "macos")]
        {
            let plutil = Command::new("/usr/bin/plutil")
                .args(["-lint", unit_path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(
                plutil.status.success(),
                "plutil -lint rejected disabled plist: stdout={} stderr={}",
                String::from_utf8_lossy(&plutil.stdout),
                String::from_utf8_lossy(&plutil.stderr)
            );
        }

        let status_disabled =
            probe_login_autostart_for_platform(&paths, TargetPlatform::MacosArm64);
        assert_eq!(status_disabled.state, LoginItemState::Disabled);
        assert!(!status_disabled.enabled);
        assert!(status_disabled.restart_on_failure_only);

        // Disabled RunAtLoad paired with an unrelated <true/> key must still report Disabled!
        let disabled_with_other_true = disabled_plist.replace(
            "<key>ProcessType</key>\n  <string>Background</string>",
            "<key>ProcessType</key>\n  <string>Background</string>\n  <key>AbandonProcessGroup</key>\n  <true/>",
        );
        validate_launchd_plist(disabled_with_other_true.as_bytes()).unwrap();
        fs::write(&unit_path, &disabled_with_other_true).unwrap();
        let status_disabled_other =
            probe_login_autostart_for_platform(&paths, TargetPlatform::MacosArm64);
        assert_eq!(status_disabled_other.state, LoginItemState::Disabled);
        assert!(!status_disabled_other.enabled);

        // Non-boolean RunAtLoad or unrecognizable XML must report Degraded and fail validation.
        let malformed_run_at_load = disabled_plist.replace(
            "<key>RunAtLoad</key>\n  <false/>",
            "<key>RunAtLoad</key>\n  <string>true</string>",
        );
        assert!(validate_launchd_plist(malformed_run_at_load.as_bytes()).is_err());
        fs::write(&unit_path, &malformed_run_at_load).unwrap();
        let status_degraded =
            probe_login_autostart_for_platform(&paths, TargetPlatform::MacosArm64);
        assert_eq!(status_degraded.state, LoginItemState::Degraded);
        assert!(!status_degraded.enabled);

        // Reject unsafe KeepAlive=true plist
        let bad = enabled_plist.replace(
            "<dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>",
            "<true/>",
        );
        assert!(validate_launchd_plist(bad.as_bytes()).is_err());

        // Reject KeepAlive.SuccessfulExit=true plist
        let bad_succ = enabled_plist.replace(
            "<key>SuccessfulExit</key>\n    <false/>",
            "<key>SuccessfulExit</key>\n    <true/>",
        );
        assert!(validate_launchd_plist(bad_succ.as_bytes()).is_err());
    }

    #[test]
    fn launchd_manager_install_disable_status_start_stop_restart_and_uninstall_commands() {
        let plist = Path::new("/tmp/sandbox/Library/LaunchAgents/com.patmat.daemon.plist");
        let uid = 501;

        // 1. Install/upgrade with login auto-start (bootout returns not-loaded=3 -> ignored cleanly).
        let runner = RecordingRunner::with_responses(vec![
            LaunchctlOutput {
                exit_code: 3,
                stdout: String::new(),
                stderr: "Boot-out failed: 3: No such process".into(),
            },
            LaunchctlOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
            LaunchctlOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
        ]);
        let mgr = MacosLaunchdServiceManager::new(runner.clone());
        let rep = mgr.register_installed_unit(uid, plist, true);
        assert!(rep.ok, "unexpected failure: {rep:?}");
        assert_eq!(
            runner.recorded_calls(),
            vec![
                vec!["bootout", "gui/501", plist.to_str().unwrap()],
                vec!["enable", "gui/501/com.patmat.daemon"],
                vec!["bootstrap", "gui/501", plist.to_str().unwrap()],
            ]
        );
        assert!(rep.commands[0].ignored_not_loaded);

        // 2. Disable login auto-start (`--no-login-autostart`).
        let dis_runner = RecordingRunner::default();
        let dis_mgr = MacosLaunchdServiceManager::new(dis_runner.clone());
        let dis_rep = dis_mgr.register_installed_unit(uid, plist, false);
        assert!(dis_rep.ok);
        assert_eq!(
            dis_runner.recorded_calls(),
            vec![
                vec!["bootout", "gui/501", plist.to_str().unwrap()],
                vec!["disable", "gui/501/com.patmat.daemon"],
            ]
        );

        // 3. Loaded status query (`launchctl print`).
        let st_runner = RecordingRunner::with_responses(vec![LaunchctlOutput {
            exit_code: 0,
            stdout: "gui/501/com.patmat.daemon = {\n\tstate = running\n\tpid = 4242\n}\n".into(),
            stderr: String::new(),
        }]);
        let st_mgr = MacosLaunchdServiceManager::new(st_runner);
        assert_eq!(
            st_mgr.inspect_loaded_status(uid),
            LaunchdLoadedStatus::Loaded {
                pid: Some(4242),
                state: Some("running".into()),
            }
        );

        // 4. Start (when not loaded -> enable + bootstrap + kickstart).
        let start_runner = RecordingRunner::with_responses(vec![
            LaunchctlOutput {
                exit_code: 113,
                stdout: String::new(),
                stderr: "Could not find service \"com.patmat.daemon\" in domain".into(),
            },
            LaunchctlOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
            LaunchctlOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
            LaunchctlOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
        ]);
        let start_mgr = MacosLaunchdServiceManager::new(start_runner.clone());
        let start_rep = start_mgr.start_service(uid, plist);
        assert!(start_rep.ok);
        assert_eq!(
            start_runner.recorded_calls(),
            vec![
                vec!["print", "gui/501/com.patmat.daemon"],
                vec!["enable", "gui/501/com.patmat.daemon"],
                vec!["bootstrap", "gui/501", plist.to_str().unwrap()],
                vec!["kickstart", "gui/501/com.patmat.daemon"],
            ]
        );

        // 5. Stop + Restart + Uninstall.
        let stop_runner = RecordingRunner::default();
        let stop_rep =
            MacosLaunchdServiceManager::new(stop_runner.clone()).stop_service(uid, plist);
        assert!(stop_rep.ok);
        assert_eq!(
            stop_runner.recorded_calls(),
            vec![vec!["kill", "SIGTERM", "gui/501/com.patmat.daemon"]]
        );

        let restart_runner = RecordingRunner::default();
        let restart_rep =
            MacosLaunchdServiceManager::new(restart_runner.clone()).restart_service(uid, plist);
        assert!(restart_rep.ok);
        assert_eq!(
            restart_runner.recorded_calls(),
            vec![
                vec!["bootout", "gui/501", plist.to_str().unwrap()],
                vec!["enable", "gui/501/com.patmat.daemon"],
                vec!["bootstrap", "gui/501", plist.to_str().unwrap()],
                vec!["kickstart", "gui/501/com.patmat.daemon"],
            ]
        );

        let un_runner = RecordingRunner::default();
        let un_rep = MacosLaunchdServiceManager::new(un_runner.clone()).unregister_unit(uid, plist);
        assert!(un_rep.ok);
        assert_eq!(
            un_runner.recorded_calls(),
            vec![vec!["bootout", "gui/501", plist.to_str().unwrap()]]
        );
    }

    #[test]
    fn safety_guard_never_selects_system_launchctl_in_tests_or_temp_home() {
        let uid = crate::paths::effective_uid();
        let temp_plist = Path::new("/tmp/fake-home/Library/LaunchAgents/com.patmat.daemon.plist");
        assert!(!is_real_user_launch_agents_path(temp_plist, uid));
        let runner = select_launchctl_runner(temp_plist, uid);
        assert_eq!(runner.kind(), "noop_sandbox");
    }
}
