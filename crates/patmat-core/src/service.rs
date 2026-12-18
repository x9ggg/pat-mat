//! Pure domain types and policies for the per-user resident daemon service lifecycle,
//! login auto-start, passive zero-wake diagnostics, pre-reinstall queue pause gating,
//! and generic multi-platform installation planning (Issue #47; ADR 0004, ADR 0009).
//!
//! Strictly deterministic: performs zero filesystem, socket, process, or environment I/O.

use serde::{Deserialize, Serialize};

/// Schema version for `service-state.json`.
pub const SERVICE_STATE_SCHEMA_VERSION: u32 = 1;
/// Schema version for `queue-resume-gate.json`.
pub const QUEUE_RESUME_GATE_SCHEMA_VERSION: u32 = 1;

/// Canonical release and service-management targets (Spec item 88, Q7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetPlatform {
    #[serde(rename = "macos-arm64")]
    MacosArm64,
    #[serde(rename = "linux-x64")]
    LinuxX64,
    #[serde(rename = "linux-arm64")]
    LinuxArm64,
    #[serde(rename = "windows-x64")]
    WindowsX64,
}

impl TargetPlatform {
    pub const ALL: &'static [TargetPlatform] = &[
        TargetPlatform::MacosArm64,
        TargetPlatform::LinuxX64,
        TargetPlatform::LinuxArm64,
        TargetPlatform::WindowsX64,
    ];

    /// Resolve the compile-time target platform when it matches one of the 4 official targets.
    pub fn current() -> Option<Self> {
        Self::from_os_arch(std::env::consts::OS, std::env::consts::ARCH)
    }

    /// Map OS and CPU architecture identifiers (Rust `std::env::consts` or `uname -s`/`uname -m`)
    /// to one of the 4 supported Phase 3 targets.
    pub fn from_os_arch(os: &str, arch: &str) -> Option<Self> {
        let os_lc = os.trim().to_ascii_lowercase();
        let arch_lc = arch.trim().to_ascii_lowercase();
        match (os_lc.as_str(), arch_lc.as_str()) {
            ("macos" | "darwin", "aarch64" | "arm64") => Some(TargetPlatform::MacosArm64),
            ("linux", "x86_64" | "amd64" | "x64") => Some(TargetPlatform::LinuxX64),
            ("linux", "aarch64" | "arm64") => Some(TargetPlatform::LinuxArm64),
            ("windows" | "mingw64_nt" | "msys_nt", "x86_64" | "amd64" | "x64") => {
                Some(TargetPlatform::WindowsX64)
            }
            _ => None,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "macos-arm64" | "darwin-arm64" | "aarch64-apple-darwin" => {
                Some(TargetPlatform::MacosArm64)
            }
            "linux-x64" | "linux-x86_64" | "x86_64-unknown-linux-gnu" => {
                Some(TargetPlatform::LinuxX64)
            }
            "linux-arm64" | "linux-aarch64" | "aarch64-unknown-linux-gnu" => {
                Some(TargetPlatform::LinuxArm64)
            }
            "windows-x64" | "windows-x86_64" | "x86_64-pc-windows-msvc" => {
                Some(TargetPlatform::WindowsX64)
            }
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            TargetPlatform::MacosArm64 => "macos-arm64",
            TargetPlatform::LinuxX64 => "linux-x64",
            TargetPlatform::LinuxArm64 => "linux-arm64",
            TargetPlatform::WindowsX64 => "windows-x64",
        }
    }

    pub const fn os(self) -> &'static str {
        match self {
            TargetPlatform::MacosArm64 => "macos",
            TargetPlatform::LinuxX64 | TargetPlatform::LinuxArm64 => "linux",
            TargetPlatform::WindowsX64 => "windows",
        }
    }

    pub const fn arch(self) -> &'static str {
        match self {
            TargetPlatform::MacosArm64 | TargetPlatform::LinuxArm64 => "arm64",
            TargetPlatform::LinuxX64 | TargetPlatform::WindowsX64 => "x64",
        }
    }

    pub const fn is_windows(self) -> bool {
        matches!(self, TargetPlatform::WindowsX64)
    }

    /// Native per-user service/login-autostart mechanism for this target (Spec item 88).
    pub const fn service_manager_kind(self) -> ServiceManagerKind {
        match self {
            TargetPlatform::MacosArm64 => ServiceManagerKind::Launchd,
            TargetPlatform::LinuxX64 | TargetPlatform::LinuxArm64 => {
                ServiceManagerKind::SystemdUser
            }
            TargetPlatform::WindowsX64 => ServiceManagerKind::WindowsLoginItem,
        }
    }

    /// Relative path under `$HOME` (or `%APPDATA%` on Windows) for the user service/login unit.
    pub const fn default_service_unit_rel_path(self) -> &'static str {
        match self {
            TargetPlatform::MacosArm64 => "Library/LaunchAgents/com.patmat.daemon.plist",
            TargetPlatform::LinuxX64 | TargetPlatform::LinuxArm64 => {
                ".config/systemd/user/patmatd.service"
            }
            TargetPlatform::WindowsX64 => {
                "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/patmat-daemon.cmd"
            }
        }
    }

    /// Expected archive file name for a prebuilt release bundle.
    pub fn archive_filename(self, version: &str) -> String {
        let ext = if self.is_windows() { "zip" } else { "tar.gz" };
        format!("patmat-{version}-{}.{ext}", self.as_str())
    }

    /// Expected relative path of the launcher inside a prebuilt release bundle.
    pub const fn launcher_rel_path(self) -> &'static str {
        if self.is_windows() {
            "bin/patmat.cmd"
        } else {
            "scripts/patmat"
        }
    }

    /// Expected relative path of the compiled Rust binary inside a prebuilt release bundle.
    pub const fn binary_rel_path(self) -> &'static str {
        if self.is_windows() {
            "bin/patmat-rs.exe"
        } else {
            "bin/patmat-rs"
        }
    }
}

impl std::fmt::Display for TargetPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-user OS service/login manager category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceManagerKind {
    Launchd,
    SystemdUser,
    WindowsLoginItem,
}

impl ServiceManagerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ServiceManagerKind::Launchd => "launchd",
            ServiceManagerKind::SystemdUser => "systemd_user",
            ServiceManagerKind::WindowsLoginItem => "windows_login_item",
        }
    }
}

/// How the current or previous daemon process was started (Issue #47 AC1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonStartMode {
    LoginAutostart,
    OnDemand,
    ExplicitStart,
    Restart,
    ForegroundDebug,
}

impl DaemonStartMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            DaemonStartMode::LoginAutostart => "login_autostart",
            DaemonStartMode::OnDemand => "on_demand",
            DaemonStartMode::ExplicitStart => "explicit_start",
            DaemonStartMode::Restart => "restart",
            DaemonStartMode::ForegroundDebug => "foreground_debug",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "login_autostart" | "login-autostart" => Some(DaemonStartMode::LoginAutostart),
            "on_demand" | "on-demand" => Some(DaemonStartMode::OnDemand),
            "explicit_start" | "explicit-start" | "start" => Some(DaemonStartMode::ExplicitStart),
            "restart" => Some(DaemonStartMode::Restart),
            "foreground_debug" | "foreground-debug" | "run" => {
                Some(DaemonStartMode::ForegroundDebug)
            }
            _ => None,
        }
    }
}

/// Reason the daemon stopped (distinguishes manual pause from crash or restart handoff, Q23).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonStopReason {
    ManualStop,
    RestartHandoff,
    Signal,
    CrashOrUnclean,
}

impl DaemonStopReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            DaemonStopReason::ManualStop => "manual_stop",
            DaemonStopReason::RestartHandoff => "restart_handoff",
            DaemonStopReason::Signal => "signal",
            DaemonStopReason::CrashOrUnclean => "crash_or_unclean",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "manual_stop" | "manual-stop" => Some(DaemonStopReason::ManualStop),
            "restart_handoff" | "restart-handoff" => Some(DaemonStopReason::RestartHandoff),
            "signal" => Some(DaemonStopReason::Signal),
            "crash_or_unclean" | "crash-or-unclean" => Some(DaemonStopReason::CrashOrUnclean),
            _ => None,
        }
    }
}

/// High-level persisted daemon run state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRunState {
    Running,
    Stopped,
    Crashed,
}

impl ServiceRunState {
    pub const fn as_str(self) -> &'static str {
        match self {
            ServiceRunState::Running => "running",
            ServiceRunState::Stopped => "stopped",
            ServiceRunState::Crashed => "crashed",
        }
    }
}

/// Cross-platform service unit invariants ensuring manual `daemon stop` pauses scheduling without
/// triggering an immediate service-manager relaunch while preserving login auto-start (ADR 0009, Q23).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceUnitPolicy {
    pub run_at_login: bool,
    /// Service manager may relaunch ONLY on non-zero/crash exit (`KeepAlive.SuccessfulExit=false`
    /// on launchd; `Restart=on-failure` on systemd). Manual `daemon stop` exits 0 so it is NEVER
    /// immediately relaunched.
    pub restart_on_failure_only: bool,
    pub manual_stop_exit_code: i32,
    pub clean_environment: bool,
}

impl Default for ServiceUnitPolicy {
    fn default() -> Self {
        Self {
            run_at_login: true,
            restart_on_failure_only: true,
            manual_stop_exit_code: 0,
            clean_environment: true,
        }
    }
}

impl ServiceUnitPolicy {
    /// Render a deterministic, credential-free preview of the target platform's service unit
    /// configuration for `install --dry-run` and platform registration tickets (#49/#50/#51).
    pub fn render_unit_preview(&self, platform: TargetPlatform, executable_path: &str) -> String {
        match platform.service_manager_kind() {
            ServiceManagerKind::Launchd => {
                let run_at_load = if self.run_at_login { "true" } else { "false" };
                format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key><string>com.patmat.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>{executable_path}</string>
    <string>daemon</string>
    <string>run</string>
    <string>--login-autostart</string>
  </array>
  <key>RunAtLoad</key><{run_at_load}/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key><false/>
  </dict>
</dict>
</plist>"#
                )
            }
            ServiceManagerKind::SystemdUser => {
                let wanted = if self.run_at_login {
                    "\n[Install]\nWantedBy=default.target"
                } else {
                    ""
                };
                format!(
                    "[Unit]\nDescription=patmat per-user resident collaboration daemon\nAfter=default.target\n\n[Service]\nType=simple\nExecStart=\"{executable_path}\" daemon run --login-autostart\nRestart=on-failure\nRestartSec=2\nSuccessExitStatus=0\nUMask=0077\nKillMode=process\nTimeoutStopSec=65{wanted}"
                )
            }
            ServiceManagerKind::WindowsLoginItem => {
                format!(
                    "@echo off\r\nREM patmat per-user daemon login item (exits 0 on manual stop; no crash-loop override)\r\nstart \"\" /B \"{executable_path}\" daemon run --login-autostart\r\n"
                )
            }
        }
    }
}

/// Passive status of the per-user login auto-start item (reported by `daemon status` and `doctor --no-start`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginItemState {
    Enabled,
    Disabled,
    NotInstalled,
    Degraded,
    Unmanaged,
}

impl LoginItemState {
    pub const fn as_str(self) -> &'static str {
        match self {
            LoginItemState::Enabled => "enabled",
            LoginItemState::Disabled => "disabled",
            LoginItemState::NotInstalled => "not_installed",
            LoginItemState::Degraded => "degraded",
            LoginItemState::Unmanaged => "unmanaged",
        }
    }
}

/// Structured login-item diagnostic summary (zero-wake).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginAutostartStatus {
    pub platform: TargetPlatform,
    pub manager: ServiceManagerKind,
    pub state: LoginItemState,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_path: Option<String>,
    pub restart_on_failure_only: bool,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

/// Strictly redacted last daemon error (never contains message bodies, screens, tokens, or raw env).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastDaemonError {
    pub timestamp_ms: i64,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

impl LastDaemonError {
    /// Construct a sanitized, single-line, length-clamped redacted error summary.
    pub fn redacted(
        timestamp_ms: i64,
        code: impl Into<String>,
        stage: Option<String>,
        method: Option<String>,
        raw_summary: &str,
        next_step: Option<String>,
    ) -> Self {
        let single_line: String = raw_summary
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control() || *c == ' ')
            .take(240)
            .collect();
        let summary = if single_line.trim().is_empty() {
            "daemon reported an error".to_string()
        } else {
            single_line.trim().to_string()
        };
        Self {
            timestamp_ms,
            code: code.into(),
            stage,
            method,
            summary,
            next_step: next_step.map(|s| s.chars().take(240).collect()),
        }
    }
}

/// Persisted per-user daemon lifecycle state (`state_dir/service-state.json`, mode 0600).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceLifecycleRecord {
    pub schema_version: u32,
    /// Strictly monotonic single-dispatcher generation incremented on every startup under `daemon.lock`.
    pub generation: u64,
    pub state: ServiceRunState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_mode: Option<DaemonStartMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<DaemonStopReason>,
    #[serde(default)]
    pub paused_by_manual_stop: bool,
    /// Opaque OS boot/login session marker so manual stop suppresses service-manager relaunch
    /// within the same login session while a subsequent re-login is allowed to auto-start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_session_id: Option<String>,
    #[serde(default)]
    pub preserved_exec_handles: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<LastDaemonError>,
}

impl Default for ServiceLifecycleRecord {
    fn default() -> Self {
        Self {
            schema_version: SERVICE_STATE_SCHEMA_VERSION,
            generation: 0,
            state: ServiceRunState::Stopped,
            daemon_id: None,
            pid: None,
            version: None,
            binary_path: None,
            binary_sha256: None,
            start_mode: None,
            started_at_ms: None,
            stopped_at_ms: None,
            stop_reason: None,
            paused_by_manual_stop: false,
            login_session_id: None,
            preserved_exec_handles: 0,
            last_error: None,
        }
    }
}

impl ServiceLifecycleRecord {
    pub fn next_generation(&self) -> u64 {
        self.generation.saturating_add(1)
    }

    /// True if a service manager auto-restart attempt MUST be suppressed because the user ran
    /// `patmat daemon stop` during the current login session (Q23, ADR 0009).
    pub fn should_suppress_service_restart(&self, current_login_session_id: Option<&str>) -> bool {
        if !self.paused_by_manual_stop {
            return false;
        }
        match (self.login_session_id.as_deref(), current_login_session_id) {
            (Some(stopped_sess), Some(cur_sess)) => stopped_sess == cur_sess,
            // If login session cannot be differentiated, stay conservative and suppress immediate
            // service-manager relaunch after manual stop.
            _ => true,
        }
    }

    /// True if a login auto-start trigger is allowed to start the daemon:
    /// - Always allowed when not paused by manual stop.
    /// - Allowed after a manual stop ONCE the login session changes (re-login).
    /// - Suppressed if the service manager immediately re-fires `--login-autostart` within the
    ///   exact same login session right after manual `daemon stop`.
    pub fn should_allow_login_autostart(&self, current_login_session_id: Option<&str>) -> bool {
        !self.should_suppress_service_restart(current_login_session_id)
    }
}

/// Format a non-negative uptime in milliseconds as a concise human-readable duration.
pub fn format_uptime_compact(uptime_ms: i64) -> String {
    let total_secs = uptime_ms.max(0) / 1000;
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m {secs}s")
    } else if mins > 0 {
        format!("{mins}m {secs}s")
    } else {
        format!("{secs}s")
    }
}

/// Operations that will wake (start) a stopped daemon (Spec item 83).
pub const WAKE_OPERATIONS: &[&str] = &[
    "patmat daemon start",
    "patmat daemon restart",
    "patmat daemon run",
    "patmat doctor (without --no-start)",
    "active collaboration & management commands (me, who, card, ask, reply, tell, result, spawn, manage, mcp)",
    "login auto-start on next user login",
];

/// Operations guaranteed to be strictly zero-wake (passive; Spec item 83).
pub const PASSIVE_OPERATIONS: &[&str] = &[
    "patmat daemon status",
    "patmat doctor --no-start",
    "patmat daemon stop",
    "patmat install --dry-run",
    "patmat uninstall --dry-run",
];

/// Why old durable queues are paused pending explicit user confirmation (ADR 0009, Q31).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueuePauseReason {
    UninstallPreservedData,
    PreReinstallHook,
    ExplicitPause,
}

impl QueuePauseReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            QueuePauseReason::UninstallPreservedData => "uninstall_preserved_data",
            QueuePauseReason::PreReinstallHook => "pre_reinstall_hook",
            QueuePauseReason::ExplicitPause => "explicit_pause",
        }
    }
}

/// Category of in-flight work surfaced in uninstall impact previews (Spec item 87; #46 wires live status).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallWorkCategory {
    Running,
    Queued,
    DeliveryUnknown,
}

/// One in-flight work item previewed before uninstall (never includes message bodies or screen text).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallWorkItem {
    pub task_id: String,
    pub category: UninstallWorkCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub summary: String,
}

/// Summary of running, queued, and delivery-unknown work discovered before uninstall or reinstall.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallWorkSummary {
    pub running_count: usize,
    pub queued_count: usize,
    pub delivery_unknown_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<UninstallWorkItem>,
    pub source: String,
}

impl UninstallWorkSummary {
    pub fn total_active(&self) -> usize {
        self.running_count + self.queued_count + self.delivery_unknown_count
    }

    pub fn has_blocking_work(&self) -> bool {
        self.total_active() > 0
    }
}

/// Persisted gate preventing automatic dispatch of old queued items after uninstall/reinstall
/// even when login auto-start is enabled (ADR 0009, Q31; #46 binds live queue recovery).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueResumeGateRecord {
    pub schema_version: u32,
    pub paused: bool,
    pub reason: QueuePauseReason,
    pub paused_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    pub requires_user_confirmation: bool,
    /// Invariant (ADR 0009): explicit confirmation can resume ONLY confirmed-unsent eligible
    /// queue items; `delivery_unknown` items MUST ALWAYS remain isolated for manual resolution.
    pub unknown_deliveries_remain_isolated: bool,
    pub pending_snapshot: UninstallWorkSummary,
    /// Monotonic `delivery_queue.seq` upper bound captured when this gate was armed, ensuring all
    /// old pre-uninstall/reinstall queued items (`seq <= max_paused_queue_seq`) stay paused until
    /// explicit user confirmation without blocking unrelated brand-new targets. When `None`
    /// (legacy gate files), ALL `queued` items stay paused fail-closed until confirmation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_paused_queue_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
}

impl QueueResumeGateRecord {
    pub fn armed(
        reason: QueuePauseReason,
        now_ms: i64,
        source_version: Option<String>,
        pending_snapshot: UninstallWorkSummary,
    ) -> Self {
        Self::armed_with_cutoff(reason, now_ms, source_version, pending_snapshot, None)
    }

    pub fn armed_with_cutoff(
        reason: QueuePauseReason,
        now_ms: i64,
        source_version: Option<String>,
        pending_snapshot: UninstallWorkSummary,
        max_paused_queue_seq: Option<i64>,
    ) -> Self {
        Self {
            schema_version: QUEUE_RESUME_GATE_SCHEMA_VERSION,
            paused: true,
            reason,
            paused_at_ms: now_ms,
            source_version,
            requires_user_confirmation: true,
            unknown_deliveries_remain_isolated: true,
            pending_snapshot,
            max_paused_queue_seq,
            confirmed_at_ms: None,
            confirmed_by: None,
        }
    }

    /// True if a `delivery_queue` row with `seq` is held back by this pause gate.
    pub fn is_queue_seq_gated(&self, seq: i64) -> bool {
        if !self.paused {
            return false;
        }
        match self.max_paused_queue_seq {
            Some(max_seq) => seq <= max_seq,
            // Legacy/manual gate without explicit seq cutoff -> fail closed on all queued items.
            None => true,
        }
    }

    /// Explicitly confirm resuming eligible confirmed-unsent queued items (never skips
    /// `delivery_unknown` verification per ADR 0009).
    pub fn confirm_resume(&mut self, now_ms: i64, confirmed_by: impl Into<String>) {
        self.paused = false;
        self.requires_user_confirmation = false;
        self.unknown_deliveries_remain_isolated = true;
        self.confirmed_at_ms = Some(now_ms);
        self.confirmed_by = Some(confirmed_by.into());
    }
}

/// Strategy for configuring one of the 4 desktop management clients (Spec item 87, ADR 0009).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopConfigStrategy {
    /// Dedicated desktop config file: backup original, then merge `patmat-manage` (no credentials).
    BackupAndMergeIndependent,
    /// Shared with terminal CLI: MUST prove ordinary CLI cannot escalate before merging.
    RequireCliIsolationProofBeforeMerge,
    /// Managed exclusively via in-app settings UI: emit guidance only, never edit internal files.
    InAppSettingsGuidanceOnly,
}

/// Passive pairing status of a desktop management client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopPairingState {
    NotPaired,
    LegacyPairedRequiresUpgrade,
    Paired,
    Revoked,
    Unknown,
}

/// Status of a desktop management client inside the generic install plan.
/// Per Spec item 87 / ADR 0009, an unverified client MUST NEVER be reported as completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopSetupStatus {
    PendingSelection,
    PendingAuth,
    PendingVerification,
    GuidedInApp,
    BlockedNeedsIsolationProof,
    SkippedNotDetected,
}

/// One planned step for a desktop management client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopSetupStep {
    pub step: String,
    pub status: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_hint: Option<String>,
}

/// Per-desktop-client plan included in `patmat install [--dry-run]` (Issue #47 AC4; #35/#49/#50/#51
/// supply per-client registration & platform auth).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopClientInstallPlan {
    pub client_id: String,
    pub display_name: String,
    pub detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_app_path: Option<String>,
    pub selected: bool,
    pub config_strategy: DesktopConfigStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    pub shared_cli_isolation_proven: Option<bool>,
    /// Invariant: desktop config files store connection details only; credentials are NEVER written.
    pub credentials_written_to_config: bool,
    pub pairing_state: DesktopPairingState,
    pub status: DesktopSetupStatus,
    pub steps: Vec<DesktopSetupStep>,
}

/// Service & login-autostart section of `OperationPlan` (Issue #47 AC4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInstallPlan {
    pub platform: TargetPlatform,
    pub service_manager: ServiceManagerKind,
    pub include_service: bool,
    pub login_autostart_enabled: bool,
    pub unit_path: String,
    pub action: String,
    pub policy: ServiceUnitPolicy,
    pub registration_owner: String,
    pub unit_preview: String,
}

/// Uninstall work-impact & pause-guard preview (Issue #47 AC4; live task status plugged in by #46).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallImpactPreview {
    pub work: UninstallWorkSummary,
    pub pause_by_default: bool,
    pub pause_enforced: bool,
    pub continue_explicitly: bool,
    pub wait_guidance: String,
    pub continue_flag: String,
    pub personal_data_preserved: bool,
    pub pre_reinstall_queue_pause_planned: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_items: Vec<String>,
}

/// Passive host availability summary for zero-wake `daemon status` and `doctor --no-start`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassiveHostSummary {
    pub host: String,
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub live_probe_skipped: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_platform_maps_all_four_targets_and_service_managers() {
        assert_eq!(
            TargetPlatform::from_os_arch("Darwin", "arm64"),
            Some(TargetPlatform::MacosArm64)
        );
        assert_eq!(
            TargetPlatform::from_os_arch("linux", "x86_64"),
            Some(TargetPlatform::LinuxX64)
        );
        assert_eq!(
            TargetPlatform::from_os_arch("linux", "aarch64"),
            Some(TargetPlatform::LinuxArm64)
        );
        assert_eq!(
            TargetPlatform::from_os_arch("windows", "x86_64"),
            Some(TargetPlatform::WindowsX64)
        );
        assert_eq!(TargetPlatform::from_os_arch("macos", "x86_64"), None);

        assert_eq!(
            TargetPlatform::MacosArm64.service_manager_kind(),
            ServiceManagerKind::Launchd
        );
        assert_eq!(
            TargetPlatform::LinuxX64.service_manager_kind(),
            ServiceManagerKind::SystemdUser
        );
        assert_eq!(
            TargetPlatform::LinuxArm64.service_manager_kind(),
            ServiceManagerKind::SystemdUser
        );
        assert_eq!(
            TargetPlatform::WindowsX64.service_manager_kind(),
            ServiceManagerKind::WindowsLoginItem
        );

        assert_eq!(
            TargetPlatform::MacosArm64.archive_filename("0.1.0"),
            "patmat-0.1.0-macos-arm64.tar.gz"
        );
        assert_eq!(
            TargetPlatform::WindowsX64.archive_filename("0.1.0"),
            "patmat-0.1.0-windows-x64.zip"
        );
    }

    #[test]
    fn manual_stop_suppresses_immediate_service_restart_but_allows_relogin() {
        let mut rec = ServiceLifecycleRecord {
            generation: 3,
            state: ServiceRunState::Stopped,
            stop_reason: Some(DaemonStopReason::ManualStop),
            paused_by_manual_stop: true,
            login_session_id: Some("boot-1000".to_string()),
            ..ServiceLifecycleRecord::default()
        };

        // Same login session -> service manager MUST NOT relaunch.
        assert!(rec.should_suppress_service_restart(Some("boot-1000")));
        assert!(!rec.should_allow_login_autostart(Some("boot-1000")));

        // Unknown login session after manual stop -> stay conservative and suppress relaunch.
        assert!(rec.should_suppress_service_restart(None));

        // New login session (re-login / reboot) -> login auto-start IS allowed!
        assert!(!rec.should_suppress_service_restart(Some("boot-2000")));
        assert!(rec.should_allow_login_autostart(Some("boot-2000")));

        // Crash exit (not manual stop) -> service manager MAY relaunch.
        rec.paused_by_manual_stop = false;
        rec.stop_reason = Some(DaemonStopReason::CrashOrUnclean);
        assert!(!rec.should_suppress_service_restart(Some("boot-1000")));
        assert!(rec.should_allow_login_autostart(Some("boot-1000")));
    }

    #[test]
    fn service_unit_previews_enforce_restart_on_failure_only_and_zero_credentials() {
        let policy = ServiceUnitPolicy::default();
        assert_eq!(policy.manual_stop_exit_code, 0);
        assert!(policy.restart_on_failure_only);

        let plist =
            policy.render_unit_preview(TargetPlatform::MacosArm64, "/opt/patmat/bin/patmat-rs");
        assert!(plist.contains("<key>SuccessfulExit</key><false/>"));
        assert!(plist.contains("<key>RunAtLoad</key><true/>"));
        assert!(plist.contains("--login-autostart"));

        let systemd =
            policy.render_unit_preview(TargetPlatform::LinuxX64, "/opt/patmat/bin/patmat-rs");
        assert!(systemd.contains("Restart=on-failure"));
        assert!(systemd.contains("WantedBy=default.target"));
        assert!(!systemd.contains("Restart=always"));

        let win = policy
            .render_unit_preview(TargetPlatform::WindowsX64, "C:\\patmat\\bin\\patmat-rs.exe");
        assert!(win.contains("--login-autostart"));
    }

    #[test]
    fn queue_resume_gate_never_skips_delivery_unknown_isolation() {
        let summary = UninstallWorkSummary {
            running_count: 1,
            queued_count: 2,
            delivery_unknown_count: 1,
            items: Vec::new(),
            source: "test".to_string(),
        };
        assert!(summary.has_blocking_work());
        let mut gate = QueueResumeGateRecord::armed(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            Some("0.1.0".to_string()),
            summary,
        );
        assert!(gate.paused);
        assert!(gate.requires_user_confirmation);
        assert!(gate.unknown_deliveries_remain_isolated);

        gate.confirm_resume(1_700_000_005_000, "explicit_user_confirm");
        assert!(!gate.paused);
        assert!(!gate.requires_user_confirmation);
        assert!(
            gate.unknown_deliveries_remain_isolated,
            "confirming queue resume MUST NEVER bypass delivery_unknown manual resolution"
        );
        assert!(!gate.is_queue_seq_gated(1));

        let bounded = QueueResumeGateRecord::armed_with_cutoff(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_010_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary::default(),
            Some(42),
        );
        assert!(bounded.is_queue_seq_gated(1));
        assert!(bounded.is_queue_seq_gated(42));
        assert!(!bounded.is_queue_seq_gated(43));

        // Legacy gate without `max_paused_queue_seq` fails closed on every queued seq.
        let legacy = QueueResumeGateRecord::armed(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_010_000,
            None,
            UninstallWorkSummary::default(),
        );
        assert!(legacy.is_queue_seq_gated(1));
        assert!(legacy.is_queue_seq_gated(999_999));
    }

    #[test]
    fn format_uptime_compact_renders_seconds_minutes_hours_days() {
        assert_eq!(format_uptime_compact(0), "0s");
        assert_eq!(format_uptime_compact(45_900), "45s");
        assert_eq!(format_uptime_compact(135_000), "2m 15s");
        assert_eq!(format_uptime_compact(3_725_000), "1h 2m 5s");
        assert_eq!(format_uptime_compact(90_120_000), "1d 1h 2m");
    }
}
