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

/// Escape text safely for XML element content (e.g. Apple LaunchAgent property lists).
pub fn escape_xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Escape an executable path for a double-quoted systemd `ExecStart=` argument.
/// Rejects empty strings, NUL bytes, newlines, and control characters fail-closed.
pub fn escape_systemd_exec_arg(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("systemd ExecStart executable path must not be empty".to_string());
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(
            "systemd ExecStart executable path must not contain newlines or control characters"
                .to_string(),
        );
    }
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Reject batch-file control/injection metacharacters in paths embedded into `patmat-daemon.cmd`.
pub fn validate_windows_cmd_path(path: &str) -> Result<(), String> {
    if path.trim().is_empty() {
        return Err("Windows executable or install path must not be empty".to_string());
    }
    if let Some(ch) = path
        .chars()
        .find(|c| c.is_control() || matches!(c, '"' | '&' | '|' | '<' | '>' | '^' | '%' | '!'))
    {
        return Err(format!(
            "refusing unsafe character {:?} in Windows startup launcher path '{path}'",
            ch
        ));
    }
    Ok(())
}

/// Parsed `KeepAlive` policy extracted from an Apple XML LaunchAgent plist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchdKeepAlivePolicy {
    /// `<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>` (safe manual stop).
    RestartOnFailureOnly,
    /// `<key>KeepAlive</key><true/>` (unsafe: would relaunch immediately after manual stop).
    AlwaysTrue,
    /// Missing, non-dict, or invalid `SuccessfulExit` boolean.
    UnsupportedOrInvalid(String),
}

/// Structured fields extracted by strict bounded parsing of a macOS LaunchAgent XML plist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLaunchdPlist {
    pub has_version_1_0: bool,
    pub label: Option<String>,
    pub program_arguments: Option<Vec<String>>,
    pub run_at_load: Option<bool>,
    pub run_at_load_malformed: bool,
    pub keep_alive: LaunchdKeepAlivePolicy,
}

const MAX_PLIST_BYTES: usize = 256 * 1024;
const MAX_PLIST_DEPTH: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
enum PlistValue {
    Bool(bool),
    String(String),
    Scalar,
    Array(Vec<PlistValue>),
    Dict(Vec<(String, PlistValue)>),
}

struct PlistParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> PlistParser<'a> {
    fn new(raw: &'a str) -> Self {
        let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        Self {
            src: stripped,
            pos: 0,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            let r = self.rest();
            let trimmed_len = r.len() - r.trim_start().len();
            self.pos += trimmed_len;
            if self.rest().starts_with("<!--") {
                let after_open = &self.rest()[4..];
                let Some(end_idx) = after_open.find("-->") else {
                    return Err("unterminated XML comment in plist".to_string());
                };
                self.pos += 4 + end_idx + 3;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn skip_prolog(&mut self) -> Result<(), String> {
        loop {
            self.skip_ws_and_comments()?;
            if self.rest().starts_with("<?") {
                let after = &self.rest()[2..];
                let Some(end_idx) = after.find("?>") else {
                    return Err("unterminated XML processing instruction in plist".to_string());
                };
                self.pos += 2 + end_idx + 2;
                continue;
            }
            if self.rest().starts_with("<!DOCTYPE") {
                let after = &self.rest()[9..];
                let Some(end_idx) = after.find('>') else {
                    return Err("unterminated XML DOCTYPE declaration in plist".to_string());
                };
                self.pos += 9 + end_idx + 1;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn read_tag(&mut self) -> Result<&'a str, String> {
        self.skip_ws_and_comments()?;
        if !self.rest().starts_with('<') {
            return Err("expected XML tag '<' in plist".to_string());
        }
        let after = &self.rest()[1..];
        let Some(end_idx) = after.find('>') else {
            return Err("unterminated XML tag in plist".to_string());
        };
        let inside = &after[..end_idx];
        if inside.contains('<') {
            return Err("malformed nested '<' inside XML tag in plist".to_string());
        }
        self.pos += 1 + end_idx + 1;
        Ok(inside.trim())
    }

    fn read_text_until_close(&mut self, expected_close: &str) -> Result<String, String> {
        let close_tag = format!("</{expected_close}>");
        let Some(end_idx) = self.rest().find(&close_tag) else {
            return Err(format!("missing closing tag {close_tag} in plist"));
        };
        let raw_text = &self.rest()[..end_idx];
        if raw_text.contains('<') || raw_text.contains('>') {
            return Err(format!(
                "unexpected markup inside <{expected_close}> element in plist"
            ));
        }
        self.pos += end_idx + close_tag.len();
        unescape_xml_text(raw_text)
    }

    fn parse_dict(&mut self, depth: usize) -> Result<Vec<(String, PlistValue)>, String> {
        if depth > MAX_PLIST_DEPTH {
            return Err("plist nesting exceeds maximum depth".to_string());
        }
        let mut entries: Vec<(String, PlistValue)> = Vec::new();
        loop {
            let tag = self.read_tag()?;
            if tag == "/dict" {
                return Ok(entries);
            }
            if tag != "key" {
                return Err(format!(
                    "expected <key> or </dict> inside plist <dict>, found <{tag}>"
                ));
            }
            let key = self.read_text_until_close("key")?;
            if entries.iter().any(|(k, _)| k == &key) {
                return Err(format!("duplicate key '{key}' in plist <dict>"));
            }
            let val = self.parse_value(depth + 1)?;
            entries.push((key, val));
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Vec<PlistValue>, String> {
        if depth > MAX_PLIST_DEPTH {
            return Err("plist nesting exceeds maximum depth".to_string());
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.rest().starts_with("</array>") {
                self.pos += "</array>".len();
                return Ok(items);
            }
            items.push(self.parse_value(depth + 1)?);
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<PlistValue, String> {
        if depth > MAX_PLIST_DEPTH {
            return Err("plist nesting exceeds maximum depth".to_string());
        }
        let tag = self.read_tag()?;
        match tag {
            "true/" | "true /" => Ok(PlistValue::Bool(true)),
            "false/" | "false /" => Ok(PlistValue::Bool(false)),
            "string/" | "string /" => Ok(PlistValue::String(String::new())),
            "string" => Ok(PlistValue::String(self.read_text_until_close("string")?)),
            "integer" | "real" | "date" | "data" => {
                let _ = self.read_text_until_close(tag)?;
                Ok(PlistValue::Scalar)
            }
            "integer/" | "integer /" | "real/" | "real /" | "date/" | "date /" | "data/"
            | "data /" => Ok(PlistValue::Scalar),
            "array/" | "array /" => Ok(PlistValue::Array(Vec::new())),
            "array" => Ok(PlistValue::Array(self.parse_array(depth + 1)?)),
            "dict/" | "dict /" => Ok(PlistValue::Dict(Vec::new())),
            "dict" => Ok(PlistValue::Dict(self.parse_dict(depth + 1)?)),
            other => Err(format!(
                "unsupported or malformed plist value tag <{other}>"
            )),
        }
    }
}

fn unescape_xml_text(raw: &str) -> Result<String, String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            return Err("unterminated XML entity in plist text".to_string());
        };
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                if let Some(num) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    let cp = u32::from_str_radix(num, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .ok_or_else(|| format!("invalid XML hex entity '&{entity};'"))?;
                    out.push(cp);
                } else if let Some(num) = entity.strip_prefix('#') {
                    let cp = num
                        .parse::<u32>()
                        .ok()
                        .and_then(char::from_u32)
                        .ok_or_else(|| format!("invalid XML numeric entity '&{entity};'"))?;
                    out.push(cp);
                } else {
                    return Err(format!("unsupported XML entity '&{entity};' in plist"));
                }
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Strictly parse the top-level `<dict>` of an Apple XML LaunchAgent plist without pulling in an
/// external XML dependency. Rejects unrecognizable structure, non-boolean `RunAtLoad`, and
/// malformed/truncated XML so passive diagnostics report `Degraded` rather than guessing.
pub fn parse_launchd_plist_policy(raw: &str) -> Result<ParsedLaunchdPlist, String> {
    if raw.len() > MAX_PLIST_BYTES {
        return Err(format!(
            "launchd plist exceeds maximum size ({MAX_PLIST_BYTES} bytes)"
        ));
    }
    let mut parser = PlistParser::new(raw);
    parser.skip_prolog()?;
    let root_tag = parser.read_tag()?;
    let has_version_1_0 = match root_tag {
        "plist" => false,
        other => {
            if !other.starts_with("plist")
                || !other
                    .as_bytes()
                    .get(5)
                    .is_some_and(|b| b.is_ascii_whitespace())
            {
                return Err(format!(
                    "launchd plist root tag must be <plist>, found <{other}>"
                ));
            }
            let attrs = other[5..].trim();
            attrs == "version=\"1.0\"" || attrs == "version='1.0'"
        }
    };

    let dict_tag = parser.read_tag()?;
    let entries = match dict_tag {
        "dict" => parser.parse_dict(0)?,
        "dict/" | "dict /" => Vec::new(),
        other => {
            return Err(format!(
                "launchd plist root must contain a top-level <dict>, found <{other}>"
            ));
        }
    };

    let close_plist = parser.read_tag()?;
    if close_plist != "/plist" {
        return Err(format!(
            "expected closing </plist> tag, found <{close_plist}>"
        ));
    }
    parser.skip_ws_and_comments()?;
    if !parser.rest().is_empty() {
        return Err("unexpected trailing content after </plist>".to_string());
    }

    let find_key = |name: &str| -> Option<&PlistValue> {
        entries.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    };

    let label = match find_key("Label") {
        Some(PlistValue::String(s)) => Some(s.clone()),
        _ => None,
    };

    let program_arguments = match find_key("ProgramArguments") {
        Some(PlistValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            let mut all_strings = true;
            for item in items {
                if let PlistValue::String(s) = item {
                    out.push(s.clone());
                } else {
                    all_strings = false;
                    break;
                }
            }
            all_strings.then_some(out)
        }
        _ => None,
    };

    let (run_at_load, run_at_load_malformed) = match find_key("RunAtLoad") {
        Some(PlistValue::Bool(b)) => (Some(*b), false),
        Some(_) => (None, true),
        None => (None, false),
    };

    let keep_alive = match find_key("KeepAlive") {
        Some(PlistValue::Bool(true)) => LaunchdKeepAlivePolicy::AlwaysTrue,
        Some(PlistValue::Bool(false)) => LaunchdKeepAlivePolicy::UnsupportedOrInvalid(
            "KeepAlive is false instead of SuccessfulExit=false".to_string(),
        ),
        Some(PlistValue::Dict(ka_entries)) => {
            match ka_entries
                .iter()
                .find(|(k, _)| k == "SuccessfulExit")
                .map(|(_, v)| v)
            {
                Some(PlistValue::Bool(false)) => LaunchdKeepAlivePolicy::RestartOnFailureOnly,
                Some(PlistValue::Bool(true)) => LaunchdKeepAlivePolicy::UnsupportedOrInvalid(
                    "KeepAlive.SuccessfulExit must be <false/>, found <true/>".to_string(),
                ),
                Some(_) => LaunchdKeepAlivePolicy::UnsupportedOrInvalid(
                    "KeepAlive.SuccessfulExit is not a boolean".to_string(),
                ),
                None => LaunchdKeepAlivePolicy::UnsupportedOrInvalid(
                    "KeepAlive dict is missing SuccessfulExit=false".to_string(),
                ),
            }
        }
        Some(_) => LaunchdKeepAlivePolicy::UnsupportedOrInvalid(
            "KeepAlive has unsupported value type".to_string(),
        ),
        None => {
            LaunchdKeepAlivePolicy::UnsupportedOrInvalid("KeepAlive key is missing".to_string())
        }
    };

    Ok(ParsedLaunchdPlist {
        has_version_1_0,
        label,
        program_arguments,
        run_at_load,
        run_at_load_malformed,
        keep_alive,
    })
}

impl ServiceUnitPolicy {
    /// Fallible, escaping-enforced renderer shared with platform renderers so invalid paths can
    /// never inject XML, systemd directives, or Windows batch metacharacters into unit previews.
    pub fn try_render_unit_preview(
        &self,
        platform: TargetPlatform,
        executable_path: &str,
    ) -> Result<String, String> {
        match platform.service_manager_kind() {
            ServiceManagerKind::Launchd => {
                if executable_path.is_empty() || executable_path.chars().any(|c| c.is_control()) {
                    return Err(
                        "launchd ProgramArguments executable path must be non-empty and contain no control characters"
                            .to_string(),
                    );
                }
                let exe_escaped = escape_xml_text(executable_path);
                let run_at_load = if self.run_at_login { "true" } else { "false" };
                Ok(format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key><string>com.patmat.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe_escaped}</string>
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
                ))
            }
            ServiceManagerKind::SystemdUser => {
                let exe_escaped = escape_systemd_exec_arg(executable_path)?;
                let wanted = if self.run_at_login {
                    "\n[Install]\nWantedBy=default.target"
                } else {
                    ""
                };
                Ok(format!(
                    "[Unit]\nDescription=patmat per-user resident collaboration daemon\nAfter=default.target\n\n[Service]\nType=simple\nExecStart=\"{exe_escaped}\" daemon run --login-autostart\nRestart=on-failure\nRestartSec=2\nSuccessExitStatus=0\nUMask=0077\nKillMode=process\nTimeoutStopSec=65{wanted}"
                ))
            }
            ServiceManagerKind::WindowsLoginItem => {
                validate_windows_cmd_path(executable_path)?;
                if self.run_at_login {
                    Ok(format!(
                        "@echo off\r\nREM patmat per-user daemon login item (exits 0 on manual stop; no crash-loop override)\r\nstart \"\" /B \"{executable_path}\" daemon run --login-autostart\r\n"
                    ))
                } else {
                    Ok(
                        "@echo off\r\nREM patmat-login-autostart: disabled\r\nREM Login auto-start disabled (--no-login-autostart); daemon starts on demand.\r\n"
                            .to_string(),
                    )
                }
            }
        }
    }

    /// Render a deterministic, credential-free preview of the target platform's service unit
    /// configuration for `install --dry-run` and platform registration tickets (#49/#50/#51).
    ///
    /// Invalid executable paths (control characters, Windows cmd metacharacters) are never
    /// embedded unescaped into preview output.
    pub fn render_unit_preview(&self, platform: TargetPlatform, executable_path: &str) -> String {
        match self.try_render_unit_preview(platform, executable_path) {
            Ok(rendered) => rendered,
            Err(reason) => {
                let safe_reason: String = reason
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect();
                match platform.service_manager_kind() {
                    ServiceManagerKind::Launchd => {
                        format!(
                            "<!-- invalid launchd executable path rejected: {} -->",
                            escape_xml_text(&safe_reason)
                        )
                    }
                    ServiceManagerKind::SystemdUser => {
                        format!("# invalid systemd ExecStart path rejected: {safe_reason}")
                    }
                    ServiceManagerKind::WindowsLoginItem => {
                        "@echo off\r\nREM invalid Windows startup launcher path rejected\r\n"
                            .to_string()
                    }
                }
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

fn sanitize_last_daemon_error_line(raw: &str, max_chars: usize) -> String {
    // Keep strictly the first line BEFORE delegating to `sanitize_persisted_error_message` so
    // subsequent lines (which could carry sensitive screen/log context) are never merged onto
    // line 1, while stripping full ANSI CSI/OSC escapes and control characters (S3 / FIX-11).
    let first_line = raw
        .split(['\n', '\r', '\u{0085}', '\u{2028}', '\u{2029}'])
        .next()
        .unwrap_or("");
    let cleaned = crate::error::sanitize_persisted_error_message(first_line);
    cleaned.trim().chars().take(max_chars).collect()
}

impl LastDaemonError {
    /// Construct a sanitized, single-line, length-clamped redacted error summary (S3 / FIX-11).
    pub fn redacted(
        timestamp_ms: i64,
        code: impl Into<String>,
        stage: Option<String>,
        method: Option<String>,
        raw_summary: &str,
        next_step: Option<String>,
    ) -> Self {
        let cleaned_summary = sanitize_last_daemon_error_line(raw_summary, 240);
        let summary = if cleaned_summary.is_empty() {
            "daemon reported an error".to_string()
        } else {
            cleaned_summary
        };
        let raw_code = code.into();
        let cleaned_code = sanitize_last_daemon_error_line(&raw_code, 120);
        let code = if cleaned_code.is_empty() {
            "daemon_error".to_string()
        } else {
            cleaned_code
        };
        let stage = stage
            .map(|s| sanitize_last_daemon_error_line(&s, 120))
            .filter(|s| !s.is_empty());
        let method = method
            .map(|s| sanitize_last_daemon_error_line(&s, 120))
            .filter(|s| !s.is_empty());
        let next_step = next_step
            .map(|s| sanitize_last_daemon_error_line(&s, 240))
            .filter(|s| !s.is_empty());
        Self {
            timestamp_ms,
            code,
            stage,
            method,
            summary,
            next_step,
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
            (Some(stopped_sess), Some(cur_sess)) => {
                if stopped_sess == cur_sess {
                    return true;
                }
                // Backwards compatibility across macOS v0.1/v0.2 upgrade within the same boot:
                // legacy bare `<boot_uuid>` matches `"macos:<boot_uuid>:<audit_sid>"` or
                // `"macos:<boot_uuid>"` so upgrading the binary never spuriously un-pauses a
                // manual stop within the same login session (P7 / FIX-12).
                if !stopped_sess.contains(':') {
                    let prefix = format!("macos:{stopped_sess}:");
                    let bare = format!("macos:{stopped_sess}");
                    if cur_sess.starts_with(&prefix) || cur_sess == bare {
                        return true;
                    }
                }
                false
            }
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

fn deserialize_non_negative_opt_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<i64>::deserialize(deserializer)?;
    if let Some(seq) = value {
        if seq < 0 {
            return Err(serde::de::Error::custom(format!(
                "sequence cutoff must be non-negative (>= 0), got {seq}"
            )));
        }
    }
    Ok(value)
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
    /// Monotonic `delivery_queue.seq` upper bound captured when this gate was armed:
    /// - `Some(0)`: confirmed empty queue at uninstall time; all new queued items (`seq > 0`)
    ///   dispatch immediately without requiring confirmation.
    /// - `Some(n)` (`n > 0`): old pre-uninstall/reinstall queued items (`seq <= n`) stay paused
    ///   until explicit user confirmation while brand-new items (`seq > n`) on unblocked targets
    ///   continue delivering normally.
    /// - `None`: legacy or conservative fail-closed gate without a verified cutoff; ALL `queued`
    ///   items stay paused until explicit user confirmation.
    /// - Negative values (`< 0`) are semantically invalid and rejected fail-closed at load time.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_negative_opt_i64"
    )]
    pub max_paused_queue_seq: Option<i64>,
    /// Monotonic `notification_jobs.seq` upper bound captured independently of
    /// `delivery_queue.seq` when this gate was armed (FIX-05 × FIX-10):
    /// - `Some(0)`: confirmed empty `notification_jobs` (or pre-v6 schema without the table) at
    ///   uninstall time; all new notification jobs (`seq > 0`) deliver immediately without
    ///   requiring confirmation.
    /// - `Some(n)` (`n > 0`): old pre-uninstall/reinstall notification jobs (`seq <= n`) stay
    ///   paused until explicit user confirmation while brand-new notification jobs (`seq > n`)
    ///   on unpaused targets continue delivering normally.
    /// - `None`: legacy gate file (omitting this field) or conservative fail-closed gate without
    ///   a verified notification cutoff; ALL `pending` notification jobs stay paused until
    ///   explicit user confirmation.
    /// - Negative values (`< 0`) are semantically invalid and rejected fail-closed at load time.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_negative_opt_i64"
    )]
    pub max_paused_notification_seq: Option<i64>,
    /// Count of `pending` v6 `notification_jobs` captured when this gate was armed (`None` on
    /// legacy gate files or incomplete/unreadable snapshots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_notification_count: Option<usize>,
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
        Self::armed_with_cutoffs(
            reason,
            now_ms,
            source_version,
            pending_snapshot,
            None,
            None,
            None,
        )
    }

    pub fn armed_with_cutoff(
        reason: QueuePauseReason,
        now_ms: i64,
        source_version: Option<String>,
        pending_snapshot: UninstallWorkSummary,
        max_paused_queue_seq: Option<i64>,
    ) -> Self {
        Self::armed_with_cutoffs(
            reason,
            now_ms,
            source_version,
            pending_snapshot,
            max_paused_queue_seq,
            None,
            None,
        )
    }

    pub fn armed_with_cutoffs(
        reason: QueuePauseReason,
        now_ms: i64,
        source_version: Option<String>,
        pending_snapshot: UninstallWorkSummary,
        max_paused_queue_seq: Option<i64>,
        max_paused_notification_seq: Option<i64>,
        pending_notification_count: Option<usize>,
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
            max_paused_notification_seq,
            pending_notification_count,
            confirmed_at_ms: None,
            confirmed_by: None,
        }
    }

    /// Validate semantic invariants of a loaded or constructed gate record (FIX-21).
    ///
    /// Rejects negative `max_paused_queue_seq` or `max_paused_notification_seq` cutoffs because
    /// SQLite `AUTOINCREMENT` sequences start at `1` (`Some(0)` means confirmed-empty); a negative
    /// cutoff would otherwise evaluate `seq <= max_seq` as false and fail open.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(seq) = self.max_paused_queue_seq {
            if seq < 0 {
                return Err(format!(
                    "invalid queue-resume-gate cutoff: max_paused_queue_seq ({seq}) must be >= 0"
                ));
            }
        }
        if let Some(seq) = self.max_paused_notification_seq {
            if seq < 0 {
                return Err(format!(
                    "invalid queue-resume-gate cutoff: max_paused_notification_seq ({seq}) must be >= 0"
                ));
            }
        }
        Ok(())
    }

    /// Effective `delivery_queue.seq` pause cutoff for store/daemon checks:
    /// - `None`: gate is not paused (allow all).
    /// - `Some(Some(0))`: confirmed empty `delivery_queue` (allow all `seq > 0`).
    /// - `Some(Some(n))` (`n > 0`): pause `seq <= n`, allow `seq > n`.
    /// - `Some(None)`: legacy/incomplete/invalid-negative fail-closed gate (pause all queued rows).
    pub fn paused_queue_cutoff(&self) -> Option<Option<i64>> {
        self.paused
            .then(|| self.max_paused_queue_seq.filter(|&seq| seq >= 0))
    }

    /// Effective independent `notification_jobs.seq` pause cutoff for FIX-05 × FIX-10 checks
    /// (matching `patmat_store::is_notification_seq_gated` and
    /// `Store::{preview,prepare}_notification_resume_eligibility`):
    /// - `None`: gate is not paused (allow all).
    /// - `Some(Some(0))`: confirmed empty `notification_jobs` (or pre-v6 schema without the table)
    ///   at uninstall time; allow all `seq > 0`.
    /// - `Some(Some(n))` (`n > 0`): pause `seq <= n`, allow `seq > n`.
    /// - `Some(None)`: legacy gate file omitting `max_paused_notification_seq` or
    ///   incomplete/invalid-negative fail-closed gate; pause ALL `pending` notification jobs.
    pub fn paused_notification_cutoff(&self) -> Option<Option<i64>> {
        self.paused
            .then(|| self.max_paused_notification_seq.filter(|&seq| seq >= 0))
    }

    /// True if a `delivery_queue` row with `seq` is held back by this pause gate.
    pub fn is_queue_seq_gated(&self, seq: i64) -> bool {
        match self.paused_queue_cutoff() {
            None => false,
            Some(Some(max_seq)) if max_seq >= 0 => seq <= max_seq,
            // Legacy/manual/invalid-negative gate without valid cutoff -> fail closed on all queued items.
            Some(None) | Some(Some(_)) => true,
        }
    }

    /// True if a `notification_jobs` row with `seq` is held back by this pause gate.
    pub fn is_notification_seq_gated(&self, seq: i64) -> bool {
        match self.paused_notification_cutoff() {
            None => false,
            Some(Some(max_seq)) if max_seq >= 0 => seq <= max_seq,
            // Legacy/incomplete/invalid-negative gate -> fail closed on all notifications.
            Some(None) | Some(Some(_)) => true,
        }
    }

    /// True when this gate was armed on a confirmed-empty `delivery_queue` (`cutoff == Some(0)`).
    pub fn is_confirmed_empty_queue(&self) -> bool {
        self.paused && self.max_paused_queue_seq == Some(0)
    }

    /// True when this gate was armed on a confirmed-empty `notification_jobs` set
    /// (`max_paused_notification_seq == Some(0)` and zero captured pending notifications).
    pub fn is_confirmed_empty_notifications(&self) -> bool {
        self.paused
            && self.max_paused_notification_seq == Some(0)
            && self.pending_notification_count.unwrap_or(0) == 0
    }

    /// True when BOTH `delivery_queue` AND `notification_jobs` were confirmed empty at gate arm
    /// time (`max_paused_queue_seq == Some(0)` AND `max_paused_notification_seq == Some(0)` with
    /// zero pending notifications).
    pub fn is_confirmed_empty_all(&self) -> bool {
        self.is_confirmed_empty_queue() && self.is_confirmed_empty_notifications()
    }

    /// True when this gate is armed and can actually hold back old `delivery_queue` rows
    /// (`max_paused_queue_seq == None` fail-closed, invalid `< 0`, OR `Some(n)` with `n > 0`).
    /// SQLite `AUTOINCREMENT` assigns `seq >= 1`, so `Some(0)` confirms zero old queued rows.
    pub fn has_gated_old_queue(&self) -> bool {
        if !self.paused {
            return false;
        }
        match self.max_paused_queue_seq {
            Some(max_seq) if max_seq >= 0 => max_seq > 0,
            None | Some(_) => true,
        }
    }

    /// True when this gate is armed and can hold back old `notification_jobs` rows
    /// (`max_paused_notification_seq == None` fail-closed, invalid `< 0`, `Some(n)` with `n > 0`,
    /// or non-zero captured `pending_notification_count`).
    /// SQLite `AUTOINCREMENT` assigns `seq >= 1`, so `Some(0)` with 0 pending confirms zero old
    /// notification jobs.
    pub fn has_gated_old_notifications(&self) -> bool {
        if !self.paused {
            return false;
        }
        match self.max_paused_notification_seq {
            Some(max_seq) if max_seq >= 0 => {
                max_seq > 0 || self.pending_notification_count.unwrap_or(0) > 0
            }
            None | Some(_) => true,
        }
    }

    /// True when this gate has actual pending old queue items, gated/unknown old notifications,
    /// or captured active work awaiting confirmation (treats a clean empty uninstall with
    /// `max_paused_queue_seq == Some(0)` AND `max_paused_notification_seq == Some(0)` and zero
    /// captured active/pending work as requiring no manual resume confirmation, while preserving
    /// fail-closed behavior for any legacy `None` cutoff or non-empty pending notification).
    pub fn has_pending_old_work_to_confirm(&self) -> bool {
        self.paused
            && (self.has_gated_old_queue()
                || self.has_gated_old_notifications()
                || self.pending_snapshot.has_blocking_work()
                || self.pending_notification_count.unwrap_or(0) > 0)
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
    fn service_unit_preview_escapes_xml_systemd_and_validates_windows_cmd_paths() {
        let policy = ServiceUnitPolicy::default();

        // Launchd XML escaping (& < > " ')
        let plist = policy.render_unit_preview(
            TargetPlatform::MacosArm64,
            "/opt/a&b/<c>\"d\"/'e'/patmat-rs",
        );
        assert!(plist.contains("/opt/a&amp;b/&lt;c&gt;&quot;d&quot;/&apos;e&apos;/patmat-rs"));
        let parsed = parse_launchd_plist_policy(&plist).unwrap();
        assert_eq!(parsed.label.as_deref(), Some("com.patmat.daemon"));
        assert_eq!(parsed.run_at_load, Some(true));
        assert_eq!(
            parsed.keep_alive,
            LaunchdKeepAlivePolicy::RestartOnFailureOnly
        );
        assert_eq!(
            parsed.program_arguments.as_deref(),
            Some(
                &[
                    "/opt/a&b/<c>\"d\"/'e'/patmat-rs".to_string(),
                    "daemon".to_string(),
                    "run".to_string(),
                    "--login-autostart".to_string(),
                ][..]
            )
        );
        assert!(
            policy
                .try_render_unit_preview(TargetPlatform::MacosArm64, "/opt/bin\n<true/>")
                .is_err()
        );

        // Systemd ExecStart quoting, backslash, and specifier (%) escaping + newline rejection
        let sd = policy.render_unit_preview(
            TargetPlatform::LinuxX64,
            r#"/opt/100%/"quoted"\bin/patmat-rs"#,
        );
        assert!(sd.contains(
            r#"ExecStart="/opt/100%%/\"quoted\"\\bin/patmat-rs" daemon run --login-autostart"#
        ));
        assert!(
            policy
                .try_render_unit_preview(
                    TargetPlatform::LinuxX64,
                    "/opt/bin/patmat-rs\nRestart=always"
                )
                .is_err()
        );
        let rejected_sd = policy.render_unit_preview(
            TargetPlatform::LinuxX64,
            "/opt/bin/patmat-rs\nRestart=always",
        );
        assert!(!rejected_sd.contains("ExecStart="));
        assert!(!rejected_sd.contains("\nRestart=always"));

        // Windows cmd path metacharacter rejection + disabled preview
        for unsafe_path in [
            r"C:\patmat&calc\patmat-rs.exe",
            r"C:\patmat|evil\patmat-rs.exe",
            r"C:\patmat%TEMP%\patmat-rs.exe",
            "C:\\patmat\r\ncalc.exe",
        ] {
            assert!(
                policy
                    .try_render_unit_preview(TargetPlatform::WindowsX64, unsafe_path)
                    .is_err(),
                "expected rejection for {unsafe_path:?}"
            );
            let rejected = policy.render_unit_preview(TargetPlatform::WindowsX64, unsafe_path);
            assert!(!rejected.contains("start \"\" /B"));
        }
        let disabled_win = ServiceUnitPolicy {
            run_at_login: false,
            ..ServiceUnitPolicy::default()
        }
        .render_unit_preview(TargetPlatform::WindowsX64, r"C:\patmat\bin\patmat-rs.exe");
        assert!(disabled_win.contains("patmat-login-autostart: disabled"));
        assert!(!disabled_win.contains("start \"\" /B"));
    }

    #[test]
    fn launchd_plist_parser_binds_run_at_load_and_rejects_ambiguous_or_malformed_xml() {
        // RunAtLoad=false paired with an unrelated <true/> MUST parse as run_at_load=Some(false).
        let disabled_with_other_true = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key><string>com.patmat.daemon</string>
  <key>AbandonProcessGroup</key>
  <true/>
  <key>RunAtLoad</key>
  <false/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
</dict>
</plist>"#;
        let parsed = parse_launchd_plist_policy(disabled_with_other_true).unwrap();
        assert_eq!(parsed.run_at_load, Some(false));
        assert!(!parsed.run_at_load_malformed);
        assert_eq!(
            parsed.keep_alive,
            LaunchdKeepAlivePolicy::RestartOnFailureOnly
        );

        // Non-boolean RunAtLoad -> malformed.
        let bad_run_at_load = r#"<plist version="1.0"><dict>
          <key>Label</key><string>com.patmat.daemon</string>
          <key>RunAtLoad</key><string>true</string>
          <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
        </dict></plist>"#;
        let parsed_bad = parse_launchd_plist_policy(bad_run_at_load).unwrap();
        assert_eq!(parsed_bad.run_at_load, None);
        assert!(parsed_bad.run_at_load_malformed);

        // KeepAlive.SuccessfulExit=true -> NOT RestartOnFailureOnly.
        let bad_keepalive = r#"<plist version="1.0"><dict>
          <key>Label</key><string>com.patmat.daemon</string>
          <key>RunAtLoad</key><true/>
          <key>KeepAlive</key><dict><key>SuccessfulExit</key><true/></dict>
        </dict></plist>"#;
        let parsed_ka = parse_launchd_plist_policy(bad_keepalive).unwrap();
        assert!(matches!(
            parsed_ka.keep_alive,
            LaunchdKeepAlivePolicy::UnsupportedOrInvalid(_)
        ));

        // Truncated / malformed XML -> Err.
        assert!(parse_launchd_plist_policy("<plist><dict><key>RunAtLoad</key><true/>").is_err());
        assert!(parse_launchd_plist_policy("not xml at all").is_err());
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
        assert!(legacy.has_gated_old_queue());
        assert!(legacy.has_pending_old_work_to_confirm());
        assert!(!legacy.is_confirmed_empty_queue());
    }

    #[test]
    fn queue_resume_gate_three_state_cutoff_semantics_and_legacy_json_compat() {
        // 1. Confirmed-empty queue AND notifications (`Some(0)`, `Some(0)`) allow all valid new
        //    `seq > 0` without manual confirmation.
        let empty_gate = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_020_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary::default(),
            Some(0),
            Some(0),
            Some(0),
        );
        assert!(empty_gate.paused);
        assert!(empty_gate.is_confirmed_empty_queue());
        assert!(empty_gate.is_confirmed_empty_notifications());
        assert!(empty_gate.is_confirmed_empty_all());
        assert_eq!(empty_gate.paused_queue_cutoff(), Some(Some(0)));
        assert_eq!(empty_gate.paused_notification_cutoff(), Some(Some(0)));
        assert!(!empty_gate.has_gated_old_queue());
        assert!(!empty_gate.has_gated_old_notifications());
        assert!(!empty_gate.has_pending_old_work_to_confirm());
        assert!(!empty_gate.is_queue_seq_gated(1));
        assert!(!empty_gate.is_queue_seq_gated(5_001));
        assert!(!empty_gate.is_notification_seq_gated(1));
        assert!(!empty_gate.is_notification_seq_gated(5_001));

        // Confirmed-empty queues paired with active non-queue work (e.g. exec handle)
        // still allow new queue/notification seq > 0 while reporting pending active work until confirmed.
        let empty_q_with_running = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_020_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary {
                running_count: 1,
                ..UninstallWorkSummary::default()
            },
            Some(0),
            Some(0),
            Some(0),
        );
        assert!(!empty_q_with_running.is_queue_seq_gated(1));
        assert!(!empty_q_with_running.is_notification_seq_gated(1));
        assert!(!empty_q_with_running.has_gated_old_queue());
        assert!(!empty_q_with_running.has_gated_old_notifications());
        assert!(empty_q_with_running.has_pending_old_work_to_confirm());

        // 2. Bounded queue cutoff `Some(10)` with confirmed-empty notifications `Some(0)`:
        //    gates queue `seq <= 10`, allows queue `seq > 10` AND all new notifications `seq >= 1`.
        let bounded = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_020_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary::default(),
            Some(10),
            Some(0),
            Some(0),
        );
        assert!(!bounded.is_confirmed_empty_queue());
        assert!(bounded.is_confirmed_empty_notifications());
        assert!(!bounded.is_confirmed_empty_all());
        assert!(bounded.has_gated_old_queue());
        assert!(!bounded.has_gated_old_notifications());
        assert!(bounded.has_pending_old_work_to_confirm());
        assert!(bounded.is_queue_seq_gated(10));
        assert!(!bounded.is_queue_seq_gated(11));
        assert!(!bounded.is_notification_seq_gated(1));

        // 3. Legacy JSON lacking BOTH `max_paused_queue_seq` and `max_paused_notification_seq`
        //    deserializes both as `None` and stays fail-closed on queues AND notifications.
        let legacy_json = r#"{
            "schema_version": 1,
            "paused": true,
            "reason": "uninstall_preserved_data",
            "paused_at_ms": 1700000020000,
            "requires_user_confirmation": true,
            "unknown_deliveries_remain_isolated": true,
            "pending_snapshot": {
                "running_count": 0,
                "queued_count": 0,
                "delivery_unknown_count": 0,
                "source": "legacy"
            }
        }"#;
        let parsed_legacy: QueueResumeGateRecord = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed_legacy.max_paused_queue_seq, None);
        assert_eq!(parsed_legacy.max_paused_notification_seq, None);
        assert_eq!(parsed_legacy.pending_notification_count, None);
        assert_eq!(parsed_legacy.paused_queue_cutoff(), Some(None));
        assert_eq!(parsed_legacy.paused_notification_cutoff(), Some(None));
        assert!(parsed_legacy.is_queue_seq_gated(1));
        assert!(parsed_legacy.is_queue_seq_gated(100_000));
        assert!(parsed_legacy.is_notification_seq_gated(1));
        assert!(parsed_legacy.is_notification_seq_gated(100_000));
        assert!(parsed_legacy.has_gated_old_queue());
        assert!(parsed_legacy.has_gated_old_notifications());
        assert!(parsed_legacy.has_pending_old_work_to_confirm());
        assert!(!parsed_legacy.is_confirmed_empty_queue());
        assert!(!parsed_legacy.is_confirmed_empty_notifications());
    }

    #[test]
    fn queue_resume_gate_independent_notification_cutoff_mixed_and_legacy_compat() {
        // 1. Legacy pre-FIX-10 gate with `max_paused_queue_seq: 0` but omitting
        //    `max_paused_notification_seq`: queue is confirmed empty, notifications FAIL CLOSED!
        let legacy_queue_only_json = r#"{
            "schema_version": 1,
            "paused": true,
            "reason": "uninstall_preserved_data",
            "paused_at_ms": 1700000030000,
            "requires_user_confirmation": true,
            "unknown_deliveries_remain_isolated": true,
            "pending_snapshot": {
                "running_count": 0,
                "queued_count": 0,
                "delivery_unknown_count": 0,
                "source": "legacy_v5"
            },
            "max_paused_queue_seq": 0
        }"#;
        let legacy_q0: QueueResumeGateRecord =
            serde_json::from_str(legacy_queue_only_json).unwrap();
        assert_eq!(legacy_q0.max_paused_queue_seq, Some(0));
        assert_eq!(legacy_q0.max_paused_notification_seq, None);
        assert_eq!(legacy_q0.pending_notification_count, None);
        assert_eq!(legacy_q0.paused_queue_cutoff(), Some(Some(0)));
        assert_eq!(legacy_q0.paused_notification_cutoff(), Some(None));
        assert!(legacy_q0.is_confirmed_empty_queue());
        assert!(!legacy_q0.is_confirmed_empty_notifications());
        assert!(!legacy_q0.is_confirmed_empty_all());
        assert!(!legacy_q0.is_queue_seq_gated(1));
        assert!(legacy_q0.is_notification_seq_gated(1));
        assert!(legacy_q0.is_notification_seq_gated(999_999));
        assert!(!legacy_q0.has_gated_old_queue());
        assert!(legacy_q0.has_gated_old_notifications());
        assert!(legacy_q0.has_pending_old_work_to_confirm());

        // Single-cutoff legacy constructor `armed_with_cutoff(..., Some(0))` preserves the exact
        // same fail-closed notification semantics.
        let ctor_q0 = QueueResumeGateRecord::armed_with_cutoff(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_030_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary::default(),
            Some(0),
        );
        assert_eq!(ctor_q0.paused_queue_cutoff(), Some(Some(0)));
        assert_eq!(ctor_q0.paused_notification_cutoff(), Some(None));
        assert!(ctor_q0.has_pending_old_work_to_confirm());

        // 2. Mixed `(queue=Some(0), notif=Some(5))`: queue confirmed empty, notifications `<= 5` gated.
        let mut mixed_notif = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_030_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary::default(),
            Some(0),
            Some(5),
            Some(2),
        );
        assert!(mixed_notif.is_confirmed_empty_queue());
        assert!(!mixed_notif.is_confirmed_empty_notifications());
        assert!(!mixed_notif.is_confirmed_empty_all());
        assert!(!mixed_notif.has_gated_old_queue());
        assert!(mixed_notif.has_gated_old_notifications());
        assert!(mixed_notif.has_pending_old_work_to_confirm());
        assert_eq!(mixed_notif.paused_notification_cutoff(), Some(Some(5)));
        assert!(!mixed_notif.is_queue_seq_gated(1));
        assert!(mixed_notif.is_notification_seq_gated(1));
        assert!(mixed_notif.is_notification_seq_gated(5));
        assert!(!mixed_notif.is_notification_seq_gated(6));

        // JSON round-trip preserves both cutoffs and pending_notification_count.
        let encoded = serde_json::to_string(&mixed_notif).unwrap();
        assert!(encoded.contains("\"max_paused_notification_seq\":5"));
        assert!(encoded.contains("\"pending_notification_count\":2"));
        let decoded: QueueResumeGateRecord = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, mixed_notif);

        // Confirming clears BOTH cutoffs to `None` while preserving delivery_unknown isolation.
        mixed_notif.confirm_resume(1_700_000_035_000, "cli:explicit_user_confirm");
        assert!(!mixed_notif.paused);
        assert_eq!(mixed_notif.paused_queue_cutoff(), None);
        assert_eq!(mixed_notif.paused_notification_cutoff(), None);
        assert!(!mixed_notif.is_queue_seq_gated(1));
        assert!(!mixed_notif.is_notification_seq_gated(1));
        assert!(!mixed_notif.has_gated_old_queue());
        assert!(!mixed_notif.has_gated_old_notifications());
        assert!(!mixed_notif.has_pending_old_work_to_confirm());
        assert!(mixed_notif.unknown_deliveries_remain_isolated);

        // 3. Mixed `(queue=Some(5), notif=Some(0))`: queue `<= 5` gated, notifications confirmed empty.
        let mixed_queue = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_030_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary::default(),
            Some(5),
            Some(0),
            Some(0),
        );
        assert!(!mixed_queue.is_confirmed_empty_queue());
        assert!(mixed_queue.is_confirmed_empty_notifications());
        assert!(!mixed_queue.is_confirmed_empty_all());
        assert!(mixed_queue.has_gated_old_queue());
        assert!(!mixed_queue.has_gated_old_notifications());
        assert!(mixed_queue.has_pending_old_work_to_confirm());
        assert!(mixed_queue.is_queue_seq_gated(5));
        assert!(!mixed_queue.is_queue_seq_gated(6));
        assert!(!mixed_queue.is_notification_seq_gated(1));

        // 4. Contradictory `(queue=Some(0), notif=Some(0), pending_notification_count=Some(1))`
        //    must still fail closed and require confirmation.
        let contradictory = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_030_000,
            Some("0.1.0".to_string()),
            UninstallWorkSummary::default(),
            Some(0),
            Some(0),
            Some(1),
        );
        assert!(!contradictory.is_confirmed_empty_notifications());
        assert!(contradictory.has_gated_old_notifications());
        assert!(contradictory.has_pending_old_work_to_confirm());

        // 5. `None` notification fields are omitted during serialization for clean JSON.
        let fail_closed = QueueResumeGateRecord::armed(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_030_000,
            None,
            UninstallWorkSummary::default(),
        );
        let fc_json = serde_json::to_string(&fail_closed).unwrap();
        assert!(!fc_json.contains("max_paused_queue_seq"));
        assert!(!fc_json.contains("max_paused_notification_seq"));
        assert!(!fc_json.contains("pending_notification_count"));
    }

    #[test]
    fn queue_resume_gate_rejects_negative_cutoffs_on_deserialize_validate_and_gating() {
        for (field, val) in [
            ("max_paused_queue_seq", "-1"),
            ("max_paused_queue_seq", "-9223372036854775808"),
            ("max_paused_notification_seq", "-1"),
            ("max_paused_notification_seq", "-42"),
        ] {
            for paused in [true, false] {
                let raw = format!(
                    r#"{{
                        "schema_version": 1,
                        "paused": {paused},
                        "reason": "uninstall_preserved_data",
                        "paused_at_ms": 1700000030000,
                        "requires_user_confirmation": true,
                        "unknown_deliveries_remain_isolated": true,
                        "pending_snapshot": {{
                            "running_count": 0,
                            "queued_count": 0,
                            "delivery_unknown_count": 0,
                            "source": "unit"
                        }},
                        "{field}": {val}
                    }}"#
                );
                let err = serde_json::from_str::<QueueResumeGateRecord>(&raw)
                    .expect_err("negative cutoff JSON must fail deserialization");
                assert!(
                    err.to_string().contains("non-negative"),
                    "unexpected error for {field}={val} (paused={paused}): {err}"
                );
            }
        }

        // Explicit null and valid non-negative cutoffs continue to deserialize cleanly.
        let null_json = r#"{
            "schema_version": 1,
            "paused": true,
            "reason": "uninstall_preserved_data",
            "paused_at_ms": 1700000030000,
            "requires_user_confirmation": true,
            "unknown_deliveries_remain_isolated": true,
            "pending_snapshot": {
                "running_count": 0,
                "queued_count": 0,
                "delivery_unknown_count": 0,
                "source": "unit"
            },
            "max_paused_queue_seq": null,
            "max_paused_notification_seq": 0
        }"#;
        let parsed_null: QueueResumeGateRecord = serde_json::from_str(null_json).unwrap();
        parsed_null.validate().unwrap();
        assert_eq!(parsed_null.max_paused_queue_seq, None);
        assert_eq!(parsed_null.max_paused_notification_seq, Some(0));

        // Defense-in-depth: even if constructed directly in memory with a negative cutoff,
        // `validate()` rejects it AND gating helpers fail closed (conservative pause).
        let neg_queue = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_030_000,
            None,
            UninstallWorkSummary::default(),
            Some(-1),
            Some(0),
            Some(0),
        );
        assert!(neg_queue.validate().is_err());
        assert_eq!(neg_queue.paused_queue_cutoff(), Some(None));
        assert!(neg_queue.is_queue_seq_gated(1));
        assert!(neg_queue.is_queue_seq_gated(999_999));
        assert!(neg_queue.has_gated_old_queue());
        assert!(neg_queue.has_pending_old_work_to_confirm());
        assert!(!neg_queue.is_confirmed_empty_queue());

        let neg_notif = QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_030_000,
            None,
            UninstallWorkSummary::default(),
            Some(0),
            Some(-7),
            Some(0),
        );
        assert!(neg_notif.validate().is_err());
        assert_eq!(neg_notif.paused_notification_cutoff(), Some(None));
        assert!(neg_notif.is_notification_seq_gated(1));
        assert!(neg_notif.is_notification_seq_gated(999_999));
        assert!(neg_notif.has_gated_old_notifications());
        assert!(neg_notif.has_pending_old_work_to_confirm());
        assert!(!neg_notif.is_confirmed_empty_notifications());
    }

    #[test]
    fn format_uptime_compact_renders_seconds_minutes_hours_days() {
        assert_eq!(format_uptime_compact(0), "0s");
        assert_eq!(format_uptime_compact(45_900), "45s");
        assert_eq!(format_uptime_compact(135_000), "2m 15s");
        assert_eq!(format_uptime_compact(3_725_000), "1h 2m 5s");
        assert_eq!(format_uptime_compact(90_120_000), "1d 1h 2m");
    }

    #[test]
    fn s3_last_daemon_error_redacted_strips_ansi_osc_newlines_and_sanitizes_next_step() {
        let err = LastDaemonError::redacted(
            1_700_000_000_000,
            "\x1b[31mhost_failed\nINJECTED_CODE",
            Some("daemon\r\nstage".to_string()),
            Some("ask\x1b[33m".to_string()),
            "\x1b[1;31mboom\x1b[0m \x1b]0;title\x07ok\nSECOND_LINE_SENTINEL",
            Some("Run \x1b[32mpatmat doctor\x1b[0m\nNEXT_LINE_SENTINEL".to_string()),
        );
        assert!(!err.summary.contains("[31m"));
        assert!(!err.summary.contains("title"));
        assert!(!err.summary.contains("SECOND_LINE_SENTINEL"));
        assert!(!err.summary.contains('\x1b'));
        assert!(!err.summary.contains('\n'));
        assert!(err.summary.contains("boom"));
        assert!(!err.code.contains('\n'));
        assert!(!err.code.contains("[31m"));
        let next = err.next_step.as_deref().unwrap();
        assert!(!next.contains("[32m"));
        assert!(!next.contains('\n'));
        assert!(!next.contains('\x1b'));
    }

    #[test]
    fn p7_should_suppress_service_restart_distinguishes_macos_audit_session_and_legacy_boot_uuid() {
        // 1. Same boot UUID + same audit session -> suppressed
        let rec = ServiceLifecycleRecord {
            paused_by_manual_stop: true,
            login_session_id: Some("macos:BOOT-UUID-1:100015".into()),
            ..Default::default()
        };
        assert!(rec.should_suppress_service_restart(Some("macos:BOOT-UUID-1:100015")));
        // 2. Same boot UUID + NEW audit session (logout + re-login without reboot) -> allowed!
        assert!(!rec.should_suppress_service_restart(Some("macos:BOOT-UUID-1:100042")));
        // 3. New boot UUID -> allowed!
        assert!(!rec.should_suppress_service_restart(Some("macos:BOOT-UUID-2:100015")));
        // 4. Unknown current session -> conservative suppress
        assert!(rec.should_suppress_service_restart(None));

        // 5. Legacy bare boot UUID stored before upgrade stays conservatively suppressed on same boot
        let legacy = ServiceLifecycleRecord {
            paused_by_manual_stop: true,
            login_session_id: Some("BOOT-UUID-1".into()),
            ..Default::default()
        };
        assert!(legacy.should_suppress_service_restart(Some("macos:BOOT-UUID-1:100015")));
        assert!(!legacy.should_suppress_service_restart(Some("macos:BOOT-UUID-2:100015")));
    }
}
