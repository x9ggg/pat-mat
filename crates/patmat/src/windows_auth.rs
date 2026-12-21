//! Windows native local user authentication (CredUI / interactive Windows credential verification),
//! kernel caller-instance binding, and Windows desktop client path/isolation policy (Issue #51;
//! ADR 0005, ADR 0009, Q22, Q28, Q29).
//!
//! Security invariants:
//! - Fail closed: when interactive Windows authentication is cancelled, timed out, non-interactive
//!   (e.g. Session 0 / headless service), mismatched user SID, or unavailable, NEVER silently
//!   approve; always return `ErrorCode::AuthDenied`.
//! - Zero credential persistence or logging: unpacked password buffers are wiped with volatile
//!   writes immediately after verification.
//! - Caller-instance binding binds `(bound_pid, bound_start_time_us, bound_console_token,
//!   bound_executable)` so ordinary background processes, env-copy attacks, child processes /
//!   subshells, sub-agents, and reopened terminals can NEVER inherit a CLI management session.
//! - When reliable binding is unavailable, callers fall back strictly to per-operation local auth.
//! - `pair`, `upgrade`, and `revoke` ALWAYS require independent local authentication.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::service::TargetPlatform;
use patmat_proto::ManagementScope;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::desktop::all_profiles;
use crate::desktop::plan::{
    DesktopAppDiscovery, DesktopClientPlanReport, DesktopConfigInspection, DesktopIsolationKind,
    DesktopPairingSnapshot, DesktopPairingState, DesktopPairingStatus, DesktopPlanReport,
    DesktopPlanSummary, DesktopVerificationStatus, IsolationProofResult,
};
use crate::desktop::registration::{MANAGEMENT_SERVER_NAME, validate_registration_plan};
use crate::sys_windows::{filetime_100ns_to_unix_us, normalize_windows_key_path};

/// Hidden internal subcommand used on Windows to execute `CredUIPromptForWindowsCredentialsW`
/// inside an isolated helper child process so 60s timeouts terminate the child cleanly without
/// leaking threads or leaving orphaned OS password dialogs open.
pub const INTERNAL_WIN_CREDUI_SUBCOMMAND: &str = "__internal-win-credui";

/// Maximum wall-clock timeout for interactive Windows user authentication prompts (matches macOS Q21).
pub const WINDOWS_AUTH_TIMEOUT_SECS: u32 = 60;

/// Win32 error codes mapped deterministically by [`classify_credui_win32_error`].
pub const WIN32_ERROR_ACCESS_DENIED: u32 = 5;
pub const WIN32_ERROR_CANCELLED: u32 = 1223;
pub const WIN32_ERROR_NOT_LOGGED_ON: u32 = 1245;
pub const WIN32_ERROR_LOGON_FAILURE: u32 = 1326;
pub const WIN32_ERROR_PASSWORD_EXPIRED: u32 = 1330;
pub const WIN32_ERROR_ACCOUNT_DISABLED: u32 = 1331;
pub const WIN32_ERROR_TIMEOUT: u32 = 1460;

/// Structured outcome of a Windows native local user authentication attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum WindowsAuthOutcome {
    /// Interactive Windows credential verification succeeded AND the verified logon token SID
    /// matched the current process user SID.
    ApprovedVerifiedCurrentUser,
    /// User cancelled or dismissed the Windows CredUI prompt.
    Cancelled,
    /// Interactive confirmation timed out after [`WINDOWS_AUTH_TIMEOUT_SECS`].
    TimedOut,
    /// Process is running in Session 0 or without a visible interactive window station/desktop.
    NonInteractiveSession { detail: String },
    /// Credentials belonged to a different Windows user account than the invoking user SID.
    WrongUserAccount,
    /// Supplied Windows credentials failed logon verification.
    CredentialsInvalid { detail: String },
    /// Native Windows CredUI / authentication API was unavailable or failed unexpectedly.
    Unavailable { detail: String },
}

/// Map a Win32 error code from CredUI / LogonUser into a fail-closed [`WindowsAuthOutcome`].
pub fn classify_credui_win32_error(win32_error: u32) -> WindowsAuthOutcome {
    match win32_error {
        WIN32_ERROR_CANCELLED => WindowsAuthOutcome::Cancelled,
        WIN32_ERROR_TIMEOUT => WindowsAuthOutcome::TimedOut,
        WIN32_ERROR_LOGON_FAILURE => WindowsAuthOutcome::CredentialsInvalid {
            detail: "Windows logon rejected the provided credentials (ERROR_LOGON_FAILURE)"
                .to_string(),
        },
        WIN32_ERROR_PASSWORD_EXPIRED => WindowsAuthOutcome::CredentialsInvalid {
            detail: "Windows account password has expired (ERROR_PASSWORD_EXPIRED)".to_string(),
        },
        WIN32_ERROR_ACCOUNT_DISABLED => WindowsAuthOutcome::CredentialsInvalid {
            detail: "Windows account is disabled (ERROR_ACCOUNT_DISABLED)".to_string(),
        },
        WIN32_ERROR_ACCESS_DENIED | WIN32_ERROR_NOT_LOGGED_ON => {
            WindowsAuthOutcome::NonInteractiveSession {
                detail: format!(
                    "Windows interactive logon session unavailable (win32 error {win32_error})"
                ),
            }
        }
        other => WindowsAuthOutcome::Unavailable {
            detail: format!("Windows CredUI authentication failed (win32 error {other})"),
        },
    }
}

/// Convert a [`WindowsAuthOutcome`] into a strict fail-closed `Result<(), PatmatError>`.
/// NEVER approves any outcome other than [`WindowsAuthOutcome::ApprovedVerifiedCurrentUser`].
pub fn evaluate_windows_auth_outcome(
    outcome: &WindowsAuthOutcome,
    operation_label: &str,
) -> Result<(), PatmatError> {
    match outcome {
        WindowsAuthOutcome::ApprovedVerifiedCurrentUser => Ok(()),
        WindowsAuthOutcome::Cancelled => Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("Windows local user authentication cancelled by user ({operation_label})"),
        )
        .with_stage("auth")),
        WindowsAuthOutcome::TimedOut => Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "Windows local user authentication timed out after {WINDOWS_AUTH_TIMEOUT_SECS}s ({operation_label})"
            ),
        )
        .with_stage("auth")),
        WindowsAuthOutcome::NonInteractiveSession { detail } => Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "Windows local user authentication requires an interactive desktop session ({detail})"
            ),
        )
        .with_stage("auth")
        .with_next_step(
            "Run the management command from an interactive Windows user session (not Session 0 or headless service).",
        )),
        WindowsAuthOutcome::WrongUserAccount => Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "Windows authentication verified a different user account than the current user SID",
        )
        .with_stage("auth")),
        WindowsAuthOutcome::CredentialsInvalid { detail } => Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("Windows local user authentication denied: {detail}"),
        )
        .with_stage("auth")),
        WindowsAuthOutcome::Unavailable { detail } => Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("Windows local user authentication unavailable (fail-closed): {detail}"),
        )
        .with_stage("auth")),
    }
}

/// Operations that ALWAYS require fresh independent local user authentication even when a
/// continuous CLI management session is active (ADR 0005, Q22, Q28).
pub fn operation_requires_independent_auth(op: &str) -> bool {
    matches!(
        op.trim(),
        "pair"
            | "upgrade"
            | "revoke"
            | "session_start"
            | "manage_pair"
            | "manage_upgrade"
            | "manage_revoke"
    )
}

/// Kernel-observed Windows process snapshot used to derive and verify CLI caller-instance binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsProcessSnapshot {
    pub pid: u32,
    pub ppid: u32,
    /// Raw Windows FILETIME creation timestamp (100-ns intervals since 1601-01-01 UTC).
    pub creation_time_100ns: u64,
    /// Windows Terminal Services session ID (`0` is non-interactive services).
    pub session_id: u32,
    /// Interactive console host / ConPTY process ID attached to this process (`None` if headless).
    pub console_host_pid: Option<u32>,
    /// True iff process is attached to a live interactive console (`GetConsoleMode` / console list).
    pub has_interactive_console: bool,
    /// Verified process token owner Windows SID (`S-1-5-21-...`).
    pub user_sid: String,
    /// Canonical executable image path (`QueryFullProcessImageNameW`).
    pub canonical_executable: PathBuf,
}

/// Verified Windows CLI caller-instance binding mapped cleanly onto `CliProcessBinding`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsCliBinding {
    pub bound_pid: u32,
    pub bound_start_time_us: u64,
    /// Non-zero compact token uniquely identifying `(session_id, console_host_pid)`.
    pub bound_console_token: u32,
    pub bound_executable: PathBuf,
    pub bound_console_label: Option<String>,
}

/// Deterministically fold `(session_id, console_host_pid)` into a non-zero `u32` token compatible
/// with `CliProcessBinding.bound_tdev`.
pub fn encode_windows_console_token(session_id: u32, console_host_pid: u32) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(b"patmat-win-console-v1\0");
    hasher.update(session_id.to_le_bytes());
    hasher.update(console_host_pid.to_le_bytes());
    let digest = hasher.finalize();
    let raw = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    if raw == 0 || raw == u32::MAX { 1 } else { raw }
}

/// Format a deterministic console identifier string (`wincon:sess<id>:host<pid>`).
pub fn format_windows_console_label(session_id: u32, console_host_pid: u32) -> String {
    format!("wincon:sess{session_id}:host{console_host_pid}")
}

/// Derive a verifiable Windows CLI caller-instance binding from kernel snapshots of the direct IPC
/// peer (`patmat-rs.exe`) and its direct parent process (the invoking CLI / shell instance).
///
/// Fails closed (returning `Err(reason)` so the caller falls back to per-operation local auth) if:
/// - Either process is owned by a different Windows SID.
/// - Either process runs in Session 0 or in a different Terminal Services session.
/// - Either process lacks an interactive console or does not share the same console host PID.
/// - `peer.ppid <= 4` (System/Idle), `peer.ppid != parent.pid`, or `parent.pid == peer.pid`.
/// - Creation time is missing or inverted (`parent.creation_time_100ns > peer.creation_time_100ns`,
///   indicating PID reuse).
/// - Parent executable path is empty or relative.
/// - When `require_client_label` is true, `client_console_label` is missing or mismatches.
pub fn derive_windows_cli_binding(
    peer: &WindowsProcessSnapshot,
    parent: &WindowsProcessSnapshot,
    expected_user_sid: &str,
    client_console_label: Option<&str>,
    require_client_label: bool,
) -> Result<WindowsCliBinding, String> {
    if peer.user_sid != expected_user_sid {
        return Err("peer Windows user SID mismatch".to_string());
    }
    if parent.user_sid != expected_user_sid {
        return Err("parent CLI process is owned by a different Windows user".to_string());
    }
    if peer.session_id == 0 || parent.session_id == 0 {
        return Err(
            "Session 0 non-interactive process cannot bind a CLI management session".to_string(),
        );
    }
    if peer.session_id != parent.session_id {
        return Err("parent CLI process is in a different Windows logon session".to_string());
    }
    if !peer.has_interactive_console || !parent.has_interactive_console {
        return Err("invoking CLI has no interactive Windows console".to_string());
    }
    let Some(peer_con) = peer.console_host_pid.filter(|&p| p > 0) else {
        return Err("peer process has no verifiable Windows console host".to_string());
    };
    let Some(parent_con) = parent.console_host_pid.filter(|&p| p > 0) else {
        return Err("parent CLI process has no verifiable Windows console host".to_string());
    };
    if peer_con != parent_con {
        return Err("parent CLI process does not share the same Windows console host".to_string());
    }
    if peer.ppid <= 4 || peer.ppid == peer.pid {
        return Err("invoking CLI has no verifiable user parent process (ppid <= 4)".to_string());
    }
    if peer.ppid != parent.pid {
        return Err("parent snapshot PID does not match peer direct parent PID".to_string());
    }
    if peer.creation_time_100ns == 0 || parent.creation_time_100ns == 0 {
        return Err("missing kernel process creation timestamp".to_string());
    }
    if parent.creation_time_100ns > peer.creation_time_100ns {
        return Err(
            "detected Windows process creation-time inversion (possible PID reuse)".to_string(),
        );
    }
    if parent.canonical_executable.as_os_str().is_empty()
        || !is_windows_or_unix_absolute(&parent.canonical_executable)
    {
        return Err("parent executable path is missing or not absolute".to_string());
    }

    let expected_label = format_windows_console_label(parent.session_id, parent_con);
    let supplied_label = client_console_label
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(supplied) = supplied_label {
        if supplied != expected_label {
            return Err(format!(
                "client console label '{supplied}' does not match kernel console '{expected_label}'"
            ));
        }
    } else if require_client_label {
        return Err("client has no interactive Windows console label".to_string());
    }

    Ok(WindowsCliBinding {
        bound_pid: parent.pid,
        bound_start_time_us: filetime_100ns_to_unix_us(parent.creation_time_100ns),
        bound_console_token: encode_windows_console_token(parent.session_id, parent_con),
        bound_executable: parent.canonical_executable.clone(),
        bound_console_label: Some(expected_label),
    })
}

/// Return `true` if `path` names a known Windows interactive console host or terminal emulator
/// executable (`conhost.exe`, `OpenConsole.exe`, `WindowsTerminal.exe`, `mintty.exe`,
/// `wezterm-gui.exe`, `alacritty.exe`, `herdr.exe`).
pub fn is_windows_console_host_executable(path: &Path) -> bool {
    let norm = normalize_windows_key_path(path);
    let basename = norm.rsplit('/').next().unwrap_or("");
    matches!(
        basename,
        "conhost.exe"
            | "openconsole.exe"
            | "windowsterminal.exe"
            | "mintty.exe"
            | "wezterm-gui.exe"
            | "alacritty.exe"
            | "herdr.exe"
    )
}

/// Resolve the console host anchor PID from a process ancestry chain (`[(pid, session_id, exe)]`,
/// ordered from the target process upward to its ancestors).
///
/// Fails closed (`None`) whenever `session_id == 0` or no genuine interactive console host
/// executable appears in the same-session ancestry — NEVER falls back to arbitrary same-session
/// GUI/desktop ancestors such as `explorer.exe`.
pub fn infer_console_anchor_pid_from_ancestry(
    session_id: u32,
    ancestry: &[(u32, u32, PathBuf)],
) -> Option<u32> {
    if session_id == 0 {
        return None;
    }
    for (pid, proc_session, exe) in ancestry {
        if *proc_session != session_id {
            break;
        }
        if is_windows_console_host_executable(exe) {
            return Some(*pid);
        }
    }
    None
}

fn consume_windows_arg_token(input: &str) -> Option<(String, &str)> {
    let s = input.trim_start_matches([' ', '\t']);
    if s.is_empty() {
        return None;
    }
    if let Some(after_open) = s.strip_prefix('"') {
        let end_quote = after_open.find('"')?;
        let token = after_open[..end_quote].to_string();
        let rest = &after_open[end_quote + 1..];
        Some((token, rest))
    } else {
        let end = s.find([' ', '\t']).unwrap_or(s.len());
        let token = s[..end].to_string();
        let rest = &s[end..];
        Some((token, rest))
    }
}

fn is_system_cmd_exe(path: &Path) -> bool {
    let norm = normalize_windows_key_path(path);
    norm.ends_with("/windows/system32/cmd.exe") || norm.ends_with("/windows/syswow64/cmd.exe")
}

fn launcher_matches_peer_executable(launcher_path: &Path, peer_executable: &Path) -> bool {
    if !is_windows_or_unix_absolute(launcher_path) {
        return false;
    }
    let launcher_norm = normalize_windows_key_path(launcher_path);
    if !launcher_norm.ends_with("/patmat.cmd") {
        return false;
    }
    let peer_norm = normalize_windows_key_path(peer_executable);
    let Some(peer_dir) = peer_norm.strip_suffix("/patmat-rs.exe") else {
        return false;
    };
    if launcher_norm == format!("{peer_dir}/patmat.cmd") {
        return true;
    }
    if let Some(root) = peer_dir.strip_suffix("/bin") {
        if launcher_norm == format!("{root}/scripts/patmat.cmd") {
            return true;
        }
    }
    if let Some(root) = peer_dir
        .strip_suffix("/target/release")
        .or_else(|| peer_dir.strip_suffix("/target/debug"))
    {
        if launcher_norm == format!("{root}/scripts/patmat.cmd")
            || launcher_norm == format!("{root}/bin/patmat.cmd")
        {
            return true;
        }
    }
    false
}

/// Return `true` iff `parent_executable` is system `cmd.exe` running a verified single-shot
/// `/c <patmat.cmd>` invocation structurally paired with `peer_executable` (`patmat-rs.exe`),
/// with no `/k`, no command chaining/redirection metacharacters outside quotes, and no foreign
/// launcher path.
pub fn is_verified_patmat_cmd_launcher(
    peer_executable: &Path,
    parent_executable: &Path,
    parent_command_line: &str,
) -> bool {
    if !is_system_cmd_exe(parent_executable) {
        return false;
    }
    if parent_command_line.contains('\r') || parent_command_line.contains('\n') {
        return false;
    }
    // Skip argv[0] (`cmd.exe`).
    let Some((_, mut rest)) = consume_windows_arg_token(parent_command_line) else {
        return false;
    };
    let mut found_c = false;
    while let Some((tok, next_rest)) = consume_windows_arg_token(rest) {
        let lower = tok.to_ascii_lowercase();
        if lower == "/c" {
            found_c = true;
            rest = next_rest;
            break;
        }
        if matches!(
            lower.as_str(),
            "/d" | "/s"
                | "/q"
                | "/a"
                | "/u"
                | "/e:on"
                | "/e:off"
                | "/f:on"
                | "/f:off"
                | "/v:on"
                | "/v:off"
        ) {
            rest = next_rest;
            continue;
        }
        return false;
    }
    if !found_c {
        return false;
    }
    let mut payload = rest.trim();
    if payload.is_empty() {
        return false;
    }
    // Windows `cmd.exe /c` commonly wraps `"<quoted-launcher>" args...` in one outer quote pair.
    if payload.starts_with("\"\"") && payload.ends_with('"') && payload.len() >= 3 {
        payload = &payload[1..payload.len() - 1];
    }
    let mut in_quotes = false;
    for ch in payload.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && matches!(ch, '&' | '|' | '<' | '>' | '^' | '\r' | '\n') {
            return false;
        }
    }
    if in_quotes {
        return false;
    }
    let Some((launcher_token, _)) = consume_windows_arg_token(payload) else {
        return false;
    };
    launcher_matches_peer_executable(Path::new(&launcher_token), peer_executable)
}

/// Derive a verifiable Windows CLI caller-instance binding, cleanly unwrapping AT MOST ONE
/// kernel-verified transient `cmd.exe /c <patmat.cmd>` launcher hop onto the stable interactive
/// shell grandparent (while preserving strict rejection of interactive subshells, child processes,
/// sub-agents, reopened terminals, and env-copy).
pub fn derive_windows_cli_binding_with_launcher(
    peer: &WindowsProcessSnapshot,
    parent: &WindowsProcessSnapshot,
    parent_command_line: Option<&str>,
    grandparent: Option<&WindowsProcessSnapshot>,
    expected_user_sid: &str,
    client_console_label: Option<&str>,
    require_client_label: bool,
) -> Result<WindowsCliBinding, String> {
    let direct_binding = derive_windows_cli_binding(
        peer,
        parent,
        expected_user_sid,
        client_console_label,
        require_client_label,
    )?;

    let Some(cmdline) = parent_command_line else {
        return Ok(direct_binding);
    };
    if !is_verified_patmat_cmd_launcher(
        &peer.canonical_executable,
        &parent.canonical_executable,
        cmdline,
    ) {
        return Ok(direct_binding);
    }

    let gp = grandparent.ok_or_else(|| {
        "patmat.cmd transient cmd.exe launcher has no verifiable interactive parent process"
            .to_string()
    })?;
    if is_windows_console_host_executable(&gp.canonical_executable) {
        return Err(
            "patmat.cmd launcher parent is a console host rather than an interactive shell"
                .to_string(),
        );
    }
    derive_windows_cli_binding(
        parent,
        gp,
        expected_user_sid,
        client_console_label,
        require_client_label,
    )
}

/// Wait for an isolated CredUI helper child process up to `timeout`. On timeout, kills and reaps
/// the child cleanly (dismissing any OS modal dialog and leaking zero threads) and returns
/// [`WindowsAuthOutcome::TimedOut`]. Fails closed on non-zero exit or malformed output.
pub fn wait_for_auth_helper_child(
    mut child: std::process::Child,
    timeout: std::time::Duration,
) -> WindowsAuthOutcome {
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return WindowsAuthOutcome::TimedOut;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return WindowsAuthOutcome::Unavailable {
                    detail: format!("failed waiting for Windows auth helper process: {e}"),
                };
            }
        }
    };
    let mut stdout_buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let mut limited = std::io::Read::take(stdout, 8192);
        let _ = std::io::Read::read_to_end(&mut limited, &mut stdout_buf);
    }
    if !status.success() {
        return WindowsAuthOutcome::Unavailable {
            detail: format!("Windows auth helper exited with status {status}"),
        };
    }
    serde_json::from_slice::<WindowsAuthOutcome>(&stdout_buf).unwrap_or_else(|e| {
        WindowsAuthOutcome::Unavailable {
            detail: format!("failed to decode Windows auth helper outcome: {e}"),
        }
    })
}

fn is_windows_or_unix_absolute(path: &Path) -> bool {
    if path.is_absolute() {
        return true;
    }
    let s = path.to_string_lossy();
    let bytes = s.as_bytes();
    // Accept Windows drive paths (`C:\...` or `C:/...`) and UNC paths (`\\...`) even when tested on macOS/Linux.
    (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/'))
        || s.starts_with(r"\\")
}

/// Strictly verify that a calling process's derived [`WindowsCliBinding`] matches the active
/// management session's binding (rejects env-copy, child processes, subshells, reopened terminals).
pub fn verify_windows_binding_matches(
    session_binding: &WindowsCliBinding,
    caller_binding: &WindowsCliBinding,
) -> Result<(), String> {
    if session_binding.bound_pid != caller_binding.bound_pid
        || session_binding.bound_start_time_us != caller_binding.bound_start_time_us
        || session_binding.bound_console_token != caller_binding.bound_console_token
        || session_binding.bound_executable != caller_binding.bound_executable
    {
        return Err(
            "caller process does not match the bound Windows CLI instance (env-copy, child process, sub-agent, and reopened terminal inheritance are prohibited)"
                .to_string(),
        );
    }
    Ok(())
}

/// Verify via current kernel snapshot whether a bound Windows CLI instance is still alive with the
/// exact same `(pid, creation_time, console_token, executable, user_sid)`.
pub fn is_windows_binding_alive(
    binding: &WindowsCliBinding,
    current_parent: Option<&WindowsProcessSnapshot>,
    expected_user_sid: &str,
) -> bool {
    let Some(cur) = current_parent else {
        return false;
    };
    if cur.pid != binding.bound_pid
        || cur.user_sid != expected_user_sid
        || cur.session_id == 0
        || !cur.has_interactive_console
    {
        return false;
    }
    let Some(con_pid) = cur.console_host_pid.filter(|&p| p > 0) else {
        return false;
    };
    if filetime_100ns_to_unix_us(cur.creation_time_100ns) != binding.bound_start_time_us {
        return false;
    }
    if encode_windows_console_token(cur.session_id, con_pid) != binding.bound_console_token {
        return false;
    }
    cur.canonical_executable == binding.bound_executable
}

// =============================================================================
// Windows desktop client plan path & isolation rules (Issue #51 AC3; ADR 0009)
// =============================================================================

/// Windows-specific configuration path and app discovery rule for one of the 4 desktop clients.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsDesktopClientSpec {
    pub client_id: String,
    pub display_name: String,
    pub target: TargetPlatform,
    pub isolation_kind: DesktopIsolationKind,
    /// Default Windows configuration file path (None for `InAppSettingsOnly` like DeepSeek).
    pub config_path: Option<PathBuf>,
    /// Candidate Windows installation executable paths scanned read-only during planning.
    pub candidate_app_paths: Vec<PathBuf>,
    /// Whether backup-then-merge auto-write is allowed by default on Windows WITHOUT additional
    /// live CLI isolation proof.
    /// - `claude-desktop`: `true` (dedicated desktop-only `%APPDATA%\Claude\claude_desktop_config.json`).
    /// - `antigravity-desktop` & `codex-desktop`: `false` until Windows CLI isolation is explicitly proven!
    /// - `deepseek-desktop`: `false` (in-app connector settings guidance only).
    pub default_auto_write_allowed: bool,
    pub shared_cli_name: Option<String>,
    pub guidance: String,
}

/// Resolve deterministic Windows x64 desktop client config paths, app candidates, and isolation
/// policies for all 4 supported desktop management clients (ADR 0009, Issue #51 AC3).
pub fn windows_desktop_client_specs(
    userprofile: &Path,
    appdata: &Path,
    localappdata: &Path,
    program_files: &Path,
) -> Vec<WindowsDesktopClientSpec> {
    vec![
        WindowsDesktopClientSpec {
            client_id: "claude-desktop".to_string(),
            display_name: "Claude Desktop".to_string(),
            target: TargetPlatform::WindowsX64,
            isolation_kind: DesktopIsolationKind::DesktopDedicated,
            config_path: Some(appdata.join("Claude").join("claude_desktop_config.json")),
            candidate_app_paths: vec![
                localappdata.join("AnthropicClaude").join("claude.exe"),
                localappdata.join("Programs").join("Claude").join("Claude.exe"),
                program_files.join("Claude").join("Claude.exe"),
            ],
            default_auto_write_allowed: true,
            shared_cli_name: None,
            guidance: "Backup %APPDATA%\\Claude\\claude_desktop_config.json and merge `patmat-manage` (connection details only, zero credentials); status stays pending until paired and verified connected.".to_string(),
        },
        WindowsDesktopClientSpec {
            client_id: "antigravity-desktop".to_string(),
            display_name: "Antigravity Desktop".to_string(),
            target: TargetPlatform::WindowsX64,
            isolation_kind: DesktopIsolationKind::SharedWithCli,
            config_path: Some(
                userprofile
                    .join(".gemini")
                    .join("antigravity")
                    .join("mcp_config.json"),
            ),
            candidate_app_paths: vec![
                localappdata
                    .join("Programs")
                    .join("Antigravity")
                    .join("Antigravity.exe"),
                program_files.join("Antigravity").join("Antigravity.exe"),
            ],
            default_auto_write_allowed: false,
            shared_cli_name: Some("agy".to_string()),
            guidance: "Config %USERPROFILE%\\.gemini\\antigravity\\mcp_config.json is shared with `agy` CLI; Windows CLI isolation proof is required before automatic merge (zero credentials; status stays pending until connected).".to_string(),
        },
        WindowsDesktopClientSpec {
            client_id: "codex-desktop".to_string(),
            display_name: "Codex Desktop".to_string(),
            target: TargetPlatform::WindowsX64,
            isolation_kind: DesktopIsolationKind::SharedWithCli,
            config_path: Some(userprofile.join(".codex").join("config.toml")),
            candidate_app_paths: vec![
                localappdata.join("Programs").join("Codex").join("Codex.exe"),
                localappdata
                    .join("Programs")
                    .join("ChatGPT")
                    .join("ChatGPT.exe"),
                program_files.join("Codex").join("Codex.exe"),
            ],
            default_auto_write_allowed: false,
            shared_cli_name: Some("codex".to_string()),
            guidance: "Config %USERPROFILE%\\.codex\\config.toml is shared with `codex` CLI; Windows CLI isolation proof is required before automatic merge (zero credentials; status stays pending until connected).".to_string(),
        },
        WindowsDesktopClientSpec {
            client_id: "deepseek-desktop".to_string(),
            display_name: "DeepSeek Harness Desktop".to_string(),
            target: TargetPlatform::WindowsX64,
            isolation_kind: DesktopIsolationKind::InAppSettingsOnly,
            config_path: None,
            candidate_app_paths: vec![
                localappdata
                    .join("Programs")
                    .join("DeepSeek Harness")
                    .join("DeepSeek Harness.exe"),
                program_files
                    .join("DeepSeek Harness")
                    .join("DeepSeek Harness.exe"),
            ],
            default_auto_write_allowed: false,
            shared_cli_name: None,
            guidance: "Configure `patmat-manage` inside DeepSeek Harness Desktop in-app connector settings only; installer never edits internal app files and keeps status pending until verified connected.".to_string(),
        },
    ]
}

/// Resolve the Windows config path for a single desktop client ID given `%USERPROFILE%` and `%APPDATA%`.
pub fn windows_desktop_config_path(
    client_id: &str,
    userprofile: &Path,
    appdata: &Path,
) -> Option<PathBuf> {
    match client_id {
        "claude-desktop" => Some(appdata.join("Claude").join("claude_desktop_config.json")),
        "antigravity-desktop" => Some(
            userprofile
                .join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
        ),
        "codex-desktop" => Some(userprofile.join(".codex").join("config.toml")),
        "deepseek-desktop" => None,
        _ => None,
    }
}

const WIN_FORBIDDEN_CRED_MARKERS: &[&str] = &[
    "token",
    "credential",
    "secret",
    "password",
    "bearer",
    "api_key",
    "authorization",
];

fn win_contains_cred_marker(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    WIN_FORBIDDEN_CRED_MARKERS.iter().any(|m| lower.contains(m))
}

fn win_json_contains_creds(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(k, val)| win_contains_cred_marker(k) || win_json_contains_creds(val)),
        serde_json::Value::Array(arr) => arr.iter().any(win_json_contains_creds),
        serde_json::Value::String(s) => win_contains_cred_marker(s),
        _ => false,
    }
}

fn inspect_win_json_mcp(path: &Path) -> (bool, bool, Vec<String>, bool, Option<String>) {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (false, false, Vec::new(), false, None);
        }
        Err(e) => {
            return (
                true,
                false,
                Vec::new(),
                false,
                Some(format!("cannot read {}: {e}", path.display())),
            );
        }
    };
    let doc: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return (
                true,
                false,
                Vec::new(),
                false,
                Some(format!("malformed JSON in {}: {e}", path.display())),
            );
        }
    };
    let Some(servers) = doc.get("mcpServers").and_then(serde_json::Value::as_object) else {
        return (true, false, Vec::new(), false, None);
    };
    let mut registered = false;
    let mut unrelated = Vec::new();
    let mut creds = false;
    for (name, cfg) in servers {
        if name == MANAGEMENT_SERVER_NAME {
            registered = true;
            if win_json_contains_creds(cfg) {
                creds = true;
            }
        } else {
            unrelated.push(name.clone());
        }
    }
    unrelated.sort();
    (true, registered, unrelated, creds, None)
}

fn inspect_win_codex_toml(path: &Path) -> (bool, bool, Vec<String>, bool, Option<String>) {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (false, false, Vec::new(), false, None);
        }
        Err(e) => {
            return (
                true,
                false,
                Vec::new(),
                false,
                Some(format!("cannot read {}: {e}", path.display())),
            );
        }
    };
    let mut registered = false;
    let mut unrelated = Vec::new();
    let mut in_manage = false;
    let mut creds = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let hdr = trimmed[1..trimmed.len() - 1].trim().trim_matches('"');
            in_manage = hdr == format!("mcp_servers.{MANAGEMENT_SERVER_NAME}")
                || hdr == format!("mcp_servers.\"{MANAGEMENT_SERVER_NAME}\"")
                || hdr.starts_with(&format!("mcp_servers.{MANAGEMENT_SERVER_NAME}."))
                || hdr.starts_with(&format!("mcp_servers.\"{MANAGEMENT_SERVER_NAME}\"."));
            if in_manage {
                registered = true;
            } else if let Some(rest) = hdr.strip_prefix("mcp_servers.") {
                let server = rest
                    .split('.')
                    .next()
                    .unwrap_or(rest)
                    .trim_matches('"')
                    .to_string();
                if !server.is_empty() && !unrelated.contains(&server) {
                    unrelated.push(server);
                }
            }
            continue;
        }
        if in_manage && win_contains_cred_marker(trimmed) {
            creds = true;
        }
    }
    unrelated.sort();
    (true, registered, unrelated, creds, None)
}

/// Build a strictly read-only Windows x64 four-client desktop registration & verification plan
/// (Issue #51 AC3; ADR 0009):
/// - `claude-desktop`: dedicated `%APPDATA%\Claude\claude_desktop_config.json` (backup + merge allowed, zero credentials)
/// - `antigravity-desktop` & `codex-desktop`: shared CLI configs blocked (`BlockedIsolationFailure`) until
///   explicit Windows CLI isolation proof is provided
/// - `deepseek-desktop`: in-app connector guidance only (`InAppSettingsOnly`, never edits internal files)
/// - All clients remain non-complete (`complete == false`) until paired AND connectivity verified!
pub fn build_windows_desktop_plan(
    userprofile: &Path,
    appdata: &Path,
    localappdata: &Path,
    program_files: &Path,
    trusted_executable: &Path,
    pairings: &HashMap<String, DesktopPairingSnapshot>,
    isolation_overrides: &HashMap<String, IsolationProofResult>,
) -> DesktopPlanReport {
    let specs = windows_desktop_client_specs(userprofile, appdata, localappdata, program_files);
    let mut clients = Vec::with_capacity(4);
    let mut zero_credentials_in_plan = true;
    let mut zero_credentials_in_configs = true;
    let mut summary = DesktopPlanSummary::default();

    for &profile in all_profiles() {
        let client_id = profile.client_id();
        let Some(spec) = specs.iter().find(|s| s.client_id == client_id) else {
            continue;
        };
        let expected = profile.expected_identity();
        let registration_plan = profile.registration(trusted_executable);

        let plan_valid = validate_registration_plan(&registration_plan).is_ok();
        let plan_contains_credentials = !plan_valid
            || win_contains_cred_marker(&registration_plan.snippet)
            || win_contains_cred_marker(&registration_plan.command)
            || registration_plan
                .args
                .iter()
                .any(|a| win_contains_cred_marker(a));
        if plan_contains_credentials {
            zero_credentials_in_plan = false;
        }

        let pairing_snap = pairings.get(client_id);
        let detected = pairing_snap
            .and_then(|s| s.app_path.as_deref())
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .or_else(|| {
                spec.candidate_app_paths
                    .iter()
                    .find(|p| p.exists())
                    .cloned()
            });

        let discovery = DesktopAppDiscovery {
            installed: detected.is_some(),
            detected_app_path: detected.map(|p| p.to_string_lossy().into_owned()),
            candidate_bundle_names: spec
                .candidate_app_paths
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            expected_bundle_id: expected.bundle_id.to_string(),
            expected_signing_id: expected.signing_id.to_string(),
            expected_team_id: expected.team_id.to_string(),
        };

        let (exists, registered, unrelated, config_creds, parse_error, is_symlink) =
            match (&spec.config_path, client_id) {
                (Some(p), "codex-desktop") => {
                    let sym = fs::symlink_metadata(p)
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false);
                    let (e, r, u, c, pe) = inspect_win_codex_toml(p);
                    (e, r, u, c, pe, sym)
                }
                (Some(p), _) => {
                    let sym = fs::symlink_metadata(p)
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false);
                    let (e, r, u, c, pe) = inspect_win_json_mcp(p);
                    (e, r, u, c, pe, sym)
                }
                (None, _) => (false, false, Vec::new(), false, None, false),
            };
        if config_creds {
            zero_credentials_in_configs = false;
        }

        let isolation_proof = isolation_overrides
            .get(client_id)
            .cloned()
            .unwrap_or_else(|| match spec.isolation_kind {
                DesktopIsolationKind::DesktopDedicated => IsolationProofResult::Proven {
                    detail: "Windows dedicated desktop MCP config file separate from terminal CLIs"
                        .to_string(),
                },
                DesktopIsolationKind::SharedWithCli => IsolationProofResult::Unproven {
                    reason: format!(
                        "Windows config is shared with `{}` CLI and Windows CLI isolation proof has not been confirmed yet; auto-write is blocked",
                        spec.shared_cli_name.as_deref().unwrap_or("cli")
                    ),
                },
                DesktopIsolationKind::InAppSettingsOnly => IsolationProofResult::Proven {
                    detail: "in-app connector settings guidance only; no config file modified"
                        .to_string(),
                },
            });

        let auto_write_allowed = match spec.isolation_kind {
            DesktopIsolationKind::InAppSettingsOnly => false,
            DesktopIsolationKind::DesktopDedicated | DesktopIsolationKind::SharedWithCli => {
                isolation_proof.is_proven() && parse_error.is_none() && !plan_contains_credentials
            }
        };

        let config = DesktopConfigInspection {
            isolation_kind: spec.isolation_kind,
            entry_path: spec
                .config_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            resolved_target_path: spec
                .config_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            entry_is_symlink: is_symlink,
            config_exists: exists,
            registered_in_config: registered,
            preserved_unrelated_entries: unrelated,
            config_contains_credentials: config_creds,
            plan_contains_credentials,
            shared_cli_name: spec.shared_cli_name.clone(),
            manager_hint: (spec.isolation_kind == DesktopIsolationKind::InAppSettingsOnly)
                .then(|| spec.guidance.clone()),
            isolation_proof,
            backup_required: spec.isolation_kind != DesktopIsolationKind::InAppSettingsOnly,
            auto_write_allowed,
            parse_error,
        };

        let (pairing, connectivity_verified) = match pairing_snap {
            None => (
                DesktopPairingStatus {
                    state: DesktopPairingState::Unpaired,
                    management_scope: None,
                    paired_app_path: None,
                    paired_at: None,
                    revoked_at: None,
                    scope_upgraded_at: None,
                    last_used_at: None,
                    active_connections: 0,
                    upgrade_required_for_full: false,
                    provenance_ambiguous: client_id == "deepseek-desktop",
                    ambiguity_reason: (client_id == "deepseek-desktop").then(|| {
                        "deepseek-desktop sensitive Phase 3 operations require independent local user confirmation"
                            .to_string()
                    }),
                },
                false,
            ),
            Some(snap) => {
                let state = if snap.revoked_at.is_some() {
                    DesktopPairingState::Revoked
                } else if snap.management_scope == ManagementScope::Full {
                    DesktopPairingState::PairedFull
                } else {
                    DesktopPairingState::PairedLegacy
                };
                let verified_since = snap.scope_upgraded_at.unwrap_or(snap.paired_at);
                let conn_ok = snap.revoked_at.is_none()
                    && (snap.active_connections > 0
                        || snap.last_used_at.is_some_and(|t| t >= verified_since));
                (
                    DesktopPairingStatus {
                        state,
                        management_scope: (snap.revoked_at.is_none())
                            .then_some(snap.management_scope),
                        paired_app_path: snap.app_path.clone(),
                        paired_at: Some(snap.paired_at),
                        revoked_at: snap.revoked_at,
                        scope_upgraded_at: snap.scope_upgraded_at,
                        last_used_at: snap.last_used_at,
                        active_connections: snap.active_connections,
                        upgrade_required_for_full: state == DesktopPairingState::PairedLegacy,
                        provenance_ambiguous: snap.provenance_ambiguous
                            || client_id == "deepseek-desktop",
                        ambiguity_reason: snap.ambiguity_reason.clone(),
                    },
                    conn_ok,
                )
            }
        };

        let verification_status = if config.isolation_kind == DesktopIsolationKind::SharedWithCli
            && !config.isolation_proof.is_proven()
        {
            DesktopVerificationStatus::BlockedIsolationFailure
        } else {
            match pairing.state {
                DesktopPairingState::Unpaired | DesktopPairingState::Revoked => {
                    DesktopVerificationStatus::PendingPairing
                }
                DesktopPairingState::PairedLegacy => {
                    if !connectivity_verified {
                        if config.isolation_kind != DesktopIsolationKind::InAppSettingsOnly
                            && !config.registered_in_config
                        {
                            DesktopVerificationStatus::PendingConfiguration
                        } else {
                            DesktopVerificationStatus::PendingConnectivityVerification
                        }
                    } else {
                        DesktopVerificationStatus::PendingScopeUpgrade
                    }
                }
                DesktopPairingState::PairedFull => {
                    if connectivity_verified {
                        DesktopVerificationStatus::Verified
                    } else if config.isolation_kind != DesktopIsolationKind::InAppSettingsOnly
                        && !config.registered_in_config
                    {
                        DesktopVerificationStatus::PendingConfiguration
                    } else {
                        DesktopVerificationStatus::PendingConnectivityVerification
                    }
                }
            }
        };
        let complete = verification_status.is_complete();

        summary.total_clients += 1;
        if discovery.installed {
            summary.installed_clients += 1;
        }
        match config.isolation_kind {
            DesktopIsolationKind::DesktopDedicated => summary.desktop_dedicated += 1,
            DesktopIsolationKind::SharedWithCli => summary.shared_with_cli += 1,
            DesktopIsolationKind::InAppSettingsOnly => summary.in_app_settings_only += 1,
        }
        if matches!(
            pairing.state,
            DesktopPairingState::PairedLegacy | DesktopPairingState::PairedFull
        ) {
            summary.paired_clients += 1;
        }
        if pairing.state == DesktopPairingState::PairedFull {
            summary.full_scope_clients += 1;
        }
        match verification_status {
            DesktopVerificationStatus::Verified => summary.verified_clients += 1,
            DesktopVerificationStatus::BlockedIsolationFailure => {
                summary.blocked_isolation_clients += 1;
            }
            _ => summary.pending_clients += 1,
        }

        clients.push(DesktopClientPlanReport {
            client_id: client_id.to_string(),
            display_name: spec.display_name.clone(),
            discovery,
            config,
            pairing,
            verification_status,
            complete,
            connectivity_verified,
            registration_plan,
            next_steps: vec![spec.guidance.clone()],
        });
    }

    DesktopPlanReport {
        clients,
        zero_credentials_in_plan,
        zero_credentials_in_configs,
        summary,
    }
}

// =============================================================================
// Native Win32 CredUI authentication & kernel caller-binding (`#[cfg(windows)]`)
// =============================================================================

#[cfg(windows)]
mod native {
    use super::*;
    use std::ffi::c_void;
    use std::io::{Read, Write};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::ptr;
    use std::time::Duration;

    use crate::sys_windows::{
        OwnedHandle, current_user_sid, query_process_command_line, query_process_creation_and_ppid,
        query_process_executable_path, query_process_session_id, query_process_user_sid,
        stdin_is_console_tty, to_wide_null,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const UOI_FLAGS: u32 = 1;
    const WSF_VISIBLE: u32 = 0x0001;

    const CREDUIWIN_GENERIC: u32 = 0x0000_0001;
    const CREDUIWIN_ENUMERATE_CURRENT_USER: u32 = 0x0000_0200;

    const LOGON32_LOGON_INTERACTIVE: u32 = 2;
    const LOGON32_LOGON_NETWORK: u32 = 3;
    const LOGON32_PROVIDER_DEFAULT: u32 = 0;
    const ERROR_LOGON_TYPE_NOT_GRANTED: u32 = 1385;

    const TOKEN_INFORMATION_USER: u32 = 1;

    #[repr(C)]
    struct UserObjectFlags {
        f_inherit: i32,
        f_reserved: i32,
        dw_flags: u32,
    }

    #[repr(C)]
    struct CredUiInfoW {
        cb_size: u32,
        hwnd_parent: *mut c_void,
        psz_message_text: *const u16,
        psz_caption_text: *const u16,
        hbm_banner: *mut c_void,
    }

    #[repr(C)]
    struct TokenUser {
        sid: *mut c_void,
        attributes: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcessId() -> u32;
        fn GetConsoleProcessList(lpdw_process_list: *mut u32, dw_process_count: u32) -> u32;
        fn GetLastError() -> u32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetProcessWindowStation() -> *mut c_void;
        fn GetUserObjectInformationW(
            h_obj: *mut c_void,
            n_index: u32,
            pv_info: *mut c_void,
            n_length: u32,
            lpn_length_needed: *mut u32,
        ) -> i32;
    }

    #[link(name = "credui")]
    unsafe extern "system" {
        fn CredUIPromptForWindowsCredentialsW(
            p_ui_info: *const CredUiInfoW,
            dw_auth_error: u32,
            pul_auth_package: *mut u32,
            pv_in_auth_buffer: *const c_void,
            ul_in_auth_buffer_size: u32,
            ppv_out_auth_buffer: *mut *mut c_void,
            pul_out_auth_buffer_size: *mut u32,
            pf_save: *mut i32,
            dw_flags: u32,
        ) -> u32;
        fn CredUnPackAuthenticationBufferW(
            dw_flags: u32,
            p_auth_buffer: *mut c_void,
            cb_auth_buffer: u32,
            psz_user_name: *mut u16,
            pcch_max_user_name: *mut u32,
            psz_domain_name: *mut u16,
            pcch_max_domain_name: *mut u32,
            psz_password: *mut u16,
            pcch_max_password: *mut u32,
        ) -> i32;
        fn CredUIParseUserNameW(
            user_name: *const u16,
            user: *mut u16,
            user_buffer_size: u32,
            domain: *mut u16,
            domain_buffer_size: u32,
        ) -> u32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn LogonUserW(
            lpsz_username: *const u16,
            lpsz_domain: *const u16,
            lpsz_password: *const u16,
            dw_logon_type: u32,
            dw_logon_provider: u32,
            ph_token: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
    }

    struct ZeroizingWideBuf(Vec<u16>);
    impl Drop for ZeroizingWideBuf {
        fn drop(&mut self) {
            for slot in &mut self.0 {
                unsafe {
                    ptr::write_volatile(slot, 0);
                }
            }
        }
    }

    struct CoTaskAuthBuf {
        ptr: *mut c_void,
        len: usize,
    }
    impl Drop for CoTaskAuthBuf {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    let bytes = std::slice::from_raw_parts_mut(self.ptr.cast::<u8>(), self.len);
                    for b in bytes {
                        ptr::write_volatile(b, 0);
                    }
                    CoTaskMemFree(self.ptr);
                }
            }
        }
    }

    fn verify_interactive_desktop_session() -> Result<(), WindowsAuthOutcome> {
        let cur_pid = unsafe { GetCurrentProcessId() };
        let sess = query_process_session_id(cur_pid).unwrap_or(0);
        if sess == 0 {
            return Err(WindowsAuthOutcome::NonInteractiveSession {
                detail: "process is running in Session 0".to_string(),
            });
        }
        let hwinsta = unsafe { GetProcessWindowStation() };
        if hwinsta.is_null() {
            return Err(WindowsAuthOutcome::NonInteractiveSession {
                detail: "no process window station attached".to_string(),
            });
        }
        let mut flags = UserObjectFlags {
            f_inherit: 0,
            f_reserved: 0,
            dw_flags: 0,
        };
        let mut needed: u32 = 0;
        let ok = unsafe {
            GetUserObjectInformationW(
                hwinsta,
                UOI_FLAGS,
                (&raw mut flags).cast::<c_void>(),
                std::mem::size_of::<UserObjectFlags>() as u32,
                &raw mut needed,
            )
        };
        if ok == 0 || (flags.dw_flags & WSF_VISIBLE) == 0 {
            return Err(WindowsAuthOutcome::NonInteractiveSession {
                detail: "window station is not visible/interactive (WSF_VISIBLE unset)".to_string(),
            });
        }
        Ok(())
    }

    fn token_sid_string(token: *mut c_void) -> Option<String> {
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(
                token,
                TOKEN_INFORMATION_USER,
                ptr::null_mut(),
                0,
                &raw mut needed,
            );
        }
        let min_len = std::mem::size_of::<TokenUser>();
        if (needed as usize) < min_len {
            return None;
        }
        const _: () = assert!(std::mem::align_of::<usize>() >= std::mem::align_of::<TokenUser>());
        let word_count = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf: Vec<usize> = vec![0usize; word_count];
        let buf_bytes =
            u32::try_from(buf.len().saturating_mul(std::mem::size_of::<usize>())).ok()?;
        let mut returned: u32 = 0;
        if unsafe {
            GetTokenInformation(
                token,
                TOKEN_INFORMATION_USER,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes,
                &raw mut returned,
            )
        } == 0
        {
            return None;
        }
        if (returned as usize) < min_len {
            return None;
        }
        // SAFETY: `buf` is `usize`-aligned (>= align_of::<TokenUser>()) and `returned >= size_of::<TokenUser>()`.
        let tu = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
        if tu.sid.is_null() {
            return None;
        }
        let mut wide_ptr: *mut u16 = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(tu.sid, &raw mut wide_ptr) } == 0 || wide_ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while unsafe { *wide_ptr.add(len) } != 0 {
            len += 1;
        }
        let res = String::from_utf16(unsafe { std::slice::from_raw_parts(wide_ptr, len) }).ok();
        unsafe {
            LocalFree(wide_ptr.cast::<c_void>());
        }
        res
    }

    fn run_credui_blocking(reason: &str, expected_sid: &str) -> WindowsAuthOutcome {
        if let Err(outcome) = verify_interactive_desktop_session() {
            return outcome;
        }
        let caption_w = to_wide_null("pat&mat local authorization");
        let msg_w = to_wide_null(reason);
        let ui_info = CredUiInfoW {
            cb_size: std::mem::size_of::<CredUiInfoW>() as u32,
            hwnd_parent: ptr::null_mut(),
            psz_message_text: msg_w.as_ptr(),
            psz_caption_text: caption_w.as_ptr(),
            hbm_banner: ptr::null_mut(),
        };

        let mut auth_package: u32 = 0;
        let mut out_buf: *mut c_void = ptr::null_mut();
        let mut out_size: u32 = 0;
        let mut save: i32 = 0;
        let rc = unsafe {
            CredUIPromptForWindowsCredentialsW(
                &raw const ui_info,
                0,
                &raw mut auth_package,
                ptr::null(),
                0,
                &raw mut out_buf,
                &raw mut out_size,
                &raw mut save,
                CREDUIWIN_GENERIC | CREDUIWIN_ENUMERATE_CURRENT_USER,
            )
        };
        if rc != 0 {
            return classify_credui_win32_error(rc);
        }
        if out_buf.is_null() || out_size == 0 {
            return WindowsAuthOutcome::Unavailable {
                detail: "CredUI returned empty authentication buffer".to_string(),
            };
        }
        let auth_guard = CoTaskAuthBuf {
            ptr: out_buf,
            len: out_size as usize,
        };

        let mut raw_user = ZeroizingWideBuf(vec![0u16; 514]);
        let mut raw_domain = ZeroizingWideBuf(vec![0u16; 514]);
        let mut raw_pass = ZeroizingWideBuf(vec![0u16; 514]);
        let mut user_len = raw_user.0.len() as u32;
        let mut domain_len = raw_domain.0.len() as u32;
        let mut pass_len = raw_pass.0.len() as u32;
        let unpack_ok = unsafe {
            CredUnPackAuthenticationBufferW(
                0,
                auth_guard.ptr,
                auth_guard.len as u32,
                raw_user.0.as_mut_ptr(),
                &raw mut user_len,
                raw_domain.0.as_mut_ptr(),
                &raw mut domain_len,
                raw_pass.0.as_mut_ptr(),
                &raw mut pass_len,
            )
        };
        if unpack_ok == 0 {
            let err = unsafe { GetLastError() };
            return classify_credui_win32_error(err);
        }

        let mut parsed_user = ZeroizingWideBuf(vec![0u16; 514]);
        let mut parsed_domain = ZeroizingWideBuf(vec![0u16; 514]);
        let (user_ptr, domain_ptr) = if raw_domain.0[0] == 0 {
            let parse_rc = unsafe {
                CredUIParseUserNameW(
                    raw_user.0.as_ptr(),
                    parsed_user.0.as_mut_ptr(),
                    parsed_user.0.len() as u32,
                    parsed_domain.0.as_mut_ptr(),
                    parsed_domain.0.len() as u32,
                )
            };
            if parse_rc == 0 && parsed_user.0[0] != 0 {
                let d_ptr = if parsed_domain.0[0] == 0 {
                    ptr::null()
                } else {
                    parsed_domain.0.as_ptr()
                };
                (parsed_user.0.as_ptr(), d_ptr)
            } else {
                (raw_user.0.as_ptr(), ptr::null())
            }
        } else {
            (raw_user.0.as_ptr(), raw_domain.0.as_ptr())
        };

        let mut token_raw: *mut c_void = ptr::null_mut();
        let mut logon_ok = unsafe {
            LogonUserW(
                user_ptr,
                domain_ptr,
                raw_pass.0.as_ptr(),
                LOGON32_LOGON_NETWORK,
                LOGON32_PROVIDER_DEFAULT,
                &raw mut token_raw,
            )
        };
        if logon_ok == 0 && unsafe { GetLastError() } == ERROR_LOGON_TYPE_NOT_GRANTED {
            logon_ok = unsafe {
                LogonUserW(
                    user_ptr,
                    domain_ptr,
                    raw_pass.0.as_ptr(),
                    LOGON32_LOGON_INTERACTIVE,
                    LOGON32_PROVIDER_DEFAULT,
                    &raw mut token_raw,
                )
            };
        }
        if logon_ok == 0 {
            let err = unsafe { GetLastError() };
            return classify_credui_win32_error(err);
        }
        let Some(token) = OwnedHandle::from_raw(token_raw) else {
            return WindowsAuthOutcome::Unavailable {
                detail: "LogonUserW succeeded without returning a valid token".to_string(),
            };
        };
        let Some(verified_sid) = token_sid_string(token.0) else {
            return WindowsAuthOutcome::Unavailable {
                detail: "unable to inspect verified Windows logon token SID".to_string(),
            };
        };
        if verified_sid != expected_sid {
            return WindowsAuthOutcome::WrongUserAccount;
        }
        WindowsAuthOutcome::ApprovedVerifiedCurrentUser
    }

    /// Entry point for the isolated Windows CredUI helper child process (`__internal-win-credui`).
    /// Reads the bounded prompt reason from stdin, executes CredUI + LogonUserW + SID verification,
    /// writes ONLY the serialized [`WindowsAuthOutcome`] JSON (zero credentials) to stdout, and exits.
    pub fn run_native_credui_helper_cli() -> i32 {
        let mut raw_reason = Vec::new();
        let mut limited = std::io::stdin().take(4096);
        let _ = limited.read_to_end(&mut raw_reason);
        let reason_str = String::from_utf8_lossy(&raw_reason).trim().to_string();
        let reason = if reason_str.is_empty() {
            "patmat management operation"
        } else {
            reason_str.as_str()
        };
        let outcome = match current_user_sid() {
            Ok(expected_sid) => run_credui_blocking(reason, &expected_sid),
            Err(err) => WindowsAuthOutcome::Unavailable {
                detail: err.message,
            },
        };
        if let Ok(json) = serde_json::to_vec(&outcome) {
            let mut out = std::io::stdout();
            let _ = out.write_all(&json);
            let _ = out.flush();
        }
        0
    }

    /// Perform native Windows interactive local user authentication via CredUI + LogonUserW +
    /// current-user SID verification in an isolated helper child process, bounded by
    /// [`WINDOWS_AUTH_TIMEOUT_SECS`]. On timeout, the helper process is terminated cleanly so no
    /// thread leaks and any open Windows CredUI broker dialog is dismissed immediately.
    pub fn evaluate_native_local_auth(reason: &str) -> Result<(), PatmatError> {
        if let Err(outcome) = verify_interactive_desktop_session() {
            return evaluate_windows_auth_outcome(&outcome, reason);
        }
        let exe = std::env::current_exe().map_err(|e| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                format!("cannot resolve patmat-rs executable for Windows auth helper: {e}"),
            )
            .with_stage("auth")
        })?;
        let mut child = Command::new(exe)
            .arg(INTERNAL_WIN_CREDUI_SUBCOMMAND)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| {
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!("failed to spawn Windows authentication helper process: {e}"),
                )
                .with_stage("auth")
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(reason.as_bytes());
            let _ = stdin.flush();
        }
        let outcome = wait_for_auth_helper_child(
            child,
            Duration::from_secs(u64::from(WINDOWS_AUTH_TIMEOUT_SECS)),
        );
        evaluate_windows_auth_outcome(&outcome, reason)
    }

    /// Return the current client's interactive Windows console binding label (`wincon:sess<id>:host<pid>`).
    /// Requires both an attached interactive console TTY (`GetConsoleMode` + `GetConsoleProcessList`)
    /// and a genuine console host ancestor matching daemon-side [`infer_console_anchor_pid`].
    pub fn current_console_binding_label() -> Option<String> {
        if !stdin_is_console_tty() {
            return None;
        }
        let mut list = [0u32; 64];
        let count = unsafe { GetConsoleProcessList(list.as_mut_ptr(), list.len() as u32) };
        if count == 0 {
            return None;
        }
        let pid = unsafe { GetCurrentProcessId() };
        let session_id = query_process_session_id(pid).filter(|&s| s > 0)?;
        let console_anchor = infer_console_anchor_pid(pid, session_id)?;
        Some(format_windows_console_label(session_id, console_anchor))
    }

    /// Collect a kernel [`WindowsProcessSnapshot`] for `pid`, finding its console anchor from the
    /// process ancestry (walking strictly to a genuine console host executable inside the session).
    pub fn collect_process_snapshot(pid: u32) -> Option<WindowsProcessSnapshot> {
        let (creation_time_100ns, ppid) = query_process_creation_and_ppid(pid)?;
        let session_id = query_process_session_id(pid)?;
        let user_sid = query_process_user_sid(pid)?;
        let canonical_executable = query_process_executable_path(pid)?;
        let console_host_pid = infer_console_anchor_pid(pid, session_id);
        let has_interactive_console = session_id > 0 && console_host_pid.is_some();
        Some(WindowsProcessSnapshot {
            pid,
            ppid,
            creation_time_100ns,
            session_id,
            console_host_pid,
            has_interactive_console,
            user_sid,
            canonical_executable,
        })
    }

    /// Walk up the Windows process parent chain inside `session_id` to find a genuine interactive
    /// terminal / console host anchor (`conhost.exe`, `OpenConsole.exe`, `WindowsTerminal.exe`,
    /// `mintty.exe`, `wezterm-gui.exe`, `alacritty.exe`, `herdr.exe`). Returns `None` for headless
    /// or GUI Session>0 processes (e.g. spawned under `explorer.exe`) with no console host.
    fn infer_console_anchor_pid(start_pid: u32, session_id: u32) -> Option<u32> {
        if session_id == 0 {
            return None;
        }
        let mut cur = start_pid;
        let mut ancestry = Vec::new();
        for _ in 0..16 {
            let Some(proc_session) = query_process_session_id(cur) else {
                break;
            };
            if proc_session != session_id {
                break;
            }
            if let Some(exe) = query_process_executable_path(cur) {
                ancestry.push((cur, proc_session, exe));
            }
            let Some((_, ppid)) = query_process_creation_and_ppid(cur) else {
                break;
            };
            if ppid <= 4 || ppid == cur {
                break;
            }
            cur = ppid;
        }
        infer_console_anchor_pid_from_ancestry(session_id, &ancestry)
    }

    /// Check via kernel process inspection whether `pid` belongs to an interactive Windows console.
    pub fn peer_has_interactive_console(pid: u32) -> bool {
        collect_process_snapshot(pid).is_some_and(|s| s.has_interactive_console)
    }

    fn inspect_windows_cli_binding_impl(
        peer_pid: Option<u32>,
        client_console_label: Option<&str>,
        require_client_label: bool,
    ) -> Result<WindowsCliBinding, String> {
        let peer_pid = peer_pid.ok_or_else(|| "missing kernel IPC peer PID".to_string())?;
        let expected_sid = current_user_sid().map_err(|e| e.message)?;
        let peer = collect_process_snapshot(peer_pid).ok_or_else(|| {
            format!("unable to inspect Windows process info for peer pid {peer_pid}")
        })?;
        let parent = collect_process_snapshot(peer.ppid).ok_or_else(|| {
            format!(
                "unable to inspect Windows process info for parent pid {}",
                peer.ppid
            )
        })?;
        let (parent_cmd, grandparent) = if is_system_cmd_exe(&parent.canonical_executable) {
            let cmd = query_process_command_line(parent.pid);
            let gp = if parent.ppid > 4 && parent.ppid != parent.pid {
                collect_process_snapshot(parent.ppid)
            } else {
                None
            };
            (cmd, gp)
        } else {
            (None, None)
        };
        derive_windows_cli_binding_with_launcher(
            &peer,
            &parent,
            parent_cmd.as_deref(),
            grandparent.as_ref(),
            &expected_sid,
            client_console_label,
            require_client_label,
        )
    }

    /// Inspect the kernel process table on Windows to derive a verifiable CLI instance binding.
    pub fn inspect_windows_cli_binding_from_kernel(
        peer_pid: Option<u32>,
    ) -> Result<WindowsCliBinding, String> {
        inspect_windows_cli_binding_impl(peer_pid, None, false)
    }

    /// Inspect the kernel process table + client console label to bind a Windows CLI session.
    pub fn inspect_windows_cli_binding(
        peer_pid: Option<u32>,
        client_console_label: Option<&str>,
    ) -> Result<WindowsCliBinding, String> {
        inspect_windows_cli_binding_impl(peer_pid, client_console_label, true)
    }

    /// Check via Win32 kernel queries whether a bound Windows CLI instance is still alive with the
    /// exact same `(pid, creation_time, console_token, executable, user_sid)`.
    pub fn is_windows_bound_process_alive(binding: &WindowsCliBinding) -> bool {
        let Ok(expected_sid) = current_user_sid() else {
            return false;
        };
        let cur = collect_process_snapshot(binding.bound_pid);
        is_windows_binding_alive(binding, cur.as_ref(), &expected_sid)
    }
}

#[cfg(windows)]
pub use native::{
    collect_process_snapshot, current_console_binding_label, evaluate_native_local_auth,
    inspect_windows_cli_binding, inspect_windows_cli_binding_from_kernel,
    is_windows_bound_process_alive, peer_has_interactive_console, run_native_credui_helper_cli,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys_windows::WINDOWS_TO_UNIX_EPOCH_100NS;

    fn sample_snap(
        pid: u32,
        ppid: u32,
        secs_after_epoch: u64,
        session_id: u32,
        console_host_pid: Option<u32>,
        exe: &str,
    ) -> WindowsProcessSnapshot {
        WindowsProcessSnapshot {
            pid,
            ppid,
            creation_time_100ns: WINDOWS_TO_UNIX_EPOCH_100NS + secs_after_epoch * 10_000_000,
            session_id,
            console_host_pid,
            has_interactive_console: console_host_pid.is_some(),
            user_sid: "S-1-5-21-100-200-300-1001".to_string(),
            canonical_executable: PathBuf::from(exe),
        }
    }

    #[test]
    fn windows_auth_policy_fails_closed_for_all_non_verified_outcomes() {
        assert!(
            evaluate_windows_auth_outcome(&WindowsAuthOutcome::ApprovedVerifiedCurrentUser, "who")
                .is_ok()
        );
        for denied in [
            WindowsAuthOutcome::Cancelled,
            WindowsAuthOutcome::TimedOut,
            WindowsAuthOutcome::NonInteractiveSession {
                detail: "Session 0".into(),
            },
            WindowsAuthOutcome::WrongUserAccount,
            WindowsAuthOutcome::CredentialsInvalid {
                detail: "bad password".into(),
            },
            WindowsAuthOutcome::Unavailable {
                detail: "credui missing".into(),
            },
        ] {
            let err = evaluate_windows_auth_outcome(&denied, "send").unwrap_err();
            assert_eq!(err.code, ErrorCode::AuthDenied);
        }
        assert_eq!(
            classify_credui_win32_error(WIN32_ERROR_CANCELLED),
            WindowsAuthOutcome::Cancelled
        );
        assert_eq!(
            classify_credui_win32_error(WIN32_ERROR_TIMEOUT),
            WindowsAuthOutcome::TimedOut
        );
        assert!(operation_requires_independent_auth("pair"));
        assert!(operation_requires_independent_auth("upgrade"));
        assert!(operation_requires_independent_auth("revoke"));
        assert!(!operation_requires_independent_auth("who"));
    }

    #[test]
    fn windows_caller_binding_rejects_env_copy_child_reopen_headless_and_pid_reuse() {
        let sid = "S-1-5-21-100-200-300-1001";
        let parent = sample_snap(
            1200,
            900,
            1_700_000_000,
            1,
            Some(900),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        );
        let peer = sample_snap(
            2400,
            1200,
            1_700_000_010,
            1,
            Some(900),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        let label = format_windows_console_label(1, 900);
        let session_binding =
            derive_windows_cli_binding(&peer, &parent, sid, Some(&label), true).unwrap();
        assert!(is_windows_binding_alive(
            &session_binding,
            Some(&parent),
            sid
        ));

        // 1. Same parent CLI instance invoking a second patmat-rs.exe succeeds.
        let peer2 = sample_snap(
            2405,
            1200,
            1_700_000_020,
            1,
            Some(900),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        let caller2 = derive_windows_cli_binding(&peer2, &parent, sid, Some(&label), true).unwrap();
        assert!(verify_windows_binding_matches(&session_binding, &caller2).is_ok());

        // 2. Child process / subshell inside the same console gets different direct parent PID -> rejected.
        let subshell = sample_snap(
            1300,
            1200,
            1_700_000_030,
            1,
            Some(900),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        );
        let child_peer = sample_snap(
            2500,
            1300,
            1_700_000_035,
            1,
            Some(900),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        let child_binding =
            derive_windows_cli_binding(&child_peer, &subshell, sid, Some(&label), true).unwrap();
        assert!(verify_windows_binding_matches(&session_binding, &child_binding).is_err());

        // 3. Reopened terminal reusing same PID with newer creation_time -> rejected.
        let reopened_parent = sample_snap(
            1200,
            900,
            1_700_000_500,
            1,
            Some(900),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        );
        assert!(!is_windows_binding_alive(
            &session_binding,
            Some(&reopened_parent),
            sid
        ));

        // 4. Env-copy from another terminal window (different console host PID) -> rejected.
        let other_parent = sample_snap(
            1800,
            950,
            1_700_000_005,
            1,
            Some(950),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        );
        let other_peer = sample_snap(
            2600,
            1800,
            1_700_000_040,
            1,
            Some(950),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        let other_label = format_windows_console_label(1, 950);
        let other_binding =
            derive_windows_cli_binding(&other_peer, &other_parent, sid, Some(&other_label), true)
                .unwrap();
        assert!(verify_windows_binding_matches(&session_binding, &other_binding).is_err());

        // 5. Ordinary background/headless process (no interactive console) -> cannot bind!
        let headless_parent = sample_snap(
            3000,
            500,
            1_700_000_000,
            1,
            None,
            r"C:\Windows\System32\cmd.exe",
        );
        let headless_peer = sample_snap(
            3001,
            3000,
            1_700_000_005,
            1,
            None,
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        assert!(
            derive_windows_cli_binding(&headless_peer, &headless_parent, sid, None, false).is_err()
        );

        // 6. PID reuse start-time inversion (parent newer than peer) -> rejected!
        let newer_parent = sample_snap(
            1200,
            900,
            1_700_000_999,
            1,
            Some(900),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        );
        assert!(derive_windows_cli_binding(&peer, &newer_parent, sid, Some(&label), true).is_err());
    }

    #[test]
    fn windows_desktop_client_specs_enforce_dedicated_shared_and_in_app_rules() {
        let specs = windows_desktop_client_specs(
            Path::new(r"C:\Users\Alice"),
            Path::new(r"C:\Users\Alice\AppData\Roaming"),
            Path::new(r"C:\Users\Alice\AppData\Local"),
            Path::new(r"C:\Program Files"),
        );
        assert_eq!(specs.len(), 4);

        let claude = specs
            .iter()
            .find(|s| s.client_id == "claude-desktop")
            .unwrap();
        assert_eq!(
            claude.isolation_kind,
            DesktopIsolationKind::DesktopDedicated
        );
        assert!(claude.default_auto_write_allowed);
        assert_eq!(
            claude.config_path.as_deref(),
            Some(
                Path::new(r"C:\Users\Alice\AppData\Roaming")
                    .join("Claude")
                    .join("claude_desktop_config.json")
                    .as_path()
            )
        );

        let ag = specs
            .iter()
            .find(|s| s.client_id == "antigravity-desktop")
            .unwrap();
        assert_eq!(ag.isolation_kind, DesktopIsolationKind::SharedWithCli);
        assert!(!ag.default_auto_write_allowed);
        assert_eq!(ag.shared_cli_name.as_deref(), Some("agy"));

        let codex = specs
            .iter()
            .find(|s| s.client_id == "codex-desktop")
            .unwrap();
        assert_eq!(codex.isolation_kind, DesktopIsolationKind::SharedWithCli);
        assert!(!codex.default_auto_write_allowed);
        assert_eq!(codex.shared_cli_name.as_deref(), Some("codex"));

        let ds = specs
            .iter()
            .find(|s| s.client_id == "deepseek-desktop")
            .unwrap();
        assert_eq!(ds.isolation_kind, DesktopIsolationKind::InAppSettingsOnly);
        assert!(ds.config_path.is_none());
        assert!(!ds.default_auto_write_allowed);
    }

    #[test]
    fn windows_console_anchor_rejects_headless_explorer_ancestry_and_honors_client_label() {
        // Headless / GUI Session>0 process under explorer.exe has NO real console host -> None.
        let headless_chain = vec![
            (
                2400,
                1,
                PathBuf::from(r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe"),
            ),
            (
                1800,
                1,
                PathBuf::from(r"C:\Program Files\SomeGuiApp\app.exe"),
            ),
            (700, 1, PathBuf::from(r"C:\Windows\explorer.exe")),
        ];
        assert_eq!(
            infer_console_anchor_pid_from_ancestry(1, &headless_chain),
            None
        );

        // Session 0 always returns None even if a console host name appears.
        let session0_chain = vec![
            (
                2400,
                0,
                PathBuf::from(r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe"),
            ),
            (500, 0, PathBuf::from(r"C:\Windows\System32\conhost.exe")),
        ];
        assert_eq!(
            infer_console_anchor_pid_from_ancestry(0, &session0_chain),
            None
        );

        // Real Windows Terminal / OpenConsole / conhost ancestry resolves the console host PID.
        let wt_chain = vec![
            (
                2400,
                1,
                PathBuf::from(r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe"),
            ),
            (
                1200,
                1,
                PathBuf::from(r"C:\Program Files\PowerShell\7\pwsh.exe"),
            ),
            (
                900,
                1,
                PathBuf::from(r"C:\Program Files\WindowsApps\OpenConsole.exe"),
            ),
            (
                850,
                1,
                PathBuf::from(r"C:\Program Files\WindowsApps\WindowsTerminal.exe"),
            ),
        ];
        assert_eq!(
            infer_console_anchor_pid_from_ancestry(1, &wt_chain),
            Some(900)
        );

        // Client console label is ALWAYS verified whenever supplied (even if require_client_label=false).
        let sid = "S-1-5-21-100-200-300-1001";
        let parent = sample_snap(
            1200,
            900,
            1_700_000_000,
            1,
            Some(900),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        );
        let peer = sample_snap(
            2400,
            1200,
            1_700_000_010,
            1,
            Some(900),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        let wrong_label = format_windows_console_label(1, 999);
        assert!(
            derive_windows_cli_binding(&peer, &parent, sid, Some(&wrong_label), false).is_err(),
            "mismatched client_console_label must be rejected whenever provided"
        );
    }

    #[test]
    fn windows_patmat_cmd_transient_launcher_unwraps_only_verified_single_hop_and_blocks_inheritance()
     {
        let sid = "S-1-5-21-100-200-300-1001";
        let label = format_windows_console_label(1, 900);
        let pwsh_shell = sample_snap(
            1200,
            900,
            1_700_000_000,
            1,
            Some(900),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        );
        let cmd_wrapper_1 = sample_snap(
            1900,
            1200,
            1_700_000_010,
            1,
            Some(900),
            r"C:\Windows\System32\cmd.exe",
        );
        let peer_1 = sample_snap(
            2400,
            1900,
            1_700_000_011,
            1,
            Some(900),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        let cmdline_1 = r#"C:\WINDOWS\system32\cmd.exe /c ""C:\Users\Alice\pat-mat\bin\patmat.cmd" manage session start""#;
        let binding_1 = derive_windows_cli_binding_with_launcher(
            &peer_1,
            &cmd_wrapper_1,
            Some(cmdline_1),
            Some(&pwsh_shell),
            sid,
            Some(&label),
            true,
        )
        .expect("verified patmat.cmd wrapper must unwrap onto pwsh parent");
        assert_eq!(binding_1.bound_pid, 1200);
        assert_eq!(
            binding_1.bound_executable,
            PathBuf::from(r"C:\Program Files\PowerShell\7\pwsh.exe")
        );

        // Second command invoked via a brand-new transient cmd.exe wrapper in the SAME pwsh shell
        // unwraps to the exact same stable pwsh binding!
        let cmd_wrapper_2 = sample_snap(
            1950,
            1200,
            1_700_000_020,
            1,
            Some(900),
            r"C:\Windows\System32\cmd.exe",
        );
        let peer_2 = sample_snap(
            2450,
            1950,
            1_700_000_021,
            1,
            Some(900),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        let cmdline_2 = r#""C:\Windows\System32\cmd.exe" /d /c "C:\Users\Alice\pat-mat\bin\patmat.cmd" manage who --json"#;
        let binding_2 = derive_windows_cli_binding_with_launcher(
            &peer_2,
            &cmd_wrapper_2,
            Some(cmdline_2),
            Some(&pwsh_shell),
            sid,
            Some(&label),
            true,
        )
        .unwrap();
        assert!(verify_windows_binding_matches(&binding_1, &binding_2).is_ok());

        // Interactive cmd.exe subshell inside pwsh has NO `/c patmat.cmd` -> MUST NOT unwrap!
        let interactive_cmd_subshell = sample_snap(
            1500,
            1200,
            1_700_000_030,
            1,
            Some(900),
            r"C:\Windows\System32\cmd.exe",
        );
        let subshell_peer = sample_snap(
            2500,
            1500,
            1_700_000_035,
            1,
            Some(900),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        let subshell_binding = derive_windows_cli_binding_with_launcher(
            &subshell_peer,
            &interactive_cmd_subshell,
            Some(r"C:\Windows\System32\cmd.exe"),
            Some(&pwsh_shell),
            sid,
            Some(&label),
            true,
        )
        .unwrap();
        assert_eq!(subshell_binding.bound_pid, 1500);
        assert!(verify_windows_binding_matches(&binding_1, &subshell_binding).is_err());

        // Child sub-agent running patmat.cmd unwraps only 1 hop to sub-agent -> MUST NOT inherit pwsh!
        let subagent = sample_snap(
            1800,
            1200,
            1_700_000_040,
            1,
            Some(900),
            r"C:\Users\Alice\AppData\Roaming\npm\claude.exe",
        );
        let subagent_cmd = sample_snap(
            1960,
            1800,
            1_700_000_041,
            1,
            Some(900),
            r"C:\Windows\System32\cmd.exe",
        );
        let subagent_peer = sample_snap(
            2560,
            1960,
            1_700_000_042,
            1,
            Some(900),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        let subagent_binding = derive_windows_cli_binding_with_launcher(
            &subagent_peer,
            &subagent_cmd,
            Some(cmdline_2),
            Some(&subagent),
            sid,
            Some(&label),
            true,
        )
        .unwrap();
        assert_eq!(subagent_binding.bound_pid, 1800);
        assert!(verify_windows_binding_matches(&binding_1, &subagent_binding).is_err());

        // Negative launcher command lines: /k, shell chaining, foreign patmat.cmd, non-system cmd.exe.
        let peer_exe = Path::new(r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe");
        let sys_cmd = Path::new(r"C:\Windows\System32\cmd.exe");
        assert!(!is_verified_patmat_cmd_launcher(
            peer_exe,
            sys_cmd,
            r#"C:\Windows\System32\cmd.exe /k "C:\Users\Alice\pat-mat\bin\patmat.cmd" manage who"#
        ));
        assert!(!is_verified_patmat_cmd_launcher(
            peer_exe,
            sys_cmd,
            r#"C:\Windows\System32\cmd.exe /c "C:\Users\Alice\pat-mat\bin\patmat.cmd" & evil.exe"#
        ));
        assert!(!is_verified_patmat_cmd_launcher(
            peer_exe,
            sys_cmd,
            r#"C:\Windows\System32\cmd.exe /c "C:\evil\patmat.cmd" manage who"#
        ));
        assert!(!is_verified_patmat_cmd_launcher(
            peer_exe,
            Path::new(r"C:\Users\Alice\fake\cmd.exe"),
            cmdline_2
        ));
        // Refuses unwrapping onto a console host (e.g. OpenConsole.exe / WindowsTerminal.exe).
        let console_gp = sample_snap(
            900,
            850,
            1_700_000_000,
            1,
            Some(900),
            r"C:\Program Files\WindowsApps\OpenConsole.exe",
        );
        let direct_con_cmd = sample_snap(
            1970,
            900,
            1_700_000_010,
            1,
            Some(900),
            r"C:\Windows\System32\cmd.exe",
        );
        let direct_con_peer = sample_snap(
            2570,
            1970,
            1_700_000_011,
            1,
            Some(900),
            r"C:\Users\Alice\pat-mat\bin\patmat-rs.exe",
        );
        assert!(
            derive_windows_cli_binding_with_launcher(
                &direct_con_peer,
                &direct_con_cmd,
                Some(cmdline_2),
                Some(&console_gp),
                sid,
                Some(&label),
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn windows_auth_helper_timeout_terminates_child_cleanly_without_orphans() {
        #[cfg(unix)]
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sleep");
        #[cfg(windows)]
        let child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping", "-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn ping sleep");

        let start = std::time::Instant::now();
        let outcome = wait_for_auth_helper_child(child, std::time::Duration::from_millis(120));
        assert_eq!(outcome, WindowsAuthOutcome::TimedOut);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "helper timeout must terminate child promptly instead of blocking"
        );
    }
}
