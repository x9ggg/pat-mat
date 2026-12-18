//! Fail-closed Linux native user authentication for explicit management CLI operations and
//! sensitive desktop confirmations (Issue #50; ADR 0005, Q21, Q22, Q28).
//!
//! Supported Linux-native authentication methods (strictly ordered, NEVER silently approving):
//! 1. Polkit `pkcheck` against `io.patmat.manage.authorize` (`auth_self`, non-cached) when the
//!    policy XML is installed and a graphical Polkit authentication agent session is available.
//! 2. Polkit `pkexec --disable-internal-agent --user <self> <true>` when a graphical Polkit
//!    authentication agent session is available (executes `/usr/bin/true` as the current user,
//!    never escalating to root).
//! 3. Interactive controlling-TTY password verification (echo disabled via `termios`, bounded by
//!    60s deadline, volatile memory zeroization) verified against Linux-PAM's `unix_chkpwd
//!    <username> nonull` helper for headless/SSH/plain-terminal Linux x64 and arm64 hosts.
//!
//! Security invariants:
//! - NEVER invokes `sudo` (prevents `NOPASSWD` or cached-timestamp silent bypass).
//! - NEVER silently approves when no authenticator is available or when no TTY/GUI agent exists.
//! - User denial, cancellation, or 60s timeout terminates immediately without falling through.
//! - Password bytes are zeroized with `write_volatile` immediately after verification and are
//!   never logged, persisted, or passed via command-line arguments or environment variables.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::ffi::CStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{Ordering, compiler_fence};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::envelope::sanitize_single_line;
use patmat_core::error::{ErrorCode, PatmatError};

use crate::sys_linux::validate_linux_tty_path;

/// Polkit action ID shipped in `packaging/linux/io.patmat.manage.policy`.
pub const POLKIT_ACTION_ID: &str = "io.patmat.manage.authorize";

/// Default system Polkit action policy path on Linux distributions.
pub const POLKIT_POLICY_PATH: &str = "/usr/share/polkit-1/actions/io.patmat.manage.policy";

/// Render the canonical non-cached `auth_self` Polkit policy XML for Linux installations.
#[allow(dead_code)] // Exposed for Linux packaging verification and tests.
pub fn render_polkit_policy_xml() -> &'static str {
    include_str!("../../../packaging/linux/io.patmat.manage.policy")
}

/// Zeroizing byte buffer for interactive TTY password entry.
struct ZeroizingSecret(Vec<u8>);

impl ZeroizingSecret {
    fn new() -> Self {
        Self(Vec::with_capacity(64))
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        for b in &mut self.0 {
            // SAFETY: `b` points to a valid mutable byte inside `self.0`.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
        self.0.clear();
    }
}

/// RAII guard restoring terminal `ECHO` flags on `/dev/tty` even on cancel, timeout, or error.
struct TtyEchoGuard {
    fd: libc::c_int,
    original: libc::termios,
}

impl TtyEchoGuard {
    fn disable_echo(fd: libc::c_int) -> Result<Self, String> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &raw mut orig) } != 0 {
            return Err(format!(
                "tcgetattr failed on controlling TTY: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        noecho.c_lflag |= libc::ECHONL;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const noecho) } != 0 {
            return Err(format!(
                "tcsetattr(noecho) failed on controlling TTY: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { fd, original: orig })
    }
}

impl Drop for TtyEchoGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &raw const self.original);
        }
    }
}

/// Input parameters for a Linux native local user authentication check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxAuthRequest {
    pub reason: String,
    pub username: String,
    pub uid: u32,
    pub peer_pid: Option<u32>,
    pub peer_start_ticks: Option<u64>,
    pub client_tty_path: Option<PathBuf>,
    pub timeout: Duration,
}

/// Detected Linux authentication provider capabilities on the host (injectable for tests).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxAuthCapabilities {
    pub pkcheck_bin: Option<PathBuf>,
    pub polkit_policy_installed: bool,
    pub pkexec_bin: Option<PathBuf>,
    pub true_bin: Option<PathBuf>,
    pub chkpwd_bin: Option<PathBuf>,
    pub has_graphical_polkit_session: bool,
}

/// Concrete Linux authentication method selected from [`LinuxAuthCapabilities`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinuxAuthMethod {
    PolkitPkcheck {
        pkcheck_bin: PathBuf,
        action_id: String,
        peer_pid: u32,
        peer_start_ticks: u64,
        uid: u32,
    },
    PolkitPkexec {
        pkexec_bin: PathBuf,
        true_bin: PathBuf,
        username: String,
    },
    PamUnixChkpwdTty {
        chkpwd_bin: PathBuf,
        tty_path: PathBuf,
        username: String,
    },
}

impl LinuxAuthMethod {
    pub const fn name(&self) -> &'static str {
        match self {
            LinuxAuthMethod::PolkitPkcheck { .. } => "polkit_pkcheck",
            LinuxAuthMethod::PolkitPkexec { .. } => "polkit_pkexec",
            LinuxAuthMethod::PamUnixChkpwdTty { .. } => "pam_unix_chkpwd_tty",
        }
    }
}

/// Deterministic outcome of attempting Linux native user authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinuxAuthOutcome {
    Approved {
        method: &'static str,
    },
    Denied {
        method: &'static str,
        detail: String,
    },
    Cancelled {
        method: &'static str,
        detail: String,
    },
    TimedOut {
        method: &'static str,
        timeout_secs: u32,
    },
    Unavailable {
        detail: String,
    },
}

impl LinuxAuthOutcome {
    /// Convert into `Result<(), PatmatError>` strictly fail-closed: ONLY `Approved` succeeds.
    pub fn into_result(self) -> Result<(), PatmatError> {
        match self {
            LinuxAuthOutcome::Approved { .. } => Ok(()),
            LinuxAuthOutcome::Denied { method, detail } => Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("local user authentication denied ({method}): {detail}"),
            )
            .with_stage("auth")),
            LinuxAuthOutcome::Cancelled { method, detail } => Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("local user authentication cancelled ({method}): {detail}"),
            )
            .with_stage("auth")),
            LinuxAuthOutcome::TimedOut {
                method,
                timeout_secs,
            } => Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("local user authentication timed out after {timeout_secs}s ({method})"),
            )
            .with_stage("auth")),
            LinuxAuthOutcome::Unavailable { detail } => Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "local user authentication unavailable on Linux (fail-closed; silent approval is forbidden): {detail}"
                ),
            )
            .with_stage("auth")
            .with_next_step(
                "Run inside a graphical Polkit session (`pkcheck`/`pkexec`) or an interactive controlling terminal with Linux-PAM `unix_chkpwd`.",
            )),
        }
    }
}

/// Pluggable execution seam so Linux authentication policy, fail-closed fallbacks, cancellation,
/// denial, and timeout paths are deterministically tested on every OS.
pub trait LinuxAuthRunner {
    fn execute(&self, method: &LinuxAuthMethod, req: &LinuxAuthRequest) -> LinuxAuthOutcome;
}

/// Build the ordered list of eligible Linux authentication methods for `req` under `caps`.
///
/// Never includes `sudo` and never fabricates a silent-approval fallback.
pub fn plan_linux_auth_methods(
    req: &LinuxAuthRequest,
    caps: &LinuxAuthCapabilities,
) -> Vec<LinuxAuthMethod> {
    let mut methods = Vec::new();

    if caps.has_graphical_polkit_session && caps.polkit_policy_installed {
        if let (Some(pkcheck), Some(pid), Some(start_ticks)) =
            (&caps.pkcheck_bin, req.peer_pid, req.peer_start_ticks)
        {
            if pid > 0 && start_ticks > 0 {
                methods.push(LinuxAuthMethod::PolkitPkcheck {
                    pkcheck_bin: pkcheck.clone(),
                    action_id: POLKIT_ACTION_ID.to_string(),
                    peer_pid: pid,
                    peer_start_ticks: start_ticks,
                    uid: req.uid,
                });
            }
        }
    }

    if caps.has_graphical_polkit_session {
        if let (Some(pkexec), Some(true_bin)) = (&caps.pkexec_bin, &caps.true_bin) {
            if !req.username.trim().is_empty() {
                methods.push(LinuxAuthMethod::PolkitPkexec {
                    pkexec_bin: pkexec.clone(),
                    true_bin: true_bin.clone(),
                    username: req.username.clone(),
                });
            }
        }
    }

    if let (Some(chkpwd), Some(tty_path)) = (&caps.chkpwd_bin, &req.client_tty_path) {
        if !req.username.trim().is_empty()
            && tty_path
                .to_str()
                .is_some_and(|s| validate_linux_tty_path(s).is_ok())
        {
            methods.push(LinuxAuthMethod::PamUnixChkpwdTty {
                chkpwd_bin: chkpwd.clone(),
                tty_path: tty_path.clone(),
                username: req.username.clone(),
            });
        }
    }

    methods
}

/// Evaluate Linux local user authentication across planned providers strictly fail-closed:
/// - `Approved` -> immediate `Approved`.
/// - `Denied`, `Cancelled`, or `TimedOut` -> immediate stop & fail closed (never retries next method).
/// - `Unavailable` -> tries next eligible interactive provider, or fails closed if none remain.
pub fn evaluate_linux_auth_with_runner(
    req: &LinuxAuthRequest,
    caps: &LinuxAuthCapabilities,
    runner: &dyn LinuxAuthRunner,
) -> LinuxAuthOutcome {
    if req.username.trim().is_empty() || req.uid == u32::MAX {
        return LinuxAuthOutcome::Unavailable {
            detail: "cannot resolve local Linux username/UID for authentication".to_string(),
        };
    }

    let methods = plan_linux_auth_methods(req, caps);
    if methods.is_empty() {
        let detail = if req.client_tty_path.is_none() && !caps.has_graphical_polkit_session {
            "no graphical Polkit authentication agent session is available for non-TTY confirmation"
                .to_string()
        } else {
            "neither Polkit (`pkcheck`/`pkexec` with active graphical agent) nor Linux-PAM `unix_chkpwd` with an interactive TTY is available".to_string()
        };
        return LinuxAuthOutcome::Unavailable { detail };
    }

    let mut unavailable_reasons = Vec::new();
    for method in &methods {
        match runner.execute(method, req) {
            ok @ LinuxAuthOutcome::Approved { .. } => return ok,
            stop @ (LinuxAuthOutcome::Denied { .. }
            | LinuxAuthOutcome::Cancelled { .. }
            | LinuxAuthOutcome::TimedOut { .. }) => return stop,
            LinuxAuthOutcome::Unavailable { detail } => {
                unavailable_reasons.push(format!("{}: {detail}", method.name()));
            }
        }
    }

    LinuxAuthOutcome::Unavailable {
        detail: unavailable_reasons.join("; "),
    }
}

/// Classify `pkcheck` exit status into a strict [`LinuxAuthOutcome`].
pub fn classify_pkcheck_exit(code: Option<i32>, stderr_hint: &str) -> LinuxAuthOutcome {
    match code {
        Some(0) => LinuxAuthOutcome::Approved {
            method: "polkit_pkcheck",
        },
        Some(126) => LinuxAuthOutcome::Cancelled {
            method: "polkit_pkcheck",
            detail: "authentication dialog dismissed by user".to_string(),
        },
        Some(1) => LinuxAuthOutcome::Denied {
            method: "polkit_pkcheck",
            detail: "not authorized via polkit".to_string(),
        },
        Some(2) | Some(127) => LinuxAuthOutcome::Unavailable {
            detail: if stderr_hint.trim().is_empty() {
                "polkit daemon or authentication agent unavailable".to_string()
            } else {
                sanitize_single_line(stderr_hint)
                    .unwrap_or_else(|_| "polkit unavailable".to_string())
            },
        },
        other => LinuxAuthOutcome::Denied {
            method: "polkit_pkcheck",
            detail: format!("polkit exited with status {other:?}"),
        },
    }
}

/// Classify `pkexec --disable-internal-agent` exit status into a strict [`LinuxAuthOutcome`].
pub fn classify_pkexec_exit(code: Option<i32>, stderr_hint: &str) -> LinuxAuthOutcome {
    match code {
        Some(0) => LinuxAuthOutcome::Approved {
            method: "polkit_pkexec",
        },
        Some(126) => LinuxAuthOutcome::Cancelled {
            method: "polkit_pkexec",
            detail: "user dismissed the polkit authentication dialog".to_string(),
        },
        Some(127) => {
            let lower = stderr_hint.to_ascii_lowercase();
            if lower.contains("no authentication agent")
                || lower.contains("not registered")
                || lower.contains("cannot connect")
                || lower.contains("polkit")
            {
                LinuxAuthOutcome::Unavailable {
                    detail: "no graphical polkit authentication agent available".to_string(),
                }
            } else {
                LinuxAuthOutcome::Denied {
                    method: "polkit_pkexec",
                    detail: "polkit authentication failed or not authorized".to_string(),
                }
            }
        }
        other => LinuxAuthOutcome::Denied {
            method: "polkit_pkexec",
            detail: format!("pkexec exited with status {other:?}"),
        },
    }
}

/// Classify Linux-PAM `unix_chkpwd <username> nonull` exit status.
pub fn classify_unix_chkpwd_exit(code: Option<i32>) -> LinuxAuthOutcome {
    match code {
        Some(0) => LinuxAuthOutcome::Approved {
            method: "pam_unix_chkpwd_tty",
        },
        Some(7) | Some(1) => LinuxAuthOutcome::Denied {
            method: "pam_unix_chkpwd_tty",
            detail: "password verification failed".to_string(),
        },
        other => LinuxAuthOutcome::Denied {
            method: "pam_unix_chkpwd_tty",
            detail: format!("unix_chkpwd exited with status {other:?}"),
        },
    }
}

fn is_regular_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn find_fixed_binary(candidates: &[&str]) -> Option<PathBuf> {
    for raw in candidates {
        let p = Path::new(raw);
        if is_regular_executable(p) {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Resolve the local OS username for `uid` strictly via `getpwuid` (never trusting `$USER`).
pub fn resolve_username_for_uid(uid: u32) -> Option<String> {
    unsafe {
        let pw = libc::getpwuid(uid as libc::uid_t);
        if pw.is_null() || (*pw).pw_name.is_null() {
            return None;
        }
        let s = CStr::from_ptr((*pw).pw_name).to_str().ok()?.trim();
        if s.is_empty() || s.contains('\0') {
            None
        } else {
            Some(s.to_string())
        }
    }
}

/// Probe Linux host authentication capabilities strictly read-only.
#[cfg(target_os = "linux")]
pub fn probe_linux_auth_capabilities() -> LinuxAuthCapabilities {
    let has_dbus = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    let has_gui = std::env::var("DISPLAY")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
        || std::env::var("WAYLAND_DISPLAY")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
    let polkit_policy_installed = Path::new(POLKIT_POLICY_PATH).is_file();

    LinuxAuthCapabilities {
        pkcheck_bin: find_fixed_binary(&["/usr/bin/pkcheck", "/bin/pkcheck"]),
        polkit_policy_installed,
        pkexec_bin: find_fixed_binary(&["/usr/bin/pkexec", "/bin/pkexec"]),
        true_bin: find_fixed_binary(&["/usr/bin/true", "/bin/true"]),
        chkpwd_bin: find_fixed_binary(&[
            "/usr/sbin/unix_chkpwd",
            "/sbin/unix_chkpwd",
            "/usr/libexec/unix_chkpwd",
        ]),
        has_graphical_polkit_session: has_dbus && has_gui,
    }
}

#[allow(dead_code)] // Shared helper used by Linux native auth execution and unit tests.
enum ChildWaitResult {
    Exited { code: Option<i32>, stderr: String },
    TimedOut,
    SpawnFailed(String),
}

fn run_command_with_timeout(
    mut cmd: Command,
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
) -> ChildWaitResult {
    cmd.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return ChildWaitResult::SpawnFailed(e.to_string()),
    };

    if let Some(payload) = stdin_payload {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload);
            let _ = stdin.flush();
        }
    }

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stderr_buf = String::new();
                if let Some(mut err_pipe) = child.stderr.take() {
                    use std::io::Read;
                    let mut raw = [0u8; 2048];
                    if let Ok(n) = err_pipe.read(&mut raw) {
                        stderr_buf = String::from_utf8_lossy(&raw[..n]).into_owned();
                    }
                }
                return ChildWaitResult::Exited {
                    code: status.code(),
                    stderr: stderr_buf,
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return ChildWaitResult::TimedOut;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                thread::sleep(rem.min(Duration::from_millis(20)));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return ChildWaitResult::SpawnFailed(e.to_string());
            }
        }
    }
}

enum TtyPromptResult {
    Password(ZeroizingSecret),
    Cancelled,
    TimedOut,
    Unavailable(String),
}

fn read_tty_password_with_timeout(
    tty_path: &Path,
    reason: &str,
    username: &str,
    timeout: Duration,
) -> TtyPromptResult {
    let Some(tty_str) = tty_path.to_str() else {
        return TtyPromptResult::Unavailable("non-UTF-8 TTY path".to_string());
    };
    if let Err(e) = validate_linux_tty_path(tty_str) {
        return TtyPromptResult::Unavailable(e);
    }
    let meta = match fs::symlink_metadata(tty_path) {
        Ok(m) => m,
        Err(e) => return TtyPromptResult::Unavailable(format!("cannot stat TTY: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_char_device() {
        return TtyPromptResult::Unavailable(
            "controlling TTY path is not a character device".to_string(),
        );
    }

    let mut tty = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NOFOLLOW)
        .open(tty_path)
    {
        Ok(f) => f,
        Err(e) => return TtyPromptResult::Unavailable(format!("cannot open TTY: {e}")),
    };
    let fd = tty.as_raw_fd();
    if unsafe { libc::isatty(fd) } != 1 {
        return TtyPromptResult::Unavailable("opened device is not a TTY".to_string());
    }

    let _echo_guard = match TtyEchoGuard::disable_echo(fd) {
        Ok(g) => g,
        Err(e) => return TtyPromptResult::Unavailable(e),
    };

    let clean_reason = sanitize_single_line(reason).unwrap_or_else(|_| "Authorize patmat".into());
    let prompt = format!("\n[patmat] {clean_reason}\n[patmat] Password for {username}: ");
    if tty.write_all(prompt.as_bytes()).is_err() || tty.flush().is_err() {
        return TtyPromptResult::Unavailable("failed writing auth prompt to TTY".to_string());
    }

    let mut secret = ZeroizingSecret::new();
    let deadline = Instant::now() + timeout;
    loop {
        let now = Instant::now();
        if now >= deadline {
            let _ = tty.write_all(b"\n");
            return TtyPromptResult::TimedOut;
        }
        let rem_ms = deadline.saturating_duration_since(now).as_millis().min(250) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&raw mut pfd, 1, rem_ms.max(1)) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                let _ = tty.write_all(b"\n");
                return TtyPromptResult::Cancelled;
            }
            return TtyPromptResult::Unavailable(format!("poll on TTY failed: {err}"));
        }
        if rc == 0 {
            continue;
        }
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            return TtyPromptResult::Cancelled;
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            let mut byte = [0u8; 1];
            let n = unsafe { libc::read(fd, byte.as_mut_ptr().cast::<libc::c_void>(), 1) };
            if n <= 0 {
                let _ = tty.write_all(b"\n");
                return TtyPromptResult::Cancelled;
            }
            match byte[0] {
                b'\n' | b'\r' => {
                    if secret.as_slice().is_empty() {
                        return TtyPromptResult::Cancelled;
                    }
                    return TtyPromptResult::Password(secret);
                }
                0x03 | 0x04 => {
                    // Ctrl-C / Ctrl-D
                    let _ = tty.write_all(b"\n");
                    return TtyPromptResult::Cancelled;
                }
                0x7f | 0x08 => {
                    if let Some(mut last) = secret.0.pop() {
                        unsafe {
                            std::ptr::write_volatile(&mut last, 0);
                        }
                    }
                }
                b => {
                    if secret.0.len() < 1024 {
                        secret.0.push(b);
                    }
                }
            }
        }
    }
}

/// Real OS Linux authentication runner executing `pkcheck`, `pkexec`, or TTY `unix_chkpwd`.
pub struct OsLinuxAuthRunner;

impl LinuxAuthRunner for OsLinuxAuthRunner {
    fn execute(&self, method: &LinuxAuthMethod, req: &LinuxAuthRequest) -> LinuxAuthOutcome {
        let timeout_secs = req.timeout.as_secs().max(1) as u32;
        match method {
            LinuxAuthMethod::PolkitPkcheck {
                pkcheck_bin,
                action_id,
                peer_pid,
                peer_start_ticks,
                uid,
            } => {
                let mut cmd = Command::new(pkcheck_bin);
                cmd.args([
                    "--action-id",
                    action_id,
                    "--process",
                    &format!("{peer_pid},{peer_start_ticks},{uid}"),
                    "--allow-user-interaction",
                    "--detail",
                    "patmat.operation",
                    &sanitize_single_line(&req.reason)
                        .unwrap_or_else(|_| "Authorize patmat".into()),
                ]);
                match run_command_with_timeout(cmd, None, req.timeout) {
                    ChildWaitResult::Exited { code, stderr } => {
                        classify_pkcheck_exit(code, &stderr)
                    }
                    ChildWaitResult::TimedOut => LinuxAuthOutcome::TimedOut {
                        method: method.name(),
                        timeout_secs,
                    },
                    ChildWaitResult::SpawnFailed(e) => LinuxAuthOutcome::Unavailable {
                        detail: format!("failed spawning pkcheck: {e}"),
                    },
                }
            }
            LinuxAuthMethod::PolkitPkexec {
                pkexec_bin,
                true_bin,
                username,
            } => {
                let mut cmd = Command::new(pkexec_bin);
                cmd.args(["--disable-internal-agent", "--user", username]);
                cmd.arg(true_bin);
                match run_command_with_timeout(cmd, None, req.timeout) {
                    ChildWaitResult::Exited { code, stderr } => classify_pkexec_exit(code, &stderr),
                    ChildWaitResult::TimedOut => LinuxAuthOutcome::TimedOut {
                        method: method.name(),
                        timeout_secs,
                    },
                    ChildWaitResult::SpawnFailed(e) => LinuxAuthOutcome::Unavailable {
                        detail: format!("failed spawning pkexec: {e}"),
                    },
                }
            }
            LinuxAuthMethod::PamUnixChkpwdTty {
                chkpwd_bin,
                tty_path,
                username,
            } => {
                let started = Instant::now();
                let password = match read_tty_password_with_timeout(
                    tty_path,
                    &req.reason,
                    username,
                    req.timeout,
                ) {
                    TtyPromptResult::Password(p) => p,
                    TtyPromptResult::Cancelled => {
                        return LinuxAuthOutcome::Cancelled {
                            method: method.name(),
                            detail: "password entry cancelled on controlling TTY".to_string(),
                        };
                    }
                    TtyPromptResult::TimedOut => {
                        return LinuxAuthOutcome::TimedOut {
                            method: method.name(),
                            timeout_secs,
                        };
                    }
                    TtyPromptResult::Unavailable(detail) => {
                        return LinuxAuthOutcome::Unavailable { detail };
                    }
                };

                let remaining = req.timeout.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return LinuxAuthOutcome::TimedOut {
                        method: method.name(),
                        timeout_secs,
                    };
                }

                // Linux-PAM `unix_chkpwd <user> nonull` reads `<password>\0` from stdin and
                // exits 0 ONLY when the password matches the local user's shadow entry.
                let mut payload =
                    ZeroizingSecret(Vec::with_capacity(password.as_slice().len() + 1));
                payload.0.extend_from_slice(password.as_slice());
                payload.0.push(0);
                drop(password);

                let mut cmd = Command::new(chkpwd_bin);
                cmd.args([username.as_str(), "nonull"]);
                match run_command_with_timeout(cmd, Some(payload.as_slice()), remaining) {
                    ChildWaitResult::Exited { code, .. } => classify_unix_chkpwd_exit(code),
                    ChildWaitResult::TimedOut => LinuxAuthOutcome::TimedOut {
                        method: method.name(),
                        timeout_secs,
                    },
                    ChildWaitResult::SpawnFailed(e) => LinuxAuthOutcome::Unavailable {
                        detail: format!("failed spawning unix_chkpwd: {e}"),
                    },
                }
            }
        }
    }
}

/// Top-level Linux native local user authentication entrypoint wired into `manage.rs`.
#[cfg(target_os = "linux")]
pub fn evaluate_native_linux_auth(
    reason: &str,
    peer_pid: Option<u32>,
    client_tty_path: Option<&str>,
    timeout_secs: u32,
) -> Result<(), PatmatError> {
    let uid = crate::paths::effective_uid();
    let username = resolve_username_for_uid(uid).ok_or_else(|| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!("cannot resolve local username for uid {uid} (fail-closed)"),
        )
        .with_stage("auth")
    })?;

    let peer_start_ticks = peer_pid.and_then(|pid| {
        crate::sys_linux::read_linux_proc_snapshot_in(
            Path::new("/proc"),
            pid,
            crate::sys_linux::linux_clk_tck(),
        )
        .ok()
        .map(|s| s.stat.start_time_ticks)
    });

    let tty_buf = client_tty_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let req = LinuxAuthRequest {
        reason: reason.to_string(),
        username,
        uid,
        peer_pid,
        peer_start_ticks,
        client_tty_path: tty_buf,
        timeout: Duration::from_secs(u64::from(timeout_secs.max(1))),
    };
    let caps = probe_linux_auth_capabilities();
    evaluate_linux_auth_with_runner(&req, &caps, &OsLinuxAuthRunner).into_result()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct StubRunner {
        outcomes: RefCell<Vec<LinuxAuthOutcome>>,
        invoked: RefCell<Vec<&'static str>>,
    }

    impl StubRunner {
        fn new(outcomes: Vec<LinuxAuthOutcome>) -> Self {
            Self {
                outcomes: RefCell::new(outcomes),
                invoked: RefCell::new(Vec::new()),
            }
        }
    }

    impl LinuxAuthRunner for StubRunner {
        fn execute(&self, method: &LinuxAuthMethod, _req: &LinuxAuthRequest) -> LinuxAuthOutcome {
            self.invoked.borrow_mut().push(method.name());
            let mut list = self.outcomes.borrow_mut();
            if list.is_empty() {
                LinuxAuthOutcome::Unavailable {
                    detail: "no stub outcome".to_string(),
                }
            } else {
                list.remove(0)
            }
        }
    }

    fn base_req(with_tty: bool) -> LinuxAuthRequest {
        LinuxAuthRequest {
            reason: "Authorize patmat manage who".to_string(),
            username: "alice".to_string(),
            uid: 1000,
            peer_pid: Some(4242),
            peer_start_ticks: Some(12345),
            client_tty_path: with_tty.then(|| PathBuf::from("/dev/pts/3")),
            timeout: Duration::from_secs(60),
        }
    }

    fn full_caps() -> LinuxAuthCapabilities {
        LinuxAuthCapabilities {
            pkcheck_bin: Some(PathBuf::from("/usr/bin/pkcheck")),
            polkit_policy_installed: true,
            pkexec_bin: Some(PathBuf::from("/usr/bin/pkexec")),
            true_bin: Some(PathBuf::from("/usr/bin/true")),
            chkpwd_bin: Some(PathBuf::from("/sbin/unix_chkpwd")),
            has_graphical_polkit_session: true,
        }
    }

    #[test]
    fn polkit_policy_xml_enforces_fresh_auth_self_and_never_caches() {
        let xml = render_polkit_policy_xml();
        assert!(xml.contains(POLKIT_ACTION_ID));
        assert!(xml.contains("<allow_any>no</allow_any>"));
        assert!(xml.contains("<allow_active>auth_self</allow_active>"));
        assert!(xml.contains("<allow_inactive>auth_self</allow_inactive>"));
        assert!(!xml.contains("auth_self_keep"));
        assert!(!xml.contains("<allow_active>yes</allow_active>"));
    }

    #[test]
    fn fail_closed_when_no_authenticator_or_no_session_is_available() {
        let runner = StubRunner::new(vec![]);
        let empty_caps = LinuxAuthCapabilities::default();

        // Interactive CLI with zero host authenticators -> MUST fail closed (AuthDenied), NEVER approve!
        let outcome = evaluate_linux_auth_with_runner(&base_req(true), &empty_caps, &runner);
        assert!(matches!(outcome, LinuxAuthOutcome::Unavailable { .. }));
        assert_eq!(
            outcome.into_result().unwrap_err().code,
            ErrorCode::AuthDenied
        );
        assert!(runner.invoked.borrow().is_empty());

        // Non-TTY desktop sensitive confirmation without graphical Polkit session -> MUST fail closed
        // even when `unix_chkpwd` exists on disk!
        let mut headless_caps = full_caps();
        headless_caps.has_graphical_polkit_session = false;
        let desktop_outcome =
            evaluate_linux_auth_with_runner(&base_req(false), &headless_caps, &runner);
        assert!(matches!(
            desktop_outcome,
            LinuxAuthOutcome::Unavailable { .. }
        ));
        assert_eq!(
            desktop_outcome.into_result().unwrap_err().code,
            ErrorCode::AuthDenied
        );
    }

    #[test]
    fn provider_chain_stops_immediately_on_deny_cancel_or_timeout_and_falls_back_only_on_unavailable()
     {
        let caps = full_caps();
        let req = base_req(true);

        // 1. User cancels pkcheck -> MUST NOT fall through to pkexec or TTY!
        let cancel_runner = StubRunner::new(vec![LinuxAuthOutcome::Cancelled {
            method: "polkit_pkcheck",
            detail: "dismissed".into(),
        }]);
        let res = evaluate_linux_auth_with_runner(&req, &caps, &cancel_runner);
        assert!(matches!(res, LinuxAuthOutcome::Cancelled { .. }));
        assert_eq!(*cancel_runner.invoked.borrow(), vec!["polkit_pkcheck"]);
        assert_eq!(res.into_result().unwrap_err().code, ErrorCode::AuthDenied);

        // 2. User denies -> MUST NOT fall through!
        let deny_runner = StubRunner::new(vec![LinuxAuthOutcome::Denied {
            method: "polkit_pkcheck",
            detail: "bad password".into(),
        }]);
        let res = evaluate_linux_auth_with_runner(&req, &caps, &deny_runner);
        assert!(matches!(res, LinuxAuthOutcome::Denied { .. }));
        assert_eq!(*deny_runner.invoked.borrow(), vec!["polkit_pkcheck"]);

        // 3. Timeout -> MUST NOT fall through!
        let timeout_runner = StubRunner::new(vec![LinuxAuthOutcome::TimedOut {
            method: "polkit_pkcheck",
            timeout_secs: 60,
        }]);
        let res = evaluate_linux_auth_with_runner(&req, &caps, &timeout_runner);
        assert!(matches!(res, LinuxAuthOutcome::TimedOut { .. }));
        assert_eq!(*timeout_runner.invoked.borrow(), vec!["polkit_pkcheck"]);

        // 4. Polkit unavailable -> falls back to interactive TTY PAM verification and approves!
        let fallback_runner = StubRunner::new(vec![
            LinuxAuthOutcome::Unavailable {
                detail: "polkitd not running".into(),
            },
            LinuxAuthOutcome::Unavailable {
                detail: "no GUI agent".into(),
            },
            LinuxAuthOutcome::Approved {
                method: "pam_unix_chkpwd_tty",
            },
        ]);
        let res = evaluate_linux_auth_with_runner(&req, &caps, &fallback_runner);
        assert_eq!(
            res,
            LinuxAuthOutcome::Approved {
                method: "pam_unix_chkpwd_tty"
            }
        );
        assert_eq!(
            *fallback_runner.invoked.borrow(),
            vec!["polkit_pkcheck", "polkit_pkexec", "pam_unix_chkpwd_tty"]
        );
        assert!(res.into_result().is_ok());
    }

    #[test]
    fn exit_code_classifiers_and_real_subprocess_timeout_work_deterministically() {
        assert!(matches!(
            classify_pkcheck_exit(Some(0), ""),
            LinuxAuthOutcome::Approved { .. }
        ));
        assert!(matches!(
            classify_pkcheck_exit(Some(1), ""),
            LinuxAuthOutcome::Denied { .. }
        ));
        assert!(matches!(
            classify_pkcheck_exit(Some(126), ""),
            LinuxAuthOutcome::Cancelled { .. }
        ));
        assert!(matches!(
            classify_pkcheck_exit(Some(2), "Error checking"),
            LinuxAuthOutcome::Unavailable { .. }
        ));

        assert!(matches!(
            classify_pkexec_exit(Some(0), ""),
            LinuxAuthOutcome::Approved { .. }
        ));
        assert!(matches!(
            classify_pkexec_exit(Some(126), ""),
            LinuxAuthOutcome::Cancelled { .. }
        ));
        assert!(matches!(
            classify_pkexec_exit(Some(127), "No authentication agent found"),
            LinuxAuthOutcome::Unavailable { .. }
        ));
        assert!(matches!(
            classify_pkexec_exit(Some(127), "Not authorized"),
            LinuxAuthOutcome::Denied { .. }
        ));

        assert!(matches!(
            classify_unix_chkpwd_exit(Some(0)),
            LinuxAuthOutcome::Approved { .. }
        ));
        assert!(matches!(
            classify_unix_chkpwd_exit(Some(7)),
            LinuxAuthOutcome::Denied { .. }
        ));

        // Verify OsLinuxAuthRunner enforces bounded timeout and kills hung auth subprocess!
        let mut req = base_req(false);
        req.timeout = Duration::from_millis(80);
        let method = LinuxAuthMethod::PolkitPkexec {
            pkexec_bin: PathBuf::from("/bin/sleep"),
            true_bin: PathBuf::from("30"),
            username: "1".to_string(),
        };
        // Spawn `/bin/sleep 30` via direct helper to prove timeout kills child cleanly.
        let mut sleep_cmd = Command::new("/bin/sleep");
        sleep_cmd.arg("30");
        assert!(matches!(
            run_command_with_timeout(sleep_cmd, None, Duration::from_millis(80)),
            ChildWaitResult::TimedOut
        ));
        let _ = method;
    }
}
