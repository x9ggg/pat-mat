//! Subprocess execution with explicit argv (no shell interpolation), timeouts, and bounded
//! concurrency (rulings Q1, Q3, Q4, Q5).

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::spawn::cli_executable_candidates;

/// Relative bin directory used by Kimi Code CLI's default installer (`~/.kimi-code/bin`).
pub const KIMI_HOME_BIN_REL: &str = ".kimi-code/bin";

/// Minimal Windows OS/runtime environment allowlist preserved after `env_clear()` for ordinary
/// host CLI subprocesses (`herdr`, `hc`) so Win32 DLL loading, `.cmd`/`.bat` launchers, and
/// user/temp directory discovery succeed without inheriting host/agent identity or credentials.
pub const WINDOWS_HOST_ENV_ALLOWLIST: &[&str] = &[
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
];

/// Maximum simultaneous host subprocesses (rulings Q1).
pub const MAX_HOST_SUBPROCESSES: usize = 16;

/// Ordinary host inspection timeout (rulings Q5).
pub const INSPECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Host message delivery timeout (rulings Q5: 35,000 ms).
pub const DELIVERY_TIMEOUT: Duration = Duration::from_secs(35);

/// Spawn and readiness timeout (rulings Q5: 55,000 ms).
pub const SPAWN_TIMEOUT: Duration = Duration::from_secs(55);

/// Dismiss timeout (rulings Q5: 15,000 ms).
pub const DISMISS_TIMEOUT: Duration = Duration::from_secs(15);

/// Counting semaphore bounding host subprocesses.
pub struct SubprocessLimiter {
    max: usize,
    active: Mutex<usize>,
    cv: Condvar,
}

impl SubprocessLimiter {
    pub fn new(max: usize) -> Self {
        SubprocessLimiter {
            max,
            active: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    /// Acquire a host subprocess slot, waiting up to `wait_budget` before returning `busy` so
    /// burst traffic (e.g. 32 clients sharing 16 host subprocess slots) queues cleanly within
    /// bounded capacity instead of failing immediately, while still refusing overload.
    pub fn acquire_within(
        &self,
        wait_budget: Duration,
    ) -> Result<SubprocessPermit<'_>, PatmatError> {
        let deadline = Instant::now() + wait_budget;
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *active >= self.max {
            let now = Instant::now();
            if now >= deadline {
                return Err(PatmatError::new(
                    ErrorCode::Busy,
                    "daemon host subprocess capacity exhausted; retry shortly",
                )
                .with_stage("host"));
            }
            let (guard, _) = self
                .cv
                .wait_timeout(active, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            active = guard;
        }
        *active += 1;
        Ok(SubprocessPermit { limiter: self })
    }
}

pub struct SubprocessPermit<'a> {
    limiter: &'a SubprocessLimiter,
}

impl Drop for SubprocessPermit<'_> {
    fn drop(&mut self) {
        let mut active = self
            .limiter
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        self.limiter.cv.notify_one();
    }
}

/// Sanitized executable lookup configuration owned by the daemon (rulings Q4).
#[derive(Clone, Debug)]
pub struct HostExecEnv {
    /// Sanitized PATH for host subprocesses.
    pub path: String,
    pub home: Option<String>,
    /// Preserved ONLY in `test-support` isolated test mode.
    pub mock_state: Option<String>,
    /// Resolved absolute path to `herdr` when found.
    pub herdr_bin: Option<PathBuf>,
    /// Resolved absolute path to `hc` when found.
    pub hc_bin: Option<PathBuf>,
}

impl HostExecEnv {
    /// Resolve `herdr` and `hc` from the sanitized PATH (augmenting with standard production
    /// directories — including `~/.kimi-code/bin`, `~/.local/bin`, `/opt/homebrew/bin`,
    /// `/usr/local/bin`, `/usr/bin`, `/bin` — ONLY when `augment_prod_dirs` is true; disabled in
    /// isolated test mode so tests NEVER probe real user home or host directories, rulings Q4,
    /// Q28, and Issue #25).
    pub fn resolve(
        startup_path: &str,
        home: Option<&str>,
        mock_state: Option<String>,
        augment_prod_dirs: bool,
    ) -> Self {
        let dirs = build_search_dirs(startup_path, home, augment_prod_dirs);
        let full_path = join_path_list(&dirs);
        let herdr_bin = find_in_dirs(&dirs, "herdr");
        let hc_bin = find_in_dirs(&dirs, "hc");
        HostExecEnv {
            path: full_path,
            home: home.map(str::to_string),
            mock_state,
            herdr_bin,
            hc_bin,
        }
    }

    /// Look up an executable binary by exact name along this sanitized PATH (respects `test_mode`
    /// isolation because `self.path` omits production directories in test mode).
    pub fn find_binary(&self, name: &str) -> Option<PathBuf> {
        let dirs = split_path_list(&self.path);
        find_in_dirs(&dirs, name)
    }

    /// Look up a coding-agent CLI executable along this sanitized PATH using directory-first
    /// precedence and canonical-before-alias order (for Kimi: `kimi`, `kimi-code`, `kimi-cli`).
    /// Strictly respects `test_mode` isolation because `self.path` contains only sandbox dirs in
    /// isolated tests and includes `~/.kimi-code/bin`, `~/.local/bin`, `/opt/homebrew/bin` only in
    /// production mode.
    pub fn find_cli_binary(&self, kind: &str) -> Option<PathBuf> {
        let dirs = split_path_list(&self.path);
        resolve_cli_binary_in_dirs(&dirs, kind)
    }
}

fn split_path_list(raw: &str) -> Vec<String> {
    std::env::split_paths(raw)
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

fn join_path_list(dirs: &[String]) -> String {
    std::env::join_paths(dirs.iter().map(Path::new))
        .map(|joined| joined.to_string_lossy().into_owned())
        .unwrap_or_else(|_| {
            #[cfg(windows)]
            const SEP: &str = ";";
            #[cfg(not(windows))]
            const SEP: &str = ":";
            dirs.join(SEP)
        })
}

fn append_prod_search_dirs(dirs: &mut Vec<String>, home: Option<&str>, is_windows: bool) {
    let mut extras: Vec<String> = Vec::new();
    if let Some(h) = home
        .map(|s| {
            if is_windows {
                s.trim_end_matches(['/', '\\'])
            } else {
                s.trim_end_matches('/')
            }
        })
        .filter(|s| !s.is_empty())
    {
        if is_windows {
            extras.push(format!(r"{h}\.kimi-code\bin"));
            extras.push(format!(r"{h}\.local\bin"));
        } else {
            extras.push(format!("{h}/{KIMI_HOME_BIN_REL}"));
            extras.push(format!("{h}/.local/bin"));
        }
    }
    if !is_windows {
        for d in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"] {
            extras.push(d.to_string());
        }
    }
    for e in extras {
        let already_present = if is_windows {
            dirs.iter().any(|d| d.eq_ignore_ascii_case(&e))
        } else {
            dirs.iter().any(|d| d == &e)
        };
        if !already_present {
            dirs.push(e);
        }
    }
}

/// Build the ordered list of executable lookup directories: `startup_path` first (parsed via
/// `std::env::split_paths`), followed by platform-appropriate production directories ONLY when
/// `augment_prod_dirs == true` (never appending Unix system directories on Windows, and never
/// augmenting in isolated tests).
pub fn build_search_dirs(
    startup_path: &str,
    home: Option<&str>,
    augment_prod_dirs: bool,
) -> Vec<String> {
    let mut dirs = split_path_list(startup_path);
    if augment_prod_dirs {
        append_prod_search_dirs(&mut dirs, home, cfg!(windows));
    }
    dirs
}

/// Search `dirs` in directory-first, canonical-before-alias order for a CLI executable
/// (for Kimi: `kimi`, `kimi-code`, `kimi-cli`).
pub fn resolve_cli_binary_in_dirs(dirs: &[String], kind: &str) -> Option<PathBuf> {
    let names = cli_executable_candidates(kind);
    if names.is_empty() {
        return None;
    }
    for dir in dirs {
        for name in &names {
            if let Some(found) = find_in_single_dir(dir, name) {
                return Some(found);
            }
        }
    }
    None
}

fn find_in_single_dir(dir: &str, name: &str) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let candidate = Path::new(dir).join(name);
        if let Ok(meta) = std::fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return Some(candidate);
            }
        }
        None
    }
    #[cfg(windows)]
    {
        let base = Path::new(dir);
        let direct = base.join(name);
        if let Ok(meta) = std::fs::metadata(&direct) {
            if meta.is_file() {
                return Some(direct);
            }
        }
        for ext in [".exe", ".cmd", ".bat"] {
            let cand = base.join(format!("{name}{ext}"));
            if let Ok(meta) = std::fs::metadata(&cand) {
                if meta.is_file() {
                    return Some(cand);
                }
            }
        }
        None
    }
}

fn find_in_dirs(dirs: &[String], name: &str) -> Option<PathBuf> {
    for dir in dirs {
        if let Some(found) = find_in_single_dir(dir, name) {
            return Some(found);
        }
    }
    None
}

#[derive(Clone, Debug)]
pub struct CmdOutput {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Structured reason why a host subprocess invocation failed, allowing callers to branch on
/// real deadline timeouts without scraping English error text (STD-4c).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandFailureKind {
    CapacityExhausted,
    Spawn,
    Timeout,
    Wait,
    Other,
}

/// Failure from executing a host command, explicitly recording whether the child process was
/// spawned (`dispatched == true`) or rejected before process creation (`dispatched == false`,
/// e.g. `Busy` capacity exhaustion, `E2BIG`, or `cmd.spawn()` failure), plus structured failure kind.
#[derive(Clone, Debug)]
pub struct HostCommandError {
    pub err: PatmatError,
    pub dispatched: bool,
    pub kind: CommandFailureKind,
}

impl HostCommandError {
    /// True ONLY when this invocation exceeded its subprocess timeout deadline.
    pub fn is_timeout(&self) -> bool {
        self.kind == CommandFailureKind::Timeout
    }
}

/// Run a host CLI command with explicit argv, sanitized env + caller-scoped overrides, optional
/// stdin, and a hard timeout. Never invokes a shell.
pub fn run_host_command(
    bin: &Path,
    args: &[&str],
    exec_env: &HostExecEnv,
    extra_env: &[(&str, &str)],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    limiter: &SubprocessLimiter,
) -> Result<CmdOutput, PatmatError> {
    run_host_command_checked(
        bin,
        args,
        exec_env,
        extra_env,
        stdin_bytes,
        timeout,
        limiter,
    )
    .map_err(|e| e.err)
}

#[cfg(any(windows, test))]
fn collect_windows_host_env(
    exec_env: &HostExecEnv,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Vec<(&'static str, String)> {
    let mut kept = Vec::new();
    let mut has_userprofile = false;
    for &key in WINDOWS_HOST_ENV_ALLOWLIST {
        if let Some(val) = env_lookup(key).filter(|s| !s.is_empty()) {
            if key == "USERPROFILE" {
                has_userprofile = true;
            }
            kept.push((key, val));
        }
    }
    if !has_userprofile {
        if let Some(home) = exec_env.home.as_deref().filter(|s| !s.is_empty()) {
            kept.push(("USERPROFILE", home.to_string()));
        }
    }
    kept
}

/// Hard upper bound on a single NDJSON line read from a host event stream (64 KiB; S-H2 / P-A2).
/// Lines exceeding this limit are safely drained to the next `\n` without allocating unbounded memory.
pub const MAX_HOST_EVENT_LINE_BYTES: usize = 64 * 1024;

/// Configure a host subprocess [`Command`] with `env_clear()`, minimal Windows runtime allowlist
/// (on Windows), sanitized `PATH`, `HOME`, test-only `MOCK_STATE`, and explicit caller-verified
/// `extra_env` pairs. Never inherits arbitrary daemon environment variables or credentials (P-C4 /
/// rulings Q4).
pub fn configure_host_command_env(
    cmd: &mut Command,
    exec_env: &HostExecEnv,
    extra_env: &[(&str, &str)],
) {
    cmd.env_clear();
    #[cfg(windows)]
    {
        for (k, v) in collect_windows_host_env(exec_env, |k| std::env::var(k).ok()) {
            cmd.env(k, v);
        }
    }
    cmd.env("PATH", &exec_env.path);
    if let Some(home) = &exec_env.home {
        cmd.env("HOME", home);
    }
    if let Some(ms) = &exec_env.mock_state {
        cmd.env("MOCK_STATE", ms);
    }
    for (k, v) in extra_env {
        cmd.env(OsStr::new(k), OsStr::new(v));
    }
}

/// Result of reading one bounded line from an interruptible host event stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundedLineRead {
    /// Complete line within `max_bytes` (trailing `\n` and optional `\r` stripped).
    Line(Vec<u8>),
    /// Complete line that exceeded `max_bytes`; payload was discarded safely without OOM.
    OversizedDiscarded,
    /// Poll slice elapsed or stop was requested before a full line arrived.
    Timeout,
    /// Clean end-of-stream.
    Eof,
}

/// Cross-platform bounded line accumulator for NDJSON host event streams (S-H2 / P-A2).
///
/// Guarantees internal line buffers never exceed `max_bytes`: once an incoming line crosses the
/// limit, its bytes are dropped in constant memory until the terminating `\n`.
pub struct BoundedLineAccumulator {
    max_bytes: usize,
    pending: Vec<u8>,
    pending_pos: usize,
    line_buf: Vec<u8>,
    discarding: bool,
}

impl BoundedLineAccumulator {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1),
            pending: Vec::new(),
            pending_pos: 0,
            line_buf: Vec::new(),
            discarding: false,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.pending_pos >= self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
        }
        self.pending.extend_from_slice(bytes);
    }

    pub fn next_line(&mut self) -> Option<BoundedLineRead> {
        if self.pending_pos >= self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
            return None;
        }
        let slice = &self.pending[self.pending_pos..];
        if let Some(rel_nl) = slice.iter().position(|&b| b == b'\n') {
            let segment = &slice[..rel_nl];
            let result = if self.discarding {
                self.discarding = false;
                self.line_buf.clear();
                BoundedLineRead::OversizedDiscarded
            } else if self.line_buf.len().saturating_add(segment.len()) > self.max_bytes {
                self.line_buf.clear();
                BoundedLineRead::OversizedDiscarded
            } else {
                self.line_buf.extend_from_slice(segment);
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                }
                BoundedLineRead::Line(std::mem::take(&mut self.line_buf))
            };
            self.pending_pos += rel_nl + 1;
            if self.pending_pos >= self.pending.len() {
                self.pending.clear();
                self.pending_pos = 0;
            }
            return Some(result);
        }

        if !self.discarding {
            if self.line_buf.len().saturating_add(slice.len()) > self.max_bytes {
                self.line_buf.clear();
                self.discarding = true;
            } else {
                self.line_buf.extend_from_slice(slice);
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        None
    }

    pub fn finish_eof(&mut self) -> BoundedLineRead {
        if self.discarding {
            self.discarding = false;
            self.line_buf.clear();
            return BoundedLineRead::OversizedDiscarded;
        }
        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            return BoundedLineRead::Line(std::mem::take(&mut self.line_buf));
        }
        BoundedLineRead::Eof
    }
}

/// Non-blocking, `poll(2)`-interruptible bounded line reader for Unix pipes and Unix domain
/// sockets (S-H2 / P-A2). Allows silent subprocesses or descendants holding an inherited pipe open
/// to be interrupted promptly on shutdown without blocking indefinitely in `read(2)`.
#[cfg(unix)]
pub struct NonblockingLineReader<R: Read + std::os::unix::io::AsRawFd> {
    reader: R,
    acc: BoundedLineAccumulator,
    eof: bool,
}

#[cfg(unix)]
impl<R: Read + std::os::unix::io::AsRawFd> NonblockingLineReader<R> {
    pub fn new(reader: R) -> std::io::Result<Self> {
        Self::with_max_bytes(reader, MAX_HOST_EVENT_LINE_BYTES)
    }

    pub fn with_max_bytes(reader: R, max_bytes: usize) -> std::io::Result<Self> {
        let fd = reader.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (flags & libc::O_NONBLOCK) == 0 {
            let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(Self {
            reader,
            acc: BoundedLineAccumulator::new(max_bytes),
            eof: false,
        })
    }

    pub fn read_line_interruptible(
        &mut self,
        poll_timeout: Duration,
        should_stop: impl Fn() -> bool,
    ) -> std::io::Result<BoundedLineRead> {
        let deadline = Instant::now() + poll_timeout;
        let mut first_poll = true;
        loop {
            if let Some(item) = self.acc.next_line() {
                return Ok(item);
            }
            if self.eof {
                return Ok(self.acc.finish_eof());
            }
            if should_stop() {
                return Ok(BoundedLineRead::Timeout);
            }

            let rem = deadline.saturating_duration_since(Instant::now());
            let timeout_ms: libc::c_int = if rem.is_zero() {
                if first_poll {
                    0
                } else {
                    return Ok(BoundedLineRead::Timeout);
                }
            } else {
                rem.as_millis().max(1).min(i32::MAX as u128) as libc::c_int
            };
            first_poll = false;

            let fd = self.reader.as_raw_fd();
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    return Ok(BoundedLineRead::Timeout);
                }
                return Err(err);
            }
            if rc == 0 {
                return Ok(BoundedLineRead::Timeout);
            }
            if (pfd.revents & libc::POLLNVAL) != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid event stream file descriptor",
                ));
            }

            let mut chunk = [0u8; 4096];
            match self.reader.read(&mut chunk) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(self.acc.finish_eof());
                }
                Ok(n) => {
                    self.acc.feed(&chunk[..n]);
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::Interrupted =>
                {
                    if (pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                        self.eof = true;
                        return Ok(self.acc.finish_eof());
                    }
                    return Ok(BoundedLineRead::Timeout);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Non-blocking, `PeekNamedPipe`-interruptible bounded line reader for Windows child stdout pipes
/// (S-H2 / S-H1.5). Allows a single child-owning supervisor to interrupt silent watchers or
/// pipe-inheriting descendants on shutdown without spawning an unjoinable blocking reader thread.
#[cfg(windows)]
pub struct WindowsPipeLineReader {
    stdout: std::process::ChildStdout,
    acc: BoundedLineAccumulator,
    eof: bool,
}

#[cfg(windows)]
impl WindowsPipeLineReader {
    pub fn new(stdout: std::process::ChildStdout) -> Self {
        Self {
            stdout,
            acc: BoundedLineAccumulator::new(MAX_HOST_EVENT_LINE_BYTES),
            eof: false,
        }
    }

    pub fn read_line_interruptible(
        &mut self,
        poll_timeout: Duration,
        should_stop: impl Fn() -> bool,
    ) -> std::io::Result<BoundedLineRead> {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;

        const ERROR_BROKEN_PIPE: i32 = 109;
        const ERROR_PIPE_NOT_CONNECTED: i32 = 233;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn PeekNamedPipe(
                h_named_pipe: *mut c_void,
                lp_buffer: *mut c_void,
                n_buffer_size: u32,
                lp_bytes_read: *mut u32,
                lp_total_bytes_avail: *mut u32,
                lp_bytes_left_this_message: *mut u32,
            ) -> i32;
        }

        let deadline = Instant::now() + poll_timeout;
        let mut first_poll = true;
        loop {
            if let Some(item) = self.acc.next_line() {
                return Ok(item);
            }
            if self.eof {
                return Ok(self.acc.finish_eof());
            }
            if should_stop() {
                return Ok(BoundedLineRead::Timeout);
            }
            if !first_poll && Instant::now() >= deadline {
                return Ok(BoundedLineRead::Timeout);
            }
            first_poll = false;

            let mut avail: u32 = 0;
            let ok = unsafe {
                PeekNamedPipe(
                    self.stdout.as_raw_handle(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &raw mut avail,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                if matches!(
                    err.raw_os_error(),
                    Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)
                ) {
                    self.eof = true;
                    return Ok(self.acc.finish_eof());
                }
                return Err(err);
            }

            if avail == 0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Ok(BoundedLineRead::Timeout);
                }
                thread::sleep(rem.min(Duration::from_millis(10)));
                continue;
            }

            let mut chunk = [0u8; 4096];
            let to_read = (avail as usize).min(chunk.len());
            match self.stdout.read(&mut chunk[..to_read]) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(self.acc.finish_eof());
                }
                Ok(n) => {
                    self.acc.feed(&chunk[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                    self.eof = true;
                    return Ok(self.acc.finish_eof());
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

/// Like [`run_host_command`], but preserves whether a child process was actually spawned so
/// delivery callers can distinguish definitive pre-dispatch failures from post-dispatch
/// `delivery_unknown` (rulings Q17, Q20).
pub fn run_host_command_checked(
    bin: &Path,
    args: &[&str],
    exec_env: &HostExecEnv,
    extra_env: &[(&str, &str)],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    limiter: &SubprocessLimiter,
) -> Result<CmdOutput, HostCommandError> {
    let _permit = limiter
        .acquire_within(timeout.min(Duration::from_secs(2)))
        .map_err(|err| HostCommandError {
            err,
            dispatched: false,
            kind: CommandFailureKind::CapacityExhausted,
        })?;

    let mut cmd = Command::new(bin);
    cmd.args(args);
    configure_host_command_env(&mut cmd, exec_env, extra_env);
    cmd.stdin(if stdin_bytes.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    #[cfg(unix)]
    let spawn_res = {
        // Retry transient Linux ETXTBSY (Text file busy) caused by another thread holding a
        // freshly written executable script's writable FD briefly across fork().
        let mut attempt = 0u8;
        loop {
            match cmd.spawn() {
                Ok(child) => break Ok(child),
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && attempt < 5 => {
                    attempt += 1;
                    thread::sleep(Duration::from_millis(10 * u64::from(attempt)));
                }
                Err(e) => break Err(e),
            }
        }
    };
    #[cfg(not(unix))]
    let spawn_res = cmd.spawn();

    let mut child = spawn_res.map_err(|e| {
        #[cfg(unix)]
        let is_arg_too_large = e.raw_os_error() == Some(libc::E2BIG);
        #[cfg(not(unix))]
        let is_arg_too_large = e.raw_os_error() == Some(206); // ERROR_FILENAME_EXCED_RANGE
        let err = if is_arg_too_large {
            PatmatError::new(
                ErrorCode::MessageTooLarge,
                "host command rejected by OS argument-size limit",
            )
            .with_stage("host")
        } else {
            PatmatError::new(
                ErrorCode::HostUnavailable,
                format!("failed to execute {}: {e}", bin.display()),
            )
            .with_stage("host")
        };
        HostCommandError {
            err,
            dispatched: false,
            kind: CommandFailureKind::Spawn,
        }
    })?;

    if let Some(bytes) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(bytes);
        }
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(HostCommandError {
                        err: PatmatError::new(
                            ErrorCode::HostUnavailable,
                            format!(
                                "host command {} timed out after {}ms",
                                bin.display(),
                                timeout.as_millis()
                            ),
                        )
                        .with_stage("host"),
                        dispatched: true,
                        kind: CommandFailureKind::Timeout,
                    });
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HostCommandError {
                    err: PatmatError::new(
                        ErrorCode::HostUnavailable,
                        format!("error waiting for {}: {e}", bin.display()),
                    )
                    .with_stage("host"),
                    dispatched: true,
                    kind: CommandFailureKind::Wait,
                });
            }
        }
    };

    let stdout = String::from_utf8_lossy(&out_handle.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err_handle.join().unwrap_or_default()).into_owned();
    Ok(CmdOutput {
        status,
        stdout,
        stderr,
    })
}

/// Query kernel process creation time (microseconds since epoch) and parent PID on macOS via
/// `proc_pidinfo(PROC_PIDTBSDINFO)` for process-based incarnation and ancestry checks (rulings Q11, Q12).
#[cfg(target_os = "macos")]
pub fn process_start_time_and_ppid(pid: i32) -> Option<(u64, i32)> {
    if pid <= 0 {
        return None;
    }
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast::<libc::c_void>(),
            size,
        )
    };
    if rc < size {
        return None;
    }
    let start_us = info
        .pbi_start_tvsec
        .saturating_mul(1_000_000)
        .saturating_add(info.pbi_start_tvusec);
    let ppid = info.pbi_ppid as i32;
    Some((start_us, ppid))
}

#[cfg(any(windows, test))]
const WIN_WAIT_OBJECT_0: u32 = 0x0000_0000;
#[cfg(any(windows, test))]
const WIN_WAIT_TIMEOUT: u32 = 0x0000_0102;
#[cfg(any(windows, test))]
const WIN_WAIT_FAILED: u32 = 0xFFFF_FFFF;
#[cfg(any(windows, test))]
const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowsProcessWaitState {
    Running,
    Exited,
    Failed,
}

#[cfg(any(windows, test))]
fn classify_windows_process_wait(wait_rc: u32) -> WindowsProcessWaitState {
    match wait_rc {
        WIN_WAIT_TIMEOUT => WindowsProcessWaitState::Running,
        WIN_WAIT_OBJECT_0 => WindowsProcessWaitState::Exited,
        WIN_WAIT_FAILED => WindowsProcessWaitState::Failed,
        _ => WindowsProcessWaitState::Failed,
    }
}

/// Deterministic liveness + creation-time + parent-PID probe protocol for Windows process handles
/// (FIX-17.3):
/// 1. Non-blocking `WaitForSingleObject(handle, 0)` BEFORE reading creation time (must be
///    `WAIT_TIMEOUT`; never inspects undefined `lpExitTime` from `GetProcessTimes`).
/// 2. Read creation time on the SAME open process HANDLE.
/// 3. Snapshot parent PID while the SAME process HANDLE remains open (preventing PID recycling).
/// 4. Re-verify `WaitForSingleObject(handle, 0) == WAIT_TIMEOUT` AFTER snapshot completion.
#[cfg(any(windows, test))]
fn probe_windows_process_with<FWait, FTimes, FSnap>(
    mut wait_once: FWait,
    get_create_100ns: FTimes,
    snapshot_ppid: FSnap,
) -> Option<(u64, i32)>
where
    FWait: FnMut() -> u32,
    FTimes: FnOnce() -> Option<u64>,
    FSnap: FnOnce() -> Option<i32>,
{
    if classify_windows_process_wait(wait_once()) != WindowsProcessWaitState::Running {
        return None;
    }
    let ft_100ns = get_create_100ns()?;
    if ft_100ns == 0 {
        return None;
    }
    let start_us = ft_100ns.saturating_sub(WINDOWS_TO_UNIX_EPOCH_100NS) / 10;
    let ppid = snapshot_ppid()?;
    if classify_windows_process_wait(wait_once()) != WindowsProcessWaitState::Running {
        return None;
    }
    Some((start_us, ppid))
}

#[cfg(windows)]
pub fn process_start_time_and_ppid(pid: i32) -> Option<(u64, i32)> {
    use std::ffi::c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE: *mut c_void = (-1isize) as *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn WaitForSingleObject(h: *mut c_void, dw_milliseconds: u32) -> u32;
        fn GetProcessTimes(
            h: *mut c_void,
            create: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Process32FirstW(snap: *mut c_void, pe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snap: *mut c_void, pe: *mut ProcessEntry32W) -> i32;
    }

    struct OwnedWinHandle(*mut c_void);
    impl OwnedWinHandle {
        fn from_raw(h: *mut c_void) -> Option<Self> {
            if h.is_null() || h == INVALID_HANDLE {
                None
            } else {
                Some(Self(h))
            }
        }
    }
    impl Drop for OwnedWinHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    if pid <= 0 {
        return None;
    }
    let pid_u32 = pid as u32;
    let proc_h = OwnedWinHandle::from_raw(unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid_u32)
    })?;

    probe_windows_process_with(
        || unsafe { WaitForSingleObject(proc_h.0, 0) },
        || {
            let mut create_ft = FileTime { low: 0, high: 0 };
            let mut unused_exit_ft = create_ft;
            let mut unused_kernel_ft = create_ft;
            let mut unused_user_ft = create_ft;
            let ok = unsafe {
                GetProcessTimes(
                    proc_h.0,
                    &raw mut create_ft,
                    &raw mut unused_exit_ft,
                    &raw mut unused_kernel_ft,
                    &raw mut unused_user_ft,
                )
            };
            if ok == 0 {
                return None;
            }
            Some(((create_ft.high as u64) << 32) | (create_ft.low as u64))
        },
        || {
            let snap = OwnedWinHandle::from_raw(unsafe {
                CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            })?;
            let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            if unsafe { Process32FirstW(snap.0, &raw mut entry) } != 0 {
                loop {
                    if entry.th32_process_id == pid_u32 {
                        return Some(entry.th32_parent_process_id as i32);
                    }
                    if unsafe { Process32NextW(snap.0, &raw mut entry) } == 0 {
                        break;
                    }
                }
            }
            None
        },
    )
}

#[cfg(target_os = "linux")]
pub fn process_start_time_and_ppid(pid: i32) -> Option<(u64, i32)> {
    if pid <= 0 {
        return None;
    }
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = raw.rfind(')')?;
    let rest = raw.get(rparen + 1..)?.trim_start();
    let fields: Vec<&str> = rest.split_whitespace().collect();
    if fields.len() < 20 {
        return None;
    }
    if matches!(fields[0], "Z" | "X" | "x") {
        return None;
    }
    let ppid = fields[1].parse::<i32>().ok()?;
    let start_ticks = fields[19].parse::<u64>().ok()?;
    if start_ticks == 0 {
        return None;
    }
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let hz = if clk_tck > 0 { clk_tck as u64 } else { 100 };
    let start_us = ((u128::from(start_ticks).saturating_mul(1_000_000)) / u128::from(hz))
        .min(u128::from(u64::MAX)) as u64;
    Some((start_us.max(1), ppid))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn process_start_time_and_ppid(_pid: i32) -> Option<(u64, i32)> {
    None
}

/// Normalize a Unix socket path so `/tmp/...`, `/private/tmp/...`, and symlinked paths
/// collapse to one canonical endpoint string.
pub fn normalize_socket_path(path: &str) -> String {
    #[cfg(target_os = "macos")]
    {
        if let Some(rest) = path.strip_prefix("/tmp/") {
            return format!("/private/tmp/{rest}");
        }
        if path == "/tmp" {
            return "/private/tmp".into();
        }
    }
    std::fs::canonicalize(path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string())
}

/// Compute a corroborated endpoint generation string from device+inode of a socket path, or fall
/// back to a deterministic label when no socket file exists (e.g. mock CLI tests).
pub fn endpoint_generation(socket_path: &str) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(socket_path) {
            return format!("sock:{}:{}", meta.dev(), meta.ino());
        }
    }
    format!("logical:{socket_path}")
}

/// Check whether `ancestor_pid` appears in the parent chain of `pid` (bounded depth).
///
/// Fails closed for `pid <= 1` or `ancestor_pid <= 1` (invalid PIDs, kernel PID `0`, and
/// `launchd`/`init` PID `1`) because every user process descends from PID `1` and callers use
/// this helper exclusively for user-process / terminal-tree ownership verification.
pub fn is_process_descendant(pid: i32, ancestor_pid: i32) -> bool {
    if pid <= 1 || ancestor_pid <= 1 {
        return false;
    }
    if pid == ancestor_pid {
        return true;
    }
    let mut cur = pid;
    for _ in 0..32 {
        let Some((_, ppid)) = process_start_time_and_ppid(cur) else {
            return false;
        };
        if ppid <= 1 || ppid == cur {
            return false;
        }
        if ppid == ancestor_pid {
            return true;
        }
        cur = ppid;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_process_descendant_rejects_pid_one_and_non_positive_pids() {
        let my_pid = std::process::id() as i32;
        assert!(my_pid > 1);

        assert!(!is_process_descendant(my_pid, 1));
        assert!(!is_process_descendant(1, 1));
        assert!(!is_process_descendant(1, my_pid));
        assert!(!is_process_descendant(my_pid, 0));
        assert!(!is_process_descendant(0, my_pid));
        assert!(!is_process_descendant(0, 0));
        assert!(!is_process_descendant(-1, my_pid));
        assert!(!is_process_descendant(my_pid, -1));
        assert!(is_process_descendant(my_pid, my_pid));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn is_process_descendant_accepts_live_non_init_child_and_rejects_reverse_or_pid1() {
        let my_pid = std::process::id() as i32;
        assert!(my_pid > 1);
        let my_ppid = process_start_time_and_ppid(my_pid).map(|(_, ppid)| ppid);

        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn short-lived /bin/sleep child");
        let child_pid = child.id() as i32;

        let child_descends_from_self = is_process_descendant(child_pid, my_pid);
        let self_descends_from_child = is_process_descendant(my_pid, child_pid);
        let child_descends_from_pid1 = is_process_descendant(child_pid, 1);
        let child_descends_from_grandparent = my_ppid
            .filter(|&ppid| ppid > 1)
            .map(|ppid| is_process_descendant(child_pid, ppid));

        let _ = child.kill();
        let _ = child.wait();

        assert!(
            child_descends_from_self,
            "direct child {child_pid} must be recognized as descendant of {my_pid}"
        );
        assert!(
            !self_descends_from_child,
            "parent {my_pid} must not be recognized as descendant of its child {child_pid}"
        );
        assert!(
            !child_descends_from_pid1,
            "PID 1 must never match as an ancestor for child {child_pid}"
        );
        if let Some(matches_grandparent) = child_descends_from_grandparent {
            assert!(
                matches_grandparent,
                "child {child_pid} must be recognized as descendant of non-1 grandparent {:?}",
                my_ppid
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn kimi_executable_probe_covers_prod_dirs_aliases_precedence_and_test_isolation() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let fake_home = tmp.path().join("home");
        let custom_path_dir = tmp.path().join("custom-bin");
        let kimi_home_bin = fake_home.join(".kimi-code/bin");
        let local_bin = fake_home.join(".local/bin");
        let fake_brew_bin = tmp.path().join("homebrew-bin");
        std::fs::create_dir_all(&custom_path_dir).unwrap();
        std::fs::create_dir_all(&kimi_home_bin).unwrap();
        std::fs::create_dir_all(&local_bin).unwrap();
        std::fs::create_dir_all(&fake_brew_bin).unwrap();

        let make_exec = |p: &Path| {
            std::fs::write(p, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };

        // 1. Verify production search directory order includes PATH -> ~/.kimi-code/bin ->
        //    ~/.local/bin -> /opt/homebrew/bin -> /usr/local/bin -> /usr/bin -> /bin.
        let prod_dirs = build_search_dirs(
            custom_path_dir.to_str().unwrap(),
            Some(fake_home.to_str().unwrap()),
            true,
        );
        let idx_path = prod_dirs
            .iter()
            .position(|d| d == custom_path_dir.to_str().unwrap())
            .unwrap();
        let idx_kimi = prod_dirs
            .iter()
            .position(|d| d == kimi_home_bin.to_str().unwrap())
            .unwrap();
        let idx_local = prod_dirs
            .iter()
            .position(|d| d == local_bin.to_str().unwrap())
            .unwrap();
        let idx_brew = prod_dirs
            .iter()
            .position(|d| d == "/opt/homebrew/bin")
            .unwrap();
        assert!(idx_path < idx_kimi && idx_kimi < idx_local && idx_local < idx_brew);

        // 2. Test-mode isolation (`augment_prod_dirs == false`): MUST NOT include ~/.kimi-code/bin,
        //    ~/.local/bin, or /opt/homebrew/bin!
        let test_dirs = build_search_dirs(
            custom_path_dir.to_str().unwrap(),
            Some(fake_home.to_str().unwrap()),
            false,
        );
        assert_eq!(
            test_dirs,
            vec![custom_path_dir.to_string_lossy().into_owned()]
        );

        // 3. Populate `~/.local/bin/kimi-cli`, non-executable `~/.kimi-code/bin/kimi`, and directory
        //    `~/.kimi-code/bin/kimi-code` -> skips non-exec and dir, finds `~/.local/bin/kimi-cli`.
        std::fs::write(kimi_home_bin.join("kimi"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            kimi_home_bin.join("kimi"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        std::fs::create_dir_all(kimi_home_bin.join("kimi-code")).unwrap();
        make_exec(&local_bin.join("kimi-cli"));

        let prod_env = HostExecEnv::resolve(
            custom_path_dir.to_str().unwrap(),
            Some(fake_home.to_str().unwrap()),
            None,
            true,
        );
        assert_eq!(
            prod_env.find_cli_binary("kimi"),
            Some(local_bin.join("kimi-cli"))
        );
        assert_eq!(
            prod_env.find_cli_binary("kimi-code"),
            Some(local_bin.join("kimi-cli"))
        );

        // In test mode (`augment_prod_dirs = false`), even with fake_home populated, `find_cli_binary`
        // MUST NOT peek outside `startup_path`!
        let isolated_env = HostExecEnv::resolve(
            custom_path_dir.to_str().unwrap(),
            Some(fake_home.to_str().unwrap()),
            None,
            false,
        );
        assert_eq!(isolated_env.find_cli_binary("kimi"), None);

        // 4. Making `~/.kimi-code/bin/kimi` executable (via symlink) takes priority over `~/.local/bin/kimi-cli`.
        std::fs::remove_file(kimi_home_bin.join("kimi")).unwrap();
        let target_bin = fake_brew_bin.join("kimi-real");
        make_exec(&target_bin);
        symlink(&target_bin, kimi_home_bin.join("kimi")).unwrap();
        assert_eq!(
            prod_env.find_cli_binary("kimi"),
            Some(kimi_home_bin.join("kimi"))
        );

        // 5. Explicit PATH entry (`custom-bin/kimi-code`) takes priority over `~/.kimi-code/bin/kimi`
        //    and works in isolated test mode too!
        make_exec(&custom_path_dir.join("kimi-code"));
        assert_eq!(
            prod_env.find_cli_binary("kimi"),
            Some(custom_path_dir.join("kimi-code"))
        );
        assert_eq!(
            isolated_env.find_cli_binary("kimi"),
            Some(custom_path_dir.join("kimi-code"))
        );

        // 6. Within the same directory, canonical `kimi` takes priority over `kimi-code` and `kimi-cli`.
        make_exec(&custom_path_dir.join("kimi"));
        assert_eq!(
            isolated_env.find_cli_binary("kimi"),
            Some(custom_path_dir.join("kimi"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_command_error_reports_structured_timeout_without_message_scraping() {
        let env = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: None,
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        let limiter = SubprocessLimiter::new(2);

        // 1. Real subprocess deadline expiry sets `kind == Timeout` and `dispatched == true`.
        let timeout_err = run_host_command_checked(
            Path::new("/bin/sleep"),
            &["5"],
            &env,
            &[],
            None,
            Duration::from_millis(40),
            &limiter,
        )
        .unwrap_err();
        assert!(timeout_err.dispatched);
        assert_eq!(timeout_err.kind, CommandFailureKind::Timeout);
        assert!(timeout_err.is_timeout());

        // 2. A missing binary whose path literally contains "timed out" MUST report `Spawn`, NOT `Timeout`!
        let spawn_err = run_host_command_checked(
            Path::new("/nonexistent/bin/timed out/hc"),
            &[],
            &env,
            &[],
            None,
            Duration::from_millis(500),
            &limiter,
        )
        .unwrap_err();
        assert!(!spawn_err.dispatched);
        assert_eq!(spawn_err.kind, CommandFailureKind::Spawn);
        assert!(!spawn_err.is_timeout());
        assert!(spawn_err.err.message.contains("timed out"));
    }

    #[test]
    fn path_split_join_and_windows_prod_dir_augmentation_rules() {
        // 1. split_path_list + join_path_list drop empty segments and round-trip cleanly.
        let joined = join_path_list(&["/first/bin".into(), "/second dir/bin".into()]);
        assert_eq!(
            split_path_list(&joined),
            vec!["/first/bin".to_string(), "/second dir/bin".to_string()]
        );
        assert!(split_path_list("").is_empty());

        // 2. Windows production augmentation appends ONLY Windows home bin dirs (with
        //    case-insensitive deduplication) and NEVER appends Unix system paths.
        let mut win_dirs = vec![
            r"C:\Program Files\Tools".to_string(),
            r"c:\users\alice\.local\bin".to_string(),
        ];
        append_prod_search_dirs(&mut win_dirs, Some(r"C:\Users\Alice\"), true);
        assert_eq!(
            win_dirs,
            vec![
                r"C:\Program Files\Tools".to_string(),
                r"c:\users\alice\.local\bin".to_string(),
                r"C:\Users\Alice\.kimi-code\bin".to_string(),
            ]
        );
        assert!(
            !win_dirs.iter().any(|d| d.starts_with('/')),
            "Windows prod dirs must never contain Unix system paths: {win_dirs:?}"
        );

        // 3. Isolated test mode (`augment_prod_dirs = false`) adds zero production dirs.
        let isolated = build_search_dirs(&joined, Some("/fake/home"), false);
        assert_eq!(
            isolated,
            vec!["/first/bin".to_string(), "/second dir/bin".to_string()]
        );
    }

    #[test]
    fn windows_host_env_allowlist_keeps_minimal_runtime_vars_and_scrubs_secrets() {
        use std::collections::HashMap;

        let exec_env = HostExecEnv {
            path: r"C:\Tools;C:\Windows\System32".into(),
            home: Some(r"C:\Users\Alice".into()),
            mock_state: None,
            herdr_bin: None,
            hc_bin: None,
        };
        let parent_env: HashMap<&str, &str> = HashMap::from([
            ("SYSTEMROOT", r"C:\Windows"),
            ("WINDIR", r"C:\Windows"),
            ("COMSPEC", r"C:\Windows\System32\cmd.exe"),
            ("PATHEXT", ".COM;.EXE;.BAT;.CMD"),
            ("APPDATA", r"C:\Users\Alice\AppData\Roaming"),
            ("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local"),
            ("TEMP", r"C:\Temp"),
            ("TMP", r"C:\Temp"),
            // Sensitive / host-identity vars that MUST NOT pass through:
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("HC_TERMINAL_ID", "t1"),
            ("PATMAT_MANAGE_TOKEN", "secret-token"),
            ("AWS_SECRET_ACCESS_KEY", "secret-key"),
        ]);

        let kept: HashMap<&str, String> =
            collect_windows_host_env(&exec_env, |k| parent_env.get(k).map(|v| (*v).to_string()))
                .into_iter()
                .collect();

        assert_eq!(
            kept.get("SYSTEMROOT").map(String::as_str),
            Some(r"C:\Windows")
        );
        assert_eq!(kept.get("WINDIR").map(String::as_str), Some(r"C:\Windows"));
        assert_eq!(
            kept.get("COMSPEC").map(String::as_str),
            Some(r"C:\Windows\System32\cmd.exe")
        );
        assert_eq!(
            kept.get("PATHEXT").map(String::as_str),
            Some(".COM;.EXE;.BAT;.CMD")
        );
        // Falls back to exec_env.home when USERPROFILE is absent from parent env.
        assert_eq!(
            kept.get("USERPROFILE").map(String::as_str),
            Some(r"C:\Users\Alice")
        );
        assert_eq!(kept.get("TEMP").map(String::as_str), Some(r"C:\Temp"));
        assert_eq!(kept.get("TMP").map(String::as_str), Some(r"C:\Temp"));
        assert!(!kept.contains_key("HERDR_ENV"));
        assert!(!kept.contains_key("HERDR_PANE_ID"));
        assert!(!kept.contains_key("HC_TERMINAL_ID"));
        assert!(!kept.contains_key("PATMAT_MANAGE_TOKEN"));
        assert!(!kept.contains_key("AWS_SECRET_ACCESS_KEY"));
    }

    #[test]
    fn windows_process_liveness_uses_wait_for_single_object_pre_and_post_snapshot() {
        assert_eq!(
            classify_windows_process_wait(WIN_WAIT_TIMEOUT),
            WindowsProcessWaitState::Running
        );
        assert_eq!(
            classify_windows_process_wait(WIN_WAIT_OBJECT_0),
            WindowsProcessWaitState::Exited
        );
        assert_eq!(
            classify_windows_process_wait(WIN_WAIT_FAILED),
            WindowsProcessWaitState::Failed
        );
        assert_eq!(
            classify_windows_process_wait(0x0000_0080),
            WindowsProcessWaitState::Failed
        );

        let create_ft_100ns = WINDOWS_TO_UNIX_EPOCH_100NS + 1_700_000_000_000_000 * 10;

        // 1. Live process (`WAIT_TIMEOUT` both before and after snapshot) succeeds; undefined
        //    non-zero `lpExitTime` is never inspected.
        let mut checks = 0;
        let live = probe_windows_process_with(
            || {
                checks += 1;
                WIN_WAIT_TIMEOUT
            },
            || Some(create_ft_100ns),
            || Some(4242),
        );
        assert_eq!(
            checks, 2,
            "must check WaitForSingleObject before AND after snapshot"
        );
        assert_eq!(live, Some((1_700_000_000_000_000, 4242)));

        // 2. Exited BEFORE snapshot (`WAIT_OBJECT_0`) fails closed without calling snapshot.
        let mut snap_called = false;
        let exited_pre = probe_windows_process_with(
            || WIN_WAIT_OBJECT_0,
            || Some(create_ft_100ns),
            || {
                snap_called = true;
                Some(4242)
            },
        );
        assert_eq!(exited_pre, None);
        assert!(!snap_called);

        // 3. `WAIT_FAILED` before snapshot fails closed.
        let failed_pre =
            probe_windows_process_with(|| WIN_WAIT_FAILED, || Some(create_ft_100ns), || Some(4242));
        assert_eq!(failed_pre, None);

        // 4. Process exits DURING snapshot (`WAIT_TIMEOUT` then `WAIT_OBJECT_0`) -> returns None!
        let mut step = 0;
        let exited_mid = probe_windows_process_with(
            || {
                step += 1;
                if step == 1 {
                    WIN_WAIT_TIMEOUT
                } else {
                    WIN_WAIT_OBJECT_0
                }
            },
            || Some(create_ft_100ns),
            || Some(4242),
        );
        assert_eq!(step, 2);
        assert_eq!(exited_mid, None);

        // 5. `WAIT_FAILED` AFTER snapshot -> returns None!
        let mut step2 = 0;
        let failed_post = probe_windows_process_with(
            || {
                step2 += 1;
                if step2 == 1 {
                    WIN_WAIT_TIMEOUT
                } else {
                    WIN_WAIT_FAILED
                }
            },
            || Some(create_ft_100ns),
            || Some(4242),
        );
        assert_eq!(step2, 2);
        assert_eq!(failed_post, None);
    }

    #[cfg(unix)]
    #[test]
    fn configure_host_command_env_clears_ambient_secrets_and_sets_expected_vars() {
        let exec_env = HostExecEnv {
            path: "/usr/bin:/bin".into(),
            home: Some("/tmp/patmat-env-home".into()),
            mock_state: Some("/tmp/patmat-env-mock".into()),
            herdr_bin: None,
            hc_bin: None,
        };
        let mut cmd = Command::new("/usr/bin/env");
        configure_host_command_env(&mut cmd, &exec_env, &[("HC_SOCKET", "/tmp/hc-test.sock")]);
        let out = cmd.output().expect("spawn /usr/bin/env");
        assert!(out.status.success());
        let env_map: std::collections::HashMap<String, String> =
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|line| line.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
        assert_eq!(
            env_map.get("PATH").map(String::as_str),
            Some("/usr/bin:/bin")
        );
        assert_eq!(
            env_map.get("HOME").map(String::as_str),
            Some("/tmp/patmat-env-home")
        );
        assert_eq!(
            env_map.get("MOCK_STATE").map(String::as_str),
            Some("/tmp/patmat-env-mock")
        );
        assert_eq!(
            env_map.get("HC_SOCKET").map(String::as_str),
            Some("/tmp/hc-test.sock")
        );
        assert_eq!(
            env_map.len(),
            4,
            "configure_host_command_env must not inherit any extra ambient env vars: {env_map:?}"
        );
    }

    #[test]
    fn bounded_line_accumulator_discards_oversized_lines_and_recovers_on_next_line() {
        let mut acc = BoundedLineAccumulator::new(16);
        acc.feed(b"{\"ok\":1}\r\n");
        assert_eq!(
            acc.next_line(),
            Some(BoundedLineRead::Line(b"{\"ok\":1}".to_vec()))
        );
        assert_eq!(acc.next_line(), None);

        // Oversized line split across multiple chunks must discard cleanly until `\n`.
        acc.feed(b"0123456789");
        assert_eq!(acc.next_line(), None);
        acc.feed(b"abcdefghij");
        assert_eq!(acc.next_line(), None);
        acc.feed(b"tail\n{\"ok\":2}\n");
        assert_eq!(acc.next_line(), Some(BoundedLineRead::OversizedDiscarded));
        assert_eq!(
            acc.next_line(),
            Some(BoundedLineRead::Line(b"{\"ok\":2}".to_vec()))
        );
        assert_eq!(acc.next_line(), None);

        // Exact 64 KiB boundary is accepted; 64 KiB + 1 byte is discarded.
        let mut exact = BoundedLineAccumulator::new(MAX_HOST_EVENT_LINE_BYTES);
        let max_line = vec![b'a'; MAX_HOST_EVENT_LINE_BYTES];
        exact.feed(&max_line);
        exact.feed(b"\n");
        match exact.next_line() {
            Some(BoundedLineRead::Line(v)) => assert_eq!(v.len(), MAX_HOST_EVENT_LINE_BYTES),
            other => panic!("expected exact 64KiB line to pass, got {other:?}"),
        }
        exact.feed(&max_line);
        exact.feed(b"x\n");
        assert_eq!(exact.next_line(), Some(BoundedLineRead::OversizedDiscarded));
    }

    #[cfg(unix)]
    #[test]
    fn nonblocking_line_reader_interrupts_silent_stream_and_handles_oversized_and_eof() {
        use std::os::unix::net::UnixStream;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (mut writer, reader_stream) = UnixStream::pair().unwrap();
        let mut reader = NonblockingLineReader::new(reader_stream).unwrap();

        // 1. Silent peer returns Timeout promptly when poll slice elapses or stop flips.
        let stop = Arc::new(AtomicBool::new(false));
        let t0 = Instant::now();
        let res = reader
            .read_line_interruptible(Duration::from_millis(30), || stop.load(Ordering::SeqCst))
            .unwrap();
        assert_eq!(res, BoundedLineRead::Timeout);
        assert!(t0.elapsed() < Duration::from_secs(1));

        stop.store(true, Ordering::SeqCst);
        let t1 = Instant::now();
        let res_stop = reader
            .read_line_interruptible(Duration::from_secs(10), || stop.load(Ordering::SeqCst))
            .unwrap();
        assert_eq!(res_stop, BoundedLineRead::Timeout);
        assert!(t1.elapsed() < Duration::from_millis(200));

        // 2. Oversized >64 KiB line followed by valid JSON line + close.
        stop.store(false, Ordering::SeqCst);
        let writer_thread = thread::spawn(move || {
            let big = vec![b'x'; MAX_HOST_EVENT_LINE_BYTES + 8192];
            writer.write_all(&big).unwrap();
            writer.write_all(b"\n{\"event\":\"ok\"}\n").unwrap();
            drop(writer);
        });

        let mut got = Vec::new();
        loop {
            match reader
                .read_line_interruptible(Duration::from_millis(50), || false)
                .unwrap()
            {
                BoundedLineRead::Timeout => continue,
                BoundedLineRead::Eof => break,
                item => got.push(item),
            }
        }
        writer_thread.join().unwrap();
        assert_eq!(
            got,
            vec![
                BoundedLineRead::OversizedDiscarded,
                BoundedLineRead::Line(b"{\"event\":\"ok\"}".to_vec()),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn nonblocking_line_reader_enforces_cumulative_timeout_under_continuous_drip() {
        use std::os::unix::net::UnixStream;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (mut writer, reader_stream) = UnixStream::pair().unwrap();
        let mut reader = NonblockingLineReader::new(reader_stream).unwrap();
        let stop_writer = Arc::new(AtomicBool::new(false));
        let stop_writer_bg = Arc::clone(&stop_writer);

        let drip = thread::spawn(move || {
            while !stop_writer_bg.load(Ordering::SeqCst) {
                if writer.write_all(b"a").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        let t0 = Instant::now();
        let res = reader
            .read_line_interruptible(Duration::from_millis(80), || false)
            .unwrap();
        let elapsed = t0.elapsed();
        stop_writer.store(true, Ordering::SeqCst);
        drip.join().unwrap();

        assert_eq!(
            res,
            BoundedLineRead::Timeout,
            "continuous non-newline drip must hit cumulative poll_timeout"
        );
        assert!(
            elapsed < Duration::from_millis(400),
            "cumulative timeout stalled for {elapsed:?}"
        );
    }
}
