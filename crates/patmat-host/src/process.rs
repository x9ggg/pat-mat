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
    /// directories ONLY when `augment_prod_dirs` is true; disabled in isolated test mode so a
    /// missing mock never falls back to a real installed binary, rulings Q4 & Q28).
    pub fn resolve(
        startup_path: &str,
        home: Option<&str>,
        mock_state: Option<String>,
        augment_prod_dirs: bool,
    ) -> Self {
        let mut dirs: Vec<String> = startup_path
            .split(':')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if augment_prod_dirs {
            let mut extras: Vec<String> = Vec::new();
            if let Some(h) = home {
                extras.push(format!("{h}/.local/bin"));
            }
            for d in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"] {
                extras.push(d.to_string());
            }
            for e in extras {
                if !dirs.iter().any(|d| d == &e) {
                    dirs.push(e);
                }
            }
        }
        let full_path = dirs.join(":");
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

    /// Look up an executable binary by name along this sanitized PATH (respects `test_mode`
    /// isolation because `self.path` omits production directories in test mode).
    pub fn find_binary(&self, name: &str) -> Option<PathBuf> {
        let dirs: Vec<String> = self
            .path
            .split(':')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        find_in_dirs(&dirs, name)
    }
}

fn find_in_dirs(dirs: &[String], name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    for dir in dirs {
        let candidate = Path::new(dir).join(name);
        if let Ok(meta) = std::fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return Some(candidate);
            }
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

/// Failure from executing a host command, explicitly recording whether the child process was
/// spawned (`dispatched == true`) or rejected before process creation (`dispatched == false`,
/// e.g. `Busy` capacity exhaustion, `E2BIG`, or `cmd.spawn()` failure).
#[derive(Clone, Debug)]
pub struct HostCommandError {
    pub err: PatmatError,
    pub dispatched: bool,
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
        })?;

    let mut cmd = Command::new(bin);
    cmd.args(args);
    cmd.env_clear();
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
    cmd.stdin(if stdin_bytes.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        let err = if e.raw_os_error() == Some(libc::E2BIG) {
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

#[cfg(not(target_os = "macos"))]
pub fn process_start_time_and_ppid(_pid: i32) -> Option<(u64, i32)> {
    None
}

/// Normalize a Unix socket path so `/tmp/...`, `/private/tmp/...`, and symlinked paths
/// collapse to one canonical endpoint string.
pub fn normalize_socket_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/tmp/") {
        return format!("/private/tmp/{rest}");
    }
    if path == "/tmp" {
        return "/private/tmp".into();
    }
    std::fs::canonicalize(path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string())
}

/// Compute a corroborated endpoint generation string from device+inode of a socket path, or fall
/// back to a deterministic label when no socket file exists (e.g. mock CLI tests).
pub fn endpoint_generation(socket_path: &str) -> String {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::metadata(socket_path) {
        format!("sock:{}:{}", meta.dev(), meta.ino())
    } else {
        format!("logical:{socket_path}")
    }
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
}
