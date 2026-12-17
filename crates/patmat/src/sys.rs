//! Unix socket peer credential verification (`getpeereid` + `LOCAL_PEERPID` on macOS),
//! `flock` wrapper, CSPRNG helper, and redacted structured logging (rulings Q5, Q7, Q10).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use patmat_core::error::{ErrorCode, PatmatError};
use serde_json::json;

/// Verified kernel-reported peer credentials for a connected Unix socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCreds {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<u32>,
}

/// Obtain peer UID/GID (and PID on macOS) from the kernel and require `peer_uid == expected_uid`.
pub fn verify_peer_credentials(
    stream: &UnixStream,
    expected_uid: u32,
) -> Result<PeerCreds, PatmatError> {
    let creds = get_peer_creds(stream)?;
    if creds.uid != expected_uid {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "IPC peer uid {} does not match expected uid {expected_uid}",
                creds.uid
            ),
        )
        .with_stage("ipc"));
    }
    Ok(creds)
}

#[cfg(target_os = "macos")]
pub fn get_peer_creds(stream: &UnixStream) -> Result<PeerCreds, PatmatError> {
    let fd = stream.as_raw_fd();
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(
            PatmatError::new(ErrorCode::AuthDenied, format!("getpeereid failed: {err}"))
                .with_stage("ipc"),
        );
    }

    let mut pid: libc::pid_t = 0;
    let mut len: libc::socklen_t = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let pid_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast::<libc::c_void>(),
            &mut len,
        )
    };
    let pid_opt = if pid_rc == 0 && pid > 0 {
        Some(pid as u32)
    } else {
        None
    };

    Ok(PeerCreds {
        uid: euid,
        gid: egid,
        pid: pid_opt,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn get_peer_creds(stream: &UnixStream) -> Result<PeerCreds, PatmatError> {
    let fd = stream.as_raw_fd();
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(
            PatmatError::new(ErrorCode::AuthDenied, format!("SO_PEERCRED failed: {err}"))
                .with_stage("ipc"),
        );
    }
    Ok(PeerCreds {
        uid: cred.uid,
        gid: cred.gid,
        pid: if cred.pid > 0 {
            Some(cred.pid as u32)
        } else {
            None
        },
    })
}

/// Exclusive `flock` guard. Never unlinks the permanent lock file on drop (rulings Q7).
pub struct FlockGuard {
    _file: File,
}

impl FlockGuard {
    pub fn try_lock_exclusive(file: File) -> Result<Option<Self>, PatmatError> {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(Some(FlockGuard { _file: file }));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Ok(None);
        }
        Err(PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("flock(LOCK_EX|LOCK_NB) failed: {err}"),
        )
        .with_stage("daemon"))
    }

    pub fn lock_exclusive_blocking(file: File) -> Result<Self, PatmatError> {
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                return Ok(FlockGuard { _file: file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("flock(LOCK_EX) failed: {err}"),
            )
            .with_stage("daemon"));
        }
    }
}

/// Fill 16 bytes from the OS CSPRNG.
pub fn random_16() -> [u8; 16] {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).expect("OS CSPRNG failure");
    buf
}

/// Close all inherited file descriptors `>= 3` right after `exec` in the daemon process so a
/// resident daemon never holds a caller's pipe write-end (e.g. from shell command substitution or
/// concurrent `Command::output()`) open past client exit.
pub fn close_inherited_fds() {
    let fd_dirs = ["/dev/fd", "/proc/self/fd"];
    for dir in fd_dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            let mut fds: Vec<libc::c_int> = entries
                .filter_map(Result::ok)
                .filter_map(|e| e.file_name().to_str()?.parse::<libc::c_int>().ok())
                .filter(|&fd| fd >= 3)
                .collect();
            // Drop `entries` (closing the directory handle FD) before closing the collected FDs.
            fds.sort_unstable();
            fds.dedup();
            for fd in fds {
                unsafe {
                    libc::close(fd);
                }
            }
            return;
        }
    }

    // Fallback when `/dev/fd` and `/proc/self/fd` are unavailable: bounded rlimit sweep.
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let max_fd = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } == 0
        && limit.rlim_cur != libc::RLIM_INFINITY
    {
        (limit.rlim_cur as usize).min(65_536) as libc::c_int
    } else {
        4096
    };
    for fd in 3..max_fd {
        unsafe {
            libc::close(fd);
        }
    }
}

/// Current UTC Unix milliseconds.
pub fn now_utc_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Daemon logical wall-clock milliseconds.
///
/// In production builds (or when `paths.test_mode == false`), this is strictly identical to
/// [`now_utc_ms`]. Under `--features test-support` AND isolated `PATMAT_TEST_MODE=1`, tests may
/// write an integer millisecond timestamp to `<state_dir>/test_clock_ms.txt` to deterministically
/// exercise time-dependent boundaries such as the 15-minute CLI management session idle timeout
/// (Issue #35) without wall-clock sleeps.
pub fn daemon_now_ms(#[allow(unused_variables)] paths: &crate::paths::RuntimePaths) -> i64 {
    #[cfg(feature = "test-support")]
    if paths.test_mode {
        let clock_path = paths.state_dir.join("test_clock_ms.txt");
        if let Ok(raw) = fs::read_to_string(&clock_path) {
            if let Ok(ms) = raw.trim().parse::<i64>() {
                return ms;
            }
        }
    }
    now_utc_ms()
}

/// Redacted diagnostic log entry (rulings Q10). Only allowlisted structural fields are ever
/// written—never bodies, subjects, tokens, screens, credentials, or raw env.
pub struct RedactedLogEntry<'a> {
    pub direction: &'a str,
    pub method: &'a str,
    pub request_id: Option<&'a str>,
    pub operation_id: Option<&'a str>,
    pub host: Option<&'a str>,
    pub stage: Option<&'a str>,
    pub error_code: Option<&'a str>,
    pub duration_ms: Option<u64>,
    pub byte_count: Option<usize>,
}

const MAX_LOG_BYTES: u64 = 1_048_576; // 1 MiB (rulings Q10)
const MAX_LOG_FILES: usize = 5;

/// Append one redacted NDJSON line to `log_path` with mode `0600`. Rotates managed logs above 1 MiB.
pub fn append_redacted_log(log_path: &Path, rotate_managed: bool, entry: &RedactedLogEntry<'_>) {
    if rotate_managed {
        if let Ok(meta) = fs::metadata(log_path) {
            if meta.len() >= MAX_LOG_BYTES {
                rotate_logs(log_path);
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(log_path) {
        if meta.file_type().is_symlink() {
            return;
        }
    }
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let line = json!({
        "timestamp": now_utc_ms(),
        "direction": entry.direction,
        "method": entry.method,
        "request_id": entry.request_id,
        "operation_id": entry.operation_id,
        "host": entry.host,
        "stage": entry.stage,
        "error_code": entry.error_code,
        "duration_ms": entry.duration_ms,
        "byte_count": entry.byte_count,
    });
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(log_path)
    {
        let _ = fs::set_permissions(log_path, fs::Permissions::from_mode(0o600));
        let _ = writeln!(f, "{line}");
    }
}

fn rotate_logs(base: &Path) {
    for idx in (1..MAX_LOG_FILES).rev() {
        let src = if idx == 1 {
            base.to_path_buf()
        } else {
            Path::new(&format!("{}.{}", base.display(), idx - 1)).to_path_buf()
        };
        let dst = Path::new(&format!("{}.{}", base.display(), idx)).to_path_buf();
        let _ = fs::rename(&src, &dst);
    }
}

/// Non-blocking probe checking whether the peer of a Unix stream socket has closed/disconnected.
pub fn is_peer_disconnected(fd: libc::c_int) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    if rc <= 0 {
        return false;
    }
    if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
        return true;
    }
    if (pfd.revents & libc::POLLIN) != 0 {
        let mut byte = [0u8; 1];
        let n = unsafe {
            libc::recv(
                fd,
                byte.as_mut_ptr().cast::<libc::c_void>(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        return n == 0;
    }
    false
}

/// Non-blocking probe checking whether a write-end pipe/socket fd (e.g. `STDOUT_FILENO`) has no
/// remaining reader (`POLLHUP` / `POLLERR` / `POLLNVAL`).
pub fn is_write_fd_closed(fd: libc::c_int) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        // macOS requires POLLOUT in `events` to report POLLHUP on a pipe write-end.
        events: libc::POLLOUT,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    rc > 0 && (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::{FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::thread;
    use std::time::{Duration, Instant};

    fn set_cloexec(fd: libc::c_int) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_ne!(flags, -1, "fcntl(F_GETFD) failed");
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) },
            0,
            "fcntl(F_SETFD, FD_CLOEXEC) failed"
        );
    }

    fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if predicate() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn peer_disconnect_and_pipe_close_probes_detect_eof() {
        let (a, b) = UnixStream::pair().unwrap();
        assert!(!is_peer_disconnected(a.as_raw_fd()));
        drop(b);
        // On macOS, `UnixStream::pair()` sets `FIOCLEX` non-atomically after `socketpair()`, so a
        // concurrent test subprocess can briefly inherit `b` until it exits.
        assert!(wait_until(Duration::from_secs(1), || {
            is_peer_disconnected(a.as_raw_fd())
        }));

        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let rfd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let wfd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        set_cloexec(rfd.as_raw_fd());
        set_cloexec(wfd.as_raw_fd());
        assert!(!is_write_fd_closed(wfd.as_raw_fd()));
        drop(rfd);
        // Same non-atomic `pipe()` + `FD_CLOEXEC` window on macOS under parallel test spawns.
        assert!(wait_until(Duration::from_secs(1), || {
            is_write_fd_closed(wfd.as_raw_fd())
        }));
    }
}
