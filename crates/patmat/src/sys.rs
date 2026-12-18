//! Unix socket peer credential verification (`getpeereid` + `LOCAL_PEERPID` on macOS),
//! `flock` wrapper, CSPRNG helper, and redacted structured logging (rulings Q5, Q7, Q10).

#[cfg(unix)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::Write;
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::ids::hex;
use serde_json::json;
use sha2::{Digest, Sha256};

#[cfg(unix)]
pub type LocalIpcStream = UnixStream;
#[cfg(unix)]
pub type LocalIpcListener = std::os::unix::net::UnixListener;
#[cfg(unix)]
pub type RawIpcHandle = std::os::unix::io::RawFd;

#[cfg(windows)]
pub type LocalIpcStream = patmat::transport_windows::WindowsIpcStream;
#[cfg(windows)]
pub type LocalIpcListener = patmat::transport_windows::WindowsIpcListener;
#[cfg(windows)]
pub type RawIpcHandle = usize;

/// Extract a cross-platform raw IPC handle token for disconnect probes.
pub fn ipc_stream_raw_handle(stream: &LocalIpcStream) -> RawIpcHandle {
    #[cfg(unix)]
    {
        stream.as_raw_fd()
    }
    #[cfg(windows)]
    {
        stream.raw_handle_token()
    }
}

/// Verified kernel-reported peer credentials for a connected local IPC stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCreds {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<u32>,
}

/// Obtain peer UID/GID/PID from the kernel (macOS/Linux/Windows) and require `peer_uid == expected_uid`.
pub fn verify_peer_credentials(
    stream: &LocalIpcStream,
    expected_uid: u32,
) -> Result<PeerCreds, PatmatError> {
    let creds = get_peer_creds(stream)?;
    #[cfg(target_os = "linux")]
    {
        return crate::sys_linux::validate_linux_peer_cred(
            creds.uid,
            creds.gid,
            creds.pid.map_or(0, |p| p as i32),
            expected_uid,
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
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
}

#[cfg(windows)]
pub fn get_peer_creds(stream: &LocalIpcStream) -> Result<PeerCreds, PatmatError> {
    let verified = stream.verify_peer()?;
    Ok(PeerCreds {
        uid: verified.uid,
        gid: verified.uid,
        pid: Some(verified.pid),
    })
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

#[cfg(all(unix, not(target_os = "macos")))]
pub fn get_peer_creds(stream: &UnixStream) -> Result<PeerCreds, PatmatError> {
    let fd = stream.as_raw_fd();
    let expected_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = expected_len;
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
    if len != expected_len || cred.uid == u32::MAX {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "SO_PEERCRED returned incomplete or unmapped peer credentials",
        )
        .with_stage("ipc"));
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

/// Exclusive file lock guard (`flock` on Unix, `LockFileEx` on Windows). Never unlinks the
/// permanent lock file on drop (rulings Q7).
#[cfg(unix)]
pub struct FlockGuard {
    _file: File,
}

#[cfg(windows)]
pub struct FlockGuard {
    _inner: patmat::sys_windows::WindowsFileLockGuard,
}

#[cfg(windows)]
impl FlockGuard {
    pub fn try_lock_exclusive(file: File) -> Result<Option<Self>, PatmatError> {
        Ok(
            patmat::sys_windows::WindowsFileLockGuard::try_lock_exclusive(file)?
                .map(|inner| Self { _inner: inner }),
        )
    }

    pub fn lock_exclusive_blocking(file: File) -> Result<Self, PatmatError> {
        Ok(Self {
            _inner: patmat::sys_windows::WindowsFileLockGuard::lock_exclusive_blocking(file)?,
        })
    }
}

#[cfg(unix)]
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

/// Fill 32 bytes from the OS CSPRNG (for 256-bit HMAC keys and bearer tokens).
pub fn random_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).expect("OS CSPRNG failure");
    buf
}

/// Standard RFC 2104 HMAC-SHA256 over `data` using `key`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut o_key_pad = [0x5cu8; BLOCK_SIZE];
    let mut i_key_pad = [0x36u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        o_key_pad[i] ^= key_block[i];
        i_key_pad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Lowercase 64-char hex HMAC-SHA256 tag.
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex(&hmac_sha256(key, data))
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
#[cfg(unix)]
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

#[cfg(windows)]
pub fn close_inherited_fds() {
    // Windows handles are non-inheritable unless explicitly marked `bInheritHandle = TRUE`.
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
    #[cfg(unix)]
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
    #[cfg(windows)]
    if let Ok(mut f) =
        patmat::sys_windows::open_private_file_windows(log_path, false, true, true, false, true)
    {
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

/// Non-blocking probe checking whether the peer of a local IPC stream has closed/disconnected.
#[cfg(unix)]
pub fn is_peer_disconnected(fd: RawIpcHandle) -> bool {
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
        if n == 0 {
            return true;
        }
        if n < 0 {
            let err = std::io::Error::last_os_error();
            return matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::NotConnected
            );
        }
    }
    false
}

#[cfg(windows)]
pub fn is_peer_disconnected(handle: RawIpcHandle) -> bool {
    patmat::transport_windows::is_raw_pipe_handle_disconnected(handle)
}

/// Non-blocking disconnect check for a connected loopback TCP stream.
///
/// On Windows this uses Winsock readiness + non-blocking peek (`WSAPoll` + `recv(MSG_PEEK)`)
/// and NEVER casts a Winsock `SOCKET` to a Named Pipe `HANDLE` for `PeekNamedPipe`.
#[cfg(unix)]
pub fn is_tcp_stream_disconnected(stream: &TcpStream) -> bool {
    is_peer_disconnected(stream.as_raw_fd())
}

#[cfg(windows)]
pub fn is_tcp_stream_disconnected(stream: &TcpStream) -> bool {
    patmat::transport_windows::is_windows_tcp_disconnected(stream)
}

/// Non-blocking check returning `true` iff `lease_path` is a private `0600` same-UID regular
/// non-symlink file currently exclusively locked by a live requester process (Issue #48).
#[cfg(unix)]
pub fn is_relay_lease_held(lease_path: &Path, expected_uid: u32) -> bool {
    let Ok(meta) = fs::symlink_metadata(lease_path) else {
        return false;
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.uid() != expected_uid
        || (meta.permissions().mode() & 0o077) != 0
    {
        return false;
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lease_path)
    else {
        return false;
    };
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        // Acquired lock => requester no longer holds it; release immediately on drop.
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK)
}

#[cfg(windows)]
pub fn is_relay_lease_held(lease_path: &Path, _expected_uid: u32) -> bool {
    if patmat::sys_windows::verify_owner_only_path(lease_path, "relay").is_err() {
        return false;
    }
    let Ok(file) =
        patmat::sys_windows::open_private_file_windows(lease_path, true, true, false, false, false)
    else {
        return false;
    };
    matches!(FlockGuard::try_lock_exclusive(file), Ok(None))
}

/// Transport-agnostic requester disconnect / expiry probe passed into waiting daemon handlers
/// (`get_result --wait`, pending `spawn` wait) so Direct IPC, Loopback HTTP, and Private File-Relay
/// all release daemon waiter slots immediately upon client exit or cancellation (Issue #48).
#[derive(Clone, Debug)]
pub enum PeerDisconnectProbe {
    /// Connected local IPC stream handle (Unix domain socket FD, or Windows Named Pipe handle).
    SocketFd(RawIpcHandle),
    /// Connected loopback TCP stream probed via socket readiness/non-blocking peek
    /// (on Windows, uses Winsock directly and never casts a `SOCKET` to a Named Pipe `HANDLE`).
    TcpStream(Arc<TcpStream>),
    /// Private file-relay requester lock lease file + expiry deadline.
    RelayLease {
        lease_path: PathBuf,
        expected_uid: u32,
        expires_at_ms: i64,
    },
}

impl PeerDisconnectProbe {
    pub fn is_disconnected(&self, paths: &crate::paths::RuntimePaths) -> bool {
        match self {
            PeerDisconnectProbe::SocketFd(fd) => is_peer_disconnected(*fd),
            PeerDisconnectProbe::TcpStream(stream) => is_tcp_stream_disconnected(stream),
            PeerDisconnectProbe::RelayLease {
                lease_path,
                expected_uid,
                expires_at_ms,
            } => {
                if daemon_now_ms(paths) > *expires_at_ms {
                    return true;
                }
                !is_relay_lease_held(lease_path, *expected_uid)
            }
        }
    }

    /// Return the underlying stream handle when this probe is a connected direct IPC socket
    /// (`None` on loopback TCP and private file-relay).
    pub fn raw_socket_fd(&self) -> Option<RawIpcHandle> {
        match self {
            PeerDisconnectProbe::SocketFd(fd) => Some(*fd),
            PeerDisconnectProbe::TcpStream(_) | PeerDisconnectProbe::RelayLease { .. } => None,
        }
    }
}

/// Non-blocking probe checking whether a write-end pipe/socket fd (e.g. `STDOUT_FILENO`) has no
/// remaining reader (`POLLHUP` / `POLLERR` / `POLLNVAL`).
#[cfg(unix)]
pub fn is_write_fd_closed(fd: RawIpcHandle) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        // macOS requires POLLOUT in `events` to report POLLHUP on a pipe write-end.
        events: libc::POLLOUT,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
    rc > 0 && (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
}

/// Non-blocking probe checking whether a Windows write-end pipe handle (such as redirected
/// `stdout`) has transitioned to a closing/disconnected state.
///
/// Does NOT call `PeekNamedPipe` (which requires `GENERIC_READ` on the pipe handle). Delegates
/// to the isolated `NtQueryInformationFile(FilePipeLocalInformation)` check and falls back
/// conservatively to `false` when the handle is not a pipe or lacks `FILE_READ_ATTRIBUTES`
/// (in which case real sink write failures drive cancellation).
#[cfg(windows)]
pub fn is_write_fd_closed(handle: RawIpcHandle) -> bool {
    patmat::transport_windows::is_windows_write_pipe_handle_closed(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::io::{FromRawFd, OwnedFd};
    #[cfg(unix)]
    use std::os::unix::net::UnixStream;
    #[cfg(unix)]
    use std::thread;
    #[cfg(unix)]
    use std::time::{Duration, Instant};

    #[cfg(unix)]
    fn set_cloexec(fd: libc::c_int) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_ne!(flags, -1, "fcntl(F_GETFD) failed");
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) },
            0,
            "fcntl(F_SETFD, FD_CLOEXEC) failed"
        );
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[test]
    fn tcp_stream_disconnect_probe_distinguishes_idle_readable_and_eof() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();

        let probe = PeerDisconnectProbe::TcpStream(Arc::new(server));
        assert!(
            probe.raw_socket_fd().is_none(),
            "loopback TCP probe must not expose a direct IPC socket handle"
        );
        // 1. Open idle socket (no data yet) -> not disconnected.
        let PeerDisconnectProbe::TcpStream(ref srv_arc) = probe else {
            unreachable!();
        };
        assert!(!is_tcp_stream_disconnected(srv_arc));

        // 2. Peer writes unread bytes while staying connected -> still not disconnected!
        client.write_all(b"x").unwrap();
        client.flush().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(
            !is_tcp_stream_disconnected(srv_arc),
            "buffered readable bytes must not be misclassified as disconnect"
        );

        // Drain the buffered byte so the subsequent close tests clean EOF on an empty buffer.
        let mut drain = [0u8; 1];
        std::io::Read::read_exact(&mut (&**srv_arc), &mut drain).unwrap();
        assert_eq!(drain, *b"x");
        assert!(!is_tcp_stream_disconnected(srv_arc));

        // 3. Clean peer close -> detected as disconnected!
        drop(client);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while !is_tcp_stream_disconnected(srv_arc) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            is_tcp_stream_disconnected(srv_arc),
            "clean TCP peer close must be detected as disconnected"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        let data1 = b"Hi There";
        assert_eq!(
            hmac_sha256_hex(&key1, data1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        let key2 = b"Jefe";
        let data2 = b"what do ya want for nothing?";
        assert_eq!(
            hmac_sha256_hex(key2, data2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (key > 64-byte block size)
        let key6 = [0xaau8; 131];
        let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hmac_sha256_hex(&key6, data6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }
}
