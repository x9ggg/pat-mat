//! Protected local IPC transport for Windows x64 (Issue #51; ADR 0004, ADR 0005).
//!
//! Security model:
//! - Uses local Windows Named Pipes (`\\.\pipe\patmat-<hash>`) configured with:
//!   1. Protected owner-only DACL (`D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)`), blocking all other local
//!      users and broad groups (`Everyone`, `Users`, `Authenticated Users`).
//!   2. `PIPE_REJECT_REMOTE_CLIENTS`, blocking SMB/network pipe connections unconditionally.
//!   3. `FILE_FLAG_FIRST_PIPE_INSTANCE` on listener creation so no attacker can pre-squat the pipe.
//!   4. Kernel peer PID verification (`GetNamedPipeClientProcessId` / `GetNamedPipeServerProcessId`)
//!      paired with `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + token user SID verification
//!      against the current Windows user SID before exchanging application data.
//!   5. `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` on client connect so clients never grant
//!      impersonation privilege to a peer.
//!
//! Pure security policy helpers compile on all platforms for deterministic unit/integration tests;
//! Win32 Named Pipe FFI compiles strictly under `#[cfg(windows)]`.

use std::path::Path;

use patmat_core::error::{ErrorCode, PatmatError};
use serde::{Deserialize, Serialize};

use crate::sys_windows::{
    build_owner_only_sddl, derive_windows_pipe_name, stable_uid_from_sid, validate_windows_sid,
};

/// Win32 `PIPE_REJECT_REMOTE_CLIENTS` mode flag (mandatory on all patmat Named Pipes).
pub const WIN32_PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;

/// Maximum safe Windows Named Pipe path length (Win32 hard cap is 256 chars).
pub const MAX_WINDOWS_PIPE_NAME_CHARS: usize = 256;

/// Validated security configuration for a Windows local Named Pipe endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsPipeSecurityConfig {
    pub pipe_name: String,
    pub expected_user_sid: String,
    pub owner_only_sddl: String,
    pub reject_remote_clients: bool,
    pub first_instance_exclusive: bool,
}

impl WindowsPipeSecurityConfig {
    /// Construct and validate a strict owner-only, local-only Named Pipe configuration.
    pub fn for_endpoint(socket_path: &Path, expected_user_sid: &str) -> Result<Self, PatmatError> {
        validate_windows_sid(expected_user_sid)
            .map_err(|msg| PatmatError::new(ErrorCode::AuthDenied, msg).with_stage("ipc"))?;
        let owner_only_sddl = build_owner_only_sddl(expected_user_sid)
            .map_err(|msg| PatmatError::new(ErrorCode::AuthDenied, msg).with_stage("ipc"))?;
        let pipe_name = derive_windows_pipe_name(socket_path, expected_user_sid);
        validate_windows_pipe_name(&pipe_name)
            .map_err(|msg| PatmatError::new(ErrorCode::InvalidArgument, msg).with_stage("ipc"))?;
        Ok(Self {
            pipe_name,
            expected_user_sid: expected_user_sid.to_string(),
            owner_only_sddl,
            reject_remote_clients: true,
            first_instance_exclusive: true,
        })
    }
}

/// Strictly validate a local Windows Named Pipe path (`\\.\pipe\patmat-<hex>`).
/// Rejects remote UNC pipe hosts (`\\server\pipe\...`), traversal segments, and non-patmat pipes.
pub fn validate_windows_pipe_name(pipe_name: &str) -> Result<(), String> {
    if pipe_name.len() > MAX_WINDOWS_PIPE_NAME_CHARS {
        return Err(format!(
            "Windows pipe name length {} exceeds limit {MAX_WINDOWS_PIPE_NAME_CHARS}",
            pipe_name.len()
        ));
    }
    let Some(suffix) = pipe_name.strip_prefix(r"\\.\pipe\patmat-") else {
        return Err(format!(
            "Windows pipe name '{pipe_name}' must be a local patmat pipe (\\\\.\\pipe\\patmat-...)"
        ));
    };
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "Windows pipe name '{pipe_name}' contains invalid suffix characters"
        ));
    }
    Ok(())
}

/// Observed kernel peer metadata for a connected Windows Named Pipe client or server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsPipePeerObservation {
    pub peer_pid: Option<u32>,
    pub peer_user_sid: Option<String>,
    pub is_local_connection: bool,
}

/// Verified Windows Named Pipe peer credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedWindowsPipePeer {
    pub uid: u32,
    pub pid: u32,
    pub user_sid: String,
}

/// Evaluate Windows Named Pipe peer credentials fail-closed before exchanging application data.
pub fn evaluate_windows_pipe_peer(
    config: &WindowsPipeSecurityConfig,
    obs: &WindowsPipePeerObservation,
) -> Result<VerifiedWindowsPipePeer, PatmatError> {
    if !config.reject_remote_clients {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "refusing Windows Named Pipe without PIPE_REJECT_REMOTE_CLIENTS",
        )
        .with_stage("ipc"));
    }
    if !obs.is_local_connection {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "rejected non-local Windows Named Pipe peer",
        )
        .with_stage("ipc"));
    }
    let Some(pid) = obs.peer_pid.filter(|&p| p > 0) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "Windows Named Pipe peer PID could not be verified by kernel",
        )
        .with_stage("ipc"));
    };
    let Some(ref peer_sid) = obs.peer_user_sid else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("unable to verify Windows user SID for IPC peer pid {pid}"),
        )
        .with_stage("ipc"));
    };
    if let Err(msg) = validate_windows_sid(peer_sid) {
        return Err(PatmatError::new(ErrorCode::AuthDenied, msg).with_stage("ipc"));
    }
    if peer_sid != &config.expected_user_sid {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "IPC peer Windows SID '{peer_sid}' does not match expected user SID '{}'",
                config.expected_user_sid
            ),
        )
        .with_stage("ipc"));
    }
    Ok(VerifiedWindowsPipePeer {
        uid: stable_uid_from_sid(peer_sid),
        pid,
        user_sid: peer_sid.clone(),
    })
}

/// Readability / disconnect status returned when polling a Windows desktop control pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsPipePoll {
    Readable,
    Disconnected,
    Timeout,
}

/// Win32 Named Pipe / Winsock / NT error & state constants shared by cross-platform classifiers
/// and native Windows FFI.
pub const WIN32_ERROR_BROKEN_PIPE: i32 = 109;
pub const WIN32_ERROR_NO_DATA: i32 = 232;
pub const WIN32_ERROR_PIPE_NOT_CONNECTED: i32 = 233;
pub const WIN32_ERROR_OPERATION_ABORTED: i32 = 995;

pub const WSAPOLL_POLLERR: i16 = 0x0001;
pub const WSAPOLL_POLLHUP: i16 = 0x0002;
pub const WSAPOLL_POLLNVAL: i16 = 0x0004;
pub const WSAPOLL_POLLRDNORM: i16 = 0x0100;

pub const WSAEWOULDBLOCK: i32 = 10035;
pub const WSAENOTSOCK: i32 = 10038;
pub const WSAEMSGSIZE: i32 = 10040;
pub const WSAENETRESET: i32 = 10052;
pub const WSAECONNABORTED: i32 = 10053;
pub const WSAECONNRESET: i32 = 10054;
pub const WSAENOTCONN: i32 = 10057;
pub const WSAESHUTDOWN: i32 = 10058;

pub const NT_STATUS_SUCCESS: i32 = 0;
pub const NT_STATUS_PIPE_DISCONNECTED: i32 = 0xC000_00B0u32 as i32;
pub const NT_STATUS_PIPE_CLOSING: i32 = 0xC000_00B1u32 as i32;
pub const NT_STATUS_PIPE_BROKEN: i32 = 0xC000_014Bu32 as i32;
pub const FILE_PIPE_DISCONNECTED_STATE: u32 = 1;
pub const FILE_PIPE_LISTENING_STATE: u32 = 2;
pub const FILE_PIPE_CONNECTED_STATE: u32 = 3;
pub const FILE_PIPE_CLOSING_STATE: u32 = 4;

/// Non-blocking peer state observed on a connected TCP stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpPeerState {
    /// Connection is open and no unread bytes are currently queued (`WouldBlock` / poll timeout 0).
    NoData,
    /// Connection is open and unread bytes are queued (`recv(MSG_PEEK) > 0`).
    ReadableBytes,
    /// Peer performed a clean orderly close / EOF (`recv(MSG_PEEK) == 0` or `POLLHUP`).
    CleanEof,
    /// Peer aborted or reset the connection (`WSAECONNRESET`, `POLLERR`, `POLLNVAL`, etc.).
    ConnectionReset,
}

impl TcpPeerState {
    pub fn is_disconnected(self) -> bool {
        matches!(self, Self::CleanEof | Self::ConnectionReset)
    }
}

fn is_wsa_disconnect_error(code: i32) -> bool {
    matches!(
        code,
        WSAECONNRESET | WSAECONNABORTED | WSAENETRESET | WSAENOTCONN | WSAESHUTDOWN | WSAENOTSOCK
    )
}

/// Pure classifier for Windows `WSAPoll(POLLRDNORM, 0)` + conditional `recv(..., MSG_PEEK)`
/// results, explicitly distinguishing would-block / no-data vs readable bytes vs clean EOF vs
/// connection reset without mutating socket blocking mode or ever calling `PeekNamedPipe`.
pub fn classify_windows_tcp_poll_and_peek(
    poll_rc: i32,
    revents: i16,
    poll_wsa_err: Option<i32>,
    peek_rc: Option<i32>,
    peek_wsa_err: Option<i32>,
) -> TcpPeerState {
    if poll_rc == 0 {
        return TcpPeerState::NoData;
    }
    if poll_rc < 0 {
        return if poll_wsa_err.is_some_and(is_wsa_disconnect_error) {
            TcpPeerState::ConnectionReset
        } else {
            TcpPeerState::NoData
        };
    }
    if (revents & (WSAPOLL_POLLERR | WSAPOLL_POLLNVAL)) != 0 {
        return TcpPeerState::ConnectionReset;
    }
    let has_hup = (revents & WSAPOLL_POLLHUP) != 0;
    let has_rdnorm = (revents & WSAPOLL_POLLRDNORM) != 0;
    if !has_hup && !has_rdnorm {
        return TcpPeerState::NoData;
    }
    match peek_rc {
        Some(n) if n > 0 => TcpPeerState::ReadableBytes,
        Some(0) => TcpPeerState::CleanEof,
        Some(_) => match peek_wsa_err {
            Some(WSAEMSGSIZE) => TcpPeerState::ReadableBytes,
            Some(WSAEWOULDBLOCK) => {
                if has_hup {
                    TcpPeerState::CleanEof
                } else {
                    TcpPeerState::NoData
                }
            }
            Some(code) if is_wsa_disconnect_error(code) => TcpPeerState::ConnectionReset,
            _ => {
                if has_hup {
                    TcpPeerState::CleanEof
                } else {
                    TcpPeerState::NoData
                }
            }
        },
        None => {
            if has_hup {
                TcpPeerState::CleanEof
            } else {
                TcpPeerState::NoData
            }
        }
    }
}

/// Pure classifier for `NtQueryInformationFile(FilePipeLocalInformation)` on a Windows pipe
/// write-end (such as redirected `stdout`), avoiding `PeekNamedPipe` (which requires
/// `GENERIC_READ`). Unknown/access-denied statuses fall back conservatively to `false` so
/// stdin-EOF with open-stdout pipes are never falsely cancelled.
pub fn classify_windows_write_pipe_query(nt_status: i32, named_pipe_state: u32) -> bool {
    if nt_status == NT_STATUS_SUCCESS {
        return matches!(
            named_pipe_state,
            FILE_PIPE_DISCONNECTED_STATE | FILE_PIPE_CLOSING_STATE
        );
    }
    matches!(
        nt_status,
        NT_STATUS_PIPE_DISCONNECTED | NT_STATUS_PIPE_CLOSING | NT_STATUS_PIPE_BROKEN
    )
}

/// Map a Win32 Named Pipe read completion error (`ReadFile` or overlapped `GetOverlappedResult`)
/// to a Rust `std::io::Result<usize>`. Explicit pipe close maps to clean EOF (`Ok(0)`).
pub fn map_windows_pipe_read_error(err: std::io::Error) -> std::io::Result<usize> {
    match err.raw_os_error() {
        Some(WIN32_ERROR_BROKEN_PIPE) | Some(WIN32_ERROR_PIPE_NOT_CONNECTED) => Ok(0),
        Some(WIN32_ERROR_OPERATION_ABORTED) => Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "Windows Named Pipe read cancelled",
        )),
        _ => Err(err),
    }
}

/// Map a Win32 Named Pipe write completion error (`WriteFile` or overlapped `GetOverlappedResult`)
/// to a Rust `std::io::Result<usize>`. Explicit pipe close MUST return `ErrorKind::BrokenPipe`
/// (NEVER `Ok(0)`).
pub fn map_windows_pipe_write_error(err: std::io::Error) -> std::io::Result<usize> {
    match err.raw_os_error() {
        Some(WIN32_ERROR_BROKEN_PIPE)
        | Some(WIN32_ERROR_PIPE_NOT_CONNECTED)
        | Some(WIN32_ERROR_NO_DATA) => Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "Windows Named Pipe peer closed",
        )),
        Some(WIN32_ERROR_OPERATION_ABORTED) => Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "Windows Named Pipe write cancelled",
        )),
        _ => Err(err),
    }
}

// =============================================================================
// Native Win32 Overlapped Named Pipe implementation (`#[cfg(windows)]`)
// =============================================================================

#[cfg(windows)]
mod native {
    use super::*;
    use std::ffi::c_void;
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::{Shutdown, TcpStream};
    use std::os::windows::io::AsRawSocket;
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use crate::sys_windows::{
        OwnedHandle, SecurityAttributes, allocate_owner_only_sd, apply_owner_only_dacl,
        current_user_sid, is_reparse_point, open_private_file_windows, query_process_user_sid,
        to_wide_null,
    };

    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PIPE_BUSY: i32 = 231;
    const ERROR_MORE_DATA: i32 = 234;
    const ERROR_PIPE_CONNECTED: i32 = 535;
    const ERROR_IO_PENDING: i32 = 997;

    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const PIPE_BUF_SIZE: u32 = 64 * 1024;
    const FILE_TYPE_PIPE: u32 = 0x0003;
    const FILE_PIPE_LOCAL_INFORMATION_CLASS: u32 = 24;
    const MSG_PEEK: i32 = 0x0002;
    const SOCKET_ERROR: i32 = -1;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct WsaPollFd {
        fd: usize,
        events: i16,
        revents: i16,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct IoStatusBlock {
        status_or_pointer: usize,
        information: usize,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct FilePipeLocalInformation {
        named_pipe_type: u32,
        named_pipe_configuration: u32,
        maximum_instances: u32,
        current_instances: u32,
        inbound_quota: u32,
        read_data_available: u32,
        outbound_quota: u32,
        write_quota_available: u32,
        named_pipe_state: u32,
        named_pipe_end: u32,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAPoll(fd_array: *mut WsaPollFd, fds: u32, timeout: i32) -> i32;
        fn recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32;
        fn WSAGetLastError() -> i32;
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationFile(
            file_handle: *mut c_void,
            io_status_block: *mut IoStatusBlock,
            file_information: *mut c_void,
            length: u32,
            file_information_class: u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(
            lp_name: *const u16,
            dw_open_mode: u32,
            dw_pipe_mode: u32,
            n_max_instances: u32,
            n_out_buffer_size: u32,
            n_in_buffer_size: u32,
            n_default_time_out: u32,
            lp_security_attributes: *const SecurityAttributes,
        ) -> *mut c_void;
        fn ConnectNamedPipe(h_named_pipe: *mut c_void, lp_overlapped: *mut Overlapped) -> i32;
        fn DisconnectNamedPipe(h_named_pipe: *mut c_void) -> i32;
        fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const SecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn CreateEventW(
            lp_event_attributes: *const SecurityAttributes,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> *mut c_void;
        fn ResetEvent(h_event: *mut c_void) -> i32;
        fn ReadFile(
            h_file: *mut c_void,
            lp_buffer: *mut c_void,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const c_void,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn PeekNamedPipe(
            h_named_pipe: *mut c_void,
            lp_buffer: *mut c_void,
            n_buffer_size: u32,
            lp_bytes_read: *mut u32,
            lp_total_bytes_avail: *mut u32,
            lp_bytes_left_this_message: *mut u32,
        ) -> i32;
        fn GetFileType(h_file: *mut c_void) -> u32;
        fn GetOverlappedResult(
            h_file: *mut c_void,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut u32,
            b_wait: i32,
        ) -> i32;
        fn CancelIoEx(h_file: *mut c_void, lp_overlapped: *mut Overlapped) -> i32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn GetNamedPipeClientProcessId(pipe: *mut c_void, client_process_id: *mut u32) -> i32;
        fn GetNamedPipeServerProcessId(pipe: *mut c_void, server_process_id: *mut u32) -> i32;
    }

    struct PipeInner {
        handle: OwnedHandle,
        is_server: bool,
        config: WindowsPipeSecurityConfig,
        read_timeout_ms: AtomicU64,
        write_timeout_ms: AtomicU64,
        shutdown: AtomicBool,
    }

    // SAFETY: Win32 overlapped pipe handles can be shared across reader/writer threads using
    // per-call OVERLAPPED structs and CancelIoEx for safe cancellation.
    unsafe impl Send for PipeInner {}
    unsafe impl Sync for PipeInner {}

    impl Drop for PipeInner {
        fn drop(&mut self) {
            unsafe {
                CancelIoEx(self.handle.0, ptr::null_mut());
                if self.is_server {
                    DisconnectNamedPipe(self.handle.0);
                }
            }
        }
    }

    /// Connected owner-protected Windows Named Pipe stream (`Read` + `Write` + `try_clone`).
    #[derive(Clone)]
    pub struct WindowsIpcStream {
        inner: Arc<PipeInner>,
    }

    impl WindowsIpcStream {
        /// Connect to a local per-user daemon Named Pipe derived from `socket_marker_path`.
        pub fn connect(socket_marker_path: &Path) -> io::Result<Self> {
            let sid = current_user_sid()
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.message))?;
            let config = WindowsPipeSecurityConfig::for_endpoint(socket_marker_path, &sid)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.message))?;
            let wide_name = to_wide_null(&config.pipe_name);
            let deadline = Instant::now() + Duration::from_secs(2);

            loop {
                let raw = unsafe {
                    CreateFileW(
                        wide_name.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                        ptr::null_mut(),
                    )
                };
                if let Some(handle) = OwnedHandle::from_raw(raw) {
                    return Ok(Self {
                        inner: Arc::new(PipeInner {
                            handle,
                            is_server: false,
                            config,
                            read_timeout_ms: AtomicU64::new(0),
                            write_timeout_ms: AtomicU64::new(0),
                            shutdown: AtomicBool::new(false),
                        }),
                    });
                }
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_PIPE_BUSY) {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out waiting for busy Windows Named Pipe",
                        ));
                    }
                    unsafe {
                        WaitNamedPipeW(wide_name.as_ptr(), 100);
                    }
                    continue;
                }
                if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("Windows Named Pipe {} not listening", config.pipe_name),
                    ));
                }
                return Err(err);
            }
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            Ok(Self {
                inner: Arc::clone(&self.inner),
            })
        }

        pub fn set_nonblocking(&self, _nonblocking: bool) -> io::Result<()> {
            Ok(())
        }

        pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
            let ms = dur
                .map(|d| d.as_millis().clamp(1, u32::MAX as u128) as u64)
                .unwrap_or(0);
            self.inner.read_timeout_ms.store(ms, Ordering::SeqCst);
            Ok(())
        }

        pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
            let ms = dur
                .map(|d| d.as_millis().clamp(1, u32::MAX as u128) as u64)
                .unwrap_or(0);
            self.inner.write_timeout_ms.store(ms, Ordering::SeqCst);
            Ok(())
        }

        pub fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
            self.inner.shutdown.store(true, Ordering::SeqCst);
            unsafe {
                CancelIoEx(self.inner.handle.0, ptr::null_mut());
            }
            Ok(())
        }

        /// Raw handle value encoded as `usize` for disconnect-probe wiring.
        pub fn raw_handle_token(&self) -> usize {
            self.inner.handle.0 as usize
        }

        /// Verify kernel peer PID and Windows user SID against the current user SID.
        pub fn verify_peer(&self) -> Result<VerifiedWindowsPipePeer, PatmatError> {
            let mut pid: u32 = 0;
            let ok = if self.inner.is_server {
                unsafe { GetNamedPipeClientProcessId(self.inner.handle.0, &raw mut pid) }
            } else {
                unsafe { GetNamedPipeServerProcessId(self.inner.handle.0, &raw mut pid) }
            };
            let peer_pid = if ok != 0 && pid > 0 { Some(pid) } else { None };
            let peer_user_sid = peer_pid.and_then(query_process_user_sid);
            evaluate_windows_pipe_peer(
                &self.inner.config,
                &WindowsPipePeerObservation {
                    peer_pid,
                    peer_user_sid,
                    is_local_connection: true,
                },
            )
        }

        /// Non-blocking check returning `true` when the remote pipe end has disconnected.
        pub fn is_disconnected(&self) -> bool {
            if self.inner.shutdown.load(Ordering::SeqCst) {
                return true;
            }
            let mut avail: u32 = 0;
            let ok = unsafe {
                PeekNamedPipe(
                    self.inner.handle.0,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &raw mut avail,
                    ptr::null_mut(),
                )
            };
            if ok != 0 {
                return false;
            }
            matches!(
                io::Error::last_os_error().raw_os_error(),
                Some(WIN32_ERROR_BROKEN_PIPE)
                    | Some(WIN32_ERROR_PIPE_NOT_CONNECTED)
                    | Some(WIN32_ERROR_NO_DATA)
            )
        }

        /// Poll for readable bytes or disconnect up to `timeout` (for desktop control wait loop).
        pub fn poll_readable(&self, timeout: Duration) -> WindowsPipePoll {
            let deadline = Instant::now() + timeout;
            loop {
                if self.inner.shutdown.load(Ordering::SeqCst) {
                    return WindowsPipePoll::Disconnected;
                }
                let mut avail: u32 = 0;
                let ok = unsafe {
                    PeekNamedPipe(
                        self.inner.handle.0,
                        ptr::null_mut(),
                        0,
                        ptr::null_mut(),
                        &raw mut avail,
                        ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    let code = io::Error::last_os_error().raw_os_error();
                    if matches!(
                        code,
                        Some(WIN32_ERROR_BROKEN_PIPE)
                            | Some(WIN32_ERROR_PIPE_NOT_CONNECTED)
                            | Some(WIN32_ERROR_NO_DATA)
                    ) {
                        return WindowsPipePoll::Disconnected;
                    }
                    return WindowsPipePoll::Timeout;
                }
                if avail > 0 {
                    return WindowsPipePoll::Readable;
                }
                if Instant::now() >= deadline {
                    return WindowsPipePoll::Timeout;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// Non-blocking disconnect check from a raw pipe handle token (`PeerDisconnectProbe::SocketFd`).
    /// Strictly for Named Pipe handles with read access — NEVER pass a Winsock `SOCKET` here.
    pub fn is_raw_pipe_handle_disconnected(handle_token: usize) -> bool {
        if handle_token == 0 {
            return false;
        }
        let h = handle_token as *mut c_void;
        if h == INVALID_HANDLE_VALUE {
            return true;
        }
        let mut avail: u32 = 0;
        let ok = unsafe {
            PeekNamedPipe(
                h,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &raw mut avail,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            return false;
        }
        matches!(
            io::Error::last_os_error().raw_os_error(),
            Some(WIN32_ERROR_BROKEN_PIPE)
                | Some(WIN32_ERROR_PIPE_NOT_CONNECTED)
                | Some(WIN32_ERROR_NO_DATA)
        )
    }

    /// Non-blocking Winsock TCP peer state probe (`WSAPoll(POLLRDNORM, 0)` + conditional
    /// `recv(..., MSG_PEEK)`). Never mutates socket blocking mode and never casts a `SOCKET`
    /// to a Named Pipe `HANDLE` for `PeekNamedPipe`.
    pub fn probe_windows_tcp_peer_state(stream: &TcpStream) -> TcpPeerState {
        let sock = stream.as_raw_socket() as usize;
        // Note: Winsock `WSAPoll` forbids `POLLERR`/`POLLHUP`/`POLLNVAL` in input `events`
        // (`WSAEINVAL`) and reports them automatically in `revents`.
        let mut pfd = WsaPollFd {
            fd: sock,
            events: WSAPOLL_POLLRDNORM,
            revents: 0,
        };
        let poll_rc = unsafe { WSAPoll(&raw mut pfd, 1, 0) };
        let poll_err = if poll_rc == SOCKET_ERROR {
            Some(unsafe { WSAGetLastError() })
        } else {
            None
        };
        let needs_peek = poll_rc > 0
            && (pfd.revents & (WSAPOLL_POLLERR | WSAPOLL_POLLNVAL)) == 0
            && (pfd.revents & (WSAPOLL_POLLRDNORM | WSAPOLL_POLLHUP)) != 0;
        let (peek_rc, peek_err) = if needs_peek {
            let mut byte = [0u8; 1];
            let rc = unsafe { recv(sock, byte.as_mut_ptr(), 1, MSG_PEEK) };
            let err = if rc == SOCKET_ERROR {
                Some(unsafe { WSAGetLastError() })
            } else {
                None
            };
            (Some(rc), err)
        } else {
            (None, None)
        };
        classify_windows_tcp_poll_and_peek(poll_rc, pfd.revents, poll_err, peek_rc, peek_err)
    }

    /// Convenience boolean wrapper over [`probe_windows_tcp_peer_state`] for `PeerDisconnectProbe`.
    pub fn is_windows_tcp_disconnected(stream: &TcpStream) -> bool {
        probe_windows_tcp_peer_state(stream).is_disconnected()
    }

    /// Isolated best-effort Windows pipe write-end closure check (e.g. redirected `stdout`).
    ///
    /// Does NOT call `PeekNamedPipe` (which requires `GENERIC_READ` and fails with
    /// `ERROR_ACCESS_DENIED` on write-only stdout pipe handles) and does NOT perform a 0-byte
    /// `WriteFile` (which could inject spurious EOF into a live reader). Instead, inspects
    /// `FilePipeLocalInformation` via `NtQueryInformationFile` when `GetFileType == FILE_TYPE_PIPE`.
    /// If the handle is not a pipe or lacks `FILE_READ_ATTRIBUTES`, returns `false` conservatively
    /// so live stdin-EOF/open-stdout pipes are preserved and real sink write failures drive cancel.
    pub fn is_windows_write_pipe_handle_closed(handle_token: usize) -> bool {
        if handle_token == 0 {
            return false;
        }
        let h = handle_token as *mut c_void;
        if h == INVALID_HANDLE_VALUE {
            return false;
        }
        if unsafe { GetFileType(h) } != FILE_TYPE_PIPE {
            return false;
        }
        let mut iosb = IoStatusBlock {
            status_or_pointer: 0,
            information: 0,
        };
        let mut info = FilePipeLocalInformation {
            named_pipe_type: 0,
            named_pipe_configuration: 0,
            maximum_instances: 0,
            current_instances: 0,
            inbound_quota: 0,
            read_data_available: 0,
            outbound_quota: 0,
            write_quota_available: 0,
            named_pipe_state: 0,
            named_pipe_end: 0,
        };
        let status = unsafe {
            NtQueryInformationFile(
                h,
                &raw mut iosb,
                (&raw mut info).cast::<c_void>(),
                std::mem::size_of::<FilePipeLocalInformation>() as u32,
                FILE_PIPE_LOCAL_INFORMATION_CLASS,
            )
        };
        classify_windows_write_pipe_query(status, info.named_pipe_state)
    }

    fn wait_overlapped(
        pipe_handle: *mut c_void,
        ov: &mut Overlapped,
        timeout_ms: u64,
    ) -> io::Result<u32> {
        let wait_ms = if timeout_ms == 0 {
            INFINITE
        } else {
            timeout_ms.min(u32::MAX as u64 - 1) as u32
        };
        let wr = unsafe { WaitForSingleObject(ov.h_event, wait_ms) };
        if wr != WAIT_OBJECT_0 {
            let wait_err = if wr == WAIT_TIMEOUT {
                None
            } else {
                Some(io::Error::last_os_error())
            };
            // Always cancel and wait synchronously (`bWait = 1`) before returning so the kernel
            // can never write into the caller's popped stack `ov` or buffer after return.
            unsafe {
                CancelIoEx(pipe_handle, ov as *mut Overlapped);
            }
            let mut transferred: u32 = 0;
            let _ = unsafe {
                GetOverlappedResult(pipe_handle, ov as *mut Overlapped, &raw mut transferred, 1)
            };
            if wr == WAIT_TIMEOUT {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Windows Named Pipe I/O timed out",
                ));
            }
            return Err(wait_err.unwrap_or_else(|| {
                io::Error::other(format!("WaitForSingleObject failed (status 0x{wr:08x})"))
            }));
        }
        let mut transferred: u32 = 0;
        if unsafe {
            GetOverlappedResult(pipe_handle, ov as *mut Overlapped, &raw mut transferred, 1)
        } == 0
        {
            // Return the real Win32 I/O error so Read maps explicit pipe close to EOF (`Ok(0)`)
            // while Write returns `ErrorKind::BrokenPipe` instead of swallowing it as `Ok(0)`.
            return Err(io::Error::last_os_error());
        }
        Ok(transferred)
    }

    impl Read for WindowsIpcStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.inner.shutdown.load(Ordering::SeqCst) {
                return Ok(0);
            }
            let ev = OwnedHandle::from_raw(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })
                .ok_or_else(io::Error::last_os_error)?;
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: ev.0,
            };
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let mut read_now: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.inner.handle.0,
                    buf.as_mut_ptr().cast::<c_void>(),
                    to_read,
                    &raw mut read_now,
                    &raw mut ov,
                )
            };
            if ok != 0 {
                return Ok(read_now as usize);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(ERROR_IO_PENDING) => match wait_overlapped(
                    self.inner.handle.0,
                    &mut ov,
                    self.inner.read_timeout_ms.load(Ordering::SeqCst),
                ) {
                    Ok(n) => Ok(n as usize),
                    Err(wait_err) => map_windows_pipe_read_error(wait_err),
                },
                Some(ERROR_MORE_DATA) => Ok(read_now as usize),
                _ => map_windows_pipe_read_error(err),
            }
        }
    }

    impl Write for WindowsIpcStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.inner.shutdown.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe shut down"));
            }
            let ev = OwnedHandle::from_raw(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })
                .ok_or_else(io::Error::last_os_error)?;
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: ev.0,
            };
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let mut written_now: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.inner.handle.0,
                    buf.as_ptr().cast::<c_void>(),
                    to_write,
                    &raw mut written_now,
                    &raw mut ov,
                )
            };
            if ok != 0 {
                return Ok(written_now as usize);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(ERROR_IO_PENDING) => match wait_overlapped(
                    self.inner.handle.0,
                    &mut ov,
                    self.inner.write_timeout_ms.load(Ordering::SeqCst),
                ) {
                    Ok(n) => Ok(n as usize),
                    Err(wait_err) => map_windows_pipe_write_error(wait_err),
                },
                _ => map_windows_pipe_write_error(err),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct PendingPipeInstance {
        handle: OwnedHandle,
        connect_event: OwnedHandle,
        overlapped: Box<Overlapped>,
        already_connected: bool,
    }

    // SAFETY: PendingPipeInstance owns its Win32 pipe handle, event handle, and heap-allocated
    // OVERLAPPED struct exclusively; synchronized behind WindowsIpcListener's Mutex.
    unsafe impl Send for PendingPipeInstance {}

    impl PendingPipeInstance {
        /// Cancel any in-flight overlapped `ConnectNamedPipe` and wait synchronously (`bWait = 1`)
        /// until the kernel finishes referencing `self.overlapped` and `self.connect_event`.
        fn cancel_and_wait(&mut self) {
            if self.already_connected {
                return;
            }
            let ov_ptr = self.overlapped.as_mut() as *mut Overlapped;
            unsafe {
                CancelIoEx(self.handle.0, ov_ptr);
            }
            let mut transferred: u32 = 0;
            let _ = unsafe { GetOverlappedResult(self.handle.0, ov_ptr, &raw mut transferred, 1) };
            self.already_connected = true;
        }

        /// Re-arm `ConnectNamedPipe` on the EXISTING pipe handle from the current thread after
        /// the kernel aborted a prior thread's pending overlapped connect (`ERROR_OPERATION_ABORTED`).
        ///
        /// Keeping the same handle is essential: if a client already connected to this handle
        /// before we noticed the prior thread exit, Win32 immediately reports
        /// `ERROR_PIPE_CONNECTED (535)` so we accept that client instead of dropping it and
        /// deadlocking waiting for a second client.
        fn rearm_connect_on_current_thread(&mut self) -> io::Result<()> {
            unsafe {
                if ResetEvent(self.connect_event.0) == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            *self.overlapped = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: self.connect_event.0,
            };
            let connected_now = unsafe {
                ConnectNamedPipe(self.handle.0, self.overlapped.as_mut() as *mut Overlapped)
            };
            if connected_now != 0 {
                self.already_connected = true;
                return Ok(());
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(ERROR_PIPE_CONNECTED) => {
                    self.already_connected = true;
                    Ok(())
                }
                Some(ERROR_IO_PENDING) => {
                    self.already_connected = false;
                    Ok(())
                }
                _ => Err(err),
            }
        }
    }

    fn write_private_socket_marker(socket_marker_path: &Path, pipe_name: &str) -> io::Result<()> {
        match fs::symlink_metadata(socket_marker_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || is_reparse_point(socket_marker_path).unwrap_or(true)
                    || !meta.file_type().is_file()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlink, reparse point, or non-regular socket marker {}",
                            socket_marker_path.display()
                        ),
                    ));
                }
                fs::remove_file(socket_marker_path)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut file =
            open_private_file_windows(socket_marker_path, false, true, true, true, false)?;
        if let Err(err) = file
            .write_all(format!("{pipe_name}\n").as_bytes())
            .and_then(|_| file.flush())
        {
            drop(file);
            let _ = fs::remove_file(socket_marker_path);
            return Err(err);
        }
        drop(file);
        if let Err(err) = apply_owner_only_dacl(socket_marker_path) {
            let _ = fs::remove_file(socket_marker_path);
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, err.message));
        }
        Ok(())
    }

    /// Owner-protected Windows Named Pipe server listener with non-blocking `accept()`.
    pub struct WindowsIpcListener {
        config: WindowsPipeSecurityConfig,
        marker_path: PathBuf,
        nonblocking: AtomicBool,
        pending: Mutex<Option<PendingPipeInstance>>,
    }

    fn create_pending_pipe_instance(
        config: &WindowsPipeSecurityConfig,
        first_instance: bool,
    ) -> io::Result<PendingPipeInstance> {
        let sd = allocate_owner_only_sd()
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.message))?;
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd.0,
            b_inherit_handle: 0,
        };
        let wide_name = to_wide_null(&config.pipe_name);
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | WIN32_PIPE_REJECT_REMOTE_CLIENTS;

        let raw_pipe = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                open_mode,
                pipe_mode,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUF_SIZE,
                PIPE_BUF_SIZE,
                0,
                &raw const sa,
            )
        };
        let handle = OwnedHandle::from_raw(raw_pipe).ok_or_else(io::Error::last_os_error)?;
        let connect_event =
            OwnedHandle::from_raw(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })
                .ok_or_else(io::Error::last_os_error)?;
        let mut overlapped = Box::new(Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: connect_event.0,
        });

        let connected_now =
            unsafe { ConnectNamedPipe(handle.0, overlapped.as_mut() as *mut Overlapped) };
        let already_connected = if connected_now != 0 {
            true
        } else {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(ERROR_PIPE_CONNECTED) => true,
                Some(ERROR_IO_PENDING) => false,
                _ => return Err(err),
            }
        };

        Ok(PendingPipeInstance {
            handle,
            connect_event,
            overlapped,
            already_connected,
        })
    }

    impl WindowsIpcListener {
        /// Bind the exclusive first Named Pipe instance and publish an owner-only endpoint marker.
        pub fn bind(socket_marker_path: &Path) -> io::Result<Self> {
            let sid = current_user_sid()
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.message))?;
            let config = WindowsPipeSecurityConfig::for_endpoint(socket_marker_path, &sid)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.message))?;
            let mut pending = create_pending_pipe_instance(&config, true)?;
            if let Err(err) = write_private_socket_marker(socket_marker_path, &config.pipe_name) {
                pending.cancel_and_wait();
                return Err(err);
            }
            Ok(Self {
                config,
                marker_path: socket_marker_path.to_path_buf(),
                nonblocking: AtomicBool::new(false),
                pending: Mutex::new(Some(pending)),
            })
        }

        pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
            self.nonblocking.store(nonblocking, Ordering::SeqCst);
            Ok(())
        }

        pub fn accept(&self) -> io::Result<(WindowsIpcStream, ())> {
            let mut guard = self
                .pending
                .lock()
                .map_err(|_| io::Error::other("Windows IPC listener mutex poisoned"))?;

            // Retry transiently aborted pending ConnectNamedPipe operations (e.g., Windows
            // automatically cancels pending overlapped I/O with `ERROR_OPERATION_ABORTED (995)`
            // when the thread that previously armed `next_pending` exits, or if a connecting
            // peer disconnects before `accept()` completes).
            for attempt in 0..3 {
                if guard.is_none() {
                    *guard = Some(create_pending_pipe_instance(&self.config, false)?);
                }
                let already_connected = guard
                    .as_ref()
                    .expect("pending armed above")
                    .already_connected;

                if !already_connected {
                    let wait_ms = if self.nonblocking.load(Ordering::SeqCst) {
                        0
                    } else {
                        INFINITE
                    };
                    let wr = {
                        let pending = guard.as_ref().expect("pending armed above");
                        unsafe { WaitForSingleObject(pending.connect_event.0, wait_ms) }
                    };
                    if wr == WAIT_TIMEOUT {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    if wr != WAIT_OBJECT_0 {
                        let err = io::Error::last_os_error();
                        // Arm the replacement pipe instance BEFORE dropping the broken one so
                        // the Named Pipe server never transiently drops to zero instances.
                        let next = create_pending_pipe_instance(&self.config, false).ok();
                        if let Some(mut broken) = guard.take() {
                            broken.cancel_and_wait();
                        }
                        *guard = next;
                        return Err(err);
                    }
                    let ov_ok = {
                        let pending = guard.as_mut().expect("pending armed above");
                        let mut ignored: u32 = 0;
                        unsafe {
                            GetOverlappedResult(
                                pending.handle.0,
                                pending.overlapped.as_mut() as *mut Overlapped,
                                &raw mut ignored,
                                0,
                            )
                        }
                    };
                    if ov_ok == 0 {
                        let err = io::Error::last_os_error();
                        let raw_code = err.raw_os_error();
                        // When a previous thread that armed `ConnectNamedPipe` exits, Windows
                        // cancels its pending I/O with `ERROR_OPERATION_ABORTED (995)` while
                        // keeping the pipe handle itself valid (a client may even have already
                        // connected to it!). Re-arm on the SAME handle first so we never drop an
                        // already-connected client.
                        if raw_code == Some(WIN32_ERROR_OPERATION_ABORTED) && attempt < 2 {
                            let rearm_ok = guard
                                .as_mut()
                                .expect("pending armed above")
                                .rearm_connect_on_current_thread()
                                .is_ok();
                            if rearm_ok {
                                continue;
                            }
                        }
                        // Otherwise replace the broken instance (arming the new one first so the
                        // pipe name never transiently drops to zero instances).
                        let next_res = create_pending_pipe_instance(&self.config, false);
                        if let Some(mut broken) = guard.take() {
                            broken.cancel_and_wait();
                        }
                        if let Ok(next_pending) = next_res {
                            *guard = Some(next_pending);
                            let retryable = matches!(
                                raw_code,
                                Some(WIN32_ERROR_NO_DATA) | Some(WIN32_ERROR_PIPE_NOT_CONNECTED)
                            );
                            if retryable && attempt < 2 {
                                continue;
                            }
                        }
                        return Err(err);
                    }
                }

                let PendingPipeInstance {
                    handle,
                    connect_event,
                    overlapped,
                    ..
                } = guard.take().expect("pending checked above");
                drop(overlapped);
                drop(connect_event);
                // Arm the next listener instance immediately so concurrent clients never hit ENOENT.
                let next_pending = create_pending_pipe_instance(&self.config, false)?;
                *guard = Some(next_pending);

                let stream = WindowsIpcStream {
                    inner: Arc::new(PipeInner {
                        handle,
                        is_server: true,
                        config: self.config.clone(),
                        read_timeout_ms: AtomicU64::new(0),
                        write_timeout_ms: AtomicU64::new(0),
                        shutdown: AtomicBool::new(false),
                    }),
                };
                return Ok((stream, ()));
            }

            Err(io::Error::other(
                "Windows Named Pipe accept exhausted transient re-arm retries",
            ))
        }
    }

    impl Drop for WindowsIpcListener {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.pending.lock() {
                if let Some(mut pending) = guard.take() {
                    // Cancel and synchronously wait for overlapped completion BEFORE dropping
                    // `Box<Overlapped>` and closing `connect_event`.
                    pending.cancel_and_wait();
                }
            }
            let _ = fs::remove_file(&self.marker_path);
        }
    }
}

#[cfg(windows)]
pub use native::{
    WindowsIpcListener, WindowsIpcStream, is_raw_pipe_handle_disconnected,
    is_windows_tcp_disconnected, is_windows_write_pipe_handle_closed, probe_windows_tcp_peer_state,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_pipe_overlapped_error_mapping_distinguishes_read_eof_from_write_broken_pipe() {
        let broken_read =
            map_windows_pipe_read_error(std::io::Error::from_raw_os_error(WIN32_ERROR_BROKEN_PIPE));
        assert_eq!(broken_read.unwrap(), 0, "read broken pipe must map to EOF");

        let not_conn_read = map_windows_pipe_read_error(std::io::Error::from_raw_os_error(
            WIN32_ERROR_PIPE_NOT_CONNECTED,
        ));
        assert_eq!(not_conn_read.unwrap(), 0);

        let aborted_read = map_windows_pipe_read_error(std::io::Error::from_raw_os_error(
            WIN32_ERROR_OPERATION_ABORTED,
        ))
        .unwrap_err();
        assert_eq!(aborted_read.kind(), std::io::ErrorKind::Interrupted);

        for code in [
            WIN32_ERROR_BROKEN_PIPE,
            WIN32_ERROR_PIPE_NOT_CONNECTED,
            WIN32_ERROR_NO_DATA,
        ] {
            let write_err =
                map_windows_pipe_write_error(std::io::Error::from_raw_os_error(code)).unwrap_err();
            assert_eq!(
                write_err.kind(),
                std::io::ErrorKind::BrokenPipe,
                "write Win32 error {code} must map to BrokenPipe, never Ok(0)"
            );
        }

        let aborted_write = map_windows_pipe_write_error(std::io::Error::from_raw_os_error(
            WIN32_ERROR_OPERATION_ABORTED,
        ))
        .unwrap_err();
        assert_eq!(aborted_write.kind(), std::io::ErrorKind::Interrupted);

        let timeout_err = map_windows_pipe_write_error(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out",
        ))
        .unwrap_err();
        assert_eq!(timeout_err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn windows_tcp_poll_and_peek_classifier_distinguishes_all_peer_states() {
        // 1. Would-block / no unread data yet -> NoData (not disconnected).
        let no_data = classify_windows_tcp_poll_and_peek(0, 0, None, None, None);
        assert_eq!(no_data, TcpPeerState::NoData);
        assert!(!no_data.is_disconnected());

        let would_block = classify_windows_tcp_poll_and_peek(
            1,
            WSAPOLL_POLLRDNORM,
            None,
            Some(-1),
            Some(WSAEWOULDBLOCK),
        );
        assert_eq!(would_block, TcpPeerState::NoData);
        assert!(!would_block.is_disconnected());

        // 2. Readable bytes buffered -> ReadableBytes (not disconnected).
        let readable =
            classify_windows_tcp_poll_and_peek(1, WSAPOLL_POLLRDNORM, None, Some(1), None);
        assert_eq!(readable, TcpPeerState::ReadableBytes);
        assert!(!readable.is_disconnected());

        let readable_msgsize = classify_windows_tcp_poll_and_peek(
            1,
            WSAPOLL_POLLRDNORM,
            None,
            Some(-1),
            Some(WSAEMSGSIZE),
        );
        assert_eq!(readable_msgsize, TcpPeerState::ReadableBytes);
        assert!(!readable_msgsize.is_disconnected());

        // 3. Clean peer FIN / EOF -> CleanEof (disconnected).
        let eof_rdnorm =
            classify_windows_tcp_poll_and_peek(1, WSAPOLL_POLLRDNORM, None, Some(0), None);
        assert_eq!(eof_rdnorm, TcpPeerState::CleanEof);
        assert!(eof_rdnorm.is_disconnected());

        let eof_hup = classify_windows_tcp_poll_and_peek(1, WSAPOLL_POLLHUP, None, Some(0), None);
        assert_eq!(eof_hup, TcpPeerState::CleanEof);
        assert!(eof_hup.is_disconnected());

        // 4. Abrupt peer RST / error -> ConnectionReset (disconnected).
        let rst_poll = classify_windows_tcp_poll_and_peek(1, WSAPOLL_POLLERR, None, None, None);
        assert_eq!(rst_poll, TcpPeerState::ConnectionReset);
        assert!(rst_poll.is_disconnected());

        let rst_nval = classify_windows_tcp_poll_and_peek(1, WSAPOLL_POLLNVAL, None, None, None);
        assert_eq!(rst_nval, TcpPeerState::ConnectionReset);
        assert!(rst_nval.is_disconnected());

        let rst_peek = classify_windows_tcp_poll_and_peek(
            1,
            WSAPOLL_POLLRDNORM,
            None,
            Some(-1),
            Some(WSAECONNRESET),
        );
        assert_eq!(rst_peek, TcpPeerState::ConnectionReset);
        assert!(rst_peek.is_disconnected());

        let aborted_peek = classify_windows_tcp_poll_and_peek(
            1,
            WSAPOLL_POLLHUP,
            None,
            Some(-1),
            Some(WSAECONNABORTED),
        );
        assert_eq!(aborted_peek, TcpPeerState::ConnectionReset);
        assert!(aborted_peek.is_disconnected());

        let bad_sock_poll =
            classify_windows_tcp_poll_and_peek(-1, 0, Some(WSAENOTSOCK), None, None);
        assert_eq!(bad_sock_poll, TcpPeerState::ConnectionReset);
        assert!(bad_sock_poll.is_disconnected());
    }

    #[test]
    fn windows_write_pipe_query_classifier_handles_open_closed_and_fallback_states() {
        assert!(!classify_windows_write_pipe_query(
            NT_STATUS_SUCCESS,
            FILE_PIPE_CONNECTED_STATE
        ));
        assert!(!classify_windows_write_pipe_query(
            NT_STATUS_SUCCESS,
            FILE_PIPE_LISTENING_STATE
        ));
        assert!(classify_windows_write_pipe_query(
            NT_STATUS_SUCCESS,
            FILE_PIPE_CLOSING_STATE
        ));
        assert!(classify_windows_write_pipe_query(
            NT_STATUS_SUCCESS,
            FILE_PIPE_DISCONNECTED_STATE
        ));
        assert!(classify_windows_write_pipe_query(NT_STATUS_PIPE_BROKEN, 0));
        assert!(classify_windows_write_pipe_query(NT_STATUS_PIPE_CLOSING, 0));
        assert!(classify_windows_write_pipe_query(
            NT_STATUS_PIPE_DISCONNECTED,
            0
        ));
        // Access denied / unknown NTSTATUS must fail safe (`false`) so open-stdout pipes aren't killed.
        let status_access_denied = 0xC000_0022u32 as i32;
        assert!(!classify_windows_write_pipe_query(status_access_denied, 0));
    }

    #[test]
    fn pipe_security_config_rejects_remote_pipes_and_foreign_sids() {
        let user_sid = "S-1-5-21-3623811015-3361044348-30300820-1001";
        let cfg = WindowsPipeSecurityConfig::for_endpoint(
            Path::new(r"C:\Users\Alice\AppData\Local\patmat\run\patmatd.sock"),
            user_sid,
        )
        .unwrap();
        assert!(cfg.reject_remote_clients);
        assert!(cfg.first_instance_exclusive);
        assert!(cfg.pipe_name.starts_with(r"\\.\pipe\patmat-"));

        // Remote UNC pipe rejected
        assert!(validate_windows_pipe_name(r"\\remotehost\pipe\patmat-deadbeef").is_err());
        assert!(validate_windows_pipe_name(r"\\.\pipe\other-service").is_err());

        // Matching local peer accepted
        let verified = evaluate_windows_pipe_peer(
            &cfg,
            &WindowsPipePeerObservation {
                peer_pid: Some(4242),
                peer_user_sid: Some(user_sid.into()),
                is_local_connection: true,
            },
        )
        .unwrap();
        assert_eq!(verified.pid, 4242);
        assert_eq!(verified.user_sid, user_sid);

        // Foreign SID denied
        let foreign_err = evaluate_windows_pipe_peer(
            &cfg,
            &WindowsPipePeerObservation {
                peer_pid: Some(4242),
                peer_user_sid: Some("S-1-5-21-3623811015-3361044348-30300820-1002".into()),
                is_local_connection: true,
            },
        )
        .unwrap_err();
        assert_eq!(foreign_err.code, ErrorCode::AuthDenied);

        // Remote client denied
        let remote_err = evaluate_windows_pipe_peer(
            &cfg,
            &WindowsPipePeerObservation {
                peer_pid: Some(4242),
                peer_user_sid: Some(user_sid.into()),
                is_local_connection: false,
            },
        )
        .unwrap_err();
        assert_eq!(remote_err.code, ErrorCode::AuthDenied);

        // Missing kernel PID denied
        let no_pid_err = evaluate_windows_pipe_peer(
            &cfg,
            &WindowsPipePeerObservation {
                peer_pid: None,
                peer_user_sid: Some(user_sid.into()),
                is_local_connection: true,
            },
        )
        .unwrap_err();
        assert_eq!(no_pid_err.code, ErrorCode::AuthDenied);
    }
}
