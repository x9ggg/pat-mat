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

// =============================================================================
// Native Win32 Overlapped Named Pipe implementation (`#[cfg(windows)]`)
// =============================================================================

#[cfg(windows)]
mod native {
    use super::*;
    use std::ffi::c_void;
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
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
    const ERROR_BROKEN_PIPE: i32 = 109;
    const ERROR_PIPE_BUSY: i32 = 231;
    const ERROR_NO_DATA: i32 = 232;
    const ERROR_PIPE_NOT_CONNECTED: i32 = 233;
    const ERROR_MORE_DATA: i32 = 234;
    const ERROR_PIPE_CONNECTED: i32 = 535;
    const ERROR_OPERATION_ABORTED: i32 = 995;
    const ERROR_IO_PENDING: i32 = 997;

    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const PIPE_BUF_SIZE: u32 = 64 * 1024;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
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
                Some(ERROR_BROKEN_PIPE) | Some(ERROR_PIPE_NOT_CONNECTED) | Some(ERROR_NO_DATA)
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
                        Some(ERROR_BROKEN_PIPE)
                            | Some(ERROR_PIPE_NOT_CONNECTED)
                            | Some(ERROR_NO_DATA)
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

    /// Non-blocking disconnect check from a raw pipe handle token (`PeerDisconnectProbe`).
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
            Some(ERROR_BROKEN_PIPE) | Some(ERROR_PIPE_NOT_CONNECTED) | Some(ERROR_NO_DATA)
        )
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
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_BROKEN_PIPE) {
                return Ok(0);
            }
            if err.raw_os_error() == Some(ERROR_OPERATION_ABORTED) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Windows Named Pipe I/O cancelled",
                ));
            }
            return Err(err);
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
                Some(ERROR_IO_PENDING) => {
                    let n = wait_overlapped(
                        self.inner.handle.0,
                        &mut ov,
                        self.inner.read_timeout_ms.load(Ordering::SeqCst),
                    )?;
                    Ok(n as usize)
                }
                Some(ERROR_MORE_DATA) => Ok(read_now as usize),
                Some(ERROR_BROKEN_PIPE) | Some(ERROR_PIPE_NOT_CONNECTED) => Ok(0),
                Some(ERROR_OPERATION_ABORTED) => Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "pipe read cancelled",
                )),
                _ => Err(err),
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
                Some(ERROR_IO_PENDING) => {
                    let n = wait_overlapped(
                        self.inner.handle.0,
                        &mut ov,
                        self.inner.write_timeout_ms.load(Ordering::SeqCst),
                    )?;
                    Ok(n as usize)
                }
                Some(ERROR_BROKEN_PIPE) | Some(ERROR_PIPE_NOT_CONNECTED) | Some(ERROR_NO_DATA) => {
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "pipe peer closed",
                    ))
                }
                _ => Err(err),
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
                    if let Some(mut broken) = guard.take() {
                        broken.cancel_and_wait();
                    }
                    if let Ok(next_pending) = create_pending_pipe_instance(&self.config, false) {
                        *guard = Some(next_pending);
                    }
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
                    // Clear the broken pipe instance so subsequent accept() calls recover cleanly
                    // instead of looping forever on the same signaled event.
                    if let Some(mut broken) = guard.take() {
                        broken.cancel_and_wait();
                    }
                    if let Ok(next_pending) = create_pending_pipe_instance(&self.config, false) {
                        *guard = Some(next_pending);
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
            Ok((stream, ()))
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
pub use native::{WindowsIpcListener, WindowsIpcStream, is_raw_pipe_handle_disconnected};

#[cfg(test)]
mod tests {
    use super::*;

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
