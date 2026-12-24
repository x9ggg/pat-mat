//! Optional loopback-only local HTTP JSON-RPC network entry
//! (Phase 3 Issue #48; ADR 0005, item 81, Q8).
//!
//! Security invariants:
//! - Disabled by default (`[network].enabled = false`). Opens ZERO TCP sockets unless enabled.
//! - Strictly binds ONLY to loopback addresses (`127.0.0.1` or `::1`); rejects `0.0.0.0`, `::`,
//!   LAN/public IPs, and hostnames fail-closed BEFORE calling `TcpListener::bind`.
//! - Generates a fresh 256-bit CSPRNG bearer token per daemon incarnation (stored strictly in
//!   private `0600` runtime file `loopback.token`, deleted on shutdown, never logged or in config).
//! - Enforces strict HTTP header size & count bounds, `POST /rpc`, loopback `Host` (DNS-rebinding
//!   defense), loopback `Origin` (CSRF defense; rejects missing/`null`/cross-origin/cross-port),
//!   constant-time `Authorization: Bearer <token>` (rejects query-string tokens), `Content-Type`,
//!   and explicit `Content-Length <= max_body_bytes` BEFORE allocating or reading body bytes.
//! - Routes every accepted request through the exact same unified `handlers::dispatch_on_transport`
//!   authorization judgment as local IPC & MCP, with `TransportChannel::LoopbackHttp` and
//!   `peer.pid = None` (unconditionally denying all global management capabilities, management
//!   sessions, `daemon_stop`, and `selftest`).

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::ids::hex;
use patmat_core::transport::{
    MAX_NETWORK_HEADER_BYTES, MAX_NETWORK_HEADERS, NetworkConfig, TransportChannel,
    validate_bearer_token, validate_loopback_host_header, validate_loopback_listen_addr,
    validate_loopback_origin_header,
};
use patmat_proto::{ClientKind, RpcError, RpcResponse, parse_request};
use serde_json::Value;

use crate::daemon::handlers;
use crate::daemon::relay::write_private_file_atomic;
use crate::daemon::state::{DaemonState, MAX_IPC_CONNECTIONS};
use crate::paths::RuntimePaths;
use crate::sys::{
    PeerCreds, PeerDisconnectProbe, RedactedLogEntry, append_redacted_log, random_32,
};

const HTTP_POLL_INTERVAL: Duration = Duration::from_millis(15);
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(2);
const HTTP_REQUEST_READ_DEADLINE: Duration = Duration::from_secs(5);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_REJECT_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
/// Independent ceiling on concurrent loopback HTTP connections so saturated/slow HTTP traffic
/// always leaves at least `MAX_IPC_CONNECTIONS - MAX_HTTP_CONNECTIONS` (48) slots free for direct
/// local IPC.
const MAX_HTTP_CONNECTIONS: usize = 16;

struct LoopbackHttpInner {
    state: Arc<DaemonState>,
    config: NetworkConfig,
    bound_addr: SocketAddr,
    bearer_token: String,
    daemon_log: PathBuf,
    active_http_connections: AtomicUsize,
}

/// Active loopback-only HTTP network entry handle. Joined and cleaned up on daemon shutdown.
pub struct LoopbackHttpHandle {
    inner: Arc<LoopbackHttpInner>,
    accept_thread: Option<JoinHandle<()>>,
}

impl LoopbackHttpHandle {
    pub fn shutdown(mut self) {
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        cleanup_loopback_files(&self.inner.state.paths);
        self.inner.state.set_loopback_listen_addr(None);
    }
}

/// Remove any stale ephemeral loopback runtime files (`loopback.token` / `loopback.addr`).
pub fn cleanup_loopback_files(paths: &RuntimePaths) {
    for p in [paths.loopback_token_path(), paths.loopback_addr_path()] {
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

/// Start the optional loopback-only HTTP server ONLY when `[network].enabled = true`.
/// Refuses any non-loopback bind address fail-closed before opening a socket.
pub fn start_loopback_http_server(
    state: Arc<DaemonState>,
    config: NetworkConfig,
    daemon_log: PathBuf,
) -> Result<Option<LoopbackHttpHandle>, PatmatError> {
    if !config.enabled {
        cleanup_loopback_files(&state.paths);
        state.set_loopback_listen_addr(None);
        return Ok(None);
    }

    let listen_addr = validate_loopback_listen_addr(&config.listen)?;
    let listener = TcpListener::bind(listen_addr).map_err(|e| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to bind loopback HTTP listener at {listen_addr}: {e}"),
        )
        .with_stage("loopback_http")
    })?;
    let bound_addr = listener.local_addr().map_err(|e| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to query bound loopback HTTP address: {e}"),
        )
        .with_stage("loopback_http")
    })?;
    if !bound_addr.ip().is_loopback() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "refusing non-loopback bound network socket",
        )
        .with_stage("loopback_http"));
    }
    listener.set_nonblocking(true).map_err(|e| {
        PatmatError::new(
            ErrorCode::DaemonUnavailable,
            format!("failed to configure loopback HTTP listener: {e}"),
        )
        .with_stage("loopback_http")
    })?;

    let bearer_token = hex(&random_32());
    write_private_file_atomic(
        &state.paths.runtime_dir,
        &state.paths.loopback_token_path(),
        "loopback-token",
        format!("{bearer_token}\n").as_bytes(),
    )?;
    write_private_file_atomic(
        &state.paths.runtime_dir,
        &state.paths.loopback_addr_path(),
        "loopback-addr",
        format!("{bound_addr}\n").as_bytes(),
    )?;

    state.set_loopback_listen_addr(Some(bound_addr.to_string()));

    let inner = Arc::new(LoopbackHttpInner {
        state,
        config,
        bound_addr,
        bearer_token,
        daemon_log,
        active_http_connections: AtomicUsize::new(0),
    });

    let loop_inner = Arc::clone(&inner);
    let accept_thread = thread::Builder::new()
        .name("loopback-http".into())
        .spawn(move || run_http_accept_loop(listener, loop_inner))
        .map_err(|e| {
            cleanup_loopback_files(&inner.state.paths);
            inner.state.set_loopback_listen_addr(None);
            PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!("failed to spawn loopback HTTP thread: {e}"),
            )
            .with_stage("loopback_http")
        })?;

    Ok(Some(LoopbackHttpHandle {
        inner,
        accept_thread: Some(accept_thread),
    }))
}

fn try_acquire_slot(counter: &AtomicUsize, cap: usize) -> bool {
    let mut cur = counter.load(Ordering::SeqCst);
    loop {
        if cur >= cap {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

fn acquire_http_and_global_slots(
    http: &AtomicUsize,
    http_cap: usize,
    global: &AtomicUsize,
    global_cap: usize,
) -> bool {
    // Enforce independent HTTP cap (16) first so saturated HTTP traffic never consumes the
    // 48+ direct IPC slots reserved inside the global 64-connection ceiling.
    if !try_acquire_slot(http, http_cap) {
        return false;
    }
    if !try_acquire_slot(global, global_cap) {
        http.fetch_sub(1, Ordering::SeqCst);
        return false;
    }
    true
}

struct HttpConnectionPermit {
    http_counter: Arc<LoopbackHttpInner>,
}

impl HttpConnectionPermit {
    fn try_acquire(inner: &Arc<LoopbackHttpInner>) -> Option<Self> {
        if !acquire_http_and_global_slots(
            &inner.active_http_connections,
            MAX_HTTP_CONNECTIONS,
            &inner.state.active_connections,
            MAX_IPC_CONNECTIONS,
        ) {
            return None;
        }
        Some(Self {
            http_counter: Arc::clone(inner),
        })
    }
}

impl Drop for HttpConnectionPermit {
    fn drop(&mut self) {
        self.http_counter
            .state
            .active_connections
            .fetch_sub(1, Ordering::SeqCst);
        self.http_counter
            .active_http_connections
            .fetch_sub(1, Ordering::SeqCst);
    }
}

struct DeadlineReader {
    stream: TcpStream,
    deadline: Instant,
    io_timeout: Duration,
}

impl DeadlineReader {
    fn new(stream: TcpStream, deadline: Instant, io_timeout: Duration) -> Self {
        Self {
            stream,
            deadline,
            io_timeout,
        }
    }

    fn into_inner(self) -> TcpStream {
        self.stream
    }
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "HTTP request read deadline exceeded",
            ));
        }
        // Clamp minimum OS socket timeout to 1 ms so platforms that convert sub-millisecond
        // durations to 0 (Windows Winsock `SO_RCVTIMEO`) never treat it as infinite.
        let slice_timeout = remaining.min(self.io_timeout).max(Duration::from_millis(1));
        self.stream.set_read_timeout(Some(slice_timeout))?;
        match self.stream.read(buf) {
            Ok(n) => Ok(n),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    if Instant::now() >= self.deadline {
                        "HTTP request read deadline exceeded"
                    } else {
                        "HTTP request read timed out"
                    },
                ))
            }
            Err(e) => Err(e),
        }
    }
}

fn finish_rejected_http_stream(stream: &mut TcpStream) {
    // Send a clean TCP FIN for the error response and drain any already-queued client request
    // bytes non-blocking so `close()` does not emit a TCP RST that truncates the 403/408/503 body.
    let _ = stream.shutdown(Shutdown::Write);
    if stream.set_nonblocking(true).is_ok() {
        let mut drain = [0u8; 4096];
        let _ = stream.read(&mut drain);
    }
}

fn run_http_accept_loop(listener: TcpListener, inner: Arc<LoopbackHttpInner>) {
    while !inner.state.is_stopping() {
        match listener.accept() {
            Ok((mut stream, peer_addr)) => {
                if !peer_addr.ip().is_loopback() {
                    let err = PatmatError::new(
                        ErrorCode::AuthDenied,
                        "non-loopback peer address rejected",
                    )
                    .with_stage("loopback_http");
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(HTTP_REJECT_WRITE_TIMEOUT));
                    let _ = send_http_error(&mut stream, 403, "Forbidden", &err);
                    finish_rejected_http_stream(&mut stream);
                    continue;
                }
                let Some(permit) = HttpConnectionPermit::try_acquire(&inner) else {
                    let err = PatmatError::new(
                        ErrorCode::Busy,
                        "daemon HTTP connection capacity exhausted; retry shortly",
                    )
                    .with_stage("loopback_http");
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(HTTP_REJECT_WRITE_TIMEOUT));
                    let _ = send_http_error(&mut stream, 503, "Service Unavailable", &err);
                    finish_rejected_http_stream(&mut stream);
                    continue;
                };
                let worker_inner = Arc::clone(&inner);
                // If thread spawn fails, the closure (and its owned `permit`) is dropped
                // immediately, releasing both the HTTP and global connection counters.
                let _ = thread::Builder::new()
                    .name("http-worker".into())
                    .spawn(move || handle_http_connection(worker_inner, stream, permit));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(HTTP_POLL_INTERVAL);
            }
            Err(_) => {
                thread::sleep(HTTP_POLL_INTERVAL);
            }
        }
    }
}

fn handle_http_connection(
    inner: Arc<LoopbackHttpInner>,
    stream: TcpStream,
    permit: HttpConnectionPermit,
) {
    let _permit = permit;
    let start = Instant::now();
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(HTTP_WRITE_TIMEOUT));

    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let read_deadline = Instant::now() + HTTP_REQUEST_READ_DEADLINE;
    let mut reader = BufReader::new(DeadlineReader::new(stream, read_deadline, HTTP_IO_TIMEOUT));

    // 1. Read HTTP request line and headers with strict byte, line, and absolute deadline limits.
    let (request_line, headers) = match read_bounded_http_head(&mut reader) {
        Ok(parsed) => parsed,
        Err((status, reason, err)) => {
            let _ = send_http_error(&mut writer, status, reason, &err);
            if status == 408 {
                finish_rejected_http_stream(&mut writer);
            }
            log_http_outcome(&inner, "http_head", Some(err.code.as_str()), start, 0);
            return;
        }
    };

    // 2. Validate request line: strictly `POST /rpc HTTP/1.1` (or `HTTP/1.0`), NO query strings.
    let mut parts = request_line.split_ascii_whitespace();
    let (Some(http_method), Some(target), Some(http_ver), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        let err = PatmatError::new(ErrorCode::InvalidArgument, "malformed HTTP request line")
            .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
        log_http_outcome(&inner, "http_request", Some(err.code.as_str()), start, 0);
        return;
    };
    if !matches!(http_ver, "HTTP/1.1" | "HTTP/1.0") {
        let err = PatmatError::new(ErrorCode::InvalidArgument, "unsupported HTTP version")
            .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
        return;
    }
    if target.contains('?') {
        let err = PatmatError::new(
            ErrorCode::AuthDenied,
            "query parameters are forbidden on loopback network entry (never pass tokens in URLs)",
        )
        .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
        log_http_outcome(&inner, "http_query", Some(err.code.as_str()), start, 0);
        return;
    }
    if target != "/rpc" {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            "unknown loopback network endpoint; expected POST /rpc",
        )
        .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 404, "Not Found", &err);
        log_http_outcome(&inner, "http_path", Some(err.code.as_str()), start, 0);
        return;
    }
    if http_method != "POST" {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            "only POST is permitted on loopback network entry",
        )
        .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 405, "Method Not Allowed", &err);
        log_http_outcome(&inner, "http_method", Some(err.code.as_str()), start, 0);
        return;
    }

    // 3. Extract security-critical headers, rejecting duplicates and Transfer-Encoding smuggling.
    let mut host_hdr: Option<&str> = None;
    let mut origin_hdr: Option<&str> = None;
    let mut auth_hdr: Option<&str> = None;
    let mut content_type_hdr: Option<&str> = None;
    let mut content_len_hdr: Option<&str> = None;
    let mut client_kind_hdr: Option<&str> = None;

    for (name, value) in &headers {
        match name.as_str() {
            "host" => {
                if host_hdr.replace(value.as_str()).is_some() {
                    let err = PatmatError::new(ErrorCode::AuthDenied, "duplicate Host header")
                        .with_stage("loopback_http");
                    let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
                    return;
                }
            }
            "origin" => {
                if origin_hdr.replace(value.as_str()).is_some() {
                    let err = PatmatError::new(ErrorCode::AuthDenied, "duplicate Origin header")
                        .with_stage("loopback_http");
                    let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
                    return;
                }
            }
            "authorization" => {
                if auth_hdr.replace(value.as_str()).is_some() {
                    let err =
                        PatmatError::new(ErrorCode::AuthDenied, "duplicate Authorization header")
                            .with_stage("loopback_http");
                    let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
                    return;
                }
            }
            "content-type" => {
                content_type_hdr = Some(value.as_str());
            }
            "content-length" => {
                if content_len_hdr.replace(value.as_str()).is_some() {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "duplicate Content-Length header",
                    )
                    .with_stage("loopback_http");
                    let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
                    return;
                }
            }
            "transfer-encoding" => {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    "Transfer-Encoding is not supported on loopback network entry; supply explicit Content-Length",
                )
                .with_stage("loopback_http");
                let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
                return;
            }
            "x-patmat-client-kind" => {
                client_kind_hdr = Some(value.as_str());
            }
            _ => {}
        }
    }

    // 4. Validate Host (DNS-rebinding protection).
    let Some(host_val) = host_hdr else {
        let err = PatmatError::new(ErrorCode::AuthDenied, "missing required Host header")
            .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 403, "Forbidden", &err);
        log_http_outcome(&inner, "http_host", Some(err.code.as_str()), start, 0);
        return;
    };
    if let Err(err) = validate_loopback_host_header(host_val, inner.bound_addr.port()) {
        let _ = send_http_error(&mut writer, 403, "Forbidden", &err);
        log_http_outcome(&inner, "http_host", Some(err.code.as_str()), start, 0);
        return;
    }

    // 5. Validate Origin (CSRF & cross-origin protection).
    if let Err(err) = validate_loopback_origin_header(
        origin_hdr,
        inner.bound_addr.port(),
        &inner.config.allowed_origins,
    ) {
        let _ = send_http_error(&mut writer, 403, "Forbidden", &err);
        log_http_outcome(&inner, "http_origin", Some(err.code.as_str()), start, 0);
        return;
    }

    // 6. Validate Bearer token (constant-time comparison).
    if let Err(err) = validate_bearer_token(auth_hdr, &inner.bearer_token) {
        let _ = send_http_error(&mut writer, 401, "Unauthorized", &err);
        log_http_outcome(&inner, "http_auth", Some(err.code.as_str()), start, 0);
        return;
    }

    // 7. Validate Content-Type and bounded Content-Length BEFORE reading body.
    let valid_ct = content_type_hdr.is_some_and(|ct| {
        ct.split(';')
            .next()
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
    });
    if !valid_ct {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            "Content-Type must be application/json",
        )
        .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 415, "Unsupported Media Type", &err);
        log_http_outcome(&inner, "http_ct", Some(err.code.as_str()), start, 0);
        return;
    }

    let Some(cl_raw) = content_len_hdr else {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            "missing required Content-Length header",
        )
        .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 411, "Length Required", &err);
        log_http_outcome(&inner, "http_cl", Some(err.code.as_str()), start, 0);
        return;
    };
    let Ok(content_len) = cl_raw.trim().parse::<usize>() else {
        let err = PatmatError::new(ErrorCode::InvalidArgument, "invalid Content-Length header")
            .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
        return;
    };
    let max_body_bytes = inner.config.effective_max_body_bytes();
    if content_len > max_body_bytes {
        let err = PatmatError::new(
            ErrorCode::MessageTooLarge,
            format!("HTTP request body ({content_len} bytes) exceeds maximum allowed {max_body_bytes} bytes"),
        )
        .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 413, "Payload Too Large", &err);
        log_http_outcome(
            &inner,
            "http_size",
            Some(err.code.as_str()),
            start,
            content_len,
        );
        return;
    }

    let mut body = vec![0u8; content_len];
    if let Err(io_err) = reader.read_exact(&mut body) {
        let (status, reason, msg) = if io_err.kind() == ErrorKind::TimedOut {
            (
                408,
                "Request Timeout",
                "timed out reading HTTP request body",
            )
        } else {
            (400, "Bad Request", "truncated HTTP request body")
        };
        let err = PatmatError::new(ErrorCode::IpcError, msg).with_stage("loopback_http");
        let _ = send_http_error(&mut writer, status, reason, &err);
        finish_rejected_http_stream(&mut writer);
        log_http_outcome(&inner, "http_body", Some(err.code.as_str()), start, 0);
        return;
    }

    // Request head + body read completed within `HTTP_REQUEST_READ_DEADLINE`. Unwrap the raw
    // `TcpStream` and clear the tight read slice timeout so legitimate `get_result(wait_seconds)`
    // long-polling is NEVER truncated by the request read deadline.
    let stream = reader.into_inner().into_inner();
    let _ = stream.set_read_timeout(None);

    let rpc_req = match parse_request(&body) {
        Ok(r) => r,
        Err(resp) => {
            let _ = send_http_rpc_response(&mut writer, 400, "Bad Request", &resp);
            log_http_outcome(
                &inner,
                "http_json",
                Some("invalid_argument"),
                start,
                body.len(),
            );
            return;
        }
    };

    let client_kind = match client_kind_hdr.map(str::trim) {
        None | Some("") | Some("cli") => ClientKind::Cli,
        Some("mcp") => ClientKind::Mcp,
        Some("doctor") => ClientKind::Doctor,
        Some("manage_cli") => ClientKind::ManageCli,
        Some("manage_mcp") => ClientKind::ManageMcp,
        Some("selftest") => ClientKind::Selftest,
        Some(_) => {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "invalid X-Patmat-Client-Kind header",
            )
            .with_stage("loopback_http");
            let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
            return;
        }
    };

    let method_name = rpc_req.method.clone();
    let disconnect = PeerDisconnectProbe::TcpStream(Arc::new(stream));
    #[cfg(unix)]
    let gid = unsafe { libc::getegid() };
    #[cfg(not(unix))]
    let gid = inner.state.paths.uid;
    let peer = PeerCreds {
        uid: inner.state.paths.uid,
        gid,
        pid: None, // TCP loopback has no kernel peer PID; never trust self-reported PID.
    };
    let rpc_resp = handlers::dispatch_on_transport(
        &inner.state,
        client_kind,
        0,
        peer,
        &disconnect,
        TransportChannel::LoopbackHttp,
        rpc_req,
    );

    let err_code = rpc_resp
        .error
        .as_ref()
        .and_then(|e| e.data.as_ref())
        .and_then(|d| d.get("code"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let (status, reason) = match err_code.as_deref() {
        Some(
            "auth_denied"
            | "not_authorized"
            | "credential_revoked"
            | "identity_unverified"
            | "not_parent"
            | "not_recipient",
        ) => (403, "Forbidden"),
        Some("message_too_large") => (413, "Payload Too Large"),
        _ => (200, "OK"),
    };

    let _ = send_http_rpc_response(&mut writer, status, reason, &rpc_resp);
    log_http_outcome(&inner, &method_name, err_code.as_deref(), start, body.len());
}

type HttpHead = (String, Vec<(String, String)>);
type HttpReject = (u16, &'static str, PatmatError);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LineReadError {
    TooLarge,
    TimedOut,
    Io,
}

#[allow(clippy::result_large_err)]
fn read_bounded_http_head(reader: &mut impl BufRead) -> Result<HttpHead, HttpReject> {
    let mut total_bytes = 0usize;
    let mut lines: Vec<String> = Vec::new();
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = read_line_capped(reader, &mut buf, MAX_NETWORK_HEADER_BYTES - total_bytes)
            .map_err(|err_kind| match err_kind {
                LineReadError::TooLarge => (
                    431,
                    "Request Header Fields Too Large",
                    PatmatError::new(
                        ErrorCode::MessageTooLarge,
                        format!("HTTP headers exceed {MAX_NETWORK_HEADER_BYTES} bytes"),
                    )
                    .with_stage("loopback_http"),
                ),
                LineReadError::TimedOut => (
                    408,
                    "Request Timeout",
                    PatmatError::new(
                        ErrorCode::IpcError,
                        "timed out reading HTTP request headers",
                    )
                    .with_stage("loopback_http"),
                ),
                LineReadError::Io => (
                    400,
                    "Bad Request",
                    PatmatError::new(ErrorCode::IpcError, "failed reading HTTP request headers")
                        .with_stage("loopback_http"),
                ),
            })?;
        if n == 0 {
            return Err((
                400,
                "Bad Request",
                PatmatError::new(ErrorCode::IpcError, "unexpected EOF in HTTP headers")
                    .with_stage("loopback_http"),
            ));
        }
        total_bytes += n;
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        if buf.is_empty() {
            break;
        }
        if lines.len() > MAX_NETWORK_HEADERS {
            return Err((
                431,
                "Request Header Fields Too Large",
                PatmatError::new(
                    ErrorCode::MessageTooLarge,
                    format!("HTTP request exceeds {MAX_NETWORK_HEADERS} headers"),
                )
                .with_stage("loopback_http"),
            ));
        }
        let line = String::from_utf8(buf.clone()).map_err(|_| {
            (
                400,
                "Bad Request",
                PatmatError::new(ErrorCode::InvalidArgument, "non-UTF-8 HTTP header")
                    .with_stage("loopback_http"),
            )
        })?;
        lines.push(line);
    }

    let mut iter = lines.into_iter();
    let Some(req_line) = iter.next() else {
        return Err((
            400,
            "Bad Request",
            PatmatError::new(ErrorCode::InvalidArgument, "empty HTTP request")
                .with_stage("loopback_http"),
        ));
    };
    let mut headers = Vec::new();
    for line in iter {
        let Some((name, val)) = line.split_once(':') else {
            return Err((
                400,
                "Bad Request",
                PatmatError::new(ErrorCode::InvalidArgument, "malformed HTTP header line")
                    .with_stage("loopback_http"),
            ));
        };
        headers.push((name.trim().to_ascii_lowercase(), val.trim().to_string()));
    }
    Ok((req_line, headers))
}

/// Read a single LF-terminated line without exceeding `remaining_budget` bytes.
fn read_line_capped(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
    remaining_budget: usize,
) -> Result<usize, LineReadError> {
    let mut count = 0usize;
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::TimedOut => return Err(LineReadError::TimedOut),
            Err(_) => return Err(LineReadError::Io),
        };
        if avail.is_empty() {
            return Ok(count);
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if count + take > remaining_budget {
                return Err(LineReadError::TooLarge);
            }
            out.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(count + take);
        }
        let n = avail.len();
        if count + n > remaining_budget {
            return Err(LineReadError::TooLarge);
        }
        out.extend_from_slice(avail);
        reader.consume(n);
        count += n;
    }
}

fn send_http_error(
    writer: &mut TcpStream,
    status: u16,
    reason: &str,
    err: &PatmatError,
) -> std::io::Result<()> {
    let rpc = RpcResponse::err(
        Value::Null,
        RpcError::application(&err.clone().normalized()),
    );
    send_http_rpc_response(writer, status, reason, &rpc)
}

fn send_http_rpc_response(
    writer: &mut TcpStream,
    status: u16,
    reason: &str,
    resp: &RpcResponse,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(resp).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut frame = Vec::with_capacity(head.len() + body.len());
    frame.extend_from_slice(head.as_bytes());
    frame.extend_from_slice(&body);
    writer.write_all(&frame)?;
    writer.flush()
}

fn log_http_outcome(
    inner: &LoopbackHttpInner,
    method: &str,
    error_code: Option<&str>,
    start: Instant,
    byte_count: usize,
) {
    append_redacted_log(
        &inner.daemon_log,
        true,
        &RedactedLogEntry {
            direction: "out",
            method,
            request_id: None,
            operation_id: None,
            host: None,
            stage: Some("loopback_http"),
            error_code,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            byte_count: if handlers::should_redact_logged_byte_count(method) {
                None
            } else {
                Some(byte_count)
            },
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_acquire_slot_enforces_http_and_global_bounds_cleanly() {
        let http = AtomicUsize::new(0);
        let global = AtomicUsize::new(0);

        // Acquire all 16 HTTP slots -> leaves 48 direct IPC slots inside global 64.
        for _ in 0..MAX_HTTP_CONNECTIONS {
            assert!(try_acquire_slot(&http, MAX_HTTP_CONNECTIONS));
            assert!(try_acquire_slot(&global, MAX_IPC_CONNECTIONS));
        }
        assert_eq!(http.load(Ordering::SeqCst), MAX_HTTP_CONNECTIONS);
        assert_eq!(global.load(Ordering::SeqCst), MAX_HTTP_CONNECTIONS);
        assert!(!try_acquire_slot(&http, MAX_HTTP_CONNECTIONS));
        assert!(MAX_IPC_CONNECTIONS - global.load(Ordering::SeqCst) >= 48);

        // Direct IPC can still claim all 48 remaining slots while HTTP is saturated.
        for _ in 0..(MAX_IPC_CONNECTIONS - MAX_HTTP_CONNECTIONS) {
            assert!(try_acquire_slot(&global, MAX_IPC_CONNECTIONS));
        }
        assert_eq!(global.load(Ordering::SeqCst), MAX_IPC_CONNECTIONS);
        assert!(!try_acquire_slot(&global, MAX_IPC_CONNECTIONS));

        // If global capacity is already full while HTTP has slots, HTTP acquisition rolls back.
        let http2 = AtomicUsize::new(0);
        let full_global = AtomicUsize::new(MAX_IPC_CONNECTIONS);
        assert!(!acquire_http_and_global_slots(
            &http2,
            MAX_HTTP_CONNECTIONS,
            &full_global,
            MAX_IPC_CONNECTIONS
        ));
        assert_eq!(
            http2.load(Ordering::SeqCst),
            0,
            "failed global acquisition must roll back HTTP slot count"
        );
    }

    #[test]
    fn deadline_reader_bounds_slowloris_headers_and_body_with_timed_out() {
        // 1. Slowloris header trickle (1 byte every 60ms beats 120ms io_timeout, exceeds 220ms deadline).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_thread = thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            for &b in b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n" {
                if client.write_all(&[b]).is_err() {
                    break;
                }
                let _ = client.flush();
                thread::sleep(Duration::from_millis(60));
            }
        });
        let (server, _) = listener.accept().unwrap();
        let t0 = Instant::now();
        let mut reader = BufReader::new(DeadlineReader::new(
            server,
            Instant::now() + Duration::from_millis(220),
            Duration::from_millis(120),
        ));
        let (status, _, _) = read_bounded_http_head(&mut reader).unwrap_err();
        let elapsed = t0.elapsed();
        assert_eq!(status, 408, "slowloris header trickle must return HTTP 408");
        assert!(
            elapsed < Duration::from_secs(2),
            "absolute deadline must bound slowloris headers promptly, took {elapsed:?}"
        );
        drop(reader);
        let _ = client_thread.join();

        // 2. Slowloris body trickle across headers + body sharing the same absolute deadline.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let client_thread2 = thread::spawn(move || {
            let mut client = TcpStream::connect(addr2).unwrap();
            let head = b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 32\r\n\r\n";
            client.write_all(head).unwrap();
            let _ = client.flush();
            for _ in 0..32 {
                if client.write_all(b"a").is_err() {
                    break;
                }
                let _ = client.flush();
                thread::sleep(Duration::from_millis(60));
            }
        });
        let (server2, _) = listener2.accept().unwrap();
        let t1 = Instant::now();
        let mut reader2 = BufReader::new(DeadlineReader::new(
            server2,
            Instant::now() + Duration::from_millis(220),
            Duration::from_millis(120),
        ));
        let (req_line, headers) = read_bounded_http_head(&mut reader2).unwrap();
        assert_eq!(req_line, "POST /rpc HTTP/1.1");
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "content-length" && v == "32")
        );
        let mut body = vec![0u8; 32];
        let body_err = reader2.read_exact(&mut body).unwrap_err();
        let elapsed2 = t1.elapsed();
        assert_eq!(
            body_err.kind(),
            ErrorKind::TimedOut,
            "slowloris body trickle must fail with TimedOut"
        );
        assert!(
            elapsed2 < Duration::from_secs(2),
            "absolute deadline must bound slowloris body promptly, took {elapsed2:?}"
        );
        drop(reader2);
        let _ = client_thread2.join();
    }
}
