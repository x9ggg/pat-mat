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
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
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
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

struct LoopbackHttpInner {
    state: Arc<DaemonState>,
    config: NetworkConfig,
    bound_addr: SocketAddr,
    bearer_token: String,
    daemon_log: PathBuf,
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
                    let _ = send_http_error(&mut stream, 403, "Forbidden", &err);
                    continue;
                }
                let prev = inner.state.active_connections.fetch_add(1, Ordering::SeqCst);
                if prev >= MAX_IPC_CONNECTIONS {
                    inner.state.active_connections.fetch_sub(1, Ordering::SeqCst);
                    let err = PatmatError::new(
                        ErrorCode::Busy,
                        "daemon connection capacity exhausted; retry shortly",
                    )
                    .with_stage("loopback_http");
                    let _ = send_http_error(&mut stream, 503, "Service Unavailable", &err);
                    continue;
                }
                let worker_inner = Arc::clone(&inner);
                if thread::Builder::new()
                    .name("http-worker".into())
                    .spawn(move || handle_http_connection(worker_inner, stream))
                    .is_err()
                {
                    inner.state.active_connections.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(HTTP_POLL_INTERVAL);
            }
            Err(_) => {
                thread::sleep(HTTP_POLL_INTERVAL);
            }
        }
    }
}

struct HttpWorkerGuard {
    state: Arc<DaemonState>,
}
impl Drop for HttpWorkerGuard {
    fn drop(&mut self) {
        self.state.active_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

fn handle_http_connection(inner: Arc<LoopbackHttpInner>, stream: TcpStream) {
    let _guard = HttpWorkerGuard {
        state: Arc::clone(&inner.state),
    };
    let start = Instant::now();
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_WRITE_TIMEOUT));

    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    #[cfg(unix)]
    let stream_fd = stream.as_raw_fd();
    #[cfg(windows)]
    let stream_fd: crate::sys::RawIpcHandle = 0;
    let mut reader = BufReader::new(stream);

    // 1. Read HTTP request line and headers with strict byte & line limits (blocks header floods).
    let (request_line, headers) = match read_bounded_http_head(&mut reader) {
        Ok(parsed) => parsed,
        Err((status, reason, err)) => {
            let _ = send_http_error(&mut writer, status, reason, &err);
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
                    let err = PatmatError::new(
                        ErrorCode::AuthDenied,
                        "duplicate Authorization header",
                    )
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
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            "invalid Content-Length header",
        )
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
        log_http_outcome(&inner, "http_size", Some(err.code.as_str()), start, content_len);
        return;
    }

    let mut body = vec![0u8; content_len];
    if reader.read_exact(&mut body).is_err() {
        let err = PatmatError::new(
            ErrorCode::IpcError,
            "truncated or timed-out HTTP request body",
        )
        .with_stage("loopback_http");
        let _ = send_http_error(&mut writer, 400, "Bad Request", &err);
        log_http_outcome(&inner, "http_body", Some(err.code.as_str()), start, 0);
        return;
    }

    let rpc_req = match parse_request(&body) {
        Ok(r) => r,
        Err(resp) => {
            let _ = send_http_rpc_response(&mut writer, 400, "Bad Request", &resp);
            log_http_outcome(&inner, "http_json", Some("invalid_argument"), start, body.len());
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
    let disconnect = PeerDisconnectProbe::SocketFd(stream_fd);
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
    log_http_outcome(
        &inner,
        &method_name,
        err_code.as_deref(),
        start,
        body.len(),
    );
}

type HttpHead = (String, Vec<(String, String)>);
type HttpReject = (u16, &'static str, PatmatError);

#[allow(clippy::result_large_err)]
fn read_bounded_http_head(reader: &mut BufReader<TcpStream>) -> Result<HttpHead, HttpReject> {
    let mut total_bytes = 0usize;
    let mut lines: Vec<String> = Vec::new();
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = read_line_capped(reader, &mut buf, MAX_NETWORK_HEADER_BYTES - total_bytes)
            .map_err(|too_large| {
                if too_large {
                    (
                        431,
                        "Request Header Fields Too Large",
                        PatmatError::new(
                            ErrorCode::MessageTooLarge,
                            format!("HTTP headers exceed {MAX_NETWORK_HEADER_BYTES} bytes"),
                        )
                        .with_stage("loopback_http"),
                    )
                } else {
                    (
                        400,
                        "Bad Request",
                        PatmatError::new(
                            ErrorCode::IpcError,
                            "failed reading HTTP request headers",
                        )
                        .with_stage("loopback_http"),
                    )
                }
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
/// Returns `Err(true)` when budget is exceeded, `Err(false)` on I/O error.
fn read_line_capped(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
    remaining_budget: usize,
) -> Result<usize, bool> {
    let mut count = 0usize;
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(false),
        };
        if avail.is_empty() {
            return Ok(count);
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if count + take > remaining_budget {
                return Err(true);
            }
            out.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(count + take);
        }
        let n = avail.len();
        if count + n > remaining_budget {
            return Err(true);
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
    let rpc = RpcResponse::err(Value::Null, RpcError::application(&err.clone().normalized()));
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
    writer.write_all(head.as_bytes())?;
    writer.write_all(&body)?;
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
            byte_count: Some(byte_count),
        },
    );
}
