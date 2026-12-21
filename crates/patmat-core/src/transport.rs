//! Transport channel policy, private file-relay contracts, and loopback-only network entry
//! validation (Phase 3 Issue #48; ADR 0005, Q8, Q22, Q28, Q29).
//!
//! Pure deterministic domain logic: performs no filesystem, socket, process, database, or
//! environment access.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{ErrorCode, ErrorRecovery, PatmatError};
use crate::identity::HostKind;
use crate::ids::{IdKind, is_id};

/// Private file-relay envelope protocol version.
pub const RELAY_PROTOCOL_VERSION: u32 = 1;

/// Default request expiry TTL in seconds for private file-relay requests.
pub const DEFAULT_RELAY_TTL_SECS: u64 = 30;
/// Minimum configurable private file-relay request TTL in seconds.
pub const MIN_RELAY_TTL_SECS: u64 = 5;
/// Maximum configurable private file-relay default TTL in seconds.
pub const MAX_RELAY_TTL_SECS: u64 = 300;
/// Hard ceiling on private file-relay request TTL including bounded `--wait 3600` headroom.
pub const MAX_RELAY_WAIT_TTL_SECS: u64 = 3_660;
/// Allowed forward clock skew in milliseconds for relay request `created_at_ms`.
pub const MAX_RELAY_CLOCK_SKEW_MS: i64 = 5_000;

/// Default and maximum byte size for private file-relay envelopes (matches `MAX_FRAME_BYTES`).
pub const DEFAULT_RELAY_MAX_BYTES: usize = 1_048_576;
pub const MIN_RELAY_MAX_BYTES: usize = 1_024;
pub const MAX_RELAY_MAX_BYTES: usize = 1_048_576;

/// Default loopback listen address for the optional local network entry.
pub const DEFAULT_NETWORK_LISTEN: &str = "127.0.0.1:0";
/// Default and hard cap for loopback HTTP request body size (matches `MAX_FRAME_BYTES`).
pub const DEFAULT_NETWORK_MAX_BODY_BYTES: usize = 1_048_576;
pub const MIN_NETWORK_MAX_BODY_BYTES: usize = 256;
pub const MAX_NETWORK_MAX_BODY_BYTES: usize = 1_048_576;
/// Hard cap on total HTTP header bytes accepted by the loopback network entry (16 KiB).
pub const MAX_NETWORK_HEADER_BYTES: usize = 16_384;
/// Hard cap on HTTP header count accepted by the loopback network entry.
pub const MAX_NETWORK_HEADERS: usize = 64;

/// Transport channel over which a daemon RPC arrived.
///
/// Global management operations and management sessions are STRICTLY restricted to
/// [`TransportChannel::DirectIpc`] (kernel-verifiable local peer identity).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportChannel {
    /// Direct local Unix domain socket IPC with kernel-verified peer credentials.
    DirectIpc,
    /// Private per-user file-relay for restricted ordinary clients (ONLY when host explicitly
    /// permits and direct IPC connect is restricted). NEVER grants management authority.
    PrivateFileRelay,
    /// Loopback-only local network entry (`127.0.0.1` / `::1`) enforcing bearer token, Host,
    /// Origin, and body-size checks. NEVER grants management authority.
    LoopbackHttp,
}

impl TransportChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            TransportChannel::DirectIpc => "direct_ipc",
            TransportChannel::PrivateFileRelay => "private_file_relay",
            TransportChannel::LoopbackHttp => "loopback_http",
        }
    }

    /// True ONLY when this transport provides a direct kernel-verifiable local IPC connection
    /// eligible for global management capabilities and management sessions (ADR 0005, #48).
    pub fn allows_management(self) -> bool {
        matches!(self, TransportChannel::DirectIpc)
    }
}

/// Host-side explicit policy signal for private file-relay (Issue #48, Q8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRelayPolicy {
    /// Host explicitly advertised that private file-relay is permitted.
    ExplicitlyPermitted,
    /// Host explicitly advertised that private file-relay is forbidden (overrides config).
    ExplicitlyForbidden,
    /// Host did not emit an explicit relay policy field (falls back to `[relay]` config).
    Unspecified,
}

/// Configuration for optional private file-relay (`[relay]` in `config.toml`).
///
/// Disabled by default (`enabled = false`, `allowed_hosts = []`) so private file-relay is NEVER
/// active unless explicitly permitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConfig {
    pub enabled: bool,
    pub allowed_hosts: Vec<HostKind>,
    /// When true, the live host itself must also explicitly report `allow_private_relay = true`.
    pub require_host_signal: bool,
    pub request_ttl_secs: u64,
    pub max_request_bytes: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_hosts: Vec::new(),
            require_host_signal: false,
            request_ttl_secs: DEFAULT_RELAY_TTL_SECS,
            max_request_bytes: DEFAULT_RELAY_MAX_BYTES,
        }
    }
}

impl RelayConfig {
    pub fn allows_host(&self, host: HostKind) -> bool {
        self.enabled && self.allowed_hosts.contains(&host)
    }

    pub fn request_ttl_ms(&self) -> i64 {
        (self
            .request_ttl_secs
            .clamp(MIN_RELAY_TTL_SECS, MAX_RELAY_TTL_SECS)
            * 1000) as i64
    }

    pub fn effective_max_request_bytes(&self) -> usize {
        self.max_request_bytes
            .clamp(MIN_RELAY_MAX_BYTES, MAX_RELAY_MAX_BYTES)
    }
}

/// Configuration for optional loopback-only local network entry (`[network]` in `config.toml`).
///
/// Disabled by default (`enabled = false`). Non-loopback bind addresses and non-loopback
/// `allowed_origins` are rejected fail-closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub enabled: bool,
    pub listen: String,
    pub allowed_origins: Vec<String>,
    pub max_body_bytes: usize,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: DEFAULT_NETWORK_LISTEN.to_string(),
            allowed_origins: Vec::new(),
            max_body_bytes: DEFAULT_NETWORK_MAX_BODY_BYTES,
        }
    }
}

impl NetworkConfig {
    pub fn effective_max_body_bytes(&self) -> usize {
        self.max_body_bytes
            .clamp(MIN_NETWORK_MAX_BODY_BYTES, MAX_NETWORK_MAX_BODY_BYTES)
    }
}

/// Evaluate whether private file-relay is permitted for `host` given daemon `[relay]` config and
/// live host policy signal. Fails closed whenever disabled, host not allowlisted, or host vetoes.
pub fn evaluate_relay_permission(
    cfg: &RelayConfig,
    host: HostKind,
    host_policy: HostRelayPolicy,
) -> Result<(), PatmatError> {
    if host_policy == HostRelayPolicy::ExplicitlyForbidden {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            format!(
                "host '{}' explicitly forbids private file-relay; direct IPC connection is required.",
                host.as_str()
            ),
        )
        .with_stage("relay")
        .with_host(host.as_str())
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step("Run inside an unrestricted direct-IPC host or enable host-permitted private file-relay."));
    }
    if !cfg.enabled || !cfg.allowed_hosts.contains(&host) {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            format!(
                "private file-relay is not permitted for host '{}'; direct IPC connection is required.",
                host.as_str()
            ),
        )
        .with_stage("relay")
        .with_host(host.as_str())
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step("Allow direct IPC access to patmatd.sock, or explicitly enable [relay] for this host in config.toml."));
    }
    if cfg.require_host_signal && host_policy != HostRelayPolicy::ExplicitlyPermitted {
        return Err(PatmatError::new(
            ErrorCode::NotAuthorized,
            format!(
                "host '{}' did not explicitly signal private file-relay permission (require_host_signal = true).",
                host.as_str()
            ),
        )
        .with_stage("relay")
        .with_host(host.as_str())
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false));
    }
    Ok(())
}

/// Constant-time byte slice equality check (avoids timing leaks on bearer tokens & HMAC tags).
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validate that a hex token is exactly `expected_len` lowercase ASCII hex characters.
pub fn is_valid_lowercase_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse and validate that `raw` is strictly a loopback `SocketAddr` (`127.0.0.0/8` or `::1`).
///
/// Rejects `0.0.0.0`, `::`, LAN/public IPs, hostnames, and malformed addresses fail-closed.
pub fn validate_loopback_listen_addr(raw: &str) -> Result<SocketAddr, PatmatError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "network listen address must not be empty; use a loopback address such as 127.0.0.1:0 or [::1]:0",
        )
        .with_stage("loopback_http")
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false));
    }
    let addr: SocketAddr = trimmed.parse().map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "invalid loopback listen address '{trimmed}'; expected literal IP:port such as 127.0.0.1:0 or [::1]:0"
            ),
        )
        .with_stage("loopback_http")
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
    })?;
    if !addr.ip().is_loopback() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "refusing non-loopback network listen address '{trimmed}'; network entry may only bind to loopback (127.0.0.1 or ::1)"
            ),
        )
        .with_stage("loopback_http")
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false));
    }
    Ok(addr)
}

/// Parse an authority (`host` or `host:port` or `[::1]` or `[::1]:port`) ensuring it contains no
/// whitespace, path, query, fragment, userinfo, or non-loopback host.
fn parse_strict_loopback_authority(authority: &str) -> Option<(String, Option<u16>)> {
    if authority.is_empty()
        || authority.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')
        })
    {
        return None;
    }

    let (host_raw, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let ipv6_str = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            None
        } else {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(port_str.parse::<u16>().ok()?)
        };
        let ip: std::net::Ipv6Addr = ipv6_str.parse().ok()?;
        if !ip.is_loopback() {
            return None;
        }
        (format!("[{ip}]"), port)
    } else {
        let (host_part, port) = match authority.rsplit_once(':') {
            Some((h, p)) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                (h, Some(p.parse::<u16>().ok()?))
            }
            None => (authority, None),
        };
        if host_part.eq_ignore_ascii_case("localhost") {
            ("localhost".to_string(), port)
        } else {
            let ip: IpAddr = host_part.parse().ok()?;
            if !ip.is_loopback() || !ip.is_ipv4() {
                return None;
            }
            (ip.to_string(), port)
        }
    };

    Some((host_raw, port_opt))
}

/// Validate a configured `network.allowed_origins` entry: MUST be an exact loopback HTTP/HTTPS
/// origin with no path, query, fragment, or userinfo (e.g. `http://127.0.0.1:8080`,
/// `http://localhost:3000`, `http://[::1]:8080`). Returns the canonical normalized origin string.
pub fn validate_configured_loopback_origin(raw: &str) -> Result<String, PatmatError> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "allowed loopback origin must not be empty or contain whitespace/control characters",
        )
        .with_stage("loopback_http"));
    }
    let Some((scheme, authority)) = raw.split_once("://") else {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("invalid allowed origin '{raw}'; expected http://<loopback-host>[:port]"),
        )
        .with_stage("loopback_http"));
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    if !matches!(scheme_lower.as_str(), "http" | "https") {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("origin scheme '{scheme}' is forbidden; only http/https loopback origins are permitted"),
        )
        .with_stage("loopback_http"));
    }
    let Some((host, port)) = parse_strict_loopback_authority(authority) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("refusing non-loopback or malformed origin '{raw}'"),
        )
        .with_stage("loopback_http"));
    };
    let normalized = match port {
        Some(p) => format!("{scheme_lower}://{host}:{p}"),
        None => format!("{scheme_lower}://{host}"),
    };
    Ok(normalized)
}

/// Validate the HTTP `Host` header against loopback DNS-rebinding attacks.
pub fn validate_loopback_host_header(
    host_header: &str,
    bound_port: u16,
) -> Result<(), PatmatError> {
    let trimmed = host_header.trim();
    let Some((_host, port_opt)) = parse_strict_loopback_authority(trimmed) else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "HTTP Host header is not a valid loopback host",
        )
        .with_stage("loopback_http"));
    };
    match port_opt {
        Some(p) if p == bound_port => Ok(()),
        None if bound_port == 80 => Ok(()),
        _ => Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "HTTP Host header port does not match loopback listener port",
        )
        .with_stage("loopback_http")),
    }
}

/// Validate the HTTP `Origin` header on the loopback network entry.
///
/// Enforces:
/// - `Origin` MUST be present and non-`null` (blocks missing-origin bypass & sandboxed `null` origins).
/// - MUST be a strict loopback origin (`127.0.0.0/8`, `localhost`, or `[::1]`) with NO path,
///   query, fragment, or userinfo.
/// - By default accepts `http://<loopback>:<bound_port>` matching the listener port, plus any
///   exact loopback origin explicitly configured in `extra_allowed_origins`.
pub fn validate_loopback_origin_header(
    origin_header: Option<&str>,
    bound_port: u16,
    extra_allowed_origins: &[String],
) -> Result<(), PatmatError> {
    let Some(raw) = origin_header else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "missing required Origin header on loopback network entry",
        )
        .with_stage("loopback_http"));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "Origin header is empty or null; loopback network entry rejected request",
        )
        .with_stage("loopback_http"));
    }
    let normalized = validate_configured_loopback_origin(trimmed)?;

    // Check explicit extra allowlist (each entry re-validated as loopback).
    for allowed in extra_allowed_origins {
        if let Ok(norm_allowed) = validate_configured_loopback_origin(allowed) {
            if norm_allowed == normalized {
                return Ok(());
            }
        }
    }

    // Default self-origin rule: `http://<loopback>:<bound_port>`.
    if let Some(authority) = normalized.strip_prefix("http://") {
        if let Some((_host, Some(port))) = parse_strict_loopback_authority(authority) {
            if port == bound_port {
                return Ok(());
            }
        }
    }

    Err(PatmatError::new(
        ErrorCode::AuthDenied,
        "Origin header is not an allowed loopback origin for this listener",
    )
    .with_stage("loopback_http"))
}

/// Validate an HTTP `Authorization: Bearer <token>` header in constant time.
pub fn validate_bearer_token(
    auth_header: Option<&str>,
    expected_token: &str,
) -> Result<(), PatmatError> {
    let Some(raw) = auth_header else {
        return Err(
            PatmatError::new(ErrorCode::AuthDenied, "missing Authorization bearer token")
                .with_stage("loopback_http"),
        );
    };
    let trimmed = raw.trim();
    let Some((scheme, token)) = trimmed.split_once(' ') else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "malformed Authorization header; expected Bearer token",
        )
        .with_stage("loopback_http"));
    };
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.contains(' ') {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "malformed Authorization header; expected Bearer token",
        )
        .with_stage("loopback_http"));
    }
    if !is_valid_lowercase_hex(expected_token, 64)
        || !is_valid_lowercase_hex(token, 64)
        || !constant_time_eq_bytes(token.as_bytes(), expected_token.as_bytes())
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "invalid bearer token for loopback network entry",
        )
        .with_stage("loopback_http"));
    }
    Ok(())
}

/// Published private `0600` daemon relay descriptor (`relay/relay.json`).
///
/// Created ONLY when `[relay].enabled = true` and removed on daemon stop.
/// `mac_key_hex` is a fresh per-daemon-incarnation 256-bit CSPRNG secret, never persisted to
/// SQLite or logs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayDescriptor {
    pub version: u32,
    pub daemon_id: String,
    pub daemon_version: String,
    pub schema_version: i64,
    pub daemon_pid: u32,
    pub generation: u64,
    pub allowed_hosts: Vec<HostKind>,
    pub max_frame_bytes: usize,
    pub max_request_bytes: usize,
    pub default_ttl_ms: i64,
    pub max_ttl_ms: i64,
    pub capabilities: Vec<String>,
    pub mac_key_hex: String,
}

/// Private file-relay request envelope written atomically to `relay/requests/<relay_id>.req.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayRequestEnvelope {
    pub version: u32,
    pub relay_id: String,
    pub nonce: String,
    pub daemon_id: String,
    pub client_kind: String,
    pub method: String,
    pub host: HostKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pane_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_endpoint: Option<String>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub params: Value,
    /// Lowercase hex HMAC-SHA256 over [`relay_request_signing_input`].
    pub auth_mac: String,
}

/// Private file-relay response envelope written atomically to `relay/responses/<relay_id>.resp.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayResponseEnvelope {
    pub version: u32,
    pub relay_id: String,
    pub nonce: String,
    pub daemon_id: String,
    pub created_at_ms: i64,
    pub response: Value,
    /// Lowercase hex HMAC-SHA256 over [`relay_response_signing_input`].
    pub auth_mac: String,
}

/// Canonical domain-separated signing input for a [`RelayRequestEnvelope`].
///
/// Binds every security-sensitive header field plus the exact SHA-256 hex digest of `params` so
/// any tampering, method substitution, host/pane spoofing, or expiry extension breaks verification.
pub fn relay_request_signing_input(req: &RelayRequestEnvelope, params_sha256_hex: &str) -> Vec<u8> {
    format!(
        "patmat-relay-req-v1\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
        req.version,
        req.relay_id,
        req.nonce,
        req.daemon_id,
        req.client_kind,
        req.method,
        req.host.as_str(),
        req.pane_id.as_deref().unwrap_or(""),
        req.session_endpoint.as_deref().unwrap_or(""),
        req.created_at_ms,
        req.expires_at_ms,
        params_sha256_hex,
    )
    .into_bytes()
}

/// Canonical domain-separated signing input for a [`RelayResponseEnvelope`].
pub fn relay_response_signing_input(
    resp: &RelayResponseEnvelope,
    response_sha256_hex: &str,
) -> Vec<u8> {
    format!(
        "patmat-relay-resp-v1\0{}\0{}\0{}\0{}\0{}\0{}",
        resp.version,
        resp.relay_id,
        resp.nonce,
        resp.daemon_id,
        resp.created_at_ms,
        response_sha256_hex,
    )
    .into_bytes()
}

/// Validate static structural invariants of a [`RelayRequestEnvelope`] (version, ID/nonce format,
/// expiry & skew window). Does not verify HMAC or live replay state.
pub fn validate_relay_request_timing_and_ids(
    req: &RelayRequestEnvelope,
    now_ms: i64,
    max_ttl_ms: i64,
) -> Result<(), PatmatError> {
    if req.version != RELAY_PROTOCOL_VERSION {
        return Err(PatmatError::new(
            ErrorCode::ProtocolMismatch,
            format!(
                "unsupported private file-relay protocol version {} (expected {RELAY_PROTOCOL_VERSION})",
                req.version
            ),
        )
        .with_stage("relay"));
    }
    if !is_id(IdKind::Relay, &req.relay_id) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "malformed private file-relay request id",
        )
        .with_stage("relay"));
    }
    if !is_valid_lowercase_hex(&req.nonce, 32) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "malformed private file-relay request nonce",
        )
        .with_stage("relay"));
    }
    if !is_id(IdKind::Daemon, &req.daemon_id) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "malformed daemon_id in private file-relay request",
        )
        .with_stage("relay"));
    }
    if req.expires_at_ms <= req.created_at_ms {
        return Err(PatmatError::new(
            ErrorCode::RequestExpired,
            "private file-relay request has non-positive validity window",
        )
        .with_stage("relay"));
    }
    let ttl_ms = req.expires_at_ms.saturating_sub(req.created_at_ms);
    let ceiling_ms = max_ttl_ms.min((MAX_RELAY_WAIT_TTL_SECS * 1000) as i64);
    if ttl_ms > ceiling_ms {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "private file-relay request TTL {ttl_ms}ms exceeds maximum allowed {ceiling_ms}ms"
            ),
        )
        .with_stage("relay"));
    }
    if req.created_at_ms > now_ms.saturating_add(MAX_RELAY_CLOCK_SKEW_MS) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "private file-relay request created_at_ms is too far in the future",
        )
        .with_stage("relay"));
    }
    if now_ms > req.expires_at_ms {
        return Err(PatmatError::new(
            ErrorCode::RequestExpired,
            "private file-relay request has expired",
        )
        .with_stage("relay"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_channel_only_allows_management_on_direct_ipc() {
        assert!(TransportChannel::DirectIpc.allows_management());
        assert!(!TransportChannel::PrivateFileRelay.allows_management());
        assert!(!TransportChannel::LoopbackHttp.allows_management());
    }

    #[test]
    fn relay_permission_defaults_closed_and_honors_host_veto() {
        let default_cfg = RelayConfig::default();
        assert_eq!(
            evaluate_relay_permission(&default_cfg, HostKind::Herdr, HostRelayPolicy::Unspecified)
                .unwrap_err()
                .code,
            ErrorCode::NotAuthorized
        );
        assert_eq!(
            evaluate_relay_permission(
                &default_cfg,
                HostKind::Herdr,
                HostRelayPolicy::ExplicitlyPermitted
            )
            .unwrap_err()
            .code,
            ErrorCode::NotAuthorized
        );

        let herdr_only = RelayConfig {
            enabled: true,
            allowed_hosts: vec![HostKind::Herdr],
            ..RelayConfig::default()
        };
        assert!(
            evaluate_relay_permission(&herdr_only, HostKind::Herdr, HostRelayPolicy::Unspecified)
                .is_ok()
        );
        assert_eq!(
            evaluate_relay_permission(&herdr_only, HostKind::Hc, HostRelayPolicy::Unspecified)
                .unwrap_err()
                .code,
            ErrorCode::NotAuthorized
        );
        // Host veto overrides enabled config.
        assert_eq!(
            evaluate_relay_permission(
                &herdr_only,
                HostKind::Herdr,
                HostRelayPolicy::ExplicitlyForbidden
            )
            .unwrap_err()
            .code,
            ErrorCode::NotAuthorized
        );

        // Strict require_host_signal requires ExplicitlyPermitted.
        let strict_cfg = RelayConfig {
            enabled: true,
            allowed_hosts: vec![HostKind::Herdr],
            require_host_signal: true,
            ..RelayConfig::default()
        };
        assert_eq!(
            evaluate_relay_permission(&strict_cfg, HostKind::Herdr, HostRelayPolicy::Unspecified)
                .unwrap_err()
                .code,
            ErrorCode::NotAuthorized
        );
        assert!(
            evaluate_relay_permission(
                &strict_cfg,
                HostKind::Herdr,
                HostRelayPolicy::ExplicitlyPermitted
            )
            .is_ok()
        );
    }

    #[test]
    fn loopback_listen_addr_rejects_all_non_loopback_targets() {
        assert!(validate_loopback_listen_addr("127.0.0.1:0").is_ok());
        assert!(validate_loopback_listen_addr("127.0.0.1:18765").is_ok());
        assert!(validate_loopback_listen_addr("[::1]:0").is_ok());
        assert!(validate_loopback_listen_addr("[::1]:18765").is_ok());

        for bad in [
            "",
            "0.0.0.0:8080",
            "[::]:8080",
            "192.168.1.5:8080",
            "10.0.0.1:8080",
            "8.8.8.8:8080",
            "localhost:8080",
            "evil.example:8080",
        ] {
            assert!(
                validate_loopback_listen_addr(bad).is_err(),
                "non-loopback or invalid listen addr must be rejected: {bad}"
            );
        }
    }

    #[test]
    fn loopback_host_and_origin_headers_reject_rebinding_and_spoofing() {
        assert!(validate_loopback_host_header("127.0.0.1:4321", 4321).is_ok());
        assert!(validate_loopback_host_header("localhost:4321", 4321).is_ok());
        assert!(validate_loopback_host_header("[::1]:4321", 4321).is_ok());
        for bad_host in [
            "",
            "evil.example:4321",
            "127.0.0.1:9999",
            "127.0.0.1.evil.example:4321",
            "127.0.0.1@evil.example:4321",
            "0.0.0.0:4321",
            "localhost",
        ] {
            assert!(
                validate_loopback_host_header(bad_host, 4321).is_err(),
                "bad Host must be rejected: {bad_host}"
            );
        }

        assert!(validate_loopback_origin_header(Some("http://127.0.0.1:4321"), 4321, &[]).is_ok());
        assert!(validate_loopback_origin_header(Some("http://localhost:4321"), 4321, &[]).is_ok());
        assert!(validate_loopback_origin_header(Some("http://[::1]:4321"), 4321, &[]).is_ok());

        let extra = vec!["http://localhost:3000".to_string()];
        assert!(
            validate_loopback_origin_header(Some("http://localhost:3000"), 4321, &extra).is_ok()
        );
        // Cross-port localhost without explicit allowlist is rejected.
        assert!(validate_loopback_origin_header(Some("http://localhost:3000"), 4321, &[]).is_err());

        for bad_origin in [
            None,
            Some(""),
            Some("null"),
            Some("https://evil.example"),
            Some("http://evil.example:4321"),
            Some("http://127.0.0.1.evil.example:4321"),
            Some("http://127.0.0.1@evil.example:4321"),
            Some("http://127.0.0.1:4321/path"),
            Some("http://127.0.0.1:4321?q=1"),
            Some("file:///etc/passwd"),
            Some("javascript:alert(1)"),
            Some("https://127.0.0.1:4321"),
        ] {
            assert!(
                validate_loopback_origin_header(bad_origin, 4321, &[]).is_err(),
                "bad Origin must be rejected: {bad_origin:?}"
            );
        }
    }

    #[test]
    fn bearer_token_validation_enforces_exact_64_hex_constant_time() {
        let tok = "a".repeat(64);
        let hdr = format!("Bearer {tok}");
        assert!(validate_bearer_token(Some(&hdr), &tok).is_ok());
        assert!(validate_bearer_token(Some(&format!("bearer {tok}")), &tok).is_ok());

        assert!(validate_bearer_token(None, &tok).is_err());
        assert!(validate_bearer_token(Some("Basic abc"), &tok).is_err());
        assert!(validate_bearer_token(Some(&format!("Bearer {}", "b".repeat(64))), &tok).is_err());
        assert!(validate_bearer_token(Some(&format!("Bearer {tok} extra")), &tok).is_err());
        assert!(validate_bearer_token(Some("Bearer short"), &tok).is_err());
    }

    #[test]
    fn relay_request_timing_rejects_expired_future_and_oversized_ttl() {
        let base = RelayRequestEnvelope {
            version: RELAY_PROTOCOL_VERSION,
            relay_id: "rly_0123456789abcdef0123456789abcdef".into(),
            nonce: "fedcba9876543210fedcba9876543210".into(),
            daemon_id: "d_0123456789abcdef0123456789abcdef".into(),
            client_kind: "cli".into(),
            method: "who".into(),
            host: HostKind::Herdr,
            pane_id: Some("w1:p1".into()),
            session_endpoint: None,
            created_at_ms: 100_000,
            expires_at_ms: 130_000,
            params: Value::Object(Default::default()),
            auth_mac: "0".repeat(64),
        };
        assert!(validate_relay_request_timing_and_ids(&base, 110_000, 60_000).is_ok());

        // Expired
        assert_eq!(
            validate_relay_request_timing_and_ids(&base, 130_001, 60_000)
                .unwrap_err()
                .code,
            ErrorCode::RequestExpired
        );
        // Too far in future
        assert_eq!(
            validate_relay_request_timing_and_ids(&base, 90_000, 60_000)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        // TTL exceeds max
        let mut too_long = base.clone();
        too_long.expires_at_ms = 200_000;
        assert_eq!(
            validate_relay_request_timing_and_ids(&too_long, 110_000, 60_000)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
        // Bad relay_id
        let mut bad_id = base;
        bad_id.relay_id = "op_0123456789abcdef0123456789abcdef".into();
        assert_eq!(
            validate_relay_request_timing_and_ids(&bad_id, 110_000, 60_000)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
    }

    #[test]
    fn relay_permission_preserves_tri_state_policy_matrix_for_both_hosts() {
        for host in [HostKind::Herdr, HostKind::Hc] {
            let other = match host {
                HostKind::Herdr => HostKind::Hc,
                HostKind::Hc => HostKind::Herdr,
            };

            let cfg_relaxed = RelayConfig {
                enabled: true,
                allowed_hosts: vec![host],
                require_host_signal: false,
                ..RelayConfig::default()
            };
            // Unspecified and ExplicitlyPermitted are allowed when host is allowlisted and
            // require_host_signal = false.
            assert!(
                evaluate_relay_permission(&cfg_relaxed, host, HostRelayPolicy::Unspecified).is_ok()
            );
            assert!(
                evaluate_relay_permission(&cfg_relaxed, host, HostRelayPolicy::ExplicitlyPermitted)
                    .is_ok()
            );
            // ExplicitlyForbidden ALWAYS vetoes with `not_authorized`, stage `relay`, retry_safe=false.
            let veto_err =
                evaluate_relay_permission(&cfg_relaxed, host, HostRelayPolicy::ExplicitlyForbidden)
                    .unwrap_err();
            assert_eq!(veto_err.code, ErrorCode::NotAuthorized);
            assert_eq!(veto_err.stage.as_deref(), Some("relay"));
            assert_eq!(veto_err.host.as_deref(), Some(host.as_str()));
            assert!(!veto_err.retry_safe);

            // Non-allowlisted host is denied even if ExplicitlyPermitted.
            for policy in [
                HostRelayPolicy::Unspecified,
                HostRelayPolicy::ExplicitlyPermitted,
                HostRelayPolicy::ExplicitlyForbidden,
            ] {
                assert_eq!(
                    evaluate_relay_permission(&cfg_relaxed, other, policy)
                        .unwrap_err()
                        .code,
                    ErrorCode::NotAuthorized
                );
            }

            // Strict config (`require_host_signal = true`): only ExplicitlyPermitted passes;
            // Unspecified and ExplicitlyForbidden both return NotAuthorized.
            let cfg_strict = RelayConfig {
                enabled: true,
                allowed_hosts: vec![host],
                require_host_signal: true,
                ..RelayConfig::default()
            };
            assert!(
                evaluate_relay_permission(&cfg_strict, host, HostRelayPolicy::ExplicitlyPermitted)
                    .is_ok()
            );
            assert_eq!(
                evaluate_relay_permission(&cfg_strict, host, HostRelayPolicy::Unspecified)
                    .unwrap_err()
                    .code,
                ErrorCode::NotAuthorized
            );
            assert_eq!(
                evaluate_relay_permission(&cfg_strict, host, HostRelayPolicy::ExplicitlyForbidden)
                    .unwrap_err()
                    .code,
                ErrorCode::NotAuthorized
            );
        }
    }
}
