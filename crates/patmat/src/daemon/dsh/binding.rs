//! Host-bound identity, verification, and ordinary-MCP specification for `dsh --profile acp`
//! (Issue #15; Codex ruling #83 Part 3 §8.2–§8.4).
//!
//! Hard invariants enforced here:
//! - Every `dsh` instance MUST bind simultaneously to a real host terminal (`host`, canonical
//!   `endpoint`, `host_generation`, `session_name`, `workspace_session_id`, `pane_id`), verified
//!   wrapper PID + start time, verified child `dsh` PID + start time, verified executable/profile,
//!   ACP transport generation, ACP `sessionId`, and daemon `instance_id`.
//! - Detached host-less subprocesses CANNOT fake a pane.
//! - Only ordinary `patmat-rs mcp` is ever mounted via ACP `session/new` `params.mcpServers`
//!   (NEVER `--manage`, NEVER desktop credentials, NEVER profile edits).
//! - Environment variables are address claims only; ordinary caller provenance MUST be verified
//!   via kernel process ancestry (`peer_pid` descendant of `dsh_pid`).

use std::path::Path;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::{CallerClaims, HostKind, Incarnation, is_shell_name};
use patmat_host::HostAgent;
use patmat_host::process::{is_process_descendant, process_start_time_and_ppid};
use patmat_proto::ClientKind;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Canonical lookup key for a daemon-held `dsh` ACP binding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BindingKey {
    pub host: HostKind,
    pub endpoint: String,
    pub pane_id: String,
}

impl BindingKey {
    pub fn new(host: HostKind, endpoint: &str, pane_id: &str) -> Self {
        BindingKey {
            host,
            endpoint: normalize_endpoint(endpoint),
            pane_id: pane_id.to_string(),
        }
    }
}

/// Normalize a host socket/endpoint path for stable comparison across macOS `/tmp` vs `/private/tmp`.
pub fn normalize_endpoint(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "default" {
        return trimmed.to_string();
    }
    if let Ok(canon) = std::fs::canonicalize(trimmed) {
        return canon.to_string_lossy().into_owned();
    }
    #[cfg(target_os = "macos")]
    if let Some(rest) = trimmed.strip_prefix("/tmp/") {
        return format!("/private/tmp/{rest}");
    }
    trimmed.to_string()
}

/// Full daemon-verified host binding for one live `dsh --profile acp` instance (ruling #83 §8.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshHostBinding {
    pub host: HostKind,
    pub endpoint: String,
    pub host_generation: String,
    pub session_name: String,
    pub workspace_session_id: String,
    pub pane_id: String,
    pub full_name: String,
    pub short_label: Option<String>,
    pub role: Option<String>,
    pub doing: Option<String>,
    pub cwd: String,
    pub wrapper_pid: u32,
    pub wrapper_start_us: u64,
    pub dsh_pid: u32,
    pub dsh_start_us: u64,
    pub executable: String,
    pub profile: String,
    pub transport_gen: u64,
    pub acp_session_id: String,
    pub instance_id: String,
    pub incarnation: Incarnation,
}

impl DshHostBinding {
    /// Construct the deterministic incarnation value binding transport generation, ACP sessionId,
    /// and verified `dsh` process PID + creation timestamp.
    pub fn make_incarnation(
        transport_gen: u64,
        acp_session_id: &str,
        dsh_pid: u32,
        dsh_start_us: u64,
    ) -> Incarnation {
        Incarnation {
            kind: "dsh_acp".to_string(),
            value: format!("v1:{transport_gen}:{acp_session_id}:{dsh_pid}:{dsh_start_us}"),
            source: "daemon:dsh_acp".to_string(),
        }
    }

    pub fn key(&self) -> BindingKey {
        BindingKey::new(self.host, &self.endpoint, &self.pane_id)
    }

    /// Project this verified binding into a baseline-compatible [`HostAgent`] for `who`, `ask`,
    /// `reply`, `tell`, `card`, and management `list_agents`.
    ///
    /// Never fakes `reported=true`; marks `channel="dsh_acp"` so delivery gates always route
    /// exclusively through the Daemon-held ACP transport.
    pub fn to_host_agent(&self, status: &str, state_change_seq: u64) -> HostAgent {
        let mut tokens = Map::new();
        tokens.insert("name".into(), Value::String(self.full_name.clone()));
        if let Some(ref s) = self.short_label {
            if !s.is_empty() {
                tokens.insert("short".into(), Value::String(s.clone()));
            }
        }
        if let Some(ref r) = self.role {
            if !r.is_empty() {
                tokens.insert("role".into(), Value::String(r.clone()));
            }
        }
        if let Some(ref d) = self.doing {
            if !d.is_empty() {
                tokens.insert("doing".into(), Value::String(d.clone()));
            }
        }

        let raw = json!({
            "pane_id": self.pane_id,
            "name": self.full_name,
            "agent": "dsh",
            "agent_status": status,
            "cwd": self.cwd,
            "tab_id": Value::Null,
            "state_change_seq": state_change_seq,
            "terminal_title_stripped": Value::Null,
            "listed": true,
            "channel": "dsh_acp",
            "acp_session_id": self.acp_session_id,
            "tokens": Value::Object(tokens),
        });

        HostAgent {
            pane_id: self.pane_id.clone(),
            name: Some(self.full_name.clone()),
            kind: "dsh".to_string(),
            status: status.to_string(),
            incarnation: Some(self.incarnation.clone()),
            listed: true,
            identity_verified: true,
            delivery_eligible: true,
            raw,
        }
    }
}

/// Live host observation captured when re-verifying a `dsh` binding against `herdr` or `hc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveHostProbe {
    pub host: HostKind,
    pub endpoint: String,
    pub host_generation: String,
    pub pane_id: String,
    pub is_live: bool,
    pub foreground_name: Option<String>,
    pub foreground_pids: Vec<u32>,
    pub terminal_pid: Option<u32>,
}

/// Strict allowlist for `dsh` launch argv (ruling #83 §8.3: fixed allowlist, zero arbitrary shell).
pub fn validate_dsh_launch_argv(
    executable: &Path,
    profile: &str,
) -> Result<Vec<String>, PatmatError> {
    if !executable.is_absolute() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "dsh executable path must be absolute: {}",
                executable.display()
            ),
        )
        .with_stage("dsh"));
    }
    if profile != "acp" {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("dsh adapter only permits profile \"acp\" (got {profile:?})"),
        )
        .with_stage("dsh"));
    }
    Ok(vec!["--profile".to_string(), "acp".to_string()])
}

/// Environment variable names that MUST NEVER be injected into an ordinary `dsh` MCP server
/// (ruling #83 §8.4: no management credentials, no cross-host leakage).
const FORBIDDEN_MCP_ENV_PREFIXES: &[&str] = &["PATMAT_MANAGE", "PATMAT_DESKTOP", "PATMAT_CRED"];

/// Construct the ACP `session/new` `params.mcpServers` entry mounting ONLY ordinary `patmat-rs mcp`
/// with minimal host-scoped addressing claims (ruling #83 §8.4).
///
/// Follows `@deepseek-ai/dsh-acp` `resolveMcpConfigs` (`dsh-acp/lib/index.js:227-241`):
/// - No `"type"` property (signifies stdio transport)
/// - Absolute `"command"` pointing to `patmat-rs`
/// - `"args": ["mcp"]` (strictly ordinary MCP; never `--manage`)
/// - `"env": [{ "name": ..., "value": ... }]` with host-specific addressing only
pub fn build_ordinary_mcp_server_spec(
    patmat_bin: &Path,
    host: HostKind,
    endpoint: &str,
    pane_id: &str,
    extra_test_env: &[(String, String)],
) -> Result<Value, PatmatError> {
    if !patmat_bin.is_absolute() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "patmat executable for ACP MCP mount must be absolute: {}",
                patmat_bin.display()
            ),
        )
        .with_stage("dsh"));
    }
    if pane_id.trim().is_empty() || pane_id.contains('\0') {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "pane_id for ACP MCP mount must be non-empty",
        )
        .with_stage("dsh"));
    }

    let mut env_entries: Vec<Value> = Vec::new();
    match host {
        HostKind::Herdr => {
            env_entries.push(json!({ "name": "HERDR_ENV", "value": "1" }));
            env_entries.push(json!({ "name": "HERDR_PANE_ID", "value": pane_id }));
            if !endpoint.is_empty() && endpoint != "default" {
                env_entries.push(json!({ "name": "HERDR_SOCKET_PATH", "value": endpoint }));
            }
        }
        HostKind::Hc => {
            // Explicitly do NOT set HERDR_ENV for hc terminals (ruling #83 §8.4).
            env_entries.push(json!({ "name": "HC_TERMINAL_ID", "value": pane_id }));
            if !endpoint.is_empty() && endpoint != "default" {
                env_entries.push(json!({ "name": "HC_TERMINAL_SOCKET", "value": endpoint }));
            }
        }
    }

    for (k, v) in extra_test_env {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid MCP env entry {k:?}"),
            )
            .with_stage("dsh"));
        }
        // Reject cross-host env injection or management credential leakage.
        if host == HostKind::Hc && k.starts_with("HERDR_") {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("hc MCP server spec must not inherit {k}"),
            )
            .with_stage("dsh"));
        }
        if host == HostKind::Herdr && k.starts_with("HC_") {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("herdr MCP server spec must not inherit {k}"),
            )
            .with_stage("dsh"));
        }
        if FORBIDDEN_MCP_ENV_PREFIXES.iter().any(|p| k.starts_with(p)) {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("ordinary MCP server spec must not carry management env {k}"),
            )
            .with_stage("dsh"));
        }
        env_entries.push(json!({ "name": k, "value": v }));
    }

    Ok(json!({
        "name": "patmat",
        "command": patmat_bin.to_string_lossy(),
        "args": ["mcp"],
        "env": env_entries,
    }))
}

/// Verify kernel process identity and parent-child relationship for both the terminal wrapper and
/// the child `dsh` process (catches PID reuse and lingering wrappers after `dsh` exits).
pub fn verify_process_binding(binding: &DshHostBinding) -> Result<(), PatmatError> {
    let Some((w_start, _w_ppid)) = process_start_time_and_ppid(binding.wrapper_pid as i32) else {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "dsh wrapper pid {} on {} is no longer running",
                binding.wrapper_pid, binding.pane_id
            ),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    };
    if w_start != binding.wrapper_start_us {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "dsh wrapper pid {} start time changed (PID reuse detected)",
                binding.wrapper_pid
            ),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }

    let Some((d_start, d_ppid)) = process_start_time_and_ppid(binding.dsh_pid as i32) else {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "dsh process pid {} on {} has exited",
                binding.dsh_pid, binding.pane_id
            ),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    };
    if d_start != binding.dsh_start_us {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "dsh process pid {} start time changed (PID reuse detected)",
                binding.dsh_pid
            ),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }
    if d_ppid != binding.wrapper_pid as i32 {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "dsh process pid {} is no longer a direct child of wrapper pid {}",
                binding.dsh_pid, binding.wrapper_pid
            ),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }
    Ok(())
}

/// Verify a live host terminal probe matches the bound `dsh` instance and has NOT returned to a
/// plain shell or been replaced (ruling #83 §8.3).
pub fn verify_host_terminal_probe(
    binding: &DshHostBinding,
    probe: &LiveHostProbe,
) -> Result<(), PatmatError> {
    if probe.host != binding.host {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "host mismatch for dsh binding on {}: expected {}, got {}",
                binding.pane_id,
                binding.host.as_str(),
                probe.host.as_str()
            ),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }
    if normalize_endpoint(&probe.endpoint) != normalize_endpoint(&binding.endpoint) {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!("endpoint mismatch for dsh binding on {}", binding.pane_id),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }
    if probe.host_generation != binding.host_generation {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "host generation changed for dsh binding on {} ({} -> {})",
                binding.pane_id, binding.host_generation, probe.host_generation
            ),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }
    if probe.pane_id != binding.pane_id {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "pane mismatch for dsh binding: expected {}, got {}",
                binding.pane_id, probe.pane_id
            ),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }
    if !probe.is_live {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!("host terminal {} is no longer live", binding.pane_id),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }
    if let Some(fg) = probe.foreground_name.as_deref().filter(|s| !s.is_empty()) {
        if is_shell_name(fg) {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "host terminal {} returned to plain shell ({fg}); dsh binding revoked",
                    binding.pane_id
                ),
            )
            .with_stage("identity")
            .with_host(binding.host.as_str()));
        }
    }

    // Confirm the bound wrapper/dsh PID actually lives inside the host terminal's process tree!
    // (Prevents a detached host-less ACP subprocess from impersonating a real terminal pane.)
    let pid_matches = probe.foreground_pids.iter().any(|&p| {
        p == binding.wrapper_pid
            || p == binding.dsh_pid
            || is_process_descendant(binding.wrapper_pid as i32, p as i32)
            || is_process_descendant(binding.dsh_pid as i32, p as i32)
            || is_process_descendant(p as i32, binding.wrapper_pid as i32)
    }) || probe.terminal_pid.is_some_and(|tpid| {
        tpid == binding.wrapper_pid
            || tpid == binding.dsh_pid
            || is_process_descendant(binding.wrapper_pid as i32, tpid as i32)
            || is_process_descendant(binding.dsh_pid as i32, tpid as i32)
    });

    if !pid_matches {
        return Err(PatmatError::new(
            ErrorCode::StaleInstance,
            format!(
                "dsh process (wrapper={}, dsh={}) is not associated with live host terminal {}",
                binding.wrapper_pid, binding.dsh_pid, binding.pane_id
            ),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }

    Ok(())
}

/// Verify that an IPC caller claiming a `dsh` pane genuinely originates from that `dsh` instance
/// (ruling #83 §8.3–§8.4: env vars and `client_kind` NEVER establish caller authority; rulings Q5).
pub fn verify_caller_provenance(
    binding: &DshHostBinding,
    claims: &CallerClaims,
    peer_pid: Option<u32>,
    _client_kind: ClientKind,
) -> Result<(), PatmatError> {
    if claims.host != Some(binding.host) {
        return Err(PatmatError::new(
            ErrorCode::IdentityUnverified,
            "claimed host does not match bound dsh instance",
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }
    if claims.pane_id.as_deref() != Some(binding.pane_id.as_str()) {
        return Err(PatmatError::new(
            ErrorCode::IdentityUnverified,
            "claimed pane_id does not match bound dsh instance",
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }
    let claimed_ep = match binding.host {
        HostKind::Herdr => claims.socket_path.as_deref(),
        HostKind::Hc => claims.hc_terminal_socket.as_deref(),
    };
    if let Some(ep) = claimed_ep.filter(|s| !s.is_empty()) {
        if normalize_endpoint(ep) != normalize_endpoint(&binding.endpoint) {
            return Err(PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("claimed endpoint {ep} does not match bound dsh endpoint"),
            )
            .with_stage("identity")
            .with_host(binding.host.as_str()));
        }
    }
    if let (Some(claimed_pid), Some(actual_pid)) = (claims.pid, peer_pid) {
        if claimed_pid != actual_pid {
            return Err(PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!("claimed caller pid {claimed_pid} does not match peer pid {actual_pid}"),
            )
            .with_stage("identity")
            .with_host(binding.host.as_str()));
        }
    }

    // Unconditionally require kernel-verified process ancestry under the bound `dsh` process for
    // EVERY `client_kind` (rulings Q5: `client_kind` never grants authority; MF-01).
    let Some(actual_pid) = peer_pid else {
        return Err(PatmatError::new(
            ErrorCode::IdentityUnverified,
            "cannot verify kernel peer pid for dsh caller provenance",
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    };
    let is_child = actual_pid == binding.dsh_pid
        || is_process_descendant(actual_pid as i32, binding.dsh_pid as i32);
    if !is_child {
        return Err(PatmatError::new(
            ErrorCode::IdentityUnverified,
            format!(
                "caller pid {actual_pid} is not a descendant of bound dsh pid {} on {}; env claims alone do not grant identity",
                binding.dsh_pid, binding.pane_id
            ),
        )
        .with_stage("identity")
        .with_host(binding.host.as_str()));
    }

    Ok(())
}

/// Extract foreground process PIDs and foreground process name from `herdr pane process-info` JSON.
pub fn parse_herdr_process_info(val: &Value) -> (Option<String>, Vec<u32>, Option<u32>) {
    let root = val
        .pointer("/result/process_info")
        .or_else(|| val.get("process_info"))
        .or_else(|| val.get("result"))
        .unwrap_or(val);
    let mut pids = Vec::new();
    let mut fg_name: Option<String> = None;

    if let Some(arr) = root
        .get("foreground_processes")
        .and_then(Value::as_array)
        .or_else(|| root.get("processes").and_then(Value::as_array))
    {
        for entry in arr {
            if fg_name.is_none() {
                if let Some(n) = entry
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    fg_name = Some(n.to_string());
                }
            }
            if let Some(pid) = entry
                .get("pid")
                .and_then(Value::as_u64)
                .filter(|&p| p > 0 && p <= u32::MAX as u64)
            {
                pids.push(pid as u32);
            }
        }
    }

    if fg_name.is_none() {
        fg_name = root
            .get("foreground_process")
            .and_then(|f| f.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }
    if let Some(p) = root
        .get("foreground_process")
        .and_then(|f| f.get("pid"))
        .and_then(Value::as_u64)
        .filter(|&p| p > 0 && p <= u32::MAX as u64)
    {
        pids.push(p as u32);
    }

    let term_pid = root
        .get("shell_pid")
        .or_else(|| root.get("pid"))
        .or_else(|| root.get("pty_pid"))
        .and_then(Value::as_u64)
        .filter(|&p| p > 0 && p <= u32::MAX as u64)
        .map(|p| p as u32);

    (fg_name, pids, term_pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sample_abs_dsh() -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(r"C:\opt\dsh\dsh.exe")
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/opt/homebrew/bin/dsh")
        }
    }

    fn sample_abs_patmat() -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(r"C:\Program Files\patmat\patmat-rs.exe")
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/usr/local/bin/patmat-rs")
        }
    }

    #[test]
    fn validates_strict_acp_launch_argv_and_rejects_arbitrary_profiles() {
        let dsh = sample_abs_dsh();
        let ok = validate_dsh_launch_argv(&dsh, "acp").unwrap();
        assert_eq!(ok, vec!["--profile", "acp"]);

        assert!(validate_dsh_launch_argv(Path::new("dsh"), "acp").is_err());
        assert!(validate_dsh_launch_argv(&dsh, "web").is_err());
        assert!(validate_dsh_launch_argv(&dsh, "headless").is_err());
    }

    #[test]
    fn parses_real_herdr_095_nested_process_info_envelope() {
        let payload = json!({
            "id": "cli:pane:process_info",
            "result": {
                "process_info": {
                    "foreground_process_group_id": 95147,
                    "foreground_processes": [
                        {
                            "argv": ["patmat-rs", "dsh-bridge"],
                            "argv0": "patmat-rs",
                            "cmdline": "patmat-rs dsh-bridge",
                            "cwd": "/private/tmp",
                            "name": "patmat-rs",
                            "pid": 95147
                        }
                    ],
                    "pane_id": "w1:p1",
                    "shell_pid": 95134
                },
                "type": "pane_process_info"
            }
        });
        let (fg_name, pids, shell_pid) = parse_herdr_process_info(&payload);
        assert_eq!(fg_name.as_deref(), Some("patmat-rs"));
        assert_eq!(pids, vec![95147]);
        assert_eq!(shell_pid, Some(95134));
    }

    #[test]
    fn builds_ordinary_mcp_spec_without_manage_or_cross_host_leak() {
        let patmat_bin = sample_abs_patmat();
        let herdr_spec = build_ordinary_mcp_server_spec(
            &patmat_bin,
            HostKind::Herdr,
            "/private/tmp/herdr.sock",
            "w1:p1",
            &[],
        )
        .unwrap();
        assert!(herdr_spec.get("type").is_none());
        assert_eq!(herdr_spec["name"], "patmat");
        assert_eq!(herdr_spec["command"], patmat_bin.to_string_lossy().as_ref());
        assert_eq!(herdr_spec["args"], json!(["mcp"]));
        let env = herdr_spec["env"].as_array().unwrap();
        assert!(
            env.iter()
                .any(|e| e["name"] == "HERDR_ENV" && e["value"] == "1")
        );
        assert!(
            env.iter()
                .any(|e| e["name"] == "HERDR_PANE_ID" && e["value"] == "w1:p1")
        );
        assert!(
            !env.iter()
                .any(|e| e["name"].as_str().unwrap_or("").starts_with("HC_"))
        );

        let hc_spec = build_ordinary_mcp_server_spec(
            &patmat_bin,
            HostKind::Hc,
            "/private/tmp/hc.sock",
            "t1",
            &[],
        )
        .unwrap();
        assert!(hc_spec.get("type").is_none());
        let hc_env = hc_spec["env"].as_array().unwrap();
        assert!(
            hc_env
                .iter()
                .any(|e| e["name"] == "HC_TERMINAL_ID" && e["value"] == "t1")
        );
        assert!(
            hc_env
                .iter()
                .any(|e| e["name"] == "HC_TERMINAL_SOCKET" && e["value"] == "/private/tmp/hc.sock")
        );
        assert!(
            !hc_env
                .iter()
                .any(|e| e["name"].as_str().unwrap_or("").starts_with("HERDR_"))
        );

        // Cross-host env and management credentials must be rejected.
        assert!(
            build_ordinary_mcp_server_spec(
                &patmat_bin,
                HostKind::Hc,
                "default",
                "t1",
                &[("HERDR_ENV".into(), "1".into())],
            )
            .is_err()
        );
        assert!(
            build_ordinary_mcp_server_spec(
                &patmat_bin,
                HostKind::Herdr,
                "/private/tmp/herdr.sock",
                "w1:p1",
                &[("PATMAT_MANAGE_TOKEN".into(), "secret".into())],
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_shell_returned_or_mismatched_host_probe() {
        let my_pid = std::process::id();
        let (my_start, _) = process_start_time_and_ppid(my_pid as i32).unwrap_or((1, 1));
        let binding = DshHostBinding {
            host: HostKind::Herdr,
            endpoint: "/private/tmp/s.sock".into(),
            host_generation: "gen-1".into(),
            session_name: "selftest".into(),
            workspace_session_id: "ws_1".into(),
            pane_id: "w1:p1".into(),
            full_name: "dsh-a".into(),
            short_label: None,
            role: None,
            doing: None,
            cwd: "/private/tmp/work".into(),
            wrapper_pid: my_pid,
            wrapper_start_us: my_start,
            dsh_pid: my_pid,
            dsh_start_us: my_start,
            executable: "/opt/homebrew/bin/dsh".into(),
            profile: "acp".into(),
            transport_gen: 1,
            acp_session_id: "sess-1".into(),
            instance_id: "in_1".into(),
            incarnation: DshHostBinding::make_incarnation(1, "sess-1", my_pid, my_start),
        };

        let ok_probe = LiveHostProbe {
            host: HostKind::Herdr,
            endpoint: "/private/tmp/s.sock".into(),
            host_generation: "gen-1".into(),
            pane_id: "w1:p1".into(),
            is_live: true,
            foreground_name: Some("node".into()),
            foreground_pids: vec![my_pid],
            terminal_pid: None,
        };
        assert!(verify_host_terminal_probe(&binding, &ok_probe).is_ok());

        let mut shell_probe = ok_probe.clone();
        shell_probe.foreground_name = Some("zsh".into());
        assert_eq!(
            verify_host_terminal_probe(&binding, &shell_probe)
                .unwrap_err()
                .code,
            ErrorCode::StaleInstance
        );

        let mut gen_probe = ok_probe.clone();
        gen_probe.host_generation = "gen-2".into();
        assert_eq!(
            verify_host_terminal_probe(&binding, &gen_probe)
                .unwrap_err()
                .code,
            ErrorCode::StaleInstance
        );

        let mut foreign_pid_probe = ok_probe;
        foreign_pid_probe.foreground_pids = vec![1];
        assert_eq!(
            verify_host_terminal_probe(&binding, &foreign_pid_probe)
                .unwrap_err()
                .code,
            ErrorCode::StaleInstance
        );
    }

    #[test]
    fn verify_caller_provenance_enforces_peer_pid_for_all_client_kinds_including_selftest() {
        let my_pid = std::process::id();
        let (my_start, _) = process_start_time_and_ppid(my_pid as i32).unwrap_or((1, 1));
        let binding = DshHostBinding {
            host: HostKind::Herdr,
            endpoint: "/private/tmp/s.sock".into(),
            host_generation: "gen-1".into(),
            session_name: "selftest".into(),
            workspace_session_id: "ws_1".into(),
            pane_id: "w1:p1".into(),
            full_name: "dsh-a".into(),
            short_label: None,
            role: None,
            doing: None,
            cwd: "/private/tmp/work".into(),
            wrapper_pid: my_pid,
            wrapper_start_us: my_start,
            dsh_pid: my_pid,
            dsh_start_us: my_start,
            executable: "/opt/homebrew/bin/dsh".into(),
            profile: "acp".into(),
            transport_gen: 1,
            acp_session_id: "sess-1".into(),
            instance_id: "in_1".into(),
            incarnation: DshHostBinding::make_incarnation(1, "sess-1", my_pid, my_start),
        };
        let claims = CallerClaims {
            host: Some(HostKind::Herdr),
            pane_id: Some("w1:p1".into()),
            socket_path: Some("/private/tmp/s.sock".into()),
            hc_terminal_socket: None,
            hc_scope: None,
            thread_id: None,
            cwd: Some("/private/tmp/work".into()),
            pid: Some(1),
        };

        // MF-01: Non-descendant PID (1) MUST be rejected for EVERY client_kind, including Selftest!
        for kind in [
            ClientKind::Cli,
            ClientKind::Mcp,
            ClientKind::Doctor,
            ClientKind::Selftest,
        ] {
            let err = verify_caller_provenance(&binding, &claims, Some(1), kind).unwrap_err();
            assert_eq!(err.code, ErrorCode::IdentityUnverified);
            let missing_pid = verify_caller_provenance(&binding, &claims, None, kind).unwrap_err();
            assert_eq!(missing_pid.code, ErrorCode::IdentityUnverified);
        }

        // Exact `dsh_pid` match succeeds.
        let mut own_claims = claims;
        own_claims.pid = Some(my_pid);
        assert!(
            verify_caller_provenance(&binding, &own_claims, Some(my_pid), ClientKind::Mcp).is_ok()
        );
    }

    #[test]
    fn normalize_endpoint_only_rewrites_tmp_to_private_tmp_on_macos() {
        let missing = "/tmp/patmat-nonexistent-endpoint-check-987654321.sock";
        let norm = normalize_endpoint(missing);
        #[cfg(target_os = "macos")]
        assert_eq!(
            norm,
            "/private/tmp/patmat-nonexistent-endpoint-check-987654321.sock"
        );
        #[cfg(not(target_os = "macos"))]
        assert_eq!(norm, missing);
    }
}
