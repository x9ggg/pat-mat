//! Unified four-desktop-client discovery, configuration isolation, registration plan, and
//! verification status report for installers and `patmat manage desktop-plan` (Issue #35 AC4;
//! ADR 0009 / Q25 / Q30).
//!
//! Guarantees:
//! - Strictly read-only (zero writes to client configs, symlinks, or `~/.local/state`).
//! - Covers all four macOS desktop management clients (`antigravity-desktop`, `codex-desktop`,
//!   `deepseek-desktop`, `claude-desktop`).
//! - Explicitly distinguishes `desktop_dedicated`, `shared_with_cli` (requiring CLI isolation
//!   proof before any write is allowed), and `in_app_settings_only` (guided UI only; never
//!   invents config file paths).
//! - Guarantees zero credentials are ever placed in client configs or registration snippets.
//! - Never reports a client as complete/verified until connectivity is actually verified.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use patmat_proto::ManagementScope;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::desktop::antigravity::resolve_antigravity_config_target;
use crate::desktop::profile::DesktopProfile;
use crate::desktop::registration::{
    ConfigIsolation, MANAGEMENT_SERVER_NAME, RegistrationPlan, claude_desktop_config_path_for_os,
    evaluate_shared_cli_static_isolation, platform_supports_shared_cli_isolation,
    unsupported_shared_cli_isolation_reason, validate_registration_plan,
};
use crate::desktop::{all_profiles, claude, codex};

/// Forbidden substrings that MUST NEVER appear inside generated registration snippets or client
/// MCP server entries for `patmat-manage`.
const FORBIDDEN_CREDENTIAL_MARKERS: &[&str] = &[
    "token",
    "credential",
    "secret",
    "password",
    "bearer",
    "api_key",
    "authorization",
];

/// High-level configuration isolation classification for a desktop client (AC4; ADR 0009).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopIsolationKind {
    DesktopDedicated,
    SharedWithCli,
    InAppSettingsOnly,
}

impl DesktopIsolationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DesktopIsolationKind::DesktopDedicated => "desktop_dedicated",
            DesktopIsolationKind::SharedWithCli => "shared_with_cli",
            DesktopIsolationKind::InAppSettingsOnly => "in_app_settings_only",
        }
    }
}

/// Isolation proof result for a `SharedWithCli` desktop client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum IsolationProofResult {
    /// Proven that launching `patmat-manage` from the shared CLI fails closed without escalation.
    Proven { detail: String },
    /// Not yet proven; automatic writes to the shared CLI config MUST remain blocked.
    Unproven { reason: String },
    /// Isolation check explicitly failed; automatic writes MUST remain blocked.
    Failed { reason: String },
}

impl IsolationProofResult {
    pub fn is_proven(&self) -> bool {
        matches!(self, IsolationProofResult::Proven { .. })
    }
}

/// Read-only snapshot of a desktop client's pairing and runtime connection state (zero secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPairingSnapshot {
    pub app_path: Option<String>,
    pub paired_at: i64,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub active_connections: usize,
    #[serde(default)]
    pub management_scope: ManagementScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_upgraded_at: Option<i64>,
    #[serde(default)]
    pub provenance_ambiguous: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambiguity_reason: Option<String>,
}

/// Inputs for building a deterministic, zero-write [`DesktopPlanReport`].
#[derive(Clone, Debug)]
pub struct DesktopPlanContext {
    pub home_dir: PathBuf,
    pub applications_dirs: Vec<PathBuf>,
    pub trusted_executable: PathBuf,
    pub pairings: HashMap<String, DesktopPairingSnapshot>,
    pub isolation_overrides: HashMap<String, IsolationProofResult>,
}

/// App bundle discovery result for one desktop client (read-only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopAppDiscovery {
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_app_path: Option<String>,
    pub candidate_bundle_names: Vec<String>,
    pub expected_bundle_id: String,
    pub expected_signing_id: String,
    pub expected_team_id: String,
}

/// Read-only inspection of one desktop client's configuration and isolation status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopConfigInspection {
    pub isolation_kind: DesktopIsolationKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_target_path: Option<String>,
    pub entry_is_symlink: bool,
    pub config_exists: bool,
    pub registered_in_config: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_unrelated_entries: Vec<String>,
    pub config_contains_credentials: bool,
    pub plan_contains_credentials: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_cli_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manager_hint: Option<String>,
    pub isolation_proof: IsolationProofResult,
    pub backup_required: bool,
    pub auto_write_allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

/// Pairing lifecycle state for one desktop client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopPairingState {
    Unpaired,
    PairedLegacy,
    PairedFull,
    Revoked,
}

/// Pairing & capability upgrade status for one desktop client (zero secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPairingStatus {
    pub state: DesktopPairingState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_scope: Option<ManagementScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_app_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_upgraded_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
    pub active_connections: usize,
    pub upgrade_required_for_full: bool,
    pub provenance_ambiguous: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambiguity_reason: Option<String>,
}

/// End-to-end installer verification state for one desktop client.
///
/// Strictly enforces ADR 0009 ("未连通保持待完成"): `complete` is `true` ONLY for [`Self::Verified`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopVerificationStatus {
    BlockedIsolationFailure,
    PendingPairing,
    PendingConfiguration,
    PendingConnectivityVerification,
    PendingScopeUpgrade,
    Verified,
}

impl DesktopVerificationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DesktopVerificationStatus::BlockedIsolationFailure => "blocked_isolation_failure",
            DesktopVerificationStatus::PendingPairing => "pending_pairing",
            DesktopVerificationStatus::PendingConfiguration => "pending_configuration",
            DesktopVerificationStatus::PendingConnectivityVerification => {
                "pending_connectivity_verification"
            }
            DesktopVerificationStatus::PendingScopeUpgrade => "pending_scope_upgrade",
            DesktopVerificationStatus::Verified => "verified",
        }
    }

    pub fn is_complete(self) -> bool {
        matches!(self, DesktopVerificationStatus::Verified)
    }
}

/// Complete discovery, isolation, pairing, verification, and credential-free registration report
/// for a single desktop client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopClientPlanReport {
    pub client_id: String,
    pub display_name: String,
    pub discovery: DesktopAppDiscovery,
    pub config: DesktopConfigInspection,
    pub pairing: DesktopPairingStatus,
    pub verification_status: DesktopVerificationStatus,
    pub complete: bool,
    pub connectivity_verified: bool,
    pub registration_plan: RegistrationPlan,
    pub next_steps: Vec<String>,
}

/// Aggregate summary across all four desktop clients.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPlanSummary {
    pub total_clients: usize,
    pub installed_clients: usize,
    pub desktop_dedicated: usize,
    pub shared_with_cli: usize,
    pub in_app_settings_only: usize,
    pub paired_clients: usize,
    pub full_scope_clients: usize,
    pub verified_clients: usize,
    pub blocked_isolation_clients: usize,
    pub pending_clients: usize,
}

/// Top-level four-client desktop registration plan & status report (AC4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPlanReport {
    pub clients: Vec<DesktopClientPlanReport>,
    pub zero_credentials_in_plan: bool,
    pub zero_credentials_in_configs: bool,
    pub summary: DesktopPlanSummary,
}

fn candidate_app_bundles(client_id: &str) -> &'static [&'static str] {
    match client_id {
        "antigravity-desktop" => &["Antigravity.app"],
        "codex-desktop" => &["ChatGPT.app"],
        "deepseek-desktop" => &["DeepSeek Harness.app"],
        "claude-desktop" => &["Claude.app"],
        _ => &[],
    }
}

fn detect_app_bundle(
    client_id: &str,
    applications_dirs: &[PathBuf],
    paired_app_path: Option<&str>,
) -> Option<PathBuf> {
    if let Some(paired) = paired_app_path {
        let p = Path::new(paired);
        if p.is_absolute() && p.is_dir() {
            return Some(p.to_path_buf());
        }
    }
    let candidates = candidate_app_bundles(client_id);
    for dir in applications_dirs {
        for name in candidates {
            let candidate = dir.join(name);
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    None
}

fn contains_forbidden_credential_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_CREDENTIAL_MARKERS
        .iter()
        .any(|m| lower.contains(m))
}

fn json_value_contains_credentials(val: &Value) -> bool {
    match val {
        Value::Object(map) => map.iter().any(|(k, v)| {
            contains_forbidden_credential_marker(k) || json_value_contains_credentials(v)
        }),
        Value::Array(arr) => arr.iter().any(json_value_contains_credentials),
        Value::String(s) => contains_forbidden_credential_marker(s),
        _ => false,
    }
}

fn inspect_json_mcp_file(path: &Path) -> (bool, bool, Vec<String>, bool, Option<String>) {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (false, false, Vec::new(), false, None);
        }
        Err(e) => {
            return (
                true,
                false,
                Vec::new(),
                false,
                Some(format!("cannot read {}: {e}", path.display())),
            );
        }
    };
    let doc: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return (
                true,
                false,
                Vec::new(),
                false,
                Some(format!("malformed JSON in {}: {e}", path.display())),
            );
        }
    };
    let Some(servers) = doc.get("mcpServers").and_then(Value::as_object) else {
        return (true, false, Vec::new(), false, None);
    };
    let mut registered = false;
    let mut unrelated = Vec::new();
    let mut contains_creds = false;
    for (name, cfg) in servers {
        if name == MANAGEMENT_SERVER_NAME {
            registered = true;
            if json_value_contains_credentials(cfg) {
                contains_creds = true;
            }
        } else {
            unrelated.push(name.clone());
        }
    }
    unrelated.sort();
    (true, registered, unrelated, contains_creds, None)
}

fn inspect_codex_toml_file(path: &Path) -> (bool, bool, Vec<String>, bool, Option<String>) {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (false, false, Vec::new(), false, None);
        }
        Err(e) => {
            return (
                true,
                false,
                Vec::new(),
                false,
                Some(format!("cannot read {}: {e}", path.display())),
            );
        }
    };
    let mut registered = false;
    let mut unrelated = Vec::new();
    let mut in_manage_table = false;
    let mut contains_creds = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let header = &trimmed[1..trimmed.len() - 1].trim();
            let header_norm = header.trim_matches('"');
            in_manage_table = header_norm == format!("mcp_servers.{MANAGEMENT_SERVER_NAME}")
                || header_norm == format!("mcp_servers.\"{MANAGEMENT_SERVER_NAME}\"")
                || header_norm.starts_with(&format!("mcp_servers.{MANAGEMENT_SERVER_NAME}."))
                || header_norm.starts_with(&format!("mcp_servers.\"{MANAGEMENT_SERVER_NAME}\"."));
            if in_manage_table {
                registered = true;
            } else if let Some(rest) = header_norm.strip_prefix("mcp_servers.") {
                let server = rest
                    .split('.')
                    .next()
                    .unwrap_or(rest)
                    .trim_matches('"')
                    .to_string();
                if !server.is_empty() && !unrelated.contains(&server) {
                    unrelated.push(server);
                }
            }
            continue;
        }
        if in_manage_table && contains_forbidden_credential_marker(trimmed) {
            contains_creds = true;
        }
    }
    unrelated.sort();
    (true, registered, unrelated, contains_creds, None)
}

fn resolve_plain_or_symlink(entry_path: &Path) -> (PathBuf, bool) {
    match fs::symlink_metadata(entry_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let resolved = fs::canonicalize(entry_path).unwrap_or_else(|_| {
                fs::read_link(entry_path)
                    .map(|raw| {
                        if raw.is_absolute() {
                            raw
                        } else {
                            entry_path
                                .parent()
                                .unwrap_or_else(|| Path::new("/"))
                                .join(raw)
                        }
                    })
                    .unwrap_or_else(|_| entry_path.to_path_buf())
            });
            (resolved, true)
        }
        _ => (entry_path.to_path_buf(), false),
    }
}

#[derive(Clone, Copy, Debug)]
struct PlatformPlanPolicy<'a> {
    target_os: &'a str,
    supports_shared_cli_isolation: bool,
    windows_appdata: Option<&'a Path>,
}

fn current_windows_appdata() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .filter(|s| !s.to_string_lossy().trim().is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

fn inspect_client_config(
    profile: &dyn DesktopProfile,
    plan: &RegistrationPlan,
    ctx: &DesktopPlanContext,
    plan_contains_credentials: bool,
    policy: PlatformPlanPolicy<'_>,
) -> DesktopConfigInspection {
    let client_id = profile.client_id();
    match &plan.isolation {
        ConfigIsolation::DesktopDedicated { .. } => {
            let entry_path = if client_id == claude::CLIENT_ID {
                claude_desktop_config_path_for_os(
                    policy.target_os,
                    &ctx.home_dir,
                    policy.windows_appdata,
                )
            } else {
                ctx.home_dir.join(format!("{client_id}.json"))
            };
            let (resolved, is_symlink) = resolve_plain_or_symlink(&entry_path);
            let (exists, registered, unrelated, config_creds, parse_error) =
                inspect_json_mcp_file(&resolved);
            let isolation_proof = ctx
                .isolation_overrides
                .get(client_id)
                .cloned()
                .unwrap_or_else(|| IsolationProofResult::Proven {
                    detail: "dedicated desktop-only MCP config file separate from terminal CLIs"
                        .to_string(),
                });
            let auto_write_allowed =
                isolation_proof.is_proven() && parse_error.is_none() && !plan_contains_credentials;
            DesktopConfigInspection {
                isolation_kind: DesktopIsolationKind::DesktopDedicated,
                entry_path: Some(entry_path.to_string_lossy().into_owned()),
                resolved_target_path: Some(resolved.to_string_lossy().into_owned()),
                entry_is_symlink: is_symlink,
                config_exists: exists,
                registered_in_config: registered,
                preserved_unrelated_entries: unrelated,
                config_contains_credentials: config_creds,
                plan_contains_credentials,
                shared_cli_name: None,
                manager_hint: None,
                isolation_proof,
                backup_required: true,
                auto_write_allowed,
                parse_error,
            }
        }
        ConfigIsolation::SharedWithCli {
            shared_cli_name,
            safe_to_suggest_shared_write,
            ..
        } => {
            let (
                entry_path,
                resolved,
                is_symlink,
                exists,
                registered,
                unrelated,
                config_creds,
                parse_error,
            ) = if client_id == "antigravity-desktop" {
                match resolve_antigravity_config_target(&ctx.home_dir) {
                    Ok(r) => {
                        let (e, reg, un, creds, perr) =
                            inspect_json_mcp_file(&r.resolved_target_path);
                        (
                            r.entry_path,
                            r.resolved_target_path,
                            r.entry_is_symlink,
                            e,
                            reg,
                            un,
                            creds,
                            perr,
                        )
                    }
                    Err(e) => {
                        let p = ctx.home_dir.join(".gemini/antigravity/mcp_config.json");
                        (
                            p.clone(),
                            p,
                            false,
                            false,
                            false,
                            Vec::new(),
                            false,
                            Some(e),
                        )
                    }
                }
            } else if client_id == codex::CODEX_CLIENT_ID {
                let entry = ctx.home_dir.join(".codex/config.toml");
                let (res, is_sym) = resolve_plain_or_symlink(&entry);
                let (e, reg, un, creds, perr) = inspect_codex_toml_file(&res);
                (entry, res, is_sym, e, reg, un, creds, perr)
            } else {
                let entry = ctx.home_dir.join(format!("{client_id}.shared"));
                let (res, is_sym) = resolve_plain_or_symlink(&entry);
                (entry, res, is_sym, false, false, Vec::new(), false, None)
            };

            let static_proven = evaluate_shared_cli_static_isolation(
                policy.supports_shared_cli_isolation,
                *safe_to_suggest_shared_write,
                ctx.isolation_overrides
                    .get(client_id)
                    .map(IsolationProofResult::is_proven),
            );
            let isolation_proof = if !policy.supports_shared_cli_isolation {
                match ctx.isolation_overrides.get(client_id) {
                    Some(
                        ov @ (IsolationProofResult::Failed { .. }
                        | IsolationProofResult::Unproven { .. }),
                    ) => ov.clone(),
                    _ => IsolationProofResult::Unproven {
                        reason: unsupported_shared_cli_isolation_reason(
                            client_id,
                            shared_cli_name,
                            policy.target_os,
                        ),
                    },
                }
            } else {
                ctx.isolation_overrides
                    .get(client_id)
                    .cloned()
                    .unwrap_or_else(|| {
                        if static_proven {
                            IsolationProofResult::Proven {
                                detail: format!(
                                    "launch-chain provenance isolates {client_id} from shared `{shared_cli_name}` CLI (shared CLI fails closed)"
                                ),
                            }
                        } else {
                            IsolationProofResult::Unproven {
                                reason: format!(
                                    "config is shared with `{shared_cli_name}` CLI and live CLI isolation proof has not been confirmed yet; auto-write is blocked"
                                ),
                            }
                        }
                    })
            };
            debug_assert_eq!(isolation_proof.is_proven(), static_proven);

            let auto_write_allowed = static_proven
                && isolation_proof.is_proven()
                && parse_error.is_none()
                && !plan_contains_credentials;

            DesktopConfigInspection {
                isolation_kind: DesktopIsolationKind::SharedWithCli,
                entry_path: Some(entry_path.to_string_lossy().into_owned()),
                resolved_target_path: Some(resolved.to_string_lossy().into_owned()),
                entry_is_symlink: is_symlink,
                config_exists: exists,
                registered_in_config: registered,
                preserved_unrelated_entries: unrelated,
                config_contains_credentials: config_creds,
                plan_contains_credentials,
                shared_cli_name: Some(shared_cli_name.clone()),
                manager_hint: None,
                isolation_proof,
                backup_required: true,
                auto_write_allowed,
                parse_error,
            }
        }
        ConfigIsolation::InAppSettingsOnly { manager_hint } => {
            let isolation_proof = ctx
                .isolation_overrides
                .get(client_id)
                .cloned()
                .unwrap_or_else(|| IsolationProofResult::Proven {
                    detail: "in-app settings UI only; no shared CLI config file is modified"
                        .to_string(),
                });
            DesktopConfigInspection {
                isolation_kind: DesktopIsolationKind::InAppSettingsOnly,
                entry_path: None,
                resolved_target_path: None,
                entry_is_symlink: false,
                config_exists: false,
                registered_in_config: false,
                preserved_unrelated_entries: Vec::new(),
                config_contains_credentials: false,
                plan_contains_credentials,
                shared_cli_name: None,
                manager_hint: Some(manager_hint.clone()),
                isolation_proof,
                backup_required: false,
                auto_write_allowed: false,
                parse_error: None,
            }
        }
    }
}

/// Build the complete four-desktop-client discovery, isolation, registration, and verification
/// report (strictly read-only, zero credential writes; Issue #35 AC4).
pub fn build_desktop_plan(ctx: &DesktopPlanContext) -> DesktopPlanReport {
    let win_appdata = current_windows_appdata();
    build_desktop_plan_for_platform(
        ctx,
        std::env::consts::OS,
        platform_supports_shared_cli_isolation(),
        win_appdata.as_deref(),
    )
}

/// Build the four-desktop-client report with explicit target-OS and shared-CLI isolation policy
/// parameters (FIX-14), enabling deterministic cross-platform verification on any host OS.
pub fn build_desktop_plan_for_platform(
    ctx: &DesktopPlanContext,
    target_os: &str,
    platform_supports_shared_isolation: bool,
    windows_appdata: Option<&Path>,
) -> DesktopPlanReport {
    let policy = PlatformPlanPolicy {
        target_os,
        supports_shared_cli_isolation: platform_supports_shared_isolation,
        windows_appdata,
    };
    let mut clients = Vec::with_capacity(4);
    let mut zero_credentials_in_plan = true;
    let mut zero_credentials_in_configs = true;
    let mut summary = DesktopPlanSummary::default();

    for &profile in all_profiles() {
        let client_id = profile.client_id();
        let display_name = profile.display_name();
        let expected = profile.expected_identity();
        let registration_plan = profile.registration(&ctx.trusted_executable);

        let plan_valid = validate_registration_plan(&registration_plan).is_ok();
        let plan_contains_credentials = !plan_valid
            || contains_forbidden_credential_marker(&registration_plan.snippet)
            || contains_forbidden_credential_marker(&registration_plan.command)
            || registration_plan
                .args
                .iter()
                .any(|a| contains_forbidden_credential_marker(a));
        if plan_contains_credentials {
            zero_credentials_in_plan = false;
        }

        let pairing_snap = ctx.pairings.get(client_id);
        let detected = detect_app_bundle(
            client_id,
            &ctx.applications_dirs,
            pairing_snap.and_then(|s| s.app_path.as_deref()),
        );
        let discovery = DesktopAppDiscovery {
            installed: detected.is_some(),
            detected_app_path: detected.map(|p| p.to_string_lossy().into_owned()),
            candidate_bundle_names: candidate_app_bundles(client_id)
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            expected_bundle_id: expected.bundle_id.to_string(),
            expected_signing_id: expected.signing_id.to_string(),
            expected_team_id: expected.team_id.to_string(),
        };

        let config = inspect_client_config(
            profile,
            &registration_plan,
            ctx,
            plan_contains_credentials,
            policy,
        );
        if config.config_contains_credentials {
            zero_credentials_in_configs = false;
        }

        let (pairing, connectivity_verified) = match pairing_snap {
            None => (
                DesktopPairingStatus {
                    state: DesktopPairingState::Unpaired,
                    management_scope: None,
                    paired_app_path: None,
                    paired_at: None,
                    revoked_at: None,
                    scope_upgraded_at: None,
                    last_used_at: None,
                    active_connections: 0,
                    upgrade_required_for_full: false,
                    provenance_ambiguous: client_id == "deepseek-desktop",
                    ambiguity_reason: (client_id == "deepseek-desktop").then(|| {
                        "deepseek-desktop sensitive Phase 3 operations require independent local user confirmation".to_string()
                    }),
                },
                false,
            ),
            Some(snap) => {
                let state = if snap.revoked_at.is_some() {
                    DesktopPairingState::Revoked
                } else if snap.management_scope == ManagementScope::Full {
                    DesktopPairingState::PairedFull
                } else {
                    DesktopPairingState::PairedLegacy
                };
                let verified_since = snap.scope_upgraded_at.unwrap_or(snap.paired_at);
                let conn_verified = snap.revoked_at.is_none()
                    && (snap.active_connections > 0
                        || snap.last_used_at.is_some_and(|t| t >= verified_since));
                (
                    DesktopPairingStatus {
                        state,
                        management_scope: (snap.revoked_at.is_none())
                            .then_some(snap.management_scope),
                        paired_app_path: snap.app_path.clone(),
                        paired_at: Some(snap.paired_at),
                        revoked_at: snap.revoked_at,
                        scope_upgraded_at: snap.scope_upgraded_at,
                        last_used_at: snap.last_used_at,
                        active_connections: snap.active_connections,
                        upgrade_required_for_full: state == DesktopPairingState::PairedLegacy,
                        provenance_ambiguous: snap.provenance_ambiguous
                            || client_id == "deepseek-desktop",
                        ambiguity_reason: snap.ambiguity_reason.clone().or_else(|| {
                            (client_id == "deepseek-desktop").then(|| {
                                "deepseek-desktop sensitive Phase 3 operations require independent local user confirmation".to_string()
                            })
                        }),
                    },
                    conn_verified,
                )
            }
        };

        let verification_status = if config.isolation_kind == DesktopIsolationKind::SharedWithCli
            && !config.isolation_proof.is_proven()
        {
            DesktopVerificationStatus::BlockedIsolationFailure
        } else {
            match pairing.state {
                DesktopPairingState::Unpaired | DesktopPairingState::Revoked => {
                    DesktopVerificationStatus::PendingPairing
                }
                DesktopPairingState::PairedLegacy => {
                    if !connectivity_verified {
                        if config.isolation_kind != DesktopIsolationKind::InAppSettingsOnly
                            && !config.registered_in_config
                        {
                            DesktopVerificationStatus::PendingConfiguration
                        } else {
                            DesktopVerificationStatus::PendingConnectivityVerification
                        }
                    } else {
                        DesktopVerificationStatus::PendingScopeUpgrade
                    }
                }
                DesktopPairingState::PairedFull => {
                    if connectivity_verified {
                        DesktopVerificationStatus::Verified
                    } else if config.isolation_kind != DesktopIsolationKind::InAppSettingsOnly
                        && !config.registered_in_config
                    {
                        DesktopVerificationStatus::PendingConfiguration
                    } else {
                        DesktopVerificationStatus::PendingConnectivityVerification
                    }
                }
            }
        };
        let complete = verification_status.is_complete();

        let mut next_steps = Vec::new();
        match verification_status {
            DesktopVerificationStatus::BlockedIsolationFailure => {
                if let IsolationProofResult::Failed { reason }
                | IsolationProofResult::Unproven { reason } = &config.isolation_proof
                {
                    next_steps.push(format!("Shared CLI config auto-write blocked: {reason}"));
                }
                next_steps.push(registration_plan.reload_instructions.clone());
            }
            DesktopVerificationStatus::PendingPairing => {
                let app_hint = discovery
                    .detected_app_path
                    .as_deref()
                    .unwrap_or("<absolute-app-bundle-path>");
                next_steps.push(format!(
                    "Run `patmat manage pair {client_id} --app \"{app_hint}\"` (add `--scope full` or follow with `patmat manage upgrade {client_id}` for Phase 3 scope)."
                ));
                next_steps.push(registration_plan.reload_instructions.clone());
            }
            DesktopVerificationStatus::PendingConfiguration => {
                next_steps.push(registration_plan.reload_instructions.clone());
                next_steps.push(
                    "Restart/reload the desktop app and run `list_agents` to verify connectivity before marking complete.".to_string(),
                );
            }
            DesktopVerificationStatus::PendingConnectivityVerification => {
                next_steps.push(
                    "Connectivity is not yet verified: open the desktop app, trigger `list_agents` on `patmat-manage`, and re-check `patmat manage desktop-plan`.".to_string(),
                );
            }
            DesktopVerificationStatus::PendingScopeUpgrade => {
                next_steps.push(format!(
                    "Currently on legacy 3-tool scope; run `patmat manage upgrade {client_id}` to explicitly confirm upgrading this client to Phase 3 scope."
                ));
            }
            DesktopVerificationStatus::Verified => {
                next_steps.push("Verified and ready.".to_string());
            }
        }
        if config.config_contains_credentials {
            next_steps.push(
                "WARNING: existing client config contains credential-like keys in `patmat-manage`; remove secrets immediately (credentials belong only in `~/.local/state/patmat/credentials/`).".to_string(),
            );
        }

        summary.total_clients += 1;
        if discovery.installed {
            summary.installed_clients += 1;
        }
        match config.isolation_kind {
            DesktopIsolationKind::DesktopDedicated => summary.desktop_dedicated += 1,
            DesktopIsolationKind::SharedWithCli => summary.shared_with_cli += 1,
            DesktopIsolationKind::InAppSettingsOnly => summary.in_app_settings_only += 1,
        }
        if matches!(
            pairing.state,
            DesktopPairingState::PairedLegacy | DesktopPairingState::PairedFull
        ) {
            summary.paired_clients += 1;
        }
        if pairing.state == DesktopPairingState::PairedFull {
            summary.full_scope_clients += 1;
        }
        match verification_status {
            DesktopVerificationStatus::Verified => summary.verified_clients += 1,
            DesktopVerificationStatus::BlockedIsolationFailure => {
                summary.blocked_isolation_clients += 1
            }
            _ => summary.pending_clients += 1,
        }

        clients.push(DesktopClientPlanReport {
            client_id: client_id.to_string(),
            display_name: display_name.to_string(),
            discovery,
            config,
            pairing,
            verification_status,
            complete,
            connectivity_verified,
            registration_plan,
            next_steps,
        });
    }

    DesktopPlanReport {
        clients,
        zero_credentials_in_plan,
        zero_credentials_in_configs,
        summary,
    }
}

/// Format a human-readable summary of [`DesktopPlanReport`] for CLI output (never prints secrets).
pub fn format_desktop_plan_text(report: &DesktopPlanReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Desktop management registration plan ({} clients: {} dedicated, {} shared_with_cli, {} in_app_settings_only; verified={}, blocked_isolation={}, pending={})",
        report.summary.total_clients,
        report.summary.desktop_dedicated,
        report.summary.shared_with_cli,
        report.summary.in_app_settings_only,
        report.summary.verified_clients,
        report.summary.blocked_isolation_clients,
        report.summary.pending_clients,
    ));
    for c in &report.clients {
        let app = c
            .discovery
            .detected_app_path
            .as_deref()
            .unwrap_or("(not installed)");
        let scope = c
            .pairing
            .management_scope
            .map(ManagementScope::as_str)
            .unwrap_or("none");
        let cfg_desc = match c.config.isolation_kind {
            DesktopIsolationKind::DesktopDedicated => format!(
                "desktop_dedicated path={} registered={} auto_write={}",
                c.config.entry_path.as_deref().unwrap_or("-"),
                c.config.registered_in_config,
                c.config.auto_write_allowed
            ),
            DesktopIsolationKind::SharedWithCli => format!(
                "shared_with_cli({}) path={} symlink={} registered={} isolation_proven={} auto_write={}",
                c.config.shared_cli_name.as_deref().unwrap_or("cli"),
                c.config.entry_path.as_deref().unwrap_or("-"),
                c.config.entry_is_symlink,
                c.config.registered_in_config,
                c.config.isolation_proof.is_proven(),
                c.config.auto_write_allowed
            ),
            DesktopIsolationKind::InAppSettingsOnly => format!(
                "in_app_settings_only auto_write=false ({})",
                c.config.manager_hint.as_deref().unwrap_or("in-app UI")
            ),
        };
        lines.push(format!(
            "- {} ({})  status={} complete={} scope={} active_conns={} app={}",
            c.client_id,
            c.display_name,
            c.verification_status.as_str(),
            c.complete,
            scope,
            c.pairing.active_connections,
            app
        ));
        lines.push(format!("    config: {cfg_desc}"));
        if let Some(first_step) = c.next_steps.first() {
            lines.push(format!("    next: {first_step}"));
        }
    }
    lines.join("\n")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn sample_exe() -> PathBuf {
        PathBuf::from("/Users/example/.local/bin/patmat-rs")
    }

    #[test]
    fn desktop_plan_covers_all_four_clients_and_distinguishes_isolation_modes_with_zero_credentials()
     {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let apps = tmp.path().join("Applications");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(apps.join("Claude.app")).unwrap();
        fs::create_dir_all(apps.join("Antigravity.app")).unwrap();
        fs::create_dir_all(apps.join("ChatGPT.app")).unwrap();
        fs::create_dir_all(apps.join("DeepSeek Harness.app")).unwrap();

        // Populate a symlinked Antigravity config preserving an unrelated server.
        let gemini_cfg_dir = home.join(".gemini/config");
        let gemini_ag_dir = home.join(".gemini/antigravity");
        fs::create_dir_all(&gemini_cfg_dir).unwrap();
        fs::create_dir_all(&gemini_ag_dir).unwrap();
        let shared_json = gemini_cfg_dir.join("mcp_config.json");
        fs::write(
            &shared_json,
            r#"{"mcpServers":{"other-server":{"command":"/bin/echo","args":[]},"patmat-manage":{"command":"/Users/example/.local/bin/patmat-rs","args":["mcp","--manage","--client","antigravity-desktop"]}}}"#,
        )
        .unwrap();
        symlink(&shared_json, gemini_ag_dir.join("mcp_config.json")).unwrap();

        // Populate Codex shared config with unrelated ordinary `[mcp_servers.patmat]`.
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(
            codex_dir.join("config.toml"),
            "[mcp_servers.patmat]\ncommand = \"/usr/local/bin/patmat\"\nargs = [\"mcp\"]\n",
        )
        .unwrap();

        let mut pairings = HashMap::new();
        pairings.insert(
            "antigravity-desktop".to_string(),
            DesktopPairingSnapshot {
                app_path: Some(apps.join("Antigravity.app").to_string_lossy().into_owned()),
                paired_at: 1000,
                revoked_at: None,
                last_used_at: None, // Not yet connected!
                active_connections: 0,
                management_scope: ManagementScope::Full,
                scope_upgraded_at: Some(1000),
                provenance_ambiguous: false,
                ambiguity_reason: None,
            },
        );
        pairings.insert(
            "claude-desktop".to_string(),
            DesktopPairingSnapshot {
                app_path: Some(apps.join("Claude.app").to_string_lossy().into_owned()),
                paired_at: 1000,
                revoked_at: None,
                last_used_at: Some(2000),
                active_connections: 1,
                management_scope: ManagementScope::Full,
                scope_upgraded_at: Some(1500),
                provenance_ambiguous: false,
                ambiguity_reason: None,
            },
        );

        let ctx = DesktopPlanContext {
            home_dir: home.clone(),
            applications_dirs: vec![apps],
            trusted_executable: sample_exe(),
            pairings,
            isolation_overrides: HashMap::new(),
        };
        let report = build_desktop_plan(&ctx);
        assert!(report.zero_credentials_in_plan);
        assert!(report.zero_credentials_in_configs);
        assert_eq!(report.clients.len(), 4);
        assert_eq!(report.summary.desktop_dedicated, 1);
        assert_eq!(report.summary.shared_with_cli, 2);
        assert_eq!(report.summary.in_app_settings_only, 1);

        let ag = report
            .clients
            .iter()
            .find(|c| c.client_id == "antigravity-desktop")
            .unwrap();
        assert_eq!(
            ag.config.isolation_kind,
            DesktopIsolationKind::SharedWithCli
        );
        assert!(ag.config.entry_is_symlink);
        assert!(ag.config.registered_in_config);
        assert_eq!(ag.config.preserved_unrelated_entries, vec!["other-server"]);
        if platform_supports_shared_cli_isolation() {
            assert!(ag.config.isolation_proof.is_proven());
            assert!(ag.config.auto_write_allowed);
            // Not connected yet -> MUST NOT report complete!
            assert_eq!(
                ag.verification_status,
                DesktopVerificationStatus::PendingConnectivityVerification
            );
        } else {
            assert!(!ag.config.isolation_proof.is_proven());
            assert!(!ag.config.auto_write_allowed);
            assert_eq!(
                ag.verification_status,
                DesktopVerificationStatus::BlockedIsolationFailure
            );
        }
        assert!(!ag.complete);

        let codex = report
            .clients
            .iter()
            .find(|c| c.client_id == "codex-desktop")
            .unwrap();
        assert_eq!(
            codex.config.isolation_kind,
            DesktopIsolationKind::SharedWithCli
        );
        assert!(!codex.config.isolation_proof.is_proven());
        assert!(!codex.config.auto_write_allowed);
        assert_eq!(
            codex.verification_status,
            DesktopVerificationStatus::BlockedIsolationFailure
        );
        assert!(!codex.complete);
        assert_eq!(codex.config.preserved_unrelated_entries, vec!["patmat"]);

        let ds = report
            .clients
            .iter()
            .find(|c| c.client_id == "deepseek-desktop")
            .unwrap();
        assert_eq!(
            ds.config.isolation_kind,
            DesktopIsolationKind::InAppSettingsOnly
        );
        assert!(ds.config.entry_path.is_none());
        assert!(!ds.config.auto_write_allowed);
        assert!(!ds.complete);

        let cl = report
            .clients
            .iter()
            .find(|c| c.client_id == "claude-desktop")
            .unwrap();
        assert_eq!(
            cl.config.isolation_kind,
            DesktopIsolationKind::DesktopDedicated
        );
        assert_eq!(
            cl.config.entry_path.as_deref(),
            Some(
                crate::desktop::registration::claude_desktop_config_path_for_current_os(&home)
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert!(cl.config.auto_write_allowed);
        assert_eq!(cl.verification_status, DesktopVerificationStatus::Verified);
        assert!(cl.complete);
    }

    #[test]
    fn shared_cli_isolation_failure_blocks_auto_write_even_for_antigravity() {
        let tmp = TempDir::new().unwrap();
        let mut overrides = HashMap::new();
        overrides.insert(
            "antigravity-desktop".to_string(),
            IsolationProofResult::Failed {
                reason: "simulated CLI isolation regression".to_string(),
            },
        );
        let ctx = DesktopPlanContext {
            home_dir: tmp.path().to_path_buf(),
            applications_dirs: vec![tmp.path().join("Apps")],
            trusted_executable: sample_exe(),
            pairings: HashMap::new(),
            isolation_overrides: overrides,
        };
        let report = build_desktop_plan(&ctx);
        let ag = report
            .clients
            .iter()
            .find(|c| c.client_id == "antigravity-desktop")
            .unwrap();
        assert!(!ag.config.auto_write_allowed);
        assert_eq!(
            ag.verification_status,
            DesktopVerificationStatus::BlockedIsolationFailure
        );
        assert!(!ag.complete);
    }
}

#[cfg(test)]
mod cross_platform_tests {
    use super::*;
    use crate::desktop::registration::target_os_supports_shared_cli_isolation;
    use tempfile::TempDir;

    fn platform_sample_exe() -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(r"C:\Users\example\.local\bin\patmat-rs.exe")
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/Users/example/.local/bin/patmat-rs")
        }
    }

    #[test]
    fn simulated_platform_policy_blocks_shared_cli_on_linux_and_windows_and_resolves_claude_paths()
    {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        // Even if overrides try to assert Proven, unsupported platforms MUST remain fail-closed.
        let mut overrides = HashMap::new();
        overrides.insert(
            "antigravity-desktop".to_string(),
            IsolationProofResult::Proven {
                detail: "attempted bypass on unsupported platform".to_string(),
            },
        );
        overrides.insert(
            "codex-desktop".to_string(),
            IsolationProofResult::Proven {
                detail: "attempted bypass on unsupported platform".to_string(),
            },
        );

        let ctx_with_overrides = DesktopPlanContext {
            home_dir: home.clone(),
            applications_dirs: vec![tmp.path().join("Apps")],
            trusted_executable: platform_sample_exe(),
            pairings: HashMap::new(),
            isolation_overrides: overrides,
        };

        // Linux: shared-CLI auto-write blocked for both Antigravity & Codex; Claude uses ~/.config.
        let linux_report = build_desktop_plan_for_platform(
            &ctx_with_overrides,
            "linux",
            target_os_supports_shared_cli_isolation("linux"),
            None,
        );
        for cid in ["antigravity-desktop", "codex-desktop"] {
            let client = linux_report
                .clients
                .iter()
                .find(|c| c.client_id == cid)
                .unwrap();
            assert!(
                !client.config.isolation_proof.is_proven(),
                "{cid} must be unproven on linux"
            );
            assert!(
                !client.config.auto_write_allowed,
                "{cid} must block auto-write on linux"
            );
            assert_eq!(
                client.verification_status,
                DesktopVerificationStatus::BlockedIsolationFailure
            );
            assert!(!client.complete);
        }
        let linux_claude = linux_report
            .clients
            .iter()
            .find(|c| c.client_id == "claude-desktop")
            .unwrap();
        assert_eq!(
            linux_claude.config.entry_path.as_deref(),
            Some(
                home.join(".config")
                    .join("Claude")
                    .join("claude_desktop_config.json")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert!(linux_claude.config.auto_write_allowed);

        // Windows: shared-CLI auto-write blocked for both Antigravity & Codex; Claude uses APPDATA.
        let fake_appdata = tmp.path().join("AppDataRoaming");
        let windows_report = build_desktop_plan_for_platform(
            &ctx_with_overrides,
            "windows",
            target_os_supports_shared_cli_isolation("windows"),
            Some(&fake_appdata),
        );
        for cid in ["antigravity-desktop", "codex-desktop"] {
            let client = windows_report
                .clients
                .iter()
                .find(|c| c.client_id == cid)
                .unwrap();
            assert!(!client.config.isolation_proof.is_proven());
            assert!(!client.config.auto_write_allowed);
            assert_eq!(
                client.verification_status,
                DesktopVerificationStatus::BlockedIsolationFailure
            );
            assert!(!client.complete);
        }
        let win_claude = windows_report
            .clients
            .iter()
            .find(|c| c.client_id == "claude-desktop")
            .unwrap();
        assert_eq!(
            win_claude.config.entry_path.as_deref(),
            Some(
                fake_appdata
                    .join("Claude")
                    .join("claude_desktop_config.json")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert!(win_claude.config.auto_write_allowed);

        // macOS (no overrides): Antigravity allowed by static policy, Codex still unproven.
        let ctx_no_overrides = DesktopPlanContext {
            isolation_overrides: HashMap::new(),
            ..ctx_with_overrides
        };
        let macos_report = build_desktop_plan_for_platform(
            &ctx_no_overrides,
            "macos",
            target_os_supports_shared_cli_isolation("macos"),
            None,
        );
        let mac_agy = macos_report
            .clients
            .iter()
            .find(|c| c.client_id == "antigravity-desktop")
            .unwrap();
        assert!(mac_agy.config.isolation_proof.is_proven());
        assert!(mac_agy.config.auto_write_allowed);

        let mac_codex = macos_report
            .clients
            .iter()
            .find(|c| c.client_id == "codex-desktop")
            .unwrap();
        assert!(!mac_codex.config.isolation_proof.is_proven());
        assert!(!mac_codex.config.auto_write_allowed);
        assert_eq!(
            mac_codex.verification_status,
            DesktopVerificationStatus::BlockedIsolationFailure
        );

        let mac_claude = macos_report
            .clients
            .iter()
            .find(|c| c.client_id == "claude-desktop")
            .unwrap();
        assert_eq!(
            mac_claude.config.entry_path.as_deref(),
            Some(
                home.join("Library")
                    .join("Application Support")
                    .join("Claude")
                    .join("claude_desktop_config.json")
                    .to_string_lossy()
                    .as_ref()
            )
        );
    }
}
