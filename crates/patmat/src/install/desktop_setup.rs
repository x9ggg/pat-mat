//! Real 4-desktop-client discovery, selective per-client authentication, ordinary-CLI isolation
//! proof, symlink-preserving backup-and-merge configuration wiring, and uninstall cleanup for
//! `patmat install` / `patmat uninstall` (Issue #49 AC2; ADR 0005, ADR 0009, Q25, Q30).
//!
//! Supported macOS desktop management clients:
//! 1. `claude-desktop` (`Claude.app`): dedicated config
//!    `~/Library/Application Support/Claude/claude_desktop_config.json` — backup, then merge
//!    credential-free `patmat-manage`.
//! 2. `antigravity-desktop` (`Antigravity.app`): shared config
//!    `~/.gemini/antigravity/mcp_config.json` (often symlink -> `~/.gemini/config/mcp_config.json`,
//!    shared with `agy` CLI) — MUST prove ordinary `agy` CLI cannot escalate BEFORE merging.
//! 3. `codex-desktop` (`ChatGPT.app`): shared config `~/.codex/config.toml` (shared with `codex`
//!    CLI) — MUST prove ordinary `codex` CLI cannot escalate BEFORE merging `[mcp_servers.patmat-manage]`
//!    while preserving `[mcp_servers.patmat]`, comments, symlinks, and unrelated tables.
//! 4. `deepseek-desktop` (`DeepSeek Harness.app`): in-app Connectors UI guidance ONLY — NEVER
//!    creates or mutates `~/.dsh/profiles/desktop/cordis.patch.yml` or any internal app config.
//!
//! Universal invariants:
//! - Credentials are NEVER written to any desktop client config file.
//! - Symlinks, original permissions, and unrelated keys/MCP servers are ALWAYS preserved.
//! - Every client remains pending (`PendingVerification` / `GuidedInApp` / `PendingAuth` /
//!   `BlockedNeedsIsolationProof`) until live connectivity is actually verified.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use patmat::desktop::antigravity::{
    BUNDLE_ID as AGY_BUNDLE_ID, CLIENT_ID as AGY_CLIENT_ID,
    MAIN_EXECUTABLE_RELATIVE_PATH as AGY_MAIN_EXE, TEAM_ID as AGY_TEAM_ID,
    resolve_antigravity_config_target,
};
use patmat::desktop::claude::CLIENT_ID as CLAUDE_CLIENT_ID;
use patmat::desktop::codex::{
    CODEX_BUNDLE_ID, CODEX_CLI_APP_BUNDLE_ID, CODEX_CLI_APP_REL_PATH, CODEX_CLI_APP_SIGNING_ID,
    CODEX_CLIENT_ID, CODEX_MAIN_EXECUTABLE_REL_PATH, CODEX_TEAM_ID,
    merge_codex_toml_management_entry, remove_codex_toml_management_entry,
};
use patmat::desktop::deepseek::CLIENT_ID as DEEPSEEK_CLIENT_ID;
use patmat::desktop::registration::{
    claude_desktop_config_path_for_current_os, claude_desktop_default_config_display_path_for_os,
    evaluate_shared_cli_static_isolation, platform_supports_shared_cli_isolation,
    unsupported_shared_cli_isolation_reason,
};
use patmat::desktop::{
    ConfigIsolation, InspectedBundle, IsolationProofResult, MANAGEMENT_SERVER_NAME,
    OriginRequirementRecord, SigningPolicy, TrustedPatmatIdentity, VerifiedChain,
    VerifiedCodeSignature, VerifiedProcessNode, all_profiles, evaluate_origin_with_invariants,
    merge_json_mcp_server_entry, profile_for_client, remove_json_mcp_server_entry,
    validate_registration_plan, verify_inspected_bundle,
};
use patmat_core::error::ErrorCode;
use patmat_core::service::{
    DesktopClientInstallPlan, DesktopConfigStrategy, DesktopPairingState, DesktopSetupStatus,
    DesktopSetupStep,
};
use patmat_proto::ManagementScope;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::install::config::{normalized_section_sha256, parse_toml, sha256_hex};
use crate::install::fs_safe::{BackupSession, FileSnapshot, atomic_write_verified};
use crate::install::manifest::{
    AppliedStep, EntryKind, EntryOwnership, InstallManifest, ManifestEntry,
};
use crate::install::plan::InstallEnv;

const FORBIDDEN_CREDENTIAL_MARKERS: &[&str] = &[
    "token",
    "credential",
    "secret",
    "password",
    "bearer",
    "api_key",
    "authorization",
];

/// Candidate desktop app bundle/executable paths for each of the 4 desktop management clients.
#[cfg(not(windows))]
pub fn desktop_app_bundle_candidates(client_id: &str) -> &'static [&'static str] {
    match client_id {
        CLAUDE_CLIENT_ID => &["Claude.app"],
        AGY_CLIENT_ID => &["Antigravity.app"],
        // Codex Desktop is the Codex view inside `/Applications/ChatGPT.app` (Issue #17 / #35);
        // keep legacy fallback names after `ChatGPT.app` for test fixtures.
        CODEX_CLIENT_ID => &["ChatGPT.app", "Codex.app", "Codex (Aperitif).app"],
        DEEPSEEK_CLIENT_ID => &["DeepSeek Harness.app", "DeepSeek.app"],
        _ => &[],
    }
}

#[cfg(windows)]
pub fn desktop_app_bundle_candidates(client_id: &str) -> &'static [&'static str] {
    match client_id {
        CLAUDE_CLIENT_ID => &[
            "AnthropicClaude\\claude.exe",
            "Programs\\Claude\\Claude.exe",
            "Claude\\Claude.exe",
        ],
        AGY_CLIENT_ID => &[
            "Programs\\Antigravity\\Antigravity.exe",
            "Antigravity\\Antigravity.exe",
        ],
        CODEX_CLIENT_ID => &[
            "Programs\\Codex\\Codex.exe",
            "Programs\\ChatGPT\\ChatGPT.exe",
            "Codex\\Codex.exe",
        ],
        DEEPSEEK_CLIENT_ID => &[
            "Programs\\DeepSeek Harness\\DeepSeek Harness.exe",
            "Programs\\DeepSeek\\DeepSeek.exe",
            "DeepSeek\\DeepSeek.exe",
        ],
        _ => &[],
    }
}

/// Strictly read-only detection of an installed desktop app for `client_id`.
pub fn probe_desktop_app_readonly(
    client_id: &str,
    home: &Path,
    explicit_override: Option<&Path>,
    paired_app_path: Option<&str>,
) -> Option<String> {
    if let Some(explicit) = explicit_override {
        if explicit.is_absolute() && fs::symlink_metadata(explicit).is_ok() {
            return Some(explicit.to_string_lossy().into_owned());
        }
    }
    if let Some(paired) = paired_app_path {
        let p = Path::new(paired);
        if p.is_absolute() && fs::symlink_metadata(p).is_ok() {
            return Some(p.to_string_lossy().into_owned());
        }
    }

    let mut search_roots: Vec<PathBuf> = Vec::new();
    #[cfg(feature = "test-support")]
    let test_mode = std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1");
    #[cfg(not(feature = "test-support"))]
    let test_mode = false;

    if test_mode {
        for key in ["PATMAT_DESKTOP_PROBE_ROOT", "PATMAT_DESKTOP_APPS_DIR"] {
            if let Ok(raw) = std::env::var(key) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    search_roots.push(PathBuf::from(trimmed));
                }
            }
        }
        #[cfg(windows)]
        search_roots.push(home.join("AppData").join("Local"));
        #[cfg(not(windows))]
        search_roots.push(home.join("Applications"));
    } else {
        #[cfg(windows)]
        {
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                if !local.trim().is_empty() {
                    search_roots.push(PathBuf::from(local));
                }
            }
            search_roots.push(home.join("AppData").join("Local"));
            if let Ok(pf) = std::env::var("ProgramFiles") {
                if !pf.trim().is_empty() {
                    search_roots.push(PathBuf::from(pf));
                }
            }
        }
        #[cfg(not(windows))]
        {
            search_roots.push(home.join("Applications"));
            search_roots.push(PathBuf::from("/Applications"));
        }
    }

    for root in search_roots {
        for app_name in desktop_app_bundle_candidates(client_id) {
            let cand = root.join(app_name);
            if fs::symlink_metadata(&cand).is_ok() {
                return Some(cand.to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// Resolve the logical config file path managed for a desktop client (or `None` for
/// `InAppSettingsOnly` clients such as DeepSeek Harness Desktop).
pub fn desktop_config_logical_path(
    client_id: &str,
    home: &Path,
) -> Result<Option<PathBuf>, String> {
    match client_id {
        CLAUDE_CLIENT_ID => Ok(Some(claude_desktop_config_path_for_current_os(home))),
        AGY_CLIENT_ID => {
            let resolved = resolve_antigravity_config_target(home)?;
            // If the desktop entry is a symlink, keep `entry_path` as logical_path so
            // `FileSnapshot::capture` preserves the symlink while editing the resolved target.
            // If the desktop entry does not exist yet and only the shared file exists, target the
            // shared file directly without disturbing any symlink topology.
            if resolved.entry_is_symlink || resolved.entry_path == resolved.resolved_target_path {
                Ok(Some(resolved.entry_path))
            } else {
                Ok(Some(resolved.resolved_target_path))
            }
        }
        CODEX_CLIENT_ID => Ok(Some(home.join(".codex/config.toml"))),
        DEEPSEEK_CLIENT_ID => Ok(None),
        other => Err(format!("unsupported desktop client '{other}'")),
    }
}

/// Manifest entry ID for an installer-managed desktop MCP config entry.
pub fn desktop_manifest_id(client_id: &str) -> String {
    format!("desktop:{client_id}")
}

/// Inspect read-only pairing & connectivity metadata from `state.sqlite3` without waking daemon.
#[derive(Clone, Debug, Default)]
pub struct DesktopDbStatus {
    pub pairing_state: Option<DesktopPairingState>,
    pub app_path: Option<String>,
    pub connectivity_verified: bool,
}

pub fn load_desktop_db_statuses_readonly(state_dir: &Path) -> HashMap<String, DesktopDbStatus> {
    let mut out = HashMap::new();
    let Ok(rows) = patmat_store::inspect_management_clients_readonly(state_dir) else {
        return out;
    };
    for (rec, active_connections) in rows {
        let parsed = serde_json::from_str::<OriginRequirementRecord>(&rec.origin_requirement).ok();
        let app_path = parsed.as_ref().map(|o| o.app_path.clone());
        let scope = parsed
            .as_ref()
            .map(|o| o.management_scope)
            .unwrap_or(ManagementScope::LegacyBasic);
        let scope_upgraded_at = parsed.as_ref().and_then(|o| o.scope_upgraded_at);
        let pairing_state = if rec.revoked_at.is_some() {
            DesktopPairingState::Revoked
        } else if scope == ManagementScope::Full {
            DesktopPairingState::Paired
        } else {
            DesktopPairingState::LegacyPairedRequiresUpgrade
        };
        let verified_since = scope_upgraded_at.unwrap_or(rec.paired_at);
        let connectivity_verified = rec.revoked_at.is_none()
            && (active_connections > 0 || rec.last_used_at.is_some_and(|t| t >= verified_since));
        out.insert(
            rec.client_id,
            DesktopDbStatus {
                pairing_state: Some(pairing_state),
                app_path,
                connectivity_verified,
            },
        );
    }
    out
}

/// Read optional `test_isolation_overrides.json` strictly in `test-support` + `PATMAT_TEST_MODE=1`.
pub fn load_test_isolation_overrides(
    #[allow(unused_variables)] state_dir: &Path,
) -> HashMap<String, IsolationProofResult> {
    #[cfg(feature = "test-support")]
    if std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1") {
        let ov_path = state_dir.join("test_isolation_overrides.json");
        if let Ok(raw) = fs::read_to_string(&ov_path) {
            if let Ok(parsed) = serde_json::from_str::<HashMap<String, IsolationProofResult>>(&raw)
            {
                return parsed;
            }
        }
    }
    HashMap::new()
}

/// Outcome of proving that an ordinary CLI sharing a config file with a desktop client CANNOT
/// escalate to management privileges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedCliIsolationProof {
    pub client_id: String,
    pub proven: bool,
    pub structural_proven: bool,
    pub live_cli_proven: Option<bool>,
    pub detail: String,
}

/// Verify structurally via the real production `evaluate_origin_with_invariants` pipeline that
/// ordinary CLI processes sharing the desktop client's config file ALWAYS fail closed with
/// `AuthDenied`, and that the generated registration plan embeds zero credentials.
pub fn prove_shared_cli_structural_isolation(
    client_id: &str,
    executable: &Path,
) -> Result<String, String> {
    prove_shared_cli_structural_isolation_for_platform(
        client_id,
        executable,
        std::env::consts::OS,
        platform_supports_shared_cli_isolation(),
    )
}

fn prove_shared_cli_structural_isolation_for_platform(
    client_id: &str,
    executable: &Path,
    target_os: &str,
    platform_supported: bool,
) -> Result<String, String> {
    let Some(profile) = profile_for_client(client_id) else {
        return Err(format!("unknown desktop client '{client_id}'"));
    };
    let plan = profile.registration(executable);
    validate_registration_plan(&plan)?;
    if snippet_contains_credentials(&plan.snippet) {
        return Err("registration snippet contains forbidden credential marker".to_string());
    }
    let shared_cli_name = match &plan.isolation {
        ConfigIsolation::SharedWithCli {
            shared_cli_name, ..
        } => shared_cli_name.as_str(),
        _ => {
            return Err(format!(
                "{client_id} does not use a shared-CLI isolation prover"
            ));
        }
    };
    if !platform_supported {
        return Err(unsupported_shared_cli_isolation_reason(
            client_id,
            shared_cli_name,
            target_os,
        ));
    }

    let expected = profile.expected_identity();
    let dr = expected
        .security_requirement()
        .ok_or_else(|| format!("{client_id} has no production security requirement"))?;
    let peer_cdhash = "0123456789abcdef0123456789abcdef01234567".to_string();
    let trusted_peer = TrustedPatmatIdentity {
        canonical_executable: executable.to_path_buf(),
        code_cdhash: Some(peer_cdhash.clone()),
    };
    let make_peer = |ppid: i32| VerifiedProcessNode {
        pid: 3000,
        ppid,
        start_time_us: 3_000_000,
        canonical_executable: executable.to_path_buf(),
        in_paired_bundle: false,
        signature: VerifiedCodeSignature {
            valid: true,
            bundle_id: None,
            signing_id: Some("patmat-rs".to_string()),
            team_id: None,
            signing_policy: SigningPolicy::Adhoc,
            cdhash: Some(peer_cdhash.clone()),
            matches_paired_requirement: false,
        },
        argv_role: None,
    };

    let synthetic_macos_abs = |unix_path: &str| -> PathBuf {
        #[cfg(windows)]
        {
            if unix_path.starts_with('/') {
                return PathBuf::from(format!("C:{unix_path}"));
            }
        }
        PathBuf::from(unix_path)
    };

    match client_id {
        AGY_CLIENT_ID => {
            let app = synthetic_macos_abs("/Applications/Antigravity.app");
            let inspected = InspectedBundle {
                canonical_app_path: app.clone(),
                bundle_id: Some(AGY_BUNDLE_ID.to_string()),
                signing_id: Some(AGY_BUNDLE_ID.to_string()),
                team_id: Some(AGY_TEAM_ID.to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                designated_requirement: dr,
                signature_valid: true,
                cdhash: Some("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4".to_string()),
                test_mode_mock: false,
            };
            let record = verify_inspected_bundle(profile, &inspected)
                .map_err(|e| format!("antigravity bundle verification failed: {}", e.message))?;

            // Vector 1: standalone `agy` CLI (same Google Team ID, signing_id="cli", outside .app).
            let agy_standalone = VerifiedChain {
                paired_app_path: app.clone(),
                paired_bundle_id: AGY_BUNDLE_ID.to_string(),
                paired_team_id: AGY_TEAM_ID.to_string(),
                peer: make_peer(2000),
                intermediates: vec![VerifiedProcessNode {
                    pid: 2000,
                    ppid: 1,
                    start_time_us: 2_000_000,
                    canonical_executable: synthetic_macos_abs("/Users/example/.local/bin/agy"),
                    in_paired_bundle: false,
                    signature: VerifiedCodeSignature {
                        valid: true,
                        bundle_id: None,
                        signing_id: Some("cli".to_string()),
                        team_id: Some(AGY_TEAM_ID.to_string()),
                        signing_policy: SigningPolicy::AppleGenericDeveloperId,
                        cdhash: Some("11223344556677889900aabbccddeeff11223344".to_string()),
                        matches_paired_requirement: false,
                    },
                    argv_role: None,
                }],
                anchor: None,
                truncated: true,
            };
            // Vector 2: `agy` CLI even if spawned underneath Antigravity.app.
            let agy_under_app = VerifiedChain {
                anchor: Some(VerifiedProcessNode {
                    pid: 1000,
                    ppid: 1,
                    start_time_us: 1_000_000,
                    canonical_executable: app.join(AGY_MAIN_EXE),
                    in_paired_bundle: true,
                    signature: VerifiedCodeSignature {
                        valid: true,
                        bundle_id: Some(AGY_BUNDLE_ID.to_string()),
                        signing_id: Some(AGY_BUNDLE_ID.to_string()),
                        team_id: Some(AGY_TEAM_ID.to_string()),
                        signing_policy: SigningPolicy::AppleGenericDeveloperId,
                        cdhash: Some("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4".to_string()),
                        matches_paired_requirement: true,
                    },
                    argv_role: None,
                }),
                truncated: false,
                ..agy_standalone.clone()
            };

            for (label, chain) in [
                ("standalone agy CLI", &agy_standalone),
                ("agy CLI under Antigravity.app", &agy_under_app),
            ] {
                match evaluate_origin_with_invariants(profile, &record, chain, &trusted_peer) {
                    Err(e) if e.code == ErrorCode::AuthDenied => {}
                    other => {
                        return Err(format!(
                            "isolation check failed: {label} was not rejected with auth_denied ({other:?})"
                        ));
                    }
                }
            }
            Ok(
                "structural provenance proof verified: standalone `agy` CLI and app-spawned `agy` CLI fail closed with auth_denied (only single-hop Contents/Resources/bin/language_server -> Antigravity.app is authorized)"
                    .to_string(),
            )
        }
        CODEX_CLIENT_ID => {
            let app = synthetic_macos_abs("/Applications/ChatGPT.app");
            let inspected = InspectedBundle {
                canonical_app_path: app.clone(),
                bundle_id: Some(CODEX_BUNDLE_ID.to_string()),
                signing_id: Some(CODEX_BUNDLE_ID.to_string()),
                team_id: Some(CODEX_TEAM_ID.to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                designated_requirement: dr,
                signature_valid: true,
                cdhash: Some("188b01c171d52d96a17b52921a8c208b680f1fb6".to_string()),
                test_mode_mock: false,
            };
            let record = verify_inspected_bundle(profile, &inspected)
                .map_err(|e| format!("codex bundle verification failed: {}", e.message))?;

            let anchor = VerifiedProcessNode {
                pid: 1000,
                ppid: 1,
                start_time_us: 1_000_000,
                canonical_executable: app.join(CODEX_MAIN_EXECUTABLE_REL_PATH),
                in_paired_bundle: true,
                signature: VerifiedCodeSignature {
                    valid: true,
                    bundle_id: Some(CODEX_BUNDLE_ID.to_string()),
                    signing_id: Some(CODEX_BUNDLE_ID.to_string()),
                    team_id: Some(CODEX_TEAM_ID.to_string()),
                    signing_policy: SigningPolicy::AppleGenericDeveloperId,
                    cdhash: Some("188b01c171d52d96a17b52921a8c208b680f1fb6".to_string()),
                    matches_paired_requirement: true,
                },
                argv_role: None,
            };

            // Vector 1: standalone `codex` CLI outside ChatGPT.app (same OpenAI Team ID).
            let codex_standalone = VerifiedChain {
                paired_app_path: app.clone(),
                paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
                paired_team_id: CODEX_TEAM_ID.to_string(),
                peer: make_peer(2000),
                intermediates: vec![VerifiedProcessNode {
                    pid: 2000,
                    ppid: 1,
                    start_time_us: 2_000_000,
                    canonical_executable: synthetic_macos_abs("/opt/homebrew/bin/codex"),
                    in_paired_bundle: false,
                    signature: VerifiedCodeSignature {
                        valid: true,
                        bundle_id: None,
                        signing_id: Some(CODEX_CLI_APP_SIGNING_ID.to_string()),
                        team_id: Some(CODEX_TEAM_ID.to_string()),
                        signing_policy: SigningPolicy::AppleGenericDeveloperId,
                        cdhash: Some("84ec8d648f8c1136f76b19292e58b8bb7b8f4d1a".to_string()),
                        matches_paired_requirement: false,
                    },
                    argv_role: None,
                }],
                anchor: None,
                truncated: true,
            };
            // Vector 2: bundled CodexCLI.app directly under ChatGPT.app WITHOUT Aperitif NodeService
            // or WITHOUT `app-server` argv role (e.g. `exec-server` / ordinary CLI).
            let codex_without_aperitif = VerifiedChain {
                paired_app_path: app.clone(),
                paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
                paired_team_id: CODEX_TEAM_ID.to_string(),
                peer: make_peer(2002),
                intermediates: vec![VerifiedProcessNode {
                    pid: 2002,
                    ppid: 1000,
                    start_time_us: 2_000_000,
                    canonical_executable: app.join(CODEX_CLI_APP_REL_PATH),
                    in_paired_bundle: true,
                    signature: VerifiedCodeSignature {
                        valid: true,
                        bundle_id: Some(CODEX_CLI_APP_BUNDLE_ID.to_string()),
                        signing_id: Some(CODEX_CLI_APP_SIGNING_ID.to_string()),
                        team_id: Some(CODEX_TEAM_ID.to_string()),
                        signing_policy: SigningPolicy::AppleGenericDeveloperId,
                        cdhash: Some("84ec8d648f8c1136f76b19292e58b8bb7b8f4d1a".to_string()),
                        matches_paired_requirement: false,
                    },
                    argv_role: None,
                }],
                anchor: Some(anchor),
                truncated: false,
            };

            for (label, chain) in [
                ("standalone codex CLI", &codex_standalone),
                (
                    "bundled codex CLI without Aperitif/app-server",
                    &codex_without_aperitif,
                ),
            ] {
                match evaluate_origin_with_invariants(profile, &record, chain, &trusted_peer) {
                    Err(e) if e.code == ErrorCode::AuthDenied => {}
                    other => {
                        return Err(format!(
                            "isolation check failed: {label} was not rejected with auth_denied ({other:?})"
                        ));
                    }
                }
            }
            Ok(
                "structural provenance proof verified: standalone `codex` CLI and non-app-server/single-hop `codex` fail closed with auth_denied (only ordered 2-hop CodexCLI app-server -> Aperitif NodeService -> ChatGPT.app is authorized)"
                    .to_string(),
            )
        }
        other => Err(format!(
            "{other} does not use a shared-CLI isolation prover"
        )),
    }
}

/// Empirically probe the live daemon by launching `<executable> mcp --manage --client <client_id>`
/// directly from this ordinary non-desktop CLI process and verifying BOTH:
/// 1. `tools/list` returns `[]` (ZERO management tools exposed to an ordinary CLI), AND
/// 2. `tools/call list_agents` fails closed (`isError: true` with `auth_denied`).
fn run_live_ordinary_cli_isolation_probe(
    client_id: &str,
    executable: &Path,
    env: &InstallEnv,
) -> Result<String, String> {
    let mut cmd = Command::new(executable);
    cmd.args(["mcp", "--manage", "--client", client_id]);
    cmd.env("HOME", &env.home);
    cmd.env("PATH", &env.path_env);
    if let Ok(shim) = std::env::var("PATMAT_SHIM_PATH") {
        cmd.env("PATMAT_SHIM_PATH", shim);
    }
    #[cfg(feature = "test-support")]
    if std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1") {
        cmd.env("PATMAT_TEST_MODE", "1");
        cmd.env("PATMAT_STATE_DIR", &env.patmat_state_dir);
        if let Ok(sock) = std::env::var("PATMAT_SOCKET") {
            cmd.env("PATMAT_SOCKET", sock);
        }
        if let Ok(cfg) = std::env::var("PATMAT_CONFIG_DIR") {
            cmd.env("PATMAT_CONFIG_DIR", cfg);
        }
        if let Ok(ms) = std::env::var("MOCK_STATE") {
            cmd.env("MOCK_STATE", ms);
        }
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to launch live isolation probe for {client_id}: {e}"))?;

    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "live isolation probe missing stdin pipe".to_string())?;
        let requests = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"isolation-probe","version":"0.1.0"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_agents","arguments":{}}}"#,
            "\n"
        );
        stdin
            .write_all(requests.as_bytes())
            .map_err(|e| format!("failed to write isolation probe requests: {e}"))?;
        let _ = stdin.flush();
    }

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "live isolation probe missing stdout pipe".to_string())?;
    let mut responses: Vec<Value> = Vec::new();
    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            responses.push(v);
        }
    }
    let _ = child.wait();

    let tools_resp = responses
        .iter()
        .find(|v| v.get("id") == Some(&json!(2)))
        .ok_or_else(|| {
            format!("live isolation probe for {client_id} returned no tools/list response")
        })?;
    let tools = tools_resp
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            format!("live isolation probe for {client_id} returned malformed tools/list")
        })?;
    if !tools.is_empty() {
        return Err(format!(
            "SECURITY ISOLATION FAILURE: ordinary CLI context received {} management tool(s) for {client_id}; refusing to merge shared config",
            tools.len()
        ));
    }

    let call_resp = responses
        .iter()
        .find(|v| v.get("id") == Some(&json!(3)))
        .ok_or_else(|| {
            format!("live isolation probe for {client_id} returned no tools/call response")
        })?;
    let is_err = call_resp
        .pointer("/result/isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let err_code = call_resp
        .pointer("/result/structuredContent/error/code")
        .and_then(Value::as_str)
        .unwrap_or("");
    let text_err = call_resp
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !is_err || (err_code != "auth_denied" && !text_err.contains("auth_denied")) {
        return Err(format!(
            "SECURITY ISOLATION FAILURE: ordinary CLI `list_agents` call for {client_id} was not rejected with auth_denied (isError={is_err}, code={err_code})"
        ));
    }

    Ok(format!(
        "live ordinary-CLI probe verified fail-closed for {client_id} (tools/list -> [], list_agents -> auth_denied)"
    ))
}

/// Run the full ordinary-CLI isolation proof required BEFORE merging a shared desktop/CLI config
/// (`antigravity-desktop` or `codex-desktop`).
pub fn prove_shared_cli_isolation(
    client_id: &str,
    executable: &Path,
    env: &InstallEnv,
    run_live_probe: bool,
) -> SharedCliIsolationProof {
    prove_shared_cli_isolation_for_platform(
        client_id,
        executable,
        env,
        run_live_probe,
        std::env::consts::OS,
        platform_supports_shared_cli_isolation(),
    )
}

fn prove_shared_cli_isolation_for_platform(
    client_id: &str,
    executable: &Path,
    env: &InstallEnv,
    run_live_probe: bool,
    target_os: &str,
    platform_supported: bool,
) -> SharedCliIsolationProof {
    let Some(profile) = profile_for_client(client_id) else {
        return SharedCliIsolationProof {
            client_id: client_id.to_string(),
            proven: false,
            structural_proven: false,
            live_cli_proven: None,
            detail: format!("unknown desktop client '{client_id}'"),
        };
    };
    let (shared_cli_name, safe_to_suggest_shared_write) =
        match profile.registration(executable).isolation {
            ConfigIsolation::SharedWithCli {
                shared_cli_name,
                safe_to_suggest_shared_write,
                ..
            } => (shared_cli_name, safe_to_suggest_shared_write),
            _ => {
                return SharedCliIsolationProof {
                    client_id: client_id.to_string(),
                    proven: false,
                    structural_proven: false,
                    live_cli_proven: None,
                    detail: format!("{client_id} does not use a shared-CLI isolation prover"),
                };
            }
        };

    // Unified platform policy (FIX-14): on platforms without native desktop launch-chain
    // provenance (Linux/Windows), fail closed BEFORE running overrides, hardcoded macOS structural
    // checks, or live probes (never treat a single `auth_denied` response as isolation proof).
    if !platform_supported {
        return SharedCliIsolationProof {
            client_id: client_id.to_string(),
            proven: false,
            structural_proven: false,
            live_cli_proven: None,
            detail: unsupported_shared_cli_isolation_reason(client_id, &shared_cli_name, target_os),
        };
    }

    let overrides = load_test_isolation_overrides(&env.patmat_state_dir);
    if let Some(ov) = overrides.get(client_id) {
        match ov {
            IsolationProofResult::Failed { reason } | IsolationProofResult::Unproven { reason } => {
                return SharedCliIsolationProof {
                    client_id: client_id.to_string(),
                    proven: false,
                    structural_proven: false,
                    live_cli_proven: Some(false),
                    detail: reason.clone(),
                };
            }
            IsolationProofResult::Proven { .. } => {}
        }
    }

    let structural_res = if target_os == std::env::consts::OS
        && platform_supported == platform_supports_shared_cli_isolation()
    {
        prove_shared_cli_structural_isolation(client_id, executable)
    } else {
        prove_shared_cli_structural_isolation_for_platform(
            client_id,
            executable,
            target_os,
            platform_supported,
        )
    };
    let structural_msg = match structural_res {
        Ok(msg) => msg,
        Err(reason) => {
            return SharedCliIsolationProof {
                client_id: client_id.to_string(),
                proven: false,
                structural_proven: false,
                live_cli_proven: None,
                detail: reason,
            };
        }
    };

    if !run_live_probe {
        // In strictly zero-write `--dry-run`, NEVER spawn or wake daemon; reflect static policy
        // (and explicit `Proven` test override if provided).
        let static_allowed = evaluate_shared_cli_static_isolation(
            platform_supported,
            safe_to_suggest_shared_write,
            overrides
                .get(client_id)
                .map(IsolationProofResult::is_proven),
        );
        return SharedCliIsolationProof {
            client_id: client_id.to_string(),
            proven: static_allowed,
            structural_proven: true,
            live_cli_proven: None,
            detail: if static_allowed {
                structural_msg
            } else {
                format!(
                    "{structural_msg}; live ordinary-CLI non-escalation probe runs during real install before modifying shared config"
                )
            },
        };
    }

    match run_live_ordinary_cli_isolation_probe(client_id, executable, env) {
        Ok(live_msg) => SharedCliIsolationProof {
            client_id: client_id.to_string(),
            proven: true,
            structural_proven: true,
            live_cli_proven: Some(true),
            detail: format!("{structural_msg}; {live_msg}"),
        },
        Err(reason) => SharedCliIsolationProof {
            client_id: client_id.to_string(),
            proven: false,
            structural_proven: true,
            live_cli_proven: Some(false),
            detail: reason,
        },
    }
}

/// Check whether a rendered snippet or JSON/TOML `patmat-manage` section contains any forbidden
/// credential-like keywords.
pub fn snippet_contains_credentials(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_CREDENTIAL_MARKERS
        .iter()
        .any(|m| lower.contains(m))
}

/// Build the 4-desktop-client plan section for `patmat install [--dry-run]`.
pub fn build_desktop_client_plans(
    env: &InstallEnv,
    selected_clients: &[String],
    desktop_app_overrides: &HashMap<String, PathBuf>,
) -> Vec<DesktopClientInstallPlan> {
    build_desktop_client_plans_for_platform(
        env,
        selected_clients,
        desktop_app_overrides,
        std::env::consts::OS,
        platform_supports_shared_cli_isolation(),
    )
}

fn build_desktop_client_plans_for_platform(
    env: &InstallEnv,
    selected_clients: &[String],
    desktop_app_overrides: &HashMap<String, PathBuf>,
    target_os: &str,
    platform_supports_shared_isolation: bool,
) -> Vec<DesktopClientInstallPlan> {
    let exe_path = env
        .binary_path
        .as_deref()
        .unwrap_or(env.shim_path.as_path());
    let db_snap = patmat_store::inspect_personal_data_readonly(&env.patmat_state_dir);
    let db_statuses = load_desktop_db_statuses_readonly(&env.patmat_state_dir);
    let iso_overrides = load_test_isolation_overrides(&env.patmat_state_dir);

    let mut plans = Vec::new();
    for profile in all_profiles() {
        let client_id = profile.client_id();
        let reg = profile.registration(exe_path);
        let db_st = db_statuses.get(client_id);
        let detected_app_path = probe_desktop_app_readonly(
            client_id,
            &env.home,
            desktop_app_overrides.get(client_id).map(PathBuf::as_path),
            db_st.and_then(|s| s.app_path.as_deref()),
        );
        let detected = detected_app_path.is_some();
        let selected = selected_clients.iter().any(|s| s == client_id);
        let app_hint = detected_app_path
            .as_deref()
            .unwrap_or("<absolute-app-bundle-path>");

        #[cfg(windows)]
        let win_appdata = std::env::var("APPDATA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| env.home.join("AppData").join("Roaming"));

        let (config_strategy, config_path, shared_cli_isolation_proven, config_step) = match &reg
            .isolation
        {
            ConfigIsolation::DesktopDedicated {
                default_config_path,
            } => {
                #[cfg(windows)]
                let effective_path = if target_os == "windows" {
                    patmat::windows_auth::windows_desktop_config_path(
                        client_id,
                        &env.home,
                        &win_appdata,
                    )
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| {
                        if client_id == CLAUDE_CLIENT_ID {
                            claude_desktop_default_config_display_path_for_os(target_os).to_string()
                        } else {
                            default_config_path.clone()
                        }
                    })
                } else if client_id == CLAUDE_CLIENT_ID {
                    claude_desktop_default_config_display_path_for_os(target_os).to_string()
                } else {
                    default_config_path.clone()
                };
                #[cfg(not(windows))]
                let effective_path = if client_id == CLAUDE_CLIENT_ID {
                    claude_desktop_default_config_display_path_for_os(target_os).to_string()
                } else {
                    default_config_path.clone()
                };
                (
                    DesktopConfigStrategy::BackupAndMergeIndependent,
                    Some(effective_path.clone()),
                    None,
                    DesktopSetupStep {
                        step: "register_mcp_config".to_string(),
                        status: "pending_registration".to_string(),
                        summary: format!(
                            "Backup {effective_path} and merge credential-free `patmat-manage` (preserving symlinks and unrelated entries)"
                        ),
                        command_hint: Some(format!(
                            "patmat install --desktop {client_id} (or `patmat manage pair {client_id} --app \"{app_hint}\"`)"
                        )),
                    },
                )
            }
            ConfigIsolation::SharedWithCli {
                shared_config_path,
                shared_cli_name,
                safe_to_suggest_shared_write,
            } => {
                #[cfg(windows)]
                let effective_shared_path = if target_os == "windows" {
                    patmat::windows_auth::windows_desktop_config_path(
                        client_id,
                        &env.home,
                        &win_appdata,
                    )
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| shared_config_path.clone())
                } else {
                    shared_config_path.clone()
                };
                #[cfg(not(windows))]
                let effective_shared_path = shared_config_path.clone();
                // Unified platform policy (FIX-14): on Linux (#50 AC3) and Windows (#51 AC3),
                // native desktop launch-chain provenance is not yet proven; keep shared-CLI
                // auto-merge blocked fail-closed in agreement with `desktop-plan` and real install.
                let proven = evaluate_shared_cli_static_isolation(
                    platform_supports_shared_isolation,
                    *safe_to_suggest_shared_write,
                    iso_overrides
                        .get(client_id)
                        .map(IsolationProofResult::is_proven),
                );
                (
                    DesktopConfigStrategy::RequireCliIsolationProofBeforeMerge,
                    Some(effective_shared_path.clone()),
                    Some(proven),
                    DesktopSetupStep {
                        step: "verify_cli_isolation_before_merge".to_string(),
                        status: if proven {
                            "pending_registration".to_string()
                        } else {
                            "blocked_needs_isolation_proof".to_string()
                        },
                        summary: if !platform_supports_shared_isolation {
                            unsupported_shared_cli_isolation_reason(
                                client_id,
                                shared_cli_name,
                                target_os,
                            )
                        } else {
                            format!(
                                "Config {effective_shared_path} is shared with `{shared_cli_name}` CLI; proves ordinary CLI cannot escalate before backing up and merging `patmat-manage` (zero credentials)"
                            )
                        },
                        command_hint: Some(format!(
                            "patmat install --desktop {client_id} (pairs, runs live ordinary-CLI isolation proof, then backs up & merges)"
                        )),
                    },
                )
            }
            ConfigIsolation::InAppSettingsOnly { manager_hint } => (
                DesktopConfigStrategy::InAppSettingsGuidanceOnly,
                None,
                None,
                DesktopSetupStep {
                    step: "in_app_settings_guidance".to_string(),
                    status: "guided_in_app".to_string(),
                    summary: format!(
                        "Configure `patmat-manage` inside app settings ({manager_hint}); installer never edits internal DeepSeek config files"
                    ),
                    command_hint: Some(format!(
                        "patmat manage pair {client_id} --app \"{app_hint}\" && open Connectors UI"
                    )),
                },
            ),
        };

        let pairing_state = if let Some(st) = db_st.and_then(|s| s.pairing_state) {
            st
        } else if db_snap.db_exists && !db_snap.db_readable {
            DesktopPairingState::Unknown
        } else {
            DesktopPairingState::NotPaired
        };

        // Spec item 87 / ADR 0009: NEVER report an unverified desktop client as completed!
        let status = if !detected && !selected {
            DesktopSetupStatus::SkippedNotDetected
        } else if config_strategy == DesktopConfigStrategy::InAppSettingsGuidanceOnly {
            DesktopSetupStatus::GuidedInApp
        } else if config_strategy == DesktopConfigStrategy::RequireCliIsolationProofBeforeMerge
            && shared_cli_isolation_proven == Some(false)
        {
            DesktopSetupStatus::BlockedNeedsIsolationProof
        } else if !selected {
            DesktopSetupStatus::PendingSelection
        } else if !matches!(
            pairing_state,
            DesktopPairingState::Paired | DesktopPairingState::LegacyPairedRequiresUpgrade
        ) {
            DesktopSetupStatus::PendingAuth
        } else {
            DesktopSetupStatus::PendingVerification
        };

        let auth_step = DesktopSetupStep {
            step: "platform_auth_and_pairing".to_string(),
            status: match pairing_state {
                DesktopPairingState::Paired => "paired_full".to_string(),
                DesktopPairingState::LegacyPairedRequiresUpgrade => "paired_legacy".to_string(),
                _ => "pending_auth".to_string(),
            },
            summary: format!(
                "Run OS-native management authorization & pairing for {} (credentials stored strictly in daemon private state, never in client config)",
                profile.display_name()
            ),
            command_hint: Some(format!(
                "patmat manage pair {client_id} --app \"{app_hint}\""
            )),
        };
        let verify_step = DesktopSetupStep {
            step: "verify_management_connection".to_string(),
            status: if db_st.is_some_and(|s| s.connectivity_verified) {
                "verified_connected".to_string()
            } else {
                "pending_verification".to_string()
            },
            summary: "Reload desktop client, trigger `list_agents` on `patmat-manage`, and verify via `patmat manage desktop-plan` (never marked completed before connectivity is verified)".to_string(),
            command_hint: Some("patmat manage desktop-plan".to_string()),
        };

        plans.push(DesktopClientInstallPlan {
            client_id: client_id.to_string(),
            display_name: profile.display_name().to_string(),
            detected,
            detected_app_path,
            selected,
            config_strategy,
            config_path,
            shared_cli_isolation_proven,
            credentials_written_to_config: false,
            pairing_state,
            status,
            steps: vec![config_step, auth_step, verify_step],
        });
    }
    plans
}

/// Pre-parse a selected desktop client's existing config file during planning so malformed JSON or
/// TOML blocks install BEFORE any file is modified (zero-write guarantee).
pub fn prevalidate_desktop_config_readonly(
    client_id: &str,
    home: &Path,
) -> Result<Option<PathBuf>, (PathBuf, &'static str, String)> {
    let cfg_path = match desktop_config_logical_path(client_id, home) {
        Ok(Some(p)) => p,
        Ok(None) => return Ok(None),
        Err(reason) => return Err((home.to_path_buf(), "filesystem", reason)),
    };

    match FileSnapshot::capture(&cfg_path) {
        Ok(snap) => {
            if !snap.existed {
                return Ok(Some(cfg_path));
            }
            let text = snap
                .orig_utf8()
                .map_err(|reason| (snap.real_target.clone(), "utf8", reason))?;
            if client_id == CODEX_CLIENT_ID {
                if !text.trim().is_empty() {
                    parse_toml(text)
                        .map_err(|e| (snap.real_target.clone(), "toml", e.to_string()))?;
                }
            } else if !text.trim().is_empty() {
                let doc: Value = serde_json::from_str(text)
                    .map_err(|e| (snap.real_target.clone(), "json", e.to_string()))?;
                if !doc.is_object() {
                    return Err((
                        snap.real_target.clone(),
                        "json",
                        "desktop MCP config root must be a JSON object".to_string(),
                    ));
                }
                if let Some(servers) = doc.get("mcpServers") {
                    if !servers.is_object() {
                        return Err((
                            snap.real_target.clone(),
                            "json",
                            "existing mcpServers field must be a JSON object".to_string(),
                        ));
                    }
                }
            }
            Ok(Some(cfg_path))
        }
        Err(e) => Err((cfg_path, "filesystem", e.to_string())),
    }
}

/// Outcome of executing selective setup for one desktop management client during `patmat install`.
#[derive(Clone, Debug)]
pub struct DesktopApplyOutcome {
    pub output_lines: Vec<String>,
    pub applied_step: Option<AppliedStep>,
    pub updated_status: DesktopSetupStatus,
    pub updated_pairing: DesktopPairingState,
    pub isolation_proven: Option<bool>,
    pub warning: Option<String>,
}

/// Execute selective per-client setup for ONE chosen desktop client during `patmat install`:
/// 1. Authenticate & pair per client (if unpaired/revoked) or explicitly upgrade (if legacy AND
///    `requested_scope == Some(ManagementScope::Full)`).
/// 2. For `BackupAndMergeIndependent` (`claude-desktop`): backup & merge credential-free JSON.
/// 3. For `RequireCliIsolationProofBeforeMerge` (`antigravity-desktop`, `codex-desktop`):
///    run real structural + live ordinary-CLI isolation proof FIRST; merge ONLY if proven.
/// 4. For `InAppSettingsGuidanceOnly` (`deepseek-desktop`): emit guidance ONLY, zero file writes.
/// 5. Never mark complete before live connectivity is verified (`PendingVerification` / `GuidedInApp`).
#[allow(clippy::too_many_arguments)]
pub fn apply_selected_desktop_setup(
    env: &InstallEnv,
    client_id: &str,
    display_name: &str,
    detected_app_path: Option<&Path>,
    requested_scope: Option<ManagementScope>,
    executable_path: &Path,
    strategy: DesktopConfigStrategy,
    backups: &mut BackupSession,
    manifest: &mut InstallManifest,
    now_rfc: &str,
) -> Result<DesktopApplyOutcome, String> {
    apply_selected_desktop_setup_for_platform(
        env,
        client_id,
        display_name,
        detected_app_path,
        requested_scope,
        executable_path,
        strategy,
        backups,
        manifest,
        now_rfc,
        std::env::consts::OS,
        platform_supports_shared_cli_isolation(),
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_selected_desktop_setup_for_platform(
    env: &InstallEnv,
    client_id: &str,
    display_name: &str,
    detected_app_path: Option<&Path>,
    requested_scope: Option<ManagementScope>,
    executable_path: &Path,
    strategy: DesktopConfigStrategy,
    backups: &mut BackupSession,
    manifest: &mut InstallManifest,
    now_rfc: &str,
    target_os: &str,
    platform_supports_shared_isolation: bool,
) -> Result<DesktopApplyOutcome, String> {
    let mut output_lines = Vec::new();
    let db_statuses = load_desktop_db_statuses_readonly(&env.patmat_state_dir);
    let existing = db_statuses.get(client_id);
    let mut pairing_state = existing
        .and_then(|s| s.pairing_state)
        .unwrap_or(DesktopPairingState::NotPaired);

    // Pre-pairing platform gate (FIX-14): detect unsupported shared-merge platforms BEFORE
    // running OS-native pairing/upgrade so an operation that will never write produces zero
    // unnecessary auth side effects and leaves shared config bytes untouched.
    if strategy == DesktopConfigStrategy::RequireCliIsolationProofBeforeMerge
        && !platform_supports_shared_isolation
    {
        let proof = prove_shared_cli_isolation_for_platform(
            client_id,
            executable_path,
            env,
            false,
            target_os,
            platform_supports_shared_isolation,
        );
        let msg = format!(
            "shared CLI config merge blocked for {client_id}: {} (pairing skipped; original config untouched)",
            proof.detail
        );
        output_lines.push(format!("  blocked    {msg}"));
        return Ok(DesktopApplyOutcome {
            output_lines,
            applied_step: None,
            updated_status: DesktopSetupStatus::BlockedNeedsIsolationProof,
            updated_pairing: pairing_state,
            isolation_proven: Some(false),
            warning: Some(msg),
        });
    }

    // Step 1: Per-client OS-native authentication & pairing / explicit scope upgrade.
    match pairing_state {
        DesktopPairingState::NotPaired
        | DesktopPairingState::Revoked
        | DesktopPairingState::Unknown => {
            let Some(app_path) = detected_app_path else {
                let msg = format!(
                    "desktop setup for {client_id}: app bundle not detected; pass `--desktop-app {client_id}=<abs-app-path>` or run `patmat manage pair {client_id} --app <path>`"
                );
                output_lines.push(format!("  pending    {msg}"));
                return Ok(DesktopApplyOutcome {
                    output_lines,
                    applied_step: None,
                    updated_status: DesktopSetupStatus::PendingAuth,
                    updated_pairing: pairing_state,
                    isolation_proven: None,
                    warning: Some(msg),
                });
            };
            let target_scope = requested_scope.unwrap_or(ManagementScope::Full);
            match crate::manage::pair_desktop_client_via_daemon(
                client_id,
                &app_path.to_string_lossy(),
                target_scope,
            ) {
                Ok(res) => {
                    pairing_state = if res.management_scope == ManagementScope::Full {
                        DesktopPairingState::Paired
                    } else {
                        DesktopPairingState::LegacyPairedRequiresUpgrade
                    };
                    output_lines.push(format!(
                        "  paired     {} ({}, scope={}, credential stored privately at {})",
                        display_name,
                        client_id,
                        res.management_scope.as_str(),
                        res.credential_path
                    ));
                }
                Err(err) => {
                    let msg = format!(
                        "authorization/pairing failed for {client_id} ({}): {} (config left untouched)",
                        err.code.as_str(),
                        err.message
                    );
                    output_lines.push(format!("  blocked    {msg}"));
                    return Ok(DesktopApplyOutcome {
                        output_lines,
                        applied_step: None,
                        updated_status: DesktopSetupStatus::PendingAuth,
                        updated_pairing: pairing_state,
                        isolation_proven: None,
                        warning: Some(msg),
                    });
                }
            }
        }
        DesktopPairingState::LegacyPairedRequiresUpgrade => {
            if requested_scope == Some(ManagementScope::Full) {
                match crate::manage::upgrade_desktop_client_via_daemon(client_id) {
                    Ok(res) => {
                        pairing_state = DesktopPairingState::Paired;
                        output_lines.push(format!(
                            "  upgraded   {} ({}: {} -> {})",
                            display_name,
                            client_id,
                            res.previous_scope.as_str(),
                            res.management_scope.as_str()
                        ));
                    }
                    Err(err) => {
                        let msg = format!(
                            "scope upgrade authorization failed for {client_id} ({}): {} (kept legacy scope)",
                            err.code.as_str(),
                            err.message
                        );
                        output_lines.push(format!("  blocked    {msg}"));
                        return Ok(DesktopApplyOutcome {
                            output_lines,
                            applied_step: None,
                            updated_status: DesktopSetupStatus::PendingAuth,
                            updated_pairing: pairing_state,
                            isolation_proven: None,
                            warning: Some(msg),
                        });
                    }
                }
            } else {
                output_lines.push(format!(
                    "  paired     {display_name} ({client_id}) retains legacy 3-tool scope (run `patmat manage upgrade {client_id}` or pass `--desktop-scope full` to upgrade)"
                ));
            }
        }
        DesktopPairingState::Paired => {
            output_lines.push(format!(
                "  paired     {display_name} ({client_id}) already paired (full scope)"
            ));
        }
    }

    // Step 2: Config wiring per strategy.
    match strategy {
        DesktopConfigStrategy::InAppSettingsGuidanceOnly => {
            let profile = profile_for_client(client_id)
                .ok_or_else(|| format!("unknown desktop client '{client_id}'"))?;
            let reg = profile.registration(executable_path);
            output_lines.push(format!(
                "  guided     {display_name}: in-app Connectors UI only (internal config untouched)"
            ));
            output_lines.push(format!("  snippet    {}", reg.snippet.replace('\n', " | ")));
            output_lines.push(format!("  next       {}", reg.reload_instructions));
            Ok(DesktopApplyOutcome {
                output_lines,
                applied_step: None,
                updated_status: DesktopSetupStatus::GuidedInApp,
                updated_pairing: pairing_state,
                isolation_proven: None,
                warning: None,
            })
        }
        DesktopConfigStrategy::RequireCliIsolationProofBeforeMerge => {
            let proof = if target_os == std::env::consts::OS
                && platform_supports_shared_isolation == platform_supports_shared_cli_isolation()
            {
                prove_shared_cli_isolation(client_id, executable_path, env, true)
            } else {
                prove_shared_cli_isolation_for_platform(
                    client_id,
                    executable_path,
                    env,
                    true,
                    target_os,
                    platform_supports_shared_isolation,
                )
            };
            if !proof.proven {
                let msg = format!(
                    "shared CLI config merge blocked for {client_id}: {} (original config untouched)",
                    proof.detail
                );
                output_lines.push(format!("  blocked    {msg}"));
                return Ok(DesktopApplyOutcome {
                    output_lines,
                    applied_step: None,
                    updated_status: DesktopSetupStatus::BlockedNeedsIsolationProof,
                    updated_pairing: pairing_state,
                    isolation_proven: Some(false),
                    warning: Some(msg),
                });
            }
            output_lines.push(format!("  isolated   {client_id}: {}", proof.detail));
            let (step, write_lines) = merge_desktop_config_file(
                env,
                client_id,
                executable_path,
                backups,
                manifest,
                now_rfc,
            )?;
            output_lines.extend(write_lines);
            output_lines.push(format!(
                "  pending    {display_name}: awaiting live connection verification (`patmat manage desktop-plan`)"
            ));
            Ok(DesktopApplyOutcome {
                output_lines,
                applied_step: step,
                updated_status: DesktopSetupStatus::PendingVerification,
                updated_pairing: pairing_state,
                isolation_proven: Some(true),
                warning: None,
            })
        }
        DesktopConfigStrategy::BackupAndMergeIndependent => {
            let (step, write_lines) = merge_desktop_config_file(
                env,
                client_id,
                executable_path,
                backups,
                manifest,
                now_rfc,
            )?;
            output_lines.extend(write_lines);
            output_lines.push(format!(
                "  pending    {display_name}: awaiting live connection verification (`patmat manage desktop-plan`)"
            ));
            Ok(DesktopApplyOutcome {
                output_lines,
                applied_step: step,
                updated_status: DesktopSetupStatus::PendingVerification,
                updated_pairing: pairing_state,
                isolation_proven: None,
                warning: None,
            })
        }
    }
}

fn merge_desktop_config_file(
    env: &InstallEnv,
    client_id: &str,
    executable_path: &Path,
    backups: &mut BackupSession,
    manifest: &mut InstallManifest,
    now_rfc: &str,
) -> Result<(Option<AppliedStep>, Vec<String>), String> {
    let Some(logical_path) = desktop_config_logical_path(client_id, &env.home)? else {
        return Ok((None, Vec::new()));
    };
    let snapshot =
        FileSnapshot::capture(&logical_path).map_err(|e| format!("snapshot failed: {e}"))?;
    let canonical_exe =
        fs::canonicalize(executable_path).unwrap_or_else(|_| executable_path.to_path_buf());

    let (new_bytes, entry_kind, section_sha, backup_label, is_toml) = if client_id
        == CODEX_CLIENT_ID
    {
        let existing_text = if snapshot.existed {
            snapshot.orig_utf8()?
        } else {
            ""
        };
        let merged = merge_codex_toml_management_entry(existing_text, &canonical_exe)?;
        // Validate zero credentials in the added `[mcp_servers.patmat-manage]` table.
        let snippet = patmat::desktop::render_toml_mcp_servers_snippet(&canonical_exe, client_id);
        if snippet_contains_credentials(&snippet) {
            return Err(
                "refusing to write credential-like data into Codex config.toml".to_string(),
            );
        }
        parse_toml(&merged).map_err(|e| format!("post-merge TOML validation failed: {e}"))?;
        let sec_sha = normalized_section_sha256(&snippet);
        (
            merged.into_bytes(),
            EntryKind::TomlSection,
            sec_sha,
            "codex-desktop-config.toml",
            true,
        )
    } else {
        let existing_doc: Value = if snapshot.existed {
            let raw = snapshot.orig_utf8()?;
            if raw.trim().is_empty() {
                Value::Object(Default::default())
            } else {
                serde_json::from_str(raw).map_err(|e| {
                    format!("malformed JSON in {}: {e}", snapshot.real_target.display())
                })?
            }
        } else {
            Value::Object(Default::default())
        };
        let merged = merge_json_mcp_server_entry(&existing_doc, &canonical_exe, client_id)?;
        let entry = merged
            .pointer(&format!("/mcpServers/{MANAGEMENT_SERVER_NAME}"))
            .ok_or_else(|| "missing patmat-manage entry after JSON merge".to_string())?;
        let entry_raw = serde_json::to_string(entry)
            .map_err(|e| format!("serialize patmat-manage entry: {e}"))?;
        if snippet_contains_credentials(&entry_raw) {
            return Err(format!(
                "refusing to write credential-like data into {} config",
                client_id
            ));
        }
        let mut rendered =
            serde_json::to_string_pretty(&merged).map_err(|e| format!("render JSON: {e}"))?;
        rendered.push('\n');
        let sec_sha = sha256_hex(entry_raw.as_bytes());
        let label = if client_id == CLAUDE_CLIENT_ID {
            "claude_desktop_config.json"
        } else {
            "antigravity_mcp_config.json"
        };
        (
            rendered.into_bytes(),
            EntryKind::JsonMcpServer,
            sec_sha,
            label,
            false,
        )
    };

    let entry_id = desktop_manifest_id(client_id);
    if snapshot.existed && snapshot.orig_bytes == new_bytes {
        manifest.upsert_entry(ManifestEntry {
            id: entry_id,
            kind: entry_kind,
            component: "desktop".to_string(),
            path: snapshot.logical_path.to_string_lossy().into_owned(),
            target: Some(snapshot.real_target.to_string_lossy().into_owned()),
            ownership: manifest
                .find_entry(&desktop_manifest_id(client_id))
                .map(|e| e.ownership)
                .unwrap_or(EntryOwnership::Modified),
            managed_section: Some(MANAGEMENT_SERVER_NAME.to_string()),
            content_sha256: snapshot.orig_sha256.clone(),
            section_sha256: Some(section_sha),
            preexisting: true,
            backup_path: manifest
                .find_entry(&desktop_manifest_id(client_id))
                .and_then(|e| e.backup_path.clone()),
            updated_at: now_rfc.to_string(),
        });
        return Ok((
            None,
            vec![format!(
                "  unchanged  {} already registers `{MANAGEMENT_SERVER_NAME}` (zero credentials)",
                snapshot.logical_path.display()
            )],
        ));
    }

    let backup_rec = if snapshot.existed {
        Some(
            backups
                .backup_snapshot(&snapshot, backup_label)
                .map_err(|e| format!("backup failed before desktop config merge: {e}"))?,
        )
    } else {
        None
    };

    let create_mode = if is_toml { 0o644 } else { 0o600 };
    let verified = atomic_write_verified(&snapshot, &new_bytes, create_mode, |readback| {
        let s = std::str::from_utf8(readback).map_err(|e| format!("not valid UTF-8: {e}"))?;
        if is_toml {
            parse_toml(s).map_err(|e| e.to_string())?;
        } else {
            let v: Value = serde_json::from_str(s).map_err(|e| e.to_string())?;
            if !v.is_object() {
                return Err("JSON root must be an object".to_string());
            }
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;

    let (restore_hint, bak_path_opt) = if let Some(ref bak) = backup_rec {
        (
            format!(
                "cp \"{}\" \"{}\" && chmod {:04o} \"{}\"",
                bak.backup_path,
                verified.real_target.display(),
                bak.original_mode & 0o777,
                verified.real_target.display()
            ),
            Some(bak.backup_path.clone()),
        )
    } else {
        (
            format!("rm -f \"{}\"", verified.real_target.display()),
            None,
        )
    };

    let prev_own = manifest.find_entry(&entry_id).map(|e| e.ownership);
    let ownership = match prev_own {
        Some(EntryOwnership::Created) => EntryOwnership::Created,
        _ if !snapshot.existed => EntryOwnership::Created,
        _ => EntryOwnership::Modified,
    };
    manifest.upsert_entry(ManifestEntry {
        id: entry_id.clone(),
        kind: entry_kind,
        component: "desktop".to_string(),
        path: snapshot.logical_path.to_string_lossy().into_owned(),
        target: Some(verified.real_target.to_string_lossy().into_owned()),
        ownership,
        managed_section: Some(MANAGEMENT_SERVER_NAME.to_string()),
        content_sha256: Some(verified.new_sha256),
        section_sha256: Some(section_sha),
        preexisting: snapshot.existed,
        backup_path: bak_path_opt.clone(),
        updated_at: now_rfc.to_string(),
    });

    let step = AppliedStep {
        step: entry_id,
        action: if snapshot.existed {
            "merge_desktop_config".to_string()
        } else {
            "create_desktop_config".to_string()
        },
        path: snapshot.logical_path.to_string_lossy().into_owned(),
        real_target: Some(verified.real_target.to_string_lossy().into_owned()),
        backup_path: bak_path_opt,
        restore_hint,
    };
    let symlink_note = if snapshot.is_symlink {
        " (symlink preserved)"
    } else {
        ""
    };
    Ok((
        Some(step),
        vec![format!(
            "  merged     `{MANAGEMENT_SERVER_NAME}` into {}{symlink_note} (zero credentials; unrelated entries preserved)",
            snapshot.logical_path.display()
        )],
    ))
}

/// Remove an installer-owned `patmat-manage` entry from a desktop client config during
/// `patmat uninstall` while preserving symlinks, `[mcp_servers.patmat]`, unrelated servers/keys,
/// and any user-modified `patmat-manage` entry.
pub fn remove_managed_desktop_config_entry(
    env: &InstallEnv,
    client_id: &str,
    expected_section_sha: Option<&str>,
    backups: &mut BackupSession,
    manifest: &mut InstallManifest,
) -> Result<(Option<AppliedStep>, Vec<String>), String> {
    let Some(logical_path) = desktop_config_logical_path(client_id, &env.home)? else {
        return Ok((None, Vec::new()));
    };
    let snapshot =
        FileSnapshot::capture(&logical_path).map_err(|e| format!("snapshot failed: {e}"))?;
    let entry_id = desktop_manifest_id(client_id);
    if !snapshot.existed {
        manifest.remove_entry(&entry_id);
        return Ok((None, Vec::new()));
    }

    let orig_text = snapshot.orig_utf8()?;
    let (new_bytes, backup_label, is_toml) = if client_id == CODEX_CLIENT_ID {
        if let Some(exp_sha) = expected_section_sha {
            if let Some(cur_sec) = extract_codex_manage_section(orig_text) {
                if normalized_section_sha256(&cur_sec) != exp_sha {
                    return Ok((
                        None,
                        vec![format!(
                            "  preserved  `[mcp_servers.{MANAGEMENT_SERVER_NAME}]` in {} was modified by user; left untouched",
                            snapshot.logical_path.display()
                        )],
                    ));
                }
            }
        }
        let stripped = remove_codex_toml_management_entry(orig_text)?;
        if stripped == orig_text {
            manifest.remove_entry(&entry_id);
            return Ok((None, Vec::new()));
        }
        parse_toml(&stripped).map_err(|e| format!("post-remove TOML validation failed: {e}"))?;
        (stripped.into_bytes(), "codex-desktop-config.toml", true)
    } else {
        let doc: Value = serde_json::from_str(orig_text)
            .map_err(|e| format!("malformed JSON in {}: {e}", snapshot.real_target.display()))?;
        let Some(cur_entry) = doc.pointer(&format!("/mcpServers/{MANAGEMENT_SERVER_NAME}")) else {
            manifest.remove_entry(&entry_id);
            return Ok((None, Vec::new()));
        };
        if let Some(exp_sha) = expected_section_sha {
            let cur_raw = serde_json::to_string(cur_entry).unwrap_or_default();
            if sha256_hex(cur_raw.as_bytes()) != exp_sha {
                return Ok((
                    None,
                    vec![format!(
                        "  preserved  `{MANAGEMENT_SERVER_NAME}` in {} was modified by user; left untouched",
                        snapshot.logical_path.display()
                    )],
                ));
            }
        }
        let cleaned = remove_json_mcp_server_entry(&doc)?;
        let mut rendered =
            serde_json::to_string_pretty(&cleaned).map_err(|e| format!("render JSON: {e}"))?;
        rendered.push('\n');
        let label = if client_id == CLAUDE_CLIENT_ID {
            "claude_desktop_config.json"
        } else {
            "antigravity_mcp_config.json"
        };
        (rendered.into_bytes(), label, false)
    };

    let bak = backups
        .backup_snapshot(&snapshot, backup_label)
        .map_err(|e| format!("backup failed before desktop config removal: {e}"))?;
    let create_mode = if is_toml { 0o644 } else { 0o600 };
    let verified = atomic_write_verified(&snapshot, &new_bytes, create_mode, |readback| {
        let s = std::str::from_utf8(readback).map_err(|e| format!("not valid UTF-8: {e}"))?;
        if is_toml {
            parse_toml(s).map_err(|e| e.to_string())?;
        } else {
            let _: Value = serde_json::from_str(s).map_err(|e| e.to_string())?;
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    manifest.remove_entry(&entry_id);

    let step = AppliedStep {
        step: entry_id,
        action: "clean_desktop_config".to_string(),
        path: snapshot.logical_path.to_string_lossy().into_owned(),
        real_target: Some(verified.real_target.to_string_lossy().into_owned()),
        backup_path: Some(bak.backup_path.clone()),
        restore_hint: format!(
            "cp \"{}\" \"{}\" && chmod {:04o} \"{}\"",
            bak.backup_path,
            verified.real_target.display(),
            bak.original_mode & 0o777,
            verified.real_target.display()
        ),
    };
    Ok((
        Some(step),
        vec![format!(
            "  cleaned    removed `{MANAGEMENT_SERVER_NAME}` from {} (unrelated entries preserved)",
            snapshot.logical_path.display()
        )],
    ))
}

fn extract_codex_manage_section(raw: &str) -> Option<String> {
    let mut in_sec = false;
    let mut lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let hdr = trimmed[1..trimmed.len() - 1].trim().replace('"', "");
            if hdr == format!("mcp_servers.{MANAGEMENT_SERVER_NAME}") {
                in_sec = true;
                lines.push(line);
                continue;
            }
            if in_sec {
                break;
            }
        } else if in_sec {
            lines.push(line);
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat::desktop::plan::{
        DesktopPlanContext, DesktopVerificationStatus, build_desktop_plan_for_platform,
    };
    use patmat::desktop::registration::{
        claude_desktop_config_path_for_os, target_os_supports_shared_cli_isolation,
    };
    use tempfile::TempDir;

    fn sample_abs_exe() -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(r"C:\Users\example\pat-mat\bin\patmat-rs.exe")
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/Users/example/pat-mat/bin/patmat-rs")
        }
    }

    fn test_install_env(root: &Path, exe: &Path) -> InstallEnv {
        let home = root.join("home");
        let repo_root = root.join("repo");
        let install_state_dir = root.join("state");
        let patmat_config_dir = root.join("config");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&repo_root).unwrap();
        fs::create_dir_all(&install_state_dir).unwrap();
        fs::create_dir_all(&patmat_config_dir).unwrap();
        InstallEnv {
            home: home.clone(),
            path_env: String::new(),
            shim_path: repo_root.join("scripts").join("patmat"),
            repo_root,
            binary_path: Some(exe.to_path_buf()),
            binary_override: None,
            herdr_config_path: home.join(".config").join("herdr").join("config.toml"),
            herdr_app_home: home.join(".herdr"),
            install_state_dir: install_state_dir.clone(),
            patmat_config_dir,
            patmat_state_dir: install_state_dir,
            ignored_install_state_dir_env: None,
            pinned_ref: None,
            has_herdr: true,
            has_hc: false,
            herdr_app_cli: false,
        }
    }

    #[test]
    fn structural_isolation_proof_rejects_ordinary_agy_and_codex_clis() {
        let exe = sample_abs_exe();
        // macOS structural provenance proof MUST succeed for Antigravity and Codex on all hosts.
        let agy_mac =
            prove_shared_cli_structural_isolation_for_platform(AGY_CLIENT_ID, &exe, "macos", true);
        assert!(
            agy_mac.is_ok(),
            "antigravity macOS structural proof failed: {agy_mac:?}"
        );
        let codex_mac = prove_shared_cli_structural_isolation_for_platform(
            CODEX_CLIENT_ID,
            &exe,
            "macos",
            true,
        );
        assert!(
            codex_mac.is_ok(),
            "codex macOS structural proof failed: {codex_mac:?}"
        );

        // Linux & Windows MUST fail closed structurally (never accept hardcoded macOS .app proofs).
        for target_os in ["linux", "windows"] {
            assert!(
                prove_shared_cli_structural_isolation_for_platform(
                    AGY_CLIENT_ID,
                    &exe,
                    target_os,
                    false
                )
                .is_err(),
                "antigravity structural proof must fail closed on {target_os}"
            );
            assert!(
                prove_shared_cli_structural_isolation_for_platform(
                    CODEX_CLIENT_ID,
                    &exe,
                    target_os,
                    false
                )
                .is_err(),
                "codex structural proof must fail closed on {target_os}"
            );
        }

        // Current-host wrapper follows unified platform policy.
        assert_eq!(
            prove_shared_cli_structural_isolation(AGY_CLIENT_ID, &exe).is_ok(),
            platform_supports_shared_cli_isolation()
        );
        assert_eq!(
            prove_shared_cli_structural_isolation(CODEX_CLIENT_ID, &exe).is_ok(),
            platform_supports_shared_cli_isolation()
        );
        assert!(prove_shared_cli_structural_isolation("unknown", &exe).is_err());
        assert!(prove_shared_cli_structural_isolation(CLAUDE_CLIENT_ID, &exe).is_err());
        assert!(prove_shared_cli_structural_isolation(DEEPSEEK_CLIENT_ID, &exe).is_err());
    }

    #[test]
    fn deepseek_has_no_managed_config_path_and_codex_detects_chatgpt_app() {
        let home = Path::new("/tmp/example-home");
        assert_eq!(
            desktop_config_logical_path(DEEPSEEK_CLIENT_ID, home).unwrap(),
            None
        );
        #[cfg(not(windows))]
        assert!(desktop_app_bundle_candidates(CODEX_CLIENT_ID).contains(&"ChatGPT.app"));
        #[cfg(windows)]
        assert!(
            desktop_app_bundle_candidates(CODEX_CLIENT_ID)
                .contains(&"Programs\\ChatGPT\\ChatGPT.exe")
        );
    }

    #[test]
    fn claude_desktop_config_path_matches_macos_linux_and_windows() {
        let home = Path::new("/Users/alice");
        assert_eq!(
            claude_desktop_config_path_for_os("macos", home, None),
            home.join("Library/Application Support/Claude/claude_desktop_config.json")
        );
        assert_eq!(
            claude_desktop_config_path_for_os("linux", home, None),
            home.join(".config/Claude/claude_desktop_config.json")
        );

        let win_home = Path::new(r"C:\Users\Alice");
        let win_appdata = Path::new(r"D:\Profiles\Alice\AppData\Roaming");
        assert_eq!(
            claude_desktop_config_path_for_os("windows", win_home, Some(win_appdata)),
            win_appdata
                .join("Claude")
                .join("claude_desktop_config.json")
        );
        assert_eq!(
            claude_desktop_config_path_for_os("windows", win_home, None),
            win_home
                .join("AppData")
                .join("Roaming")
                .join("Claude")
                .join("claude_desktop_config.json")
        );
        assert_eq!(
            claude_desktop_config_path_for_os("windows", win_home, Some(Path::new(""))),
            win_home
                .join("AppData")
                .join("Roaming")
                .join("Claude")
                .join("claude_desktop_config.json")
        );
    }

    #[test]
    fn unsupported_platform_blocks_real_apply_before_pairing_and_agrees_with_preview() {
        let tmp = TempDir::new().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        // Provide a mock `patmat-rs` executable that WOULD return `tools/list -> []` and
        // `list_agents -> auth_denied` if invoked. FIX-14 requires that Linux/Windows NEVER treat
        // a single `auth_denied` probe response as sufficient isolation proof and NEVER spawn it.
        let probe_marker = tmp.path().join("probe_was_invoked.marker");
        #[cfg(unix)]
        let mock_exe = {
            use std::os::unix::fs::PermissionsExt;
            let p = bin_dir.join("patmat-rs");
            let script = format!(
                "#!/bin/sh\ntouch \"{}\"\nprintf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"protocolVersion\":\"2025-03-26\"}}}}'\nprintf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"tools\":[]}}}}'\nprintf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{{\"isError\":true,\"structuredContent\":{{\"error\":{{\"code\":\"auth_denied\"}}}}}}}}'\n",
                probe_marker.display()
            );
            fs::write(&p, script).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        #[cfg(not(unix))]
        let mock_exe = {
            let p = bin_dir.join("patmat-rs.exe");
            fs::write(&p, b"mock").unwrap();
            p
        };

        let env = test_install_env(tmp.path(), &mock_exe);

        // Seed real shared CLI configs (including symlinked Antigravity config on Unix).
        let agy_shared_dir = env.home.join(".gemini").join("config");
        let agy_desk_dir = env.home.join(".gemini").join("antigravity");
        fs::create_dir_all(&agy_shared_dir).unwrap();
        fs::create_dir_all(&agy_desk_dir).unwrap();
        let agy_shared_file = agy_shared_dir.join("mcp_config.json");
        let agy_entry_path = agy_desk_dir.join("mcp_config.json");
        let orig_agy = "{\n  \"mcpServers\": {\n    \"existing\": { \"command\": \"/bin/echo\", \"args\": [] }\n  }\n}\n";
        fs::write(&agy_shared_file, orig_agy).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&agy_shared_file, &agy_entry_path).unwrap();
        #[cfg(not(unix))]
        fs::write(&agy_entry_path, orig_agy).unwrap();

        let codex_dir = env.home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_file = codex_dir.join("config.toml");
        let orig_codex = "# keep untouched\n[mcp_servers.patmat]\ncommand = \"/usr/local/bin/patmat\"\nargs = [\"mcp\"]\n";
        fs::write(&codex_file, orig_codex).unwrap();

        let fake_app = tmp.path().join("Apps").join("FakeDesktop.app");
        fs::create_dir_all(&fake_app).unwrap();

        // Also seed an attempted `Proven` override file on disk — unsupported platforms MUST NOT
        // let an override bypass fail-closed blocking.
        fs::write(
            env.patmat_state_dir.join("test_isolation_overrides.json"),
            serde_json::to_string(&json!({
                "antigravity-desktop": { "state": "proven", "detail": "attempted override" },
                "codex-desktop": { "state": "proven", "detail": "attempted override" }
            }))
            .unwrap(),
        )
        .unwrap();

        for target_os in ["linux", "windows"] {
            let supported = target_os_supports_shared_cli_isolation(target_os);
            assert!(!supported);

            let plan_ctx = DesktopPlanContext {
                home_dir: env.home.clone(),
                applications_dirs: vec![tmp.path().join("Apps")],
                trusted_executable: mock_exe.clone(),
                pairings: HashMap::new(),
                isolation_overrides: HashMap::new(),
            };
            let desktop_plan =
                build_desktop_plan_for_platform(&plan_ctx, target_os, supported, None);

            for (client_id, display_name) in [
                (AGY_CLIENT_ID, "Antigravity Desktop"),
                (CODEX_CLIENT_ID, "Codex Desktop"),
            ] {
                // 1. Dry-run installer preview (`build_desktop_client_plans_for_platform`).
                let selected = vec![client_id.to_string()];
                let mut app_overrides = HashMap::new();
                app_overrides.insert(client_id.to_string(), fake_app.clone());
                let preview_plans = build_desktop_client_plans_for_platform(
                    &env,
                    &selected,
                    &app_overrides,
                    target_os,
                    supported,
                );
                let preview = preview_plans
                    .iter()
                    .find(|p| p.client_id == client_id)
                    .unwrap();
                assert_eq!(preview.shared_cli_isolation_proven, Some(false));
                assert_eq!(
                    preview.status,
                    DesktopSetupStatus::BlockedNeedsIsolationProof
                );

                // 2. `desktop-plan` report agrees (`proven = false`, `auto_write_allowed = false`).
                let dp_client = desktop_plan
                    .clients
                    .iter()
                    .find(|c| c.client_id == client_id)
                    .unwrap();
                assert!(!dp_client.config.isolation_proof.is_proven());
                assert!(!dp_client.config.auto_write_allowed);
                assert_eq!(
                    dp_client.verification_status,
                    DesktopVerificationStatus::BlockedIsolationFailure
                );

                // 3. Direct isolation prover with `run_live_probe = true` fails closed WITHOUT
                //    running the live probe or accepting `auth_denied` as proof.
                let proof = prove_shared_cli_isolation_for_platform(
                    client_id, &mock_exe, &env, true, target_os, supported,
                );
                assert!(!proof.proven);
                assert!(!proof.structural_proven);
                assert_eq!(proof.live_cli_proven, None);
                assert!(
                    !probe_marker.exists(),
                    "live probe must not run on unsupported platform {target_os}"
                );

                // 4. Real `apply_selected_desktop_setup_for_platform` agrees with preview,
                //    blocks BEFORE OS pairing, creates zero credentials/backups/manifest entries,
                //    and leaves original shared config bytes untouched.
                let mut backups = BackupSession::new(env.install_state_dir.clone());
                let mut manifest = InstallManifest::new(
                    "0.1.0",
                    env.repo_root.to_string_lossy(),
                    env.shim_path.to_string_lossy(),
                    Some(mock_exe.to_string_lossy().into_owned()),
                    None,
                    None,
                );
                let outcome = apply_selected_desktop_setup_for_platform(
                    &env,
                    client_id,
                    display_name,
                    Some(&fake_app),
                    Some(ManagementScope::Full),
                    &mock_exe,
                    DesktopConfigStrategy::RequireCliIsolationProofBeforeMerge,
                    &mut backups,
                    &mut manifest,
                    "2026-12-18T00:00:00Z",
                    target_os,
                    supported,
                )
                .unwrap();

                assert_eq!(
                    outcome.updated_status,
                    DesktopSetupStatus::BlockedNeedsIsolationProof,
                    "real apply and preview must agree on {target_os} for {client_id}"
                );
                assert_eq!(outcome.isolation_proven, Some(false));
                assert_eq!(
                    outcome.updated_pairing,
                    DesktopPairingState::NotPaired,
                    "OS pairing must NOT run when shared-merge platform is unsupported"
                );
                assert!(outcome.applied_step.is_none());
                assert!(outcome.warning.is_some());
                assert!(manifest.entries.is_empty());
                assert!(
                    !env.patmat_state_dir.join("credentials").exists(),
                    "zero credential files may be created when pairing is skipped"
                );
                assert!(
                    !probe_marker.exists(),
                    "live auth_denied probe must not run during real apply on {target_os}"
                );
            }

            // Shared config bytes & symlink topology MUST remain byte-for-byte untouched.
            assert_eq!(fs::read_to_string(&agy_shared_file).unwrap(), orig_agy);
            #[cfg(unix)]
            assert!(
                fs::symlink_metadata(&agy_entry_path)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(fs::read_to_string(&codex_file).unwrap(), orig_codex);
        }

        // Also verify that if a shared-CLI client was previously legacy-paired in SQLite,
        // requesting `--desktop-scope full` on an unsupported platform STILL blocks BEFORE
        // scope-upgrade auth and leaves shared config bytes untouched.
        {
            let mut store = patmat_store::Store::open(&env.patmat_state_dir, 1_700_000_000_000)
                .expect("open isolated store");
            let origin_json = serde_json::to_string(&json!({
                "version": 2,
                "client_id": AGY_CLIENT_ID,
                "app_path": fake_app.to_string_lossy(),
                "bundle_id": AGY_BUNDLE_ID,
                "signing_id": AGY_BUNDLE_ID,
                "team_id": AGY_TEAM_ID,
                "signing_policy": "apple_generic_developer_id",
                "designated_requirement": "identifier \"com.google.antigravity\"",
                "management_scope": "legacy_basic",
                "allowed_launch_chain": {
                    "policy_version": 1,
                    "allow_direct_launch": false,
                    "allowed_helpers": []
                }
            }))
            .unwrap();
            store
                .upsert_management_client(
                    AGY_CLIENT_ID,
                    "desktop_mcp",
                    "Antigravity Desktop",
                    &origin_json,
                    &[0u8; 32],
                    1_700_000_000_000,
                )
                .expect("seed legacy pairing");
        }
        for target_os in ["linux", "windows"] {
            let mut backups = BackupSession::new(env.install_state_dir.clone());
            let mut manifest = InstallManifest::new(
                "0.1.0",
                env.repo_root.to_string_lossy(),
                env.shim_path.to_string_lossy(),
                Some(mock_exe.to_string_lossy().into_owned()),
                None,
                None,
            );
            let outcome = apply_selected_desktop_setup_for_platform(
                &env,
                AGY_CLIENT_ID,
                "Antigravity Desktop",
                Some(&fake_app),
                Some(ManagementScope::Full),
                &mock_exe,
                DesktopConfigStrategy::RequireCliIsolationProofBeforeMerge,
                &mut backups,
                &mut manifest,
                "2026-12-18T00:00:00Z",
                target_os,
                false,
            )
            .unwrap();
            assert_eq!(
                outcome.updated_status,
                DesktopSetupStatus::BlockedNeedsIsolationProof
            );
            assert_eq!(outcome.isolation_proven, Some(false));
            assert_eq!(
                outcome.updated_pairing,
                DesktopPairingState::LegacyPairedRequiresUpgrade,
                "scope-upgrade auth must be skipped on unsupported platform {target_os}"
            );
            assert!(outcome.applied_step.is_none());
            assert_eq!(fs::read_to_string(&agy_shared_file).unwrap(), orig_agy);
        }

        // Verify macOS static dry-run agreement between preview, desktop-plan, and prover
        // (after removing the test override file so default static policy is exercised).
        let _ = fs::remove_file(env.patmat_state_dir.join("test_isolation_overrides.json"));
        let mac_supported = target_os_supports_shared_cli_isolation("macos");
        assert!(mac_supported);
        let mac_plans = build_desktop_client_plans_for_platform(
            &env,
            &[AGY_CLIENT_ID.to_string(), CODEX_CLIENT_ID.to_string()],
            &HashMap::new(),
            "macos",
            mac_supported,
        );
        let mac_agy_plan = mac_plans
            .iter()
            .find(|p| p.client_id == AGY_CLIENT_ID)
            .unwrap();
        let mac_codex_plan = mac_plans
            .iter()
            .find(|p| p.client_id == CODEX_CLIENT_ID)
            .unwrap();
        let mac_agy_proof = prove_shared_cli_isolation_for_platform(
            AGY_CLIENT_ID,
            &mock_exe,
            &env,
            false,
            "macos",
            mac_supported,
        );
        let mac_codex_proof = prove_shared_cli_isolation_for_platform(
            CODEX_CLIENT_ID,
            &mock_exe,
            &env,
            false,
            "macos",
            mac_supported,
        );
        assert_eq!(
            mac_agy_plan.shared_cli_isolation_proven,
            Some(mac_agy_proof.proven)
        );
        assert!(mac_agy_proof.proven);
        assert_eq!(
            mac_codex_plan.shared_cli_isolation_proven,
            Some(mac_codex_proof.proven)
        );
        assert!(!mac_codex_proof.proven);
    }
}
