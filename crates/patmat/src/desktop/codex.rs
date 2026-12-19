//! Codex Desktop (`codex-desktop`, Codex view inside `/Applications/ChatGPT.app`) profile —
//! exclusively owned by Issue #17 (`[14] Codex Desktop 接入`) and ruling #184 Item 2.
//!
//! Security & product boundaries (rulings #83 Parts 1 & 2, #184 Item 2):
//! - Expected macOS bundle: `/Applications/ChatGPT.app` (`CFBundleIdentifier = com.openai.codex`,
//!   `CFBundleExecutable = ChatGPT`, `TeamIdentifier = 2DC432GLL2`, Apple Developer ID).
//! - Scope is STRICTLY the **Codex view** inside `/Applications/ChatGPT.app`. ChatGPT Work and
//!   standalone `codex` CLI CANNOT substitute for Codex Desktop acceptance.
//! - Shared config `~/.codex/config.toml`: `[mcp_servers.patmat]` remains ordinary; management
//!   uses the dedicated credential-free `[mcp_servers.patmat-manage]` table. Because this file is
//!   shared with `codex` CLI, `safe_to_suggest_shared_write` stays `false` until live Codex-view
//!   proofs pass.
//! - Origin provenance fails closed and ONLY authorizes the exact leaf-to-root 2-intermediate chain:
//!   `patmat-rs <- CodexCLI.app/Contents/MacOS/codex (app-server) <- Codex (Aperitif).app (--type=utility --utility-sub-type=node.mojom.NodeService) <- ChatGPT.app/Contents/MacOS/ChatGPT`
//!   where all three Apple-signed nodes carry Team ID `2DC432GLL2` Developer ID static + dynamic
//!   verification. Standalone `codex`, unsigned `codex-cli/bin/codex`, `exec-server`, wrong
//!   Aperitif roles, missing/reordered hops, shell wrappers, and Team ID alone all fail closed.
//! - Per-call conversation attribution parses ONLY verified
//!   `_meta["x-codex-turn-metadata"].thread_id` without cross-call caching, falling back to
//!   [`ConversationKey::ConnectionLocal`]. Generic `_meta.{conversation_id,session_id,thread_id}`
//!   and inherited `CODEX_THREAD_ID` environment variables are NEVER trusted.

use std::path::Path;

use serde_json::Value;

use crate::desktop::profile::{
    AllowedChainHopRule, AllowedIntermediateChain, AllowedLaunchChain, ConversationKey,
    DesktopProfile, ExpectedIdentity, OriginDecision, ProcessArgvRole, RelativePathMatch,
    SigningPolicy,
};
use crate::desktop::provenance::{
    VerifiedChain, evaluate_against_allowed_chain, path_within_bundle,
};
use crate::desktop::registration::{
    ConfigIsolation, MANAGEMENT_SERVER_NAME, RegistrationFormat, RegistrationPlan, management_args,
    render_toml_mcp_servers_snippet,
};

/// Canonical management client ID for Codex Desktop.
pub const CODEX_CLIENT_ID: &str = "codex-desktop";

/// Human-readable product display name.
pub const CODEX_DISPLAY_NAME: &str = "Codex Desktop";

/// Expected macOS `CFBundleIdentifier` of `/Applications/ChatGPT.app`.
pub const CODEX_BUNDLE_ID: &str = "com.openai.codex";

/// Expected macOS `kSecCodeInfoIdentifier` of `/Applications/ChatGPT.app`.
pub const CODEX_SIGNING_ID: &str = "com.openai.codex";

/// Expected Apple Developer Team ID (`OpenAI OpCo, LLC`).
pub const CODEX_TEAM_ID: &str = "2DC432GLL2";

/// Verified `CFBundleExecutable` path relative to `/Applications/ChatGPT.app`.
pub const CODEX_MAIN_EXECUTABLE_REL_PATH: &str = "Contents/MacOS/ChatGPT";

/// Policy version for the ordered 2-intermediate Codex Desktop launch chain (ruling #184 Item 2).
/// Bumping from v1 (`allow_direct_launch=true`, single helper) invalidates legacy pairings.
pub const CODEX_LAUNCH_CHAIN_POLICY_VERSION: u32 = 2;

/// Verified `CFBundleIdentifier` and `kSecCodeInfoIdentifier` of `Codex (Aperitif).app`.
pub const CODEX_APERITIF_HELPER_BUNDLE_ID: &str = "com.openai.codex.helper";
pub const CODEX_APERITIF_HELPER_SIGNING_ID: &str = "com.openai.codex.helper";

/// Framework versions prefix and helper suffix for `Codex (Aperitif).app` inside `ChatGPT.app`.
/// Matched with [`RelativePathMatch::SingleNumericVersion`] so `<ver>` must be a single numeric
/// dotted version directory component (e.g. `159.0.8154.59`).
pub const CODEX_APERITIF_FRAMEWORK_VERSIONS_PREFIX: &str =
    "Contents/Frameworks/Codex Framework.framework/Versions";
pub const CODEX_APERITIF_HELPER_SUFFIX: &str =
    "Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)";

/// Observed canonical path of `Codex (Aperitif).app` for framework version `159.0.8154.59`.
pub const CODEX_APERITIF_HELPER_REL_PATH: &str = "Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)";

/// Verified `CFBundleIdentifier`, `kSecCodeInfoIdentifier`, and canonical path of `CodexCLI.app`.
pub const CODEX_CLI_APP_BUNDLE_ID: &str = "com.openai.codex.cli";
pub const CODEX_CLI_APP_SIGNING_ID: &str = "codex";
pub const CODEX_CLI_APP_REL_PATH: &str =
    "Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex";

/// Verified role names for the ordered Codex Desktop launch chain.
pub const CODEX_CLI_APP_SERVER_ROLE: &str = "codex_cli_app_server";
pub const CODEX_APERITIF_NODE_SERVICE_ROLE: &str = "codex_aperitif_node_service";
pub const CODEX_DESKTOP_VERIFIED_CHAIN_ROLE: &str =
    "codex_cli_app_server->codex_aperitif_node_service";

/// Shared TOML configuration file read by both Codex Desktop and standalone `codex` CLI.
pub const CODEX_SHARED_CONFIG_PATH: &str = "~/.codex/config.toml";

/// Maximum accepted byte length for a verified `x-codex-turn-metadata.thread_id`.
const MAX_VERIFIED_THREAD_ID_BYTES: usize = 256;

pub struct CodexDesktopProfile;

pub static PROFILE: CodexDesktopProfile = CodexDesktopProfile;

impl DesktopProfile for CodexDesktopProfile {
    fn client_id(&self) -> &'static str {
        CODEX_CLIENT_ID
    }

    fn display_name(&self) -> &'static str {
        CODEX_DISPLAY_NAME
    }

    fn expected_identity(&self) -> ExpectedIdentity {
        ExpectedIdentity {
            bundle_id: CODEX_BUNDLE_ID,
            signing_id: CODEX_SIGNING_ID,
            team_id: CODEX_TEAM_ID,
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
        }
    }

    fn allowed_launch_chain(&self) -> AllowedLaunchChain {
        AllowedLaunchChain {
            policy_version: CODEX_LAUNCH_CHAIN_POLICY_VERSION,
            allow_direct_launch: false,
            allowed_helpers: Vec::new(),
            allowed_chains: vec![AllowedIntermediateChain {
                role: CODEX_DESKTOP_VERIFIED_CHAIN_ROLE.to_string(),
                hops: vec![
                    // Leaf-to-root index 0: direct parent of `patmat-rs` (`CodexCLI.app app-server`).
                    AllowedChainHopRule {
                        role: CODEX_CLI_APP_SERVER_ROLE.to_string(),
                        signing_id: CODEX_CLI_APP_SIGNING_ID.to_string(),
                        bundle_id: Some(CODEX_CLI_APP_BUNDLE_ID.to_string()),
                        team_id: CODEX_TEAM_ID.to_string(),
                        signing_policy: SigningPolicy::AppleGenericDeveloperId,
                        path_match: RelativePathMatch::Exact {
                            path: CODEX_CLI_APP_REL_PATH.to_string(),
                        },
                        required_argv_role: Some(ProcessArgvRole::CodexCliAppServer),
                        exempt_forbidden_cli_basename: Some("codex".to_string()),
                    },
                    // Leaf-to-root index 1: parent of `CodexCLI.app` (`Codex (Aperitif).app` NodeService).
                    AllowedChainHopRule {
                        role: CODEX_APERITIF_NODE_SERVICE_ROLE.to_string(),
                        signing_id: CODEX_APERITIF_HELPER_SIGNING_ID.to_string(),
                        bundle_id: Some(CODEX_APERITIF_HELPER_BUNDLE_ID.to_string()),
                        team_id: CODEX_TEAM_ID.to_string(),
                        signing_policy: SigningPolicy::AppleGenericDeveloperId,
                        path_match: RelativePathMatch::SingleNumericVersion {
                            prefix: CODEX_APERITIF_FRAMEWORK_VERSIONS_PREFIX.to_string(),
                            suffix: CODEX_APERITIF_HELPER_SUFFIX.to_string(),
                        },
                        required_argv_role: Some(ProcessArgvRole::CodexAperitifNodeService),
                        exempt_forbidden_cli_basename: None,
                    },
                ],
            }],
        }
    }

    fn registration(&self, executable: &Path) -> RegistrationPlan {
        RegistrationPlan {
            client_id: self.client_id().to_string(),
            server_name: MANAGEMENT_SERVER_NAME.to_string(),
            command: executable.to_string_lossy().into_owned(),
            args: management_args(self.client_id()),
            format: RegistrationFormat::TomlMcpServers,
            isolation: ConfigIsolation::SharedWithCli {
                shared_config_path: CODEX_SHARED_CONFIG_PATH.to_string(),
                shared_cli_name: "codex".to_string(),
                safe_to_suggest_shared_write: false,
            },
            snippet: render_toml_mcp_servers_snippet(executable, self.client_id()),
            reload_instructions: "Codex Desktop acceptance applies ONLY to the Codex view inside /Applications/ChatGPT.app (ChatGPT Work and standalone Codex CLI cannot substitute). Pair first with `patmat manage pair codex-desktop --app \"/Applications/ChatGPT.app\"`, back up ~/.codex/config.toml (preserving symlinks, [mcp_servers.patmat], and unrelated entries), NEVER place management credentials in ~/.codex/config.toml, add [mcp_servers.patmat-manage] only after confirming Codex-view-only launch provenance, then restart ChatGPT.app and open the Codex view.".to_string(),
            disable_instructions: "Remove [mcp_servers.patmat-manage] from ~/.codex/config.toml (keeping [mcp_servers.patmat] and unrelated tables intact), restart /Applications/ChatGPT.app, and run `patmat manage revoke codex-desktop`.".to_string(),
        }
    }

    fn evaluate_origin(&self, chain: &VerifiedChain) -> OriginDecision {
        if chain.truncated {
            return OriginDecision::Deny {
                reason: "codex-desktop launch chain was truncated or unreadable".to_string(),
            };
        }

        if chain.paired_bundle_id != CODEX_BUNDLE_ID || chain.paired_team_id != CODEX_TEAM_ID {
            return OriginDecision::Deny {
                reason: format!(
                    "codex-desktop paired metadata mismatch (expected bundle={} team={})",
                    CODEX_BUNDLE_ID, CODEX_TEAM_ID
                ),
            };
        }

        let Some(anchor) = &chain.anchor else {
            return OriginDecision::Deny {
                reason: "codex-desktop launch chain has no verified ChatGPT.app anchor".to_string(),
            };
        };

        let expected_anchor_exe = chain.paired_app_path.join(CODEX_MAIN_EXECUTABLE_REL_PATH);
        if !anchor.in_paired_bundle
            || !path_within_bundle(&anchor.canonical_executable, &chain.paired_app_path)
            || anchor.canonical_executable != expected_anchor_exe
        {
            return OriginDecision::Deny {
                reason: "codex-desktop anchor executable must be Contents/MacOS/ChatGPT inside the paired ChatGPT.app bundle".to_string(),
            };
        }

        if !anchor.signature.valid
            || !anchor.signature.matches_paired_requirement
            || anchor.signature.signing_policy != SigningPolicy::AppleGenericDeveloperId
            || anchor.signature.signing_id.as_deref() != Some(CODEX_SIGNING_ID)
            || anchor.signature.team_id.as_deref() != Some(CODEX_TEAM_ID)
            || anchor.signature.bundle_id.as_deref() != Some(CODEX_BUNDLE_ID)
        {
            return OriginDecision::Deny {
                reason: "codex-desktop anchor failed Developer ID com.openai.codex / Team 2DC432GLL2 verification".to_string(),
            };
        }

        if chain.intermediates.len() != 2 {
            return OriginDecision::Deny {
                reason: format!(
                    "codex-desktop requires the exact 2-intermediate ordered chain [CodexCLI app-server, Aperitif NodeService] (found {} intermediates)",
                    chain.intermediates.len()
                ),
            };
        }

        for mid in &chain.intermediates {
            if !mid.in_paired_bundle
                || !path_within_bundle(&mid.canonical_executable, &chain.paired_app_path)
            {
                return OriginDecision::Deny {
                    reason: "codex-desktop rejects intermediate process outside the paired ChatGPT.app bundle".to_string(),
                };
            }
            if !mid.signature.valid
                || mid.signature.signing_policy != SigningPolicy::AppleGenericDeveloperId
                || mid.signature.team_id.as_deref() != Some(CODEX_TEAM_ID)
            {
                return OriginDecision::Deny {
                    reason: "codex-desktop intermediate helper lacks a valid OpenAI Developer ID signature".to_string(),
                };
            }
        }

        evaluate_against_allowed_chain(chain, &self.allowed_launch_chain())
    }

    fn conversation_key(&self, meta: &Value) -> ConversationKey {
        // P0-C: Parse ONLY the verified Codex per-call turn metadata key
        // `_meta["x-codex-turn-metadata"].thread_id` fresh on every call without caching.
        // Never trust generic `_meta.{conversation_id,session_id,thread_id}` or `CODEX_THREAD_ID`.
        let Some(raw) = meta
            .as_object()
            .and_then(|m| m.get("x-codex-turn-metadata"))
            .and_then(Value::as_object)
            .and_then(|x| x.get("thread_id"))
            .and_then(Value::as_str)
        else {
            return ConversationKey::ConnectionLocal;
        };

        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_VERIFIED_THREAD_ID_BYTES
            || trimmed.chars().any(|c| c.is_control())
        {
            return ConversationKey::ConnectionLocal;
        }

        ConversationKey::ClientScoped(trimmed.to_string())
    }
}

/// Merge or update `[mcp_servers.patmat-manage]` inside a Codex TOML config string while
/// preserving comments, `[mcp_servers.patmat]`, and all unrelated tables/keys.
///
/// Pure string transform suitable for `--dry-run` preview and isolated temp-`HOME` contract tests;
/// NEVER touches real `~/.codex/config.toml` and NEVER writes credentials or `env_vars`.
pub fn merge_codex_toml_management_entry(
    existing_toml: &str,
    executable: &Path,
) -> Result<String, String> {
    if !executable.is_absolute() {
        return Err(format!(
            "executable path must be absolute, got {}",
            executable.display()
        ));
    }

    let snippet = render_toml_mcp_servers_snippet(executable, CODEX_CLIENT_ID);
    let stripped = strip_codex_management_table(existing_toml)?;

    let mut out = stripped;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.trim().is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(&snippet);
    out.push('\n');
    Ok(out)
}

/// Remove `[mcp_servers.patmat-manage]` from a Codex TOML config string while preserving
/// `[mcp_servers.patmat]`, comments, and all unrelated sections.
pub fn remove_codex_toml_management_entry(existing_toml: &str) -> Result<String, String> {
    let mut out = strip_codex_management_table(existing_toml)?;
    while out.ends_with("\n\n\n") {
        out.pop();
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

fn strip_codex_management_table(existing_toml: &str) -> Result<String, String> {
    let mut kept_lines: Vec<&str> = Vec::new();
    let mut in_manage_section = false;
    let mut in_mcp_servers_table = false;

    for raw_line in existing_toml.lines() {
        let code_part = strip_toml_inline_comment(raw_line).trim();

        if let Some(header) = parse_toml_table_header(code_part)? {
            let normalized = normalize_toml_table_path(header);
            if normalized == format!("mcp_servers.{MANAGEMENT_SERVER_NAME}") {
                in_manage_section = true;
                in_mcp_servers_table = false;
                continue;
            }
            if normalized.starts_with(&format!("mcp_servers.{MANAGEMENT_SERVER_NAME}.")) {
                return Err(format!(
                    "conflicting subtable [{header}] found under [mcp_servers.{MANAGEMENT_SERVER_NAME}]; resolve manually"
                ));
            }
            in_manage_section = false;
            in_mcp_servers_table = normalized == "mcp_servers";
            kept_lines.push(raw_line);
            continue;
        }

        if !in_manage_section {
            if let Some((key, _)) = code_part.split_once('=') {
                let norm_key = normalize_toml_table_path(key.trim());
                if norm_key == format!("mcp_servers.{MANAGEMENT_SERVER_NAME}")
                    || norm_key.starts_with(&format!("mcp_servers.{MANAGEMENT_SERVER_NAME}."))
                    || (in_mcp_servers_table
                        && (norm_key == MANAGEMENT_SERVER_NAME
                            || norm_key.starts_with(&format!("{MANAGEMENT_SERVER_NAME}."))))
                {
                    return Err(format!(
                        "conflicting inline key `{}` for {MANAGEMENT_SERVER_NAME}; resolve manually before registering",
                        key.trim()
                    ));
                }
            }
            kept_lines.push(raw_line);
        }
    }

    while matches!(kept_lines.last(), Some(l) if l.trim().is_empty()) {
        kept_lines.pop();
    }

    let mut out = kept_lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

fn strip_toml_inline_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_table_header(trimmed: &str) -> Result<Option<&str>, String> {
    if !trimmed.starts_with('[') {
        return Ok(None);
    }
    if trimmed.starts_with("[[") {
        if !trimmed.ends_with("]]") {
            return Err(format!("malformed TOML array-of-tables header: {trimmed}"));
        }
        return Ok(Some(trimmed[2..trimmed.len() - 2].trim()));
    }
    if !trimmed.ends_with(']') {
        return Err(format!("malformed TOML table header: {trimmed}"));
    }
    Ok(Some(trimmed[1..trimmed.len() - 1].trim()))
}

fn normalize_toml_table_path(raw: &str) -> String {
    raw.split('.')
        .map(|seg| {
            let s = seg.trim();
            if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
                || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
            {
                &s[1..s.len() - 1]
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::json;

    use super::*;
    use crate::desktop::provenance::{
        FORBIDDEN_ORIGIN_BASENAMES, InspectedBundle, TrustedPatmatIdentity, VerifiedCodeSignature,
        VerifiedProcessNode, evaluate_origin_with_invariants, verify_inspected_bundle,
        verify_stored_origin_record,
    };
    use crate::desktop::registration::validate_registration_plan;

    fn chatgpt_app() -> PathBuf {
        crate::desktop::test_abs_path("/Applications/ChatGPT.app")
    }

    fn valid_chatgpt_bundle() -> InspectedBundle {
        let dr = PROFILE
            .expected_identity()
            .security_requirement()
            .expect("security requirement");
        InspectedBundle {
            canonical_app_path: chatgpt_app(),
            bundle_id: Some(CODEX_BUNDLE_ID.to_string()),
            signing_id: Some(CODEX_SIGNING_ID.to_string()),
            team_id: Some(CODEX_TEAM_ID.to_string()),
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
            designated_requirement: dr,
            signature_valid: true,
            cdhash: Some("188b01c171d52d96a17b52921a8c208b680f1fb6".to_string()),
            test_mode_mock: false,
        }
    }

    const TEST_PEER_CDHASH: &str = "0123456789abcdef0123456789abcdef01234567";

    fn test_trusted_peer() -> TrustedPatmatIdentity {
        TrustedPatmatIdentity {
            canonical_executable: crate::desktop::test_abs_path("/Users/test/.local/bin/patmat-rs"),
            code_cdhash: Some(TEST_PEER_CDHASH.to_string()),
        }
    }

    fn peer_node(ppid: i32) -> VerifiedProcessNode {
        VerifiedProcessNode {
            pid: 3000,
            ppid,
            start_time_us: 3_000_000,
            canonical_executable: crate::desktop::test_abs_path("/Users/test/.local/bin/patmat-rs"),
            in_paired_bundle: false,
            signature: VerifiedCodeSignature {
                valid: true,
                bundle_id: None,
                signing_id: Some("patmat-rs".to_string()),
                team_id: None,
                signing_policy: SigningPolicy::Adhoc,
                cdhash: Some(TEST_PEER_CDHASH.to_string()),
                matches_paired_requirement: false,
            },
            argv_role: None,
        }
    }

    fn anchor_node(app: &Path, rel_exe: &str, sig_id: &str, team: &str) -> VerifiedProcessNode {
        let exe = app.join(rel_exe);
        VerifiedProcessNode {
            pid: 1000,
            ppid: 1,
            start_time_us: 1_000_000,
            in_paired_bundle: path_within_bundle(&exe, app),
            canonical_executable: exe,
            signature: VerifiedCodeSignature {
                valid: true,
                bundle_id: Some(CODEX_BUNDLE_ID.to_string()),
                signing_id: Some(sig_id.to_string()),
                team_id: Some(team.to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                cdhash: Some("188b01c171d52d96a17b52921a8c208b680f1fb6".to_string()),
                matches_paired_requirement: true,
            },
            argv_role: None,
        }
    }

    fn aperitif_node(
        app: &Path,
        pid: i32,
        ppid: i32,
        start_time_us: u64,
        version: &str,
        argv_role: Option<ProcessArgvRole>,
    ) -> VerifiedProcessNode {
        let exe = app.join(format!(
            "{CODEX_APERITIF_FRAMEWORK_VERSIONS_PREFIX}/{version}/{CODEX_APERITIF_HELPER_SUFFIX}"
        ));
        VerifiedProcessNode {
            pid,
            ppid,
            start_time_us,
            in_paired_bundle: path_within_bundle(&exe, app),
            canonical_executable: exe,
            signature: VerifiedCodeSignature {
                valid: true,
                bundle_id: Some(CODEX_APERITIF_HELPER_BUNDLE_ID.to_string()),
                signing_id: Some(CODEX_APERITIF_HELPER_SIGNING_ID.to_string()),
                team_id: Some(CODEX_TEAM_ID.to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                cdhash: Some("51b1bc51b79ac8a0d65ab3b5bfd55a9d6722ae85".to_string()),
                matches_paired_requirement: false,
            },
            argv_role,
        }
    }

    fn codex_cli_node(
        app: &Path,
        pid: i32,
        ppid: i32,
        start_time_us: u64,
        argv_role: Option<ProcessArgvRole>,
    ) -> VerifiedProcessNode {
        let exe = app.join(CODEX_CLI_APP_REL_PATH);
        VerifiedProcessNode {
            pid,
            ppid,
            start_time_us,
            in_paired_bundle: path_within_bundle(&exe, app),
            canonical_executable: exe,
            signature: VerifiedCodeSignature {
                valid: true,
                bundle_id: Some(CODEX_CLI_APP_BUNDLE_ID.to_string()),
                signing_id: Some(CODEX_CLI_APP_SIGNING_ID.to_string()),
                team_id: Some(CODEX_TEAM_ID.to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                cdhash: Some("84ec8d648f8c1136f76b19292e58b8bb7b8f4d1a".to_string()),
                matches_paired_requirement: false,
            },
            argv_role,
        }
    }

    fn valid_two_hop_codex_chain(version: &str) -> VerifiedChain {
        let app = chatgpt_app();
        VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2002),
            intermediates: vec![
                codex_cli_node(
                    &app,
                    2002,
                    2001,
                    2_500_000,
                    Some(ProcessArgvRole::CodexCliAppServer),
                ),
                aperitif_node(
                    &app,
                    2001,
                    1000,
                    2_000_000,
                    version,
                    Some(ProcessArgvRole::CodexAperitifNodeService),
                ),
            ],
            anchor: Some(anchor_node(
                &app,
                CODEX_MAIN_EXECUTABLE_REL_PATH,
                CODEX_SIGNING_ID,
                CODEX_TEAM_ID,
            )),
            truncated: false,
        }
    }

    fn direct_chatgpt_chain() -> VerifiedChain {
        let app = chatgpt_app();
        VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(1000),
            intermediates: Vec::new(),
            anchor: Some(anchor_node(
                &app,
                CODEX_MAIN_EXECUTABLE_REL_PATH,
                CODEX_SIGNING_ID,
                CODEX_TEAM_ID,
            )),
            truncated: false,
        }
    }

    #[test]
    fn identity_and_registration_plan_match_ruling_83_and_184() {
        assert!(
            FORBIDDEN_ORIGIN_BASENAMES.contains(&"codex"),
            "`codex` must remain in FORBIDDEN_ORIGIN_BASENAMES"
        );
        let ident = PROFILE.expected_identity();
        assert_eq!(ident.bundle_id, "com.openai.codex");
        assert_eq!(ident.signing_id, "com.openai.codex");
        assert_eq!(ident.team_id, "2DC432GLL2");
        assert_eq!(ident.signing_policy, SigningPolicy::AppleGenericDeveloperId);

        let chain_policy = PROFILE.allowed_launch_chain();
        assert_eq!(
            chain_policy.policy_version,
            CODEX_LAUNCH_CHAIN_POLICY_VERSION
        );
        assert!(!chain_policy.allow_direct_launch);
        assert!(chain_policy.allowed_helpers.is_empty());
        assert_eq!(chain_policy.allowed_chains.len(), 1);
        assert_eq!(chain_policy.allowed_chains[0].hops.len(), 2);

        let exe = crate::desktop::test_abs_path("/Users/example/pat-mat/target/release/patmat-rs");
        let plan = PROFILE.registration(&exe);
        validate_registration_plan(&plan).unwrap();
        assert_eq!(plan.format, RegistrationFormat::TomlMcpServers);
        assert_eq!(
            plan.isolation,
            ConfigIsolation::SharedWithCli {
                shared_config_path: "~/.codex/config.toml".to_string(),
                shared_cli_name: "codex".to_string(),
                safe_to_suggest_shared_write: false,
            }
        );
        assert!(plan.snippet.contains("[mcp_servers.patmat-manage]"));
        assert!(plan.snippet.contains("\"--client\", \"codex-desktop\""));
        assert!(plan.reload_instructions.contains("Codex view"));
        assert!(plan.reload_instructions.contains("ChatGPT Work"));
    }

    #[test]
    fn origin_allows_only_verified_ordered_two_hop_codex_cli_aperitif_chain() {
        let record = verify_inspected_bundle(&PROFILE, &valid_chatgpt_bundle()).unwrap();
        let trusted = test_trusted_peer();

        let observed = valid_two_hop_codex_chain("159.0.8154.59");
        let role = evaluate_origin_with_invariants(&PROFILE, &record, &observed, &trusted).unwrap();
        assert_eq!(role, CODEX_DESKTOP_VERIFIED_CHAIN_ROLE);

        // Updated single numeric framework version must also pass without hardcoded CDHashes.
        let updated_ver = valid_two_hop_codex_chain("160.2.9001.12");
        let role2 =
            evaluate_origin_with_invariants(&PROFILE, &record, &updated_ver, &trusted).unwrap();
        assert_eq!(role2, CODEX_DESKTOP_VERIFIED_CHAIN_ROLE);
    }

    #[test]
    fn origin_rejects_direct_single_hop_reordered_bad_argv_traversal_and_cli_brokers() {
        let record = verify_inspected_bundle(&PROFILE, &valid_chatgpt_bundle()).unwrap();
        let trusted = test_trusted_peer();
        let app = chatgpt_app();

        // 1. Direct ChatGPT.app launch (0 intermediates) is now denied by default.
        let direct = direct_chatgpt_chain();
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &direct, &trusted).is_err());

        // 2. Single-hop Aperitif -> ChatGPT.app (missing CodexCLI) is denied.
        let only_aperitif = VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2001),
            intermediates: vec![aperitif_node(
                &app,
                2001,
                1000,
                2_000_000,
                "159.0.8154.59",
                Some(ProcessArgvRole::CodexAperitifNodeService),
            )],
            anchor: Some(anchor_node(
                &app,
                CODEX_MAIN_EXECUTABLE_REL_PATH,
                CODEX_SIGNING_ID,
                CODEX_TEAM_ID,
            )),
            truncated: false,
        };
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &only_aperitif, &trusted).is_err()
        );

        // 3. Single-hop CodexCLI -> ChatGPT.app (missing Aperitif, e.g. PID 16328 shape) is denied.
        let missing_aperitif = VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2002),
            intermediates: vec![codex_cli_node(
                &app,
                2002,
                1000,
                2_000_000,
                Some(ProcessArgvRole::CodexCliAppServer),
            )],
            anchor: Some(anchor_node(
                &app,
                CODEX_MAIN_EXECUTABLE_REL_PATH,
                CODEX_SIGNING_ID,
                CODEX_TEAM_ID,
            )),
            truncated: false,
        };
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &missing_aperitif, &trusted)
                .is_err()
        );

        // 4. Out-of-order `[Aperitif, CodexCLI]` -> ChatGPT.app is denied.
        let reordered = VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2002),
            intermediates: vec![
                aperitif_node(
                    &app,
                    2002,
                    2001,
                    2_500_000,
                    "159.0.8154.59",
                    Some(ProcessArgvRole::CodexAperitifNodeService),
                ),
                codex_cli_node(
                    &app,
                    2001,
                    1000,
                    2_000_000,
                    Some(ProcessArgvRole::CodexCliAppServer),
                ),
            ],
            anchor: Some(anchor_node(
                &app,
                CODEX_MAIN_EXECUTABLE_REL_PATH,
                CODEX_SIGNING_ID,
                CODEX_TEAM_ID,
            )),
            truncated: false,
        };
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &reordered, &trusted).is_err());

        // 5. Missing/unclassified argv_role on CodexCLI (e.g. exec-server or `-c x=app-server exec`).
        let mut bad_cli_argv = valid_two_hop_codex_chain("159.0.8154.59");
        bad_cli_argv.intermediates[0].argv_role = None;
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &bad_cli_argv, &trusted).is_err()
        );

        // 6. Missing/unclassified argv_role on Aperitif (e.g. gpu-process or NetworkService).
        let mut bad_aperitif_argv = valid_two_hop_codex_chain("159.0.8154.59");
        bad_aperitif_argv.intermediates[1].argv_role = None;
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &bad_aperitif_argv, &trusted)
                .is_err()
        );

        // 7. Wrong bundle ID, wrong Team ID, or ad-hoc signature on CodexCLI is denied.
        let mut wrong_cli_bid = valid_two_hop_codex_chain("159.0.8154.59");
        wrong_cli_bid.intermediates[0].signature.bundle_id = Some("com.openai.other".to_string());
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &wrong_cli_bid, &trusted).is_err()
        );

        let mut wrong_cli_team = valid_two_hop_codex_chain("159.0.8154.59");
        wrong_cli_team.intermediates[0].signature.team_id = Some("FOREIGN123".to_string());
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &wrong_cli_team, &trusted).is_err()
        );

        let mut adhoc_cli = valid_two_hop_codex_chain("159.0.8154.59");
        adhoc_cli.intermediates[0].signature.signing_policy = SigningPolicy::Adhoc;
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &adhoc_cli, &trusted).is_err());

        // 8. Non-numeric / traversal `<ver>` component (`Current`, `..`, `159.0-beta`) is denied.
        for bad_ver in ["Current", "..", "159.0-beta", "159.0/evil"] {
            let bad_chain = valid_two_hop_codex_chain(bad_ver);
            assert!(
                evaluate_origin_with_invariants(&PROFILE, &record, &bad_chain, &trusted).is_err(),
                "framework version `{bad_ver}` must be rejected"
            );
        }

        // 9. Unsigned bundled `Contents/Resources/codex-cli/bin/codex` MUST fail closed.
        let mut unsigned_bundled = valid_two_hop_codex_chain("159.0.8154.59");
        unsigned_bundled.intermediates[0].canonical_executable =
            app.join("Contents/Resources/codex-cli/bin/codex");
        unsigned_bundled.intermediates[0].signature = VerifiedCodeSignature {
            valid: false,
            bundle_id: None,
            signing_id: None,
            team_id: None,
            signing_policy: SigningPolicy::Unsigned,
            cdhash: None,
            matches_paired_requirement: false,
        };
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &unsigned_bundled, &trusted)
                .is_err()
        );

        // 10. Extra shell hop (`zsh` between CodexCLI and Aperitif) MUST fail closed.
        let extra_shell = VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2003),
            intermediates: vec![
                codex_cli_node(
                    &app,
                    2003,
                    2002,
                    2_600_000,
                    Some(ProcessArgvRole::CodexCliAppServer),
                ),
                VerifiedProcessNode {
                    pid: 2002,
                    ppid: 2001,
                    start_time_us: 2_300_000,
                    canonical_executable: crate::desktop::test_abs_path("/bin/zsh"),
                    in_paired_bundle: false,
                    signature: VerifiedCodeSignature {
                        valid: true,
                        bundle_id: None,
                        signing_id: Some("com.apple.zsh".to_string()),
                        team_id: Some("APPLE".to_string()),
                        signing_policy: SigningPolicy::AppleGenericDeveloperId,
                        cdhash: None,
                        matches_paired_requirement: false,
                    },
                    argv_role: None,
                },
                aperitif_node(
                    &app,
                    2001,
                    1000,
                    2_000_000,
                    "159.0.8154.59",
                    Some(ProcessArgvRole::CodexAperitifNodeService),
                ),
            ],
            anchor: Some(anchor_node(
                &app,
                CODEX_MAIN_EXECUTABLE_REL_PATH,
                CODEX_SIGNING_ID,
                CODEX_TEAM_ID,
            )),
            truncated: false,
        };
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &extra_shell, &trusted).is_err()
        );

        // 11. External Homebrew `codex` CLI (same OpenAI Team ID `2DC432GLL2`) MUST fail closed.
        let external_cli = VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2000),
            intermediates: vec![VerifiedProcessNode {
                pid: 2000,
                ppid: 1000,
                start_time_us: 2_000_000,
                canonical_executable: crate::desktop::test_abs_path(
                    "/opt/homebrew/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex",
                ),
                in_paired_bundle: false,
                signature: VerifiedCodeSignature {
                    valid: true,
                    bundle_id: None,
                    signing_id: Some("codex".to_string()),
                    team_id: Some(CODEX_TEAM_ID.to_string()),
                    signing_policy: SigningPolicy::AppleGenericDeveloperId,
                    cdhash: Some("42a2c0499b455cfdfbdd135b7ebf0a27639ae7f6".to_string()),
                    matches_paired_requirement: false,
                },
                argv_role: Some(ProcessArgvRole::CodexCliAppServer),
            }],
            anchor: None,
            truncated: true,
        };
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &external_cli, &trusted).is_err()
        );

        // 12. F4: Valid 2-hop ancestor chain with wrong peer executable or swapped CDHash fails.
        let mut wrong_peer = valid_two_hop_codex_chain("159.0.8154.59");
        wrong_peer.peer.canonical_executable = crate::desktop::test_abs_path("/usr/bin/python3");
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &wrong_peer, &trusted).is_err());

        let mut swapped_peer_cdhash = valid_two_hop_codex_chain("159.0.8154.59");
        swapped_peer_cdhash.peer.signature.cdhash =
            Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string());
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &swapped_peer_cdhash, &trusted)
                .is_err()
        );

        // 12. Legacy v1 persisted `codex-desktop` policy (policy_version=1, allow_direct_launch=true)
        //     MUST be rejected by `verify_stored_origin_record` and require re-pairing!
        let mut stale_v1_record = record.clone();
        stale_v1_record.allowed_launch_chain = AllowedLaunchChain {
            policy_version: 1,
            allow_direct_launch: true,
            allowed_helpers: Vec::new(),
            allowed_chains: Vec::new(),
        };
        let stale_json = serde_json::to_string(&stale_v1_record).unwrap();
        let stale_err = verify_stored_origin_record(&PROFILE, &stale_json).unwrap_err();
        assert_eq!(stale_err.code, patmat_core::error::ErrorCode::AuthDenied);
        assert!(
            stale_err
                .next_step
                .unwrap_or_default()
                .contains("manage pair")
        );

        // 13. Wrong anchor executable name (`Contents/MacOS/App`) MUST fail closed.
        let mut wrong_anchor = valid_two_hop_codex_chain("159.0.8154.59");
        wrong_anchor.anchor.as_mut().unwrap().canonical_executable = app.join("Contents/MacOS/App");
        assert!(matches!(
            PROFILE.evaluate_origin(&wrong_anchor),
            OriginDecision::Deny { .. }
        ));
    }

    #[test]
    fn conversation_key_only_accepts_verified_codex_turn_metadata() {
        assert_eq!(
            PROFILE.conversation_key(&json!({
                "x-codex-turn-metadata": { "thread_id": "  thr_alpha_123  " }
            })),
            ConversationKey::ClientScoped("thr_alpha_123".to_string())
        );

        // Generic unverified keys MUST be ignored.
        for spoofed in [
            json!({ "conversation_id": "conv-1", "session_id": "sess-1", "thread_id": "thr-1" }),
            json!({ "x-codex-turn-metadata": { "thread_id": "" } }),
            json!({ "x-codex-turn-metadata": { "thread_id": "   " } }),
            json!({ "x-codex-turn-metadata": { "thread_id": 12345 } }),
            json!({ "x-codex-turn-metadata": "thr_not_an_object" }),
            json!({ "x-codex-turn-metadata": { "thread_id": "bad\nline" } }),
            json!({ "x-codex-turn-metadata": { "thread_id": "x".repeat(300) } }),
            Value::Null,
        ] {
            assert_eq!(
                PROFILE.conversation_key(&spoofed),
                ConversationKey::ConnectionLocal,
                "unexpected ClientScoped for {spoofed}"
            );
        }
    }

    #[test]
    fn toml_merge_and_remove_preserve_ordinary_patmat_and_unrelated_servers() {
        let initial = r#"# User Codex config
model = "gpt-5"

[mcp_servers.patmat]
command = "/Users/example/.local/bin/patmat"
args = ["mcp"]
env_vars = ["HERDR_ENV", "HERDR_PANE_ID", "HERDR_SOCKET_PATH", "HC_TERMINAL_ID", "HC_TERMINAL_SOCKET", "HC_SCOPE"]

[mcp_servers.node_repl]
command = "/usr/local/bin/node_repl"
args = []
"#;
        let exe = crate::desktop::test_abs_path("/Users/example/pat-mat/target/release/patmat-rs");
        let exe_str = exe.to_string_lossy();
        let merged = merge_codex_toml_management_entry(initial, &exe).unwrap();
        assert!(merged.contains("# User Codex config"));
        assert!(merged.contains("model = \"gpt-5\""));
        assert!(merged.contains("[mcp_servers.patmat]\ncommand = \"/Users/example/.local/bin/patmat\"\nargs = [\"mcp\"]\nenv_vars = ["));
        assert!(merged.contains("[mcp_servers.node_repl]"));
        assert!(merged.contains(&format!(
            "[mcp_servers.patmat-manage]\ncommand = \"{exe_str}\"\nargs = [\"mcp\", \"--manage\", \"--client\", \"codex-desktop\"]"
        )));
        assert!(!merged.to_ascii_lowercase().contains("token"));
        assert!(!merged.to_ascii_lowercase().contains("credential"));

        // Idempotent re-merge must not duplicate `[mcp_servers.patmat-manage]`.
        let merged_twice = merge_codex_toml_management_entry(&merged, &exe).unwrap();
        assert_eq!(
            merged_twice.matches("[mcp_servers.patmat-manage]").count(),
            1
        );

        // Removal strips ONLY `[mcp_servers.patmat-manage]`.
        let removed = remove_codex_toml_management_entry(&merged_twice).unwrap();
        assert!(!removed.contains("patmat-manage"));
        assert!(removed.contains("[mcp_servers.patmat]"));
        assert!(removed.contains("[mcp_servers.node_repl]"));
        assert!(removed.contains("env_vars = ["));

        // Conflicting inline key or subtable fails loudly instead of silently clobbering.
        let conflict = "[mcp_servers]\npatmat-manage = { command = \"/bin/echo\" }\n";
        assert!(merge_codex_toml_management_entry(conflict, &exe).is_err());

        let subtable_conflict = "[mcp_servers.patmat-manage.env]\nFOO = \"bar\"\n";
        assert!(merge_codex_toml_management_entry(subtable_conflict, &exe).is_err());
    }
}
