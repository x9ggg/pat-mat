//! Codex Desktop (`codex-desktop`, Codex view inside `/Applications/ChatGPT.app`) profile —
//! exclusively owned by Issue #17 (`[14] Codex Desktop 接入`).
//!
//! Security & product boundaries (ruling #83 Parts 1 & 2):
//! - Expected macOS bundle: `/Applications/ChatGPT.app` (`CFBundleIdentifier = com.openai.codex`,
//!   `CFBundleExecutable = ChatGPT`, `TeamIdentifier = 2DC432GLL2`, Apple Developer ID).
//! - Scope is STRICTLY the **Codex view** inside `/Applications/ChatGPT.app`. ChatGPT Work and
//!   standalone `codex` CLI CANNOT substitute for Codex Desktop acceptance.
//! - Shared config `~/.codex/config.toml`: `[mcp_servers.patmat]` remains ordinary; management
//!   uses the dedicated credential-free `[mcp_servers.patmat-manage]` table. Because this file is
//!   shared with `codex` CLI and live `ChatGPT.app` provenance still requires human verification,
//!   `safe_to_suggest_shared_write` stays `false` until live desktop-only provenance is proven.
//! - Origin provenance fails closed: NEVER authorizes unsigned `codex-cli/bin/codex`, bundled
//!   `CodexCLI.app/Contents/MacOS/codex`, external `codex` CLI, arbitrary helpers, bundle path
//!   prefixes, or Team ID alone.
//! - Per-call conversation attribution parses ONLY verified
//!   `_meta["x-codex-turn-metadata"].thread_id` without cross-call caching, falling back to
//!   [`ConversationKey::ConnectionLocal`]. Generic `_meta.{conversation_id,session_id,thread_id}`
//!   and inherited `CODEX_THREAD_ID` environment variables are NEVER trusted.

use std::path::Path;

use serde_json::Value;

use crate::desktop::profile::{
    AllowedHelperRule, AllowedLaunchChain, ConversationKey, DesktopProfile, ExpectedIdentity,
    OriginDecision, SigningPolicy,
};
use crate::desktop::provenance::{
    VerifiedChain, evaluate_against_allowed_chain, is_forbidden_origin_basename, path_within_bundle,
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

/// Verified `kSecCodeInfoIdentifier` of the embedded `Codex (Aperitif).app` helper inside
/// `Codex Framework.framework`.
pub const CODEX_APERITIF_HELPER_SIGNING_ID: &str = "com.openai.codex.helper";

/// Canonical path of the observed signed `Codex (Aperitif).app` helper inside
/// `/Applications/ChatGPT.app` (`Codex Framework.framework` v`159.0.8154.59`).
pub const CODEX_APERITIF_HELPER_REL_PATH: &str = "Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)";

/// Shared TOML configuration file read by both Codex Desktop and standalone `codex` CLI.
pub const CODEX_SHARED_CONFIG_PATH: &str = "~/.codex/config.toml";

/// Maximum accepted byte length for a verified `x-codex-turn-metadata.thread_id`.
const MAX_VERIFIED_THREAD_ID_BYTES: usize = 256;

/// Relative directory prefix of the bundled `codex-cli` binaries inside `ChatGPT.app` which MUST
/// NEVER be authorized as a management launcher (unsigned `bin/codex` wrapper and CLI broker
/// `CodexCLI.app/Contents/MacOS/codex`).
const FORBIDDEN_BUNDLED_CODEX_CLI_PREFIX: &str = "Contents/Resources/codex-cli";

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
            policy_version: 1,
            allow_direct_launch: true,
            allowed_helpers: vec![AllowedHelperRule {
                role: "codex_aperitif_helper".to_string(),
                signing_id: CODEX_APERITIF_HELPER_SIGNING_ID.to_string(),
                team_id: CODEX_TEAM_ID.to_string(),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                relative_executable_path: CODEX_APERITIF_HELPER_REL_PATH.to_string(),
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
        {
            return OriginDecision::Deny {
                reason: "codex-desktop anchor failed Developer ID com.openai.codex / Team 2DC432GLL2 verification".to_string(),
            };
        }

        if chain.intermediates.len() > 1 {
            return OriginDecision::Deny {
                reason: format!(
                    "codex-desktop rejects multi-hop intermediate chains (found {} intermediates)",
                    chain.intermediates.len()
                ),
            };
        }

        let forbidden_codex_cli_dir = chain
            .paired_app_path
            .join(FORBIDDEN_BUNDLED_CODEX_CLI_PREFIX);

        for mid in &chain.intermediates {
            if let Some(base) = is_forbidden_origin_basename(&mid.canonical_executable) {
                return OriginDecision::Deny {
                    reason: format!(
                        "codex-desktop rejects shell or CLI broker intermediate ({base})"
                    ),
                };
            }
            if mid
                .canonical_executable
                .starts_with(&forbidden_codex_cli_dir)
            {
                return OriginDecision::Deny {
                    reason: "codex-desktop rejects bundled codex-cli launcher binaries (unsigned bin/codex or CodexCLI.app broker cannot authorize management access)".to_string(),
                };
            }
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
        InspectedBundle, VerifiedCodeSignature, VerifiedProcessNode,
        evaluate_origin_with_invariants, verify_inspected_bundle,
    };
    use crate::desktop::registration::validate_registration_plan;

    fn chatgpt_app() -> PathBuf {
        PathBuf::from("/Applications/ChatGPT.app")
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

    fn peer_node(ppid: i32) -> VerifiedProcessNode {
        VerifiedProcessNode {
            pid: 3000,
            ppid,
            start_time_us: 3_000_000,
            canonical_executable: PathBuf::from("/Users/test/.local/bin/patmat-rs"),
            in_paired_bundle: false,
            signature: VerifiedCodeSignature {
                valid: true,
                signing_id: Some("patmat-rs".to_string()),
                team_id: None,
                signing_policy: SigningPolicy::Adhoc,
                cdhash: None,
                matches_paired_requirement: false,
            },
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
                signing_id: Some(sig_id.to_string()),
                team_id: Some(team.to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                cdhash: Some("188b01c171d52d96a17b52921a8c208b680f1fb6".to_string()),
                matches_paired_requirement: true,
            },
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
    fn identity_and_registration_plan_match_ruling_83() {
        let ident = PROFILE.expected_identity();
        assert_eq!(ident.bundle_id, "com.openai.codex");
        assert_eq!(ident.signing_id, "com.openai.codex");
        assert_eq!(ident.team_id, "2DC432GLL2");
        assert_eq!(ident.signing_policy, SigningPolicy::AppleGenericDeveloperId);

        let exe = Path::new("/Users/nineofour/.local/bin/patmat");
        let plan = PROFILE.registration(exe);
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
    fn origin_allows_verified_direct_chatgpt_and_signed_aperitif_helper() {
        let record = verify_inspected_bundle(&PROFILE, &valid_chatgpt_bundle()).unwrap();

        let direct = direct_chatgpt_chain();
        let role = evaluate_origin_with_invariants(&PROFILE, &record, &direct).unwrap();
        assert_eq!(role, "main_app_direct");

        let app = chatgpt_app();
        let helper_exe = app.join(CODEX_APERITIF_HELPER_REL_PATH);
        let helper_chain = VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2000),
            intermediates: vec![VerifiedProcessNode {
                pid: 2000,
                ppid: 1000,
                start_time_us: 2_000_000,
                canonical_executable: helper_exe,
                in_paired_bundle: true,
                signature: VerifiedCodeSignature {
                    valid: true,
                    signing_id: Some(CODEX_APERITIF_HELPER_SIGNING_ID.to_string()),
                    team_id: Some(CODEX_TEAM_ID.to_string()),
                    signing_policy: SigningPolicy::AppleGenericDeveloperId,
                    cdhash: Some("51b1bc51b79ac8a0d65ab3b5bfd55a9d6722ae85".to_string()),
                    matches_paired_requirement: false,
                },
            }],
            anchor: Some(anchor_node(
                &app,
                CODEX_MAIN_EXECUTABLE_REL_PATH,
                CODEX_SIGNING_ID,
                CODEX_TEAM_ID,
            )),
            truncated: false,
        };
        let role = evaluate_origin_with_invariants(&PROFILE, &record, &helper_chain).unwrap();
        assert_eq!(role, "codex_aperitif_helper");
    }

    #[test]
    fn origin_rejects_unsigned_bundled_codex_signed_codex_cli_and_external_codex() {
        let record = verify_inspected_bundle(&PROFILE, &valid_chatgpt_bundle()).unwrap();
        let app = chatgpt_app();

        // 1. Unsigned bundled `Contents/Resources/codex-cli/bin/codex` MUST fail closed.
        let unsigned_bundled = VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2000),
            intermediates: vec![VerifiedProcessNode {
                pid: 2000,
                ppid: 1000,
                start_time_us: 2_000_000,
                canonical_executable: app.join("Contents/Resources/codex-cli/bin/codex"),
                in_paired_bundle: true,
                signature: VerifiedCodeSignature {
                    valid: false,
                    signing_id: None,
                    team_id: None,
                    signing_policy: SigningPolicy::Unsigned,
                    cdhash: None,
                    matches_paired_requirement: false,
                },
            }],
            anchor: Some(anchor_node(
                &app,
                CODEX_MAIN_EXECUTABLE_REL_PATH,
                CODEX_SIGNING_ID,
                CODEX_TEAM_ID,
            )),
            truncated: false,
        };
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &unsigned_bundled).is_err());
        assert!(matches!(
            PROFILE.evaluate_origin(&unsigned_bundled),
            OriginDecision::Deny { .. }
        ));

        // 2. Signed bundled `CodexCLI.app/Contents/MacOS/codex` (same Team ID + inside bundle)
        //    MUST STILL fail closed (cannot authorize via bundle prefix or Team ID alone).
        let signed_bundled_cli = VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2000),
            intermediates: vec![VerifiedProcessNode {
                pid: 2000,
                ppid: 1000,
                start_time_us: 2_000_000,
                canonical_executable: app
                    .join("Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"),
                in_paired_bundle: true,
                signature: VerifiedCodeSignature {
                    valid: true,
                    signing_id: Some("codex".to_string()),
                    team_id: Some(CODEX_TEAM_ID.to_string()),
                    signing_policy: SigningPolicy::AppleGenericDeveloperId,
                    cdhash: Some("84ec8d648f8c1136f76b19292e58b8bb7b8f4d1a".to_string()),
                    matches_paired_requirement: false,
                },
            }],
            anchor: Some(anchor_node(
                &app,
                CODEX_MAIN_EXECUTABLE_REL_PATH,
                CODEX_SIGNING_ID,
                CODEX_TEAM_ID,
            )),
            truncated: false,
        };
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &signed_bundled_cli).is_err());
        assert!(matches!(
            PROFILE.evaluate_origin(&signed_bundled_cli),
            OriginDecision::Deny { .. }
        ));

        // 3. Bundled `codex-code-mode-host` under `Contents/Resources/codex-cli/bin/` MUST fail.
        let code_mode_host = VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2000),
            intermediates: vec![VerifiedProcessNode {
                pid: 2000,
                ppid: 1000,
                start_time_us: 2_000_000,
                canonical_executable: app
                    .join("Contents/Resources/codex-cli/bin/codex-code-mode-host"),
                in_paired_bundle: true,
                signature: VerifiedCodeSignature {
                    valid: true,
                    signing_id: Some("codex-code-mode-host".to_string()),
                    team_id: Some(CODEX_TEAM_ID.to_string()),
                    signing_policy: SigningPolicy::AppleGenericDeveloperId,
                    cdhash: None,
                    matches_paired_requirement: false,
                },
            }],
            anchor: Some(anchor_node(
                &app,
                CODEX_MAIN_EXECUTABLE_REL_PATH,
                CODEX_SIGNING_ID,
                CODEX_TEAM_ID,
            )),
            truncated: false,
        };
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &code_mode_host).is_err());
        assert!(matches!(
            PROFILE.evaluate_origin(&code_mode_host),
            OriginDecision::Deny { .. }
        ));

        // 4. External Homebrew `codex` CLI (same OpenAI Team ID `2DC432GLL2`, outside bundle) MUST fail.
        let external_cli = VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: CODEX_BUNDLE_ID.to_string(),
            paired_team_id: CODEX_TEAM_ID.to_string(),
            peer: peer_node(2000),
            intermediates: vec![VerifiedProcessNode {
                pid: 2000,
                ppid: 1000,
                start_time_us: 2_000_000,
                canonical_executable: PathBuf::from(
                    "/opt/homebrew/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex",
                ),
                in_paired_bundle: false,
                signature: VerifiedCodeSignature {
                    valid: true,
                    signing_id: Some("codex".to_string()),
                    team_id: Some(CODEX_TEAM_ID.to_string()),
                    signing_policy: SigningPolicy::AppleGenericDeveloperId,
                    cdhash: Some("42a2c0499b455cfdfbdd135b7ebf0a27639ae7f6".to_string()),
                    matches_paired_requirement: false,
                },
            }],
            anchor: None,
            truncated: true,
        };
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &external_cli).is_err());
        assert!(matches!(
            PROFILE.evaluate_origin(&external_cli),
            OriginDecision::Deny { .. }
        ));

        // 5. Wrong anchor executable name (`Contents/MacOS/App` instead of `Contents/MacOS/ChatGPT`)
        //    MUST fail closed.
        let mut wrong_anchor = direct_chatgpt_chain();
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
command = "/Users/nineofour/.local/bin/patmat"
args = ["mcp"]
env_vars = ["HERDR_ENV", "HERDR_PANE_ID", "HERDR_SOCKET_PATH", "HC_TERMINAL_ID", "HC_TERMINAL_SOCKET", "HC_SCOPE"]

[mcp_servers.node_repl]
command = "/usr/local/bin/node_repl"
args = []
"#;
        let exe = Path::new("/Users/nineofour/.local/bin/patmat");
        let merged = merge_codex_toml_management_entry(initial, exe).unwrap();
        assert!(merged.contains("# User Codex config"));
        assert!(merged.contains("model = \"gpt-5\""));
        assert!(merged.contains("[mcp_servers.patmat]\ncommand = \"/Users/nineofour/.local/bin/patmat\"\nargs = [\"mcp\"]\nenv_vars = ["));
        assert!(merged.contains("[mcp_servers.node_repl]"));
        assert!(merged.contains("[mcp_servers.patmat-manage]\ncommand = \"/Users/nineofour/.local/bin/patmat\"\nargs = [\"mcp\", \"--manage\", \"--client\", \"codex-desktop\"]"));
        assert!(!merged.to_ascii_lowercase().contains("token"));
        assert!(!merged.to_ascii_lowercase().contains("credential"));

        // Idempotent re-merge must not duplicate `[mcp_servers.patmat-manage]`.
        let merged_twice = merge_codex_toml_management_entry(&merged, exe).unwrap();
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
        assert!(merge_codex_toml_management_entry(conflict, exe).is_err());

        let subtable_conflict = "[mcp_servers.patmat-manage.env]\nFOO = \"bar\"\n";
        assert!(merge_codex_toml_management_entry(subtable_conflict, exe).is_err());
    }
}
