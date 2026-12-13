//! Claude Desktop (`claude-desktop`) profile — exclusively owned by Issue #19.
//!
//! Enforces product-bound pairing (P0-A), strict fail-closed launch-chain provenance (P0-B),
//! credential-free dedicated JSON registration (`claude_desktop_config.json`, completely separate
//! from Claude Code's `~/.claude.json`), and connection-local conversation attribution (P0-C) per
//! ruling #83.

use std::path::Path;

use serde_json::Value;

use crate::desktop::profile::{
    AllowedLaunchChain, ConversationKey, DesktopProfile, ExpectedIdentity, OriginDecision,
    SigningPolicy,
};
use crate::desktop::provenance::{
    VerifiedChain, evaluate_against_allowed_chain, is_forbidden_origin_basename, path_within_bundle,
};
use crate::desktop::registration::{
    ConfigIsolation, MANAGEMENT_SERVER_NAME, RegistrationFormat, RegistrationPlan, management_args,
    render_json_mcp_servers_snippet,
};

/// Canonical management client ID for Claude Desktop.
pub const CLIENT_ID: &str = "claude-desktop";

/// Human-readable product name for Claude Desktop.
pub const DISPLAY_NAME: &str = "Claude Desktop";

/// Expected `CFBundleIdentifier` observed in `/Applications/Claude.app/Contents/Info.plist`
/// (version `18.19841.1`).
pub const EXPECTED_BUNDLE_ID: &str = "com.anthropic.claudefordesktop";

/// Expected code-signing identifier (`kSecCodeInfoIdentifier`) on `/Applications/Claude.app`.
pub const EXPECTED_SIGNING_ID: &str = "com.anthropic.claudefordesktop";

/// Expected Apple Developer Team ID (`Developer ID Application: Anthropic PBC (Q6L2SF6YDW)`).
pub const EXPECTED_TEAM_ID: &str = "Q6L2SF6YDW";

/// Expected main executable path relative to the paired `Claude.app` bundle root
/// (`CFBundleExecutable = "Claude"`).
pub const MAIN_EXECUTABLE_RELATIVE_PATH: &str = "Contents/MacOS/Claude";

/// Dedicated Claude Desktop MCP configuration path (separate from Claude Code's `~/.claude.json`).
pub const DEFAULT_CONFIG_PATH: &str =
    "~/Library/Application Support/Claude/claude_desktop_config.json";

/// Active launch-chain policy revision for Claude Desktop (`>= 1` replaces the v0 stub).
///
/// Direct launch from the paired main Electron application (`Contents/MacOS/Claude`) is permitted.
/// Statically inspected candidate helpers inside `Claude.app` (such as
/// `Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper` with signing ID
/// `com.anthropic.claudefordesktop.helper`, `Claude Helper (Renderer/GPU/Plugin).app`, and
/// `Contents/Helpers/*`) remain DENIED by default per ruling #83 until a real live human GUI run
/// observes an intermediate helper in the MCP launch chain.
pub const LAUNCH_CHAIN_POLICY_VERSION: u32 = 1;

/// Signing ID shared by Claude Code CLI (`~/.local/share/claude/versions/*`) and
/// `~/Applications/Claude Code URL Handler.app` under Team ID `Q6L2SF6YDW` — explicitly rejected
/// everywhere so same-Team Anthropic CLI binaries can never impersonate Claude Desktop.
const CLAUDE_CODE_SIGNING_ID: &str = "com.anthropic.claude-code";

pub struct ClaudeDesktopProfile;

pub static PROFILE: ClaudeDesktopProfile = ClaudeDesktopProfile;

impl DesktopProfile for ClaudeDesktopProfile {
    fn client_id(&self) -> &'static str {
        CLIENT_ID
    }

    fn display_name(&self) -> &'static str {
        DISPLAY_NAME
    }

    fn expected_identity(&self) -> ExpectedIdentity {
        ExpectedIdentity {
            bundle_id: EXPECTED_BUNDLE_ID,
            signing_id: EXPECTED_SIGNING_ID,
            team_id: EXPECTED_TEAM_ID,
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
        }
    }

    fn allowed_launch_chain(&self) -> AllowedLaunchChain {
        AllowedLaunchChain::direct_only(LAUNCH_CHAIN_POLICY_VERSION)
    }

    fn registration(&self, executable: &Path) -> RegistrationPlan {
        RegistrationPlan {
            client_id: CLIENT_ID.to_string(),
            server_name: MANAGEMENT_SERVER_NAME.to_string(),
            command: executable.to_string_lossy().into_owned(),
            args: management_args(CLIENT_ID),
            format: RegistrationFormat::JsonMcpServers,
            isolation: ConfigIsolation::DesktopDedicated {
                default_config_path: DEFAULT_CONFIG_PATH.to_string(),
            },
            snippet: render_json_mcp_servers_snippet(executable, CLIENT_ID),
            reload_instructions: "Back up ~/Library/Application Support/Claude/claude_desktop_config.json, merge the credential-free `patmat-manage` entry under `mcpServers` (preserving unrelated entries and leaving Claude Code's ~/.claude.json untouched), then fully quit and restart Claude Desktop.".to_string(),
            disable_instructions: "Remove `patmat-manage` from ~/Library/Application Support/Claude/claude_desktop_config.json (preserving unrelated entries and leaving ~/.claude.json untouched), fully quit and restart Claude Desktop, and run `patmat manage revoke claude-desktop`.".to_string(),
        }
    }

    fn evaluate_origin(&self, chain: &VerifiedChain) -> OriginDecision {
        if chain.truncated {
            return OriginDecision::Deny {
                reason: "claude-desktop launch chain is truncated or unreadable".to_string(),
            };
        }

        if chain.paired_bundle_id != EXPECTED_BUNDLE_ID || chain.paired_team_id != EXPECTED_TEAM_ID
        {
            return OriginDecision::Deny {
                reason: format!(
                    "paired metadata ({}, team {}) does not match expected Claude Desktop identity ({EXPECTED_BUNDLE_ID}, team {EXPECTED_TEAM_ID})",
                    chain.paired_bundle_id, chain.paired_team_id
                ),
            };
        }

        let Some(anchor) = &chain.anchor else {
            return OriginDecision::Deny {
                reason: "claude-desktop launch chain has no verified main application anchor"
                    .to_string(),
            };
        };

        if anchor.signature.signing_id.as_deref() == Some(CLAUDE_CODE_SIGNING_ID) {
            return OriginDecision::Deny {
                reason: "claude-desktop origin rejected: Claude Code CLI / URL Handler cannot impersonate Claude Desktop"
                    .to_string(),
            };
        }

        if !anchor.signature.valid
            || !anchor.signature.matches_paired_requirement
            || anchor.signature.signing_policy != SigningPolicy::AppleGenericDeveloperId
            || anchor.signature.signing_id.as_deref() != Some(EXPECTED_SIGNING_ID)
            || anchor.signature.team_id.as_deref() != Some(EXPECTED_TEAM_ID)
            || !anchor.in_paired_bundle
            || !path_within_bundle(&anchor.canonical_executable, &chain.paired_app_path)
        {
            return OriginDecision::Deny {
                reason: "claude-desktop anchor process does not satisfy signed Claude.app identity"
                    .to_string(),
            };
        }

        let expected_main_exe = chain.paired_app_path.join(MAIN_EXECUTABLE_RELATIVE_PATH);
        if anchor.canonical_executable != expected_main_exe {
            return OriginDecision::Deny {
                reason: "claude-desktop anchor executable does not match paired Claude.app main binary (Contents/MacOS/Claude)"
                    .to_string(),
            };
        }

        for mid in &chain.intermediates {
            if mid.signature.signing_id.as_deref() == Some(CLAUDE_CODE_SIGNING_ID) {
                return OriginDecision::Deny {
                    reason:
                        "claude-desktop origin rejected: launched via Claude Code CLI / URL Handler"
                            .to_string(),
                };
            }
            if let Some(base) = is_forbidden_origin_basename(&mid.canonical_executable) {
                return OriginDecision::Deny {
                    reason: format!(
                        "claude-desktop origin rejected: launched via forbidden shell or CLI broker ({base})"
                    ),
                };
            }
        }

        evaluate_against_allowed_chain(chain, &self.allowed_launch_chain())
    }

    fn conversation_key(&self, _meta: &Value) -> ConversationKey {
        // Per ruling #83 P0-C: Claude Desktop does not emit a verified per-turn conversation
        // metadata contract; generic `_meta.{conversation_id,session_id,thread_id}` and foreign
        // metadata keys MUST be ignored in favor of connection-local attribution.
        ConversationKey::ConnectionLocal
    }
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

    fn valid_claude_bundle(app_path: PathBuf) -> InspectedBundle {
        InspectedBundle {
            canonical_app_path: app_path,
            bundle_id: Some(EXPECTED_BUNDLE_ID.to_string()),
            signing_id: Some(EXPECTED_SIGNING_ID.to_string()),
            team_id: Some(EXPECTED_TEAM_ID.to_string()),
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
            designated_requirement: PROFILE
                .expected_identity()
                .security_requirement()
                .expect("production signing requirement"),
            signature_valid: true,
            cdhash: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            test_mode_mock: true,
        }
    }

    fn signed_node(
        pid: i32,
        ppid: i32,
        start_time_us: u64,
        exe: PathBuf,
        in_bundle: bool,
        signing_id: &str,
        matches_req: bool,
    ) -> VerifiedProcessNode {
        VerifiedProcessNode {
            pid,
            ppid,
            start_time_us,
            canonical_executable: exe,
            in_paired_bundle: in_bundle,
            signature: VerifiedCodeSignature {
                valid: true,
                bundle_id: None,
                signing_id: Some(signing_id.to_string()),
                team_id: Some(EXPECTED_TEAM_ID.to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                cdhash: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                matches_paired_requirement: matches_req,
            },
            argv_role: None,
        }
    }

    fn direct_claude_chain(app_path: &Path) -> VerifiedChain {
        VerifiedChain {
            paired_app_path: app_path.to_path_buf(),
            paired_bundle_id: EXPECTED_BUNDLE_ID.to_string(),
            paired_team_id: EXPECTED_TEAM_ID.to_string(),
            peer: VerifiedProcessNode {
                pid: 3000,
                ppid: 1000,
                start_time_us: 3_000_000,
                canonical_executable: PathBuf::from("/Users/test/.local/bin/patmat-rs"),
                in_paired_bundle: false,
                signature: VerifiedCodeSignature {
                    valid: true,
                    bundle_id: None,
                    signing_id: Some("patmat-rs".to_string()),
                    team_id: None,
                    signing_policy: SigningPolicy::Adhoc,
                    cdhash: None,
                    matches_paired_requirement: false,
                },
                argv_role: None,
            },
            intermediates: Vec::new(),
            anchor: Some(signed_node(
                1000,
                1,
                1_000_000,
                app_path.join(MAIN_EXECUTABLE_RELATIVE_PATH),
                true,
                EXPECTED_SIGNING_ID,
                true,
            )),
            truncated: false,
        }
    }

    #[test]
    fn expected_identity_and_policy_match_observed_claude_app() {
        assert_eq!(PROFILE.client_id(), "claude-desktop");
        assert_eq!(PROFILE.display_name(), "Claude Desktop");
        let ident = PROFILE.expected_identity();
        assert_eq!(ident.bundle_id, "com.anthropic.claudefordesktop");
        assert_eq!(ident.signing_id, "com.anthropic.claudefordesktop");
        assert_eq!(ident.team_id, "Q6L2SF6YDW");
        assert_eq!(ident.signing_policy, SigningPolicy::AppleGenericDeveloperId);
        let req = ident.security_requirement().expect("security requirement");
        assert!(req.contains("identifier \"com.anthropic.claudefordesktop\""));
        assert!(req.contains("subject.OU] = \"Q6L2SF6YDW\""));

        let chain_policy = PROFILE.allowed_launch_chain();
        assert_eq!(chain_policy.policy_version, LAUNCH_CHAIN_POLICY_VERSION);
        assert!(chain_policy.allow_direct_launch);
        assert!(chain_policy.allowed_helpers.is_empty());
    }

    #[test]
    fn registration_plan_is_dedicated_and_credential_free() {
        let plan = PROFILE.registration(Path::new("/Users/test/.local/bin/patmat"));
        validate_registration_plan(&plan).expect("valid registration plan");
        assert_eq!(plan.format, RegistrationFormat::JsonMcpServers);
        assert_eq!(
            plan.isolation,
            ConfigIsolation::DesktopDedicated {
                default_config_path: DEFAULT_CONFIG_PATH.to_string(),
            }
        );
        let parsed: Value = serde_json::from_str(&plan.snippet).expect("valid JSON snippet");
        assert_eq!(
            parsed["mcpServers"]["patmat-manage"]["command"],
            "/Users/test/.local/bin/patmat"
        );
        assert_eq!(
            parsed["mcpServers"]["patmat-manage"]["args"],
            json!(["mcp", "--manage", "--client", "claude-desktop"])
        );
        assert!(
            plan.reload_instructions
                .contains("claude_desktop_config.json")
        );
        assert!(plan.reload_instructions.contains("~/.claude.json"));
        assert!(
            plan.disable_instructions
                .contains("patmat manage revoke claude-desktop")
        );
    }

    #[test]
    fn evaluate_origin_allows_verified_direct_launch_from_claude_main_binary() {
        let app = PathBuf::from("/Applications/Claude.app");
        let rec = verify_inspected_bundle(&PROFILE, &valid_claude_bundle(app.clone()))
            .expect("valid Claude.app bundle");
        let chain = direct_claude_chain(&app);

        assert_eq!(
            PROFILE.evaluate_origin(&chain),
            OriginDecision::Allow {
                verified_role: "main_app_direct".to_string()
            }
        );
        assert_eq!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &chain).expect("provenance allow"),
            "main_app_direct"
        );
    }

    #[test]
    fn evaluate_origin_rejects_claude_code_cli_url_handler_and_unverified_helpers() {
        let app = PathBuf::from("/Applications/Claude.app");
        let rec = verify_inspected_bundle(&PROFILE, &valid_claude_bundle(app.clone()))
            .expect("valid Claude.app bundle");

        // 1. Claude Code CLI (`com.anthropic.claude-code`, SAME Team ID `Q6L2SF6YDW`) as intermediate.
        let mut cli_chain = direct_claude_chain(&app);
        cli_chain.peer.ppid = 2000;
        cli_chain.intermediates.push(signed_node(
            2000,
            1000,
            2_000_000,
            PathBuf::from("/Users/test/.local/share/claude/versions/2.1.339"),
            false,
            CLAUDE_CODE_SIGNING_ID,
            false,
        ));
        assert!(matches!(
            PROFILE.evaluate_origin(&cli_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &cli_chain).is_err());

        // 2. Claude Code URL Handler.app (`com.anthropic.claude-code`, SAME Team ID `Q6L2SF6YDW`).
        let mut url_handler_chain = direct_claude_chain(&app);
        url_handler_chain.anchor = Some(signed_node(
            1000,
            1,
            1_000_000,
            PathBuf::from(
                "/Users/test/Applications/Claude Code URL Handler.app/Contents/MacOS/claude",
            ),
            false,
            CLAUDE_CODE_SIGNING_ID,
            false,
        ));
        assert!(matches!(
            PROFILE.evaluate_origin(&url_handler_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &url_handler_chain).is_err());

        // 3. Statically observed `Claude Helper.app` (NOT allowlisted until live GUI verification).
        let mut helper_chain = direct_claude_chain(&app);
        helper_chain.peer.ppid = 2000;
        helper_chain.intermediates.push(signed_node(
            2000,
            1000,
            2_000_000,
            app.join("Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"),
            true,
            "com.anthropic.claudefordesktop.helper",
            false,
        ));
        assert!(matches!(
            PROFILE.evaluate_origin(&helper_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &helper_chain).is_err());

        // 4. Unsigned intermediate helper inside the paired bundle.
        let mut unsigned_helper_chain = direct_claude_chain(&app);
        unsigned_helper_chain.peer.ppid = 2000;
        unsigned_helper_chain
            .intermediates
            .push(VerifiedProcessNode {
                pid: 2000,
                ppid: 1000,
                start_time_us: 2_000_000,
                canonical_executable: app.join("Contents/Helpers/unsigned-helper"),
                in_paired_bundle: true,
                signature: VerifiedCodeSignature {
                    valid: false,
                    bundle_id: None,
                    signing_id: None,
                    team_id: None,
                    signing_policy: SigningPolicy::Unsigned,
                    cdhash: None,
                    matches_paired_requirement: false,
                },
                argv_role: None,
            });
        assert!(matches!(
            PROFILE.evaluate_origin(&unsigned_helper_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &unsigned_helper_chain).is_err());

        // 5. Wrong anchor executable inside paired bundle (e.g., `Contents/MacOS/App` or helper).
        let mut wrong_exe_chain = direct_claude_chain(&app);
        wrong_exe_chain
            .anchor
            .as_mut()
            .unwrap()
            .canonical_executable = app.join("Contents/Helpers/chrome-native-host");
        assert!(matches!(
            PROFILE.evaluate_origin(&wrong_exe_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &wrong_exe_chain).is_err());

        // 6. Truncated chain fails closed.
        let mut truncated_chain = direct_claude_chain(&app);
        truncated_chain.truncated = true;
        assert!(matches!(
            PROFILE.evaluate_origin(&truncated_chain),
            OriginDecision::Deny { .. }
        ));
    }

    #[test]
    fn conversation_key_ignores_generic_and_foreign_metadata() {
        assert_eq!(
            PROFILE.conversation_key(&json!({
                "conversation_id": "conv-1",
                "session_id": "sess-1",
                "thread_id": "thread-1",
                "x-codex-turn-metadata": { "thread_id": "codex-thread" }
            })),
            ConversationKey::ConnectionLocal
        );
        assert_eq!(
            PROFILE.conversation_key(&Value::Null),
            ConversationKey::ConnectionLocal
        );
    }
}
