//! Claude Desktop (`claude-desktop`) profile — exclusively owned by Issue #19.
//!
//! Enforces product-bound pairing (P0-A), strict fail-closed launch-chain provenance (P0-B),
//! credential-free dedicated JSON registration (`claude_desktop_config.json`, completely separate
//! from Claude Code's `~/.claude.json`), and connection-local conversation attribution (P0-C) per
//! ruling #83.

use std::path::Path;

use serde_json::Value;

use crate::desktop::profile::{
    AllowedChainHopRule, AllowedIntermediateChain, AllowedLaunchChain, ConversationKey,
    DesktopProfile, ExpectedIdentity, OriginDecision, ProcessArgvRole, RelativePathMatch,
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

/// Expected `CFBundleIdentifier` observed in `/Applications/Claude.app/Contents/Info.plist`.
pub const EXPECTED_BUNDLE_ID: &str = "com.anthropic.claudefordesktop";

/// Expected code-signing identifier (`kSecCodeInfoIdentifier`) on `/Applications/Claude.app`.
pub const EXPECTED_SIGNING_ID: &str = "com.anthropic.claudefordesktop";

/// Expected Apple Developer Team ID (`Developer ID Application: Anthropic PBC (Q6L2SF6YDW)`).
pub const EXPECTED_TEAM_ID: &str = "Q6L2SF6YDW";

/// Expected main executable path relative to the paired `Claude.app` bundle root
/// (`CFBundleExecutable = "Claude"`).
pub const MAIN_EXECUTABLE_RELATIVE_PATH: &str = "Contents/MacOS/Claude";

/// Verified role name for the single allowed ordered 1-hop Claude Desktop MCP launch chain.
pub const CLAUDE_DESKTOP_VERIFIED_CHAIN_ROLE: &str = "claude_desktop_mcp";

/// Verified hop role name for `Contents/Helpers/disclaimer` invoked in `--pgroup` MCP mode.
pub const DISCLAIMER_HELPER_ROLE: &str = "claude_disclaimer_mcp";

/// Expected code-signing identifier (`kSecCodeInfoIdentifier`) on `Contents/Helpers/disclaimer`.
/// Bare Mach-O executable without a bound `Info.plist` (`bundle_id = None`).
pub const DISCLAIMER_HELPER_SIGNING_ID: &str = "disclaimer";

/// Exact canonical path of the TCC responsibility-disclaiming MCP wrapper inside `Claude.app`.
pub const DISCLAIMER_HELPER_RELATIVE_PATH: &str = "Contents/Helpers/disclaimer";

/// Dedicated Claude Desktop MCP configuration path (separate from Claude Code's `~/.claude.json`).
pub const DEFAULT_CONFIG_PATH: &str =
    "~/Library/Application Support/Claude/claude_desktop_config.json";

/// Active launch-chain policy revision for Claude Desktop (ruling #234).
///
/// Policy v2 replaces the v1 direct-only policy (invalidating v1 pairings and requiring fresh
/// Touch ID re-pair). It denies direct launch (`allow_direct_launch = false`) and authorizes ONLY
/// the single ordered 1-hop chain:
/// `verified patmat-rs IPC peer <- Contents/Helpers/disclaimer (signing_id="disclaimer",
/// bundle_id=None, Team Q6L2SF6YDW, exact 8-arg --pgroup argv bound to verified peer)
/// <- Contents/MacOS/Claude (com.anthropic.claudefordesktop, Team Q6L2SF6YDW)`.
///
/// All other helpers (`Claude Helper*.app`, `--exec`/`--ports-only`/`--responsible` modes,
/// shell-launched `disclaimer`, and `com.anthropic.claude-code`) fail closed.
pub const LAUNCH_CHAIN_POLICY_VERSION: u32 = 2;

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
        AllowedLaunchChain {
            policy_version: LAUNCH_CHAIN_POLICY_VERSION,
            allow_direct_launch: false,
            allowed_helpers: Vec::new(),
            allowed_chains: vec![AllowedIntermediateChain {
                role: CLAUDE_DESKTOP_VERIFIED_CHAIN_ROLE.to_string(),
                hops: vec![AllowedChainHopRule {
                    role: DISCLAIMER_HELPER_ROLE.to_string(),
                    signing_id: DISCLAIMER_HELPER_SIGNING_ID.to_string(),
                    bundle_id: None,
                    team_id: EXPECTED_TEAM_ID.to_string(),
                    signing_policy: SigningPolicy::AppleGenericDeveloperId,
                    path_match: RelativePathMatch::Exact {
                        path: DISCLAIMER_HELPER_RELATIVE_PATH.to_string(),
                    },
                    required_argv_role: Some(ProcessArgvRole::ClaudeDisclaimerMcp),
                    exempt_forbidden_cli_basename: None,
                }],
            }],
        }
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
            reload_instructions: "Back up ~/Library/Application Support/Claude/claude_desktop_config.json, merge the credential-free `patmat-manage` entry under `mcpServers` using the verified absolute `patmat-rs` binary path directly (no shell wrapper script; preserve unrelated entries and leave Claude Code's ~/.claude.json untouched), then fully quit and restart Claude Desktop.".to_string(),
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
            || anchor.signature.bundle_id.as_deref() != Some(EXPECTED_BUNDLE_ID)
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

        if chain.intermediates.len() != 1 {
            return OriginDecision::Deny {
                reason: format!(
                    "claude-desktop policy v{LAUNCH_CHAIN_POLICY_VERSION} requires the single ordered 1-hop chain [Contents/Helpers/disclaimer] -> Contents/MacOS/Claude (found {} intermediate(s); direct launch is denied)",
                    chain.intermediates.len()
                ),
            };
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
        InspectedBundle, ORIGIN_RECORD_VERSION, OriginRequirementRecord, TrustedPatmatIdentity,
        VerifiedCodeSignature, VerifiedProcessNode, evaluate_origin_with_invariants,
        verify_inspected_bundle, verify_stored_origin_record,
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

    #[allow(clippy::too_many_arguments)]
    fn signed_node(
        pid: i32,
        ppid: i32,
        start_time_us: u64,
        exe: PathBuf,
        in_bundle: bool,
        bundle_id: Option<&str>,
        signing_id: &str,
        team_id: &str,
        matches_req: bool,
        argv_role: Option<ProcessArgvRole>,
    ) -> VerifiedProcessNode {
        VerifiedProcessNode {
            pid,
            ppid,
            start_time_us,
            canonical_executable: exe,
            in_paired_bundle: in_bundle,
            signature: VerifiedCodeSignature {
                valid: true,
                bundle_id: bundle_id.map(str::to_string),
                signing_id: Some(signing_id.to_string()),
                team_id: Some(team_id.to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                cdhash: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                matches_paired_requirement: matches_req,
            },
            argv_role,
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

    fn claude_anchor_node(app_path: &Path) -> VerifiedProcessNode {
        signed_node(
            1000,
            1,
            1_000_000,
            app_path.join(MAIN_EXECUTABLE_RELATIVE_PATH),
            true,
            Some(EXPECTED_BUNDLE_ID),
            EXPECTED_SIGNING_ID,
            EXPECTED_TEAM_ID,
            true,
            None,
        )
    }

    fn disclaimer_node(
        app_path: &Path,
        pid: i32,
        ppid: i32,
        start_time_us: u64,
        argv_role: Option<ProcessArgvRole>,
    ) -> VerifiedProcessNode {
        // Bare Mach-O executable: `bundle_id` MUST remain `None` (never aliased from signing_id).
        signed_node(
            pid,
            ppid,
            start_time_us,
            app_path.join(DISCLAIMER_HELPER_RELATIVE_PATH),
            true,
            None,
            DISCLAIMER_HELPER_SIGNING_ID,
            EXPECTED_TEAM_ID,
            false,
            argv_role,
        )
    }

    fn valid_disclaimer_claude_chain(app_path: &Path) -> VerifiedChain {
        VerifiedChain {
            paired_app_path: app_path.to_path_buf(),
            paired_bundle_id: EXPECTED_BUNDLE_ID.to_string(),
            paired_team_id: EXPECTED_TEAM_ID.to_string(),
            peer: peer_node(2000),
            intermediates: vec![disclaimer_node(
                app_path,
                2000,
                1000,
                2_000_000,
                Some(ProcessArgvRole::ClaudeDisclaimerMcp),
            )],
            anchor: Some(claude_anchor_node(app_path)),
            truncated: false,
        }
    }

    fn direct_claude_chain(app_path: &Path) -> VerifiedChain {
        VerifiedChain {
            paired_app_path: app_path.to_path_buf(),
            paired_bundle_id: EXPECTED_BUNDLE_ID.to_string(),
            paired_team_id: EXPECTED_TEAM_ID.to_string(),
            peer: peer_node(1000),
            intermediates: Vec::new(),
            anchor: Some(claude_anchor_node(app_path)),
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
        assert_eq!(chain_policy.policy_version, 2);
        assert_eq!(chain_policy.policy_version, LAUNCH_CHAIN_POLICY_VERSION);
        assert!(!chain_policy.allow_direct_launch);
        assert!(chain_policy.allowed_helpers.is_empty());
        assert_eq!(chain_policy.allowed_chains.len(), 1);
        let chain = &chain_policy.allowed_chains[0];
        assert_eq!(chain.role, CLAUDE_DESKTOP_VERIFIED_CHAIN_ROLE);
        assert_eq!(chain.hops.len(), 1);
        let hop = &chain.hops[0];
        assert_eq!(hop.role, DISCLAIMER_HELPER_ROLE);
        assert_eq!(hop.signing_id, DISCLAIMER_HELPER_SIGNING_ID);
        assert_eq!(hop.bundle_id, None);
        assert_eq!(hop.team_id, EXPECTED_TEAM_ID);
        assert_eq!(hop.signing_policy, SigningPolicy::AppleGenericDeveloperId);
        assert_eq!(
            hop.path_match,
            RelativePathMatch::Exact {
                path: DISCLAIMER_HELPER_RELATIVE_PATH.to_string()
            }
        );
        assert_eq!(
            hop.required_argv_role,
            Some(ProcessArgvRole::ClaudeDisclaimerMcp)
        );
        assert_eq!(hop.exempt_forbidden_cli_basename, None);
    }

    #[test]
    fn registration_plan_is_dedicated_and_credential_free() {
        let exe = crate::desktop::test_abs_path("/Users/test/.local/bin/patmat-rs");
        let plan = PROFILE.registration(&exe);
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
            exe.to_string_lossy().as_ref()
        );
        assert_eq!(
            parsed["mcpServers"]["patmat-manage"]["args"],
            json!(["mcp", "--manage", "--client", "claude-desktop"])
        );
        assert!(
            plan.reload_instructions
                .contains("claude_desktop_config.json")
        );
        assert!(plan.reload_instructions.contains("patmat-rs"));
        assert!(plan.reload_instructions.contains("~/.claude.json"));
        assert!(
            plan.disable_instructions
                .contains("patmat manage revoke claude-desktop")
        );
    }

    #[test]
    fn evaluate_origin_allows_unique_verified_one_hop_disclaimer_chain() {
        let app = crate::desktop::test_abs_path("/Applications/Claude.app");
        let rec = verify_inspected_bundle(&PROFILE, &valid_claude_bundle(app.clone()))
            .expect("valid Claude.app bundle");
        assert_eq!(rec.version, ORIGIN_RECORD_VERSION);
        assert_eq!(rec.allowed_launch_chain.policy_version, 2);

        let chain = valid_disclaimer_claude_chain(&app);
        let trusted = test_trusted_peer();
        assert_eq!(chain.intermediates[0].signature.bundle_id, None);
        assert_eq!(
            PROFILE.evaluate_origin(&chain),
            OriginDecision::Allow {
                verified_role: CLAUDE_DESKTOP_VERIFIED_CHAIN_ROLE.to_string()
            }
        );
        assert_eq!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &chain, &trusted)
                .expect("provenance allow"),
            CLAUDE_DESKTOP_VERIFIED_CHAIN_ROLE
        );
    }

    #[test]
    fn stale_v1_policy_record_is_rejected_and_requires_repair() {
        let app = crate::desktop::test_abs_path("/Applications/Claude.app");
        let v1_record = OriginRequirementRecord {
            version: ORIGIN_RECORD_VERSION,
            client_id: CLIENT_ID.to_string(),
            app_path: app.to_string_lossy().into_owned(),
            bundle_id: EXPECTED_BUNDLE_ID.to_string(),
            signing_id: EXPECTED_SIGNING_ID.to_string(),
            team_id: EXPECTED_TEAM_ID.to_string(),
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
            designated_requirement: PROFILE.expected_identity().security_requirement().unwrap(),
            allowed_launch_chain: AllowedLaunchChain::direct_only(1),
            cdhash: None,
            test_mode_mock: false,
            management_scope: patmat_proto::ManagementScope::LegacyBasic,
            scope_upgraded_at: None,
        };
        let raw = serde_json::to_string(&v1_record).unwrap();
        let err = verify_stored_origin_record(&PROFILE, &raw).unwrap_err();
        assert_eq!(err.code, patmat_core::error::ErrorCode::AuthDenied);
        assert!(err.message.contains("policy version 1"));
        assert!(err.next_step.unwrap_or_default().contains("manage pair"));
    }

    #[test]
    fn evaluate_origin_rejects_direct_duplicate_shell_bad_argv_claude_code_and_wrong_anchor() {
        let app = crate::desktop::test_abs_path("/Applications/Claude.app");
        let rec = verify_inspected_bundle(&PROFILE, &valid_claude_bundle(app.clone()))
            .expect("valid Claude.app bundle");
        let trusted = test_trusted_peer();

        // 1. Direct launch (0 intermediates) MUST be denied in policy v2.
        let direct = direct_claude_chain(&app);
        assert!(matches!(
            PROFILE.evaluate_origin(&direct),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &direct, &trusted).is_err());

        // 2. Duplicate `disclaimer` helper (2 hops) MUST be denied.
        let mut dup_disclaimer = valid_disclaimer_claude_chain(&app);
        dup_disclaimer.peer.ppid = 2500;
        dup_disclaimer.intermediates.insert(
            0,
            disclaimer_node(
                &app,
                2500,
                2000,
                2_500_000,
                Some(ProcessArgvRole::ClaudeDisclaimerMcp),
            ),
        );
        assert!(matches!(
            PROFILE.evaluate_origin(&dup_disclaimer),
            OriginDecision::Deny { .. }
        ));
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &dup_disclaimer, &trusted).is_err()
        );

        // 3. Extra shell between `disclaimer` and `Claude` (or between peer and `disclaimer`).
        let mut extra_shell = valid_disclaimer_claude_chain(&app);
        extra_shell.intermediates[0].ppid = 1500;
        extra_shell.intermediates.push(signed_node(
            1500,
            1000,
            1_500_000,
            crate::desktop::test_abs_path("/bin/zsh"),
            false,
            None,
            "com.apple.zsh",
            "APPLE",
            false,
            None,
        ));
        assert!(matches!(
            PROFILE.evaluate_origin(&extra_shell),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &extra_shell, &trusted).is_err());

        // 4. `disclaimer` missing verified `ClaudeDisclaimerMcp` argv role (e.g. `--exec`,
        //    `--ports-only`, `--responsible`, extra args, wrong peer).
        let mut missing_argv_role = valid_disclaimer_claude_chain(&app);
        missing_argv_role.intermediates[0].argv_role = None;
        assert!(matches!(
            PROFILE.evaluate_origin(&missing_argv_role),
            OriginDecision::Deny { .. }
        ));
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &missing_argv_role, &trusted).is_err()
        );

        let mut wrong_argv_role = valid_disclaimer_claude_chain(&app);
        wrong_argv_role.intermediates[0].argv_role = Some(ProcessArgvRole::CodexCliAppServer);
        assert!(matches!(
            PROFILE.evaluate_origin(&wrong_argv_role),
            OriginDecision::Deny { .. }
        ));
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &wrong_argv_role, &trusted).is_err()
        );

        // 5. `disclaimer` with wrong Team ID, wrong signing_id, or outside paired bundle.
        let mut wrong_team = valid_disclaimer_claude_chain(&app);
        wrong_team.intermediates[0].signature.team_id = Some("2DC432GLL2".to_string());
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &wrong_team, &trusted).is_err());

        let mut wrong_sid = valid_disclaimer_claude_chain(&app);
        wrong_sid.intermediates[0].signature.signing_id = Some("other_helper".to_string());
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &wrong_sid, &trusted).is_err());

        let mut outside_disclaimer = valid_disclaimer_claude_chain(&app);
        outside_disclaimer.intermediates[0].canonical_executable =
            crate::desktop::test_abs_path("/tmp/disclaimer");
        outside_disclaimer.intermediates[0].in_paired_bundle = false;
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &outside_disclaimer, &trusted).is_err()
        );

        // 6. Claude Code CLI (`com.anthropic.claude-code`, SAME Team ID `Q6L2SF6YDW`).
        let mut cli_chain = direct_claude_chain(&app);
        cli_chain.peer.ppid = 2000;
        cli_chain.intermediates.push(signed_node(
            2000,
            1000,
            2_000_000,
            crate::desktop::test_abs_path("/Users/test/.local/share/claude/versions/2.1.339"),
            false,
            None,
            CLAUDE_CODE_SIGNING_ID,
            EXPECTED_TEAM_ID,
            false,
            None,
        ));
        assert!(matches!(
            PROFILE.evaluate_origin(&cli_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &cli_chain, &trusted).is_err());

        // 7. Claude Code URL Handler.app (`com.anthropic.claude-code`, SAME Team ID `Q6L2SF6YDW`).
        let mut url_handler_chain = valid_disclaimer_claude_chain(&app);
        url_handler_chain.anchor = Some(signed_node(
            1000,
            1,
            1_000_000,
            crate::desktop::test_abs_path(
                "/Users/test/Applications/Claude Code URL Handler.app/Contents/MacOS/claude",
            ),
            false,
            Some("com.anthropic.claude-code-url-handler"),
            CLAUDE_CODE_SIGNING_ID,
            EXPECTED_TEAM_ID,
            false,
            None,
        ));
        assert!(matches!(
            PROFILE.evaluate_origin(&url_handler_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &url_handler_chain, &trusted).is_err()
        );

        // 8. Unapproved `Claude Helper.app` inside bundle MUST be denied.
        let mut helper_chain = direct_claude_chain(&app);
        helper_chain.peer.ppid = 2000;
        helper_chain.intermediates.push(signed_node(
            2000,
            1000,
            2_000_000,
            app.join("Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"),
            true,
            Some("com.anthropic.claudefordesktop.helper"),
            "com.anthropic.claudefordesktop.helper",
            EXPECTED_TEAM_ID,
            false,
            None,
        ));
        assert!(matches!(
            PROFILE.evaluate_origin(&helper_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &helper_chain, &trusted).is_err());

        // 9. Unsigned intermediate helper inside the paired bundle.
        let mut unsigned_helper_chain = valid_disclaimer_claude_chain(&app);
        unsigned_helper_chain.intermediates[0].signature = VerifiedCodeSignature {
            valid: false,
            bundle_id: None,
            signing_id: None,
            team_id: None,
            signing_policy: SigningPolicy::Unsigned,
            cdhash: None,
            matches_paired_requirement: false,
        };
        assert!(matches!(
            PROFILE.evaluate_origin(&unsigned_helper_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &unsigned_helper_chain, &trusted)
                .is_err()
        );

        // 10. Wrong anchor executable inside paired bundle.
        let mut wrong_exe_chain = valid_disclaimer_claude_chain(&app);
        wrong_exe_chain
            .anchor
            .as_mut()
            .unwrap()
            .canonical_executable = app.join("Contents/Helpers/chrome-native-host");
        assert!(matches!(
            PROFILE.evaluate_origin(&wrong_exe_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &wrong_exe_chain, &trusted).is_err()
        );

        // 11. Explicit `anchor.signature.bundle_id` check: missing (`None`) or foreign bundle ID.
        let mut missing_anchor_bid = valid_disclaimer_claude_chain(&app);
        missing_anchor_bid
            .anchor
            .as_mut()
            .unwrap()
            .signature
            .bundle_id = None;
        assert!(matches!(
            PROFILE.evaluate_origin(&missing_anchor_bid),
            OriginDecision::Deny { .. }
        ));
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &missing_anchor_bid, &trusted).is_err()
        );

        let mut wrong_anchor_bid = valid_disclaimer_claude_chain(&app);
        wrong_anchor_bid
            .anchor
            .as_mut()
            .unwrap()
            .signature
            .bundle_id = Some("com.anthropic.other".to_string());
        assert!(matches!(
            PROFILE.evaluate_origin(&wrong_anchor_bid),
            OriginDecision::Deny { .. }
        ));
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &wrong_anchor_bid, &trusted).is_err()
        );

        // 12. Truncated chain (e.g. shell-launched `disclaimer` without Claude.app anchor).
        let mut truncated_chain = valid_disclaimer_claude_chain(&app);
        truncated_chain.anchor = None;
        truncated_chain.truncated = true;
        assert!(matches!(
            PROFILE.evaluate_origin(&truncated_chain),
            OriginDecision::Deny { .. }
        ));
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &truncated_chain, &trusted).is_err()
        );

        // 13. F4: Valid disclaimer v2 ancestor chain with wrong peer or swapped CDHash fails.
        let mut wrong_peer = valid_disclaimer_claude_chain(&app);
        wrong_peer.peer.canonical_executable = crate::desktop::test_abs_path("/bin/zsh");
        assert!(evaluate_origin_with_invariants(&PROFILE, &rec, &wrong_peer, &trusted).is_err());

        let mut swapped_cdhash = valid_disclaimer_claude_chain(&app);
        swapped_cdhash.peer.signature.cdhash =
            Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string());
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &rec, &swapped_cdhash, &trusted).is_err()
        );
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
