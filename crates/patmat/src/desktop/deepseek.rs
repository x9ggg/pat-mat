//! DeepSeek Harness Desktop (`deepseek-desktop`) profile — exclusively owned by Issue #18.
//!
//! Verified read-only against `/Applications/DeepSeek Harness.app` (`0.3.0-rc.1`):
//! - `CFBundleIdentifier` / Signing ID: `com.deepseek.dsh`
//! - Apple Developer Team ID: `NAN929V4UM` (Apple Generic Developer ID)
//! - Main executable: `Contents/MacOS/DeepSeek Harness` (also hosts the Electron-owned
//!   `dsh-desktop-host` child process for the `desktop` profile)
//! - Signed Electron utility helper:
//!   `Contents/Frameworks/DeepSeek Harness Helper.app/Contents/MacOS/DeepSeek Harness Helper`
//!   (`com.deepseek.dsh.helper`, Team `NAN929V4UM`)
//!
//! Security boundaries (ruling #83 Parts 1 & 2):
//! - Standalone from `dsh` CLI (`0.2.2-rc.5`): NEVER edits `~/.dsh/profiles/desktop/cordis.patch.yml`
//!   and NEVER invents undocumented config file paths. Registration uses the in-app Connectors UI
//!   (`插件 -> 实验性插件 -> 启用连接器 (@deepseek-ai/dsh-client-ui-connectors) -> 插件 -> 连接器 -> 添加 MCP 服务器`)
//!   with zero credentials in config.
//! - Explicitly rejects `dsh` CLI, raw `node` (external or bundled `runtime/bin/node`), bundled
//!   `runtime/cli/link-entry` (despite sharing Team ID `NAN929V4UM`), and non-utility Electron
//!   helpers (Renderer, GPU, Plugin).
//! - Conversation attribution uses `ConversationKey::ConnectionLocal` (P0-C): generic `_meta`
//!   fields are never trusted.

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
    render_settings_ui_snippet,
};

/// Canonical client ID for DeepSeek Harness Desktop.
pub const CLIENT_ID: &str = "deepseek-desktop";
/// Human-readable product name for DeepSeek Harness Desktop.
pub const DISPLAY_NAME: &str = "DeepSeek Harness Desktop";
/// Verified `CFBundleIdentifier` of `/Applications/DeepSeek Harness.app`.
pub const EXPECTED_BUNDLE_ID: &str = "com.deepseek.dsh";
/// Verified code-signing identifier (`kSecCodeInfoIdentifier`) of `/Applications/DeepSeek Harness.app`.
pub const EXPECTED_SIGNING_ID: &str = "com.deepseek.dsh";
/// Verified Apple Developer Team ID of Hangzhou DeepSeek Artificial Intelligence Co., Ltd.
pub const EXPECTED_TEAM_ID: &str = "NAN929V4UM";
/// Exact canonical relative path to the paired main Electron executable (`CFBundleExecutable`).
pub const MAIN_EXECUTABLE_REL_PATH: &str = "Contents/MacOS/DeepSeek Harness";
/// Role recorded when `patmat-rs` is launched through the signed Electron utility helper.
pub const ELECTRON_HELPER_ROLE: &str = "electron_helper";
/// Verified code-signing identifier of `DeepSeek Harness Helper.app`.
pub const ELECTRON_HELPER_SIGNING_ID: &str = "com.deepseek.dsh.helper";
/// Exact canonical relative path to `DeepSeek Harness Helper.app`'s executable.
pub const ELECTRON_HELPER_REL_PATH: &str =
    "Contents/Frameworks/DeepSeek Harness Helper.app/Contents/MacOS/DeepSeek Harness Helper";
/// Policy version for the implemented `deepseek-desktop` launch-chain allowlist.
pub const LAUNCH_POLICY_VERSION: u32 = 1;

/// Additional basenames explicitly denied as intermediate launchers for DeepSeek Desktop on top of
/// the universal `FORBIDDEN_ORIGIN_BASENAMES` (`dsh`, shells, terminal hosts, other CLIs).
const DEEPSEEK_FORBIDDEN_INTERMEDIATE_BASENAMES: &[&str] = &["node", "nodejs", "link-entry"];

pub struct DeepSeekDesktopProfile;

pub static PROFILE: DeepSeekDesktopProfile = DeepSeekDesktopProfile;

fn is_deepseek_forbidden_intermediate(executable: &Path) -> Option<String> {
    if let Some(base) = is_forbidden_origin_basename(executable) {
        return Some(base);
    }
    let file_name = executable.file_name()?.to_str()?;
    let stripped = file_name.strip_prefix('-').unwrap_or(file_name);
    let lower = stripped.to_ascii_lowercase();
    if DEEPSEEK_FORBIDDEN_INTERMEDIATE_BASENAMES.contains(&lower.as_str()) {
        Some(lower)
    } else {
        None
    }
}

impl DesktopProfile for DeepSeekDesktopProfile {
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
            policy_version: LAUNCH_POLICY_VERSION,
            allow_direct_launch: true,
            allowed_helpers: vec![AllowedHelperRule {
                role: ELECTRON_HELPER_ROLE.to_string(),
                signing_id: ELECTRON_HELPER_SIGNING_ID.to_string(),
                team_id: EXPECTED_TEAM_ID.to_string(),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                relative_executable_path: ELECTRON_HELPER_REL_PATH.to_string(),
            }],
            allowed_chains: Vec::new(),
        }
    }

    fn registration(&self, executable: &Path) -> RegistrationPlan {
        RegistrationPlan {
            client_id: self.client_id().to_string(),
            server_name: MANAGEMENT_SERVER_NAME.to_string(),
            command: executable.to_string_lossy().into_owned(),
            args: management_args(self.client_id()),
            format: RegistrationFormat::SettingsUi,
            isolation: ConfigIsolation::InAppSettingsOnly {
                manager_hint: "DeepSeek Harness Desktop Connectors UI (Plugins -> Experimental Plugins -> enable Connectors (@deepseek-ai/dsh-client-ui-connectors) -> Plugins -> Connectors -> Add MCP Server)".to_string(),
            },
            snippet: render_settings_ui_snippet(executable, self.client_id()),
            reload_instructions: "Open DeepSeek Harness Desktop: Plugins -> Experimental Plugins -> enable Connectors (@deepseek-ai/dsh-client-ui-connectors) -> Plugins -> Connectors -> Add MCP Server; choose local command transport, name `patmat-manage`, Command = verified absolute `patmat-rs` path, Args = `[\"mcp\",\"--manage\",\"--client\",\"deepseek-desktop\"]`, leave env/credentials empty, and confirm the local-command launch prompt to connect (do NOT manually edit `~/.dsh/profiles/desktop/cordis.patch.yml`, CLI profiles, or invent config file paths; see docs/desktop/deepseek.md for localized UI menu labels).".to_string(),
            disable_instructions: "Toggle `patmat-manage` OFF in DeepSeek Harness Desktop (Plugins -> Connectors) to drop the active stdio connection live (`1 -> 0` without restarting), or delete `patmat-manage` via Edit -> Delete (do NOT edit `~/.dsh/profiles/desktop/cordis.patch.yml`), and run `patmat manage revoke deepseek-desktop`.".to_string(),
        }
    }

    fn evaluate_origin(&self, chain: &VerifiedChain) -> OriginDecision {
        if chain.truncated {
            return OriginDecision::Deny {
                reason: "deepseek-desktop launch chain is truncated or unreadable".to_string(),
            };
        }

        if chain.paired_bundle_id != EXPECTED_BUNDLE_ID || chain.paired_team_id != EXPECTED_TEAM_ID
        {
            return OriginDecision::Deny {
                reason: format!(
                    "deepseek-desktop paired identity mismatch (expected {EXPECTED_BUNDLE_ID} / {EXPECTED_TEAM_ID})"
                ),
            };
        }

        let Some(anchor) = &chain.anchor else {
            return OriginDecision::Deny {
                reason: "deepseek-desktop launch chain has no verified main-app anchor".to_string(),
            };
        };

        let expected_anchor_exe = chain.paired_app_path.join(MAIN_EXECUTABLE_REL_PATH);
        if !anchor.in_paired_bundle
            || !path_within_bundle(&anchor.canonical_executable, &chain.paired_app_path)
            || anchor.canonical_executable != expected_anchor_exe
        {
            return OriginDecision::Deny {
                reason: format!(
                    "deepseek-desktop anchor executable does not match expected {MAIN_EXECUTABLE_REL_PATH}"
                ),
            };
        }

        if !anchor.signature.valid
            || !anchor.signature.matches_paired_requirement
            || anchor.signature.signing_policy != SigningPolicy::AppleGenericDeveloperId
            || anchor.signature.signing_id.as_deref() != Some(EXPECTED_SIGNING_ID)
            || anchor.signature.team_id.as_deref() != Some(EXPECTED_TEAM_ID)
        {
            return OriginDecision::Deny {
                reason: "deepseek-desktop anchor does not satisfy verified Apple Developer ID signing identity".to_string(),
            };
        }

        if chain.intermediates.len() > 1 {
            return OriginDecision::Deny {
                reason: format!(
                    "deepseek-desktop launch chain exceeded maximum allowed helper depth ({} > 1)",
                    chain.intermediates.len()
                ),
            };
        }

        for mid in &chain.intermediates {
            if let Some(base) = is_deepseek_forbidden_intermediate(&mid.canonical_executable) {
                return OriginDecision::Deny {
                    reason: format!(
                        "deepseek-desktop origin rejected: forbidden intermediate launcher ({base})"
                    ),
                };
            }
        }

        evaluate_against_allowed_chain(chain, &self.allowed_launch_chain())
    }

    fn provenance_ambiguity(&self, _chain: &VerifiedChain, verified_role: &str) -> Option<String> {
        // ADR 0005 / Q5 / Q29: DeepSeek Harness Desktop shares its Electron main process /
        // generic utility helper across desktop execution contexts without an MCP-only argv
        // contract, so newly added sensitive Phase 3 management operations require independent
        // local user confirmation (cancel = zero side effects).
        Some(format!(
            "deepseek-desktop verified launch chain ({verified_role}) cannot cryptographically isolate all in-app execution contexts; independent local user confirmation is required for sensitive Phase 3 management operations"
        ))
    }

    fn conversation_key(&self, _meta: &Value) -> ConversationKey {
        // P0-C: DeepSeek Harness Desktop has no verified product-specific conversation metadata
        // contract. Generic `_meta.{conversation_id,session_id,thread_id}` and other products'
        // metadata keys MUST be ignored in favor of the daemon's connection-local ID.
        ConversationKey::ConnectionLocal
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::json;

    use super::*;
    use crate::desktop::provenance::{VerifiedCodeSignature, VerifiedProcessNode};
    use crate::desktop::registration::validate_registration_plan;

    fn app_path() -> PathBuf {
        crate::desktop::test_abs_path("/Applications/DeepSeek Harness.app")
    }

    fn dev_id_sig(signing_id: &str, team_id: &str, matches_req: bool) -> VerifiedCodeSignature {
        VerifiedCodeSignature {
            valid: true,
            bundle_id: None,
            signing_id: Some(signing_id.to_string()),
            team_id: Some(team_id.to_string()),
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
            cdhash: Some("aabbccddeeff00112233445566778899aabbccdd".to_string()),
            matches_paired_requirement: matches_req,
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
                cdhash: None,
                matches_paired_requirement: false,
            },
            argv_role: None,
        }
    }

    fn anchor_node(app: &Path) -> VerifiedProcessNode {
        VerifiedProcessNode {
            pid: 1000,
            ppid: 1,
            start_time_us: 1_000_000,
            canonical_executable: app.join(MAIN_EXECUTABLE_REL_PATH),
            in_paired_bundle: true,
            signature: dev_id_sig(EXPECTED_SIGNING_ID, EXPECTED_TEAM_ID, true),
            argv_role: None,
        }
    }

    fn direct_chain() -> VerifiedChain {
        let app = app_path();
        VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: EXPECTED_BUNDLE_ID.to_string(),
            paired_team_id: EXPECTED_TEAM_ID.to_string(),
            peer: peer_node(1000),
            intermediates: Vec::new(),
            anchor: Some(anchor_node(&app)),
            truncated: false,
        }
    }

    fn chain_with_intermediate(mid: VerifiedProcessNode) -> VerifiedChain {
        let app = app_path();
        let mid_pid = mid.pid;
        VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: EXPECTED_BUNDLE_ID.to_string(),
            paired_team_id: EXPECTED_TEAM_ID.to_string(),
            peer: peer_node(mid_pid),
            intermediates: vec![mid],
            anchor: Some(anchor_node(&app)),
            truncated: false,
        }
    }

    #[test]
    fn identity_registration_and_conversation_key_contracts() {
        assert_eq!(PROFILE.client_id(), "deepseek-desktop");
        assert_eq!(PROFILE.display_name(), "DeepSeek Harness Desktop");

        let ident = PROFILE.expected_identity();
        assert_eq!(ident.bundle_id, "com.deepseek.dsh");
        assert_eq!(ident.signing_id, "com.deepseek.dsh");
        assert_eq!(ident.team_id, "NAN929V4UM");
        assert_eq!(ident.signing_policy, SigningPolicy::AppleGenericDeveloperId);
        let req = ident.security_requirement().expect("security requirement");
        assert!(req.contains("identifier \"com.deepseek.dsh\""));
        assert!(req.contains("subject.OU] = \"NAN929V4UM\""));

        let exe = crate::desktop::test_abs_path("/Users/example/pat-mat/target/release/patmat-rs");
        let plan = PROFILE.registration(&exe);
        validate_registration_plan(&plan).expect("valid registration plan");
        assert_eq!(plan.format, RegistrationFormat::SettingsUi);
        assert!(matches!(
            plan.isolation,
            ConfigIsolation::InAppSettingsOnly { ref manager_hint }
            if manager_hint.contains("@deepseek-ai/dsh-client-ui-connectors")
                && manager_hint.contains("Plugins -> Experimental Plugins")
                && manager_hint.contains("Add MCP Server")
                && manager_hint.is_ascii()
        ));
        assert!(plan.snippet.contains("Server name: patmat-manage"));
        assert!(
            plan.snippet
                .contains(&format!("Command: {}", exe.to_string_lossy()))
        );
        assert!(
            plan.snippet
                .contains("Args: mcp --manage --client deepseek-desktop")
        );
        assert!(plan.reload_instructions.is_ascii());
        assert!(
            plan.reload_instructions
                .contains("@deepseek-ai/dsh-client-ui-connectors")
        );
        assert!(plan.reload_instructions.contains("local command transport"));
        assert!(plan.reload_instructions.contains("do NOT manually edit"));
        assert!(
            plan.reload_instructions
                .contains("docs/desktop/deepseek.md")
        );
        assert!(plan.disable_instructions.is_ascii());
        assert!(plan.disable_instructions.contains("Edit -> Delete"));
        assert!(
            plan.disable_instructions
                .contains("patmat manage revoke deepseek-desktop")
        );

        assert_eq!(
            PROFILE.conversation_key(&json!({
                "conversation_id": "fake",
                "session_id": "fake",
                "thread_id": "fake",
                "x-codex-turn-metadata": { "thread_id": "codex-only" }
            })),
            ConversationKey::ConnectionLocal
        );
    }

    #[test]
    fn allows_direct_main_app_and_signed_electron_helper() {
        assert_eq!(
            PROFILE.evaluate_origin(&direct_chain()),
            OriginDecision::Allow {
                verified_role: "main_app_direct".to_string()
            }
        );

        let app = app_path();
        let helper = VerifiedProcessNode {
            pid: 2000,
            ppid: 1000,
            start_time_us: 2_000_000,
            canonical_executable: app.join(ELECTRON_HELPER_REL_PATH),
            in_paired_bundle: true,
            signature: dev_id_sig(ELECTRON_HELPER_SIGNING_ID, EXPECTED_TEAM_ID, false),
            argv_role: None,
        };
        assert_eq!(
            PROFILE.evaluate_origin(&chain_with_intermediate(helper)),
            OriginDecision::Allow {
                verified_role: ELECTRON_HELPER_ROLE.to_string()
            }
        );
    }

    #[test]
    fn rejects_cli_node_link_entry_wrong_helpers_and_wrong_identity() {
        let app = app_path();

        // 1. External `dsh` CLI and bundled `runtime/cli/bin/dsh`.
        let ext_dsh = VerifiedProcessNode {
            pid: 2001,
            ppid: 1000,
            start_time_us: 2_000_000,
            canonical_executable: crate::desktop::test_abs_path("/opt/homebrew/bin/dsh"),
            in_paired_bundle: false,
            signature: dev_id_sig("dsh", EXPECTED_TEAM_ID, false),
            argv_role: None,
        };
        assert!(matches!(
            PROFILE.evaluate_origin(&chain_with_intermediate(ext_dsh)),
            OriginDecision::Deny { .. }
        ));

        let bundled_dsh = VerifiedProcessNode {
            pid: 2002,
            ppid: 1000,
            start_time_us: 2_000_000,
            canonical_executable: app.join("Contents/Resources/runtime/cli/bin/dsh"),
            in_paired_bundle: true,
            signature: dev_id_sig("dsh", EXPECTED_TEAM_ID, false),
            argv_role: None,
        };
        assert!(matches!(
            PROFILE.evaluate_origin(&chain_with_intermediate(bundled_dsh)),
            OriginDecision::Deny { .. }
        ));

        // 2. External raw `node` and bundled `runtime/bin/node` (even if signed with Team ID!).
        for node_path in [
            crate::desktop::test_abs_path("/opt/homebrew/bin/node"),
            app.join("Contents/Resources/runtime/bin/node"),
        ] {
            let in_bundle = path_within_bundle(&node_path, &app);
            let node = VerifiedProcessNode {
                pid: 2003,
                ppid: 1000,
                start_time_us: 2_000_000,
                canonical_executable: node_path,
                in_paired_bundle: in_bundle,
                signature: dev_id_sig("node", EXPECTED_TEAM_ID, false),
                argv_role: None,
            };
            assert!(matches!(
                PROFILE.evaluate_origin(&chain_with_intermediate(node)),
                OriginDecision::Deny { .. }
            ));
        }

        // 3. Bundled CLI shim `link-entry` (same Team ID NAN929V4UM inside bundle -> MUST deny!).
        let link_entry = VerifiedProcessNode {
            pid: 2004,
            ppid: 1000,
            start_time_us: 2_000_000,
            canonical_executable: app.join("Contents/Resources/runtime/cli/link-entry"),
            in_paired_bundle: true,
            signature: dev_id_sig("link-entry", EXPECTED_TEAM_ID, false),
            argv_role: None,
        };
        assert!(matches!(
            PROFILE.evaluate_origin(&chain_with_intermediate(link_entry)),
            OriginDecision::Deny { .. }
        ));

        // 4. Non-utility Electron helpers (Renderer, GPU, Plugin) -> MUST deny!
        for (rel, sid) in [
            (
                "Contents/Frameworks/DeepSeek Harness Helper (Renderer).app/Contents/MacOS/DeepSeek Harness Helper (Renderer)",
                "com.deepseek.dsh.helper.Renderer",
            ),
            (
                "Contents/Frameworks/DeepSeek Harness Helper (GPU).app/Contents/MacOS/DeepSeek Harness Helper (GPU)",
                "com.deepseek.dsh.helper.GPU",
            ),
            (
                "Contents/Frameworks/DeepSeek Harness Helper (Plugin).app/Contents/MacOS/DeepSeek Harness Helper (Plugin)",
                "com.deepseek.dsh.helper.Plugin",
            ),
        ] {
            let bad_helper = VerifiedProcessNode {
                pid: 2005,
                ppid: 1000,
                start_time_us: 2_000_000,
                canonical_executable: app.join(rel),
                in_paired_bundle: true,
                signature: dev_id_sig(sid, EXPECTED_TEAM_ID, false),
                argv_role: None,
            };
            assert!(
                matches!(
                    PROFILE.evaluate_origin(&chain_with_intermediate(bad_helper)),
                    OriginDecision::Deny { .. }
                ),
                "non-utility helper {sid} must be denied"
            );
        }

        // 5. Wrong bundle ID (`com.deepseek.desktop`), wrong anchor exe, depth > 1, truncated.
        let mut wrong_bundle = direct_chain();
        wrong_bundle.paired_bundle_id = "com.deepseek.desktop".to_string();
        assert!(matches!(
            PROFILE.evaluate_origin(&wrong_bundle),
            OriginDecision::Deny { .. }
        ));

        let mut wrong_anchor_exe = direct_chain();
        wrong_anchor_exe
            .anchor
            .as_mut()
            .unwrap()
            .canonical_executable = app.join("Contents/MacOS/App");
        assert!(matches!(
            PROFILE.evaluate_origin(&wrong_anchor_exe),
            OriginDecision::Deny { .. }
        ));

        let mut truncated = direct_chain();
        truncated.truncated = true;
        assert!(matches!(
            PROFILE.evaluate_origin(&truncated),
            OriginDecision::Deny { .. }
        ));

        let mut too_deep = direct_chain();
        let h1 = VerifiedProcessNode {
            pid: 2010,
            ppid: 2009,
            start_time_us: 2_500_000,
            canonical_executable: app.join(ELECTRON_HELPER_REL_PATH),
            in_paired_bundle: true,
            signature: dev_id_sig(ELECTRON_HELPER_SIGNING_ID, EXPECTED_TEAM_ID, false),
            argv_role: None,
        };
        let h2 = VerifiedProcessNode {
            pid: 2009,
            ppid: 1000,
            start_time_us: 2_000_000,
            canonical_executable: app.join(ELECTRON_HELPER_REL_PATH),
            in_paired_bundle: true,
            signature: dev_id_sig(ELECTRON_HELPER_SIGNING_ID, EXPECTED_TEAM_ID, false),
            argv_role: None,
        };
        too_deep.peer.ppid = 2010;
        too_deep.intermediates = vec![h1, h2];
        assert!(matches!(
            PROFILE.evaluate_origin(&too_deep),
            OriginDecision::Deny { .. }
        ));
    }
}
