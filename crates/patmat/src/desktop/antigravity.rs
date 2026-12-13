//! Antigravity Desktop (`antigravity-desktop`) profile — exclusively owned by Issue #16.
//!
//! Deny-by-default stub prepared by `impl-desktop-base` per ruling #83 Part 1.
//! Worker `#16` replaces `allowed_launch_chain`, `evaluate_origin`, `registration`, and
//! `conversation_key` here without modifying any shared files.

use std::path::Path;

use serde_json::Value;

use crate::desktop::profile::{
    AllowedLaunchChain, ConversationKey, DesktopProfile, ExpectedIdentity, OriginDecision,
    SigningPolicy,
};
use crate::desktop::provenance::VerifiedChain;
use crate::desktop::registration::{
    ConfigIsolation, MANAGEMENT_SERVER_NAME, RegistrationFormat, RegistrationPlan, management_args,
    render_json_mcp_servers_snippet,
};

pub struct AntigravityDesktopProfile;

pub static PROFILE: AntigravityDesktopProfile = AntigravityDesktopProfile;

impl DesktopProfile for AntigravityDesktopProfile {
    fn client_id(&self) -> &'static str {
        "antigravity-desktop"
    }

    fn display_name(&self) -> &'static str {
        "Antigravity Desktop"
    }

    fn expected_identity(&self) -> ExpectedIdentity {
        ExpectedIdentity {
            bundle_id: "com.google.antigravity",
            signing_id: "com.google.antigravity",
            team_id: "EQHXZ8M8AV",
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
        }
    }

    fn allowed_launch_chain(&self) -> AllowedLaunchChain {
        AllowedLaunchChain::deny_all_stub()
    }

    fn registration(&self, executable: &Path) -> RegistrationPlan {
        RegistrationPlan {
            client_id: self.client_id().to_string(),
            server_name: MANAGEMENT_SERVER_NAME.to_string(),
            command: executable.to_string_lossy().into_owned(),
            args: management_args(self.client_id()),
            format: RegistrationFormat::JsonMcpServers,
            isolation: ConfigIsolation::SharedWithCli {
                shared_config_path: "~/.gemini/config/mcp_config.json".to_string(),
                shared_cli_name: "agy".to_string(),
                safe_to_suggest_shared_write: false,
            },
            snippet: render_json_mcp_servers_snippet(executable, self.client_id()),
            reload_instructions: "Register patmat-manage in Antigravity Desktop's desktop-only MCP configuration (do NOT store credentials in shared ~/.gemini/config/mcp_config.json or write to shared config before proving agy CLI isolation), then restart Antigravity Desktop.".to_string(),
            disable_instructions: "Remove patmat-manage from Antigravity Desktop's MCP configuration, restart Antigravity Desktop, and run `patmat manage revoke antigravity-desktop`.".to_string(),
        }
    }

    fn evaluate_origin(&self, _chain: &VerifiedChain) -> OriginDecision {
        OriginDecision::Deny {
            reason: "antigravity-desktop origin policy not yet implemented (deny-by-default stub)"
                .to_string(),
        }
    }

    fn conversation_key(&self, _meta: &Value) -> ConversationKey {
        ConversationKey::ConnectionLocal
    }
}
