//! Claude Desktop (`claude-desktop`) profile — exclusively owned by Issue #19.
//!
//! Deny-by-default stub prepared by `impl-desktop-base` per ruling #83 Part 1.
//! Worker `#19` replaces `allowed_launch_chain`, `evaluate_origin`, `registration`, and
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

pub struct ClaudeDesktopProfile;

pub static PROFILE: ClaudeDesktopProfile = ClaudeDesktopProfile;

impl DesktopProfile for ClaudeDesktopProfile {
    fn client_id(&self) -> &'static str {
        "claude-desktop"
    }

    fn display_name(&self) -> &'static str {
        "Claude Desktop"
    }

    fn expected_identity(&self) -> ExpectedIdentity {
        ExpectedIdentity {
            bundle_id: "com.anthropic.claudefordesktop",
            signing_id: "com.anthropic.claudefordesktop",
            team_id: "Q6L2SF6YDW",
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
            isolation: ConfigIsolation::DesktopDedicated {
                default_config_path:
                    "~/Library/Application Support/Claude/claude_desktop_config.json".to_string(),
            },
            snippet: render_json_mcp_servers_snippet(executable, self.client_id()),
            reload_instructions: "Add the patmat-manage entry to ~/Library/Application Support/Claude/claude_desktop_config.json (preserving unrelated entries and leaving ~/.claude.json untouched), then restart Claude Desktop.".to_string(),
            disable_instructions: "Remove patmat-manage from ~/Library/Application Support/Claude/claude_desktop_config.json, restart Claude Desktop, and run `patmat manage revoke claude-desktop`.".to_string(),
        }
    }

    fn evaluate_origin(&self, _chain: &VerifiedChain) -> OriginDecision {
        OriginDecision::Deny {
            reason: "claude-desktop origin policy not yet implemented (deny-by-default stub)"
                .to_string(),
        }
    }

    fn conversation_key(&self, _meta: &Value) -> ConversationKey {
        ConversationKey::ConnectionLocal
    }
}
