//! Codex Desktop (`codex-desktop`, Codex view inside `/Applications/ChatGPT.app`) profile —
//! exclusively owned by Issue #17.
//!
//! Deny-by-default stub prepared by `impl-desktop-base` per ruling #83 Part 1.
//! Worker `#17` replaces `allowed_launch_chain`, `evaluate_origin`, `registration`, and refines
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
    render_toml_mcp_servers_snippet,
};

pub struct CodexDesktopProfile;

pub static PROFILE: CodexDesktopProfile = CodexDesktopProfile;

impl DesktopProfile for CodexDesktopProfile {
    fn client_id(&self) -> &'static str {
        "codex-desktop"
    }

    fn display_name(&self) -> &'static str {
        "Codex Desktop"
    }

    fn expected_identity(&self) -> ExpectedIdentity {
        ExpectedIdentity {
            bundle_id: "com.openai.codex",
            signing_id: "com.openai.codex",
            team_id: "2DC432GLL2",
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
            format: RegistrationFormat::TomlMcpServers,
            isolation: ConfigIsolation::SharedWithCli {
                shared_config_path: "~/.codex/config.toml".to_string(),
                shared_cli_name: "codex".to_string(),
                safe_to_suggest_shared_write: false,
            },
            snippet: render_toml_mcp_servers_snippet(executable, self.client_id()),
            reload_instructions: "Add [mcp_servers.patmat-manage] to Codex Desktop's MCP configuration (keep [mcp_servers.patmat] ordinary and NEVER place credentials in ~/.codex/config.toml), then restart ChatGPT.app and open the Codex view.".to_string(),
            disable_instructions: "Remove [mcp_servers.patmat-manage] from Codex Desktop's MCP configuration, restart ChatGPT.app, and run `patmat manage revoke codex-desktop`.".to_string(),
        }
    }

    fn evaluate_origin(&self, _chain: &VerifiedChain) -> OriginDecision {
        OriginDecision::Deny {
            reason: "codex-desktop origin policy not yet implemented (deny-by-default stub)"
                .to_string(),
        }
    }

    fn conversation_key(&self, meta: &Value) -> ConversationKey {
        // P0-C: Parse ONLY the verified Codex per-call turn metadata key (`x-codex-turn-metadata.thread_id`).
        // Never trust generic `_meta.{conversation_id,session_id,thread_id}` or inherited env vars.
        if let Some(thread_id) = meta
            .as_object()
            .and_then(|m| m.get("x-codex-turn-metadata"))
            .and_then(Value::as_object)
            .and_then(|x| x.get("thread_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return ConversationKey::ClientScoped(thread_id.to_string());
        }
        ConversationKey::ConnectionLocal
    }
}
