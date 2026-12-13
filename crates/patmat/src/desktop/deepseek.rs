//! DeepSeek Harness Desktop (`deepseek-desktop`) profile — exclusively owned by Issue #18.
//!
//! Deny-by-default stub prepared by `impl-desktop-base` per ruling #83 Part 1.
//! Worker `#18` replaces `allowed_launch_chain`, `evaluate_origin`, `registration`, and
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
    render_settings_ui_snippet,
};

pub struct DeepSeekDesktopProfile;

pub static PROFILE: DeepSeekDesktopProfile = DeepSeekDesktopProfile;

impl DesktopProfile for DeepSeekDesktopProfile {
    fn client_id(&self) -> &'static str {
        "deepseek-desktop"
    }

    fn display_name(&self) -> &'static str {
        "DeepSeek Harness Desktop"
    }

    fn expected_identity(&self) -> ExpectedIdentity {
        ExpectedIdentity {
            bundle_id: "com.deepseek.dsh",
            signing_id: "com.deepseek.dsh",
            team_id: "NAN929V4UM",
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
            format: RegistrationFormat::SettingsUi,
            isolation: ConfigIsolation::InAppSettingsOnly {
                manager_hint: "DeepSeek Harness Desktop Settings (dsh-mcp-manager)".to_string(),
            },
            snippet: render_settings_ui_snippet(executable, self.client_id()),
            reload_instructions: "Register patmat-manage through DeepSeek Harness Desktop Settings (dsh-mcp-manager; do NOT edit CLI profiles or invent cordis.patch.yml paths), then restart DeepSeek Harness Desktop.".to_string(),
            disable_instructions: "Disable or remove patmat-manage in DeepSeek Harness Desktop Settings, restart DeepSeek Harness Desktop, and run `patmat manage revoke deepseek-desktop`.".to_string(),
        }
    }

    fn evaluate_origin(&self, _chain: &VerifiedChain) -> OriginDecision {
        OriginDecision::Deny {
            reason: "deepseek-desktop origin policy not yet implemented (deny-by-default stub)"
                .to_string(),
        }
    }

    fn conversation_key(&self, _meta: &Value) -> ConversationKey {
        ConversationKey::ConnectionLocal
    }
}
