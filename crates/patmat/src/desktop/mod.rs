//! Phase 1 desktop management profiles and shared product-identity / launch-chain provenance
//! framework (ruling #83 Part 1).
//!
//! File ownership boundary:
//! - Shared framework (`mod.rs`, `profile.rs`, `provenance.rs`, `registration.rs`): single shared
//!   code owner.
//! - Product profiles (`antigravity.rs`, `codex.rs`, `deepseek.rs`, `claude.rs`): exclusively
//!   owned by Issues `#16`, `#17`, `#18`, and `#19` respectively.

pub mod profile;
pub mod provenance;
pub mod registration;

pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod deepseek;

pub use profile::{
    AllowedHelperRule, AllowedLaunchChain, ConversationKey, DesktopProfile, ExpectedIdentity,
    OriginDecision, SigningPolicy,
};
pub use provenance::{
    FORBIDDEN_ORIGIN_BASENAMES, InspectedBundle, ORIGIN_RECORD_VERSION, OriginRequirementRecord,
    VerifiedChain, VerifiedCodeSignature, VerifiedProcessNode, evaluate_against_allowed_chain,
    evaluate_origin_with_invariants, is_forbidden_origin_basename, path_within_bundle,
    validate_chain_invariants, verify_inspected_bundle, verify_stored_origin_record,
};
pub use registration::{
    ConfigIsolation, MANAGEMENT_SERVER_NAME, RegistrationFormat, RegistrationPlan, management_args,
    merge_json_mcp_server_entry, remove_json_mcp_server_entry, render_json_mcp_servers_snippet,
    render_settings_ui_snippet, render_toml_mcp_servers_snippet, validate_registration_plan,
};

static ALL_PROFILES: [&'static dyn DesktopProfile; 4] = [
    &antigravity::PROFILE,
    &codex::PROFILE,
    &deepseek::PROFILE,
    &claude::PROFILE,
];

/// Return all registered Phase 1 desktop management profiles.
pub fn all_profiles() -> &'static [&'static dyn DesktopProfile] {
    &ALL_PROFILES
}

/// Look up the [`DesktopProfile`] for an allowed Phase 1 desktop management client ID.
pub fn profile_for_client(client_id: &str) -> Option<&'static dyn DesktopProfile> {
    ALL_PROFILES
        .iter()
        .copied()
        .find(|p| p.client_id() == client_id)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    use serde_json::json;

    use super::*;

    #[test]
    fn registry_covers_all_phase1_desktop_clients_with_unique_identities_and_valid_plans() {
        let exe = Path::new("/Users/example/.local/bin/patmat");
        let mut seen_bundles = HashSet::new();
        let mut seen_teams = HashSet::new();

        for (cid, display) in patmat_core::address::DESKTOP_CLIENTS {
            let profile = profile_for_client(cid).expect("desktop profile registered");
            assert_eq!(profile.client_id(), *cid);
            assert_eq!(profile.display_name(), *display);

            let ident = profile.expected_identity();
            assert!(ident.signing_policy.is_production_trusted());
            assert!(ident.security_requirement().is_some());
            assert!(seen_bundles.insert(ident.bundle_id));
            assert!(seen_teams.insert(ident.team_id));

            let plan = profile.registration(exe);
            validate_registration_plan(&plan).unwrap();
        }
        assert!(profile_for_client("unknown-desktop").is_none());
    }

    #[test]
    fn generic_unverified_meta_fields_never_produce_scoped_conversation_keys() {
        let spoofed = json!({
            "conversation_id": "fake-conv",
            "session_id": "fake-sess",
            "thread_id": "fake-thread"
        });
        for profile in all_profiles() {
            assert_eq!(
                profile.conversation_key(&spoofed),
                ConversationKey::ConnectionLocal,
                "{} must ignore generic unverified _meta keys",
                profile.client_id()
            );
        }

        // Only codex-desktop accepts verified `x-codex-turn-metadata.thread_id`.
        let codex_meta = json!({
            "x-codex-turn-metadata": { "thread_id": "codex-thread-abc" }
        });
        assert_eq!(
            profile_for_client("codex-desktop")
                .unwrap()
                .conversation_key(&codex_meta),
            ConversationKey::ClientScoped("codex-thread-abc".to_string())
        );
        for non_codex in ["antigravity-desktop", "deepseek-desktop", "claude-desktop"] {
            assert_eq!(
                profile_for_client(non_codex)
                    .unwrap()
                    .conversation_key(&codex_meta),
                ConversationKey::ConnectionLocal,
                "{non_codex} must not consume codex turn metadata"
            );
        }
    }

    #[test]
    fn stub_profiles_deny_origin_by_default() {
        for profile in all_profiles() {
            let ident = profile.expected_identity();
            let app = PathBuf::from(format!("/Applications/{}.app", profile.display_name()));
            let chain = VerifiedChain {
                paired_app_path: app.clone(),
                paired_bundle_id: ident.bundle_id.to_string(),
                paired_team_id: ident.team_id.to_string(),
                peer: VerifiedProcessNode {
                    pid: 200,
                    ppid: 100,
                    start_time_us: 2_000,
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
                },
                intermediates: Vec::new(),
                anchor: Some(VerifiedProcessNode {
                    pid: 100,
                    ppid: 1,
                    start_time_us: 1_000,
                    canonical_executable: app.join("Contents/MacOS/App"),
                    in_paired_bundle: true,
                    signature: VerifiedCodeSignature {
                        valid: true,
                        signing_id: Some(ident.signing_id.to_string()),
                        team_id: Some(ident.team_id.to_string()),
                        signing_policy: ident.signing_policy,
                        cdhash: None,
                        matches_paired_requirement: true,
                    },
                }),
                truncated: false,
            };
            assert!(
                matches!(profile.evaluate_origin(&chain), OriginDecision::Deny { .. }),
                "stub profile {} must deny by default",
                profile.client_id()
            );
        }
    }
}
