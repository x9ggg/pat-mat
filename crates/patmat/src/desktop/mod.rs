//! Phase 1 desktop management profiles and shared product-identity / launch-chain provenance
//! framework (ruling #83 Part 1).
//!
//! File ownership boundary:
//! - Shared framework (`mod.rs`, `profile.rs`, `provenance.rs`, `registration.rs`): single shared
//!   code owner.
//! - Product profiles (`antigravity.rs`, `codex.rs`, `deepseek.rs`, `claude.rs`): exclusively
//!   owned by Issues `#16`, `#17`, `#18`, and `#19` respectively.

pub mod plan;
pub mod profile;
pub mod provenance;
pub mod registration;

pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod deepseek;

pub use plan::{
    DesktopAppDiscovery, DesktopClientPlanReport, DesktopConfigInspection, DesktopIsolationKind,
    DesktopPairingSnapshot, DesktopPairingState, DesktopPairingStatus, DesktopPlanContext,
    DesktopPlanReport, DesktopPlanSummary, DesktopVerificationStatus, IsolationProofResult,
    build_desktop_plan, format_desktop_plan_text,
};
pub use profile::{
    AllowedChainHopRule, AllowedHelperRule, AllowedIntermediateChain, AllowedLaunchChain,
    ConversationKey, DesktopProfile, ExpectedIdentity, OriginDecision, ProcessArgvRole,
    RelativePathMatch, SigningPolicy,
};
pub use provenance::{
    FORBIDDEN_ORIGIN_BASENAMES, InspectedBundle, ORIGIN_RECORD_VERSION, OriginRequirementRecord,
    PeerArgvContext, TrustedPatmatIdentity, VerifiedChain, VerifiedCodeSignature,
    VerifiedOriginOutcome, VerifiedProcessNode, classify_process_argv,
    classify_process_argv_with_context, classify_process_argv_with_peer,
    evaluate_against_allowed_chain, evaluate_origin_detailed, evaluate_origin_with_invariants,
    inspect_static_executable_cdhash, is_claude_disclaimer_mcp_argv_with_resolver,
    is_codex_aperitif_node_service_argv, is_codex_cli_app_server_argv,
    is_forbidden_origin_basename, is_single_numeric_version_component, is_valid_cdhash_hex,
    parse_codex_cli_subcommand, path_within_bundle, relative_path_matches,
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
pub(crate) fn test_abs_path(unix_path: &str) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        if unix_path.starts_with('/') {
            return std::path::PathBuf::from(format!("C:{unix_path}"));
        }
    }
    std::path::PathBuf::from(unix_path)
}

#[cfg(test)]
pub(crate) fn test_abs_str(unix_path: &str) -> String {
    test_abs_path(unix_path).to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::Path;

    use serde_json::json;

    use super::*;

    #[test]
    fn registry_covers_all_phase1_desktop_clients_with_unique_identities_and_valid_plans() {
        let exe = test_abs_path("/Users/example/pat-mat/target/release/patmat-rs");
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

            let plan = profile.registration(&exe);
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

    fn make_chain(
        app: &Path,
        ident: &ExpectedIdentity,
        intermediates: Vec<VerifiedProcessNode>,
    ) -> VerifiedChain {
        let peer_ppid = intermediates.first().map_or(100, |n| n.pid);
        VerifiedChain {
            paired_app_path: app.to_path_buf(),
            paired_bundle_id: ident.bundle_id.to_string(),
            paired_team_id: ident.team_id.to_string(),
            peer: VerifiedProcessNode {
                pid: 300,
                ppid: peer_ppid,
                start_time_us: 3_000,
                canonical_executable: test_abs_path("/Users/test/.local/bin/patmat-rs"),
                in_paired_bundle: false,
                signature: VerifiedCodeSignature {
                    valid: true,
                    bundle_id: None,
                    signing_id: Some("patmat-rs".to_string()),
                    team_id: None,
                    signing_policy: SigningPolicy::Adhoc,
                    cdhash: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
                    matches_paired_requirement: false,
                },
                argv_role: None,
            },
            intermediates,
            anchor: Some(VerifiedProcessNode {
                pid: 100,
                ppid: 1,
                start_time_us: 1_000,
                canonical_executable: app.join("Contents/MacOS/App"),
                in_paired_bundle: true,
                signature: VerifiedCodeSignature {
                    valid: true,
                    bundle_id: Some(ident.bundle_id.to_string()),
                    signing_id: Some(ident.signing_id.to_string()),
                    team_id: Some(ident.team_id.to_string()),
                    signing_policy: ident.signing_policy,
                    cdhash: None,
                    matches_paired_requirement: true,
                },
                argv_role: None,
            }),
            truncated: false,
        }
    }

    #[test]
    fn deny_all_stub_and_profile_invariants_reject_invalid_intermediates() {
        let deny_stub = AllowedLaunchChain::deny_all_stub();
        let trusted_peer = TrustedPatmatIdentity {
            canonical_executable: test_abs_path("/Users/test/.local/bin/patmat-rs"),
            code_cdhash: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
        };

        for profile in all_profiles() {
            let ident = profile.expected_identity();
            let app = test_abs_path(&format!("/Applications/{}.app", profile.display_name()));

            // (a) `AllowedLaunchChain::deny_all_stub()` itself always denies direct launch.
            let direct_chain = make_chain(&app, &ident, Vec::new());
            assert!(
                matches!(
                    evaluate_against_allowed_chain(&direct_chain, &deny_stub),
                    OriginDecision::Deny { .. }
                ),
                "AllowedLaunchChain::deny_all_stub() must deny direct launch for {}",
                profile.client_id()
            );

            let inspected = InspectedBundle {
                canonical_app_path: app.clone(),
                bundle_id: Some(ident.bundle_id.to_string()),
                signing_id: Some(ident.signing_id.to_string()),
                team_id: Some(ident.team_id.to_string()),
                signing_policy: ident.signing_policy,
                designated_requirement: ident
                    .security_requirement()
                    .expect("production security requirement"),
                signature_valid: true,
                cdhash: None,
                test_mode_mock: false,
            };
            let record = verify_inspected_bundle(*profile, &inspected)
                .expect("valid inspected bundle must pair");

            // (b1) Every profile must deny an unsigned intermediate helper inside the app bundle.
            let unsigned_chain = make_chain(
                &app,
                &ident,
                vec![VerifiedProcessNode {
                    pid: 200,
                    ppid: 100,
                    start_time_us: 2_000,
                    canonical_executable: app
                        .join("Contents/Frameworks/Helper.app/Contents/MacOS/Helper"),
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
                }],
            );
            assert!(
                matches!(
                    profile.evaluate_origin(&unsigned_chain),
                    OriginDecision::Deny { .. }
                ),
                "profile {} must deny unsigned intermediate",
                profile.client_id()
            );
            let unsigned_err =
                evaluate_origin_with_invariants(*profile, &record, &unsigned_chain, &trusted_peer)
                    .expect_err("unsigned intermediate must fail full provenance evaluation");
            assert_eq!(unsigned_err.code, patmat_core::error::ErrorCode::AuthDenied);

            // (b2) Every profile must deny forbidden CLI intermediates (even if signed inside `.app`).
            for cli in ["claude", "codex", "agy", "dsh"] {
                let cli_chain = make_chain(
                    &app,
                    &ident,
                    vec![VerifiedProcessNode {
                        pid: 200,
                        ppid: 100,
                        start_time_us: 2_000,
                        canonical_executable: app.join("Contents/Resources/cli").join(cli),
                        in_paired_bundle: true,
                        signature: VerifiedCodeSignature {
                            valid: true,
                            bundle_id: None,
                            signing_id: Some(ident.signing_id.to_string()),
                            team_id: Some(ident.team_id.to_string()),
                            signing_policy: ident.signing_policy,
                            cdhash: None,
                            matches_paired_requirement: false,
                        },
                        argv_role: None,
                    }],
                );
                assert!(
                    matches!(
                        profile.evaluate_origin(&cli_chain),
                        OriginDecision::Deny { .. }
                    ),
                    "profile {} must deny forbidden CLI intermediate `{cli}`",
                    profile.client_id()
                );
                let cli_err =
                    evaluate_origin_with_invariants(*profile, &record, &cli_chain, &trusted_peer)
                        .expect_err(
                            "forbidden CLI intermediate must fail full provenance evaluation",
                        );
                assert_eq!(cli_err.code, patmat_core::error::ErrorCode::AuthDenied);
            }
        }
    }
}
