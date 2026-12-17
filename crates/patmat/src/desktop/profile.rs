//! Shared `DesktopProfile` trait and product identity / launch-chain / conversation-key types
//! (ruling #83 Part 1).
//!
//! Architectural invariants:
//! - System evidence (`VerifiedChain`, `InspectedBundle`) is gathered exclusively by the shared
//!   authentication layer (`manage.rs` / `macos_auth.m`).
//! - Profiles can only restrict allowed product origins, declare expected signing identities,
//!   render registration plans, and extract verified per-client conversation keys.
//! - Profiles CANNOT issue grants, access credential material, or connect to hosts.
//! - Unimplemented product stubs MUST fail closed (`OriginDecision::Deny`).

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::desktop::provenance::VerifiedChain;
use crate::desktop::registration::RegistrationPlan;

/// Signing policy enforced during desktop pairing (P0-A) and runtime provenance checks (P0-B).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningPolicy {
    /// Apple Developer ID certificate anchored to Apple Generic (`anchor apple generic`,
    /// Developer ID intermediate/leaf OIDs, and leaf `subject.OU == team_id`).
    AppleGenericDeveloperId,
    /// Ad-hoc code signature — rejected for production desktop management.
    Adhoc,
    /// Unsigned binary — rejected for production desktop management.
    Unsigned,
    /// Unrecognized or unverified signing policy — rejected.
    Unknown,
}

impl SigningPolicy {
    /// True iff this policy is acceptable for production desktop authentication.
    pub fn is_production_trusted(self) -> bool {
        matches!(self, SigningPolicy::AppleGenericDeveloperId)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SigningPolicy::AppleGenericDeveloperId => "apple_generic_developer_id",
            SigningPolicy::Adhoc => "adhoc",
            SigningPolicy::Unsigned => "unsigned",
            SigningPolicy::Unknown => "unknown",
        }
    }
}

/// Authoritative expected code-signing identity for a Phase 1 desktop product (P0-A).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedIdentity {
    /// Expected `CFBundleIdentifier` from the signed app bundle's `Info.plist`.
    pub bundle_id: &'static str,
    /// Expected code-signing identifier (`kSecCodeInfoIdentifier`).
    pub signing_id: &'static str,
    /// Expected Apple Developer Team ID (`kSecCodeInfoTeamIdentifier` / `subject.OU`).
    pub team_id: &'static str,
    /// Required signing policy verified via `Security.framework`.
    pub signing_policy: SigningPolicy,
}

impl ExpectedIdentity {
    /// Build the macOS `Security.framework` requirement string enforced by
    /// `SecStaticCodeCheckValidity` during `patmat manage pair`.
    ///
    /// Returns `None` for untrusted policies (`Adhoc`, `Unsigned`, `Unknown`).
    pub fn security_requirement(&self) -> Option<String> {
        match self.signing_policy {
            SigningPolicy::AppleGenericDeveloperId => Some(format!(
                "identifier \"{}\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"{}\"",
                self.signing_id, self.team_id
            )),
            SigningPolicy::Adhoc | SigningPolicy::Unsigned | SigningPolicy::Unknown => None,
        }
    }
}

/// Verified process-role classification derived strictly from Darwin `KERN_PROCARGS2` argv
/// (raw argv and environment blocks are NEVER logged, stored, or persisted).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessArgvRole {
    /// `Codex (Aperitif).app` Chromium/Electron utility helper with
    /// `--type=utility` AND `--utility-sub-type=node.mojom.NodeService`.
    CodexAperitifNodeService,
    /// `CodexCLI.app/Contents/MacOS/codex` invoked with the true `app-server` subcommand
    /// (parsed after consuming valid global flags; explicitly NOT `exec-server` or other modes).
    CodexCliAppServer,
    /// `Claude.app/Contents/Helpers/disclaimer` invoked with the exact 8-arg MCP launch form:
    /// `[verified_disclaimer_abs_path, "--pgroup", "--", canonical_verified_patmat_rs_peer_path,
    /// "mcp", "--manage", "--client", "claude-desktop"]` (explicitly rejecting `--exec`,
    /// `--ports-only`, `--responsible`, wrappers, shells, wrong peer, or extra/reordered args).
    ClaudeDisclaimerMcp,
}

/// Canonical relative executable path matcher inside a paired `.app` bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RelativePathMatch {
    /// Exact clean relative path inside the paired `.app` bundle (no `..` or `.`).
    Exact { path: String },
    /// Clean relative path with exactly one numeric dotted version component (e.g.
    /// `159.0.8154.59`) between `prefix` and `suffix`. Rejects `..`, `.`, `/`, non-numeric
    /// names like `Current`, and any path traversal or extra segments.
    SingleNumericVersion { prefix: String, suffix: String },
}

/// One explicitly verified intermediate hop inside an [`AllowedIntermediateChain`] (P0-B).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedChainHopRule {
    /// Machine-readable hop role name (e.g. `"codex_cli_app_server"`).
    pub role: String,
    /// Exact code-signing identifier (`kSecCodeInfoIdentifier`) required on this hop.
    pub signing_id: String,
    /// Optional exact sealed `CFBundleIdentifier` required on this hop's enclosing bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// Exact Apple Developer Team ID (`kSecCodeInfoTeamIdentifier`) required on this hop.
    pub team_id: String,
    /// Required signing policy for this hop (must be production trusted).
    pub signing_policy: SigningPolicy,
    /// Relative executable path matcher inside the paired `.app` bundle.
    pub path_match: RelativePathMatch,
    /// Optional verified process argv role required on this hop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_argv_role: Option<ProcessArgvRole>,
    /// Optional single CLI basename from `FORBIDDEN_ORIGIN_BASENAMES` exempted ONLY at this
    /// exact position when the entire ordered chain validates (NEVER permits shells/hosts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exempt_forbidden_cli_basename: Option<String>,
}

/// One complete ordered sequence of intermediate helpers allowed between `patmat-rs` and
/// the paired main application anchor (leaf-to-root order: `hops[0]` is `patmat-rs`'s direct
/// parent; `hops.last()` is the anchor's direct child).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedIntermediateChain {
    /// Machine-readable role name recorded when this entire ordered chain matches.
    pub role: String,
    /// Ordered leaf-to-root intermediate hop rules (must be non-empty; exact length & order).
    pub hops: Vec<AllowedChainHopRule>,
}

/// One explicitly verified intermediate helper permitted between the paired main desktop app
/// and `patmat-rs` (P0-B).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedHelperRule {
    /// Machine-readable role name recorded in verified provenance decisions
    /// (e.g., `"language_server"`, `"electron_helper"`).
    pub role: String,
    /// Exact code-signing identifier (`kSecCodeInfoIdentifier`) required on this helper.
    pub signing_id: String,
    /// Exact Apple Developer Team ID (`kSecCodeInfoTeamIdentifier`) required on this helper.
    pub team_id: String,
    /// Required signing policy for this helper (must be production trusted).
    pub signing_policy: SigningPolicy,
    /// Exact canonical path relative to the paired `.app` bundle root (no `..` segments),
    /// e.g. `"Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"`.
    pub relative_executable_path: String,
}

/// Allowed launch-chain policy persisted alongside the verified designated requirement at
/// pairing time (P0-A / P0-B).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedLaunchChain {
    /// Policy revision (`0` = unimplemented deny-by-default stub; `>= 1` = implemented profile).
    pub policy_version: u32,
    /// Whether direct launch (zero intermediate helpers between the paired main app and
    /// `patmat-rs`) is permitted.
    pub allow_direct_launch: bool,
    /// Explicitly allowlisted intermediate helper roles. Empty by default (deny-by-default).
    #[serde(default)]
    pub allowed_helpers: Vec<AllowedHelperRule>,
    /// Explicitly allowlisted complete ordered intermediate chains (leaf-to-root).
    /// Empty by default (deny-by-default).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_chains: Vec<AllowedIntermediateChain>,
}

impl AllowedLaunchChain {
    /// Fail-closed policy used by unimplemented product stubs.
    pub fn deny_all_stub() -> Self {
        AllowedLaunchChain {
            policy_version: 0,
            allow_direct_launch: false,
            allowed_helpers: Vec::new(),
            allowed_chains: Vec::new(),
        }
    }

    /// Direct-only policy permitting a verified main-app launch with zero intermediate helpers.
    pub fn direct_only(policy_version: u32) -> Self {
        AllowedLaunchChain {
            policy_version,
            allow_direct_launch: true,
            allowed_helpers: Vec::new(),
            allowed_chains: Vec::new(),
        }
    }
}

/// Result of product-specific launch-chain evaluation (`DesktopProfile::evaluate_origin`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginDecision {
    /// Launch chain passed both universal provenance invariants and product-specific policy.
    Allow { verified_role: String },
    /// Launch chain rejected; reason is redacted/structural and never includes secrets.
    Deny { reason: String },
}

/// Per-call conversation attribution extracted from MCP `tools/call` `_meta` (P0-C).
///
/// Generic unverified `_meta.{conversation_id,session_id,thread_id}` MUST NEVER be returned as
/// `ClientScoped`. Profiles only return `ClientScoped` for a verified product-specific metadata
/// contract; otherwise `ConnectionLocal` falls back to the connection-local `v_<32hex>` ID plus
/// JSON-RPC call ID and durable ask ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConversationKey {
    /// Verified client-specific conversation key, hashed & scoped by the daemon into `v_<32hex>`.
    ClientScoped(String),
    /// No verified product-specific conversation key present; use connection-local ID.
    ConnectionLocal,
}

/// Product profile contract implemented by each Phase 1 desktop client (`#16`–`#19`).
pub trait DesktopProfile: Send + Sync {
    /// Canonical management client ID (e.g., `"claude-desktop"`).
    fn client_id(&self) -> &'static str;

    /// Human-readable product name (e.g., `"Claude Desktop"`).
    fn display_name(&self) -> &'static str;

    /// Expected macOS app bundle ID, signing ID, Team ID, and signing policy (P0-A).
    fn expected_identity(&self) -> ExpectedIdentity;

    /// Allowed launch-chain policy persisted at pairing time and enforced on every call (P0-A/B).
    fn allowed_launch_chain(&self) -> AllowedLaunchChain;

    /// Product-specific `patmat-manage` registration plan (NEVER embeds credentials or tokens).
    fn registration(&self, executable: &Path) -> RegistrationPlan;

    /// Product-specific origin policy evaluated AFTER universal kernel/signature invariants pass.
    fn evaluate_origin(&self, chain: &VerifiedChain) -> OriginDecision;

    /// Return `Some(reason)` when a launch chain that passed [`Self::evaluate_origin`] still
    /// cannot cryptographically separate all execution environments inside the desktop app
    /// (Issue #35; ADR 0005 / Q5 / Q29). Newly added sensitive Phase 3 operations from an
    /// ambiguous origin MUST require independent local user confirmation (cancel = zero side
    /// effects). Defaults to `None` for unambiguous MCP-only launch chains.
    fn provenance_ambiguity(
        &self,
        _chain: &VerifiedChain,
        _verified_role: &str,
    ) -> Option<String> {
        None
    }

    /// Per-call verified conversation-key extraction from MCP `tools/call` `_meta` (P0-C).
    fn conversation_key(&self, meta: &Value) -> ConversationKey;
}
