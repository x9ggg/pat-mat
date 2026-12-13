//! Product-bound pairing verification (P0-A) and full launch-chain provenance validation (P0-B).
//!
//! All kernel and `Security.framework` evidence is collected by `manage.rs` / `macos_auth.m` and
//! represented here as pure, testable structs (`InspectedBundle`, `VerifiedChain`,
//! `OriginRequirementRecord`). Universal security invariants run BEFORE any product profile's
//! [`DesktopProfile::evaluate_origin`] so no profile can weaken fail-closed provenance.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use patmat_core::error::{ErrorCode, PatmatError};
use serde::{Deserialize, Serialize};

use crate::desktop::profile::{
    AllowedHelperRule, AllowedLaunchChain, DesktopProfile, OriginDecision, SigningPolicy,
};

/// Current schema version for `management_clients.origin_requirement` (P0-A).
///
/// Legacy v1 records (which lacked mandatory `team_id`, `signing_policy`, `client_id`, and
/// `allowed_launch_chain`) are rejected at verification time and require re-pairing.
pub const ORIGIN_RECORD_VERSION: u32 = 2;

/// Interactive shells, terminal hosts, and multiplexers that MUST NEVER appear anywhere in a
/// desktop launch chain (neither intermediate nor anchor).
pub const FORBIDDEN_SHELL_AND_HOST_BASENAMES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ash",
    "ksh",
    "mksh",
    "csh",
    "tcsh",
    "nu",
    "elvish",
    "xonsh",
    "pwsh",
    "herdr",
    "herdr-core",
    "hc",
    "tmux",
    "screen",
    "terminal",
    "iterm2",
];

/// Interactive shells, terminal hosts, multiplexers, and ordinary CLI brokers that MUST NEVER
/// appear as an intermediate launcher — EVEN IF bundled inside an application bundle (P0-B,
/// ruling #83).
pub const FORBIDDEN_ORIGIN_BASENAMES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ash",
    "ksh",
    "mksh",
    "csh",
    "tcsh",
    "nu",
    "elvish",
    "xonsh",
    "pwsh",
    "herdr",
    "herdr-core",
    "hc",
    "tmux",
    "screen",
    "terminal",
    "iterm2",
    "claude",
    "codex",
    "agy",
    "grok",
    "dsh",
];

/// Result of inspecting a desktop `.app` bundle via `Security.framework` (or an isolated
/// `test-support` mock bundle fixture) during `patmat manage pair` (P0-A).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectedBundle {
    pub canonical_app_path: PathBuf,
    pub bundle_id: Option<String>,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub signing_policy: SigningPolicy,
    pub designated_requirement: String,
    pub signature_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash: Option<String>,
    #[serde(default)]
    pub test_mode_mock: bool,
}

/// Persisted product-bound origin requirement serialized into
/// `management_clients.origin_requirement` (P0-A).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginRequirementRecord {
    pub version: u32,
    pub client_id: String,
    pub app_path: String,
    pub bundle_id: String,
    pub signing_id: String,
    pub team_id: String,
    pub signing_policy: SigningPolicy,
    pub designated_requirement: String,
    pub allowed_launch_chain: AllowedLaunchChain,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash: Option<String>,
    #[serde(default)]
    pub test_mode_mock: bool,
}

/// OS-verified dynamic code-signature evidence for one running process in the launch chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCodeSignature {
    /// True iff `SecCodeCheckValidity(guest, ..., NULL)` succeeded.
    pub valid: bool,
    /// Code-signing identifier (`kSecCodeInfoIdentifier`).
    pub signing_id: Option<String>,
    /// Apple Developer Team ID (`kSecCodeInfoTeamIdentifier`).
    pub team_id: Option<String>,
    /// Classified signing policy (`Unsigned` / `Adhoc` / `Unknown` fail closed).
    pub signing_policy: SigningPolicy,
    /// Optional hex CDHash (`kSecCodeInfoUnique`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash: Option<String>,
    /// True iff `SecCodeCheckValidity(guest, ..., paired_designated_requirement)` succeeded.
    pub matches_paired_requirement: bool,
}

/// One kernel-inspected process node in the launch chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedProcessNode {
    pub pid: i32,
    pub ppid: i32,
    /// Kernel process start timestamp in microseconds since epoch.
    pub start_time_us: u64,
    /// Canonicalized executable path (resolved symlinks, absolute, no `..`).
    pub canonical_executable: PathBuf,
    /// True iff `canonical_executable` lives strictly inside the paired canonical `.app` bundle.
    pub in_paired_bundle: bool,
    /// Dynamic code-signature evidence verified for this process.
    pub signature: VerifiedCodeSignature,
}

/// Full kernel-verified launch chain from the Unix-socket IPC peer upward (P0-B).
///
/// Ordered leaf-to-root:
/// - `peer`: the IPC peer process (`patmat-rs`).
/// - `intermediates`: every process strictly between `peer` and `anchor`
///   (`intermediates[0]` is `peer`'s direct parent; `intermediates.last()` is `anchor`'s child).
/// - `anchor`: the ancestor process inside the paired `.app` bundle satisfying the paired
///   designated requirement (when found).
/// - `truncated`: true when walking upward hit PID 1, an unreadable process, a cycle, or the
///   depth cap before reaching a verified anchor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedChain {
    pub paired_app_path: PathBuf,
    pub paired_bundle_id: String,
    pub paired_team_id: String,
    pub peer: VerifiedProcessNode,
    #[serde(default)]
    pub intermediates: Vec<VerifiedProcessNode>,
    #[serde(default)]
    pub anchor: Option<VerifiedProcessNode>,
    #[serde(default)]
    pub truncated: bool,
}

/// P0-A: Verify that an inspected `.app` bundle matches `profile.expected_identity()` BEFORE any
/// credential is generated or rotated, returning the persisted v2 [`OriginRequirementRecord`].
pub fn verify_inspected_bundle(
    profile: &dyn DesktopProfile,
    inspected: &InspectedBundle,
) -> Result<OriginRequirementRecord, PatmatError> {
    let client_id = profile.client_id();
    let expected = profile.expected_identity();

    if !inspected.canonical_app_path.is_absolute()
        || has_parent_dir_component(&inspected.canonical_app_path)
    {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "inspected application path for {client_id} is not a clean absolute path: {}",
                inspected.canonical_app_path.display()
            ),
        )
        .with_stage("auth"));
    }

    if !inspected.signature_valid {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "application bundle {} failed code signature verification for {client_id}",
                inspected.canonical_app_path.display()
            ),
        )
        .with_stage("auth"));
    }

    if !expected.signing_policy.is_production_trusted()
        || inspected.signing_policy != expected.signing_policy
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "application bundle signing policy {} does not satisfy expected policy {} for {client_id}",
                inspected.signing_policy.as_str(),
                expected.signing_policy.as_str()
            ),
        )
        .with_stage("auth"));
    }

    let Some(actual_bundle_id) = inspected
        .bundle_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "application bundle {} is missing a verified bundle identifier (expected {})",
                inspected.canonical_app_path.display(),
                expected.bundle_id
            ),
        )
        .with_stage("auth"));
    };
    if actual_bundle_id != expected.bundle_id {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "application bundle ID {actual_bundle_id} does not match expected {} for {client_id}",
                expected.bundle_id
            ),
        )
        .with_stage("auth"));
    }

    let Some(actual_signing_id) = inspected
        .signing_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "application bundle {} is missing a verified signing identifier (expected {})",
                inspected.canonical_app_path.display(),
                expected.signing_id
            ),
        )
        .with_stage("auth"));
    };
    if actual_signing_id != expected.signing_id {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "application signing ID {actual_signing_id} does not match expected {} for {client_id}",
                expected.signing_id
            ),
        )
        .with_stage("auth"));
    }

    let Some(actual_team_id) = inspected
        .team_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "application bundle {} is missing a verified Team ID (expected {})",
                inspected.canonical_app_path.display(),
                expected.team_id
            ),
        )
        .with_stage("auth"));
    };
    if actual_team_id != expected.team_id {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "application Team ID {actual_team_id} does not match expected {} for {client_id}",
                expected.team_id
            ),
        )
        .with_stage("auth"));
    }

    let req = inspected.designated_requirement.trim();
    if req.is_empty() {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "application bundle {} has an empty designated requirement for {client_id}",
                inspected.canonical_app_path.display()
            ),
        )
        .with_stage("auth"));
    }

    Ok(OriginRequirementRecord {
        version: ORIGIN_RECORD_VERSION,
        client_id: client_id.to_string(),
        app_path: inspected.canonical_app_path.to_string_lossy().into_owned(),
        bundle_id: actual_bundle_id.to_string(),
        signing_id: actual_signing_id.to_string(),
        team_id: actual_team_id.to_string(),
        signing_policy: inspected.signing_policy,
        designated_requirement: req.to_string(),
        allowed_launch_chain: profile.allowed_launch_chain(),
        cdhash: inspected.cdhash.clone(),
        test_mode_mock: inspected.test_mode_mock,
    })
}

/// P0-A: Parse and validate a stored `origin_requirement` JSON record against the profile's
/// current expected identity. Rejects legacy v1 records, corrupt records, missing fields, or
/// product signing-identity drift, requiring explicit re-pairing.
pub fn verify_stored_origin_record(
    profile: &dyn DesktopProfile,
    raw_json: &str,
) -> Result<OriginRequirementRecord, PatmatError> {
    let client_id = profile.client_id();
    let repair_hint = format!(
        "Run `patmat manage pair {client_id} --app <app-bundle-path>` from a terminal to re-verify this desktop application."
    );

    let record: OriginRequirementRecord = serde_json::from_str(raw_json).map_err(|_| {
        PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "stored pairing record for {client_id} is outdated or missing required product identity fields; re-pairing is required"
            ),
        )
        .with_stage("auth")
        .with_next_step(repair_hint.clone())
    })?;

    if record.version < ORIGIN_RECORD_VERSION {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "stored pairing record version {} for {client_id} is outdated; re-pairing is required",
                record.version
            ),
        )
        .with_stage("auth")
        .with_next_step(repair_hint));
    }

    let expected = profile.expected_identity();
    let app_path = Path::new(&record.app_path);
    if record.client_id != client_id
        || record.bundle_id != expected.bundle_id
        || record.signing_id != expected.signing_id
        || record.team_id != expected.team_id
        || record.signing_policy != expected.signing_policy
        || !record.signing_policy.is_production_trusted()
        || record.designated_requirement.trim().is_empty()
        || !app_path.is_absolute()
        || has_parent_dir_component(app_path)
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "stored pairing identity for {client_id} no longer matches expected product signing policy; re-pairing is required"
            ),
        )
        .with_stage("auth")
        .with_next_step(repair_hint));
    }

    Ok(record)
}

/// Check if an executable's basename matches a forbidden shell or terminal host.
pub fn is_forbidden_shell_or_host_basename(executable: &Path) -> Option<String> {
    let file_name = executable.file_name()?.to_str()?;
    let stripped = file_name.strip_prefix('-').unwrap_or(file_name);
    let lower = stripped.to_ascii_lowercase();
    if FORBIDDEN_SHELL_AND_HOST_BASENAMES.contains(&lower.as_str()) {
        Some(lower)
    } else {
        None
    }
}

/// Check if an executable's basename matches a forbidden shell, terminal host, or CLI broker.
///
/// Always enforced on every intermediate process regardless of whether the binary lives inside a
/// `.app` bundle (P0-B).
pub fn is_forbidden_origin_basename(executable: &Path) -> Option<String> {
    let file_name = executable.file_name()?.to_str()?;
    let stripped = file_name.strip_prefix('-').unwrap_or(file_name);
    let lower = stripped.to_ascii_lowercase();
    if FORBIDDEN_ORIGIN_BASENAMES.contains(&lower.as_str()) {
        Some(lower)
    } else {
        None
    }
}

/// True iff `executable` is a clean absolute path strictly inside `canonical_bundle` using
/// component-wise `Path::starts_with` (so `/Applications/Claude.appEvil/...` never matches
/// `/Applications/Claude.app`).
pub fn path_within_bundle(executable: &Path, canonical_bundle: &Path) -> bool {
    if !executable.is_absolute()
        || !canonical_bundle.is_absolute()
        || has_parent_dir_component(executable)
        || has_parent_dir_component(canonical_bundle)
    {
        return false;
    }
    executable.starts_with(canonical_bundle) && executable != canonical_bundle
}

fn has_parent_dir_component(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

fn is_clean_relative_path(rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return false;
    }
    p.components().all(|c| matches!(c, Component::Normal(_)))
}

/// Validate universal P0-B launch-chain invariants BEFORE delegating to
/// [`DesktopProfile::evaluate_origin`].
///
/// Enforces:
/// - Paired record matches profile identity and chain metadata.
/// - Non-truncated chain with a valid anchor inside the paired `.app` bundle.
/// - Complete parent-child PID linkage, no cycles, non-zero monotonic `start_time_us`
///   (`parent.start_time_us <= child.start_time_us`, rejecting PID reuse / process replacement).
/// - Clean canonical absolute executable paths on every node.
/// - Forbidden shell / terminal / CLI broker basenames rejected EVERYWHERE (including inside
///   `.app` bundles!).
/// - Every intermediate helper has its own valid, production-trusted code signature (unsigned or
///   ad-hoc helpers fail closed immediately).
/// - Anchor process satisfies the paired designated requirement AND matches exact `signing_id`,
///   `team_id`, `signing_policy`, and canonical `.app` bundle containment (Team ID alone, path
///   prefix alone, or app name alone can never authorize).
pub fn validate_chain_invariants(
    profile: &dyn DesktopProfile,
    record: &OriginRequirementRecord,
    chain: &VerifiedChain,
) -> Result<(), PatmatError> {
    let client_id = profile.client_id();
    let expected = profile.expected_identity();
    let paired_bundle = Path::new(&record.app_path);

    if record.client_id != client_id
        || chain.paired_app_path != paired_bundle
        || chain.paired_bundle_id != record.bundle_id
        || chain.paired_team_id != record.team_id
        || record.bundle_id != expected.bundle_id
        || record.signing_id != expected.signing_id
        || record.team_id != expected.team_id
        || record.signing_policy != expected.signing_policy
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("desktop provenance metadata mismatch for {client_id}"),
        )
        .with_stage("auth"));
    }

    if chain.truncated {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("desktop launch chain for {client_id} was truncated or unreadable"),
        )
        .with_stage("auth"));
    }

    let Some(anchor) = &chain.anchor else {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop launch chain for {client_id} has no verified anchor matching {}",
                record.app_path
            ),
        )
        .with_stage("auth"));
    };

    // Build leaf-to-root sequence: [peer, intermediates..., anchor].
    let mut nodes: Vec<&VerifiedProcessNode> = Vec::with_capacity(chain.intermediates.len() + 2);
    nodes.push(&chain.peer);
    for mid in &chain.intermediates {
        nodes.push(mid);
    }
    nodes.push(anchor);

    let mut seen_pids = HashSet::with_capacity(nodes.len());
    for node in &nodes {
        if node.pid <= 1 {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop launch chain for {client_id} contains invalid pid {}",
                    node.pid
                ),
            )
            .with_stage("auth"));
        }
        if !seen_pids.insert(node.pid) {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("desktop launch chain for {client_id} contains a PID cycle"),
            )
            .with_stage("auth"));
        }
        if node.start_time_us == 0 {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop launch chain for {client_id} is missing process start time for pid {}",
                    node.pid
                ),
            )
            .with_stage("auth"));
        }
        if !node.canonical_executable.is_absolute()
            || has_parent_dir_component(&node.canonical_executable)
        {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop launch chain for {client_id} has non-canonical executable path for pid {}",
                    node.pid
                ),
            )
            .with_stage("auth"));
        }
        let actual_in_bundle = path_within_bundle(&node.canonical_executable, paired_bundle);
        if node.in_paired_bundle != actual_in_bundle {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop launch chain bundle containment mismatch for pid {}",
                    node.pid
                ),
            )
            .with_stage("auth"));
        }
    }

    // Verify contiguous parent-child linkage and monotonic process creation times (no PID reuse).
    for pair in nodes.windows(2) {
        let child = pair[0];
        let parent = pair[1];
        if child.ppid != parent.pid {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop launch chain for {client_id} has broken parent linkage (pid {} ppid={} != parent pid {})",
                    child.pid, child.ppid, parent.pid
                ),
            )
            .with_stage("auth"));
        }
        if parent.start_time_us > child.start_time_us {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop launch chain for {client_id} failed process start-time ordering (possible PID reuse between pid {} and parent {})",
                    child.pid, parent.pid
                ),
            )
            .with_stage("auth"));
        }
    }

    // Reject forbidden shells / terminal hosts / CLI brokers EVERYWHERE (including inside .app!).
    for mid in &chain.intermediates {
        if let Some(base) = is_forbidden_origin_basename(&mid.canonical_executable) {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop origin rejected for {client_id}: launched via forbidden shell/CLI broker ({base})"
                ),
            )
            .with_stage("auth"));
        }
        // Every intermediate MUST carry its own valid production code signature.
        if !mid.signature.valid
            || !mid.signature.signing_policy.is_production_trusted()
            || mid
                .signature
                .signing_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            || mid
                .signature
                .team_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
        {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop origin rejected for {client_id}: intermediate helper pid {} lacks a valid trusted code signature",
                    mid.pid
                ),
            )
            .with_stage("auth"));
        }
    }

    // Note: The main GUI anchor executable may share a case-insensitive basename with a CLI
    // (e.g. `/Applications/Claude.app/Contents/MacOS/Claude` vs CLI `claude`), so on the anchor we
    // reject shells/terminal hosts here and rely on the strict cryptographic signature, bundle
    // containment, `signing_id`, `team_id`, and `matches_paired_requirement` checks below.
    if let Some(base) = is_forbidden_shell_or_host_basename(&anchor.canonical_executable) {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop origin rejected for {client_id}: anchor executable matches forbidden shell/host basename ({base})"
            ),
        )
        .with_stage("auth"));
    }

    // Anchor must pass Security.framework requirement AND match exact bundle/signing/team identity.
    if !anchor.signature.valid
        || !anchor.signature.matches_paired_requirement
        || !path_within_bundle(&anchor.canonical_executable, paired_bundle)
        || anchor.signature.signing_policy != record.signing_policy
        || anchor.signature.signing_id.as_deref() != Some(record.signing_id.as_str())
        || anchor.signature.team_id.as_deref() != Some(record.team_id.as_str())
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop origin rejected for {client_id}: anchor process does not satisfy paired signed identity {}",
                record.bundle_id
            ),
        )
        .with_stage("auth"));
    }

    Ok(())
}

/// Evaluate a [`VerifiedChain`] against an [`AllowedLaunchChain`] policy.
///
/// Product profiles in `#16`–`#19` can call this helper inside `evaluate_origin` and add any
/// product-specific restrictions on top.
pub fn evaluate_against_allowed_chain(
    chain: &VerifiedChain,
    policy: &AllowedLaunchChain,
) -> OriginDecision {
    if policy.policy_version == 0 {
        return OriginDecision::Deny {
            reason: "desktop launch-chain policy is unimplemented (deny-by-default stub)"
                .to_string(),
        };
    }

    if chain.intermediates.is_empty() {
        if policy.allow_direct_launch {
            return OriginDecision::Allow {
                verified_role: "main_app_direct".to_string(),
            };
        }
        return OriginDecision::Deny {
            reason: "direct launch is not allowed by this desktop profile's launch-chain policy"
                .to_string(),
        };
    }

    let mut matched_roles = Vec::with_capacity(chain.intermediates.len());
    for mid in &chain.intermediates {
        let matched = policy
            .allowed_helpers
            .iter()
            .find(|rule| helper_matches_rule(chain, mid, rule));
        match matched {
            Some(rule) => matched_roles.push(rule.role.clone()),
            None => {
                return OriginDecision::Deny {
                    reason: format!(
                        "unrecognized or disallowed intermediate helper process (pid {}, signing_id={})",
                        mid.pid,
                        mid.signature.signing_id.as_deref().unwrap_or("<unsigned>")
                    ),
                };
            }
        }
    }

    OriginDecision::Allow {
        verified_role: matched_roles.join("->"),
    }
}

fn helper_matches_rule(
    chain: &VerifiedChain,
    node: &VerifiedProcessNode,
    rule: &AllowedHelperRule,
) -> bool {
    if !rule.signing_policy.is_production_trusted()
        || !is_clean_relative_path(&rule.relative_executable_path)
    {
        return false;
    }
    let expected_path = chain.paired_app_path.join(&rule.relative_executable_path);
    node.signature.valid
        && node.signature.signing_policy == rule.signing_policy
        && node.signature.signing_id.as_deref() == Some(rule.signing_id.as_str())
        && node.signature.team_id.as_deref() == Some(rule.team_id.as_str())
        && node.in_paired_bundle
        && node.canonical_executable == expected_path
}

/// Full P0-B origin evaluation:
/// 1. Enforces universal kernel, timestamp, containment, blacklist, and signature invariants.
/// 2. Enforces the persisted `record.allowed_launch_chain` recorded at pairing time.
/// 3. Enforces the live `profile.evaluate_origin(chain)` decision.
pub fn evaluate_origin_with_invariants(
    profile: &dyn DesktopProfile,
    record: &OriginRequirementRecord,
    chain: &VerifiedChain,
) -> Result<String, PatmatError> {
    validate_chain_invariants(profile, record, chain)?;

    if let OriginDecision::Deny { reason } =
        evaluate_against_allowed_chain(chain, &record.allowed_launch_chain)
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop origin rejected for {} by persisted launch-chain policy: {reason}",
                profile.client_id()
            ),
        )
        .with_stage("auth"));
    }

    match profile.evaluate_origin(chain) {
        OriginDecision::Allow { verified_role } => Ok(verified_role),
        OriginDecision::Deny { reason } => Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop origin rejected for {}: {reason}",
                profile.client_id()
            ),
        )
        .with_stage("auth")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::profile::{ConversationKey, ExpectedIdentity};
    use crate::desktop::registration::{
        ConfigIsolation, MANAGEMENT_SERVER_NAME, RegistrationFormat, RegistrationPlan,
        management_args, render_json_mcp_servers_snippet,
    };
    use serde_json::Value;

    struct TestProfile {
        allow_direct: bool,
        helpers: Vec<AllowedHelperRule>,
    }

    impl DesktopProfile for TestProfile {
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
            AllowedLaunchChain {
                policy_version: 1,
                allow_direct_launch: self.allow_direct,
                allowed_helpers: self.helpers.clone(),
            }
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
                        "~/Library/Application Support/Claude/claude_desktop_config.json"
                            .to_string(),
                },
                snippet: render_json_mcp_servers_snippet(executable, self.client_id()),
                reload_instructions: "Restart Claude Desktop.".to_string(),
                disable_instructions: "Remove patmat-manage and revoke.".to_string(),
            }
        }
        fn evaluate_origin(&self, chain: &VerifiedChain) -> OriginDecision {
            evaluate_against_allowed_chain(chain, &self.allowed_launch_chain())
        }
        fn conversation_key(&self, _meta: &Value) -> ConversationKey {
            ConversationKey::ConnectionLocal
        }
    }

    fn good_bundle() -> InspectedBundle {
        InspectedBundle {
            canonical_app_path: PathBuf::from("/Applications/Claude.app"),
            bundle_id: Some("com.anthropic.claudefordesktop".to_string()),
            signing_id: Some("com.anthropic.claudefordesktop".to_string()),
            team_id: Some("Q6L2SF6YDW".to_string()),
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
            designated_requirement: "identifier \"com.anthropic.claudefordesktop\" and anchor apple generic and certificate leaf[subject.OU] = \"Q6L2SF6YDW\"".to_string(),
            signature_valid: true,
            cdhash: Some("abcdef0123456789".to_string()),
            test_mode_mock: false,
        }
    }

    fn direct_chain() -> VerifiedChain {
        VerifiedChain {
            paired_app_path: PathBuf::from("/Applications/Claude.app"),
            paired_bundle_id: "com.anthropic.claudefordesktop".to_string(),
            paired_team_id: "Q6L2SF6YDW".to_string(),
            peer: VerifiedProcessNode {
                pid: 300,
                ppid: 100,
                start_time_us: 3_000,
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
                canonical_executable: PathBuf::from(
                    "/Applications/Claude.app/Contents/MacOS/Claude",
                ),
                in_paired_bundle: true,
                signature: VerifiedCodeSignature {
                    valid: true,
                    signing_id: Some("com.anthropic.claudefordesktop".to_string()),
                    team_id: Some("Q6L2SF6YDW".to_string()),
                    signing_policy: SigningPolicy::AppleGenericDeveloperId,
                    cdhash: Some("abcdef0123456789".to_string()),
                    matches_paired_requirement: true,
                },
            }),
            truncated: false,
        }
    }

    #[test]
    fn pairing_rejects_wrong_bundle_team_policy_and_unsigned() {
        let profile = TestProfile {
            allow_direct: true,
            helpers: Vec::new(),
        };
        assert!(verify_inspected_bundle(&profile, &good_bundle()).is_ok());

        let mut wrong_bundle = good_bundle();
        wrong_bundle.bundle_id = Some("com.openai.codex".to_string());
        assert_eq!(
            verify_inspected_bundle(&profile, &wrong_bundle)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        let mut wrong_team = good_bundle();
        wrong_team.team_id = Some("2DC432GLL2".to_string());
        assert_eq!(
            verify_inspected_bundle(&profile, &wrong_team)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        let mut adhoc = good_bundle();
        adhoc.signing_policy = SigningPolicy::Adhoc;
        assert_eq!(
            verify_inspected_bundle(&profile, &adhoc).unwrap_err().code,
            ErrorCode::AuthDenied
        );

        let mut invalid_sig = good_bundle();
        invalid_sig.signature_valid = false;
        assert_eq!(
            verify_inspected_bundle(&profile, &invalid_sig)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
    }

    #[test]
    fn stored_record_rejects_legacy_v1_format() {
        let profile = TestProfile {
            allow_direct: true,
            helpers: Vec::new(),
        };
        let v1 = r#"{"version":1,"app_path":"/Applications/Claude.app","bundle_id":"com.anthropic.claudefordesktop","designated_requirement":"identifier \"com.anthropic.claudefordesktop\""}"#;
        let err = verify_stored_origin_record(&profile, v1).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert!(err.next_step.unwrap_or_default().contains("manage pair"));
    }

    #[test]
    fn provenance_rejects_blacklist_inside_bundle_pid_reuse_unsigned_helper_and_prefix_spoof() {
        let helper_rule = AllowedHelperRule {
            role: "claude_helper".to_string(),
            signing_id: "com.anthropic.claudefordesktop.helper".to_string(),
            team_id: "Q6L2SF6YDW".to_string(),
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
            relative_executable_path:
                "Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper".to_string(),
        };
        let profile = TestProfile {
            allow_direct: true,
            helpers: vec![helper_rule],
        };
        let record = verify_inspected_bundle(&profile, &good_bundle()).unwrap();

        // 1. Direct verified launch succeeds.
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &direct_chain()).unwrap(),
            "main_app_direct"
        );

        // 2. PID reuse (parent start_time_us > child start_time_us) fails closed.
        let mut reused = direct_chain();
        reused.anchor.as_mut().unwrap().start_time_us = 9_999;
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &reused)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // 3. Forbidden CLI basename INSIDE the paired bundle (e.g. bundled `codex` or `bash`)
        //    is NEVER exempted!
        let mut bundled_cli = direct_chain();
        bundled_cli.peer.ppid = 200;
        bundled_cli.intermediates.push(VerifiedProcessNode {
            pid: 200,
            ppid: 100,
            start_time_us: 2_000,
            canonical_executable: PathBuf::from(
                "/Applications/Claude.app/Contents/Resources/bin/codex",
            ),
            in_paired_bundle: true,
            signature: VerifiedCodeSignature {
                valid: true,
                signing_id: Some("com.anthropic.claudefordesktop.helper".to_string()),
                team_id: Some("Q6L2SF6YDW".to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                cdhash: None,
                matches_paired_requirement: false,
            },
        });
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &bundled_cli)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // 4. Unsigned helper inside the paired bundle fails closed even if path matches.
        let mut unsigned_helper = direct_chain();
        unsigned_helper.peer.ppid = 200;
        unsigned_helper.intermediates.push(VerifiedProcessNode {
            pid: 200,
            ppid: 100,
            start_time_us: 2_000,
            canonical_executable: PathBuf::from(
                "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
            ),
            in_paired_bundle: true,
            signature: VerifiedCodeSignature {
                valid: false,
                signing_id: None,
                team_id: None,
                signing_policy: SigningPolicy::Unsigned,
                cdhash: None,
                matches_paired_requirement: false,
            },
        });
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &unsigned_helper)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // 5. Verified allowlisted helper succeeds with role name.
        let mut good_helper = direct_chain();
        good_helper.peer.ppid = 200;
        good_helper.intermediates.push(VerifiedProcessNode {
            pid: 200,
            ppid: 100,
            start_time_us: 2_000,
            canonical_executable: PathBuf::from(
                "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
            ),
            in_paired_bundle: true,
            signature: VerifiedCodeSignature {
                valid: true,
                signing_id: Some("com.anthropic.claudefordesktop.helper".to_string()),
                team_id: Some("Q6L2SF6YDW".to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                cdhash: Some("11223344".to_string()),
                matches_paired_requirement: false,
            },
        });
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &good_helper).unwrap(),
            "claude_helper"
        );

        // 6. Path-prefix spoofing (`/Applications/Claude.appEvil/...`) is NOT inside bundle!
        assert!(!path_within_bundle(
            Path::new("/Applications/Claude.appEvil/Contents/MacOS/Claude"),
            Path::new("/Applications/Claude.app"),
        ));

        // 7. Same Team ID with different signing_id on anchor fails closed.
        let mut same_team_other_app = direct_chain();
        same_team_other_app
            .anchor
            .as_mut()
            .unwrap()
            .signature
            .signing_id = Some("com.anthropic.otherapp".to_string());
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &same_team_other_app)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
    }
}
