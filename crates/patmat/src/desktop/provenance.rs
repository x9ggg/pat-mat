//! Product-bound pairing verification (P0-A) and full launch-chain provenance validation (P0-B).
//!
//! All kernel and `Security.framework` evidence is collected by `manage.rs` / `macos_auth.m` and
//! represented here as pure, testable structs (`InspectedBundle`, `VerifiedChain`,
//! `OriginRequirementRecord`). Universal security invariants run BEFORE any product profile's
//! [`DesktopProfile::evaluate_origin`] so no profile can weaken fail-closed provenance.

use std::collections::HashSet;
use std::ffi::OsStr;
#[cfg(target_os = "macos")]
use std::ffi::{CStr, CString};
use std::path::{Component, Path, PathBuf};

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_proto::ManagementScope;
use serde::{Deserialize, Serialize};

use crate::desktop::profile::{
    AllowedChainHopRule, AllowedHelperRule, AllowedIntermediateChain, AllowedLaunchChain,
    DesktopProfile, OriginDecision, ProcessArgvRole, RelativePathMatch, SigningPolicy,
};

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn patmat_sec_static_executable_cdhash(
        exe_path_utf8: *const libc::c_char,
        cdhash_out: *mut libc::c_char,
        cdhash_cap: usize,
        err_buf: *mut libc::c_char,
        err_cap: usize,
    ) -> i32;
}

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
    /// Per-client Phase 3 management scope (Issue #35; ADR 0005). Defaults strictly to
    /// [`ManagementScope::LegacyBasic`] so existing Phase 1/2 pairings never silently escalate.
    #[serde(default)]
    pub management_scope: ManagementScope,
    /// UTC milliseconds when this client was explicitly upgraded to [`ManagementScope::Full`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_upgraded_at: Option<i64>,
}

/// OS-verified dynamic code-signature evidence for one running process in the launch chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCodeSignature {
    /// True iff `SecCodeCheckValidity(guest, ..., NULL)` succeeded (and on macOS, on-disk static
    /// code/bundle verification also matched this running process).
    pub valid: bool,
    /// Sealed `CFBundleIdentifier` from the process's `Info.plist` when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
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
    /// Redacted process-role classification parsed from Darwin `KERN_PROCARGS2` argv
    /// (raw argv and environment are NEVER stored, logged, or persisted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_role: Option<ProcessArgvRole>,
}

/// Daemon-verified identity of the trusted `patmat-rs` executable allowed to connect as a
/// direct desktop management IPC peer (F4, F5).
///
/// Always sourced strictly from the verifying Daemon's own verified executable (NEVER supplied by
/// the client or read from registration/config text).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPatmatIdentity {
    /// Clean canonical absolute path of the verifying Daemon's `patmat-rs` executable.
    pub canonical_executable: PathBuf,
    /// Live macOS `Security.framework` unique CDHash (lowercase hex) of the Daemon's verified
    /// running executable. When `Some`, the connected IPC peer MUST carry a valid code signature
    /// whose verified CDHash matches exactly (canonical path string alone is not sufficient).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_cdhash: Option<String>,
}

/// True iff `s` is a non-empty lowercase ASCII hex CDHash string (at least 16 bytes / 32 hex chars).
pub fn is_valid_cdhash_hex(s: &str) -> bool {
    s.len() >= 32
        && s.len() <= 128
        && s.len() % 2 == 0
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Statically verify an on-disk Mach-O executable via macOS `Security.framework` and return its
/// unique lowercase hex CDHash (`kSecCodeInfoUnique`). Returns `None` if unsigned, tampered,
/// unreadable, or on non-macOS platforms.
#[cfg(target_os = "macos")]
pub fn inspect_static_executable_cdhash(exe_path: &Path) -> Option<String> {
    if !exe_path.is_absolute() || has_parent_dir_component(exe_path) {
        return None;
    }
    let c_path = CString::new(exe_path.to_string_lossy().as_bytes()).ok()?;
    let mut cdhash_buf = [0 as libc::c_char; 128];
    let mut err_buf = [0 as libc::c_char; 256];
    let rc = unsafe {
        patmat_sec_static_executable_cdhash(
            c_path.as_ptr(),
            cdhash_buf.as_mut_ptr(),
            cdhash_buf.len(),
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if rc != 0 {
        return None;
    }
    let cdhash = unsafe { CStr::from_ptr(cdhash_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    if is_valid_cdhash_hex(&cdhash) {
        Some(cdhash)
    } else {
        None
    }
}

/// Non-macOS stub returning `None` (no `Security.framework` CDHash available).
#[cfg(not(target_os = "macos"))]
pub fn inspect_static_executable_cdhash(_exe_path: &Path) -> Option<String> {
    None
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
        management_scope: ManagementScope::LegacyBasic,
        scope_upgraded_at: None,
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

    if record.version != ORIGIN_RECORD_VERSION {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "stored pairing record version {} for {client_id} is unsupported (expected {ORIGIN_RECORD_VERSION}); re-pairing is required",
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

    let expected_chain = profile.allowed_launch_chain();
    if record.allowed_launch_chain.policy_version != expected_chain.policy_version
        || record.allowed_launch_chain != expected_chain
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "stored launch-chain policy version {} for {client_id} is outdated (expected {}); re-pairing is required",
                record.allowed_launch_chain.policy_version, expected_chain.policy_version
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

/// True iff `segment` is a single dotted numeric version directory component (e.g. `159.0.8154.59`).
/// Rejects `..`, `.`, `/`, empty segments, non-numeric names like `Current`, and overly long strings.
pub fn is_single_numeric_version_component(segment: &str) -> bool {
    if segment.is_empty() || segment.len() > 64 {
        return false;
    }
    if segment.starts_with('.') || segment.ends_with('.') {
        return false;
    }
    let mut parts = 0usize;
    for part in segment.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        parts += 1;
        if parts > 8 {
            return false;
        }
    }
    parts >= 1
}

/// Verify that `canonical_executable` matches `matcher` strictly inside `paired_bundle`.
pub fn relative_path_matches(
    paired_bundle: &Path,
    canonical_executable: &Path,
    matcher: &RelativePathMatch,
) -> bool {
    if !path_within_bundle(canonical_executable, paired_bundle) {
        return false;
    }
    let Ok(rel) = canonical_executable.strip_prefix(paired_bundle) else {
        return false;
    };
    match matcher {
        RelativePathMatch::Exact { path } => is_clean_relative_path(path) && rel == Path::new(path),
        RelativePathMatch::SingleNumericVersion { prefix, suffix } => {
            if !is_clean_relative_path(prefix) || !is_clean_relative_path(suffix) {
                return false;
            }
            let Some(rel_comps) = normal_components(rel) else {
                return false;
            };
            let Some(prefix_comps) = normal_components(Path::new(prefix)) else {
                return false;
            };
            let Some(suffix_comps) = normal_components(Path::new(suffix)) else {
                return false;
            };
            if rel_comps.len() != prefix_comps.len() + 1 + suffix_comps.len() {
                return false;
            }
            if rel_comps[..prefix_comps.len()] != prefix_comps[..] {
                return false;
            }
            if rel_comps[prefix_comps.len() + 1..] != suffix_comps[..] {
                return false;
            }
            let Some(ver_str) = rel_comps[prefix_comps.len()].to_str() else {
                return false;
            };
            is_single_numeric_version_component(ver_str)
        }
    }
}

fn normal_components(path: &Path) -> Option<Vec<&OsStr>> {
    let mut out = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => out.push(s),
            _ => return None,
        }
    }
    Some(out)
}

/// Pure classifier for `Codex (Aperitif).app` Chromium/Electron NodeService utility argv.
///
/// Requires exact `--type=utility` AND `--utility-sub-type=node.mojom.NodeService` before any `--`
/// separator, and rejects conflicting `--type=` or `--utility-sub-type=` flags.
pub fn is_codex_aperitif_node_service_argv(argv: &[&str]) -> bool {
    if argv.len() < 3 || argv.first().is_none_or(|a| a.is_empty()) {
        return false;
    }
    let mut has_type_utility = false;
    let mut has_other_type = false;
    let mut has_node_service = false;
    let mut has_other_sub_type = false;

    for &arg in &argv[1..] {
        if arg == "--" {
            break;
        }
        if arg == "--type=utility" {
            has_type_utility = true;
        } else if arg == "--type" || arg.starts_with("--type=") {
            has_other_type = true;
        } else if arg == "--utility-sub-type=node.mojom.NodeService" {
            has_node_service = true;
        } else if arg == "--utility-sub-type" || arg.starts_with("--utility-sub-type=") {
            has_other_sub_type = true;
        }
    }

    has_type_utility && has_node_service && !has_other_type && !has_other_sub_type
}

/// Parse the true top-level subcommand of `codex [OPTIONS] <COMMAND> [ARGS]` by consuming valid
/// global options before `<COMMAND>`.
///
/// Fails closed (returns `None`) on unknown flags, variadic `-i`/`--image`, `--help`/`-h`,
/// `--version`/`-V`, missing option values, or `--` positional separators. Never uses naive
/// substring matching.
pub fn parse_codex_cli_subcommand<'a>(argv: &[&'a str]) -> Option<&'a str> {
    parse_codex_cli_subcommand_index(argv).map(|idx| argv[idx])
}

fn parse_codex_cli_subcommand_index(argv: &[&str]) -> Option<usize> {
    const VALUE_LONG_FLAGS: &[&str] = &[
        "--config",
        "--enable",
        "--disable",
        "--remote",
        "--remote-auth-token-env",
        "--env",
        "--model",
        "--local-provider",
        "--profile",
        "--sandbox",
        "--cd",
        "--add-dir",
        "--ask-for-approval",
    ];
    const BOOL_LONG_FLAGS: &[&str] = &[
        "--strict-config",
        "--cloud",
        "--oss",
        "--approve-for-me",
        "--dangerously-bypass-approvals-and-sandbox",
        "--dangerously-bypass-hook-trust",
        "--worktree",
        "--search",
        "--no-alt-screen",
        "--no-daemon",
    ];
    const VALUE_SHORT_FLAGS: &[&str] = &["-c", "-m", "-p", "-s", "-C", "-a"];

    if argv.len() < 2 {
        return None;
    }

    let mut i = 1usize;
    while i < argv.len() {
        let arg = argv[i];
        if arg == "--" {
            return None;
        }
        if arg.starts_with("--") {
            let (flag, inline_val) = match arg.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (arg, None),
            };
            if VALUE_LONG_FLAGS.contains(&flag) {
                if inline_val.is_some() {
                    i += 1;
                } else {
                    if i + 1 >= argv.len() {
                        return None;
                    }
                    i += 2;
                }
                continue;
            }
            if BOOL_LONG_FLAGS.contains(&flag) {
                if inline_val.is_some() {
                    return None;
                }
                i += 1;
                continue;
            }
            return None;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            if VALUE_SHORT_FLAGS.contains(&arg) {
                if i + 1 >= argv.len() {
                    return None;
                }
                i += 2;
                continue;
            }
            if VALUE_SHORT_FLAGS
                .iter()
                .any(|short| arg.starts_with(short) && arg.len() > short.len())
            {
                i += 1;
                continue;
            }
            return None;
        }
        return Some(i);
    }

    None
}

/// True iff `argv` invokes `codex` strictly in `app-server` mode (NOT `exec-server`, `exec`,
/// `app-server proxy`, `app-server daemon`, `app-server generate-ts`, etc.).
pub fn is_codex_cli_app_server_argv(argv: &[&str]) -> bool {
    if argv.first().is_none_or(|a| a.is_empty()) {
        return false;
    }
    let Some(idx) = parse_codex_cli_subcommand_index(argv) else {
        return false;
    };
    if argv[idx] != "app-server" {
        return false;
    }
    if let Some(&next) = argv.get(idx + 1) {
        if matches!(
            next,
            "daemon" | "proxy" | "generate-ts" | "generate-json-schema" | "help" | "--help" | "-h"
        ) {
            return false;
        }
    }
    true
}

/// Verified IPC peer executable context supplied when classifying a direct parent helper's
/// `KERN_PROCARGS2` argv (e.g., binding `Claude.app/Contents/Helpers/disclaimer --pgroup -- <exe>`
/// to both the actual kernel IPC peer executable and the trusted `patmat-rs` daemon binary).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerArgvContext<'a> {
    /// Canonicalized executable path of the connected kernel IPC peer (`proc_pidpath`).
    pub canonical_peer_executable: &'a Path,
    /// Canonicalized executable path of the trusted `patmat-rs` binary (e.g., the verifying
    /// daemon's own `current_exe()`). Both the kernel IPC peer and `argv[3]` (after
    /// canonicalization) MUST match this trusted executable.
    pub trusted_patmat_executable: &'a Path,
}

/// Pure classifier for `Claude.app/Contents/Helpers/disclaimer` exact 8-argument MCP launch form:
/// `[canonical_disclaimer_exe, "--pgroup", "--", <abs_patmat_rs_path>, "mcp", "--manage", "--client", "claude-desktop"]`.
///
/// Enforces:
/// - Exact `argc == 8` (rejects missing, duplicate, reordered, or extra arguments and flags such
///   as `--exec`, `--ports-only`, or `--responsible`).
/// - `argv[0]` equals the verified canonical `disclaimer` executable path.
/// - `argv[3]` is a clean absolute path (no `..`/`.` or forbidden shell/CLI basename) whose
///   canonicalized target equals the kernel IPC peer's executable AND the trusted `patmat-rs`
///   daemon binary (rejecting shell wrappers, script shims, path substitution, and untrusted peers).
/// - `argv[4..8]` are strictly `["mcp", "--manage", "--client", "claude-desktop"]`.
pub fn is_claude_disclaimer_mcp_argv_with_resolver<F>(
    canonical_disclaimer_executable: &Path,
    argv: &[&str],
    peer_ctx: &PeerArgvContext<'_>,
    mut resolve_wrapped_executable: F,
) -> bool
where
    F: FnMut(&Path) -> Option<PathBuf>,
{
    if argv.len() != 8 {
        return false;
    }
    if !canonical_disclaimer_executable.is_absolute()
        || has_parent_dir_component(canonical_disclaimer_executable)
        || canonical_disclaimer_executable
            .file_name()
            .and_then(OsStr::to_str)
            != Some("disclaimer")
    {
        return false;
    }
    if !peer_ctx.canonical_peer_executable.is_absolute()
        || has_parent_dir_component(peer_ctx.canonical_peer_executable)
        || !peer_ctx.trusted_patmat_executable.is_absolute()
        || has_parent_dir_component(peer_ctx.trusted_patmat_executable)
    {
        return false;
    }

    // Bind the kernel IPC peer to the trusted `patmat-rs` binary identity; comparing two
    // caller-chosen paths alone is insufficient to establish trust.
    if peer_ctx.canonical_peer_executable != peer_ctx.trusted_patmat_executable {
        return false;
    }
    if is_forbidden_origin_basename(peer_ctx.canonical_peer_executable).is_some() {
        return false;
    }

    // argv[0]: exact verified `disclaimer` absolute path.
    let argv0 = Path::new(argv[0]);
    if !argv0.is_absolute()
        || has_parent_dir_component(argv0)
        || argv0 != canonical_disclaimer_executable
    {
        return false;
    }

    // argv[1..3]: exact `--pgroup` `--` (rejects `--exec`, `--ports-only`, `--responsible`, etc.).
    if argv[1] != "--pgroup" || argv[2] != "--" {
        return false;
    }

    // argv[3]: clean absolute path that canonicalizes to the verified kernel IPC peer executable
    // (already bound to `trusted_patmat_executable`).
    let wrapped_raw = Path::new(argv[3]);
    if !wrapped_raw.is_absolute()
        || has_parent_dir_component(wrapped_raw)
        || is_forbidden_origin_basename(wrapped_raw).is_some()
    {
        return false;
    }
    let Some(canonical_wrapped) = resolve_wrapped_executable(wrapped_raw) else {
        return false;
    };
    if !canonical_wrapped.is_absolute()
        || has_parent_dir_component(&canonical_wrapped)
        || canonical_wrapped != peer_ctx.canonical_peer_executable
    {
        return false;
    }

    // argv[4..8]: exact `mcp --manage --client claude-desktop`.
    argv[4] == "mcp"
        && argv[5] == "--manage"
        && argv[6] == "--client"
        && argv[7] == "claude-desktop"
}

/// Classify a process's verified `argv` into a redacted [`ProcessArgvRole`], optionally supplying
/// verified IPC peer context and a wrapped-executable canonicalizer.
///
/// Raw argv is consumed in memory only and never returned, logged, or persisted.
/// Without `peer_ctx`, `disclaimer` always fails closed (`None`).
pub fn classify_process_argv_with_peer<F>(
    canonical_executable: &Path,
    argv: &[&str],
    peer_ctx: Option<&PeerArgvContext<'_>>,
    resolve_wrapped_executable: F,
) -> Option<ProcessArgvRole>
where
    F: FnMut(&Path) -> Option<PathBuf>,
{
    let file_name = canonical_executable.file_name()?.to_str()?;
    match file_name {
        "Codex (Aperitif)" => is_codex_aperitif_node_service_argv(argv)
            .then_some(ProcessArgvRole::CodexAperitifNodeService),
        "codex" => is_codex_cli_app_server_argv(argv).then_some(ProcessArgvRole::CodexCliAppServer),
        "disclaimer" => peer_ctx.and_then(|ctx| {
            is_claude_disclaimer_mcp_argv_with_resolver(
                canonical_executable,
                argv,
                ctx,
                resolve_wrapped_executable,
            )
            .then_some(ProcessArgvRole::ClaudeDisclaimerMcp)
        }),
        _ => None,
    }
}

/// Classify a process's verified `argv` into a redacted [`ProcessArgvRole`] using filesystem
/// canonicalization (`std::fs::canonicalize`) when peer-bound wrapped-executable resolution is
/// required.
pub fn classify_process_argv_with_context(
    canonical_executable: &Path,
    argv: &[&str],
    peer_ctx: Option<&PeerArgvContext<'_>>,
) -> Option<ProcessArgvRole> {
    classify_process_argv_with_peer(canonical_executable, argv, peer_ctx, |p| {
        std::fs::canonicalize(p).ok()
    })
}

/// Classify a process's verified `argv` into a redacted [`ProcessArgvRole`] without peer context.
///
/// Raw argv is consumed in memory only and never returned, logged, or persisted.
/// Peer-bound roles (such as [`ProcessArgvRole::ClaudeDisclaimerMcp`]) always return `None` here
/// because no verified IPC peer context is provided.
pub fn classify_process_argv(
    canonical_executable: &Path,
    argv: &[&str],
) -> Option<ProcessArgvRole> {
    classify_process_argv_with_peer(canonical_executable, argv, None, |_| None)
}

/// Validate universal P0-B + F4 launch-chain invariants BEFORE delegating to
/// [`DesktopProfile::evaluate_origin`].
///
/// Enforces:
/// - Daemon-sourced [`TrustedPatmatIdentity`] is valid and non-forbidden (fail closed otherwise).
/// - Direct Unix-socket IPC `chain.peer` strictly matches `trusted_peer.canonical_executable`
///   (rejecting shells, interpreters, wrong binaries, and same-name different-path executables)
///   AND, when `trusted_peer.code_cdhash` is present (mandatory on macOS), carries a valid code
///   signature with exact matching live CDHash (swapped-identity binaries fail closed even at the
///   same path).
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
    trusted_peer: &TrustedPatmatIdentity,
) -> Result<(), PatmatError> {
    let client_id = profile.client_id();
    let expected = profile.expected_identity();
    let paired_bundle = Path::new(&record.app_path);

    // F4: Fail closed if Daemon's own trusted executable identity is invalid or forbidden.
    if !trusted_peer.canonical_executable.is_absolute()
        || has_parent_dir_component(&trusted_peer.canonical_executable)
        || trusted_peer.canonical_executable.file_name().is_none()
        || is_forbidden_origin_basename(&trusted_peer.canonical_executable).is_some()
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!("trusted patmat executable identity is invalid for {client_id}"),
        )
        .with_stage("auth"));
    }
    if let Some(expected_cdhash) = trusted_peer.code_cdhash.as_deref() {
        if !is_valid_cdhash_hex(expected_cdhash) {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!("trusted patmat code identity digest is malformed for {client_id}"),
            )
            .with_stage("auth"));
        }
    }

    // F4: Uniformly verify the direct Unix-socket IPC peer across ALL 4 desktop clients BEFORE
    // any product-specific policy runs.
    if !chain.peer.canonical_executable.is_absolute()
        || has_parent_dir_component(&chain.peer.canonical_executable)
        || is_forbidden_origin_basename(&chain.peer.canonical_executable).is_some()
        || chain.peer.canonical_executable != trusted_peer.canonical_executable
    {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            format!(
                "desktop IPC peer executable for {client_id} does not match the verified patmat-rs binary"
            ),
        )
        .with_stage("auth"));
    }
    if let Some(expected_cdhash) = trusted_peer.code_cdhash.as_deref() {
        if !chain.peer.signature.valid
            || chain.peer.signature.cdhash.as_deref() != Some(expected_cdhash)
        {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "desktop IPC peer live code identity for {client_id} does not match the verified patmat-rs daemon binary"
                ),
            )
            .with_stage("auth"));
        }
    }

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

    // Reject forbidden shells / terminal hosts EVERYWHERE (never exemptable), and require every
    // intermediate to carry its own valid production code signature.
    for mid in &chain.intermediates {
        if let Some(base) = is_forbidden_shell_or_host_basename(&mid.canonical_executable) {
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

    // Reject forbidden CLI basenames EVERYWHERE (including inside .app!), EXCEPT when the entire
    // ordered intermediate chain satisfies an explicit multi-hop `AllowedIntermediateChain` in BOTH
    // the persisted record and the live profile, with an explicit per-hop exemption AND mandatory
    // argv-verified role check (ruling #184 Item 2).
    let live_policy = profile.allowed_launch_chain();
    for mid in &chain.intermediates {
        if let Some(base) = is_forbidden_origin_basename(&mid.canonical_executable) {
            let exempted_by_record = record
                .allowed_launch_chain
                .allowed_chains
                .iter()
                .any(|allowed| ordered_chain_matches(chain, allowed));
            let exempted_by_profile = live_policy
                .allowed_chains
                .iter()
                .any(|allowed| ordered_chain_matches(chain, allowed));
            if !(exempted_by_record && exempted_by_profile) {
                return Err(PatmatError::new(
                    ErrorCode::AuthDenied,
                    format!(
                        "desktop origin rejected for {client_id}: launched via forbidden shell/CLI broker ({base})"
                    ),
                )
                .with_stage("auth"));
            }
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

    if !policy.allowed_chains.is_empty() {
        if let Some(matched_chain) = policy
            .allowed_chains
            .iter()
            .find(|allowed| ordered_chain_matches(chain, allowed))
        {
            return OriginDecision::Allow {
                verified_role: matched_chain.role.clone(),
            };
        }
        if policy.allowed_helpers.is_empty() {
            return OriginDecision::Deny {
                reason: format!(
                    "launch chain ({} intermediate hop(s)) does not match any allowed ordered intermediate chain",
                    chain.intermediates.len()
                ),
            };
        }
    }

    let mut matched_roles = Vec::with_capacity(chain.intermediates.len());
    for mid in &chain.intermediates {
        if is_forbidden_origin_basename(&mid.canonical_executable).is_some() {
            return OriginDecision::Deny {
                reason: format!(
                    "disallowed shell/CLI intermediate process (pid {})",
                    mid.pid
                ),
            };
        }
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

fn hop_matches_rule(
    chain: &VerifiedChain,
    node: &VerifiedProcessNode,
    rule: &AllowedChainHopRule,
) -> bool {
    if !rule.signing_policy.is_production_trusted() {
        return false;
    }
    if is_forbidden_shell_or_host_basename(&node.canonical_executable).is_some() {
        return false;
    }
    if let Some(base) = is_forbidden_origin_basename(&node.canonical_executable) {
        if rule.exempt_forbidden_cli_basename.as_deref() != Some(base.as_str()) {
            return false;
        }
        // Any exempted CLI basename MUST enforce an explicit argv-verified role.
        if rule.required_argv_role.is_none() {
            return false;
        }
    }
    if let Some(expected_bundle_id) = &rule.bundle_id {
        if node.signature.bundle_id.as_deref() != Some(expected_bundle_id.as_str()) {
            return false;
        }
    }
    if let Some(expected_argv_role) = rule.required_argv_role {
        if node.argv_role != Some(expected_argv_role) {
            return false;
        }
    }
    node.signature.valid
        && node.signature.signing_policy == rule.signing_policy
        && node.signature.signing_id.as_deref() == Some(rule.signing_id.as_str())
        && node.signature.team_id.as_deref() == Some(rule.team_id.as_str())
        && node.in_paired_bundle
        && relative_path_matches(
            &chain.paired_app_path,
            &node.canonical_executable,
            &rule.path_match,
        )
}

fn ordered_chain_matches(chain: &VerifiedChain, allowed: &AllowedIntermediateChain) -> bool {
    if allowed.hops.is_empty() || chain.intermediates.len() != allowed.hops.len() {
        return false;
    }
    chain
        .intermediates
        .iter()
        .zip(allowed.hops.iter())
        .all(|(mid, hop)| hop_matches_rule(chain, mid, hop))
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

/// Full outcome of verified desktop origin evaluation including provenance ambiguity metadata
/// (Issue #35; ADR 0005 / Q5 / Q29).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOriginOutcome {
    pub verified_role: String,
    pub provenance_ambiguous: bool,
    pub ambiguity_reason: Option<String>,
}

/// Full P0-B + F4 + Phase 3 origin evaluation returning both the verified role and whether the
/// legal launch chain still has provenance ambiguity requiring independent local user confirmation
/// on newly added sensitive Phase 3 operations.
pub fn evaluate_origin_detailed(
    profile: &dyn DesktopProfile,
    record: &OriginRequirementRecord,
    chain: &VerifiedChain,
    trusted_peer: &TrustedPatmatIdentity,
) -> Result<VerifiedOriginOutcome, PatmatError> {
    let verified_role = evaluate_origin_with_invariants(profile, record, chain, trusted_peer)?;
    let ambiguity_reason = profile.provenance_ambiguity(chain, &verified_role);
    Ok(VerifiedOriginOutcome {
        verified_role,
        provenance_ambiguous: ambiguity_reason.is_some(),
        ambiguity_reason,
    })
}

/// Full P0-B + F4 origin evaluation:
/// 1. Enforces universal direct IPC peer executable + live code identity, kernel, timestamp,
///    containment, blacklist, and signature invariants.
/// 2. Enforces the persisted `record.allowed_launch_chain` recorded at pairing time.
/// 3. Enforces the live `profile.evaluate_origin(chain)` decision.
pub fn evaluate_origin_with_invariants(
    profile: &dyn DesktopProfile,
    record: &OriginRequirementRecord,
    chain: &VerifiedChain,
    trusted_peer: &TrustedPatmatIdentity,
) -> Result<String, PatmatError> {
    validate_chain_invariants(profile, record, chain, trusted_peer)?;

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
                allowed_chains: Vec::new(),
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
            canonical_app_path: crate::desktop::test_abs_path("/Applications/Claude.app"),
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

    const TEST_PATMAT_CDHASH: &str = "0123456789abcdef0123456789abcdef01234567";

    fn test_trusted_peer() -> TrustedPatmatIdentity {
        TrustedPatmatIdentity {
            canonical_executable: crate::desktop::test_abs_path("/Users/test/.local/bin/patmat-rs"),
            code_cdhash: Some(TEST_PATMAT_CDHASH.to_string()),
        }
    }

    fn direct_chain() -> VerifiedChain {
        VerifiedChain {
            paired_app_path: crate::desktop::test_abs_path("/Applications/Claude.app"),
            paired_bundle_id: "com.anthropic.claudefordesktop".to_string(),
            paired_team_id: "Q6L2SF6YDW".to_string(),
            peer: VerifiedProcessNode {
                pid: 300,
                ppid: 100,
                start_time_us: 3_000,
                canonical_executable: crate::desktop::test_abs_path(
                    "/Users/test/.local/bin/patmat-rs",
                ),
                in_paired_bundle: false,
                signature: VerifiedCodeSignature {
                    valid: true,
                    bundle_id: None,
                    signing_id: Some("patmat-rs".to_string()),
                    team_id: None,
                    signing_policy: SigningPolicy::Adhoc,
                    cdhash: Some(TEST_PATMAT_CDHASH.to_string()),
                    matches_paired_requirement: false,
                },
                argv_role: None,
            },
            intermediates: Vec::new(),
            anchor: Some(VerifiedProcessNode {
                pid: 100,
                ppid: 1,
                start_time_us: 1_000,
                canonical_executable: crate::desktop::test_abs_path(
                    "/Applications/Claude.app/Contents/MacOS/Claude",
                ),
                in_paired_bundle: true,
                signature: VerifiedCodeSignature {
                    valid: true,
                    bundle_id: Some("com.anthropic.claudefordesktop".to_string()),
                    signing_id: Some("com.anthropic.claudefordesktop".to_string()),
                    team_id: Some("Q6L2SF6YDW".to_string()),
                    signing_policy: SigningPolicy::AppleGenericDeveloperId,
                    cdhash: Some("abcdef0123456789".to_string()),
                    matches_paired_requirement: true,
                },
                argv_role: None,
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
        let trusted = test_trusted_peer();

        // 1. Direct verified launch succeeds.
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &direct_chain(), &trusted).unwrap(),
            "main_app_direct"
        );

        // 2. PID reuse (parent start_time_us > child start_time_us) fails closed.
        let mut reused = direct_chain();
        reused.anchor.as_mut().unwrap().start_time_us = 9_999;
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &reused, &trusted)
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
            canonical_executable: crate::desktop::test_abs_path(
                "/Applications/Claude.app/Contents/Resources/bin/codex",
            ),
            in_paired_bundle: true,
            signature: VerifiedCodeSignature {
                valid: true,
                bundle_id: None,
                signing_id: Some("com.anthropic.claudefordesktop.helper".to_string()),
                team_id: Some("Q6L2SF6YDW".to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                cdhash: None,
                matches_paired_requirement: false,
            },
            argv_role: None,
        });
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &bundled_cli, &trusted)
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
            canonical_executable: crate::desktop::test_abs_path(
                "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
            ),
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
        });
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &unsigned_helper, &trusted)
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
            canonical_executable: crate::desktop::test_abs_path(
                "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
            ),
            in_paired_bundle: true,
            signature: VerifiedCodeSignature {
                valid: true,
                bundle_id: Some("com.anthropic.claudefordesktop.helper".to_string()),
                signing_id: Some("com.anthropic.claudefordesktop.helper".to_string()),
                team_id: Some("Q6L2SF6YDW".to_string()),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                cdhash: Some("11223344".to_string()),
                matches_paired_requirement: false,
            },
            argv_role: None,
        });
        assert_eq!(
            evaluate_origin_with_invariants(&profile, &record, &good_helper, &trusted).unwrap(),
            "claude_helper"
        );

        // 6. Path-prefix spoofing (`/Applications/Claude.appEvil/...`) is NOT inside bundle!
        assert!(!path_within_bundle(
            &crate::desktop::test_abs_path("/Applications/Claude.appEvil/Contents/MacOS/Claude"),
            &crate::desktop::test_abs_path("/Applications/Claude.app"),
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
            evaluate_origin_with_invariants(&profile, &record, &same_team_other_app, &trusted)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );
    }

    #[test]
    fn f4_validate_chain_invariants_rejects_wrong_peer_paths_and_swapped_code_identity() {
        let profile = TestProfile {
            allow_direct: true,
            helpers: Vec::new(),
        };
        let record = verify_inspected_bundle(&profile, &good_bundle()).unwrap();
        let trusted = test_trusted_peer();

        // Valid peer + chain passes.
        assert!(validate_chain_invariants(&profile, &record, &direct_chain(), &trusted).is_ok());

        // 1. Shell, interpreter, wrong binary, and same-name different-path peers MUST fail.
        for bad_peer in [
            "/bin/zsh",
            "/bin/sh",
            "/usr/bin/python3",
            "/opt/homebrew/bin/node",
            "/usr/bin/curl",
            "/tmp/evil/patmat-rs",
            "/Users/test/.local/bin/patmat",
        ] {
            let mut chain = direct_chain();
            chain.peer.canonical_executable = crate::desktop::test_abs_path(bad_peer);
            assert_eq!(
                validate_chain_invariants(&profile, &record, &chain, &trusted)
                    .unwrap_err()
                    .code,
                ErrorCode::AuthDenied,
                "wrong peer executable `{bad_peer}` must fail closed"
            );
        }

        // 2. Exact matching path string with swapped CDHash, missing CDHash, or invalid signature
        //    MUST fail closed (path string alone is insufficient).
        let mut swapped_cdhash = direct_chain();
        swapped_cdhash.peer.signature.cdhash =
            Some("ffffffffffffffffffffffffffffffffffffffff".to_string());
        assert_eq!(
            validate_chain_invariants(&profile, &record, &swapped_cdhash, &trusted)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        let mut missing_cdhash = direct_chain();
        missing_cdhash.peer.signature.cdhash = None;
        assert_eq!(
            validate_chain_invariants(&profile, &record, &missing_cdhash, &trusted)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        let mut invalid_peer_sig = direct_chain();
        invalid_peer_sig.peer.signature.valid = false;
        assert_eq!(
            validate_chain_invariants(&profile, &record, &invalid_peer_sig, &trusted)
                .unwrap_err()
                .code,
            ErrorCode::AuthDenied
        );

        // 3. Invalid or forbidden trusted identity MUST fail closed.
        for bad_trusted in [
            TrustedPatmatIdentity {
                canonical_executable: PathBuf::from("patmat-rs"),
                code_cdhash: Some(TEST_PATMAT_CDHASH.to_string()),
            },
            TrustedPatmatIdentity {
                canonical_executable: crate::desktop::test_abs_path("/bin/zsh"),
                code_cdhash: Some(TEST_PATMAT_CDHASH.to_string()),
            },
            TrustedPatmatIdentity {
                canonical_executable: crate::desktop::test_abs_path(
                    "/Users/test/.local/bin/patmat-rs",
                ),
                code_cdhash: Some("not-hex".to_string()),
            },
        ] {
            assert_eq!(
                validate_chain_invariants(&profile, &record, &direct_chain(), &bad_trusted)
                    .unwrap_err()
                    .code,
                ErrorCode::AuthDenied
            );
        }
    }

    #[test]
    fn numeric_version_matcher_rejects_traversal_non_numeric_and_multi_segment() {
        let app_buf = crate::desktop::test_abs_path("/Applications/ChatGPT.app");
        let app = app_buf.as_path();
        let matcher = RelativePathMatch::SingleNumericVersion {
            prefix: "Contents/Frameworks/Codex Framework.framework/Versions".to_string(),
            suffix: "Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)".to_string(),
        };

        assert!(relative_path_matches(
            app,
            &app.join("Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)"),
            &matcher,
        ));
        assert!(relative_path_matches(
            app,
            &app.join("Contents/Frameworks/Codex Framework.framework/Versions/160.1.0.2/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)"),
            &matcher,
        ));

        for bad_ver in [
            "Current",
            "..",
            ".",
            "159.0-beta",
            "159.0..1",
            ".159.0",
            "159.0.",
            "159.0/extra",
            "159.0/../../Evil",
            "",
        ] {
            let candidate = app.join(format!(
                "Contents/Frameworks/Codex Framework.framework/Versions/{bad_ver}/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)"
            ));
            assert!(
                !relative_path_matches(app, &candidate, &matcher),
                "bad version `{bad_ver}` must be rejected"
            );
        }
    }

    #[test]
    fn codex_argv_classifiers_enforce_strict_subcommand_and_aperitif_utility_role() {
        // Real observed Aperitif NodeService argv (PID 15848).
        assert!(is_codex_aperitif_node_service_argv(&[
            "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)",
            "--type=utility",
            "--utility-sub-type=node.mojom.NodeService",
            "--lang=zh-CN",
            "--service-sandbox-type=none",
        ]));

        // Reject other Aperitif roles, missing flags, conflicting flags, or post-`--` spoofing.
        for bad in [
            &["Codex (Aperitif)", "--type=gpu-process"][..],
            &[
                "Codex (Aperitif)",
                "--type=utility",
                "--utility-sub-type=network.mojom.NetworkService",
            ][..],
            &[
                "Codex (Aperitif)",
                "--type=utility",
                "--utility-sub-type=storage.mojom.StorageService",
            ][..],
            &["Codex (Aperitif)", "--type=utility"][..],
            &[
                "Codex (Aperitif)",
                "--utility-sub-type=node.mojom.NodeService",
            ][..],
            &[
                "Codex (Aperitif)",
                "--type=gpu-process",
                "--type=utility",
                "--utility-sub-type=node.mojom.NodeService",
            ][..],
            &[
                "Codex (Aperitif)",
                "--type=utility",
                "--utility-sub-type=network.mojom.NetworkService",
                "--utility-sub-type=node.mojom.NodeService",
            ][..],
            &[
                "Codex (Aperitif)",
                "--",
                "--type=utility",
                "--utility-sub-type=node.mojom.NodeService",
            ][..],
        ] {
            assert!(
                !is_codex_aperitif_node_service_argv(bad),
                "Aperitif argv should be rejected: {bad:?}"
            );
        }

        // Real observed CodexCLI.app app-server argv (PID 15924).
        assert!(is_codex_cli_app_server_argv(&[
            "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
            "-c",
            "features.code_mode_host=true",
            "app-server",
            "--analytics-default-enabled",
            "-c",
            "features.statsig_gates=true",
        ]));
        assert!(is_codex_cli_app_server_argv(&[
            "codex",
            "--config=features.code_mode_host=true",
            "--enable",
            "foo",
            "app-server",
        ]));
        assert!(is_codex_cli_app_server_argv(&["codex", "app-server"]));

        // Reject exec-server (PID 16328), `-c x=app-server exec`, `--` spoofing, unknown flags, etc.
        for bad in [
            &[
                "codex",
                "-c",
                "features.statsig_gates=true",
                "-c",
                "forced_login_method=\"chatgpt\"",
                "exec-server",
                "--concurrent-requests",
                "32",
            ][..],
            &["codex", "-c", "x=app-server", "exec", "hello"][..],
            &["codex", "-c", "app-server"][..],
            &["codex", "--config=x=app-server", "exec"][..],
            &["codex", "-cx=app-server", "exec"][..],
            &["codex", "--model", "app-server", "review"][..],
            &["codex", "--", "app-server"][..],
            &["codex", "exec", "app-server"][..],
            &["codex", "--unknown-flag", "app-server"][..],
            &["codex", "-i", "foo.png", "app-server"][..],
            &["codex", "app-server", "proxy"][..],
            &["codex", "app-server", "daemon"][..],
            &["codex", "app-server", "generate-ts"][..],
            &["codex", "app-server", "--help"][..],
            &["codex", "--no-daemon"][..],
            &["codex"][..],
        ] {
            assert!(
                !is_codex_cli_app_server_argv(bad),
                "CodexCLI argv should be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn claude_disclaimer_argv_enforces_exact_eight_args_and_trusted_peer_binding() {
        let disclaimer_str =
            crate::desktop::test_abs_str("/Applications/Claude.app/Contents/Helpers/disclaimer");
        let trusted_str =
            crate::desktop::test_abs_str("/Users/test/pat-mat/target/release/patmat-rs");
        let symlink_patmat_str = crate::desktop::test_abs_str("/Users/test/.local/bin/patmat-rs");
        let rogue_str = crate::desktop::test_abs_str("/tmp/rogue-mcp");
        let script_wrapper_str = crate::desktop::test_abs_str("/Users/test/.local/bin/patmat");
        let script_target_path =
            crate::desktop::test_abs_path("/Users/test/pat-mat/scripts/patmat");
        let tmp_disclaimer_str = crate::desktop::test_abs_str("/tmp/disclaimer");
        let traversal_str =
            crate::desktop::test_abs_str("/Users/test/pat-mat/target/release/../release/patmat-rs");
        let bin_sh_str = crate::desktop::test_abs_str("/bin/sh");
        let other_patmat_str = crate::desktop::test_abs_str("/Users/test/other/patmat-rs");

        let disclaimer_exe = Path::new(&disclaimer_str);
        let trusted_patmat = Path::new(&trusted_str);
        let peer_ctx = PeerArgvContext {
            canonical_peer_executable: trusted_patmat,
            trusted_patmat_executable: trusted_patmat,
        };
        let identity_resolver = |p: &Path| Some(p.to_path_buf());

        let exact_valid = [
            disclaimer_str.as_str(),
            "--pgroup",
            "--",
            trusted_str.as_str(),
            "mcp",
            "--manage",
            "--client",
            "claude-desktop",
        ];

        // 1. Positive: exact 8 args with verified peer == trusted patmat-rs.
        assert_eq!(
            classify_process_argv_with_peer(
                disclaimer_exe,
                &exact_valid,
                Some(&peer_ctx),
                identity_resolver,
            ),
            Some(ProcessArgvRole::ClaudeDisclaimerMcp)
        );

        // 2. Positive: `argv[3]` is an absolute symlink that canonicalizes to the verified peer.
        let symlink_valid = [
            disclaimer_str.as_str(),
            "--pgroup",
            "--",
            symlink_patmat_str.as_str(),
            "mcp",
            "--manage",
            "--client",
            "claude-desktop",
        ];
        assert_eq!(
            classify_process_argv_with_peer(disclaimer_exe, &symlink_valid, Some(&peer_ctx), |p| {
                if p == Path::new(&symlink_patmat_str) {
                    Some(trusted_patmat.to_path_buf())
                } else {
                    Some(p.to_path_buf())
                }
            },),
            Some(ProcessArgvRole::ClaudeDisclaimerMcp)
        );

        // 3. Negative: calling `classify_process_argv` WITHOUT peer context MUST fail closed.
        assert_eq!(classify_process_argv(disclaimer_exe, &exact_valid), None);

        // 4. Negative: caller-chosen peer matching `argv[3]` but NOT matching `trusted_patmat_executable`
        //    (e.g. a rogue binary speaking IPC) MUST be rejected!
        let rogue_bin = Path::new(&rogue_str);
        let rogue_ctx = PeerArgvContext {
            canonical_peer_executable: rogue_bin,
            trusted_patmat_executable: trusted_patmat,
        };
        let rogue_argv = [
            disclaimer_str.as_str(),
            "--pgroup",
            "--",
            rogue_str.as_str(),
            "mcp",
            "--manage",
            "--client",
            "claude-desktop",
        ];
        assert_eq!(
            classify_process_argv_with_peer(
                disclaimer_exe,
                &rogue_argv,
                Some(&rogue_ctx),
                identity_resolver,
            ),
            None
        );

        // 5. Negative: shell wrapper script (`scripts/patmat`) where canonicalize(argv[3]) != peer.
        let script_wrapper_argv = [
            disclaimer_str.as_str(),
            "--pgroup",
            "--",
            script_wrapper_str.as_str(),
            "mcp",
            "--manage",
            "--client",
            "claude-desktop",
        ];
        assert_eq!(
            classify_process_argv_with_peer(
                disclaimer_exe,
                &script_wrapper_argv,
                Some(&peer_ctx),
                |p| {
                    if p == Path::new(&script_wrapper_str) {
                        Some(script_target_path.clone())
                    } else {
                        Some(p.to_path_buf())
                    }
                },
            ),
            None
        );

        // 6. Negative: uncanonicalizable `argv[3]` fails closed.
        assert_eq!(
            classify_process_argv_with_peer(disclaimer_exe, &exact_valid, Some(&peer_ctx), |_| {
                None
            }),
            None
        );

        // 7. Negative: disallowed modes (`--exec`, `--ports-only`, `--responsible`), extra/missing/
        //    reordered/duplicate flags, wrong argv[0], shells, wrong client, wrong peer path.
        for bad in [
            // Disallowed disclaimer flags
            &[
                disclaimer_str.as_str(),
                "--exec",
                "--",
                trusted_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
            &[
                disclaimer_str.as_str(),
                "--ports-only",
                "--",
                trusted_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
            &[
                disclaimer_str.as_str(),
                "--responsible",
                "--",
                trusted_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
            &[
                disclaimer_str.as_str(),
                "--pgroup",
                "--responsible",
                "--",
                trusted_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
            &[
                disclaimer_str.as_str(),
                "--pgroup",
                "--pgroup",
                "--",
                trusted_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
            // Missing `--` or extra trailing argument
            &[
                disclaimer_str.as_str(),
                "--pgroup",
                trusted_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
            &[
                disclaimer_str.as_str(),
                "--pgroup",
                "--",
                trusted_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
                "--extra",
            ][..],
            // Reordered patmat flags
            &[
                disclaimer_str.as_str(),
                "--pgroup",
                "--",
                trusted_str.as_str(),
                "mcp",
                "--client",
                "claude-desktop",
                "--manage",
            ][..],
            // Wrong client ID
            &[
                disclaimer_str.as_str(),
                "--pgroup",
                "--",
                trusted_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "codex-desktop",
            ][..],
            // Relative or mismatched argv[0]
            &[
                "disclaimer",
                "--pgroup",
                "--",
                trusted_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
            &[
                tmp_disclaimer_str.as_str(),
                "--pgroup",
                "--",
                trusted_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
            // Relative or traversal argv[3]
            &[
                disclaimer_str.as_str(),
                "--pgroup",
                "--",
                "patmat-rs",
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
            &[
                disclaimer_str.as_str(),
                "--pgroup",
                "--",
                traversal_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
            // Shell or different executable in argv[3]
            &[
                disclaimer_str.as_str(),
                "--pgroup",
                "--",
                bin_sh_str.as_str(),
                "-c",
                "patmat-rs mcp --manage --client claude-desktop",
                "x",
                "y",
            ][..],
            &[
                disclaimer_str.as_str(),
                "--pgroup",
                "--",
                other_patmat_str.as_str(),
                "mcp",
                "--manage",
                "--client",
                "claude-desktop",
            ][..],
        ] {
            assert_eq!(
                classify_process_argv_with_peer(
                    disclaimer_exe,
                    bad,
                    Some(&peer_ctx),
                    identity_resolver,
                ),
                None,
                "disclaimer argv must be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn codex_argv_classifiers_reject_empty_argv0_and_stored_record_rejects_mismatched_version() {
        assert!(!is_codex_cli_app_server_argv(&["", "app-server"]));
        assert!(!is_codex_cli_app_server_argv(&[
            "",
            "-c",
            "features.x=true",
            "app-server"
        ]));
        assert!(!is_codex_aperitif_node_service_argv(&[
            "",
            "--type=utility",
            "--utility-sub-type=node.mojom.NodeService",
        ]));

        let profile = TestProfile {
            allow_direct: true,
            helpers: Vec::new(),
        };
        let mut future_record = verify_inspected_bundle(&profile, &good_bundle()).unwrap();
        future_record.version = ORIGIN_RECORD_VERSION + 1;
        let raw = serde_json::to_string(&future_record).unwrap();
        let err = verify_stored_origin_record(&profile, &raw).unwrap_err();
        assert_eq!(err.code, ErrorCode::AuthDenied);
    }
}
