//! Antigravity Desktop (`antigravity-desktop`) profile — exclusively owned by Issue #16.
//!
//! Verified identity & launch chain (observed read-only on `/Applications/Antigravity.app` 2.40.0):
//! - Main bundle: `com.google.antigravity`, Team ID `EQHXZ8M8AV` (`AppleGenericDeveloperId`),
//!   executable `Contents/MacOS/Antigravity`.
//! - MCP host intermediate: `Contents/Resources/bin/language_server` (hardened runtime Mach-O,
//!   `kSecCodeInfoIdentifier = "language_server"`, Team ID `EQHXZ8M8AV`, direct child of
//!   `Contents/MacOS/Antigravity`).
//! - Shared config layout: `~/.gemini/antigravity/mcp_config.json` -> `~/.gemini/config/mcp_config.json`
//!   (shared with `agy` CLI, which has `kSecCodeInfoIdentifier = "cli"`, Team ID `EQHXZ8M8AV`,
//!   and lives outside `/Applications/Antigravity.app`).
//!
//! Security guarantees (ruling #83 Parts 1 & 2):
//! - Only the exact single-hop chain
//!   `patmat-rs -> Contents/Resources/bin/language_server -> Contents/MacOS/Antigravity`
//!   is authorized. Direct launch, multi-hop chains, `Antigravity Helper*.app`, other
//!   `Contents/Resources/bin/*` helpers, unsigned/ad-hoc binaries, and `agy` CLI (even though
//!   signed by the same Google Team ID `EQHXZ8M8AV`) all fail closed.
//! - Zero credentials are ever written into `mcp_config.json`; symlink targets and unrelated
//!   `mcpServers` entries are always preserved.
//! - Per P0-C, `conversation_key` always returns `ConversationKey::ConnectionLocal`.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::desktop::profile::{
    AllowedHelperRule, AllowedLaunchChain, ConversationKey, DesktopProfile, ExpectedIdentity,
    OriginDecision, SigningPolicy,
};
use crate::desktop::provenance::{
    VerifiedChain, evaluate_against_allowed_chain, is_forbidden_origin_basename,
};
use crate::desktop::registration::{
    ConfigIsolation, MANAGEMENT_SERVER_NAME, RegistrationFormat, RegistrationPlan, management_args,
    merge_json_mcp_server_entry, remove_json_mcp_server_entry, render_json_mcp_servers_snippet,
};

/// Canonical management client ID for Antigravity Desktop.
pub const CLIENT_ID: &str = "antigravity-desktop";
/// Human-readable product display name.
pub const DISPLAY_NAME: &str = "Antigravity Desktop";
/// Expected `CFBundleIdentifier` and main-app `kSecCodeInfoIdentifier`.
pub const BUNDLE_ID: &str = "com.google.antigravity";
/// Expected Apple Developer Team ID (`Google LLC`).
pub const TEAM_ID: &str = "EQHXZ8M8AV";
/// Expected canonical main executable relative to the paired `.app` bundle root.
pub const MAIN_EXECUTABLE_RELATIVE_PATH: &str = "Contents/MacOS/Antigravity";
/// Verified role name for the Antigravity Desktop MCP host helper.
pub const LANGUAGE_SERVER_ROLE: &str = "language_server";
/// Expected `kSecCodeInfoIdentifier` on `language_server`.
pub const LANGUAGE_SERVER_SIGNING_ID: &str = "language_server";
/// Expected canonical path of `language_server` relative to the paired `.app` bundle root.
pub const LANGUAGE_SERVER_RELATIVE_PATH: &str = "Contents/Resources/bin/language_server";
/// Policy version for the implemented Antigravity Desktop launch-chain policy.
pub const LAUNCH_CHAIN_POLICY_VERSION: u32 = 1;
/// Relative path under `$HOME` read by Antigravity Desktop (typically a symlink to the shared file).
pub const DESKTOP_MCP_CONFIG_REL: &str = ".gemini/antigravity/mcp_config.json";
/// Relative path under `$HOME` shared with `agy` CLI.
pub const SHARED_MCP_CONFIG_REL: &str = ".gemini/config/mcp_config.json";

pub struct AntigravityDesktopProfile;

pub static PROFILE: AntigravityDesktopProfile = AntigravityDesktopProfile;

impl DesktopProfile for AntigravityDesktopProfile {
    fn client_id(&self) -> &'static str {
        CLIENT_ID
    }

    fn display_name(&self) -> &'static str {
        DISPLAY_NAME
    }

    fn expected_identity(&self) -> ExpectedIdentity {
        ExpectedIdentity {
            bundle_id: BUNDLE_ID,
            signing_id: BUNDLE_ID,
            team_id: TEAM_ID,
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
        }
    }

    fn allowed_launch_chain(&self) -> AllowedLaunchChain {
        AllowedLaunchChain {
            policy_version: LAUNCH_CHAIN_POLICY_VERSION,
            allow_direct_launch: false,
            allowed_helpers: vec![AllowedHelperRule {
                role: LANGUAGE_SERVER_ROLE.to_string(),
                signing_id: LANGUAGE_SERVER_SIGNING_ID.to_string(),
                team_id: TEAM_ID.to_string(),
                signing_policy: SigningPolicy::AppleGenericDeveloperId,
                relative_executable_path: LANGUAGE_SERVER_RELATIVE_PATH.to_string(),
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
            format: RegistrationFormat::JsonMcpServers,
            isolation: ConfigIsolation::SharedWithCli {
                shared_config_path: "~/.gemini/config/mcp_config.json".to_string(),
                shared_cli_name: "agy".to_string(),
                safe_to_suggest_shared_write: true,
            },
            snippet: render_json_mcp_servers_snippet(executable, self.client_id()),
            reload_instructions: concat!(
                "Pair first with `patmat manage pair antigravity-desktop --app \"/Applications/Antigravity.app\"`, ",
                "back up ~/.gemini/config/mcp_config.json (preserving the ~/.gemini/antigravity/mcp_config.json ",
                "symlink and all unrelated `mcpServers`; never embed credentials in the JSON), ",
                "and manually merge ONLY the credential-free `patmat-manage` entry into the resolved target file ",
                "(suggestion only — `patmat` never auto-writes shared config; verified for the single-hop `language_server` ",
                "policy where plain `agy` CLI fails closed with `tools/list -> []` and `auth_denied`). ",
                "Then restart Antigravity Desktop so `language_server` starts `patmat-manage`."
            )
            .to_string(),
            disable_instructions: concat!(
                "Remove ONLY `patmat-manage` from the resolved target of ~/.gemini/antigravity/mcp_config.json ",
                "(preserving the symlink and all unrelated `mcpServers`), restart Antigravity Desktop, ",
                "and run `patmat manage revoke antigravity-desktop`. ",
                "Historical asks remain readable via `patmat manage result <ask-id>`."
            )
            .to_string(),
        }
    }

    fn evaluate_origin(&self, chain: &VerifiedChain) -> OriginDecision {
        if chain.truncated {
            return OriginDecision::Deny {
                reason: "antigravity-desktop launch chain was truncated or unreadable".to_string(),
            };
        }

        let Some(anchor) = &chain.anchor else {
            return OriginDecision::Deny {
                reason: "antigravity-desktop launch chain has no verified main-app anchor"
                    .to_string(),
            };
        };

        let expected = self.expected_identity();
        let expected_anchor_exe = chain.paired_app_path.join(MAIN_EXECUTABLE_RELATIVE_PATH);
        if !anchor.in_paired_bundle
            || anchor.canonical_executable != expected_anchor_exe
            || !anchor.signature.valid
            || !anchor.signature.matches_paired_requirement
            || anchor.signature.signing_policy != expected.signing_policy
            || anchor.signature.signing_id.as_deref() != Some(expected.signing_id)
            || anchor.signature.team_id.as_deref() != Some(expected.team_id)
        {
            return OriginDecision::Deny {
                reason: format!(
                    "antigravity-desktop anchor must be signed {} ({}) at {}",
                    expected.signing_id, expected.team_id, MAIN_EXECUTABLE_RELATIVE_PATH
                ),
            };
        }

        if chain.intermediates.is_empty() {
            return OriginDecision::Deny {
                reason: format!(
                    "antigravity-desktop requires MCP launch via {LANGUAGE_SERVER_RELATIVE_PATH} (direct launch denied)"
                ),
            };
        }
        if chain.intermediates.len() != 1 {
            return OriginDecision::Deny {
                reason: format!(
                    "antigravity-desktop requires a single {LANGUAGE_SERVER_ROLE} intermediate hop, got {}",
                    chain.intermediates.len()
                ),
            };
        }

        let mid = &chain.intermediates[0];
        if let Some(forbidden) = is_forbidden_origin_basename(&mid.canonical_executable) {
            return OriginDecision::Deny {
                reason: format!(
                    "antigravity-desktop rejected forbidden shell/CLI intermediate ({forbidden})"
                ),
            };
        }

        evaluate_against_allowed_chain(chain, &self.allowed_launch_chain())
    }

    fn conversation_key(&self, _meta: &Value) -> ConversationKey {
        ConversationKey::ConnectionLocal
    }
}

/// Resolution result for Antigravity Desktop's `mcp_config.json` under a given `HOME`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAntigravityConfig {
    /// Entry path checked by Antigravity Desktop (`<home>/.gemini/antigravity/mcp_config.json`).
    pub entry_path: PathBuf,
    /// Actual file path to read/update so an existing symlink at `entry_path` is never replaced.
    pub resolved_target_path: PathBuf,
    /// True iff `entry_path` is currently a symbolic link.
    pub entry_is_symlink: bool,
    /// Raw link target of `entry_path` when `entry_is_symlink` is true.
    pub symlink_target: Option<PathBuf>,
}

/// Preview or post-mutation summary for symlink-preserving Antigravity `mcp_config.json` updates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntigravityConfigPreview {
    pub resolved: ResolvedAntigravityConfig,
    /// Names of unrelated `mcpServers` entries preserved verbatim.
    pub preserved_servers: Vec<String>,
    /// Resulting JSON document (guaranteed free of credential material).
    pub resulting_doc: Value,
}

/// Inspect `<home>/.gemini/antigravity/mcp_config.json` without mutating the filesystem, resolving
/// any symlink to its concrete target file so updates never clobber the symlink.
pub fn resolve_antigravity_config_target(
    home_dir: &Path,
) -> Result<ResolvedAntigravityConfig, String> {
    let entry_path = home_dir.join(DESKTOP_MCP_CONFIG_REL);
    match fs::symlink_metadata(&entry_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let raw_target = fs::read_link(&entry_path)
                .map_err(|e| format!("failed to read symlink {}: {e}", entry_path.display()))?;
            let resolved_target_path = match fs::canonicalize(&entry_path) {
                Ok(canon) => {
                    if canon.is_dir() {
                        return Err(format!(
                            "Antigravity MCP config symlink {} resolves to a directory ({})",
                            entry_path.display(),
                            canon.display()
                        ));
                    }
                    canon
                }
                Err(_) => {
                    // Dangling symlink (e.g. ~/.gemini/config/mcp_config.json does not exist yet):
                    // resolve relative to the symlink's parent directory without unlinking it.
                    let joined = if raw_target.is_absolute() {
                        raw_target.clone()
                    } else {
                        entry_path.parent().unwrap_or(home_dir).join(&raw_target)
                    };
                    if let Some(parent) = joined.parent() {
                        if let Ok(canon_parent) = fs::canonicalize(parent) {
                            if let Some(name) = joined.file_name() {
                                canon_parent.join(name)
                            } else {
                                joined
                            }
                        } else {
                            joined
                        }
                    } else {
                        joined
                    }
                }
            };
            Ok(ResolvedAntigravityConfig {
                entry_path,
                resolved_target_path,
                entry_is_symlink: true,
                symlink_target: Some(raw_target),
            })
        }
        Ok(meta) if meta.is_dir() => Err(format!(
            "Antigravity MCP config path {} is a directory, expected a JSON file",
            entry_path.display()
        )),
        Ok(_) => Ok(ResolvedAntigravityConfig {
            resolved_target_path: entry_path.clone(),
            entry_path,
            entry_is_symlink: false,
            symlink_target: None,
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // If only the shared config exists, target it; otherwise default to the desktop path.
            let shared_path = home_dir.join(SHARED_MCP_CONFIG_REL);
            let resolved_target_path = if shared_path.exists() {
                fs::canonicalize(&shared_path).unwrap_or(shared_path)
            } else {
                entry_path.clone()
            };
            Ok(ResolvedAntigravityConfig {
                entry_path,
                resolved_target_path,
                entry_is_symlink: false,
                symlink_target: None,
            })
        }
        Err(e) => Err(format!("failed to inspect {}: {e}", entry_path.display())),
    }
}

fn read_existing_json_doc(path: &Path) -> Result<(Value, Option<u32>), String> {
    match fs::read_to_string(path) {
        Ok(raw) => {
            #[cfg(unix)]
            let mode = fs::metadata(path)
                .ok()
                .map(|m| m.permissions().mode() & 0o777);
            #[cfg(not(unix))]
            let mode: Option<u32> = None;
            if raw.trim().is_empty() {
                return Ok((Value::Object(Default::default()), mode));
            }
            let doc: Value = serde_json::from_str(&raw).map_err(|e| {
                format!(
                    "refusing to modify malformed JSON in {}: {e}",
                    path.display()
                )
            })?;
            Ok((doc, mode))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok((Value::Object(Default::default()), None))
        }
        Err(e) => Err(format!("failed to read {}: {e}", path.display())),
    }
}

fn collect_preserved_servers(doc: &Value) -> Vec<String> {
    let mut names: Vec<String> = doc
        .get("mcpServers")
        .and_then(Value::as_object)
        .map(|m| {
            m.keys()
                .filter(|k| k.as_str() != MANAGEMENT_SERVER_NAME)
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn assert_patmat_manage_entry_is_credential_free(doc: &Value) -> Result<(), String> {
    let Some(entry) = doc
        .get("mcpServers")
        .and_then(|s| s.get(MANAGEMENT_SERVER_NAME))
    else {
        return Ok(());
    };
    let serialized = serde_json::to_string(entry)
        .map_err(|e| format!("failed to serialize patmat-manage entry: {e}"))?;
    let lower = serialized.to_ascii_lowercase();
    for forbidden in ["token", "credential", "secret", "password", "bearer"] {
        if lower.contains(forbidden) {
            return Err(format!(
                "patmat-manage entry must never contain credential material ({forbidden})"
            ));
        }
    }
    Ok(())
}

fn atomic_write_target_preserving_mode(
    target_path: &Path,
    content: &str,
    existing_mode: Option<u32>,
) -> Result<(), String> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let parent = target_path.parent().ok_or_else(|| {
        format!(
            "target path {} has no parent directory",
            target_path.display()
        )
    })?;
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mcp_config.json");
    atomic_write_target_preserving_mode_with_candidates(
        target_path,
        content,
        existing_mode,
        |attempt| parent.join(format!(".{file_name}.patmat-tmp-{pid}-{nanos:x}-{attempt}")),
    )
}

fn atomic_write_target_preserving_mode_with_candidates<F>(
    target_path: &Path,
    content: &str,
    existing_mode: Option<u32>,
    mut candidate_for_attempt: F,
) -> Result<(), String>
where
    F: FnMut(u32) -> PathBuf,
{
    use std::io::Write;

    let parent = target_path.parent().ok_or_else(|| {
        format!(
            "target path {} has no parent directory",
            target_path.display()
        )
    })?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;

    // S7 / FIX-14: Create an exclusive, unpredictable same-directory temp file, write+sync+close,
    // and atomically replace `target_path` WITHOUT ever pre-deleting `target_path` on Windows.
    let mut tmp_path = None;
    let mut tmp_file = None;
    for attempt in 0u32..16 {
        let cand = candidate_for_attempt(attempt);
        #[cfg(unix)]
        let open_res = {
            use std::os::unix::fs::OpenOptionsExt;
            let mode = existing_mode.unwrap_or(0o600);
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&cand)
        };
        #[cfg(windows)]
        let open_res = {
            let _ = existing_mode;
            crate::sys_windows::open_private_file_windows(&cand, false, true, false, true, false)
        };
        #[cfg(not(any(unix, windows)))]
        let open_res = {
            let _ = existing_mode;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&cand)
        };
        match open_res {
            Ok(f) => {
                tmp_path = Some(cand);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create temp config {}: {e}",
                    cand.display()
                ));
            }
        }
    }
    let (Some(tmp_path), Some(mut f)) = (tmp_path, tmp_file) else {
        return Err(format!(
            "failed to allocate unique temp config path beside {}",
            target_path.display()
        ));
    };

    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp config {}: {e}",
            tmp_path.display()
        ));
    }
    drop(f);

    #[cfg(unix)]
    {
        let mode = existing_mode.unwrap_or(0o600);
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to set permissions on {}: {e}",
                tmp_path.display()
            ));
        }
    }

    #[cfg(windows)]
    let replace_res = crate::sys_windows::replace_file_atomic_windows(&tmp_path, target_path);
    #[cfg(not(windows))]
    let replace_res = fs::rename(&tmp_path, target_path);

    if let Err(e) = replace_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to replace {}: {e}", target_path.display()));
    }
    Ok(())
}

/// Preview adding `patmat-manage` to Antigravity Desktop's `mcp_config.json` under `home_dir`
/// without making any filesystem writes.
pub fn preview_antigravity_registration(
    home_dir: &Path,
    executable: &Path,
) -> Result<AntigravityConfigPreview, String> {
    if !executable.is_absolute() {
        return Err(format!(
            "Antigravity registration executable must be an absolute path, got {}",
            executable.display()
        ));
    }
    let resolved = resolve_antigravity_config_target(home_dir)?;
    let (existing_doc, _mode) = read_existing_json_doc(&resolved.resolved_target_path)?;
    let preserved_servers = collect_preserved_servers(&existing_doc);
    let resulting_doc = merge_json_mcp_server_entry(&existing_doc, executable, CLIENT_ID)?;
    assert_patmat_manage_entry_is_credential_free(&resulting_doc)?;
    Ok(AntigravityConfigPreview {
        resolved,
        preserved_servers,
        resulting_doc,
    })
}

/// Apply `patmat-manage` registration to the resolved target of Antigravity Desktop's
/// `mcp_config.json` under `home_dir`, preserving any symlink at `~/.gemini/antigravity/mcp_config.json`,
/// original file permissions, unrelated top-level keys, and unrelated `mcpServers`.
pub fn apply_antigravity_registration(
    home_dir: &Path,
    executable: &Path,
) -> Result<AntigravityConfigPreview, String> {
    if !executable.is_absolute() {
        return Err(format!(
            "Antigravity registration executable must be an absolute path, got {}",
            executable.display()
        ));
    }
    let resolved = resolve_antigravity_config_target(home_dir)?;
    let (existing_doc, existing_mode) = read_existing_json_doc(&resolved.resolved_target_path)?;
    let preserved_servers = collect_preserved_servers(&existing_doc);
    let resulting_doc = merge_json_mcp_server_entry(&existing_doc, executable, CLIENT_ID)?;
    assert_patmat_manage_entry_is_credential_free(&resulting_doc)?;

    let mut rendered = serde_json::to_string_pretty(&resulting_doc)
        .map_err(|e| format!("failed to render JSON config: {e}"))?;
    rendered.push('\n');
    atomic_write_target_preserving_mode(&resolved.resolved_target_path, &rendered, existing_mode)?;

    Ok(AntigravityConfigPreview {
        resolved,
        preserved_servers,
        resulting_doc,
    })
}

/// Remove ONLY `patmat-manage` from the resolved target of Antigravity Desktop's `mcp_config.json`
/// under `home_dir`, preserving any symlink, unrelated top-level keys, and unrelated `mcpServers`.
pub fn remove_antigravity_registration(
    home_dir: &Path,
) -> Result<AntigravityConfigPreview, String> {
    let resolved = resolve_antigravity_config_target(home_dir)?;
    let (existing_doc, existing_mode) = read_existing_json_doc(&resolved.resolved_target_path)?;
    let preserved_servers = collect_preserved_servers(&existing_doc);
    let resulting_doc = remove_json_mcp_server_entry(&existing_doc)?;

    if resolved.resolved_target_path.exists() {
        let mut rendered = serde_json::to_string_pretty(&resulting_doc)
            .map_err(|e| format!("failed to render JSON config: {e}"))?;
        rendered.push('\n');
        atomic_write_target_preserving_mode(
            &resolved.resolved_target_path,
            &rendered,
            existing_mode,
        )?;
    }

    Ok(AntigravityConfigPreview {
        resolved,
        preserved_servers,
        resulting_doc,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use serde_json::json;
    use tempfile::TempDir;

    use super::*;
    use crate::desktop::provenance::{
        InspectedBundle, TrustedPatmatIdentity, VerifiedCodeSignature, VerifiedProcessNode,
        evaluate_origin_with_invariants, verify_inspected_bundle,
    };
    use crate::desktop::registration::validate_registration_plan;

    fn antigravity_bundle() -> InspectedBundle {
        let expected = PROFILE.expected_identity();
        InspectedBundle {
            canonical_app_path: PathBuf::from("/Applications/Antigravity.app"),
            bundle_id: Some(expected.bundle_id.to_string()),
            signing_id: Some(expected.signing_id.to_string()),
            team_id: Some(expected.team_id.to_string()),
            signing_policy: expected.signing_policy,
            designated_requirement: expected.security_requirement().unwrap(),
            signature_valid: true,
            cdhash: Some("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4".to_string()),
            test_mode_mock: false,
        }
    }

    fn make_sig(signing_id: &str, team_id: &str, matches_req: bool) -> VerifiedCodeSignature {
        VerifiedCodeSignature {
            valid: true,
            bundle_id: None,
            signing_id: Some(signing_id.to_string()),
            team_id: Some(team_id.to_string()),
            signing_policy: SigningPolicy::AppleGenericDeveloperId,
            cdhash: Some("11223344556677889900aabbccddeeff11223344".to_string()),
            matches_paired_requirement: matches_req,
        }
    }

    const TEST_PEER_CDHASH: &str = "0123456789abcdef0123456789abcdef01234567";

    fn test_trusted_peer() -> TrustedPatmatIdentity {
        TrustedPatmatIdentity {
            canonical_executable: PathBuf::from("/Users/test/.local/bin/patmat-rs"),
            code_cdhash: Some(TEST_PEER_CDHASH.to_string()),
        }
    }

    fn valid_language_server_chain() -> VerifiedChain {
        let app = PathBuf::from("/Applications/Antigravity.app");
        VerifiedChain {
            paired_app_path: app.clone(),
            paired_bundle_id: BUNDLE_ID.to_string(),
            paired_team_id: TEAM_ID.to_string(),
            peer: VerifiedProcessNode {
                pid: 3000,
                ppid: 2000,
                start_time_us: 3_000_000,
                canonical_executable: PathBuf::from("/Users/test/.local/bin/patmat-rs"),
                in_paired_bundle: false,
                signature: VerifiedCodeSignature {
                    valid: true,
                    bundle_id: None,
                    signing_id: Some("patmat-rs".to_string()),
                    team_id: None,
                    signing_policy: SigningPolicy::Adhoc,
                    cdhash: Some(TEST_PEER_CDHASH.to_string()),
                    matches_paired_requirement: false,
                },
                argv_role: None,
            },
            intermediates: vec![VerifiedProcessNode {
                pid: 2000,
                ppid: 1000,
                start_time_us: 2_000_000,
                canonical_executable: app.join(LANGUAGE_SERVER_RELATIVE_PATH),
                in_paired_bundle: true,
                signature: make_sig(LANGUAGE_SERVER_SIGNING_ID, TEAM_ID, false),
                argv_role: None,
            }],
            anchor: Some(VerifiedProcessNode {
                pid: 1000,
                ppid: 1,
                start_time_us: 1_000_000,
                canonical_executable: app.join(MAIN_EXECUTABLE_RELATIVE_PATH),
                in_paired_bundle: true,
                signature: make_sig(BUNDLE_ID, TEAM_ID, true),
                argv_role: None,
            }),
            truncated: false,
        }
    }

    #[test]
    fn identity_registration_and_conversation_key_contracts() {
        assert_eq!(PROFILE.client_id(), "antigravity-desktop");
        assert_eq!(PROFILE.display_name(), "Antigravity Desktop");

        let ident = PROFILE.expected_identity();
        assert_eq!(ident.bundle_id, "com.google.antigravity");
        assert_eq!(ident.signing_id, "com.google.antigravity");
        assert_eq!(ident.team_id, "EQHXZ8M8AV");
        assert_eq!(ident.signing_policy, SigningPolicy::AppleGenericDeveloperId);
        let req = ident.security_requirement().unwrap();
        assert!(req.contains("identifier \"com.google.antigravity\""));
        assert!(req.contains("subject.OU] = \"EQHXZ8M8AV\""));

        let plan =
            PROFILE.registration(Path::new("/Users/example/pat-mat/target/release/patmat-rs"));
        validate_registration_plan(&plan).unwrap();
        assert_eq!(plan.format, RegistrationFormat::JsonMcpServers);
        assert_eq!(
            plan.isolation,
            ConfigIsolation::SharedWithCli {
                shared_config_path: "~/.gemini/config/mcp_config.json".to_string(),
                shared_cli_name: "agy".to_string(),
                safe_to_suggest_shared_write: true,
            }
        );
        assert!(
            plan.reload_instructions
                .contains("suggestion only — `patmat` never auto-writes shared config")
        );
        assert!(
            plan.reload_instructions
                .contains("single-hop `language_server` policy")
        );

        let policy = PROFILE.allowed_launch_chain();
        assert_eq!(policy.policy_version, 1);
        assert!(!policy.allow_direct_launch);
        assert_eq!(policy.allowed_helpers.len(), 1);
        assert_eq!(policy.allowed_helpers[0].role, "language_server");
        assert_eq!(
            policy.allowed_helpers[0].relative_executable_path,
            "Contents/Resources/bin/language_server"
        );

        // P0-C: Always ConnectionLocal, ignoring generic & foreign _meta keys.
        assert_eq!(
            PROFILE.conversation_key(&json!({
                "conversation_id": "c1",
                "session_id": "s1",
                "thread_id": "t1",
                "x-codex-turn-metadata": { "thread_id": "codex-t1" }
            })),
            ConversationKey::ConnectionLocal
        );
    }

    #[test]
    fn origin_allows_exact_language_server_chain_and_denies_all_deviations() {
        let record = verify_inspected_bundle(&PROFILE, &antigravity_bundle()).unwrap();
        let trusted = test_trusted_peer();

        // Positive: patmat-rs -> Contents/Resources/bin/language_server -> Contents/MacOS/Antigravity.
        let good = valid_language_server_chain();
        assert_eq!(
            evaluate_origin_with_invariants(&PROFILE, &record, &good, &trusted).unwrap(),
            "language_server"
        );

        // Negative 1: Direct launch from main app without language_server is denied.
        let mut direct = valid_language_server_chain();
        direct.intermediates.clear();
        direct.peer.ppid = 1000;
        assert!(matches!(
            PROFILE.evaluate_origin(&direct),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &direct, &trusted).is_err());

        // Negative 2: Plain `agy` CLI (same Google Team ID `EQHXZ8M8AV`, signing_id `cli`, outside bundle).
        let mut agy_cli = valid_language_server_chain();
        agy_cli.anchor = None;
        agy_cli.truncated = true;
        agy_cli.intermediates[0].canonical_executable = PathBuf::from("/Users/test/.local/bin/agy");
        agy_cli.intermediates[0].in_paired_bundle = false;
        agy_cli.intermediates[0].signature = make_sig("cli", TEAM_ID, false);
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &agy_cli, &trusted).is_err());

        // Negative 3: `agy` CLI even if spawned underneath Antigravity.app.
        let mut agy_under_app = valid_language_server_chain();
        agy_under_app.intermediates[0].canonical_executable =
            PathBuf::from("/Users/test/.local/bin/agy");
        agy_under_app.intermediates[0].in_paired_bundle = false;
        agy_under_app.intermediates[0].signature = make_sig("cli", TEAM_ID, false);
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &agy_under_app, &trusted).is_err()
        );

        // Negative 4: Other Google-signed helpers inside Antigravity.app must NOT be authorized.
        for (rel_path, sid) in [
            (
                "Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper",
                "com.google.antigravity.helper",
            ),
            (
                "Contents/Frameworks/Antigravity Helper (Renderer).app/Contents/MacOS/Antigravity Helper (Renderer)",
                "com.google.antigravity.helper.Renderer",
            ),
            (
                "Contents/Resources/bin/agy-desktop-helper",
                "agy-desktop-helper",
            ),
            (
                "Contents/Resources/bin/agy-desktop-script",
                "agy-desktop-script",
            ),
        ] {
            let mut other_helper = valid_language_server_chain();
            other_helper.intermediates[0].canonical_executable =
                other_helper.paired_app_path.join(rel_path);
            other_helper.intermediates[0].signature = make_sig(sid, TEAM_ID, false);
            assert!(
                evaluate_origin_with_invariants(&PROFILE, &record, &other_helper, &trusted)
                    .is_err(),
                "helper {rel_path} must be denied"
            );
        }

        // Negative 5: Unsigned or ad-hoc language_server is denied.
        let mut unsigned_ls = valid_language_server_chain();
        unsigned_ls.intermediates[0].signature = VerifiedCodeSignature {
            valid: false,
            bundle_id: None,
            signing_id: None,
            team_id: None,
            signing_policy: SigningPolicy::Unsigned,
            cdhash: None,
            matches_paired_requirement: false,
        };
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &unsigned_ls, &trusted).is_err()
        );

        // Negative 6: Wrong Team ID on language_server is denied.
        let mut wrong_team_ls = valid_language_server_chain();
        wrong_team_ls.intermediates[0].signature =
            make_sig(LANGUAGE_SERVER_SIGNING_ID, "Q6L2SF6YDW", false);
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &wrong_team_ls, &trusted).is_err()
        );

        // Negative 7: Multi-hop chain (language_server -> language_server) is denied.
        let mut multi_hop = valid_language_server_chain();
        let mut second_ls = multi_hop.intermediates[0].clone();
        second_ls.pid = 2500;
        second_ls.ppid = 2000;
        second_ls.start_time_us = 2_500_000;
        multi_hop.peer.ppid = 2500;
        multi_hop.intermediates.insert(0, second_ls);
        assert!(matches!(
            PROFILE.evaluate_origin(&multi_hop),
            OriginDecision::Deny { .. }
        ));
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &multi_hop, &trusted).is_err());

        // Negative 8: Wrong anchor executable name inside bundle is denied.
        let mut wrong_anchor = valid_language_server_chain();
        wrong_anchor.anchor.as_mut().unwrap().canonical_executable =
            wrong_anchor.paired_app_path.join("Contents/MacOS/App");
        assert!(matches!(
            PROFILE.evaluate_origin(&wrong_anchor),
            OriginDecision::Deny { .. }
        ));

        // Negative 9 (F4): Valid ancestor chain + wrong peer executable or swapped CDHash fails.
        let mut wrong_peer = valid_language_server_chain();
        wrong_peer.peer.canonical_executable = PathBuf::from("/bin/zsh");
        assert!(evaluate_origin_with_invariants(&PROFILE, &record, &wrong_peer, &trusted).is_err());

        let mut swapped_cdhash = valid_language_server_chain();
        swapped_cdhash.peer.signature.cdhash =
            Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string());
        assert!(
            evaluate_origin_with_invariants(&PROFILE, &record, &swapped_cdhash, &trusted).is_err()
        );
    }

    #[test]
    fn symlink_preserving_registration_preview_apply_and_remove() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let config_dir = home.join(".gemini/config");
        let agy_dir = home.join(".gemini/antigravity");
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&agy_dir).unwrap();

        let shared_target = config_dir.join("mcp_config.json");
        let desktop_link = agy_dir.join("mcp_config.json");
        let original = serde_json::to_string_pretty(&json!({
            "theme": "dark",
            "mcpServers": {
                "cmux-cua": {
                    "command": "/usr/local/bin/cmux-cua",
                    "args": ["mcp"]
                }
            }
        }))
        .unwrap();
        fs::write(&shared_target, &original).unwrap();
        fs::set_permissions(&shared_target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&shared_target, &desktop_link).unwrap();

        let exe = Path::new("/Users/example/pat-mat/target/release/patmat-rs");

        // 1. Preview performs zero writes.
        let preview = preview_antigravity_registration(home, exe).unwrap();
        assert!(preview.resolved.entry_is_symlink);
        assert_eq!(preview.preserved_servers, vec!["cmux-cua".to_string()]);
        assert_eq!(fs::read_to_string(&shared_target).unwrap(), original);

        // 2. Apply preserves symlink, file mode, unrelated keys, and unrelated servers.
        let applied = apply_antigravity_registration(home, exe).unwrap();
        assert!(applied.resolved.entry_is_symlink);
        assert!(
            fs::symlink_metadata(&desktop_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_link(&desktop_link).unwrap(), shared_target);
        assert_eq!(
            fs::metadata(&shared_target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let on_disk_raw = fs::read_to_string(&shared_target).unwrap();
        let on_disk: Value = serde_json::from_str(&on_disk_raw).unwrap();
        assert_eq!(on_disk["theme"], "dark");
        assert_eq!(
            on_disk["mcpServers"]["cmux-cua"]["command"],
            "/usr/local/bin/cmux-cua"
        );
        assert_eq!(
            on_disk["mcpServers"]["patmat-manage"],
            json!({
                "command": "/Users/example/pat-mat/target/release/patmat-rs",
                "args": ["mcp", "--manage", "--client", "antigravity-desktop"]
            })
        );

        // 3. Remove removes ONLY `patmat-manage` and keeps symlink + `cmux-cua`.
        let removed = remove_antigravity_registration(home).unwrap();
        assert!(removed.resolved.entry_is_symlink);
        assert!(
            fs::symlink_metadata(&desktop_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let after_remove: Value =
            serde_json::from_str(&fs::read_to_string(&shared_target).unwrap()).unwrap();
        assert_eq!(after_remove["theme"], "dark");
        assert!(after_remove["mcpServers"].get("patmat-manage").is_none());
        assert!(after_remove["mcpServers"].get("cmux-cua").is_some());

        // 4. Malformed JSON fails closed without clobbering original bytes or symlink.
        fs::write(&shared_target, "{ not valid json").unwrap();
        assert!(preview_antigravity_registration(home, exe).is_err());
        assert!(apply_antigravity_registration(home, exe).is_err());
        assert_eq!(
            fs::read_to_string(&shared_target).unwrap(),
            "{ not valid json"
        );
        assert!(
            fs::symlink_metadata(&desktop_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn s7_atomic_write_uses_exclusive_temp_and_leaves_no_stray_temp_files() {
        let find_stray = |dir: &Path| -> Vec<String> {
            fs::read_dir(dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with(".mcp_config.json.patmat-tmp-"))
                .collect()
        };

        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("mcp_config.json");
        fs::write(&target, "{\"existing\":true}\n").unwrap();

        // Prove the detector actually matches the real temp naming prefix.
        let planted_stray = tmp.path().join(".mcp_config.json.patmat-tmp-999-abc-0");
        fs::write(&planted_stray, "planted").unwrap();
        assert_eq!(
            find_stray(tmp.path()),
            vec![".mcp_config.json.patmat-tmp-999-abc-0".to_string()]
        );
        fs::remove_file(&planted_stray).unwrap();

        atomic_write_target_preserving_mode(&target, "{\"updated\":true}\n", None).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"updated\":true}\n");
        let stray = find_stray(tmp.path());
        assert!(
            stray.is_empty(),
            "must leave zero stray temp files: {stray:?}"
        );

        // Collision on attempt 0 MUST retry to attempt 1 without clobbering the colliding file.
        let colliding = tmp.path().join(".mcp_config.json.patmat-tmp-collision-0");
        fs::write(&colliding, "keep-me-intact").unwrap();
        let fallback = tmp.path().join(".mcp_config.json.patmat-tmp-collision-1");
        atomic_write_target_preserving_mode_with_candidates(
            &target,
            "{\"retried\":true}\n",
            None,
            |attempt| {
                if attempt == 0 {
                    colliding.clone()
                } else {
                    fallback.clone()
                }
            },
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"retried\":true}\n");
        assert_eq!(
            fs::read_to_string(&colliding).unwrap(),
            "keep-me-intact",
            "pre-existing colliding temp file must remain untouched"
        );
        assert!(
            !fallback.exists(),
            "winning temp file must be moved onto target"
        );
        fs::remove_file(&colliding).unwrap();

        // Atomic replace failure (target is a non-empty directory) MUST preserve target and clean
        // up our newly created temp file without pre-deleting target.
        let dir_target = tmp.path().join("dir_target");
        fs::create_dir_all(&dir_target).unwrap();
        let sentinel = dir_target.join("keep.txt");
        fs::write(&sentinel, "original-dir-content").unwrap();
        let err = atomic_write_target_preserving_mode_with_candidates(
            &dir_target,
            "{\"should_fail\":true}\n",
            None,
            |attempt| {
                tmp.path()
                    .join(format!(".mcp_config.json.patmat-tmp-fail-{attempt}"))
            },
        )
        .expect_err("replacing non-empty directory must fail");
        assert!(err.contains("failed to replace"));
        assert_eq!(
            fs::read_to_string(&sentinel).unwrap(),
            "original-dir-content",
            "failed replace must never pre-delete or alter existing target"
        );
        assert!(
            find_stray(tmp.path()).is_empty(),
            "failed replace must remove its own temp file"
        );
    }
}
