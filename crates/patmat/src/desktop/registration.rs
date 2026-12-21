//! Per-desktop MCP registration plan types and credential-free rendering helpers (ruling #83).
//!
//! Every desktop management entry uses the dedicated MCP server name `patmat-manage`, an absolute
//! executable path, and `["mcp", "--manage", "--client", "<client-id>"]`. Credentials are NEVER
//! placed in registration snippets or client config files.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::desktop::provenance::is_forbidden_origin_basename;

/// Canonical MCP server name shared by all Phase 1 desktop management entries (ruling #83).
pub const MANAGEMENT_SERVER_NAME: &str = "patmat-manage";

/// Return whether the current compilation target has a verified native desktop launch-chain
/// provenance pipeline capable of proving shared-CLI non-escalation (FIX-14).
///
/// Currently only macOS implements native desktop app-bundle/helper launch-chain provenance;
/// Linux and Windows fail closed until native shared-CLI isolation proof is implemented.
pub fn platform_supports_shared_cli_isolation() -> bool {
    cfg!(target_os = "macos")
}

/// Target-OS parameterized version of [`platform_supports_shared_cli_isolation`] for deterministic
/// cross-platform planning and regression tests.
pub fn target_os_supports_shared_cli_isolation(target_os: &str) -> bool {
    target_os == "macos"
}

/// Pure static policy check for whether a `SharedWithCli` desktop client may be treated as
/// isolation-proven before live probing on a platform with the given native support flag.
pub fn shared_cli_static_isolation_allowed(
    platform_supported: bool,
    safe_to_suggest_shared_write: bool,
) -> bool {
    platform_supported && safe_to_suggest_shared_write
}

/// Unified static isolation decision for `SharedWithCli` desktop clients shared by `desktop-plan`,
/// installer dry-run previews, and installer execution checks (FIX-14).
///
/// On unsupported platforms (`platform_supported == false`, e.g. Linux/Windows), this ALWAYS
/// fails closed (`false`) regardless of `safe_to_suggest_shared_write` or any test override.
pub fn evaluate_shared_cli_static_isolation(
    platform_supported: bool,
    safe_to_suggest_shared_write: bool,
    override_proven: Option<bool>,
) -> bool {
    if !platform_supported {
        return false;
    }
    override_proven.unwrap_or(safe_to_suggest_shared_write)
}

/// Consistent fail-closed explanation used whenever a target platform cannot prove shared-CLI
/// isolation for a desktop client.
pub fn unsupported_shared_cli_isolation_reason(
    client_id: &str,
    shared_cli_name: &str,
    target_os: &str,
) -> String {
    format!(
        "shared-CLI isolation for {client_id} (shared with `{shared_cli_name}` CLI) is not proven on `{target_os}`; automatic shared-config merge is blocked fail-closed"
    )
}

/// Resolve the dedicated Claude Desktop MCP configuration path for a target OS (`"macos"`,
/// `"linux"`, or `"windows"`), separate from Claude Code's `~/.claude.json`.
pub fn claude_desktop_config_path_for_os(
    target_os: &str,
    home: &Path,
    appdata: Option<&Path>,
) -> PathBuf {
    match target_os {
        "windows" => appdata
            .filter(|p| !p.to_string_lossy().trim().is_empty())
            .map(|p| p.join("Claude").join("claude_desktop_config.json"))
            .unwrap_or_else(|| {
                home.join("AppData")
                    .join("Roaming")
                    .join("Claude")
                    .join("claude_desktop_config.json")
            }),
        "linux" => home
            .join(".config")
            .join("Claude")
            .join("claude_desktop_config.json"),
        _ => home
            .join("Library")
            .join("Application Support")
            .join("Claude")
            .join("claude_desktop_config.json"),
    }
}

/// Resolve the dedicated Claude Desktop MCP configuration path for the current compilation target.
pub fn claude_desktop_config_path_for_current_os(home: &Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var_os("APPDATA")
            .filter(|s| !s.to_string_lossy().trim().is_empty())
            .map(PathBuf::from);
        claude_desktop_config_path_for_os("windows", home, appdata.as_deref())
    }
    #[cfg(target_os = "linux")]
    {
        claude_desktop_config_path_for_os("linux", home, None)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        claude_desktop_config_path_for_os("macos", home, None)
    }
}

/// Human-readable default path hint for Claude Desktop's dedicated config on a target OS.
pub fn claude_desktop_default_config_display_path_for_os(target_os: &str) -> &'static str {
    match target_os {
        "windows" => r"%APPDATA%\Claude\claude_desktop_config.json",
        "linux" => "~/.config/Claude/claude_desktop_config.json",
        _ => "~/Library/Application Support/Claude/claude_desktop_config.json",
    }
}

/// Registration configuration format used by a desktop product.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationFormat {
    /// JSON config file with a top-level `mcpServers` object (e.g. Claude Desktop, Antigravity).
    JsonMcpServers,
    /// TOML config file with `[mcp_servers.patmat-manage]` table (e.g. Codex Desktop).
    TomlMcpServers,
    /// Managed via in-app settings UI (e.g. DeepSeek Harness Desktop `dsh-mcp-manager`).
    SettingsUi,
}

/// Isolation boundary of the desktop product's MCP configuration file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConfigIsolation {
    /// Dedicated desktop-only configuration file separate from any CLI config.
    DesktopDedicated { default_config_path: String },
    /// Configuration file shared with a terminal CLI (e.g. `agy` or `codex`).
    ///
    /// Per ruling #83, `safe_to_suggest_shared_write` MUST remain `false` until the product
    /// profile proves that launching `patmat-manage` from the shared CLI cannot escalate.
    SharedWithCli {
        shared_config_path: String,
        shared_cli_name: String,
        safe_to_suggest_shared_write: bool,
    },
    /// Managed exclusively inside the desktop application's settings UI; do not invent a file path.
    InAppSettingsOnly { manager_hint: String },
}

/// Complete registration plan returned by [`crate::desktop::DesktopProfile::registration`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationPlan {
    pub client_id: String,
    pub server_name: String,
    pub command: String,
    pub args: Vec<String>,
    pub format: RegistrationFormat,
    pub isolation: ConfigIsolation,
    pub snippet: String,
    pub reload_instructions: String,
    pub disable_instructions: String,
}

/// Build the canonical management MCP argv: `["mcp", "--manage", "--client", client_id]`.
pub fn management_args(client_id: &str) -> Vec<String> {
    vec![
        "mcp".to_string(),
        "--manage".to_string(),
        "--client".to_string(),
        client_id.to_string(),
    ]
}

/// Render a credential-free JSON `mcpServers` registration snippet for `patmat-manage`.
pub fn render_json_mcp_servers_snippet(executable: &Path, client_id: &str) -> String {
    let command = executable.to_string_lossy();
    serde_json::to_string_pretty(&json!({
        "mcpServers": {
            MANAGEMENT_SERVER_NAME: {
                "command": command,
                "args": management_args(client_id),
            }
        }
    }))
    .unwrap_or_default()
}

/// Render a credential-free TOML `[mcp_servers.patmat-manage]` snippet.
pub fn render_toml_mcp_servers_snippet(executable: &Path, client_id: &str) -> String {
    let command = escape_toml_basic_string(&executable.to_string_lossy());
    let escaped_client = escape_toml_basic_string(client_id);
    format!(
        "[mcp_servers.{MANAGEMENT_SERVER_NAME}]\ncommand = \"{command}\"\nargs = [\"mcp\", \"--manage\", \"--client\", \"{escaped_client}\"]"
    )
}

/// Render a credential-free in-app settings registration summary for settings-UI-driven desktops.
pub fn render_settings_ui_snippet(executable: &Path, client_id: &str) -> String {
    let command = executable.to_string_lossy();
    format!(
        "Server name: {MANAGEMENT_SERVER_NAME}\nCommand: {command}\nArgs: mcp --manage --client {client_id}"
    )
}

fn escape_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Merge `patmat-manage` into a JSON config object's `mcpServers` map while preserving all
/// unrelated top-level keys and unrelated MCP server entries (useful for offline contract tests
/// under temporary `HOME`). Returns `Err` if the root JSON value or existing `mcpServers` field
/// is malformed (non-object).
pub fn merge_json_mcp_server_entry(
    existing_doc: &Value,
    executable: &Path,
    client_id: &str,
) -> Result<Value, String> {
    let mut root = match existing_doc {
        Value::Object(map) => map.clone(),
        _ => return Err("MCP config root must be a JSON object".to_string()),
    };

    let mut servers = match root.get("mcpServers") {
        None => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return Err("existing mcpServers field must be a JSON object".to_string()),
    };

    servers.insert(
        MANAGEMENT_SERVER_NAME.to_string(),
        json!({
            "command": executable.to_string_lossy(),
            "args": management_args(client_id),
        }),
    );
    root.insert("mcpServers".to_string(), Value::Object(servers));
    Ok(Value::Object(root))
}

/// Remove `patmat-manage` from a JSON config object's `mcpServers` map while preserving all
/// unrelated keys and server entries.
pub fn remove_json_mcp_server_entry(existing_doc: &Value) -> Result<Value, String> {
    let mut root = match existing_doc {
        Value::Object(map) => map.clone(),
        _ => return Err("MCP config root must be a JSON object".to_string()),
    };
    if let Some(Value::Object(mut servers)) = root.get("mcpServers").cloned() {
        servers.remove(MANAGEMENT_SERVER_NAME);
        root.insert("mcpServers".to_string(), Value::Object(servers));
    }
    Ok(Value::Object(root))
}

/// Sanity-check that a registration plan satisfies universal security contracts (dedicated server
/// name, absolute command, exact `--manage --client <id>` args, and no credential/token leakage).
pub fn validate_registration_plan(plan: &RegistrationPlan) -> Result<(), String> {
    if plan.server_name != MANAGEMENT_SERVER_NAME {
        return Err(format!(
            "registration server_name must be {MANAGEMENT_SERVER_NAME}, got {}",
            plan.server_name
        ));
    }
    let cmd_path = Path::new(&plan.command);
    if !cmd_path.is_absolute()
        || cmd_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || cmd_path.file_name().is_none()
    {
        return Err(format!(
            "registration command must be a clean absolute path, got {}",
            plan.command
        ));
    }
    if let Some(forbidden) = is_forbidden_origin_basename(cmd_path) {
        return Err(format!(
            "registration command must not point to a forbidden shell/CLI binary ({forbidden})"
        ));
    }
    let expected_args = management_args(&plan.client_id);
    if plan.args != expected_args {
        return Err(format!(
            "registration args must be {expected_args:?}, got {:?}",
            plan.args
        ));
    }
    if !plan.snippet.contains(MANAGEMENT_SERVER_NAME) || !plan.snippet.contains(&plan.client_id) {
        return Err("registration snippet must reference patmat-manage and client_id".to_string());
    }
    let lower_snippet = plan.snippet.to_ascii_lowercase();
    for forbidden in ["token", "credential", "secret", "password", "bearer"] {
        if lower_snippet.contains(forbidden) {
            return Err(format!(
                "registration snippet must never contain credential material ({forbidden})"
            ));
        }
    }
    if plan.reload_instructions.trim().is_empty() {
        return Err("reload_instructions must not be empty".to_string());
    }
    if plan.disable_instructions.trim().is_empty() {
        return Err("disable_instructions must not be empty".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_merge_and_remove_preserve_unrelated_servers_and_keys() {
        let orig = json!({
            "theme": "dark",
            "mcpServers": {
                "cmux-cua": { "command": "/usr/local/bin/cmux", "args": [] }
            }
        });
        let merged = merge_json_mcp_server_entry(
            &orig,
            Path::new("/Users/example/.local/bin/patmat"),
            "claude-desktop",
        )
        .unwrap();
        assert_eq!(merged["theme"], "dark");
        assert_eq!(
            merged["mcpServers"]["cmux-cua"]["command"],
            "/usr/local/bin/cmux"
        );
        assert_eq!(
            merged["mcpServers"]["patmat-manage"]["args"],
            json!(["mcp", "--manage", "--client", "claude-desktop"])
        );

        let removed = remove_json_mcp_server_entry(&merged).unwrap();
        assert_eq!(removed["theme"], "dark");
        assert!(removed["mcpServers"].get("patmat-manage").is_none());
        assert!(removed["mcpServers"].get("cmux-cua").is_some());
    }

    #[test]
    fn toml_snippet_escapes_quotes_and_backslashes() {
        let s = render_toml_mcp_servers_snippet(Path::new("/Users/a\"b/patmat"), "codex-desktop");
        assert!(s.contains("[mcp_servers.patmat-manage]"));
        assert!(s.contains("command = \"/Users/a\\\"b/patmat\""));
    }

    #[test]
    fn shared_cli_isolation_platform_policy_allows_only_macos_and_fails_closed_elsewhere() {
        assert_eq!(
            platform_supports_shared_cli_isolation(),
            cfg!(target_os = "macos")
        );
        assert!(target_os_supports_shared_cli_isolation("macos"));
        assert!(!target_os_supports_shared_cli_isolation("linux"));
        assert!(!target_os_supports_shared_cli_isolation("windows"));

        assert!(shared_cli_static_isolation_allowed(true, true));
        assert!(!shared_cli_static_isolation_allowed(true, false));
        assert!(!shared_cli_static_isolation_allowed(false, true));
        assert!(!shared_cli_static_isolation_allowed(false, false));

        // Unsupported platforms MUST fail closed even if a profile or override claims proven.
        assert!(!evaluate_shared_cli_static_isolation(false, true, None));
        assert!(!evaluate_shared_cli_static_isolation(
            false,
            true,
            Some(true)
        ));
        assert!(!evaluate_shared_cli_static_isolation(
            false,
            false,
            Some(true)
        ));
        assert!(evaluate_shared_cli_static_isolation(true, true, None));
        assert!(!evaluate_shared_cli_static_isolation(true, false, None));
        assert!(!evaluate_shared_cli_static_isolation(
            true,
            true,
            Some(false)
        ));
        assert!(evaluate_shared_cli_static_isolation(
            true,
            false,
            Some(true)
        ));
    }

    #[test]
    fn claude_desktop_config_paths_match_macos_linux_and_windows() {
        let home = Path::new("/Users/alice");
        assert_eq!(
            claude_desktop_config_path_for_os("macos", home, None),
            home.join("Library/Application Support/Claude/claude_desktop_config.json")
        );
        assert_eq!(
            claude_desktop_config_path_for_os("linux", home, None),
            home.join(".config/Claude/claude_desktop_config.json")
        );

        let win_home = Path::new(r"C:\Users\Alice");
        let win_appdata = Path::new(r"D:\Profiles\Alice\AppData\Roaming");
        assert_eq!(
            claude_desktop_config_path_for_os("windows", win_home, Some(win_appdata)),
            win_appdata
                .join("Claude")
                .join("claude_desktop_config.json")
        );
        assert_eq!(
            claude_desktop_config_path_for_os("windows", win_home, None),
            win_home
                .join("AppData")
                .join("Roaming")
                .join("Claude")
                .join("claude_desktop_config.json")
        );
        assert_eq!(
            claude_desktop_config_path_for_os("windows", win_home, Some(Path::new("   "))),
            win_home
                .join("AppData")
                .join("Roaming")
                .join("Claude")
                .join("claude_desktop_config.json")
        );

        assert_eq!(
            claude_desktop_default_config_display_path_for_os("macos"),
            "~/Library/Application Support/Claude/claude_desktop_config.json"
        );
        assert_eq!(
            claude_desktop_default_config_display_path_for_os("linux"),
            "~/.config/Claude/claude_desktop_config.json"
        );
        assert_eq!(
            claude_desktop_default_config_display_path_for_os("windows"),
            r"%APPDATA%\Claude\claude_desktop_config.json"
        );
    }
}
