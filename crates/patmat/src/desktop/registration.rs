//! Per-desktop MCP registration plan types and credential-free rendering helpers (ruling #83).
//!
//! Every desktop management entry uses the dedicated MCP server name `patmat-manage`, an absolute
//! executable path, and `["mcp", "--manage", "--client", "<client-id>"]`. Credentials are NEVER
//! placed in registration snippets or client config files.

use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::desktop::provenance::is_forbidden_origin_basename;

/// Canonical MCP server name shared by all Phase 1 desktop management entries (ruling #83).
pub const MANAGEMENT_SERVER_NAME: &str = "patmat-manage";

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
}
