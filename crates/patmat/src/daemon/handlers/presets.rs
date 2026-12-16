//! `presets` IPC handler (Phase 2 Issue #23).
//!
//! Strictly read-only: reads `~/.config/patmat/config.toml` (or the isolated test config path under
//! `PATMAT_TEST_MODE=1`) without mutating files, SQLite state, or waking external terminal hosts.

use std::collections::BTreeSet;
use std::path::Path;

use patmat_core::config::{
    ConfigError, ConfigIssueKind, ConfigIssueSeverity, ConfigValidationIssue, PatmatConfig,
    validate_config_toml,
};
use patmat_core::presets::{
    InstalledCliMap, PRESET_OVERVIEW_CLI_KINDS, build_client_status_list, build_preset_views,
    resolve_and_validate_presets,
};
use patmat_proto::{ClientKind, PresetsParams, PresetsResult, RpcError, rpc_code};
use serde_json::Value;

use crate::daemon::state::DaemonState;
use crate::paths::read_config_file;
use crate::selftest::check_agy_spawn_preflight;
use crate::sys::PeerCreds;

pub fn handle_presets(
    state: &DaemonState,
    _client_kind: ClientKind,
    _peer: PeerCreds,
    params: Value,
) -> Result<Value, RpcError> {
    let parsed: PresetsParams = serde_json::from_value(params).map_err(|e| {
        RpcError::new(
            rpc_code::INVALID_PARAMS,
            format!("invalid presets parameters: {e}"),
        )
    })?;

    let active_host = parsed.caller.as_ref().and_then(|c| c.host);
    let config_path = state.paths.config_path();
    let config_path_str = config_path.to_string_lossy().into_owned();

    let mut config_exists = false;
    let mut issues: Vec<ConfigValidationIssue> = Vec::new();
    let mut top_error = None;
    let mut parsed_cfg = PatmatConfig::default();
    let mut parse_failed = false;

    match read_config_file(&config_path) {
        Ok(None) => {}
        Ok(Some(raw)) => {
            config_exists = true;
            let report = validate_config_toml(&raw);
            issues.extend(report.issues.clone());
            if let Some(cfg) = report.config {
                parsed_cfg = cfg;
            } else {
                parse_failed = true;
                top_error = report
                    .into_error()
                    .map(|e| e.to_patmat_error(Some(&config_path_str)));
            }
        }
        Err(io_err) => {
            config_exists = true;
            parse_failed = true;
            let norm = io_err.normalized();
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::IoError,
                    norm.message.clone(),
                    norm.next_step.as_deref().unwrap_or(
                        "Check config.toml permissions and UTF-8 encoding (original file preserved unchanged).",
                    ),
                )
                .with_field("config.toml"),
            );
            top_error = Some(norm);
        }
    }

    let (resolved, preset_issues) = resolve_and_validate_presets(&parsed_cfg);
    if !parse_failed {
        issues.extend(preset_issues);
    }

    let has_errors = parse_failed
        || issues
            .iter()
            .any(|i| i.severity == ConfigIssueSeverity::Error);
    if has_errors && top_error.is_none() {
        top_error = Some(
            ConfigError {
                issues: issues.clone(),
            }
            .to_patmat_error(Some(&config_path_str)),
        );
    }

    // Probe installed CLI binaries along the daemon's sanitized PATH (never leaks host PATH in test mode).
    let mut probe_kinds: BTreeSet<String> = PRESET_OVERVIEW_CLI_KINDS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for p in &resolved {
        if let Some(ref k) = p.kind {
            probe_kinds.insert(k.clone());
        }
    }
    let mut installed_map = InstalledCliMap::default();
    for kind in probe_kinds {
        if let Some(bin) = state.exec_env.find_cli_binary(&kind) {
            installed_map
                .binaries
                .insert(kind, bin.to_string_lossy().into_owned());
        }
    }

    let mut views = build_preset_views(&resolved, parsed.scope, active_host, &installed_map);
    let clients = build_client_status_list(&installed_map);

    // Non-destructively surface Phase 1 `agy` preflight warnings for `agy` presets so users know
    // before spawning that inherited `.gemini` settings or `--settings` would block `agy` launch.
    let agy_home = state.exec_env.home.as_deref().map(Path::new);
    let caller_cwd = parsed
        .caller
        .as_ref()
        .and_then(|c| c.cwd.as_deref())
        .filter(|s| !s.is_empty())
        .map(Path::new);
    for view in &mut views {
        if view.kind.as_deref() == Some("agy") {
            let ws = view.cwd.as_deref().map(Path::new).or(caller_cwd);
            if let Err(preflight_err) = check_agy_spawn_preflight(agy_home, ws, &view.expanded_args)
            {
                view.warnings.push(preflight_err.message);
            }
        }
    }

    let mut warnings: Vec<String> = issues
        .iter()
        .filter(|i| i.severity == ConfigIssueSeverity::Warning)
        .map(|i| i.display_line())
        .collect();
    for v in &views {
        for w in &v.warnings {
            warnings.push(format!("{}: {w}", v.name));
        }
    }

    let result = PresetsResult {
        config_path: config_path_str,
        config_exists,
        valid: !has_errors,
        scope: parsed.scope,
        active_host,
        presets: views,
        clients,
        issues,
        warnings,
        error: top_error,
    };

    serde_json::to_value(result).map_err(|e| RpcError::new(rpc_code::INTERNAL_ERROR, e.to_string()))
}
