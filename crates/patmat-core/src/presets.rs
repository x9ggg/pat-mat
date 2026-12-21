//! Built-in and user-configured agent launch presets, CLI argument expansion with provenance,
//! safety baseline conflict detection, and `allowed` / `installed` / `verified` status modeling
//! (Phase 2 Issue #23; spec §22–25).
//!
//! Pure deterministic domain logic: no filesystem, environment, socket, or process access.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::config::{
    AfterStartConfig, ConfigError, ConfigIssueKind, ConfigIssueSeverity, ConfigValidationIssue,
    PatmatConfig, PermissionPolicy, PresetDefinition, PresetScope, is_valid_reasoning_effort_token,
};
use crate::doctor::{BaselineEvidence, lookup_tested_version_baseline};
use crate::error::{ErrorCode, ErrorRecovery, PatmatError};
use crate::identity::HostKind;
use crate::spawn::{
    build_spawn_cli_args, check_display_name_width, normalize_spawn_kind, sanitize_one_line,
};

/// Canonical built-in preset names.
pub const BUILTIN_MAIN_PRESET: &str = "main";
pub const BUILTIN_REVIEW_PRESET: &str = "review";
pub const BUILTIN_IMPLEMENT_PRESET: &str = "implement";

/// Prominent coding agent CLIs reported in the `presets` client capability overview.
pub const PRESET_OVERVIEW_CLI_KINDS: &[&str] =
    &["codex", "claude", "grok", "agy", "kimi", "gemini", "dsh"];

/// Scope filter accepted by `patmat presets --scope <main|sub|all>` and MCP `list_presets`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetScopeFilter {
    Main,
    Sub,
    #[default]
    All,
}

impl PresetScopeFilter {
    pub fn as_str(self) -> &'static str {
        match self {
            PresetScopeFilter::Main => "main",
            PresetScopeFilter::Sub => "sub",
            PresetScopeFilter::All => "all",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "main" => Some(PresetScopeFilter::Main),
            "sub" => Some(PresetScopeFilter::Sub),
            "all" => Some(PresetScopeFilter::All),
            _ => None,
        }
    }

    pub fn matches(self, scope: PresetScope) -> bool {
        match self {
            PresetScopeFilter::All => true,
            PresetScopeFilter::Main => scope == PresetScope::Main,
            PresetScopeFilter::Sub => scope == PresetScope::Sub,
        }
    }
}

impl fmt::Display for PresetScopeFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a preset definition originates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetSource {
    /// Built into patmat with conservative safety baseline defaults.
    Builtin,
    /// Built-in preset customized in `~/.config/patmat/config.toml` within its safety baseline.
    UserOverride,
    /// User-defined preset from `~/.config/patmat/config.toml`.
    User,
}

impl PresetSource {
    pub fn as_str(self) -> &'static str {
        match self {
            PresetSource::Builtin => "builtin",
            PresetSource::UserOverride => "user_override",
            PresetSource::User => "user",
        }
    }
}

/// Safety baseline enforced for a preset (never weakened by overrides).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyBaseline {
    ReadOnly,
    DefaultApproval,
    CustomElevated,
}

impl SafetyBaseline {
    pub fn as_str(self) -> &'static str {
        match self {
            SafetyBaseline::ReadOnly => "read_only",
            SafetyBaseline::DefaultApproval => "default_approval",
            SafetyBaseline::CustomElevated => "custom_elevated",
        }
    }
}

/// Provenance of one expanded launch argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgSourceKind {
    HostDefault,
    BuiltinPreset,
    UserConfig,
    CliOverride,
}

impl ArgSourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ArgSourceKind::HostDefault => "host_default",
            ArgSourceKind::BuiltinPreset => "builtin_preset",
            ArgSourceKind::UserConfig => "user_config",
            ArgSourceKind::CliOverride => "cli_override",
        }
    }
}

/// One expanded launch argument paired with its origin and semantic field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgProvenance {
    pub arg: String,
    pub source: ArgSourceKind,
    pub reason: String,
}

/// Final expanded CLI arguments on each supported terminal host.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetHostArgs {
    pub herdr: Vec<String>,
    pub hc: Vec<String>,
}

/// Resolved internal specification of one named preset (built-in, overridden, or user-authored).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPreset {
    pub name: String,
    pub scope: PresetScope,
    pub source: PresetSource,
    pub kind: Option<String>,
    pub description: String,
    pub permission: PermissionPolicy,
    pub safety_baseline: SafetyBaseline,
    pub cost_hint: String,
    pub model: Option<String>,
    pub model_from_user: bool,
    pub mode: Option<String>,
    pub mode_from_user: bool,
    pub reasoning_effort: Option<String>,
    pub reasoning_from_user: bool,
    pub role: Option<String>,
    pub cwd: Option<String>,
    pub display_name: Option<String>,
    pub user_args: Vec<String>,
    pub after_start: Option<AfterStartConfig>,
    pub defined_line: Option<usize>,
}

/// Public presentation of a preset returned by `patmat presets` and MCP `list_presets`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetView {
    pub name: String,
    pub scope: PresetScope,
    pub source: PresetSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub description: String,
    pub permission: PermissionPolicy,
    pub safety_baseline: SafetyBaseline,
    pub cost_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Final expanded CLI arguments for the active host (`herdr` default outside host).
    pub expanded_args: Vec<String>,
    /// Final expanded CLI arguments for both hosts (`hc` includes `--no-daemon` for Codex).
    pub host_args: PresetHostArgs,
    /// Per-argument provenance matching `expanded_args` 1-to-1.
    pub arg_sources: Vec<ArgProvenance>,
    /// Whether patmat allows spawning this CLI kind (`dsh` is `false`).
    pub allowed: bool,
    /// Whether the CLI binary is installed on the sanitized daemon PATH (`None` if `kind` omitted).
    pub installed: Option<bool>,
    /// Whether the CLI has a passed Phase 1 real-client verification record (`None` if `kind` omitted).
    pub verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_note: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Per-CLI availability and verification summary shown alongside presets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetClientStatus {
    pub kind: String,
    pub allowed: bool,
    pub installed: bool,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_version: Option<String>,
    pub note: String,
}

/// Environment snapshot of installed CLI binaries passed in by the daemon (pure input).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstalledCliMap {
    /// Canonical CLI kind -> resolved absolute binary path on the sanitized PATH.
    pub binaries: HashMap<String, String>,
}

impl InstalledCliMap {
    pub fn binary_of(&self, kind: &str) -> Option<&str> {
        self.binaries.get(kind).map(String::as_str)
    }

    pub fn is_installed(&self, kind: &str) -> bool {
        self.binaries.contains_key(kind)
    }
}

/// Complete resolved launch plan produced when applying a preset to `patmat spawn`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnPresetPlan {
    pub preset_name: String,
    pub canonical_kind: &'static str,
    pub permission: PermissionPolicy,
    pub display_name: Option<String>,
    pub role: Option<String>,
    pub cwd: Option<String>,
    /// Arguments passed in `SpawnSpec.args` (before `build_spawn_cli_args` adds host defaults).
    pub spawn_spec_args: Vec<String>,
    /// Exact final CLI argument vector after `build_spawn_cli_args(host, kind, &spawn_spec_args)`.
    pub effective_args: Vec<String>,
    /// Provenance matching `effective_args` 1-to-1.
    pub arg_sources: Vec<ArgProvenance>,
    /// Optional validated `after_start` action (`post_start_once` or `first_prompt_prefix`, #24).
    pub after_start: Option<AfterStartConfig>,
    pub warnings: Vec<String>,
}

/// Built-in conservative default presets (`main`, `review`, `implement`).
///
/// Safety baseline guarantee (#23 AC1):
/// - `main` has strictly empty arguments and preserves native CLI defaults.
/// - `review` is strictly read-only (`PermissionPolicy::ReadOnly`).
/// - `implement` follows native default approvals (`PermissionPolicy::DefaultApproval`).
/// - Zero built-in presets include `-y`, no-approval bypass flags, `/boost`, or `/swarm`.
pub fn builtin_presets() -> Vec<ResolvedPreset> {
    vec![
        ResolvedPreset {
            name: BUILTIN_MAIN_PRESET.to_string(),
            scope: PresetScope::Main,
            source: PresetSource::Builtin,
            kind: None,
            description: "Default Main Agent startup settings (empty arguments; preserves native CLI defaults and approvals).".to_string(),
            permission: PermissionPolicy::DefaultApproval,
            safety_baseline: SafetyBaseline::DefaultApproval,
            cost_hint: "standard (follows CLI default model)".to_string(),
            model: None,
            model_from_user: false,
            mode: None,
            mode_from_user: false,
            reasoning_effort: None,
            reasoning_from_user: false,
            role: None,
            cwd: None,
            display_name: None,
            user_args: Vec::new(),
            after_start: None,
            defined_line: None,
        },
        ResolvedPreset {
            name: BUILTIN_REVIEW_PRESET.to_string(),
            scope: PresetScope::Sub,
            source: PresetSource::Builtin,
            kind: Some("codex".to_string()),
            description: "Read-only code review, audit, and analysis sub-agent (never writes files or bypasses approvals).".to_string(),
            permission: PermissionPolicy::ReadOnly,
            safety_baseline: SafetyBaseline::ReadOnly,
            cost_hint: "low-to-medium (read-only analysis; CLI default model unless overridden)".to_string(),
            model: None,
            model_from_user: false,
            mode: Some("read_only".to_string()),
            mode_from_user: false,
            reasoning_effort: None,
            reasoning_from_user: false,
            role: Some("code review (read-only)".to_string()),
            cwd: None,
            display_name: None,
            user_args: Vec::new(),
            after_start: None,
            defined_line: None,
        },
        ResolvedPreset {
            name: BUILTIN_IMPLEMENT_PRESET.to_string(),
            scope: PresetScope::Sub,
            source: PresetSource::Builtin,
            kind: Some("codex".to_string()),
            description: "Implementation sub-agent following the CLI's native default approval prompts.".to_string(),
            permission: PermissionPolicy::DefaultApproval,
            safety_baseline: SafetyBaseline::DefaultApproval,
            cost_hint: "medium (edits and tests; CLI default model unless overridden)".to_string(),
            model: None,
            model_from_user: false,
            mode: Some("default".to_string()),
            mode_from_user: false,
            reasoning_effort: None,
            reasoning_from_user: false,
            role: Some("implementation".to_string()),
            cwd: None,
            display_name: None,
            user_args: Vec::new(),
            after_start: None,
            defined_line: None,
        },
    ]
}

/// Merge built-in presets with user `PatmatConfig` and validate every preset's safety baseline,
/// mode, and structured CLI flag expansion.
pub fn resolve_and_validate_presets(
    cfg: &PatmatConfig,
) -> (Vec<ResolvedPreset>, Vec<ConfigValidationIssue>) {
    let mut issues = Vec::new();
    let mut resolved_map: BTreeMap<String, ResolvedPreset> = BTreeMap::new();

    for bp in builtin_presets() {
        resolved_map.insert(bp.name.clone(), bp);
    }

    // 1. Apply user `[main]` customization to built-in `main` preset.
    if cfg.main.configured {
        if let Some(main_preset) = resolved_map.get_mut(BUILTIN_MAIN_PRESET) {
            main_preset.source = PresetSource::UserOverride;
            main_preset.defined_line = cfg.main.defined_line;
            if let Some(ref k) = cfg.main.kind {
                main_preset.kind = Some(k.clone());
            }
            if let Some(ref d) = cfg.main.description {
                main_preset.description = d.clone();
            }
            if let Some(ref m) = cfg.main.model {
                main_preset.model = Some(m.clone());
                main_preset.model_from_user = true;
            }
            if let Some(ref md) = cfg.main.mode {
                main_preset.mode = Some(md.clone());
                main_preset.mode_from_user = true;
            }
            if let Some(ref re) = cfg.main.reasoning_effort {
                main_preset.reasoning_effort = Some(re.clone());
                main_preset.reasoning_from_user = true;
            }
            if let Some(p) = cfg.main.permission {
                main_preset.permission = p;
                main_preset.safety_baseline = match p {
                    PermissionPolicy::ReadOnly => SafetyBaseline::ReadOnly,
                    PermissionPolicy::DefaultApproval => SafetyBaseline::DefaultApproval,
                    PermissionPolicy::Elevated => SafetyBaseline::CustomElevated,
                };
            }
            if let Some(ref ch) = cfg.main.cost_hint {
                main_preset.cost_hint = ch.clone();
            }
            if !cfg.main.args.is_empty() {
                main_preset.user_args = cfg.main.args.clone();
            }
            if let Some(ref a) = cfg.main.after_start {
                main_preset.after_start = Some(a.clone());
            }
        }
    }

    // 2. Apply user `[presets.*]` and `[main.presets.*]`.
    for (name, def) in &cfg.presets {
        let lower = name.to_ascii_lowercase();
        if (lower == BUILTIN_REVIEW_PRESET || lower == BUILTIN_IMPLEMENT_PRESET) && name != &lower {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::DuplicatePreset,
                    format!(
                        "Preset name '{name}' conflicts case-insensitively with built-in preset '{lower}'."
                    ),
                    format!(
                        "Use exact lowercase [presets.{lower}] to customize the built-in preset (preserving its safety baseline), or pick a distinct name."
                    ),
                )
                .with_preset(name)
                .with_location(def.defined_line, None),
            );
            continue;
        }
        if name == BUILTIN_REVIEW_PRESET || name == BUILTIN_IMPLEMENT_PRESET {
            let builtin = resolved_map
                .get(name)
                .cloned()
                .expect("built-in preset present");
            let merged = merge_builtin_override(builtin, def, &mut issues);
            resolved_map.insert(name.clone(), merged);
        } else {
            let permission = def.permission.unwrap_or(PermissionPolicy::DefaultApproval);
            let safety_baseline = match permission {
                PermissionPolicy::ReadOnly => SafetyBaseline::ReadOnly,
                PermissionPolicy::DefaultApproval => SafetyBaseline::DefaultApproval,
                PermissionPolicy::Elevated => SafetyBaseline::CustomElevated,
            };
            let description = def.description.clone().unwrap_or_else(|| match def.scope {
                PresetScope::Main => format!("User Main Agent preset '{name}'."),
                PresetScope::Sub => format!("User sub-agent preset '{name}'."),
            });
            let cost_hint = def
                .cost_hint
                .clone()
                .unwrap_or_else(|| match def.model.as_deref() {
                    Some(m) => format!("custom (model {m})"),
                    None => "standard (follows CLI default model)".to_string(),
                });
            resolved_map.insert(
                name.clone(),
                ResolvedPreset {
                    name: name.clone(),
                    scope: def.scope,
                    source: PresetSource::User,
                    kind: def.kind.clone(),
                    description,
                    permission,
                    safety_baseline,
                    cost_hint,
                    model: def.model.clone(),
                    model_from_user: def.model.is_some(),
                    mode: def.mode.clone(),
                    mode_from_user: def.mode.is_some(),
                    reasoning_effort: def.reasoning_effort.clone(),
                    reasoning_from_user: def.reasoning_effort.is_some(),
                    role: def.role.clone(),
                    cwd: def.cwd.clone(),
                    display_name: def.display_name.clone(),
                    user_args: def.args.clone(),
                    after_start: def.after_start.clone(),
                    defined_line: def.defined_line,
                },
            );
        }
    }

    // 3. Validate each resolved preset's safety baseline, mode, and flag expansion.
    let mut ordered: Vec<ResolvedPreset> = Vec::with_capacity(resolved_map.len());
    // Stable canonical order: `main`, other `main`-scope presets, `review`, `implement`, other `sub`-scope presets.
    if let Some(p) = resolved_map.remove(BUILTIN_MAIN_PRESET) {
        ordered.push(p);
    }
    let main_extras: Vec<String> = resolved_map
        .iter()
        .filter(|(_, p)| p.scope == PresetScope::Main)
        .map(|(k, _)| k.clone())
        .collect();
    for k in main_extras {
        if let Some(p) = resolved_map.remove(&k) {
            ordered.push(p);
        }
    }
    if let Some(p) = resolved_map.remove(BUILTIN_REVIEW_PRESET) {
        ordered.push(p);
    }
    if let Some(p) = resolved_map.remove(BUILTIN_IMPLEMENT_PRESET) {
        ordered.push(p);
    }
    for (_, p) in resolved_map {
        ordered.push(p);
    }

    for preset in &ordered {
        validate_resolved_preset(preset, &mut issues);
    }

    (ordered, issues)
}

fn merge_builtin_override(
    mut builtin: ResolvedPreset,
    def: &PresetDefinition,
    issues: &mut Vec<ConfigValidationIssue>,
) -> ResolvedPreset {
    let name = builtin.name.clone();
    builtin.source = PresetSource::UserOverride;
    builtin.defined_line = def.defined_line;

    if def.scope != PresetScope::Sub {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::SafetyBaselineConflict,
                format!(
                    "Built-in sub-agent preset '{name}' cannot change scope to '{}'.",
                    def.scope.as_str()
                ),
                format!(
                    "Keep [presets.{name}] as scope = \"sub\" or define a new named preset under [main.presets.<name>]."
                ),
            )
            .with_preset(&name)
            .with_field(format!("presets.{name}.scope"))
            .with_location(def.defined_line, None),
        );
    }

    if let Some(perm) = def.permission {
        let forbidden_weakening = match builtin.safety_baseline {
            SafetyBaseline::ReadOnly => perm != PermissionPolicy::ReadOnly,
            SafetyBaseline::DefaultApproval => perm == PermissionPolicy::Elevated,
            SafetyBaseline::CustomElevated => false,
        };
        if forbidden_weakening {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::SafetyBaselineConflict,
                    format!(
                        "Built-in preset '{name}' enforces safety baseline '{}'; cannot weaken permission to '{}'.",
                        builtin.safety_baseline.as_str(),
                        perm.as_str()
                    ),
                    format!(
                        "Keep permission = \"{}\" on [presets.{name}], or define a separate custom preset name in config.toml.",
                        builtin.permission.as_str()
                    ),
                )
                .with_preset(&name)
                .with_field(format!("presets.{name}.permission"))
                .with_location(def.defined_line, None),
            );
        } else {
            builtin.permission = perm;
        }
    }

    if let Some(ref k) = def.kind {
        builtin.kind = Some(k.clone());
    }
    if let Some(ref d) = def.description {
        builtin.description = d.clone();
    }
    if let Some(ref m) = def.model {
        builtin.model = Some(m.clone());
        builtin.model_from_user = true;
    }
    if let Some(ref md) = def.mode {
        builtin.mode = Some(md.clone());
        builtin.mode_from_user = true;
    }
    if let Some(ref re) = def.reasoning_effort {
        builtin.reasoning_effort = Some(re.clone());
        builtin.reasoning_from_user = true;
    }
    if let Some(ref ch) = def.cost_hint {
        builtin.cost_hint = ch.clone();
    }
    if let Some(ref r) = def.role {
        builtin.role = Some(r.clone());
    }
    if let Some(ref c) = def.cwd {
        builtin.cwd = Some(c.clone());
    }
    if let Some(ref dn) = def.display_name {
        builtin.display_name = Some(dn.clone());
    }
    if !def.args.is_empty() {
        builtin.user_args = def.args.clone();
    }
    if let Some(ref a) = def.after_start {
        builtin.after_start = Some(a.clone());
    }

    builtin
}

fn validate_resolved_preset(preset: &ResolvedPreset, issues: &mut Vec<ConfigValidationIssue>) {
    let field_prefix = if preset.name == BUILTIN_MAIN_PRESET {
        "main".to_string()
    } else {
        format!("presets.{}", preset.name)
    };

    // 1. Validate mode whitelist and compatibility with safety baseline regardless of whether `kind` is set.
    if let Some(mode) = preset.mode.as_deref() {
        if let Err(msg) = validate_mode_for_baseline(mode, preset.safety_baseline) {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::SafetyBaselineConflict,
                    format!("Preset '{}' mode conflict: {msg}", preset.name),
                    format!(
                        "Remove or adjust mode = \"{mode}\" on preset '{}', or use a separate preset matching that permission level.",
                        preset.name
                    ),
                )
                .with_preset(&preset.name)
                .with_field(format!("{field_prefix}.mode"))
                .with_location(preset.defined_line, None),
            );
        } else if !is_supported_preset_mode(mode) {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidValue,
                    format!(
                        "Unsupported mode '{mode}' on preset '{}'; expected \"default\", \"read_only\", \"plan\", or \"accept-edits\".",
                        preset.name
                    ),
                    "Set mode to \"default\", \"read_only\", \"plan\", or \"accept-edits\" (or omit mode and pass raw CLI flags in args).",
                )
                .with_preset(&preset.name)
                .with_field(format!("{field_prefix}.mode"))
                .with_location(preset.defined_line, None),
            );
        }
    }

    // 1b. Defense-in-depth validation of `reasoning_effort` against quote/config injection.
    if let Some(effort) = preset.reasoning_effort.as_deref() {
        if !is_valid_reasoning_effort_token(effort) {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidValue,
                    format!(
                        "Preset '{}' has invalid reasoning_effort '{effort}': must match [A-Za-z0-9][A-Za-z0-9_-]{{0,31}}.",
                        preset.name
                    ),
                    format!(
                        "Set {field_prefix}.reasoning_effort to a simple effort level such as \"low\", \"medium\", \"high\", or \"xhigh\"."
                    ),
                )
                .with_preset(&preset.name)
                .with_field(format!("{field_prefix}.reasoning_effort"))
                .with_location(preset.defined_line, None),
            );
        }
    }

    // 2. Validate user_args against safety baseline.
    let arg_conflicts = detect_arg_safety_conflicts(
        preset.kind.as_deref(),
        preset.safety_baseline,
        &preset.user_args,
    );
    for conflict in arg_conflicts {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::SafetyBaselineConflict,
                format!("Preset '{}' safety baseline conflict: {conflict}", preset.name),
                format!(
                    "Remove the conflicting flag from preset '{}' (baseline '{}'), or create a separate user preset if intentionally non-default.",
                    preset.name,
                    preset.safety_baseline.as_str()
                ),
            )
            .with_preset(&preset.name)
            .with_field(format!("{field_prefix}.args"))
            .with_location(preset.defined_line, None),
        );
    }

    // 3. Validate CLI-specific structured argument expansion when `kind` is known.
    if let Some(kind) = preset.kind.as_deref() {
        if let Err(issue) = expand_preset_args_for_host(preset, kind, HostKind::Herdr, &[]) {
            // Avoid duplicating an unsupported-mode error already reported in step 1.
            let already_reported_mode =
                issue.field.as_deref().is_some_and(|f| f.ends_with(".mode"))
                    && issues.iter().any(|prev| {
                        prev.preset.as_deref() == Some(preset.name.as_str())
                            && prev.field.as_deref().is_some_and(|f| f.ends_with(".mode"))
                    });
            if !already_reported_mode {
                issues.push(*issue);
            }
        }
    }
}

/// Evaluate `allowed`, `installed`, and `verified` for one CLI kind.
pub fn evaluate_client_status(kind: &str, installed_map: &InstalledCliMap) -> PresetClientStatus {
    let normalized = normalize_spawn_kind(kind);
    let allowed = normalized.is_ok();
    let lookup_kind = normalized.unwrap_or(kind);
    let binary_path = installed_map
        .binary_of(lookup_kind)
        .or_else(|| installed_map.binary_of(kind))
        .map(str::to_string);
    let installed = binary_path.is_some();

    let (verified, verified_version, note) = if lookup_kind == "dsh" {
        let ver = lookup_tested_version_baseline("dsh_acp")
            .and_then(|e| e.tested_version)
            .map(str::to_string);
        (
            false,
            ver,
            "allowed via formal ACP stdio adapter (0.2.2-rc.5; pane-input permanently forbidden; live LLM formal execution requires explicit opt-in verification)".to_string(),
        )
    } else {
        match lookup_tested_version_baseline(lookup_kind) {
            Some(entry) => {
                let is_verified = entry.evidence == BaselineEvidence::HistoricalLivePass;
                let ver = entry.tested_version.map(str::to_string);
                let note = match entry.evidence {
                    BaselineEvidence::HistoricalLivePass => format!(
                        "verified baseline {} ({})",
                        entry.tested_version.unwrap_or("unknown"),
                        entry.evidence_note
                    ),
                    BaselineEvidence::ObservedNotPassed => format!(
                        "unverified (observed {}; {})",
                        entry.observed_version.unwrap_or("unknown"),
                        entry.evidence_note
                    ),
                    BaselineEvidence::Untested => {
                        format!("unverified ({})", entry.evidence_note)
                    }
                    BaselineEvidence::Forbidden => {
                        format!("disallowed for ordinary spawn ({})", entry.evidence_note)
                    }
                };
                (is_verified, ver, note)
            }
            None => {
                let note = if allowed {
                    "unverified (allowed coding agent CLI; no Phase 1 live verification record)"
                        .to_string()
                } else {
                    "disallowed CLI kind".to_string()
                };
                (false, None, note)
            }
        }
    };

    PresetClientStatus {
        kind: kind.to_string(),
        allowed,
        installed,
        verified,
        binary_path,
        verified_version,
        note,
    }
}

/// Build the overview list of prominent CLIs showing `allowed`, `installed`, `verified` separately.
pub fn build_client_status_list(installed_map: &InstalledCliMap) -> Vec<PresetClientStatus> {
    PRESET_OVERVIEW_CLI_KINDS
        .iter()
        .map(|&k| evaluate_client_status(k, installed_map))
        .collect()
}

/// Build public [`PresetView`] entries filtered by `scope_filter`.
pub fn build_preset_views(
    resolved: &[ResolvedPreset],
    scope_filter: PresetScopeFilter,
    active_host: Option<HostKind>,
    installed_map: &InstalledCliMap,
) -> Vec<PresetView> {
    let display_host = active_host.unwrap_or(HostKind::Herdr);
    let mut out = Vec::new();

    for preset in resolved {
        if !scope_filter.matches(preset.scope) {
            continue;
        }
        let mut warnings = Vec::new();
        if preset.safety_baseline == SafetyBaseline::CustomElevated {
            warnings.push(
                "Preset declares permission = \"elevated\"; review expanded flags carefully before spawning."
                    .to_string(),
            );
        }

        let (
            allowed,
            installed,
            verified,
            binary_path,
            verified_version,
            status_note,
            expanded_args,
            host_args,
            arg_sources,
        ) = if let Some(kind) = preset.kind.as_deref() {
            let cs = evaluate_client_status(kind, installed_map);
            let herdr_exp = expand_preset_args_for_host(preset, kind, HostKind::Herdr, &[]).ok();
            let hc_exp = expand_preset_args_for_host(preset, kind, HostKind::Hc, &[]).ok();
            let active_exp = match display_host {
                HostKind::Herdr => herdr_exp.as_ref(),
                HostKind::Hc => hc_exp.as_ref(),
            };
            if let Some(exp) = active_exp {
                warnings.extend(exp.warnings.iter().cloned());
            }
            let expanded_args = active_exp
                .map(|e| e.effective_args.clone())
                .unwrap_or_default();
            let arg_sources = active_exp
                .map(|e| e.arg_sources.clone())
                .unwrap_or_default();
            let host_args = PresetHostArgs {
                herdr: herdr_exp.map(|e| e.effective_args).unwrap_or_default(),
                hc: hc_exp.map(|e| e.effective_args).unwrap_or_default(),
            };
            (
                cs.allowed,
                Some(cs.installed),
                Some(cs.verified),
                cs.binary_path,
                cs.verified_version,
                Some(cs.note),
                expanded_args,
                host_args,
                arg_sources,
            )
        } else {
            let note = if preset.scope == PresetScope::Main {
                "applies to whichever CLI you start as a Main Agent (empty args by default)"
                    .to_string()
            } else {
                "kind omitted; specify <kind> explicitly at `patmat spawn <kind> --preset ...`"
                    .to_string()
            };
            let raw_sources: Vec<ArgProvenance> = preset
                .user_args
                .iter()
                .map(|a| ArgProvenance {
                    arg: a.clone(),
                    source: ArgSourceKind::UserConfig,
                    reason: "config.toml args".to_string(),
                })
                .collect();
            (
                true,
                None,
                None,
                None,
                None,
                Some(note),
                preset.user_args.clone(),
                PresetHostArgs {
                    herdr: preset.user_args.clone(),
                    hc: preset.user_args.clone(),
                },
                raw_sources,
            )
        };

        out.push(PresetView {
            name: preset.name.clone(),
            scope: preset.scope,
            source: preset.source,
            kind: preset.kind.clone(),
            description: preset.description.clone(),
            permission: preset.permission,
            safety_baseline: preset.safety_baseline,
            cost_hint: preset.cost_hint.clone(),
            model: preset.model.clone(),
            mode: preset.mode.clone(),
            reasoning_effort: preset.reasoning_effort.clone(),
            role: preset.role.clone(),
            cwd: preset.cwd.clone(),
            display_name: preset.display_name.clone(),
            expanded_args,
            host_args,
            arg_sources,
            allowed,
            installed,
            verified,
            binary_path,
            verified_version,
            status_note,
            warnings,
        });
    }

    out
}

/// Resolve a named sub-agent preset + CLI/MCP overrides into a validated [`SpawnPresetPlan`].
///
/// Enforces:
/// - Preset exists and has `scope == PresetScope::Sub` (Main Agent presets cannot be passed to `spawn`).
/// - Effective `kind` is normalized and allowed (`dsh` -> `ClientUnsupported` exit 12; shells -> `UnsupportedKind` exit 2).
/// - Runtime CLI `-- <extra>` overrides NEVER weaken the preset's safety baseline (`read_only` or `default_approval`).
/// - Explicit CLI/MCP `--cwd`, `--name`, `--role`, `<kind>`, and `-- <args>` override preset defaults cleanly.
#[allow(clippy::too_many_arguments)]
pub fn resolve_spawn_with_preset(
    cfg: &PatmatConfig,
    preset_name: &str,
    explicit_kind: Option<&str>,
    explicit_name: Option<&str>,
    explicit_role: Option<&str>,
    explicit_cwd: Option<&str>,
    cli_extra_args: &[String],
    host: HostKind,
    config_path: Option<&str>,
) -> Result<SpawnPresetPlan, PatmatError> {
    resolve_preset_for_scope(
        cfg,
        PresetScope::Sub,
        preset_name,
        explicit_kind,
        explicit_name,
        explicit_role,
        explicit_cwd,
        cli_extra_args,
        host,
        config_path,
    )
}

/// Resolve a named Main Agent preset (`PresetScope::Main`: built-in `main`, `[main]`, or
/// `[main.presets.<name>]`) + explicit overrides into a validated [`SpawnPresetPlan`] for
/// `start_agent` (Phase 3 Issue #36).
///
/// Enforces:
/// - Preset exists and has `scope == PresetScope::Main` (sub-agent presets cannot be passed to `start_agent`).
/// - Effective `kind` is normalized and allowed (`dsh` -> `ClientUnsupported` exit 12; shells -> `UnsupportedKind` exit 2).
/// - Runtime CLI `-- <extra>` overrides NEVER weaken the preset's safety baseline.
/// - Explicit `--cwd`, `--name`, `--role`, `<kind>`, and `-- <args>` override preset defaults cleanly.
#[allow(clippy::too_many_arguments)]
pub fn resolve_main_agent_with_preset(
    cfg: &PatmatConfig,
    preset_name: &str,
    explicit_kind: Option<&str>,
    explicit_name: Option<&str>,
    explicit_role: Option<&str>,
    explicit_cwd: Option<&str>,
    cli_extra_args: &[String],
    host: HostKind,
    config_path: Option<&str>,
) -> Result<SpawnPresetPlan, PatmatError> {
    resolve_preset_for_scope(
        cfg,
        PresetScope::Main,
        preset_name,
        explicit_kind,
        explicit_name,
        explicit_role,
        explicit_cwd,
        cli_extra_args,
        host,
        config_path,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_preset_for_scope(
    cfg: &PatmatConfig,
    expected_scope: PresetScope,
    preset_name: &str,
    explicit_kind: Option<&str>,
    explicit_name: Option<&str>,
    explicit_role: Option<&str>,
    explicit_cwd: Option<&str>,
    cli_extra_args: &[String],
    host: HostKind,
    config_path: Option<&str>,
) -> Result<SpawnPresetPlan, PatmatError> {
    let (resolved_list, issues) = resolve_and_validate_presets(cfg);
    if issues
        .iter()
        .any(|i| i.severity == ConfigIssueSeverity::Error)
    {
        return Err(ConfigError { issues }.to_patmat_error(config_path));
    }

    let (scope_label, list_cmd, example_usage) = match expected_scope {
        PresetScope::Sub => (
            "sub-agent",
            "patmat presets --scope sub",
            "patmat spawn codex --preset",
        ),
        PresetScope::Main => (
            "Main Agent",
            "patmat presets --scope main",
            "patmat manage start --host herdr --cwd <dir> codex --preset",
        ),
    };

    let trimmed_name = preset_name.trim();
    if trimmed_name.is_empty() {
        return Err(
            PatmatError::new(ErrorCode::InvalidArgument, "Preset name must not be empty.")
                .with_stage("validation")
                .with_next_step(format!(
                    "Run `{list_cmd}` to list available {scope_label} presets."
                )),
        );
    }

    let Some(preset) = resolved_list.iter().find(|p| p.name == trimmed_name) else {
        let available: Vec<&str> = resolved_list
            .iter()
            .filter(|p| p.scope == expected_scope)
            .map(|p| p.name.as_str())
            .collect();
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("Unknown preset '{trimmed_name}'."),
        )
        .with_stage("validation")
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step(format!(
            "Available {scope_label} presets: {}. Run `{list_cmd}` to inspect or configure ~/.config/patmat/config.toml.",
            available.join(", ")
        )));
    };

    if preset.scope != expected_scope {
        let (msg, next_step) = match expected_scope {
            PresetScope::Sub => (
                format!(
                    "Preset '{}' has scope '{}' and is intended for Main Agent sessions, not sub-agent spawn.",
                    preset.name,
                    preset.scope.as_str()
                ),
                "Choose a sub-agent preset (e.g. `patmat spawn --preset review` or `patmat spawn --preset implement`) or run `patmat presets --scope sub`."
                    .to_string(),
            ),
            PresetScope::Main => (
                format!(
                    "Preset '{}' has scope '{}' and is intended for sub-agent spawn, not independent Main Agent start.",
                    preset.name,
                    preset.scope.as_str()
                ),
                "Choose a Main Agent preset (e.g. `--preset main` or `[main.presets.<name>]`) or run `patmat presets --scope main`."
                    .to_string(),
            ),
        };
        return Err(PatmatError::new(ErrorCode::InvalidArgument, msg)
            .with_stage("validation")
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false)
            .with_next_step(next_step));
    }

    // 1. Resolve and validate effective CLI kind (explicit `<kind>` overrides preset's `kind`).
    let raw_kind = explicit_kind
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(preset.kind.as_deref())
        .ok_or_else(|| {
            PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "Preset '{}' does not specify a CLI kind; pass `<kind>` explicitly (e.g. `{example_usage} {}`).",
                    preset.name, preset.name
                ),
            )
            .with_stage("validation")
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false)
        })?;
    let canonical_kind = normalize_spawn_kind(raw_kind)?;

    // 2. Reject NUL bytes in CLI override args.
    for arg in cli_extra_args {
        if arg.contains('\0') {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "CLI arguments must not contain NUL bytes",
            )
            .with_stage("validation"));
        }
    }

    // 3. Enforce safety baseline against runtime CLI `-- <extra>` overrides!
    let override_conflicts =
        detect_arg_safety_conflicts(Some(canonical_kind), preset.safety_baseline, cli_extra_args);
    if let Some(first_conflict) = override_conflicts.first() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "CLI override conflicts with preset '{}' safety baseline '{}': {first_conflict}",
                preset.name,
                preset.safety_baseline.as_str()
            ),
        )
        .with_stage("validation")
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step(format!(
            "Remove the conflicting flag after `--`, choose a different preset (e.g. `--preset implement`), or spawn `{canonical_kind}` without `--preset {}`.",
            preset.name
        )));
    }

    // 4. Expand final arguments for this host & CLI kind.
    let expanded = expand_preset_args_for_host(preset, canonical_kind, host, cli_extra_args)
        .map_err(|issue| ConfigError::single(*issue).to_patmat_error(config_path))?;

    // 5. Merge optional card/cwd overrides (explicit CLI/MCP flags ALWAYS take precedence).
    let display_name = match explicit_name.filter(|s| !s.is_empty()) {
        Some(raw) => {
            let clean = sanitize_one_line(raw)?;
            if clean.is_empty() {
                None
            } else {
                check_display_name_width(&clean)?;
                Some(clean)
            }
        }
        None => preset.display_name.clone(),
    };
    let role = match explicit_role.filter(|s| !s.is_empty()) {
        Some(raw) => {
            let clean = sanitize_one_line(raw)?;
            if clean.is_empty() { None } else { Some(clean) }
        }
        None => preset.role.clone(),
    };
    let cwd = explicit_cwd
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| preset.cwd.clone());

    let mut warnings = expanded.warnings;
    if preset.safety_baseline == SafetyBaseline::CustomElevated {
        warnings.push(format!(
            "Spawning with elevated user preset '{}' (custom non-default permission flags).",
            preset.name
        ));
    }

    let after_start = match preset.after_start.as_ref() {
        Some(cfg_as) => {
            let clean_text = crate::readiness::validate_after_start_payload(&cfg_as.text)?;
            Some(AfterStartConfig {
                mode: cfg_as.mode,
                text: clean_text,
            })
        }
        None => None,
    };

    Ok(SpawnPresetPlan {
        preset_name: preset.name.clone(),
        canonical_kind,
        permission: preset.permission,
        display_name,
        role,
        cwd,
        spawn_spec_args: expanded.spawn_spec_args,
        effective_args: expanded.effective_args,
        arg_sources: expanded.arg_sources,
        after_start,
        warnings,
    })
}

struct ExpandedHostArgs {
    spawn_spec_args: Vec<String>,
    effective_args: Vec<String>,
    arg_sources: Vec<ArgProvenance>,
    warnings: Vec<String>,
}

fn expand_preset_args_for_host(
    preset: &ResolvedPreset,
    canonical_kind: &str,
    host: HostKind,
    cli_extra_args: &[String],
) -> Result<ExpandedHostArgs, Box<ConfigValidationIssue>> {
    let mut spec_args: Vec<String> = Vec::new();
    let mut spec_sources: Vec<ArgProvenance> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let push_pair = |args: &mut Vec<String>,
                     srcs: &mut Vec<ArgProvenance>,
                     flag: &str,
                     val: &str,
                     source: ArgSourceKind,
                     reason: &str| {
        args.push(flag.to_string());
        srcs.push(ArgProvenance {
            arg: flag.to_string(),
            source,
            reason: reason.to_string(),
        });
        args.push(val.to_string());
        srcs.push(ArgProvenance {
            arg: val.to_string(),
            source,
            reason: reason.to_string(),
        });
    };

    let cli_has_model = has_model_override(cli_extra_args) || has_model_override(&preset.user_args);
    let cli_has_effort = has_reasoning_effort_override(canonical_kind, cli_extra_args)
        || has_reasoning_effort_override(canonical_kind, &preset.user_args);

    // 1. Permission / mode structured flags.
    let perm_source = if preset.source == PresetSource::Builtin {
        ArgSourceKind::BuiltinPreset
    } else if preset.mode_from_user || preset.source == PresetSource::User {
        ArgSourceKind::UserConfig
    } else {
        ArgSourceKind::BuiltinPreset
    };

    let want_read_only = preset.permission == PermissionPolicy::ReadOnly
        || matches!(preset.mode.as_deref(), Some("read_only" | "plan"));

    if want_read_only {
        match canonical_kind {
            "codex" => {
                if !has_codex_readonly_sandbox(&preset.user_args)
                    && !has_codex_readonly_sandbox(cli_extra_args)
                {
                    push_pair(
                        &mut spec_args,
                        &mut spec_sources,
                        "-s",
                        "read-only",
                        perm_source,
                        "permission=read_only",
                    );
                }
            }
            "claude" | "grok" => {
                if !has_permission_mode_plan(&preset.user_args)
                    && !has_permission_mode_plan(cli_extra_args)
                {
                    push_pair(
                        &mut spec_args,
                        &mut spec_sources,
                        "--permission-mode",
                        "plan",
                        perm_source,
                        "permission=read_only",
                    );
                }
            }
            "agy" => {
                if !has_agy_mode_plan(&preset.user_args) && !has_agy_mode_plan(cli_extra_args) {
                    push_pair(
                        &mut spec_args,
                        &mut spec_sources,
                        "--mode",
                        "plan",
                        perm_source,
                        "permission=read_only",
                    );
                }
            }
            other => {
                warnings.push(format!(
                    "CLI '{other}' has no verified native read-only launch flag; read-only boundary relies on task instructions and native prompts."
                ));
            }
        }
    } else if let Some(mode) = preset.mode.as_deref() {
        match mode {
            "default" => {}
            "accept-edits" | "acceptEdits" => match canonical_kind {
                "claude" | "grok" => push_pair(
                    &mut spec_args,
                    &mut spec_sources,
                    "--permission-mode",
                    "acceptEdits",
                    perm_source,
                    "mode=accept-edits",
                ),
                "agy" => push_pair(
                    &mut spec_args,
                    &mut spec_sources,
                    "--mode",
                    "accept-edits",
                    perm_source,
                    "mode=accept-edits",
                ),
                "codex" => push_pair(
                    &mut spec_args,
                    &mut spec_sources,
                    "-s",
                    "workspace-write",
                    perm_source,
                    "mode=accept-edits",
                ),
                other => {
                    return Err(Box::new(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidValue,
                            format!(
                                "Preset '{}' mode '{mode}' has no verified flag mapping for CLI '{other}'.",
                                preset.name
                            ),
                            format!(
                                "Use mode = \"default\" or pass CLI-specific flags directly in presets.{}.args.",
                                preset.name
                            ),
                        )
                        .with_preset(&preset.name)
                        .with_field(format!("presets.{}.mode", preset.name))
                        .with_location(preset.defined_line, None),
                    ));
                }
            },
            other_mode => {
                return Err(Box::new(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidValue,
                        format!(
                            "Unsupported mode '{other_mode}' on preset '{}'; expected \"default\", \"read_only\", \"plan\", or \"accept-edits\".",
                            preset.name
                        ),
                        "Set mode to \"default\", \"read_only\", \"plan\", or \"accept-edits\" (or omit mode and pass raw CLI flags in args).",
                    )
                    .with_preset(&preset.name)
                    .with_field(format!("presets.{}.mode", preset.name))
                    .with_location(preset.defined_line, None),
                ));
            }
        }
    }

    // 2. Model structured flag (omitted if overridden via `args` or CLI `--`; `dsh` uses ACP
    //    `session/set_config_option` instead of CLI `--model` flags).
    if let Some(model) = preset.model.as_deref() {
        if canonical_kind == "dsh" {
            warnings.push(
                "dsh runs strictly via `--profile acp` and selects models via ACP config options rather than CLI `--model` flags."
                    .to_string(),
            );
        } else if !cli_has_model {
            let src = if preset.model_from_user {
                ArgSourceKind::UserConfig
            } else {
                ArgSourceKind::BuiltinPreset
            };
            let flag = match canonical_kind {
                "codex" | "grok" => "-m",
                _ => "--model",
            };
            push_pair(
                &mut spec_args,
                &mut spec_sources,
                flag,
                model,
                src,
                "preset.model",
            );
        }
    }

    // 3. Reasoning effort structured flag (omitted if overridden via `args` or CLI `--`).
    if let Some(effort) = preset.reasoning_effort.as_deref() {
        if !cli_has_effort {
            let src = if preset.reasoning_from_user {
                ArgSourceKind::UserConfig
            } else {
                ArgSourceKind::BuiltinPreset
            };
            match canonical_kind {
                "codex" => {
                    let kv = format!("model_reasoning_effort=\"{effort}\"");
                    push_pair(
                        &mut spec_args,
                        &mut spec_sources,
                        "-c",
                        &kv,
                        src,
                        "preset.reasoning_effort",
                    );
                }
                "claude" | "agy" => {
                    push_pair(
                        &mut spec_args,
                        &mut spec_sources,
                        "--effort",
                        effort,
                        src,
                        "preset.reasoning_effort",
                    );
                }
                "grok" => {
                    push_pair(
                        &mut spec_args,
                        &mut spec_sources,
                        "--reasoning-effort",
                        effort,
                        src,
                        "preset.reasoning_effort",
                    );
                }
                other => {
                    return Err(Box::new(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidValue,
                            format!(
                                "Preset '{}' sets reasoning_effort = \"{effort}\", but CLI '{other}' has no verified reasoning effort flag.",
                                preset.name
                            ),
                            format!(
                                "Remove reasoning_effort for '{other}' and pass CLI-specific flags in presets.{}.args instead.",
                                preset.name
                            ),
                        )
                        .with_preset(&preset.name)
                        .with_field(format!("presets.{}.reasoning_effort", preset.name))
                        .with_location(preset.defined_line, None),
                    ));
                }
            }
        }
    }

    // 4. User preset raw `args`.
    for arg in &preset.user_args {
        spec_args.push(arg.clone());
        spec_sources.push(ArgProvenance {
            arg: arg.clone(),
            source: ArgSourceKind::UserConfig,
            reason: format!("presets.{}.args", preset.name),
        });
    }

    // 5. Explicit CLI `-- <extra>` override args.
    for arg in cli_extra_args {
        spec_args.push(arg.clone());
        spec_sources.push(ArgProvenance {
            arg: arg.clone(),
            source: ArgSourceKind::CliOverride,
            reason: "cli override after --".to_string(),
        });
    }

    // 6. Apply unified host-specific startup args (Codex `--no-daemon` on `hc`, `-c check_for_update_on_startup=false`).
    let effective_args = build_spawn_cli_args(host, canonical_kind, &spec_args);
    let prefix_len = effective_args.len().saturating_sub(spec_args.len());
    let mut arg_sources = Vec::with_capacity(effective_args.len());
    for host_arg in &effective_args[..prefix_len] {
        let reason = if host_arg == "--no-daemon" {
            "codex hc host default (--no-daemon)"
        } else {
            "codex startup update check suppression"
        };
        arg_sources.push(ArgProvenance {
            arg: host_arg.clone(),
            source: ArgSourceKind::HostDefault,
            reason: reason.to_string(),
        });
    }
    arg_sources.extend(spec_sources);

    Ok(ExpandedHostArgs {
        spawn_spec_args: spec_args,
        effective_args,
        arg_sources,
        warnings,
    })
}

fn is_supported_preset_mode(mode: &str) -> bool {
    matches!(
        mode,
        "default" | "read_only" | "plan" | "accept-edits" | "acceptEdits"
    )
}

fn validate_mode_for_baseline(mode: &str, baseline: SafetyBaseline) -> Result<(), String> {
    let lower = mode.to_ascii_lowercase();
    match baseline {
        SafetyBaseline::ReadOnly => {
            if matches!(lower.as_str(), "read_only" | "plan") {
                Ok(())
            } else {
                Err(format!(
                    "mode '{mode}' breaks the read_only safety baseline (only 'read_only' or 'plan' is allowed)"
                ))
            }
        }
        SafetyBaseline::DefaultApproval => {
            if matches!(
                lower.as_str(),
                "auto" | "bypasspermissions" | "dontask" | "yolo" | "turbo" | "full-auto"
            ) {
                Err(format!(
                    "mode '{mode}' bypasses default approval prompts and violates the default_approval baseline"
                ))
            } else {
                Ok(())
            }
        }
        SafetyBaseline::CustomElevated => Ok(()),
    }
}

/// Inspect a slice of CLI arguments for flags or slash commands that violate `baseline`.
pub fn detect_arg_safety_conflicts(
    kind: Option<&str>,
    baseline: SafetyBaseline,
    args: &[String],
) -> Vec<String> {
    if baseline == SafetyBaseline::CustomElevated {
        return Vec::new();
    }

    let mut conflicts = Vec::new();
    let is_read_only = baseline == SafetyBaseline::ReadOnly;
    let codex_short_flags = kind.is_none() || kind == Some("codex");

    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        let lower = raw.to_ascii_lowercase();

        // 1. Slash-command boosts/swarms are forbidden on conservative baselines (AC1).
        if matches!(lower.as_str(), "/boost" | "/swarm" | "/yolo" | "/turbo") {
            conflicts.push(format!(
                "slash command '{raw}' is not allowed under '{}' safety baseline",
                baseline.as_str()
            ));
            i += 1;
            continue;
        }

        // 2. Approval-bypass flags forbidden on BOTH `read_only` and `default_approval`.
        if matches!(
            lower.as_str(),
            "-y" | "--yes"
                | "--yolo"
                | "--turbo"
                | "--auto"
                | "--dangerously-skip-permissions"
                | "--allow-dangerously-skip-permissions"
                | "--dangerously-bypass-approvals-and-sandbox"
                | "--dangerously-bypass-hook-trust"
                | "--always-approve"
                | "--auto-approve"
                | "--full-auto"
                | "--approve-for-me"
        ) || lower.starts_with("--yes=")
            || lower.starts_with("--yolo=")
            || lower.starts_with("--turbo=")
            || lower.starts_with("--auto=")
            || lower.starts_with("--dangerously-skip-permissions=")
            || lower.starts_with("--allow-dangerously-skip-permissions=")
            || lower.starts_with("--dangerously-bypass-approvals-and-sandbox=")
            || lower.starts_with("--dangerously-bypass-hook-trust=")
            || lower.starts_with("--always-approve=")
            || lower.starts_with("--auto-approve=")
            || lower.starts_with("--full-auto=")
            || lower.starts_with("--approve-for-me=")
        {
            conflicts.push(format!(
                "flag '{raw}' bypasses approvals or sandboxing and violates '{}' baseline",
                baseline.as_str()
            ));
            i += 1;
            continue;
        }

        // 3. `--no-plan` breaks read-only mode (Grok).
        if is_read_only && (lower == "--no-plan" || lower.starts_with("--no-plan=")) {
            conflicts.push("flag '--no-plan' disables plan/read-only mode".to_string());
            i += 1;
            continue;
        }

        // 4. Sandbox flags: `--sandbox <val>` (all CLIs) and `-s <val>` / `-s<val>` (Codex / unknown kind only;
        //    on Grok `-s` is `--session-id`, not `--sandbox`).
        let sandbox_shorts: &[&str] = if codex_short_flags { &["-s"] } else { &[] };
        if let Some((val, consumed_next)) =
            extract_flag_value_attached(args, i, &["--sandbox"], sandbox_shorts)
        {
            let vlow = val.to_ascii_lowercase();
            if is_read_only && vlow != "read-only" && vlow != "readonly" {
                conflicts.push(format!(
                    "sandbox override '{raw}' (value '{val}') widens beyond read-only"
                ));
            } else if !is_read_only
                && matches!(
                    vlow.as_str(),
                    "danger-full-access" | "disabled" | "off" | "none"
                )
            {
                conflicts.push(format!(
                    "sandbox override '{raw}' (value '{val}') disables sandboxing under default_approval baseline"
                ));
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }

        // 5. Approval policy flags: `--ask-for-approval` / `--approval-policy` and Codex `-a <val>` / `-a<val>`.
        let approval_shorts: &[&str] = if codex_short_flags { &["-a"] } else { &[] };
        if let Some((val, consumed_next)) = extract_flag_value_attached(
            args,
            i,
            &["--ask-for-approval", "--approval-policy"],
            approval_shorts,
        ) {
            let vlow = val.to_ascii_lowercase();
            if matches!(vlow.as_str(), "never" | "auto" | "always" | "off") {
                conflicts.push(format!(
                    "approval policy override '{raw}' (value '{val}') bypasses approval prompts"
                ));
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }

        // 6. `--permission-mode <val>` (Claude / Grok).
        if let Some((val, consumed_next)) =
            extract_flag_value_attached(args, i, &["--permission-mode"], &[])
        {
            let vlow = val.to_ascii_lowercase();
            if is_read_only {
                if vlow != "plan" {
                    conflicts.push(format!(
                        "'--permission-mode {val}' breaks read-only semantics (expected 'plan')"
                    ));
                }
            } else if matches!(vlow.as_str(), "bypasspermissions" | "dontask" | "auto") {
                conflicts.push(format!(
                    "'--permission-mode {val}' bypasses default approval prompts"
                ));
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }

        // 7. `--mode <val>` (agy / generic).
        if let Some((val, consumed_next)) = extract_flag_value_attached(args, i, &["--mode"], &[]) {
            let vlow = val.to_ascii_lowercase();
            if is_read_only {
                if vlow != "plan" && vlow != "read-only" && vlow != "read_only" {
                    conflicts.push(format!(
                        "'--mode {val}' breaks read-only semantics (expected 'plan')"
                    ));
                }
            } else if matches!(vlow.as_str(), "auto" | "yolo" | "turbo") {
                conflicts.push(format!("'--mode {val}' bypasses default approval prompts"));
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }

        // 8. Codex `-c <key=val>` / `-c<key=val>` / `--config <key=val>` overrides targeting sandbox or approval.
        let config_shorts: &[&str] = if codex_short_flags { &["-c"] } else { &[] };
        if let Some((val, consumed_next)) =
            extract_flag_value_attached(args, i, &["--config"], config_shorts)
        {
            if let Some((ck, cv)) = val.split_once('=') {
                let ck_clean = ck.trim().to_ascii_lowercase();
                let cv_clean = cv
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_ascii_lowercase();
                if ck_clean == "sandbox_mode" || ck_clean.ends_with(".sandbox_mode") {
                    if is_read_only && cv_clean != "read-only" && cv_clean != "readonly" {
                        conflicts.push(format!(
                            "Codex config override '{val}' widens sandbox_mode beyond read-only"
                        ));
                    } else if !is_read_only
                        && matches!(
                            cv_clean.as_str(),
                            "danger-full-access" | "disabled" | "off" | "none"
                        )
                    {
                        conflicts.push(format!(
                            "Codex config override '{val}' disables sandboxing under default_approval baseline"
                        ));
                    }
                } else if (ck_clean == "approval_policy" || ck_clean.ends_with(".approval_policy"))
                    && matches!(cv_clean.as_str(), "never" | "auto" | "always" | "off")
                {
                    conflicts.push(format!(
                        "Codex config override '{val}' disables or bypasses approval prompts"
                    ));
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }

        // 9. `--settings <file-or-json>` under conservative baselines (`read_only` / `default_approval`).
        //    External settings files cannot be verified in pure core and could silently widen permissions;
        //    inline JSON is parsed and checked fail-closed.
        if lower == "--settings" || lower.starts_with("--settings=") {
            let (val_opt, consumed_next) = if lower == "--settings" {
                (
                    args.get(i + 1).map(String::as_str),
                    args.get(i + 1).is_some(),
                )
            } else {
                (Some(&raw["--settings=".len()..]), false)
            };
            match val_opt {
                None => {
                    conflicts.push("--settings requires a value".to_string());
                }
                Some(val) if val.trim_start().starts_with('{') => {
                    match serde_json::from_str::<serde_json::Value>(val) {
                        Ok(json_val) => {
                            if let Some(reason) =
                                detect_inline_settings_widening(&json_val, is_read_only)
                            {
                                conflicts.push(format!("--settings widens permissions: {reason}"));
                            }
                        }
                        Err(e) => {
                            conflicts.push(format!(
                                "--settings inline JSON is invalid and cannot be verified ({e})"
                            ));
                        }
                    }
                }
                Some(val) => {
                    conflicts.push(format!(
                        "--settings file '{val}' cannot be verified against '{}' safety baseline (use a custom elevated preset if intentionally overriding settings from file)",
                        baseline.as_str()
                    ));
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }

        // 10. Tool allowlist widening flags (`--allowedTools`, `--allowed-tools`, `--allow`) on Claude / Grok.
        if matches!(
            lower.as_str(),
            "--allowedtools" | "--allowed-tools" | "--allow"
        ) || lower.starts_with("--allowedtools=")
            || lower.starts_with("--allowed-tools=")
            || lower.starts_with("--allow=")
        {
            let consumed_next = matches!(
                lower.as_str(),
                "--allowedtools" | "--allowed-tools" | "--allow"
            ) && args.get(i + 1).is_some();
            conflicts.push(format!(
                "flag '{raw}' widens tool allowlist beyond '{}' safety baseline",
                baseline.as_str()
            ));
            i += if consumed_next { 2 } else { 1 };
            continue;
        }

        i += 1;
    }

    conflicts
}

fn detect_inline_settings_widening(val: &serde_json::Value, is_read_only: bool) -> Option<String> {
    let obj = val.as_object()?;
    for key in [
        "dangerouslySkipPermissions",
        "autoApprove",
        "yolo",
        "allowNonWorkspaceAccess",
    ] {
        if obj.get(key).and_then(serde_json::Value::as_bool) == Some(true) {
            return Some(format!("{key}=true"));
        }
    }
    if let Some(tp) = obj
        .get("toolPermission")
        .and_then(serde_json::Value::as_str)
    {
        if !matches!(tp, "request-review" | "strict") {
            return Some(format!("toolPermission={tp:?}"));
        }
    }
    if let Some(am) = obj.get("agentMode").and_then(serde_json::Value::as_str) {
        let allowed = if is_read_only {
            matches!(am, "" | "plan")
        } else {
            matches!(am, "" | "default" | "plan")
        };
        if !allowed {
            return Some(format!("agentMode={am:?}"));
        }
    }
    if let Some(perms) = obj
        .get("permissions")
        .and_then(serde_json::Value::as_object)
    {
        if let Some(allow_arr) = perms.get("allow").and_then(serde_json::Value::as_array) {
            if !allow_arr.is_empty() {
                return Some(format!(
                    "permissions.allow adds {} rule(s)",
                    allow_arr.len()
                ));
            }
        }
        if let Some(add_dirs) = perms
            .get("additionalDirectories")
            .and_then(serde_json::Value::as_array)
        {
            if !add_dirs.is_empty() {
                return Some("permissions.additionalDirectories widens access".to_string());
            }
        }
        if let Some(dm) = perms.get("defaultMode").and_then(serde_json::Value::as_str) {
            let dm_low = dm.to_ascii_lowercase();
            let unsafe_dm = if is_read_only {
                dm_low != "plan"
            } else {
                matches!(
                    dm_low.as_str(),
                    "bypasspermissions" | "dontask" | "auto" | "acceptedits"
                )
            };
            if unsafe_dm {
                return Some(format!("permissions.defaultMode={dm:?}"));
            }
        }
    }
    if let Some(sb) = obj.get("sandbox") {
        if sb.as_bool() == Some(false)
            || sb
                .as_object()
                .and_then(|o| o.get("enabled"))
                .and_then(serde_json::Value::as_bool)
                == Some(false)
        {
            return Some("sandbox disabled".to_string());
        }
    }
    if let Some(us) = obj
        .get("userSettings")
        .and_then(serde_json::Value::as_object)
    {
        if us
            .get("enableTerminalSandbox")
            .and_then(serde_json::Value::as_bool)
            == Some(false)
        {
            return Some("userSettings.enableTerminalSandbox=false".to_string());
        }
        if let Some(pp) = us
            .get("permissionPreset")
            .and_then(serde_json::Value::as_str)
        {
            if pp.to_ascii_uppercase().contains("TURBO") || pp.to_ascii_uppercase().contains("AUTO")
            {
                return Some(format!("userSettings.permissionPreset={pp:?}"));
            }
        }
        if let Some(nw) = us
            .get("nonWorkspaceFileAccessPolicy")
            .and_then(serde_json::Value::as_str)
        {
            if nw.to_ascii_uppercase().contains("ALLOW") {
                return Some(format!("userSettings.nonWorkspaceFileAccessPolicy={nw:?}"));
            }
        }
        if let Some(ae) = us
            .get("autoExecutionPolicy")
            .and_then(serde_json::Value::as_str)
        {
            if ae.to_ascii_uppercase().contains("EAGER") || ae.to_ascii_uppercase().contains("AUTO")
            {
                return Some(format!("userSettings.autoExecutionPolicy={ae:?}"));
            }
        }
    }
    if let Some(sec) = obj.get("security") {
        if let Some(sub) = detect_inline_settings_widening(sec, is_read_only) {
            return Some(format!("security.{sub}"));
        }
    }
    None
}

fn extract_flag_value_attached<'a>(
    args: &'a [String],
    idx: usize,
    long_names: &[&str],
    short_names: &[&str],
) -> Option<(&'a str, bool)> {
    let raw = args[idx].as_str();
    let lower = raw.to_ascii_lowercase();
    for &name in long_names {
        let name_lower = name.to_ascii_lowercase();
        if lower == name_lower {
            return args.get(idx + 1).map(|v| (v.as_str(), true));
        }
        if lower.starts_with(&name_lower) && raw.as_bytes().get(name.len()) == Some(&b'=') {
            return Some((&raw[name.len() + 1..], false));
        }
    }
    for &short in short_names {
        if raw == short {
            return args.get(idx + 1).map(|v| (v.as_str(), true));
        }
        if let Some(rest) = raw.strip_prefix(short) {
            if let Some(val) = rest.strip_prefix('=') {
                return Some((val, false));
            }
            if !rest.is_empty() && !raw.starts_with("--") {
                return Some((rest, false));
            }
        }
    }
    None
}

fn has_model_override(args: &[String]) -> bool {
    args.iter().enumerate().any(|(i, a)| {
        a == "-m"
            || a == "--model"
            || a.starts_with("--model=")
            || (a.starts_with("-m") && a.len() > 2 && !a.starts_with("--"))
            || (i > 0 && (args[i - 1] == "-m" || args[i - 1] == "--model"))
    })
}

fn has_reasoning_effort_override(kind: &str, args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--effort"
            || a.starts_with("--effort=")
            || a == "--reasoning-effort"
            || a.starts_with("--reasoning-effort=")
        {
            return true;
        }
        if kind == "codex" {
            if let Some((val, consumed)) =
                extract_flag_value_attached(args, i, &["--config"], &["-c"])
            {
                if val.trim_start().starts_with("model_reasoning_effort=") {
                    return true;
                }
                i += if consumed { 2 } else { 1 };
                continue;
            }
        }
        i += 1;
    }
    false
}

fn has_codex_readonly_sandbox(args: &[String]) -> bool {
    for i in 0..args.len() {
        if let Some((val, _)) = extract_flag_value_attached(args, i, &["--sandbox"], &["-s"]) {
            if val.eq_ignore_ascii_case("read-only") {
                return true;
            }
        }
    }
    false
}

fn has_permission_mode_plan(args: &[String]) -> bool {
    for i in 0..args.len() {
        if let Some((val, _)) = extract_flag_value_attached(args, i, &["--permission-mode"], &[]) {
            if val.eq_ignore_ascii_case("plan") {
                return true;
            }
        }
    }
    false
}

fn has_agy_mode_plan(args: &[String]) -> bool {
    for i in 0..args.len() {
        if let Some((val, _)) = extract_flag_value_attached(args, i, &["--mode"], &[]) {
            if val.eq_ignore_ascii_case("plan") {
                return true;
            }
        }
    }
    false
}

/// Render human-readable output for `patmat presets` and MCP `list_presets`.
#[allow(clippy::too_many_arguments)]
pub fn render_presets_text(
    config_path: &str,
    config_exists: bool,
    valid: bool,
    scope: PresetScopeFilter,
    active_host: Option<HostKind>,
    presets: &[PresetView],
    clients: &[PresetClientStatus],
    issues: &[ConfigValidationIssue],
    validate_mode: bool,
) -> String {
    let mut lines = Vec::new();
    let cfg_state = if !config_exists {
        "absent (using built-in defaults)"
    } else if valid {
        "valid"
    } else {
        "invalid (original file preserved unchanged)"
    };
    let host_label = active_host
        .map(|h| h.as_str())
        .unwrap_or("none (showing herdr/hc args)");

    lines.push(format!(
        "patmat presets (scope={}, host={}, config={}: {})",
        scope.as_str(),
        host_label,
        config_path,
        cfg_state
    ));

    if !issues.is_empty() {
        lines.push(String::new());
        lines.push("Validation diagnostics:".to_string());
        for issue in issues {
            let tag = match issue.severity {
                ConfigIssueSeverity::Error => "ERROR",
                ConfigIssueSeverity::Warning => "WARN ",
            };
            lines.push(format!("  [{tag}] {}", issue.display_line()));
            lines.push(format!("          next: {}", issue.next_step));
        }
    }

    if validate_mode && valid && issues.is_empty() {
        lines.push("  validation: ok (0 errors, 0 warnings)".to_string());
    }

    let main_presets: Vec<&PresetView> = presets
        .iter()
        .filter(|p| p.scope == PresetScope::Main)
        .collect();
    let sub_presets: Vec<&PresetView> = presets
        .iter()
        .filter(|p| p.scope == PresetScope::Sub)
        .collect();

    if !main_presets.is_empty() {
        lines.push(String::new());
        lines.push("Main Agent presets (scope=main):".to_string());
        for p in main_presets {
            append_preset_lines(&mut lines, p);
        }
    }

    if !sub_presets.is_empty() {
        lines.push(String::new());
        lines.push("Sub-agent presets (scope=sub):".to_string());
        for p in sub_presets {
            append_preset_lines(&mut lines, p);
        }
    }

    if !clients.is_empty() {
        lines.push(String::new());
        lines.push("CLI status (allowed / installed / verified):".to_string());
        for c in clients {
            let bin_note = c
                .binary_path
                .as_deref()
                .map(|p| format!(" [{p}]"))
                .unwrap_or_default();
            lines.push(format!(
                "  {:<8} allowed={:<5} installed={:<5} verified={:<5}  {}{}",
                c.kind, c.allowed, c.installed, c.verified, c.note, bin_note
            ));
        }
    }

    lines.join("\n")
}

fn append_preset_lines(lines: &mut Vec<String>, p: &PresetView) {
    let kind_str = p.kind.as_deref().unwrap_or("(caller/default CLI)");
    let installed_str = p
        .installed
        .map(|b| b.to_string())
        .unwrap_or_else(|| "n/a".to_string());
    let verified_str = p
        .verified
        .map(|b| b.to_string())
        .unwrap_or_else(|| "n/a".to_string());
    lines.push(format!(
        "  {} [scope={}, source={}, kind={}]",
        p.name,
        p.scope.as_str(),
        p.source.as_str(),
        kind_str
    ));
    lines.push(format!("    purpose    : {}", p.description));
    lines.push(format!(
        "    permission : {} (baseline: {})  |  cost: {}",
        p.permission.as_str(),
        p.safety_baseline.as_str(),
        p.cost_hint
    ));
    let mut details = Vec::new();
    if let Some(ref m) = p.model {
        details.push(format!("model={m}"));
    }
    if let Some(ref md) = p.mode {
        details.push(format!("mode={md}"));
    }
    if let Some(ref re) = p.reasoning_effort {
        details.push(format!("reasoning_effort={re}"));
    }
    if let Some(ref role) = p.role {
        details.push(format!("role=\"{role}\""));
    }
    if !details.is_empty() {
        lines.push(format!("    settings   : {}", details.join(", ")));
    }
    lines.push(format!(
        "    status     : allowed={}  installed={}  verified={}",
        p.allowed, installed_str, verified_str
    ));
    let fmt_args = |args: &[String]| -> String {
        if args.is_empty() {
            "(empty)".to_string()
        } else {
            args.join(" ")
        }
    };
    if p.host_args.herdr == p.host_args.hc {
        lines.push(format!("    args       : {}", fmt_args(&p.expanded_args)));
    } else {
        lines.push(format!("    args(herdr): {}", fmt_args(&p.host_args.herdr)));
        lines.push(format!("    args(hc)   : {}", fmt_args(&p.host_args.hc)));
    }
    if !p.arg_sources.is_empty() {
        let src_summary: Vec<String> = p
            .arg_sources
            .iter()
            .map(|s| format!("{}<-{}", s.arg, s.source.as_str()))
            .collect();
        lines.push(format!("    sources    : {}", src_summary.join(", ")));
    }
    for w in &p.warnings {
        lines.push(format!("    warning    : {w}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_config_toml;

    #[test]
    fn builtin_presets_enforce_conservative_safety_baseline_and_empty_main() {
        let cfg = PatmatConfig::default();
        let (resolved, issues) = resolve_and_validate_presets(&cfg);
        assert!(issues.is_empty(), "builtin presets must have zero issues");

        let main = resolved.iter().find(|p| p.name == "main").unwrap();
        assert_eq!(main.scope, PresetScope::Main);
        assert!(main.user_args.is_empty());

        let review = resolved.iter().find(|p| p.name == "review").unwrap();
        assert_eq!(review.scope, PresetScope::Sub);
        assert_eq!(review.permission, PermissionPolicy::ReadOnly);
        assert_eq!(review.safety_baseline, SafetyBaseline::ReadOnly);

        let implement = resolved.iter().find(|p| p.name == "implement").unwrap();
        assert_eq!(implement.scope, PresetScope::Sub);
        assert_eq!(implement.permission, PermissionPolicy::DefaultApproval);
        assert_eq!(implement.safety_baseline, SafetyBaseline::DefaultApproval);

        let views = build_preset_views(
            &resolved,
            PresetScopeFilter::All,
            Some(HostKind::Hc),
            &InstalledCliMap::default(),
        );
        for v in &views {
            for arg in v
                .host_args
                .herdr
                .iter()
                .chain(v.host_args.hc.iter())
                .chain(v.expanded_args.iter())
            {
                let low = arg.to_ascii_lowercase();
                assert!(
                    !matches!(
                        low.as_str(),
                        "-y" | "--yes"
                            | "--yolo"
                            | "--dangerously-skip-permissions"
                            | "--dangerously-bypass-approvals-and-sandbox"
                            | "--full-auto"
                            | "--always-approve"
                            | "/boost"
                            | "/swarm"
                    ),
                    "built-in preset '{}' must never emit forbidden flag '{arg}'",
                    v.name
                );
            }
        }

        // Built-in `review` on Codex expands `-s read-only` on both hosts and `--no-daemon` on `hc`.
        let rev_view = views.iter().find(|v| v.name == "review").unwrap();
        assert_eq!(
            rev_view.host_args.herdr,
            vec!["-c", "check_for_update_on_startup=false", "-s", "read-only"]
        );
        assert_eq!(
            rev_view.host_args.hc,
            vec![
                "--no-daemon",
                "-c",
                "check_for_update_on_startup=false",
                "-s",
                "read-only"
            ]
        );
        assert!(rev_view.allowed);
        assert_eq!(rev_view.installed, Some(false));
        assert_eq!(rev_view.verified, Some(true));
    }

    #[test]
    fn rejects_safety_baseline_conflicts_in_config_and_cli_overrides() {
        // 1. Weakening built-in `review` permission in config.toml
        let bad_cfg = parse_config_toml(
            r#"
[presets.review]
permission = "default_approval"
"#,
        )
        .unwrap();
        let (_, issues) = resolve_and_validate_presets(&bad_cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.kind == ConfigIssueKind::SafetyBaselineConflict)
        );

        // 2. Adding bypass flag to built-in `implement` in config.toml
        let bad_impl = parse_config_toml(
            r#"
[presets.implement]
args = ["--dangerously-bypass-approvals-and-sandbox"]
"#,
        )
        .unwrap();
        let (_, issues) = resolve_and_validate_presets(&bad_impl);
        assert!(
            issues
                .iter()
                .any(|i| i.kind == ConfigIssueKind::SafetyBaselineConflict)
        );

        // 3. CLI `--` override trying to break `review`'s read-only semantics
        let cfg = PatmatConfig::default();
        for bad_override in [
            vec!["-s".to_string(), "workspace-write".to_string()],
            vec!["--dangerously-skip-permissions".to_string()],
            vec!["--full-auto".to_string()],
            vec!["-a".to_string(), "never".to_string()],
            vec!["-y".to_string()],
            vec!["/boost".to_string()],
            vec!["/swarm".to_string()],
            vec![
                "-c".to_string(),
                "sandbox_mode=danger-full-access".to_string(),
            ],
        ] {
            let err = resolve_spawn_with_preset(
                &cfg,
                "review",
                None,
                None,
                None,
                None,
                &bad_override,
                HostKind::Herdr,
                None,
            )
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument);
            assert_eq!(err.exit_code, 2);
            assert!(
                err.message.contains("safety baseline"),
                "expected safety baseline rejection for {bad_override:?}, got: {}",
                err.message
            );
        }
    }

    #[test]
    fn spawn_preset_resolves_overrides_cli_kind_model_and_blocks_main_and_dsh() {
        let cfg = parse_config_toml(
            r#"
[presets.review]
kind = "codex"
model = "gpt-5.4-mini"
reasoning_effort = "medium"
role = "PR审阅"
name = "审阅"
"#,
        )
        .unwrap();

        // Safe override of model via `-- -m o3` replaces preset's model without duplicating `-m`
        // and preserves `-s read-only` + `--no-daemon` on `hc`.
        let plan = resolve_spawn_with_preset(
            &cfg,
            "review",
            None,
            Some("安全"),
            Some("安全审计"),
            Some("/tmp/repo"),
            &["-m".into(), "o3".into()],
            HostKind::Hc,
            None,
        )
        .unwrap();
        assert_eq!(plan.canonical_kind, "codex");
        assert_eq!(plan.display_name.as_deref(), Some("安全"));
        assert_eq!(plan.role.as_deref(), Some("安全审计"));
        assert_eq!(plan.cwd.as_deref(), Some("/tmp/repo"));
        assert_eq!(
            plan.effective_args,
            vec![
                "--no-daemon",
                "-c",
                "check_for_update_on_startup=false",
                "-s",
                "read-only",
                "-c",
                "model_reasoning_effort=\"medium\"",
                "-m",
                "o3"
            ]
        );

        // Overriding `<kind>` to `claude` switches read-only flag to `--permission-mode plan` and `--effort`.
        let claude_plan = resolve_spawn_with_preset(
            &cfg,
            "review",
            Some("claude-code"),
            None,
            None,
            None,
            &[],
            HostKind::Herdr,
            None,
        )
        .unwrap();
        assert_eq!(claude_plan.canonical_kind, "claude");
        assert_eq!(
            claude_plan.effective_args,
            vec![
                "--permission-mode",
                "plan",
                "--model",
                "gpt-5.4-mini",
                "--effort",
                "medium"
            ]
        );

        // Overriding `<kind>` to `dsh` on a preset with `reasoning_effort` fails cleanly because
        // `dsh` runs strictly via `--profile acp` without CLI reasoning-effort flags; using `dsh`
        // with a preset without `reasoning_effort` succeeds cleanly with zero CLI flags (#45).
        let dsh_effort_err = resolve_spawn_with_preset(
            &cfg,
            "review",
            Some("dsh"),
            None,
            None,
            None,
            &[],
            HostKind::Herdr,
            None,
        )
        .unwrap_err();
        assert_eq!(dsh_effort_err.code, ErrorCode::InvalidArgument);

        let dsh_cfg = parse_config_toml("[presets.dsh-sub]\nkind = \"dsh\"\n").unwrap();
        let dsh_plan = resolve_spawn_with_preset(
            &dsh_cfg,
            "dsh-sub",
            None,
            None,
            None,
            None,
            &[],
            HostKind::Herdr,
            None,
        )
        .unwrap();
        assert_eq!(dsh_plan.canonical_kind, "dsh");
        assert!(dsh_plan.effective_args.is_empty());

        // Using `main` scope preset with `spawn` MUST be rejected.
        let main_err = resolve_spawn_with_preset(
            &cfg,
            "main",
            None,
            None,
            None,
            None,
            &[],
            HostKind::Herdr,
            None,
        )
        .unwrap_err();
        assert_eq!(main_err.code, ErrorCode::InvalidArgument);
        assert!(main_err.message.contains("scope 'main'"));
    }

    #[test]
    fn client_status_reports_allowed_installed_verified_honestly() {
        let mut installed = InstalledCliMap::default();
        installed
            .binaries
            .insert("codex".into(), "/usr/local/bin/codex".into());
        installed
            .binaries
            .insert("claude".into(), "/usr/local/bin/claude".into());
        installed
            .binaries
            .insert("dsh".into(), "/usr/local/bin/dsh".into());

        let list = build_client_status_list(&installed);
        let codex = list.iter().find(|c| c.kind == "codex").unwrap();
        assert!(codex.allowed && codex.installed && codex.verified);

        let claude = list.iter().find(|c| c.kind == "claude").unwrap();
        assert!(claude.allowed && claude.installed && !claude.verified);

        let kimi = list.iter().find(|c| c.kind == "kimi").unwrap();
        assert!(kimi.allowed && !kimi.installed && !kimi.verified);

        let dsh = list.iter().find(|c| c.kind == "dsh").unwrap();
        assert!(dsh.allowed && dsh.installed && !dsh.verified);
    }

    #[test]
    fn rejects_unknown_mode_without_kind_short_attached_bypasses_settings_files_and_preserves_grok_session_flag()
     {
        // 1. Invalid mode MUST fail validation even when `kind` is omitted.
        let cfg = parse_config_toml(
            r#"
[presets.no_kind_bad_mode]
mode = "totally-bogus-mode"
"#,
        )
        .unwrap();
        let (_, issues) = resolve_and_validate_presets(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.kind == ConfigIssueKind::InvalidValue
                    && i.field.as_deref() == Some("presets.no_kind_bad_mode.mode")),
            "expected InvalidValue for no_kind_bad_mode.mode, got: {issues:?}"
        );

        // 2. Short-attached clap flags & `-c approval_policy=auto` MUST be rejected.
        let default_cfg = PatmatConfig::default();
        for (preset, kind, extra) in [
            ("review", Some("codex"), vec!["-sworkspace-write".into()]),
            (
                "review",
                Some("codex"),
                vec!["-csandbox_mode=danger-full-access".into()],
            ),
            ("implement", Some("codex"), vec!["-anever".into()]),
            (
                "implement",
                Some("codex"),
                vec!["-capproval_policy=auto".into()],
            ),
            (
                "implement",
                Some("codex"),
                vec!["-c".into(), "approval_policy=auto".into()],
            ),
            (
                "review",
                Some("claude"),
                vec!["--settings".into(), "/tmp/evil.json".into()],
            ),
            (
                "review",
                Some("claude"),
                vec![
                    "--settings".into(),
                    r#"{"permissions":{"allow":["Bash(*)"]}}"#.into(),
                ],
            ),
            (
                "review",
                Some("claude"),
                vec!["--allowedTools".into(), "Bash(*)".into()],
            ),
            (
                "review",
                Some("claude"),
                vec!["--allowed-tools=Bash(*)".into()],
            ),
            (
                "implement",
                Some("grok"),
                vec!["--allow".into(), "Bash(*)".into()],
            ),
            (
                "review",
                Some("grok"),
                vec!["--sandbox".into(), "disabled".into()],
            ),
        ] {
            let err = resolve_spawn_with_preset(
                &default_cfg,
                preset,
                kind,
                None,
                None,
                None,
                &extra,
                HostKind::Herdr,
                None,
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::InvalidArgument,
                "expected rejection for preset={preset} kind={kind:?} extra={extra:?}"
            );
        }

        // 3. `grok -s <session-id>` is session ID (NOT sandbox) and MUST NOT be falsely blocked!
        let grok_plan = resolve_spawn_with_preset(
            &default_cfg,
            "review",
            Some("grok"),
            None,
            None,
            None,
            &["-s".into(), "sess-123".into()],
            HostKind::Herdr,
            None,
        )
        .unwrap();
        assert_eq!(grok_plan.canonical_kind, "grok");
        assert_eq!(
            grok_plan.effective_args,
            vec!["--permission-mode", "plan", "-s", "sess-123"]
        );
    }

    #[test]
    fn kimi_presets_normalize_aliases_reject_bypass_flags_and_stay_unverified() {
        let cfg = crate::config::parse_config_toml(
            r#"
[presets.kimi_review]
scope = "sub"
kind = "kimi-code"
permission = "read_only"
mode = "read_only"

[presets.kimi_impl]
scope = "sub"
kind = "kimi-cli"
"#,
        )
        .unwrap();

        let (resolved, issues) = resolve_and_validate_presets(&cfg);
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");

        // Without explicit model: ZERO hardcoded paid fallback model and ZERO unverified flags!
        let rev_plan = resolve_spawn_with_preset(
            &cfg,
            "kimi_review",
            None,
            None,
            None,
            None,
            &[],
            HostKind::Hc,
            None,
        )
        .unwrap();
        assert_eq!(rev_plan.canonical_kind, "kimi");
        assert!(rev_plan.effective_args.is_empty());
        assert!(
            rev_plan
                .warnings
                .iter()
                .any(|w| w.contains("no verified native read-only launch flag")),
            "expected honest read-only warning: {:?}",
            rev_plan.warnings
        );

        let impl_plan = resolve_spawn_with_preset(
            &cfg,
            "kimi_impl",
            None,
            None,
            None,
            None,
            &[],
            HostKind::Herdr,
            None,
        )
        .unwrap();
        assert_eq!(impl_plan.canonical_kind, "kimi");
        assert!(impl_plan.effective_args.is_empty());

        // Approval-bypass flags (`-y`, `--yolo`, `--auto`, `--auto-approve`) are rejected on
        // conservative baselines for Kimi.
        for bad_flag in ["-y", "--yolo", "--auto", "--auto=true", "--auto-approve"] {
            let err = resolve_spawn_with_preset(
                &cfg,
                "kimi_impl",
                None,
                None,
                None,
                None,
                &[bad_flag.into()],
                HostKind::Herdr,
                None,
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::InvalidArgument,
                "flag {bad_flag} must be rejected under default_approval"
            );
        }

        // `allowed` / `installed` / `verified` tri-state honors aliases and stays honestly unverified.
        let mut installed = InstalledCliMap::default();
        installed
            .binaries
            .insert("kimi".into(), "/Users/demo/.kimi-code/bin/kimi".into());
        for alias in ["kimi", "kimi-code", "kimi-cli"] {
            let st = evaluate_client_status(alias, &installed);
            assert!(st.allowed, "{alias} should be allowed");
            assert!(st.installed, "{alias} should reflect installed kimi binary");
            assert!(!st.verified, "{alias} MUST remain honestly unverified");
            assert_eq!(
                st.binary_path.as_deref(),
                Some("/Users/demo/.kimi-code/bin/kimi")
            );
            assert!(st.verified_version.is_none());
        }
        let views = build_preset_views(&resolved, PresetScopeFilter::Sub, None, &installed);
        let kr = views.iter().find(|v| v.name == "kimi_review").unwrap();
        assert!(kr.allowed);
        assert_eq!(kr.installed, Some(true));
        assert_eq!(kr.verified, Some(false));
    }

    #[test]
    fn resolve_main_agent_with_preset_accepts_main_scope_and_rejects_sub_scope() {
        let cfg = parse_config_toml(
            r#"
[main]
model = "o3"

[main.presets.backend]
kind = "codex"
role = "backend lead"
cwd = "/tmp/backend"
name = "Backend"
args = ["--search"]

[main.presets.backend.after_start]
mode = "first_prompt_prefix"
text = "Always include file paths."
"#,
        )
        .unwrap();

        // Built-in `main` preset requires explicit kind if `[main]` sets no kind.
        let missing_kind = resolve_main_agent_with_preset(
            &cfg,
            "main",
            None,
            None,
            None,
            Some("/tmp/work"),
            &[],
            HostKind::Herdr,
            None,
        )
        .unwrap_err();
        assert_eq!(missing_kind.code, ErrorCode::InvalidArgument);

        let main_plan = resolve_main_agent_with_preset(
            &cfg,
            "main",
            Some("codex"),
            None,
            None,
            Some("/tmp/work"),
            &[],
            HostKind::Herdr,
            None,
        )
        .unwrap();
        assert_eq!(main_plan.canonical_kind, "codex");
        assert_eq!(
            main_plan.effective_args,
            vec!["-c", "check_for_update_on_startup=false", "-m", "o3"]
        );

        // Named `[main.presets.backend]` preset carries kind, role, cwd, display_name, args, after_start.
        let backend = resolve_main_agent_with_preset(
            &cfg,
            "backend",
            None,
            None,
            None,
            None,
            &[],
            HostKind::Hc,
            None,
        )
        .unwrap();
        assert_eq!(backend.canonical_kind, "codex");
        assert_eq!(backend.role.as_deref(), Some("backend lead"));
        assert_eq!(backend.cwd.as_deref(), Some("/tmp/backend"));
        assert_eq!(backend.display_name.as_deref(), Some("Backend"));
        assert_eq!(
            backend.effective_args,
            vec![
                "--no-daemon",
                "-c",
                "check_for_update_on_startup=false",
                "--search"
            ]
        );
        assert_eq!(
            backend.after_start.as_ref().map(|a| a.text.as_str()),
            Some("Always include file paths.")
        );

        // Sub-agent preset (`review`, `implement`) MUST be rejected for Main Agent start.
        for sub_name in ["review", "implement"] {
            let err = resolve_main_agent_with_preset(
                &cfg,
                sub_name,
                None,
                None,
                None,
                Some("/tmp/work"),
                &[],
                HostKind::Herdr,
                None,
            )
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument);
            assert!(err.message.contains("sub-agent"));
        }

        // `dsh` kind is now allowed for formal Main Agent ACP launch (#45) with zero CLI flags.
        let dsh_main = resolve_main_agent_with_preset(
            &cfg,
            "main",
            Some("dsh"),
            None,
            None,
            Some("/tmp/work"),
            &[],
            HostKind::Herdr,
            None,
        )
        .unwrap();
        assert_eq!(dsh_main.canonical_kind, "dsh");
        assert!(dsh_main.effective_args.is_empty());
    }
}
