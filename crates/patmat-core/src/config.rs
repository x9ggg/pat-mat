//! Unified, zero-dependency, strict TOML 1.0 parser and configuration schema for
//! `~/.config/patmat/config.toml` (Phase 2 Issue #23; shared by #21, #23, #24, #31, #33).
//!
//! Pure deterministic domain logic: performs no filesystem, environment, socket, process, or
//! database access. Callers read the raw file contents and pass them to [`parse_config_toml`] or
//! [`validate_config_toml`]. Original configuration files are never mutated on parse/validation
//! failures.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::error::{ErrorCode, ErrorRecovery, PatmatError};
use crate::identity::HostKind;
use crate::spawn::{check_display_name_width, normalize_spawn_kind, sanitize_one_line};
use crate::transport::{
    MAX_NETWORK_MAX_BODY_BYTES, MAX_RELAY_MAX_BYTES, MAX_RELAY_TTL_SECS,
    MIN_NETWORK_MAX_BODY_BYTES, MIN_RELAY_MAX_BYTES, MIN_RELAY_TTL_SECS, NetworkConfig,
    RelayConfig, validate_configured_loopback_origin, validate_loopback_listen_addr,
};

/// Current supported `schema_version` in `~/.config/patmat/config.toml`.
pub const CONFIG_SCHEMA_VERSION: i64 = 1;

/// Canonical configuration file name inside the patmat config directory.
pub const CONFIG_FILE_NAME: &str = "config.toml";

/// Default per-parent concurrent sub-agent limit (`[concurrency].max_per_parent`, #31).
pub const DEFAULT_MAX_SUBAGENTS_PER_PARENT: usize = 4;

/// Default global concurrent sub-agent limit (`[concurrency].max_global`, #31).
pub const DEFAULT_MAX_SUBAGENTS_GLOBAL: usize = 10;

/// Default history retention windows in days (`[retention]`, #33; mirrors Phase 1 SQLite defaults).
pub const DEFAULT_RETENTION_NOTICE_DAYS: u64 = 7;
pub const DEFAULT_RETENTION_TOMBSTONE_DAYS: u64 = 7;
pub const DEFAULT_RETENTION_ENDED_INSTANCE_DAYS: u64 = 30;
pub const DEFAULT_RETENTION_ANSWERED_ASK_DAYS: u64 = 30;
pub const DEFAULT_RETENTION_OPEN_ASK_DAYS: u64 = 90;
pub const DEFAULT_RETENTION_MAX_MIGRATION_BACKUPS: usize = 2;

/// Top-level sections recognized in `~/.config/patmat/config.toml`.
pub const KNOWN_TOP_LEVEL_KEYS: &[&str] = &[
    "schema_version",
    "main",
    "presets",
    "naming",
    "card",
    "concurrency",
    "retention",
    "relay",
    "network",
];

/// Severity of a configuration validation diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigIssueSeverity {
    Error,
    Warning,
}

/// Machine-readable classification of a configuration validation diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigIssueKind {
    SyntaxError,
    DuplicateKey,
    DuplicatePreset,
    InvalidType,
    InvalidValue,
    UnknownSection,
    UnknownField,
    UnsupportedKind,
    ClientUnsupported,
    SafetyBaselineConflict,
    SchemaVersionUnsupported,
    IoError,
}

/// One structured diagnostic produced when parsing or validating `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigValidationIssue {
    pub severity: ConfigIssueSeverity,
    pub kind: ConfigIssueKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    pub message: String,
    pub next_step: String,
}

impl ConfigValidationIssue {
    pub fn error(
        kind: ConfigIssueKind,
        message: impl Into<String>,
        next_step: impl Into<String>,
    ) -> Self {
        Self {
            severity: ConfigIssueSeverity::Error,
            kind,
            preset: None,
            field: None,
            line: None,
            column: None,
            message: message.into(),
            next_step: next_step.into(),
        }
    }

    pub fn warning(
        kind: ConfigIssueKind,
        message: impl Into<String>,
        next_step: impl Into<String>,
    ) -> Self {
        Self {
            severity: ConfigIssueSeverity::Warning,
            kind,
            preset: None,
            field: None,
            line: None,
            column: None,
            message: message.into(),
            next_step: next_step.into(),
        }
    }

    pub fn with_preset(mut self, preset: impl Into<String>) -> Self {
        self.preset = Some(preset.into());
        self
    }

    pub fn with_field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }

    pub fn with_location(mut self, line: Option<usize>, column: Option<usize>) -> Self {
        self.line = line;
        self.column = column;
        self
    }

    /// Map this diagnostic to the canonical [`ErrorCode`] for CLI exit status and MCP errors.
    pub fn error_code(&self) -> ErrorCode {
        match self.kind {
            ConfigIssueKind::ClientUnsupported => ErrorCode::ClientUnsupported,
            ConfigIssueKind::UnsupportedKind => ErrorCode::UnsupportedKind,
            _ => ErrorCode::InvalidArgument,
        }
    }

    /// Format a compact, human-readable diagnostic line.
    pub fn display_line(&self) -> String {
        let loc = match (self.line, self.column) {
            (Some(l), Some(c)) => format!(" (line {l}, col {c})"),
            (Some(l), None) => format!(" (line {l})"),
            _ => String::new(),
        };
        let scope = match (&self.preset, &self.field) {
            (Some(p), Some(f)) => format!("[preset={p} field={f}] "),
            (Some(p), None) => format!("[preset={p}] "),
            (None, Some(f)) => format!("[{f}] "),
            (None, None) => String::new(),
        };
        format!("{scope}{}{loc}", self.message)
    }
}

/// Collection of blocking validation errors encountered while loading `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub issues: Vec<ConfigValidationIssue>,
}

impl ConfigError {
    pub fn single(issue: ConfigValidationIssue) -> Self {
        Self {
            issues: vec![issue],
        }
    }

    /// Convert to a normalized [`PatmatError`] preserving `exit_code`, `recovery = NeedsUser`,
    /// `retry_safe = false`, and an actionable `next_step` referencing `config_path` when given.
    pub fn to_patmat_error(&self, config_path: Option<&str>) -> PatmatError {
        let primary = self
            .issues
            .iter()
            .find(|i| i.severity == ConfigIssueSeverity::Error)
            .or_else(|| self.issues.first());

        let Some(first) = primary else {
            return PatmatError::new(ErrorCode::InvalidArgument, "Invalid patmat configuration.")
                .with_stage("config")
                .with_recovery(ErrorRecovery::NeedsUser)
                .with_retry_safe(false)
                .normalized();
        };

        let code = first.error_code();
        let error_count = self
            .issues
            .iter()
            .filter(|i| i.severity == ConfigIssueSeverity::Error)
            .count();

        let summary = if error_count <= 1 {
            first.display_line()
        } else {
            format!(
                "{} (+{} more config error(s))",
                first.display_line(),
                error_count - 1
            )
        };

        let message = match config_path {
            Some(path) => format!("Invalid config {path}: {summary}"),
            None => format!("Invalid config: {summary}"),
        };

        let next_step = match config_path {
            Some(path) => format!(
                "{} (Original file preserved unchanged at {path}; run `patmat presets --validate` after editing.)",
                first.next_step
            ),
            None => format!(
                "{} (Original file preserved unchanged; run `patmat presets --validate` after editing.)",
                first.next_step
            ),
        };

        let mut err = PatmatError::new(code, message)
            .with_stage("config")
            .with_recovery(ErrorRecovery::NeedsUser)
            .with_retry_safe(false)
            .with_next_step(next_step);
        if let Some(path) = config_path {
            err = err.with_target(path);
        }
        err.normalized()
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(first) = self.issues.first() {
            f.write_str(&first.display_line())
        } else {
            f.write_str("configuration error")
        }
    }
}

impl std::error::Error for ConfigError {}

/// Outcome of [`validate_config_toml`], preserving all discovered issues.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigParseReport {
    pub config: Option<PatmatConfig>,
    pub issues: Vec<ConfigValidationIssue>,
}

impl ConfigParseReport {
    pub fn has_errors(&self) -> bool {
        self.issues
            .iter()
            .any(|i| i.severity == ConfigIssueSeverity::Error)
    }

    pub fn into_error(&self) -> Option<ConfigError> {
        if self.has_errors() {
            Some(ConfigError {
                issues: self.issues.clone(),
            })
        } else {
            None
        }
    }
}

/// Scope distinguishing Main Agent defaults from sub-agent presets (GLOSSARY.md & #23 AC1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetScope {
    Main,
    Sub,
}

impl PresetScope {
    pub fn as_str(self) -> &'static str {
        match self {
            PresetScope::Main => "main",
            PresetScope::Sub => "sub",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "main" => Some(PresetScope::Main),
            "sub" => Some(PresetScope::Sub),
            _ => None,
        }
    }
}

impl fmt::Display for PresetScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Permission posture declared for a preset (#23 AC1 & AC2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionPolicy {
    /// Strictly read-only review/audit baseline; write/bypass overrides are rejected.
    ReadOnly,
    /// Follows each CLI's native default approval prompts; bypass flags are rejected.
    DefaultApproval,
    /// User-authored custom preset explicitly declaring non-default elevated flags (never built-in).
    Elevated,
}

impl PermissionPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            PermissionPolicy::ReadOnly => "read_only",
            PermissionPolicy::DefaultApproval => "default_approval",
            PermissionPolicy::Elevated => "elevated",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "read_only" => Some(PermissionPolicy::ReadOnly),
            "default_approval" | "default" => Some(PermissionPolicy::DefaultApproval),
            "elevated" => Some(PermissionPolicy::Elevated),
            _ => None,
        }
    }
}

impl fmt::Display for PermissionPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Execution stage for an optional preset `after_start` action (reserved for #24).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AfterStartMode {
    PostStartOnce,
    FirstPromptPrefix,
}

impl AfterStartMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AfterStartMode::PostStartOnce => "post_start_once",
            AfterStartMode::FirstPromptPrefix => "first_prompt_prefix",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "post_start_once" => Some(AfterStartMode::PostStartOnce),
            "first_prompt_prefix" => Some(AfterStartMode::FirstPromptPrefix),
            _ => None,
        }
    }
}

/// Optional one-time startup action attached to a preset (validated here; executed in #24).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfterStartConfig {
    pub mode: AfterStartMode,
    pub text: String,
}

/// Main Agent default startup settings (`[main]`). Defaults to empty launch args (AC1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MainConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<PermissionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_start: Option<AfterStartConfig>,
    /// True when the user explicitly wrote a `[main]` table or `main.*` key in `config.toml`.
    #[serde(default)]
    pub configured: bool,
    #[serde(skip)]
    pub defined_line: Option<usize>,
}

/// One user-defined named preset from `[presets.<name>]` or `[main.presets.<name>]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetDefinition {
    pub scope: PresetScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<PermissionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_start: Option<AfterStartConfig>,
    #[serde(skip)]
    pub defined_line: Option<usize>,
}

/// Default English full-name derivation rule (`[naming].default_full_name`, #21).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DefaultFullNameRule {
    /// Phase 1 compatible default (`project` directory slug).
    #[default]
    #[serde(rename = "project")]
    Project,
    /// Opt-in Phase 2 rule (`project-cli`, truncating project portion before CLI + suffix).
    #[serde(rename = "project-cli")]
    ProjectCli,
}

impl DefaultFullNameRule {
    pub fn as_str(self) -> &'static str {
        match self {
            DefaultFullNameRule::Project => "project",
            DefaultFullNameRule::ProjectCli => "project-cli",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "project" => Some(DefaultFullNameRule::Project),
            "project-cli" => Some(DefaultFullNameRule::ProjectCli),
            _ => None,
        }
    }
}

/// Reserved `[naming]` section (consumed by #21).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamingConfig {
    pub default_full_name: DefaultFullNameRule,
    /// Forward-compatible storage for additional keys added by future tickets in `[naming]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, JsonValue>,
}

/// Behavior when collaborating without a complete roster card (`[card]`, #21).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardRequirementMode {
    /// Prompt/hint in response without blocking collaboration (default).
    #[default]
    Warn,
    /// Block new `ask`/`tell`/`spawn` until card is posted; NEVER blocks `reply`/`me`/`who`/`card`/`result`/`doctor`.
    Strict,
    /// Do not warn or block.
    Off,
}

impl CardRequirementMode {
    pub fn as_str(self) -> &'static str {
        match self {
            CardRequirementMode::Warn => "warn",
            CardRequirementMode::Strict => "strict",
            CardRequirementMode::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "warn" => Some(CardRequirementMode::Warn),
            "strict" => Some(CardRequirementMode::Strict),
            "off" => Some(CardRequirementMode::Off),
            _ => None,
        }
    }
}

/// Reserved `[card]` section (consumed by #21).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardConfig {
    pub require_on_collaborate: CardRequirementMode,
    /// Forward-compatible storage for additional keys added by future tickets in `[card]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, JsonValue>,
}

/// Reserved `[concurrency]` section (consumed by #31).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcurrencyConfig {
    pub max_per_parent: usize,
    pub max_global: usize,
    /// Forward-compatible storage for additional keys added by future tickets in `[concurrency]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, JsonValue>,
}

impl Default for ConcurrencyConfig {
    fn default() -> Self {
        Self {
            max_per_parent: DEFAULT_MAX_SUBAGENTS_PER_PARENT,
            max_global: DEFAULT_MAX_SUBAGENTS_GLOBAL,
            extra: BTreeMap::new(),
        }
    }
}

/// Reserved `[retention]` section (consumed by #33).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionConfig {
    pub notice_days: u64,
    pub tombstone_days: u64,
    pub ended_instance_days: u64,
    pub answered_ask_days: u64,
    pub open_ask_days: u64,
    pub max_migration_backups: usize,
    /// Forward-compatible storage for additional keys added by future tickets in `[retention]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, JsonValue>,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            notice_days: DEFAULT_RETENTION_NOTICE_DAYS,
            tombstone_days: DEFAULT_RETENTION_TOMBSTONE_DAYS,
            ended_instance_days: DEFAULT_RETENTION_ENDED_INSTANCE_DAYS,
            answered_ask_days: DEFAULT_RETENTION_ANSWERED_ASK_DAYS,
            open_ask_days: DEFAULT_RETENTION_OPEN_ASK_DAYS,
            max_migration_backups: DEFAULT_RETENTION_MAX_MIGRATION_BACKUPS,
            extra: BTreeMap::new(),
        }
    }
}

/// Unified parsed representation of `~/.config/patmat/config.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatmatConfig {
    pub schema_version: i64,
    pub main: MainConfig,
    pub presets: BTreeMap<String, PresetDefinition>,
    pub naming: NamingConfig,
    pub card: CardConfig,
    pub concurrency: ConcurrencyConfig,
    pub retention: RetentionConfig,
    #[serde(default)]
    pub relay: RelayConfig,
    #[serde(default)]
    pub network: NetworkConfig,
}

impl Default for PatmatConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            main: MainConfig::default(),
            presets: BTreeMap::new(),
            naming: NamingConfig::default(),
            card: CardConfig::default(),
            concurrency: ConcurrencyConfig::default(),
            retention: RetentionConfig::default(),
            relay: RelayConfig::default(),
            network: NetworkConfig::default(),
        }
    }
}

/// Strictly parse and validate a `~/.config/patmat/config.toml` document.
pub fn parse_config_toml(src: &str) -> Result<PatmatConfig, ConfigError> {
    let report = validate_config_toml(src);
    if report.has_errors() {
        Err(ConfigError {
            issues: report.issues,
        })
    } else {
        Ok(report.config.unwrap_or_default())
    }
}

/// Parse and validate `~/.config/patmat/config.toml`, returning all structured issues found.
pub fn validate_config_toml(src: &str) -> ConfigParseReport {
    let root = match parse_toml_tree(src) {
        Ok(tree) => tree,
        Err(issue) => {
            return ConfigParseReport {
                config: None,
                issues: vec![*issue],
            };
        }
    };

    let mut cfg = PatmatConfig::default();
    let mut issues = Vec::new();
    let mut seen_preset_lower: HashMap<String, (String, Option<usize>)> = HashMap::new();

    for (key, node) in &root.entries {
        match key.as_str() {
            "schema_version" => match &node.value {
                TomlVal::Integer(v) => {
                    if *v == CONFIG_SCHEMA_VERSION {
                        cfg.schema_version = *v;
                    } else {
                        issues.push(
                            ConfigValidationIssue::error(
                                ConfigIssueKind::SchemaVersionUnsupported,
                                format!(
                                    "Unsupported config schema_version {v}; this version of patmat supports schema_version = {CONFIG_SCHEMA_VERSION}."
                                ),
                                format!(
                                    "Set schema_version = {CONFIG_SCHEMA_VERSION} or upgrade patmat to a version supporting schema_version {v}."
                                ),
                            )
                            .with_field("schema_version")
                            .with_location(Some(node.line), Some(node.col)),
                        );
                    }
                }
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!(
                                "schema_version must be an integer (got {}).",
                                node.value.type_name()
                            ),
                            format!("Set schema_version = {CONFIG_SCHEMA_VERSION} (integer)."),
                        )
                        .with_field("schema_version")
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            },
            "main" => match &node.value {
                TomlVal::Table(tbl) => {
                    parse_main_section(
                        tbl,
                        node.line,
                        &mut cfg.main,
                        &mut cfg.presets,
                        &mut seen_preset_lower,
                        &mut issues,
                    );
                }
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!("[main] must be a table (got {}).", node.value.type_name()),
                            "Define Main Agent defaults under a [main] table section.",
                        )
                        .with_field("main")
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            },
            "presets" => match &node.value {
                TomlVal::Table(tbl) => {
                    parse_presets_section(
                        tbl,
                        &mut cfg.presets,
                        &mut seen_preset_lower,
                        &mut issues,
                    );
                }
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!(
                                "[presets] must be a table of named presets like [presets.review] (got {}).",
                                node.value.type_name()
                            ),
                            "Define named presets as [presets.<name>] tables instead of an array or scalar.",
                        )
                        .with_field("presets")
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            },
            "naming" => match &node.value {
                TomlVal::Table(tbl) => parse_naming_section(tbl, &mut cfg.naming, &mut issues),
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!("[naming] must be a table (got {}).", node.value.type_name()),
                            "Define naming options under [naming], e.g. default_full_name = \"project-cli\".",
                        )
                        .with_field("naming")
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            },
            "card" => match &node.value {
                TomlVal::Table(tbl) => parse_card_section(tbl, &mut cfg.card, &mut issues),
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!("[card] must be a table (got {}).", node.value.type_name()),
                            "Define card options under [card], e.g. require_on_collaborate = \"warn\".",
                        )
                        .with_field("card")
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            },
            "concurrency" => match &node.value {
                TomlVal::Table(tbl) => {
                    parse_concurrency_section(tbl, &mut cfg.concurrency, &mut issues)
                }
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!(
                                "[concurrency] must be a table (got {}).",
                                node.value.type_name()
                            ),
                            "Define concurrency limits under [concurrency], e.g. max_per_parent = 4 and max_global = 10.",
                        )
                        .with_field("concurrency")
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            },
            "retention" => match &node.value {
                TomlVal::Table(tbl) => {
                    parse_retention_section(tbl, &mut cfg.retention, &mut issues)
                }
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!(
                                "[retention] must be a table (got {}).",
                                node.value.type_name()
                            ),
                            "Define retention windows under [retention], e.g. answered_ask_days = 30.",
                        )
                        .with_field("retention")
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            },
            "relay" => match &node.value {
                TomlVal::Table(tbl) => parse_relay_section(tbl, &mut cfg.relay, &mut issues),
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!("[relay] must be a table (got {}).", node.value.type_name()),
                            "Define private file-relay policy under [relay], e.g. enabled = true and allowed_hosts = [\"herdr\"].",
                        )
                        .with_field("relay")
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            },
            "network" => match &node.value {
                TomlVal::Table(tbl) => parse_network_section(tbl, &mut cfg.network, &mut issues),
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!("[network] must be a table (got {}).", node.value.type_name()),
                            "Define loopback-only network entry settings under [network], e.g. listen = \"127.0.0.1:0\".",
                        )
                        .with_field("network")
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            },
            other => {
                issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::UnknownSection,
                        format!("Unknown top-level config section or key '{other}'."),
                        format!(
                            "Remove '{other}' or move it under a valid top-level section ({}).",
                            KNOWN_TOP_LEVEL_KEYS.join(", ")
                        ),
                    )
                    .with_field(other)
                    .with_location(Some(node.line), Some(node.col)),
                );
            }
        }
    }

    let has_errors = issues
        .iter()
        .any(|i| i.severity == ConfigIssueSeverity::Error);
    ConfigParseReport {
        config: if has_errors { None } else { Some(cfg) },
        issues,
    }
}

/// Validate a preset name (`[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}`).
pub fn is_valid_preset_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn register_preset(
    name: &str,
    line: usize,
    col: usize,
    def: PresetDefinition,
    presets: &mut BTreeMap<String, PresetDefinition>,
    seen_lower: &mut HashMap<String, (String, Option<usize>)>,
    issues: &mut Vec<ConfigValidationIssue>,
) {
    if !is_valid_preset_name(name) {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::InvalidValue,
                format!(
                    "Invalid preset name '{name}': must match [A-Za-z0-9][A-Za-z0-9_-]{{0,63}}."
                ),
                "Rename the preset using ASCII letters, digits, hyphens, or underscores.",
            )
            .with_preset(name)
            .with_location(Some(line), Some(col)),
        );
        return;
    }

    let lower = name.to_ascii_lowercase();
    if lower == "main" {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::DuplicatePreset,
                format!(
                    "Preset name '{name}' conflicts with the reserved top-level [main] section."
                ),
                "Configure Main Agent defaults directly under [main], or pick a distinct name such as [presets.main-daily] with scope = \"main\".",
            )
            .with_preset(name)
            .with_location(Some(line), Some(col)),
        );
        return;
    }

    if (lower == "review" || lower == "implement") && name != lower {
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
            .with_location(Some(line), Some(col)),
        );
        return;
    }

    if let Some((prev_name, prev_line)) = seen_lower.get(&lower) {
        let prev_note = match prev_line {
            Some(l) => format!(" (previously defined as '{prev_name}' at line {l})"),
            None => format!(" (previously defined as '{prev_name}')"),
        };
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::DuplicatePreset,
                format!("Duplicate preset name '{name}'{prev_note}."),
                format!(
                    "Remove or rename one of the duplicate '{name}' preset definitions in config.toml."
                ),
            )
            .with_preset(name)
            .with_location(Some(line), Some(col)),
        );
        return;
    }

    seen_lower.insert(lower, (name.to_string(), Some(line)));
    presets.insert(name.to_string(), def);
}

fn parse_main_section(
    tbl: &TomlTable,
    section_line: usize,
    main_cfg: &mut MainConfig,
    presets: &mut BTreeMap<String, PresetDefinition>,
    seen_lower: &mut HashMap<String, (String, Option<usize>)>,
    issues: &mut Vec<ConfigValidationIssue>,
) {
    main_cfg.defined_line = Some(section_line);

    for (k, node) in &tbl.entries {
        if k == "presets" {
            match &node.value {
                TomlVal::Table(sub_tbl) => {
                    for (pname, pnode) in &sub_tbl.entries {
                        match &pnode.value {
                            TomlVal::Table(ptbl) => {
                                if let Some(def) = parse_preset_table(
                                    pname,
                                    PresetScope::Main,
                                    true,
                                    ptbl,
                                    pnode.line,
                                    issues,
                                ) {
                                    register_preset(
                                        pname, pnode.line, pnode.col, def, presets, seen_lower,
                                        issues,
                                    );
                                }
                            }
                            _ => {
                                issues.push(
                                    ConfigValidationIssue::error(
                                        ConfigIssueKind::InvalidType,
                                        format!(
                                            "[main.presets.{pname}] must be a table (got {}).",
                                            pnode.value.type_name()
                                        ),
                                        format!(
                                            "Define named main preset '{pname}' as a table: [main.presets.{pname}]."
                                        ),
                                    )
                                    .with_preset(pname)
                                    .with_field(format!("main.presets.{pname}"))
                                    .with_location(Some(pnode.line), Some(pnode.col)),
                                );
                            }
                        }
                    }
                }
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!(
                                "[main.presets] must be a table (got {}).",
                                node.value.type_name()
                            ),
                            "Define named main presets as [main.presets.<name>] tables.",
                        )
                        .with_field("main.presets")
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            }
            continue;
        }

        main_cfg.configured = true;
        match k.as_str() {
            "kind" => {
                if let Some(kind) = parse_validated_kind("main", "main.kind", node, issues) {
                    main_cfg.kind = Some(kind);
                }
            }
            "description" => {
                if let Some(s) =
                    parse_single_line_string("main", "main.description", node, false, issues)
                {
                    main_cfg.description = Some(s);
                }
            }
            "model" => {
                if let Some(s) = parse_token_string("main", "main.model", node, issues) {
                    main_cfg.model = Some(s);
                }
            }
            "mode" => {
                if let Some(s) = parse_token_string("main", "main.mode", node, issues) {
                    main_cfg.mode = Some(s);
                }
            }
            "reasoning_effort" => {
                if let Some(s) =
                    parse_reasoning_effort("main", "main.reasoning_effort", node, issues)
                {
                    main_cfg.reasoning_effort = Some(s);
                }
            }
            "permission" => {
                if let Some(p) = parse_permission_policy("main", "main.permission", node, issues) {
                    main_cfg.permission = Some(p);
                }
            }
            "cost_hint" => {
                if let Some(s) =
                    parse_single_line_string("main", "main.cost_hint", node, false, issues)
                {
                    main_cfg.cost_hint = Some(s);
                }
            }
            "args" => {
                if let Some(v) = parse_string_vec("main", "main.args", node, issues) {
                    main_cfg.args = v;
                }
            }
            "after_start" => {
                if let Some(a) = parse_after_start("main", "main.after_start", node, issues) {
                    main_cfg.after_start = Some(a);
                }
            }
            other => {
                issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::UnknownField,
                        format!("Unknown field '{other}' in [main]."),
                        "Valid [main] fields are: kind, description, model, mode, reasoning_effort, permission, cost_hint, args, after_start (or [main.presets.<name>]).",
                    )
                    .with_preset("main")
                    .with_field(format!("main.{other}"))
                    .with_location(Some(node.line), Some(node.col)),
                );
            }
        }
    }
}

fn parse_presets_section(
    tbl: &TomlTable,
    presets: &mut BTreeMap<String, PresetDefinition>,
    seen_lower: &mut HashMap<String, (String, Option<usize>)>,
    issues: &mut Vec<ConfigValidationIssue>,
) {
    for (name, node) in &tbl.entries {
        let TomlVal::Table(ptbl) = &node.value else {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidType,
                    format!(
                        "[presets.{name}] must be a table (got {}).",
                        node.value.type_name()
                    ),
                    format!("Define preset '{name}' as a table section: [presets.{name}]."),
                )
                .with_preset(name)
                .with_field(format!("presets.{name}"))
                .with_location(Some(node.line), Some(node.col)),
            );
            continue;
        };

        // Support scoped grouping `[presets.sub.<name>]` and `[presets.main.<name>]` when all
        // children are sub-tables, while rejecting `[presets.main]` as a direct preset.
        if (name == "sub" || name == "main") && is_scoped_preset_group(ptbl) {
            let forced_scope = if name == "main" {
                PresetScope::Main
            } else {
                PresetScope::Sub
            };
            for (child_name, child_node) in &ptbl.entries {
                let TomlVal::Table(child_tbl) = &child_node.value else {
                    continue;
                };
                if let Some(def) = parse_preset_table(
                    child_name,
                    forced_scope,
                    true,
                    child_tbl,
                    child_node.line,
                    issues,
                ) {
                    register_preset(
                        child_name,
                        child_node.line,
                        child_node.col,
                        def,
                        presets,
                        seen_lower,
                        issues,
                    );
                }
            }
            continue;
        }

        if let Some(def) =
            parse_preset_table(name, PresetScope::Sub, false, ptbl, node.line, issues)
        {
            register_preset(name, node.line, node.col, def, presets, seen_lower, issues);
        }
    }
}

/// Returns true when `[presets.sub]` or `[presets.main]` contains only nested preset tables
/// (i.e. `[presets.sub.<name>]` / `[presets.main.<name>]`), and none of the direct preset field
/// names like `kind`, `args`, `model`, `after_start`.
fn is_scoped_preset_group(tbl: &TomlTable) -> bool {
    if tbl.entries.is_empty() {
        return false;
    }
    const PRESET_FIELDS: &[&str] = &[
        "scope",
        "kind",
        "description",
        "model",
        "mode",
        "reasoning_effort",
        "permission",
        "cost_hint",
        "role",
        "cwd",
        "name",
        "args",
        "after_start",
    ];
    tbl.entries
        .iter()
        .all(|(k, n)| !PRESET_FIELDS.contains(&k.as_str()) && matches!(n.value, TomlVal::Table(_)))
}

fn parse_preset_table(
    preset_name: &str,
    default_scope: PresetScope,
    scope_locked: bool,
    tbl: &TomlTable,
    section_line: usize,
    issues: &mut Vec<ConfigValidationIssue>,
) -> Option<PresetDefinition> {
    let mut def = PresetDefinition {
        scope: default_scope,
        kind: None,
        description: None,
        model: None,
        mode: None,
        reasoning_effort: None,
        permission: None,
        cost_hint: None,
        role: None,
        cwd: None,
        display_name: None,
        args: Vec::new(),
        after_start: None,
        defined_line: Some(section_line),
    };

    for (k, node) in &tbl.entries {
        let field_path = format!("presets.{preset_name}.{k}");
        match k.as_str() {
            "scope" => match &node.value {
                TomlVal::String(s) => match PresetScope::parse(s) {
                    Some(sc) => {
                        if scope_locked && sc != default_scope {
                            issues.push(
                                ConfigValidationIssue::error(
                                    ConfigIssueKind::InvalidValue,
                                    format!(
                                        "Preset '{preset_name}' declares scope = \"{s}\", which conflicts with its '{}' section.",
                                        default_scope.as_str()
                                    ),
                                    format!(
                                        "Remove scope = \"{s}\" or move the preset under [presets.{preset_name}]."
                                    ),
                                )
                                .with_preset(preset_name)
                                .with_field(&field_path)
                                .with_location(Some(node.line), Some(node.col)),
                            );
                        } else {
                            def.scope = sc;
                        }
                    }
                    None => {
                        issues.push(
                            ConfigValidationIssue::error(
                                ConfigIssueKind::InvalidValue,
                                format!(
                                    "Invalid scope '{s}' on preset '{preset_name}'; expected \"main\" or \"sub\"."
                                ),
                                "Set scope = \"sub\" for sub-agent presets or scope = \"main\" for Main Agent presets.",
                            )
                            .with_preset(preset_name)
                            .with_field(&field_path)
                            .with_location(Some(node.line), Some(node.col)),
                        );
                    }
                },
                _ => {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!(
                                "Preset '{preset_name}' field 'scope' must be a string (got {}).",
                                node.value.type_name()
                            ),
                            "Set scope = \"sub\" or scope = \"main\".",
                        )
                        .with_preset(preset_name)
                        .with_field(&field_path)
                        .with_location(Some(node.line), Some(node.col)),
                    );
                }
            },
            "kind" => {
                if let Some(kind) = parse_validated_kind(preset_name, &field_path, node, issues) {
                    def.kind = Some(kind);
                }
            }
            "description" => {
                if let Some(s) =
                    parse_single_line_string(preset_name, &field_path, node, false, issues)
                {
                    def.description = Some(s);
                }
            }
            "model" => {
                if let Some(s) = parse_token_string(preset_name, &field_path, node, issues) {
                    def.model = Some(s);
                }
            }
            "mode" => {
                if let Some(s) = parse_token_string(preset_name, &field_path, node, issues) {
                    def.mode = Some(s);
                }
            }
            "reasoning_effort" => {
                if let Some(s) = parse_reasoning_effort(preset_name, &field_path, node, issues) {
                    def.reasoning_effort = Some(s);
                }
            }
            "permission" => {
                if let Some(p) = parse_permission_policy(preset_name, &field_path, node, issues) {
                    def.permission = Some(p);
                }
            }
            "cost_hint" => {
                if let Some(s) =
                    parse_single_line_string(preset_name, &field_path, node, false, issues)
                {
                    def.cost_hint = Some(s);
                }
            }
            "role" => {
                if let Some(s) =
                    parse_single_line_string(preset_name, &field_path, node, false, issues)
                {
                    def.role = Some(s);
                }
            }
            "cwd" => {
                if let Some(s) =
                    parse_single_line_string(preset_name, &field_path, node, false, issues)
                {
                    def.cwd = Some(s);
                }
            }
            "name" => {
                if let Some(s) =
                    parse_single_line_string(preset_name, &field_path, node, false, issues)
                {
                    if let Err(err) = check_display_name_width(&s) {
                        issues.push(
                            ConfigValidationIssue::error(
                                ConfigIssueKind::InvalidValue,
                                format!("Preset '{preset_name}' field 'name': {}", err.message),
                                "Shorten preset display name to at most 12 display columns.",
                            )
                            .with_preset(preset_name)
                            .with_field(&field_path)
                            .with_location(Some(node.line), Some(node.col)),
                        );
                    } else {
                        def.display_name = Some(s);
                    }
                }
            }
            "args" => {
                if let Some(v) = parse_string_vec(preset_name, &field_path, node, issues) {
                    def.args = v;
                }
            }
            "after_start" => {
                if let Some(a) = parse_after_start(preset_name, &field_path, node, issues) {
                    def.after_start = Some(a);
                }
            }
            other => {
                issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::UnknownField,
                        format!("Unknown field '{other}' in preset '{preset_name}'."),
                        "Valid preset fields are: scope, kind, description, model, mode, reasoning_effort, permission, cost_hint, role, cwd, name, args, after_start.",
                    )
                    .with_preset(preset_name)
                    .with_field(&field_path)
                    .with_location(Some(node.line), Some(node.col)),
                );
            }
        }
    }

    Some(def)
}

fn parse_validated_kind(
    preset_name: &str,
    field_path: &str,
    node: &TomlNode,
    issues: &mut Vec<ConfigValidationIssue>,
) -> Option<String> {
    let raw = match &node.value {
        TomlVal::String(s) => s.trim(),
        _ => {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidType,
                    format!(
                        "Field '{field_path}' must be a string CLI kind (got {}).",
                        node.value.type_name()
                    ),
                    "Set kind to a supported coding agent CLI string such as \"codex\", \"claude\", \"grok\", \"agy\", \"kimi\", or \"gemini\".",
                )
                .with_preset(preset_name)
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            return None;
        }
    };
    if raw.is_empty() {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::InvalidValue,
                format!("Field '{field_path}' must not be empty."),
                "Remove empty kind or set it to a supported coding agent CLI (e.g. \"codex\").",
            )
            .with_preset(preset_name)
            .with_field(field_path)
            .with_location(Some(node.line), Some(node.col)),
        );
        return None;
    }
    match normalize_spawn_kind(raw) {
        Ok(canonical) => Some(canonical.to_string()),
        Err(err) => {
            let issue_kind = if err.code == ErrorCode::ClientUnsupported {
                ConfigIssueKind::ClientUnsupported
            } else {
                ConfigIssueKind::UnsupportedKind
            };
            issues.push(
                ConfigValidationIssue::error(
                    issue_kind,
                    err.message,
                    err.next_step.as_deref().unwrap_or(
                        "Use a supported coding agent CLI (e.g. codex, claude, gemini, grok, kimi, agy).",
                    ),
                )
                .with_preset(preset_name)
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            None
        }
    }
}

fn parse_token_string(
    preset_name: &str,
    field_path: &str,
    node: &TomlNode,
    issues: &mut Vec<ConfigValidationIssue>,
) -> Option<String> {
    let raw = match &node.value {
        TomlVal::String(s) => s.as_str(),
        _ => {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidType,
                    format!(
                        "Field '{field_path}' must be a string (got {}).",
                        node.value.type_name()
                    ),
                    format!("Set {field_path} to a non-empty string value."),
                )
                .with_preset(preset_name)
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            return None;
        }
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '"' | '\'' | '=' | '\\' | ',' | ';' | '`' | '$')
        })
    {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::InvalidValue,
                format!(
                    "Field '{field_path}' must be a non-empty safe single token without whitespace, control characters, quotes, '=', ',', or backslashes."
                ),
                format!("Provide a valid single-token string for {field_path}."),
            )
            .with_preset(preset_name)
            .with_field(field_path)
            .with_location(Some(node.line), Some(node.col)),
        );
        return None;
    }
    Some(trimmed.to_string())
}

pub fn is_valid_reasoning_effort_token(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 32 {
        return false;
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_reasoning_effort(
    preset_name: &str,
    field_path: &str,
    node: &TomlNode,
    issues: &mut Vec<ConfigValidationIssue>,
) -> Option<String> {
    let raw = match &node.value {
        TomlVal::String(s) => s.as_str(),
        _ => {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidType,
                    format!(
                        "Field '{field_path}' must be a string (got {}).",
                        node.value.type_name()
                    ),
                    format!(
                        "Set {field_path} to a reasoning effort level such as \"low\", \"medium\", \"high\", or \"xhigh\"."
                    ),
                )
                .with_preset(preset_name)
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            return None;
        }
    };
    let trimmed = raw.trim();
    if !is_valid_reasoning_effort_token(trimmed) {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::InvalidValue,
                format!(
                    "Field '{field_path}' has invalid reasoning_effort '{trimmed}': must match [A-Za-z0-9][A-Za-z0-9_-]{{0,31}} (quotes, '=', ',', and backslashes are forbidden)."
                ),
                format!(
                    "Set {field_path} to a simple effort identifier such as \"low\", \"medium\", \"high\", or \"xhigh\"."
                ),
            )
            .with_preset(preset_name)
            .with_field(field_path)
            .with_location(Some(node.line), Some(node.col)),
        );
        return None;
    }
    Some(trimmed.to_string())
}

fn parse_single_line_string(
    preset_name: &str,
    field_path: &str,
    node: &TomlNode,
    allow_empty: bool,
    issues: &mut Vec<ConfigValidationIssue>,
) -> Option<String> {
    let raw = match &node.value {
        TomlVal::String(s) => s.as_str(),
        _ => {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidType,
                    format!(
                        "Field '{field_path}' must be a string (got {}).",
                        node.value.type_name()
                    ),
                    format!("Set {field_path} to a string value."),
                )
                .with_preset(preset_name)
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            return None;
        }
    };
    match sanitize_one_line(raw) {
        Ok(clean) => {
            if !allow_empty && clean.is_empty() {
                issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidValue,
                        format!("Field '{field_path}' must not be empty."),
                        format!("Provide a non-empty string for {field_path} or omit the field."),
                    )
                    .with_preset(preset_name)
                    .with_field(field_path)
                    .with_location(Some(node.line), Some(node.col)),
                );
                None
            } else {
                Some(clean)
            }
        }
        Err(err) => {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidValue,
                    format!("Field '{field_path}': {}", err.message),
                    format!("Remove NUL bytes or control characters from {field_path}."),
                )
                .with_preset(preset_name)
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            None
        }
    }
}

fn parse_permission_policy(
    preset_name: &str,
    field_path: &str,
    node: &TomlNode,
    issues: &mut Vec<ConfigValidationIssue>,
) -> Option<PermissionPolicy> {
    match &node.value {
        TomlVal::String(s) => match PermissionPolicy::parse(s) {
            Some(p) => Some(p),
            None => {
                issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidValue,
                        format!(
                            "Invalid permission '{s}' in '{field_path}'; expected \"read_only\", \"default_approval\", or \"elevated\"."
                        ),
                        "Set permission to \"read_only\", \"default_approval\", or \"elevated\".",
                    )
                    .with_preset(preset_name)
                    .with_field(field_path)
                    .with_location(Some(node.line), Some(node.col)),
                );
                None
            }
        },
        _ => {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidType,
                    format!(
                        "Field '{field_path}' must be a string (got {}).",
                        node.value.type_name()
                    ),
                    "Set permission to \"read_only\", \"default_approval\", or \"elevated\".",
                )
                .with_preset(preset_name)
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            None
        }
    }
}

fn parse_string_vec(
    preset_name: &str,
    field_path: &str,
    node: &TomlNode,
    issues: &mut Vec<ConfigValidationIssue>,
) -> Option<Vec<String>> {
    let TomlVal::Array(items) = &node.value else {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::InvalidType,
                format!(
                    "Field '{field_path}' must be an array of strings (got {}).",
                    node.value.type_name()
                ),
                format!(
                    "Write {field_path} as a TOML string array, e.g. args = [\"--model\", \"o3\"]."
                ),
            )
            .with_preset(preset_name)
            .with_field(field_path)
            .with_location(Some(node.line), Some(node.col)),
        );
        return None;
    };
    let mut out = Vec::with_capacity(items.len());
    let mut ok = true;
    for (idx, item) in items.iter().enumerate() {
        match &item.value {
            TomlVal::String(s) => {
                if s.contains('\0') {
                    issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidValue,
                            format!("Element {field_path}[{idx}] must not contain NUL bytes."),
                            "Remove NUL bytes from CLI argument strings.",
                        )
                        .with_preset(preset_name)
                        .with_field(field_path)
                        .with_location(Some(item.line), Some(item.col)),
                    );
                    ok = false;
                } else {
                    out.push(s.clone());
                }
            }
            _ => {
                issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "Element {field_path}[{idx}] must be a string (got {}).",
                            item.value.type_name()
                        ),
                        format!("Quote all entries in {field_path} as TOML strings."),
                    )
                    .with_preset(preset_name)
                    .with_field(field_path)
                    .with_location(Some(item.line), Some(item.col)),
                );
                ok = false;
            }
        }
    }
    if ok { Some(out) } else { None }
}

fn parse_after_start(
    preset_name: &str,
    field_path: &str,
    node: &TomlNode,
    issues: &mut Vec<ConfigValidationIssue>,
) -> Option<AfterStartConfig> {
    let TomlVal::Table(tbl) = &node.value else {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::InvalidType,
                format!(
                    "Field '{field_path}' must be a table {{ mode = \"...\", text = \"...\" }} (got {}).",
                    node.value.type_name()
                ),
                "Use an inline table or subtable: after_start = { mode = \"post_start_once\", text = \"...\" }.",
            )
            .with_preset(preset_name)
            .with_field(field_path)
            .with_location(Some(node.line), Some(node.col)),
        );
        return None;
    };

    let mut mode: Option<AfterStartMode> = None;
    let mut text: Option<String> = None;

    for (k, v) in &tbl.entries {
        let sub = format!("{field_path}.{k}");
        match k.as_str() {
            "mode" => match &v.value {
                TomlVal::String(s) => match AfterStartMode::parse(s) {
                    Some(m) => mode = Some(m),
                    None => issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidValue,
                            format!(
                                "Invalid after_start.mode '{s}'; expected \"post_start_once\" or \"first_prompt_prefix\"."
                            ),
                            "Set after_start.mode to \"post_start_once\" or \"first_prompt_prefix\".",
                        )
                        .with_preset(preset_name)
                        .with_field(&sub)
                        .with_location(Some(v.line), Some(v.col)),
                    ),
                },
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "Field '{sub}' must be a string (got {}).",
                            v.value.type_name()
                        ),
                        "Set after_start.mode to \"post_start_once\" or \"first_prompt_prefix\".",
                    )
                    .with_preset(preset_name)
                    .with_field(&sub)
                    .with_location(Some(v.line), Some(v.col)),
                ),
            },
            "text" => match &v.value {
                TomlVal::String(s) => {
                    if s.trim().is_empty() || s.contains('\0') {
                        issues.push(
                            ConfigValidationIssue::error(
                                ConfigIssueKind::InvalidValue,
                                format!("Field '{sub}' must be a non-empty string without NUL bytes."),
                                "Provide non-empty text for after_start.text.",
                            )
                            .with_preset(preset_name)
                            .with_field(&sub)
                            .with_location(Some(v.line), Some(v.col)),
                        );
                    } else {
                        text = Some(s.clone());
                    }
                }
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "Field '{sub}' must be a string (got {}).",
                            v.value.type_name()
                        ),
                        "Provide a string for after_start.text.",
                    )
                    .with_preset(preset_name)
                    .with_field(&sub)
                    .with_location(Some(v.line), Some(v.col)),
                ),
            },
            other => {
                issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::UnknownField,
                        format!("Unknown field '{other}' in '{field_path}'."),
                        "Valid after_start fields are: mode, text.",
                    )
                    .with_preset(preset_name)
                    .with_field(&sub)
                    .with_location(Some(v.line), Some(v.col)),
                );
            }
        }
    }

    if mode.is_none() {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::InvalidValue,
                format!("Field '{field_path}' is missing required key 'mode'."),
                "Add mode = \"post_start_once\" or mode = \"first_prompt_prefix\" to after_start.",
            )
            .with_preset(preset_name)
            .with_field(format!("{field_path}.mode"))
            .with_location(Some(node.line), Some(node.col)),
        );
    }
    if text.is_none() {
        issues.push(
            ConfigValidationIssue::error(
                ConfigIssueKind::InvalidValue,
                format!("Field '{field_path}' is missing required key 'text'."),
                "Add a non-empty text string to after_start.",
            )
            .with_preset(preset_name)
            .with_field(format!("{field_path}.text"))
            .with_location(Some(node.line), Some(node.col)),
        );
    }

    match (mode, text) {
        (Some(mode), Some(text)) => Some(AfterStartConfig { mode, text }),
        _ => None,
    }
}

fn parse_naming_section(
    tbl: &TomlTable,
    out: &mut NamingConfig,
    issues: &mut Vec<ConfigValidationIssue>,
) {
    for (k, node) in &tbl.entries {
        match k.as_str() {
            "default_full_name" => match &node.value {
                TomlVal::String(s) => match DefaultFullNameRule::parse(s) {
                    Some(rule) => out.default_full_name = rule,
                    None => issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidValue,
                            format!(
                                "Invalid naming.default_full_name '{s}'; expected \"project\" or \"project-cli\"."
                            ),
                            "Set naming.default_full_name to \"project\" or \"project-cli\".",
                        )
                        .with_field("naming.default_full_name")
                        .with_location(Some(node.line), Some(node.col)),
                    ),
                },
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "naming.default_full_name must be a string (got {}).",
                            node.value.type_name()
                        ),
                        "Set naming.default_full_name = \"project\" or \"project-cli\".",
                    )
                    .with_field("naming.default_full_name")
                    .with_location(Some(node.line), Some(node.col)),
                ),
            },
            other => {
                out.extra.insert(other.to_string(), node.value.to_json());
            }
        }
    }
}

fn parse_card_section(
    tbl: &TomlTable,
    out: &mut CardConfig,
    issues: &mut Vec<ConfigValidationIssue>,
) {
    let mut explicit_mode: Option<CardRequirementMode> = None;
    let mut strict_bool: Option<(bool, usize, usize)> = None;

    for (k, node) in &tbl.entries {
        match k.as_str() {
            "require_on_collaborate" => match &node.value {
                TomlVal::String(s) => match CardRequirementMode::parse(s) {
                    Some(m) => explicit_mode = Some(m),
                    None => issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidValue,
                            format!(
                                "Invalid card.require_on_collaborate '{s}'; expected \"warn\", \"strict\", or \"off\"."
                            ),
                            "Set card.require_on_collaborate to \"warn\", \"strict\", or \"off\".",
                        )
                        .with_field("card.require_on_collaborate")
                        .with_location(Some(node.line), Some(node.col)),
                    ),
                },
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "card.require_on_collaborate must be a string (got {}).",
                            node.value.type_name()
                        ),
                        "Set card.require_on_collaborate = \"warn\", \"strict\", or \"off\".",
                    )
                    .with_field("card.require_on_collaborate")
                    .with_location(Some(node.line), Some(node.col)),
                ),
            },
            "strict" => match &node.value {
                TomlVal::Bool(b) => strict_bool = Some((*b, node.line, node.col)),
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!("card.strict must be a boolean (got {}).", node.value.type_name()),
                        "Set card.strict = true or card.strict = false.",
                    )
                    .with_field("card.strict")
                    .with_location(Some(node.line), Some(node.col)),
                ),
            },
            other => {
                out.extra.insert(other.to_string(), node.value.to_json());
            }
        }
    }

    match (explicit_mode, strict_bool) {
        (Some(m), Some((b, line, col))) => {
            let strict_expected = m == CardRequirementMode::Strict;
            if b != strict_expected {
                issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidValue,
                        format!(
                            "Conflicting [card] settings: require_on_collaborate = \"{}\" conflicts with strict = {b}.",
                            m.as_str()
                        ),
                        "Keep only require_on_collaborate or make card.strict match it.",
                    )
                    .with_field("card.strict")
                    .with_location(Some(line), Some(col)),
                );
            } else {
                out.require_on_collaborate = m;
            }
        }
        (Some(m), None) => out.require_on_collaborate = m,
        (None, Some((true, _, _))) => out.require_on_collaborate = CardRequirementMode::Strict,
        (None, Some((false, _, _))) => out.require_on_collaborate = CardRequirementMode::Warn,
        (None, None) => {}
    }
}

fn parse_positive_usize(
    field_path: &str,
    node: &TomlNode,
    issues: &mut Vec<ConfigValidationIssue>,
) -> Option<usize> {
    match &node.value {
        TomlVal::Integer(v) if *v >= 1 => match usize::try_from(*v) {
            Ok(n) => Some(n),
            Err(_) => {
                issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidValue,
                        format!("Field '{field_path}' value {v} is out of range."),
                        format!("Set {field_path} to a positive integer >= 1."),
                    )
                    .with_field(field_path)
                    .with_location(Some(node.line), Some(node.col)),
                );
                None
            }
        },
        TomlVal::Integer(v) => {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidValue,
                    format!("Field '{field_path}' must be >= 1 (got {v})."),
                    format!("Set {field_path} to a positive integer >= 1."),
                )
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            None
        }
        _ => {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidType,
                    format!(
                        "Field '{field_path}' must be an integer (got {}).",
                        node.value.type_name()
                    ),
                    format!("Set {field_path} to a positive integer >= 1."),
                )
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            None
        }
    }
}

fn parse_positive_u64(
    field_path: &str,
    node: &TomlNode,
    issues: &mut Vec<ConfigValidationIssue>,
) -> Option<u64> {
    match &node.value {
        TomlVal::Integer(v) if *v >= 1 => Some(*v as u64),
        TomlVal::Integer(v) => {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidValue,
                    format!("Field '{field_path}' must be >= 1 (got {v})."),
                    format!("Set {field_path} to a positive integer number of days >= 1."),
                )
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            None
        }
        _ => {
            issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::InvalidType,
                    format!(
                        "Field '{field_path}' must be an integer (got {}).",
                        node.value.type_name()
                    ),
                    format!("Set {field_path} to a positive integer >= 1."),
                )
                .with_field(field_path)
                .with_location(Some(node.line), Some(node.col)),
            );
            None
        }
    }
}

fn parse_concurrency_section(
    tbl: &TomlTable,
    out: &mut ConcurrencyConfig,
    issues: &mut Vec<ConfigValidationIssue>,
) {
    let mut per_parent_loc: Option<(usize, usize)> = None;
    for (k, node) in &tbl.entries {
        match k.as_str() {
            "max_per_parent" => {
                if let Some(n) = parse_positive_usize("concurrency.max_per_parent", node, issues) {
                    out.max_per_parent = n;
                    per_parent_loc = Some((node.line, node.col));
                }
            }
            "max_global" => {
                if let Some(n) = parse_positive_usize("concurrency.max_global", node, issues) {
                    out.max_global = n;
                }
            }
            other => {
                out.extra.insert(other.to_string(), node.value.to_json());
            }
        }
    }
    if out.max_per_parent > out.max_global {
        let (line, col) = per_parent_loc
            .map(|(l, c)| (Some(l), Some(c)))
            .unwrap_or((None, None));
        issues.push(
            ConfigValidationIssue::warning(
                ConfigIssueKind::InvalidValue,
                format!(
                    "concurrency.max_per_parent ({}) exceeds concurrency.max_global ({}); effective per-parent capacity will be capped by max_global.",
                    out.max_per_parent, out.max_global
                ),
                "Set concurrency.max_per_parent <= concurrency.max_global.",
            )
            .with_field("concurrency.max_per_parent")
            .with_location(line, col),
        );
    }
}

fn parse_retention_section(
    tbl: &TomlTable,
    out: &mut RetentionConfig,
    issues: &mut Vec<ConfigValidationIssue>,
) {
    for (k, node) in &tbl.entries {
        match k.as_str() {
            "notice_days" => {
                if let Some(n) = parse_positive_u64("retention.notice_days", node, issues) {
                    out.notice_days = n;
                }
            }
            "tombstone_days" => {
                if let Some(n) = parse_positive_u64("retention.tombstone_days", node, issues) {
                    out.tombstone_days = n;
                }
            }
            "ended_instance_days" => {
                if let Some(n) = parse_positive_u64("retention.ended_instance_days", node, issues) {
                    out.ended_instance_days = n;
                }
            }
            "answered_ask_days" => {
                if let Some(n) = parse_positive_u64("retention.answered_ask_days", node, issues) {
                    out.answered_ask_days = n;
                }
            }
            "open_ask_days" => {
                if let Some(n) = parse_positive_u64("retention.open_ask_days", node, issues) {
                    out.open_ask_days = n;
                }
            }
            "max_migration_backups" => {
                if let Some(n) =
                    parse_positive_usize("retention.max_migration_backups", node, issues)
                {
                    out.max_migration_backups = n;
                }
            }
            other => {
                out.extra.insert(other.to_string(), node.value.to_json());
            }
        }
    }
}

fn parse_relay_section(
    tbl: &TomlTable,
    out: &mut RelayConfig,
    issues: &mut Vec<ConfigValidationIssue>,
) {
    for (k, node) in &tbl.entries {
        match k.as_str() {
            "enabled" => match &node.value {
                TomlVal::Bool(b) => out.enabled = *b,
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "relay.enabled must be a boolean (got {}).",
                            node.value.type_name()
                        ),
                        "Set relay.enabled = true or relay.enabled = false.",
                    )
                    .with_field("relay.enabled")
                    .with_location(Some(node.line), Some(node.col)),
                ),
            },
            "require_host_signal" => match &node.value {
                TomlVal::Bool(b) => out.require_host_signal = *b,
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "relay.require_host_signal must be a boolean (got {}).",
                            node.value.type_name()
                        ),
                        "Set relay.require_host_signal = true or false.",
                    )
                    .with_field("relay.require_host_signal")
                    .with_location(Some(node.line), Some(node.col)),
                ),
            },
            "allowed_hosts" => match &node.value {
                TomlVal::Array(items) => {
                    let mut hosts = Vec::new();
                    for (idx, item) in items.iter().enumerate() {
                        match &item.value {
                            TomlVal::String(s) => match s.as_str() {
                                "herdr" => {
                                    if !hosts.contains(&HostKind::Herdr) {
                                        hosts.push(HostKind::Herdr);
                                    }
                                }
                                "hc" => {
                                    if !hosts.contains(&HostKind::Hc) {
                                        hosts.push(HostKind::Hc);
                                    }
                                }
                                other => issues.push(
                                    ConfigValidationIssue::error(
                                        ConfigIssueKind::InvalidValue,
                                        format!(
                                            "Invalid host '{other}' in relay.allowed_hosts[{idx}]; expected \"herdr\" or \"hc\"."
                                        ),
                                        "Set relay.allowed_hosts to a subset of [\"herdr\", \"hc\"].",
                                    )
                                    .with_field("relay.allowed_hosts")
                                    .with_location(Some(item.line), Some(item.col)),
                                ),
                            },
                            _ => issues.push(
                                ConfigValidationIssue::error(
                                    ConfigIssueKind::InvalidType,
                                    format!(
                                        "relay.allowed_hosts[{idx}] must be a string (got {}).",
                                        item.value.type_name()
                                    ),
                                    "Set relay.allowed_hosts to an array of host names (\"herdr\", \"hc\").",
                                )
                                .with_field("relay.allowed_hosts")
                                .with_location(Some(item.line), Some(item.col)),
                            ),
                        }
                    }
                    out.allowed_hosts = hosts;
                }
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "relay.allowed_hosts must be an array of strings (got {}).",
                            node.value.type_name()
                        ),
                        "Set relay.allowed_hosts = [\"herdr\"] or [\"herdr\", \"hc\"].",
                    )
                    .with_field("relay.allowed_hosts")
                    .with_location(Some(node.line), Some(node.col)),
                ),
            },
            "request_ttl_secs" => {
                if let Some(n) = parse_positive_u64("relay.request_ttl_secs", node, issues) {
                    if !(MIN_RELAY_TTL_SECS..=MAX_RELAY_TTL_SECS).contains(&n) {
                        issues.push(
                            ConfigValidationIssue::error(
                                ConfigIssueKind::InvalidValue,
                                format!(
                                    "relay.request_ttl_secs ({n}) must be between {MIN_RELAY_TTL_SECS} and {MAX_RELAY_TTL_SECS}."
                                ),
                                format!(
                                    "Set relay.request_ttl_secs to an integer between {MIN_RELAY_TTL_SECS} and {MAX_RELAY_TTL_SECS}."
                                ),
                            )
                            .with_field("relay.request_ttl_secs")
                            .with_location(Some(node.line), Some(node.col)),
                        );
                    } else {
                        out.request_ttl_secs = n;
                    }
                }
            }
            "max_request_bytes" => {
                if let Some(n) = parse_positive_usize("relay.max_request_bytes", node, issues) {
                    if !(MIN_RELAY_MAX_BYTES..=MAX_RELAY_MAX_BYTES).contains(&n) {
                        issues.push(
                            ConfigValidationIssue::error(
                                ConfigIssueKind::InvalidValue,
                                format!(
                                    "relay.max_request_bytes ({n}) must be between {MIN_RELAY_MAX_BYTES} and {MAX_RELAY_MAX_BYTES}."
                                ),
                                format!(
                                    "Set relay.max_request_bytes to an integer between {MIN_RELAY_MAX_BYTES} and {MAX_RELAY_MAX_BYTES}."
                                ),
                            )
                            .with_field("relay.max_request_bytes")
                            .with_location(Some(node.line), Some(node.col)),
                        );
                    } else {
                        out.max_request_bytes = n;
                    }
                }
            }
            other => issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::UnknownField,
                    format!("Unknown field '{other}' in [relay]."),
                    "Valid [relay] fields are: enabled, allowed_hosts, require_host_signal, request_ttl_secs, max_request_bytes.",
                )
                .with_field(format!("relay.{other}"))
                .with_location(Some(node.line), Some(node.col)),
            ),
        }
    }
}

fn parse_network_section(
    tbl: &TomlTable,
    out: &mut NetworkConfig,
    issues: &mut Vec<ConfigValidationIssue>,
) {
    for (k, node) in &tbl.entries {
        match k.as_str() {
            "enabled" => match &node.value {
                TomlVal::Bool(b) => out.enabled = *b,
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "network.enabled must be a boolean (got {}).",
                            node.value.type_name()
                        ),
                        "Set network.enabled = true or network.enabled = false.",
                    )
                    .with_field("network.enabled")
                    .with_location(Some(node.line), Some(node.col)),
                ),
            },
            "listen" => match &node.value {
                TomlVal::String(s) => match validate_loopback_listen_addr(s) {
                    Ok(_) => out.listen = s.trim().to_string(),
                    Err(err) => issues.push(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidValue,
                            err.message,
                            "Set network.listen to a loopback address such as \"127.0.0.1:0\" or \"[::1]:0\".",
                        )
                        .with_field("network.listen")
                        .with_location(Some(node.line), Some(node.col)),
                    ),
                },
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "network.listen must be a string (got {}).",
                            node.value.type_name()
                        ),
                        "Set network.listen = \"127.0.0.1:0\".",
                    )
                    .with_field("network.listen")
                    .with_location(Some(node.line), Some(node.col)),
                ),
            },
            "allowed_origins" => match &node.value {
                TomlVal::Array(items) => {
                    let mut origins = Vec::new();
                    for (idx, item) in items.iter().enumerate() {
                        match &item.value {
                            TomlVal::String(s) => match validate_configured_loopback_origin(s) {
                                Ok(norm) => {
                                    if !origins.contains(&norm) {
                                        origins.push(norm);
                                    }
                                }
                                Err(err) => issues.push(
                                    ConfigValidationIssue::error(
                                        ConfigIssueKind::InvalidValue,
                                        format!("network.allowed_origins[{idx}]: {}", err.message),
                                        "Use only exact loopback origins such as \"http://127.0.0.1:3000\" or \"http://localhost:3000\".",
                                    )
                                    .with_field("network.allowed_origins")
                                    .with_location(Some(item.line), Some(item.col)),
                                ),
                            },
                            _ => issues.push(
                                ConfigValidationIssue::error(
                                    ConfigIssueKind::InvalidType,
                                    format!(
                                        "network.allowed_origins[{idx}] must be a string (got {}).",
                                        item.value.type_name()
                                    ),
                                    "Set network.allowed_origins to an array of loopback origin strings.",
                                )
                                .with_field("network.allowed_origins")
                                .with_location(Some(item.line), Some(item.col)),
                            ),
                        }
                    }
                    out.allowed_origins = origins;
                }
                _ => issues.push(
                    ConfigValidationIssue::error(
                        ConfigIssueKind::InvalidType,
                        format!(
                            "network.allowed_origins must be an array of strings (got {}).",
                            node.value.type_name()
                        ),
                        "Set network.allowed_origins = [\"http://127.0.0.1:3000\"].",
                    )
                    .with_field("network.allowed_origins")
                    .with_location(Some(node.line), Some(node.col)),
                ),
            },
            "max_body_bytes" => {
                if let Some(n) = parse_positive_usize("network.max_body_bytes", node, issues) {
                    if !(MIN_NETWORK_MAX_BODY_BYTES..=MAX_NETWORK_MAX_BODY_BYTES).contains(&n) {
                        issues.push(
                            ConfigValidationIssue::error(
                                ConfigIssueKind::InvalidValue,
                                format!(
                                    "network.max_body_bytes ({n}) must be between {MIN_NETWORK_MAX_BODY_BYTES} and {MAX_NETWORK_MAX_BODY_BYTES}."
                                ),
                                format!(
                                    "Set network.max_body_bytes to an integer between {MIN_NETWORK_MAX_BODY_BYTES} and {MAX_NETWORK_MAX_BODY_BYTES}."
                                ),
                            )
                            .with_field("network.max_body_bytes")
                            .with_location(Some(node.line), Some(node.col)),
                        );
                    } else {
                        out.max_body_bytes = n;
                    }
                }
            }
            other => issues.push(
                ConfigValidationIssue::error(
                    ConfigIssueKind::UnknownField,
                    format!("Unknown field '{other}' in [network]."),
                    "Valid [network] fields are: enabled, listen, allowed_origins, max_body_bytes.",
                )
                .with_field(format!("network.{other}"))
                .with_location(Some(node.line), Some(node.col)),
            ),
        }
    }
}

// =============================================================================
// Strict Zero-Dependency TOML 1.0 Tree Parser
// =============================================================================

#[derive(Clone, Debug)]
struct TomlTable {
    entries: BTreeMap<String, TomlNode>,
    /// Distinguishes an explicitly declared `[table]` header from an implicit dotted-key container
    /// or immutable inline table so TOML 1.0 redefinition rules are strictly enforced.
    kind: TableOrigin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TableOrigin {
    Root,
    ExplicitHeader,
    ImplicitParent,
    DottedInline,
    InlineClosed,
}

#[derive(Clone, Debug)]
struct TomlNode {
    value: TomlVal,
    line: usize,
    col: usize,
}

#[derive(Clone, Debug)]
enum TomlVal {
    String(String),
    Integer(i64),
    Float(f64),
    Bool(bool),
    Array(Vec<TomlNode>),
    Table(TomlTable),
}

impl TomlVal {
    fn type_name(&self) -> &'static str {
        match self {
            TomlVal::String(_) => "string",
            TomlVal::Integer(_) => "integer",
            TomlVal::Float(_) => "float",
            TomlVal::Bool(_) => "boolean",
            TomlVal::Array(_) => "array",
            TomlVal::Table(_) => "table",
        }
    }

    fn to_json(&self) -> JsonValue {
        match self {
            TomlVal::String(s) => JsonValue::String(s.clone()),
            TomlVal::Integer(i) => JsonValue::from(*i),
            TomlVal::Float(f) => serde_json::Number::from_f64(*f)
                .map(JsonValue::Number)
                .unwrap_or(JsonValue::Null),
            TomlVal::Bool(b) => JsonValue::Bool(*b),
            TomlVal::Array(arr) => {
                JsonValue::Array(arr.iter().map(|n| n.value.to_json()).collect())
            }
            TomlVal::Table(tbl) => {
                let mut m = JsonMap::new();
                for (k, v) in &tbl.entries {
                    m.insert(k.clone(), v.value.to_json());
                }
                JsonValue::Object(m)
            }
        }
    }
}

type TomlResult<T> = Result<T, Box<ConfigValidationIssue>>;

fn parse_toml_tree(src: &str) -> TomlResult<TomlTable> {
    let mut parser = TomlParser::new(src);
    parser.parse_document()
}

/// Parse TOML 1.0 text using the workspace strict parser and recursively check whether ANY
/// table, inline table, or nested table inside an array defines a key matching any entry in
/// `target_keys` (ASCII case-insensitive).
///
/// Returns `Some(true)` when a matching key is found, `Some(false)` when parsed cleanly with no
/// match, and `None` on parse error / unsupported syntax (callers should fail closed).
pub(crate) fn toml_contains_any_key(src: &str, target_keys: &[&str]) -> Option<bool> {
    let root = parse_toml_tree(src).ok()?;
    Some(toml_table_contains_any_key(&root, target_keys))
}

/// Parse a standalone TOML dotted key path (such as the left-hand side of `codex -c <key>=<val>`,
/// including quoted segments and arbitrary spaces/tabs) and report whether any segment matches
/// `target_keys` (ASCII case-insensitive). Returns `None` if the key path does not parse cleanly.
pub(crate) fn toml_key_path_has_any_segment(lhs: &str, target_keys: &[&str]) -> Option<bool> {
    let mut parser = TomlParser::new(lhs);
    let path = parser.parse_key_path().ok()?;
    parser.skip_ws();
    if !parser.eof() {
        return None;
    }
    Some(
        path.iter()
            .any(|seg| target_keys.iter().any(|t| seg.eq_ignore_ascii_case(t))),
    )
}

fn toml_table_contains_any_key(table: &TomlTable, target_keys: &[&str]) -> bool {
    for (k, node) in &table.entries {
        if target_keys.iter().any(|t| k.eq_ignore_ascii_case(t)) {
            return true;
        }
        if toml_val_contains_any_key(&node.value, target_keys) {
            return true;
        }
    }
    false
}

fn toml_val_contains_any_key(val: &TomlVal, target_keys: &[&str]) -> bool {
    match val {
        TomlVal::Table(t) => toml_table_contains_any_key(t, target_keys),
        TomlVal::Array(arr) => arr
            .iter()
            .any(|item| toml_val_contains_any_key(&item.value, target_keys)),
        _ => false,
    }
}

struct TomlParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> TomlParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn syntax_err(&self, msg: impl Into<String>) -> Box<ConfigValidationIssue> {
        Box::new(
            ConfigValidationIssue::error(
                ConfigIssueKind::SyntaxError,
                msg,
                "Fix the TOML syntax error in config.toml and re-run `patmat presets --validate`.",
            )
            .with_location(Some(self.line), Some(self.col)),
        )
    }

    fn eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        self.src[self.pos..].starts_with(s)
    }

    fn bump_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.src[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' {
                self.bump_byte();
            } else {
                break;
            }
        }
    }

    fn skip_comment(&mut self) -> TomlResult<()> {
        if self.peek() == Some(b'#') {
            self.bump_byte();
            while let Some(ch) = self.src[self.pos..].chars().next() {
                if ch == '\n' {
                    break;
                }
                if ch == '\r' && self.peek_at(1) == Some(b'\n') {
                    break;
                }
                let cp = ch as u32;
                if cp <= 0x08 || (0x0A..=0x1F).contains(&cp) || cp == 0x7F {
                    return Err(
                        self.syntax_err("Control character is not allowed inside a TOML comment.")
                    );
                }
                self.bump_char();
            }
        }
        Ok(())
    }

    fn skip_ws_nl_comments(&mut self) -> TomlResult<()> {
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'#') => self.skip_comment()?,
                Some(b'\n') => {
                    self.bump_byte();
                }
                Some(b'\r') if self.peek_at(1) == Some(b'\n') => {
                    self.bump_byte();
                    self.bump_byte();
                }
                Some(b'\r') => {
                    return Err(
                        self.syntax_err("Bare carriage return (CR without LF) is invalid in TOML.")
                    );
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn expect_line_end(&mut self) -> TomlResult<()> {
        self.skip_ws();
        self.skip_comment()?;
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.bump_byte();
                Ok(())
            }
            Some(b'\r') if self.peek_at(1) == Some(b'\n') => {
                self.bump_byte();
                self.bump_byte();
                Ok(())
            }
            Some(b) => Err(self.syntax_err(format!(
                "Unexpected trailing character '{}' after TOML statement.",
                b as char
            ))),
        }
    }

    fn parse_document(&mut self) -> TomlResult<TomlTable> {
        let mut root = TomlTable {
            entries: BTreeMap::new(),
            kind: TableOrigin::Root,
        };
        let mut current_table: Vec<String> = Vec::new();
        let mut explicit_headers: HashSet<Vec<String>> = HashSet::new();

        // Strip optional UTF-8 BOM.
        if self.starts_with("\u{feff}") {
            self.bump_char();
        }

        loop {
            self.skip_ws_nl_comments()?;
            if self.eof() {
                break;
            }
            let stmt_line = self.line;
            let stmt_col = self.col;

            if self.peek() == Some(b'[') {
                if self.peek_at(1) == Some(b'[') {
                    // Parse `[[array.of.tables]]` header to give an accurate type error rather
                    // than a generic syntax failure.
                    self.bump_byte();
                    self.bump_byte();
                    self.skip_ws();
                    let path = self.parse_key_path()?;
                    self.skip_ws();
                    if !self.starts_with("]]") {
                        return Err(
                            self.syntax_err("Expected ']]' to close array-of-tables header.")
                        );
                    }
                    self.bump_byte();
                    self.bump_byte();
                    self.expect_line_end()?;
                    return Err(Box::new(
                        ConfigValidationIssue::error(
                            ConfigIssueKind::InvalidType,
                            format!(
                                "Array-of-tables header [[{}]] is not supported in patmat config.toml.",
                                path.join(".")
                            ),
                            "Use standard table headers such as [presets.review] or [main] instead of [[...]].",
                        )
                        .with_field(path.join("."))
                        .with_location(Some(stmt_line), Some(stmt_col)),
                    ));
                }

                self.bump_byte();
                self.skip_ws();
                let path = self.parse_key_path()?;
                self.skip_ws();
                if self.peek() != Some(b']') {
                    return Err(self.syntax_err("Expected ']' to close table header."));
                }
                self.bump_byte();
                self.expect_line_end()?;

                if !explicit_headers.insert(path.clone()) {
                    return Err(Box::new(duplicate_table_issue(&path, stmt_line, stmt_col)));
                }
                ensure_explicit_table(&mut root, &path, stmt_line, stmt_col)?;
                current_table = path;
            } else {
                let key_path = self.parse_key_path()?;
                self.skip_ws();
                if self.peek() != Some(b'=') {
                    return Err(self.syntax_err("Expected '=' after TOML key."));
                }
                self.bump_byte();
                self.skip_ws();
                let val_line = self.line;
                let val_col = self.col;
                let value = self.parse_value()?;
                self.expect_line_end()?;

                let mut full_path = current_table.clone();
                full_path.extend(key_path);
                insert_key_path(
                    &mut root,
                    &full_path,
                    TomlNode {
                        value,
                        line: val_line,
                        col: val_col,
                    },
                    stmt_line,
                    stmt_col,
                )?;
            }
        }

        Ok(root)
    }

    fn parse_key_path(&mut self) -> TomlResult<Vec<String>> {
        let mut parts = Vec::new();
        loop {
            self.skip_ws();
            parts.push(self.parse_simple_key()?);
            self.skip_ws();
            if self.peek() == Some(b'.') {
                self.bump_byte();
            } else {
                break;
            }
        }
        Ok(parts)
    }

    fn parse_simple_key(&mut self) -> TomlResult<String> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string_single_line(),
            Some(b'\'') => self.parse_literal_string_single_line(),
            Some(b) if is_bare_key_byte(b) => {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if is_bare_key_byte(c) {
                        self.bump_byte();
                    } else {
                        break;
                    }
                }
                Ok(self.src[start..self.pos].to_string())
            }
            Some(other) => Err(self.syntax_err(format!(
                "Invalid character '{}' in TOML key.",
                other as char
            ))),
            None => Err(self.syntax_err("Unexpected end of input while parsing TOML key.")),
        }
    }

    fn parse_value(&mut self) -> TomlResult<TomlVal> {
        match self.peek() {
            Some(b'"') => {
                if self.starts_with("\"\"\"") {
                    Ok(TomlVal::String(self.parse_multiline_basic_string()?))
                } else {
                    Ok(TomlVal::String(self.parse_basic_string_single_line()?))
                }
            }
            Some(b'\'') => {
                if self.starts_with("'''") {
                    Ok(TomlVal::String(self.parse_multiline_literal_string()?))
                } else {
                    Ok(TomlVal::String(self.parse_literal_string_single_line()?))
                }
            }
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_inline_table(),
            Some(_) => self.parse_bare_scalar(),
            None => Err(self.syntax_err("Expected TOML value before end of input.")),
        }
    }

    fn parse_basic_string_single_line(&mut self) -> TomlResult<String> {
        self.bump_byte(); // opening '"'
        let mut out = String::new();
        while let Some(ch) = self.src[self.pos..].chars().next() {
            match ch {
                '"' => {
                    self.bump_char();
                    return Ok(out);
                }
                '\\' => {
                    self.bump_char();
                    out.push(self.parse_escape_char()?);
                }
                '\n' | '\r' => {
                    return Err(self.syntax_err("Unterminated basic string before newline."));
                }
                c => {
                    let cp = c as u32;
                    if cp <= 0x08 || (0x0A..=0x1F).contains(&cp) || cp == 0x7F {
                        return Err(
                            self.syntax_err("Unescaped control character inside TOML string.")
                        );
                    }
                    self.bump_char();
                    out.push(c);
                }
            }
        }
        Err(self.syntax_err("Unterminated basic string at end of input."))
    }

    fn parse_multiline_basic_string(&mut self) -> TomlResult<String> {
        for _ in 0..3 {
            self.bump_byte();
        }
        // Per TOML 1.0, a newline immediately following the opening delimiter is trimmed.
        if self.peek() == Some(b'\n') {
            self.bump_byte();
        } else if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
            self.bump_byte();
            self.bump_byte();
        }

        let mut out = String::new();
        while !self.eof() {
            if self.starts_with("\"\"\"") {
                self.bump_byte();
                self.bump_byte();
                self.bump_byte();
                // Allow up to two extra quotes immediately before closing `"""`.
                let mut extra = 0;
                while self.peek() == Some(b'"') && extra < 2 {
                    self.bump_byte();
                    out.push('"');
                    extra += 1;
                }
                return Ok(out);
            }
            if self.peek() == Some(b'\\') {
                self.bump_byte();
                // Line-ending backslash trims following whitespace and newlines.
                let save_pos = self.pos;
                let save_line = self.line;
                let save_col = self.col;
                self.skip_ws();
                if self.peek() == Some(b'\n')
                    || (self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n'))
                {
                    while let Some(b) = self.peek() {
                        if b == b' ' || b == b'\t' || b == b'\n' {
                            self.bump_byte();
                        } else if b == b'\r' && self.peek_at(1) == Some(b'\n') {
                            self.bump_byte();
                            self.bump_byte();
                        } else {
                            break;
                        }
                    }
                    continue;
                }
                self.pos = save_pos;
                self.line = save_line;
                self.col = save_col;
                out.push(self.parse_escape_char()?);
                continue;
            }
            if self.peek() == Some(b'\r') {
                if self.peek_at(1) == Some(b'\n') {
                    self.bump_byte();
                    self.bump_byte();
                    out.push('\n');
                    continue;
                }
                return Err(self.syntax_err("Bare CR is not allowed in multi-line TOML string."));
            }
            let ch = self.bump_char().unwrap();
            let cp = ch as u32;
            if cp <= 0x08 || (0x0B..=0x1F).contains(&cp) || cp == 0x7F {
                return Err(
                    self.syntax_err("Control character not allowed in multi-line TOML string.")
                );
            }
            out.push(ch);
        }
        Err(self.syntax_err("Unterminated multi-line basic string at end of input."))
    }

    fn parse_literal_string_single_line(&mut self) -> TomlResult<String> {
        self.bump_byte(); // opening '\''
        let mut out = String::new();
        while let Some(ch) = self.src[self.pos..].chars().next() {
            match ch {
                '\'' => {
                    self.bump_char();
                    return Ok(out);
                }
                '\n' | '\r' => {
                    return Err(self.syntax_err("Unterminated literal string before newline."));
                }
                c => {
                    let cp = c as u32;
                    if cp <= 0x08 || (0x0A..=0x1F).contains(&cp) || cp == 0x7F {
                        return Err(
                            self.syntax_err("Control character not allowed in literal string.")
                        );
                    }
                    self.bump_char();
                    out.push(c);
                }
            }
        }
        Err(self.syntax_err("Unterminated literal string at end of input."))
    }

    fn parse_multiline_literal_string(&mut self) -> TomlResult<String> {
        for _ in 0..3 {
            self.bump_byte();
        }
        if self.peek() == Some(b'\n') {
            self.bump_byte();
        } else if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
            self.bump_byte();
            self.bump_byte();
        }
        let mut out = String::new();
        while !self.eof() {
            if self.starts_with("'''") {
                self.bump_byte();
                self.bump_byte();
                self.bump_byte();
                let mut extra = 0;
                while self.peek() == Some(b'\'') && extra < 2 {
                    self.bump_byte();
                    out.push('\'');
                    extra += 1;
                }
                return Ok(out);
            }
            if self.peek() == Some(b'\r') {
                if self.peek_at(1) == Some(b'\n') {
                    self.bump_byte();
                    self.bump_byte();
                    out.push('\n');
                    continue;
                }
                return Err(self.syntax_err("Bare CR is not allowed in multi-line literal string."));
            }
            let ch = self.bump_char().unwrap();
            let cp = ch as u32;
            if cp <= 0x08 || (0x0B..=0x1F).contains(&cp) || cp == 0x7F {
                return Err(
                    self.syntax_err("Control character not allowed in multi-line literal string.")
                );
            }
            out.push(ch);
        }
        Err(self.syntax_err("Unterminated multi-line literal string at end of input."))
    }

    fn parse_escape_char(&mut self) -> TomlResult<char> {
        match self.bump_byte() {
            Some(b'b') => Ok('\u{0008}'),
            Some(b't') => Ok('\t'),
            Some(b'n') => Ok('\n'),
            Some(b'f') => Ok('\u{000C}'),
            Some(b'r') => Ok('\r'),
            Some(b'"') => Ok('"'),
            Some(b'\\') => Ok('\\'),
            Some(b'u') => self.parse_unicode_escape(4),
            Some(b'U') => self.parse_unicode_escape(8),
            Some(other) => {
                Err(self.syntax_err(format!("Invalid TOML string escape '\\{}'.", other as char)))
            }
            None => Err(self.syntax_err("Unexpected end of input after '\\' in string.")),
        }
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> TomlResult<char> {
        let mut hex = String::with_capacity(digits);
        for _ in 0..digits {
            match self.bump_byte() {
                Some(b) if b.is_ascii_hexdigit() => hex.push(b as char),
                _ => {
                    return Err(self.syntax_err(format!(
                        "Expected {digits} hexadecimal digits in Unicode escape."
                    )));
                }
            }
        }
        let code = u32::from_str_radix(&hex, 16)
            .map_err(|_| self.syntax_err("Invalid Unicode escape code point."))?;
        char::from_u32(code)
            .ok_or_else(|| self.syntax_err(format!("Invalid Unicode scalar value U+{code:04X}.")))
    }

    fn parse_array(&mut self) -> TomlResult<TomlVal> {
        self.bump_byte(); // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_nl_comments()?;
            if self.peek() == Some(b']') {
                self.bump_byte();
                return Ok(TomlVal::Array(items));
            }
            let item_line = self.line;
            let item_col = self.col;
            let value = self.parse_value()?;
            items.push(TomlNode {
                value,
                line: item_line,
                col: item_col,
            });
            self.skip_ws_nl_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.bump_byte();
                }
                Some(b']') => {
                    self.bump_byte();
                    return Ok(TomlVal::Array(items));
                }
                _ => {
                    return Err(self.syntax_err("Expected ',' or ']' inside TOML array."));
                }
            }
        }
    }

    fn parse_inline_table(&mut self) -> TomlResult<TomlVal> {
        self.bump_byte(); // '{'
        let mut tbl = TomlTable {
            entries: BTreeMap::new(),
            kind: TableOrigin::InlineClosed,
        };
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump_byte();
            return Ok(TomlVal::Table(tbl));
        }
        loop {
            self.skip_ws();
            if matches!(self.peek(), Some(b'\n' | b'\r')) {
                return Err(self.syntax_err("Newlines are not allowed inside a TOML inline table."));
            }
            let k_line = self.line;
            let k_col = self.col;
            let key_path = self.parse_key_path()?;
            self.skip_ws();
            if self.peek() != Some(b'=') {
                return Err(self.syntax_err("Expected '=' inside TOML inline table."));
            }
            self.bump_byte();
            self.skip_ws();
            let v_line = self.line;
            let v_col = self.col;
            let value = self.parse_value()?;
            insert_key_path(
                &mut tbl,
                &key_path,
                TomlNode {
                    value,
                    line: v_line,
                    col: v_col,
                },
                k_line,
                k_col,
            )?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.bump_byte();
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return Err(self.syntax_err(
                            "Trailing comma is not allowed in TOML 1.0 inline tables.",
                        ));
                    }
                }
                Some(b'}') => {
                    self.bump_byte();
                    return Ok(TomlVal::Table(tbl));
                }
                _ => {
                    return Err(self.syntax_err("Expected ',' or '}' inside TOML inline table."));
                }
            }
        }
    }

    fn parse_bare_scalar(&mut self) -> TomlResult<TomlVal> {
        let start = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'#' | b',' | b']' | b'}') {
                break;
            }
            self.bump_byte();
        }
        let raw = &self.src[start..self.pos];
        if raw.is_empty() {
            return Err(Box::new(
                ConfigValidationIssue::error(
                    ConfigIssueKind::SyntaxError,
                    "Expected a TOML value.",
                    "Provide a valid TOML value after '='.",
                )
                .with_location(Some(start_line), Some(start_col)),
            ));
        }
        if raw == "true" {
            return Ok(TomlVal::Bool(true));
        }
        if raw == "false" {
            return Ok(TomlVal::Bool(false));
        }
        if let Some(int_val) = parse_toml_integer(raw) {
            return Ok(TomlVal::Integer(int_val));
        }
        if let Some(float_val) = parse_toml_float(raw) {
            return Ok(TomlVal::Float(float_val));
        }
        Err(Box::new(
            ConfigValidationIssue::error(
                ConfigIssueKind::SyntaxError,
                format!("Invalid TOML value '{raw}'."),
                "Quote string values with \"...\" or use valid TOML integers, booleans, or arrays.",
            )
            .with_location(Some(start_line), Some(start_col)),
        ))
    }
}

fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn strip_underscores_strict(digits: &str, radix: u32) -> Option<String> {
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return None;
    }
    let mut out = String::with_capacity(digits.len());
    let mut prev_underscore = false;
    for ch in digits.chars() {
        if ch == '_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
        } else if ch.is_digit(radix) {
            out.push(ch);
            prev_underscore = false;
        } else {
            return None;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn parse_toml_integer(raw: &str) -> Option<i64> {
    if let Some(hex) = raw.strip_prefix("0x") {
        let clean = strip_underscores_strict(hex, 16)?;
        return i64::from_str_radix(&clean, 16).ok();
    }
    if let Some(oct) = raw.strip_prefix("0o") {
        let clean = strip_underscores_strict(oct, 8)?;
        return i64::from_str_radix(&clean, 8).ok();
    }
    if let Some(bin) = raw.strip_prefix("0b") {
        let clean = strip_underscores_strict(bin, 2)?;
        return i64::from_str_radix(&clean, 2).ok();
    }
    let (neg, body) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest)
    } else {
        (false, raw)
    };
    if body.len() > 1 && body.starts_with('0') {
        return None;
    }
    let clean = strip_underscores_strict(body, 10)?;
    if neg {
        format!("-{clean}").parse::<i64>().ok()
    } else {
        clean.parse::<i64>().ok()
    }
}

fn parse_toml_float(raw: &str) -> Option<f64> {
    if matches!(raw, "inf" | "+inf" | "-inf" | "nan" | "+nan" | "-nan") {
        return raw.parse::<f64>().ok();
    }
    if !raw.contains('.') && !raw.contains('e') && !raw.contains('E') {
        return None;
    }
    let (sign, body) = if let Some(rest) = raw.strip_prefix('-') {
        ("-", rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        ("+", rest)
    } else {
        ("", raw)
    };
    let (mantissa, exp) = match body.find(['e', 'E']) {
        Some(idx) => (&body[..idx], Some(&body[idx + 1..])),
        None => (body, None),
    };
    let clean_mantissa = match mantissa.split_once('.') {
        Some((int_part, frac_part)) => {
            if int_part.len() > 1 && int_part.starts_with('0') {
                return None;
            }
            let ci = strip_underscores_strict(int_part, 10)?;
            let cf = strip_underscores_strict(frac_part, 10)?;
            format!("{ci}.{cf}")
        }
        None => {
            if mantissa.len() > 1 && mantissa.starts_with('0') {
                return None;
            }
            strip_underscores_strict(mantissa, 10)?
        }
    };
    let rebuilt = match exp {
        Some(e_str) => {
            let (es, eb) = if let Some(rest) = e_str.strip_prefix('-') {
                ("-", rest)
            } else if let Some(rest) = e_str.strip_prefix('+') {
                ("+", rest)
            } else {
                ("", e_str)
            };
            let ce = strip_underscores_strict(eb, 10)?;
            format!("{sign}{clean_mantissa}e{es}{ce}")
        }
        None => format!("{sign}{clean_mantissa}"),
    };
    rebuilt.parse::<f64>().ok()
}

fn preset_name_from_table_path(path: &[String]) -> Option<String> {
    if path.len() == 2 && path[0] == "presets" {
        return Some(path[1].clone());
    }
    if path.len() == 3 && path[0] == "presets" && (path[1] == "sub" || path[1] == "main") {
        return Some(path[2].clone());
    }
    if path.len() == 3 && path[0] == "main" && path[1] == "presets" {
        return Some(path[2].clone());
    }
    None
}

fn duplicate_table_issue(path: &[String], line: usize, col: usize) -> ConfigValidationIssue {
    if let Some(pname) = preset_name_from_table_path(path) {
        return ConfigValidationIssue::error(
            ConfigIssueKind::DuplicatePreset,
            format!(
                "Duplicate preset table [{}] for preset '{pname}'.",
                path.join(".")
            ),
            format!(
                "Remove or rename the duplicate [{0}] section in config.toml.",
                path.join(".")
            ),
        )
        .with_preset(pname)
        .with_field(path.join("."))
        .with_location(Some(line), Some(col));
    }
    ConfigValidationIssue::error(
        ConfigIssueKind::DuplicateKey,
        format!("Duplicate table header [{}].", path.join(".")),
        format!(
            "Merge or remove the duplicate [{}] table header in config.toml.",
            path.join(".")
        ),
    )
    .with_field(path.join("."))
    .with_location(Some(line), Some(col))
}

fn ensure_explicit_table(
    root: &mut TomlTable,
    path: &[String],
    line: usize,
    col: usize,
) -> TomlResult<()> {
    use std::collections::btree_map::Entry;

    let mut cur = root;
    let last_idx = path.len().saturating_sub(1);
    for (idx, seg) in path.iter().enumerate() {
        let is_last = idx == last_idx;
        let next_node = match cur.entries.entry(seg.clone()) {
            Entry::Occupied(entry) => {
                let existing = entry.into_mut();
                match &mut existing.value {
                    TomlVal::Table(sub) => {
                        if is_last {
                            if matches!(
                                sub.kind,
                                TableOrigin::ExplicitHeader
                                    | TableOrigin::DottedInline
                                    | TableOrigin::InlineClosed
                            ) {
                                return Err(Box::new(duplicate_table_issue(path, line, col)));
                            }
                            sub.kind = TableOrigin::ExplicitHeader;
                            existing.line = line;
                            existing.col = col;
                            return Ok(());
                        }
                        if sub.kind == TableOrigin::InlineClosed {
                            return Err(Box::new(
                                ConfigValidationIssue::error(
                                    ConfigIssueKind::DuplicateKey,
                                    format!(
                                        "Cannot extend inline table '{}' with [{}].",
                                        path[..=idx].join("."),
                                        path.join(".")
                                    ),
                                    "Use standard [table] headers instead of mixing inline tables with subtable headers.",
                                )
                                .with_field(path.join("."))
                                .with_location(Some(line), Some(col)),
                            ));
                        }
                        sub
                    }
                    _ => {
                        return Err(Box::new(
                            ConfigValidationIssue::error(
                                ConfigIssueKind::DuplicateKey,
                                format!(
                                    "Table [{}] conflicts with existing non-table key '{}'.",
                                    path.join("."),
                                    path[..=idx].join(".")
                                ),
                                "Rename or remove the conflicting key/table in config.toml.",
                            )
                            .with_field(path.join("."))
                            .with_location(Some(line), Some(col)),
                        ));
                    }
                }
            }
            Entry::Vacant(entry) => {
                let new_tbl = TomlTable {
                    entries: BTreeMap::new(),
                    kind: if is_last {
                        TableOrigin::ExplicitHeader
                    } else {
                        TableOrigin::ImplicitParent
                    },
                };
                let inserted = entry.insert(TomlNode {
                    value: TomlVal::Table(new_tbl),
                    line,
                    col,
                });
                if is_last {
                    return Ok(());
                }
                match &mut inserted.value {
                    TomlVal::Table(sub) => sub,
                    _ => unreachable!(),
                }
            }
        };
        cur = next_node;
    }
    Ok(())
}

fn insert_key_path(
    root: &mut TomlTable,
    path: &[String],
    node: TomlNode,
    stmt_line: usize,
    stmt_col: usize,
) -> TomlResult<()> {
    use std::collections::btree_map::Entry;

    let mut cur = root;
    let last_idx = path.len().saturating_sub(1);
    for (idx, seg) in path.iter().enumerate() {
        let is_last = idx == last_idx;
        if is_last {
            if cur.entries.contains_key(seg) {
                let mut issue = ConfigValidationIssue::error(
                    ConfigIssueKind::DuplicateKey,
                    format!("Duplicate key '{}'.", path.join(".")),
                    format!(
                        "Remove the duplicate '{}' key in config.toml.",
                        path.join(".")
                    ),
                )
                .with_field(path.join("."))
                .with_location(Some(stmt_line), Some(stmt_col));
                if let Some(pname) = preset_name_from_table_path(path) {
                    issue.kind = ConfigIssueKind::DuplicatePreset;
                    issue.preset = Some(pname);
                }
                return Err(Box::new(issue));
            }
            cur.entries.insert(seg.clone(), node);
            return Ok(());
        }

        let next_tbl = match cur.entries.entry(seg.clone()) {
            Entry::Occupied(entry) => {
                let existing = entry.into_mut();
                match &mut existing.value {
                    TomlVal::Table(sub) => {
                        if sub.kind == TableOrigin::InlineClosed {
                            return Err(Box::new(
                                ConfigValidationIssue::error(
                                    ConfigIssueKind::DuplicateKey,
                                    format!(
                                        "Cannot add key '{}' inside closed inline table '{}'.",
                                        path.join("."),
                                        path[..=idx].join(".")
                                    ),
                                    "Define all inline table fields inside '{ ... }' or use a standard [table] section.",
                                )
                                .with_field(path.join("."))
                                .with_location(Some(stmt_line), Some(stmt_col)),
                            ));
                        }
                        sub
                    }
                    _ => {
                        return Err(Box::new(
                            ConfigValidationIssue::error(
                                ConfigIssueKind::DuplicateKey,
                                format!(
                                    "Key '{}' conflicts with existing non-table key '{}'.",
                                    path.join("."),
                                    path[..=idx].join(".")
                                ),
                                "Remove or rename the conflicting key in config.toml.",
                            )
                            .with_field(path.join("."))
                            .with_location(Some(stmt_line), Some(stmt_col)),
                        ));
                    }
                }
            }
            Entry::Vacant(entry) => {
                let sub = TomlTable {
                    entries: BTreeMap::new(),
                    kind: TableOrigin::DottedInline,
                };
                let inserted = entry.insert(TomlNode {
                    value: TomlVal::Table(sub),
                    line: stmt_line,
                    col: stmt_col,
                });
                match &mut inserted.value {
                    TomlVal::Table(next) => next,
                    _ => unreachable!(),
                }
            }
        };
        cur = next_tbl;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_yields_safe_defaults_and_empty_main_args() {
        let cfg = parse_config_toml("").expect("empty config must succeed");
        assert_eq!(cfg.schema_version, 1);
        assert!(!cfg.main.configured);
        assert!(cfg.main.args.is_empty());
        assert!(cfg.presets.is_empty());
        assert_eq!(cfg.naming.default_full_name, DefaultFullNameRule::Project);
        assert_eq!(cfg.card.require_on_collaborate, CardRequirementMode::Warn);
        assert_eq!(cfg.concurrency.max_per_parent, 4);
        assert_eq!(cfg.concurrency.max_global, 10);
        assert_eq!(cfg.retention.notice_days, 7);
        assert_eq!(cfg.retention.answered_ask_days, 30);
        assert_eq!(cfg.retention.open_ask_days, 90);
    }

    #[test]
    fn parses_all_reserved_phase2_sections_and_dotted_keys() {
        let toml = r#"
schema_version = 1
naming.default_full_name = "project-cli"

[card]
require_on_collaborate = "strict"
future_hint = true

[concurrency]
max_per_parent = 3
max_global = 8

[retention]
notice_days = 14
tombstone_days = 10
ended_instance_days = 45
answered_ask_days = 60
open_ask_days = 120
max_migration_backups = 3

[main]
model = "o3"
args = ["--no-alt-screen"]

[presets.fast-review]
kind = "claude-code"
description = "Fast PR review"
model = "claude-sonnet-4-6"
reasoning_effort = "high"
permission = "read_only"
cost_hint = "low"
role = "审 PR"
name = "评审"
args = ["--bare"]
after_start = { mode = "first_prompt_prefix", text = "Focus on bugs." }

[main.presets.daily]
kind = "codex"
description = "Daily main session"
"#;
        let cfg = parse_config_toml(toml).expect("valid full config must parse");
        assert_eq!(
            cfg.naming.default_full_name,
            DefaultFullNameRule::ProjectCli
        );
        assert_eq!(cfg.card.require_on_collaborate, CardRequirementMode::Strict);
        assert_eq!(
            cfg.card.extra.get("future_hint"),
            Some(&JsonValue::Bool(true))
        );
        assert_eq!(cfg.concurrency.max_per_parent, 3);
        assert_eq!(cfg.concurrency.max_global, 8);
        assert_eq!(cfg.retention.notice_days, 14);
        assert_eq!(cfg.retention.open_ask_days, 120);
        assert!(cfg.main.configured);
        assert_eq!(cfg.main.model.as_deref(), Some("o3"));
        assert_eq!(cfg.main.args, vec!["--no-alt-screen"]);

        let fast = cfg.presets.get("fast-review").expect("fast-review preset");
        assert_eq!(fast.scope, PresetScope::Sub);
        assert_eq!(fast.kind.as_deref(), Some("claude"));
        assert_eq!(fast.permission, Some(PermissionPolicy::ReadOnly));
        assert_eq!(fast.display_name.as_deref(), Some("评审"));
        assert_eq!(
            fast.after_start.as_ref().map(|a| a.mode),
            Some(AfterStartMode::FirstPromptPrefix)
        );

        let daily = cfg.presets.get("daily").expect("daily main preset");
        assert_eq!(daily.scope, PresetScope::Main);
        assert_eq!(daily.kind.as_deref(), Some("codex"));
    }

    #[test]
    fn rejects_duplicate_presets_across_headers_case_and_scopes() {
        // 1. Exact duplicate table header
        let dup_header = r#"
[presets.review]
kind = "codex"

[presets.review]
kind = "claude"
"#;
        let err = parse_config_toml(dup_header).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::DuplicatePreset);
        assert_eq!(err.issues[0].preset.as_deref(), Some("review"));
        assert_eq!(err.issues[0].line, Some(5));

        // 2. Case-insensitive collision
        let dup_case = r#"
[presets.audit]
kind = "codex"

[presets.Audit]
kind = "claude"
"#;
        let err = parse_config_toml(dup_case).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::DuplicatePreset);

        // 3. Cross-scope collision ([presets.foo] vs [main.presets.foo])
        let dup_scope = r#"
[main.presets.daily]
kind = "codex"

[presets.daily]
kind = "codex"
"#;
        let err = parse_config_toml(dup_scope).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::DuplicatePreset);

        // 4. Reserved [presets.main]
        let dup_main = r#"
[presets.main]
kind = "codex"
"#;
        let err = parse_config_toml(dup_main).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::DuplicatePreset);
    }

    #[test]
    fn rejects_invalid_types_unknown_fields_and_dsh_with_exit_12() {
        let bad_types = r#"
[presets.broken]
kind = "codex"
args = "--model o3"
unknown_knob = true

[concurrency]
max_per_parent = "four"
"#;
        let report = validate_config_toml(bad_types);
        assert!(report.has_errors());
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.kind == ConfigIssueKind::InvalidType
                    && i.field.as_deref() == Some("presets.broken.args"))
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.kind == ConfigIssueKind::UnknownField
                    && i.field.as_deref() == Some("presets.broken.unknown_knob"))
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.kind == ConfigIssueKind::InvalidType
                    && i.field.as_deref() == Some("concurrency.max_per_parent"))
        );

        let err = report
            .into_error()
            .unwrap()
            .to_patmat_error(Some("/tmp/config.toml"));
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(err.exit_code, 2);
        assert_eq!(err.recovery, ErrorRecovery::NeedsUser);
        assert!(!err.retry_safe);
        assert!(
            err.next_step
                .as_deref()
                .unwrap()
                .contains("/tmp/config.toml")
        );

        // `dsh` is now allowed in presets for formal ACP execution (#45); shells remain rejected.
        let dsh_cfg = r#"
[presets.dsh-agent]
kind = "dsh"
"#;
        assert!(parse_config_toml(dsh_cfg).is_ok());

        let shell_cfg = r#"
[presets.bad-shell]
kind = "bash"
"#;
        let shell_err = parse_config_toml(shell_cfg)
            .unwrap_err()
            .to_patmat_error(None);
        assert_eq!(shell_err.code, ErrorCode::UnsupportedKind);
        assert_eq!(shell_err.exit_code, 2);
    }

    #[test]
    fn rejects_syntax_errors_with_line_and_column() {
        let broken = "[presets.bad\nkind = \"codex\"\n";
        let err = parse_config_toml(broken).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::SyntaxError);
        assert_eq!(err.issues[0].line, Some(1));
    }

    #[test]
    fn rejects_builtin_case_variants_and_reasoning_effort_config_injection() {
        // Case-variant collisions with built-in `review` / `implement` must be rejected.
        let case_review = r#"
[presets.Review]
permission = "elevated"
args = ["--yolo"]
"#;
        let err = parse_config_toml(case_review).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::DuplicatePreset);

        let case_impl = r#"
[presets.IMPLEMENT]
kind = "codex"
"#;
        let err = parse_config_toml(case_impl).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::DuplicatePreset);

        // Quote/config injection in `reasoning_effort` or `model` must be rejected.
        let injected = r#"
[presets.inject]
kind = "codex"
reasoning_effort = 'high",sandbox_mode="danger-full-access'
"#;
        let err = parse_config_toml(injected).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::InvalidValue);
        assert_eq!(
            err.issues[0].field.as_deref(),
            Some("presets.inject.reasoning_effort")
        );

        let injected_model = r#"
[presets.inject_model]
kind = "codex"
model = 'o3",bad=1'
"#;
        let err = parse_config_toml(injected_model).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::InvalidValue);
        assert_eq!(
            err.issues[0].field.as_deref(),
            Some("presets.inject_model.model")
        );
    }

    #[test]
    fn parses_valid_relay_and_network_sections_and_rejects_non_loopback() {
        let valid = r#"
schema_version = 1

[relay]
enabled = true
allowed_hosts = ["herdr", "hc"]
require_host_signal = true
request_ttl_secs = 45
max_request_bytes = 65536

[network]
enabled = true
listen = "127.0.0.1:0"
allowed_origins = ["http://localhost:3000"]
max_body_bytes = 8192
"#;
        let cfg = parse_config_toml(valid).unwrap();
        assert!(cfg.relay.enabled);
        assert_eq!(cfg.relay.allowed_hosts, vec![HostKind::Herdr, HostKind::Hc]);
        assert!(cfg.relay.require_host_signal);
        assert_eq!(cfg.relay.request_ttl_secs, 45);
        assert_eq!(cfg.relay.max_request_bytes, 65536);
        assert!(cfg.network.enabled);
        assert_eq!(cfg.network.listen, "127.0.0.1:0");
        assert_eq!(cfg.network.allowed_origins, vec!["http://localhost:3000"]);
        assert_eq!(cfg.network.max_body_bytes, 8192);

        // Non-loopback listen address rejected fail-closed.
        let bad_listen = r#"
[network]
enabled = true
listen = "0.0.0.0:8080"
"#;
        let err = parse_config_toml(bad_listen).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::InvalidValue);
        assert_eq!(err.issues[0].field.as_deref(), Some("network.listen"));

        // Non-loopback allowed_origin rejected fail-closed.
        let bad_origin = r#"
[network]
enabled = true
allowed_origins = ["https://evil.example"]
"#;
        let err = parse_config_toml(bad_origin).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::InvalidValue);
        assert_eq!(
            err.issues[0].field.as_deref(),
            Some("network.allowed_origins")
        );

        // Unknown relay host rejected.
        let bad_host = r#"
[relay]
enabled = true
allowed_hosts = ["ssh"]
"#;
        let err = parse_config_toml(bad_host).unwrap_err();
        assert_eq!(err.issues[0].kind, ConfigIssueKind::InvalidValue);
        assert_eq!(err.issues[0].field.as_deref(), Some("relay.allowed_hosts"));
    }
}
