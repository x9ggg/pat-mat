//! Deterministic CLI startup readiness, first-session initialization (Q14), hybrid non-intrusive
//! context injection, verified Codex update-dialog safe skip, and `agent_pane_busy` retry proofs
//! (Phase 2 Issue #24; spec §26–29).
//!
//! Pure domain logic: no filesystem, process, socket, database, or environment access.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{toml_contains_any_key, toml_key_path_has_any_segment};
use crate::doctor::{
    BaselineEvidence, compare_versions, lookup_tested_version_baseline, parse_version,
};
use crate::envelope::{
    MAX_BODY_BYTES, MAX_RENDERED_MESSAGE_BYTES, normalize_body, sanitize_single_line,
};
use crate::error::{ErrorCode, PatmatError};
use crate::identity::{
    is_kimi_truncated_process_title, is_shell_name, normalize_process_name, recognize_agent_name,
};
use crate::screen::{
    InputState, ScreenAssessment, ScreenPromptKind, assess_screen, strip_ansi_to_plain_lines,
};

/// Four-state startup identity & input-safety lifecycle (Issue #24 AC1 / Q14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupIdentityStage {
    /// Terminal/pane created with a clean pre-turn-1 terminal placeholder (e.g. `herdr` `codex`
    /// with valid `terminal_id` and `agent_session: null`), awaiting first-session initialization
    /// before ordinary `ask` can deliver.
    CreatedIdentityPending,
    /// Incarnation identity is verified, but the CLI is not yet input-safe (starting, working,
    /// running background native subagents/Swarm, blocked at a prompt, non-empty draft, or unknown
    /// input state / unconfirmed brief idle).
    IdentityVerifiedNotReady,
    /// Incarnation identity is verified AND the CLI is idle, unblocked, not running background
    /// work, input box is verified empty, and brief idle stability has been confirmed.
    IdentityVerifiedInputSafe,
    /// Incarnation identity could not be verified (malformed `agent_session`, missing incarnation
    /// without a valid pre-turn-1 placeholder, or uncorroborated process); fail closed.
    IdentityUnverifiable,
}

impl StartupIdentityStage {
    pub fn as_str(self) -> &'static str {
        match self {
            StartupIdentityStage::CreatedIdentityPending => "created_identity_pending",
            StartupIdentityStage::IdentityVerifiedNotReady => "identity_verified_not_ready",
            StartupIdentityStage::IdentityVerifiedInputSafe => "identity_verified_input_safe",
            StartupIdentityStage::IdentityUnverifiable => "identity_unverifiable",
        }
    }
}

/// Fine-grained readiness outcome for a spawned sub-agent (Issue #24 AC1 & AC3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupReadinessKind {
    Ready,
    IdentityPending,
    Blocked,
    Working,
    InputBusy,
    Unknown,
}

impl StartupReadinessKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StartupReadinessKind::Ready => "ready",
            StartupReadinessKind::IdentityPending => "identity_pending",
            StartupReadinessKind::Blocked => "blocked",
            StartupReadinessKind::Working => "working",
            StartupReadinessKind::InputBusy => "input_busy",
            StartupReadinessKind::Unknown => "unknown",
        }
    }
}

/// Strategy chosen by hybrid non-intrusive context injection (Issue #24 AC2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextInjectionStrategy {
    /// Appended cleanly via a CLI-native non-intrusive flag (`claude --append-system-prompt`,
    /// `codex -c developer_instructions=...`, `grok --rules`).
    NativeFlag,
    /// Safely degraded to the first-prompt envelope (`after_start_states` `first_prompt_prefix`)
    /// to preserve user instructions/config or because the CLI lacks a stable append flag.
    FirstPromptEnvelope,
    /// No context injection requested.
    None,
}

impl ContextInjectionStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            ContextInjectionStrategy::NativeFlag => "native_flag",
            ContextInjectionStrategy::FirstPromptEnvelope => "first_prompt_envelope",
            ContextInjectionStrategy::None => "none",
        }
    }
}

/// Persist-safe metadata describing how sub-agent context injection was applied (contains no
/// screen excerpts or raw user config contents).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextInjectionSummary {
    pub strategy: ContextInjectionStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
}

/// Concrete launch plan emitted by [`plan_context_injection`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextInjectionPlan {
    pub summary: ContextInjectionSummary,
    /// Native CLI arguments to append after preset/host/override args (empty when degraded).
    pub cli_args: Vec<String>,
    /// Context payload to attach via `first_prompt_prefix` when degraded to first-prompt envelope.
    pub first_prompt_context: Option<String>,
}

/// Read-only probe results about existing user CLI configuration (passed into pure core logic).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserInstructionProbe {
    /// Result of inspecting `~/.codex/config.toml` (when present):
    /// - `Some(false)`: file absent or confirmed not to define `developer_instructions`.
    /// - `Some(true)`: file defines `developer_instructions` (or `developer_instructions_file`).
    /// - `None`: file exists but could not be read or parsed reliably (fail closed -> degrade).
    pub codex_config_has_developer_instructions: Option<bool>,
}

impl UserInstructionProbe {
    /// Convenience constructor when no conflicting user config exists.
    pub const fn clean() -> Self {
        UserInstructionProbe {
            codex_config_has_developer_instructions: Some(false),
        }
    }
}

const CODEX_DEV_INSTR_KEYS: &[&str] = &["developer_instructions", "developer_instructions_file"];

/// Inspect raw `~/.codex/config.toml` text using the workspace strict TOML 1.0 parser to
/// determine whether the user already configures `developer_instructions` or
/// `developer_instructions_file` (top-level, in any profile, inline table, quoted dotted key, or
/// nested array table).
///
/// Returns:
/// - `Some(true)` when any `developer_instructions` / `developer_instructions_file` key is
///   present (must NOT overwrite with `-c developer_instructions=...`).
/// - `Some(false)` when parsed cleanly with no such key.
/// - `None` on malformed/unsupported syntax (fail closed -> degrade safely).
pub fn codex_config_defines_developer_instructions(raw_toml: &str) -> Option<bool> {
    toml_contains_any_key(raw_toml, CODEX_DEV_INSTR_KEYS)
}

/// Format a concise, deterministic, single-line sub-agent collaboration context string.
pub fn build_subagent_context_text(
    role: Option<&str>,
    parent_addr: &str,
) -> Result<String, PatmatError> {
    let clean_parent = sanitize_single_line(parent_addr)?;
    let parent_label = if clean_parent.is_empty() {
        "your parent agent".to_string()
    } else {
        clean_parent
    };
    let role_clause = match role.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let clean_role = sanitize_single_line(raw)?;
            if clean_role.is_empty() {
                String::new()
            } else {
                format!(" (role: {clean_role})")
            }
        }
        None => String::new(),
    };
    Ok(format!(
        "You are a pat&mat sub-agent{role_clause} spawned by {parent_label}. \
Follow tasks delivered via [pat&mat ask <id>] from your parent and send your final response using `patmat reply <id>` (or the patmat reply tool). \
Do not spawn further pat&mat sub-agents or contact other peers directly."
    ))
}

/// Format a string as a TOML basic string literal (`"..."`) for `codex -c developer_instructions=...`.
fn format_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Choose hybrid non-intrusive context injection for a spawned sub-agent (Issue #24 AC2):
/// - `claude` -> `--append-system-prompt <context>` (degrades if `--system-prompt*` or
///   `--append-system-prompt*` is already supplied)
/// - `codex` -> `-c developer_instructions="<context>"` (degrades if `developer_instructions*`
///   or `--profile`/`-p` is supplied in args, or user `~/.codex/config.toml` defines
///   `developer_instructions` or cannot be verified)
/// - `grok` -> `--rules <context>` (degrades if `--rules*` is already supplied)
/// - all other CLIs -> degrades cleanly to `first_prompt_envelope`.
pub fn plan_context_injection(
    canonical_kind: &str,
    launch_args: &[String],
    probe: UserInstructionProbe,
    context_text: &str,
) -> ContextInjectionPlan {
    let trimmed = context_text.trim();
    if trimmed.is_empty() {
        return ContextInjectionPlan {
            summary: ContextInjectionSummary {
                strategy: ContextInjectionStrategy::None,
                flag: None,
                degraded_reason: None,
            },
            cli_args: Vec::new(),
            first_prompt_context: None,
        };
    }

    let degrade = |reason: &str| ContextInjectionPlan {
        summary: ContextInjectionSummary {
            strategy: ContextInjectionStrategy::FirstPromptEnvelope,
            flag: None,
            degraded_reason: Some(reason.to_string()),
        },
        cli_args: Vec::new(),
        first_prompt_context: Some(trimmed.to_string()),
    };

    match canonical_kind {
        "claude" => {
            if has_claude_system_prompt_flag(launch_args) {
                return degrade("existing_system_prompt_flag");
            }
            ContextInjectionPlan {
                summary: ContextInjectionSummary {
                    strategy: ContextInjectionStrategy::NativeFlag,
                    flag: Some("--append-system-prompt".to_string()),
                    degraded_reason: None,
                },
                cli_args: vec!["--append-system-prompt".to_string(), trimmed.to_string()],
                first_prompt_context: None,
            }
        }
        "codex" => {
            if has_codex_developer_instructions_arg(launch_args) {
                return degrade("existing_developer_instructions_arg");
            }
            if has_codex_profile_arg(launch_args) {
                return degrade("codex_profile_may_define_developer_instructions");
            }
            match probe.codex_config_has_developer_instructions {
                Some(false) => {}
                Some(true) => return degrade("existing_user_codex_developer_instructions"),
                None => return degrade("unverified_user_codex_config"),
            }
            let kv = format!(
                "developer_instructions={}",
                format_toml_basic_string(trimmed)
            );
            ContextInjectionPlan {
                summary: ContextInjectionSummary {
                    strategy: ContextInjectionStrategy::NativeFlag,
                    flag: Some("-c developer_instructions=...".to_string()),
                    degraded_reason: None,
                },
                cli_args: vec!["-c".to_string(), kv],
                first_prompt_context: None,
            }
        }
        "grok" => {
            if has_grok_rules_flag(launch_args) {
                return degrade("existing_rules_flag");
            }
            ContextInjectionPlan {
                summary: ContextInjectionSummary {
                    strategy: ContextInjectionStrategy::NativeFlag,
                    flag: Some("--rules".to_string()),
                    degraded_reason: None,
                },
                cli_args: vec!["--rules".to_string(), trimmed.to_string()],
                first_prompt_context: None,
            }
        }
        _ => degrade("no_stable_native_flag"),
    }
}

fn has_claude_system_prompt_flag(args: &[String]) -> bool {
    args.iter().any(|a| {
        let lower = a.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "--system-prompt"
                | "--system-prompt-file"
                | "--append-system-prompt"
                | "--append-system-prompt-file"
        ) || lower.starts_with("--system-prompt=")
            || lower.starts_with("--system-prompt-file=")
            || lower.starts_with("--append-system-prompt=")
            || lower.starts_with("--append-system-prompt-file=")
    })
}

fn has_codex_developer_instructions_arg(args: &[String]) -> bool {
    let is_dev_instr = |val: &str| {
        let Some((lhs, _rhs)) = val.split_once('=') else {
            return false;
        };
        toml_key_path_has_any_segment(lhs, CODEX_DEV_INSTR_KEYS)
            .unwrap_or_else(|| lhs.to_ascii_lowercase().contains("developer_instructions"))
    };
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        let lower = a.to_ascii_lowercase();
        if a == "-c" || lower == "--config" {
            if args.get(i + 1).is_some_and(|v| is_dev_instr(v)) {
                return true;
            }
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("-c=").or_else(|| {
            if lower.starts_with("--config=") {
                Some(&a["--config=".len()..])
            } else {
                None
            }
        }) {
            if is_dev_instr(v) {
                return true;
            }
        } else if a.starts_with("-c") && !a.starts_with("--") && a.len() > 2 {
            // Clap natively accepts attached short-flag form `-c<key=value>` (exact lowercase `-c`;
            // uppercase `-C` is `--cd` and MUST NOT be matched).
            if is_dev_instr(&a[2..]) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_codex_profile_arg(args: &[String]) -> bool {
    for a in args {
        if a == "--" {
            break;
        }
        let lower = a.to_ascii_lowercase();
        if a == "-p"
            || (a.starts_with("-p") && !a.starts_with("--"))
            || lower == "--profile"
            || lower.starts_with("--profile=")
        {
            return true;
        }
    }
    false
}

fn has_grok_rules_flag(args: &[String]) -> bool {
    args.iter().any(|a| {
        let lower = a.to_ascii_lowercase();
        lower == "--rules" || lower.starts_with("--rules=")
    })
}

/// Validate and normalize an `after_start` payload (`post_start_once` or `first_prompt_prefix`),
/// enforcing non-emptiness, NUL/ANSI stripping, and the shared message byte budget.
pub fn validate_after_start_payload(raw: &str) -> Result<String, PatmatError> {
    let clean = normalize_body(raw)?;
    if clean.len() > MAX_BODY_BYTES || clean.len() > MAX_RENDERED_MESSAGE_BYTES {
        return Err(PatmatError::new(
            ErrorCode::MessageTooLarge,
            format!("after_start payload exceeds {MAX_BODY_BYTES} bytes"),
        )
        .with_stage("validation"));
    }
    Ok(clean)
}

/// Combine optional degraded context injection text and an optional preset `first_prompt_prefix`
/// into one validated `first_prompt_prefix` payload (checked against `MAX_BODY_BYTES`).
pub fn combine_first_prompt_prefixes(
    degraded_context: Option<&str>,
    preset_prefix: Option<&str>,
) -> Result<Option<String>, PatmatError> {
    let ctx = match degraded_context.map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => Some(validate_after_start_payload(c)?),
        None => None,
    };
    let pref = match preset_prefix.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => Some(validate_after_start_payload(p)?),
        None => None,
    };
    let combined = match (ctx, pref) {
        (Some(c), Some(p)) => format!("{c}\n\n{p}"),
        (Some(c), None) => c,
        (None, Some(p)) => p,
        (None, None) => return Ok(None),
    };
    if combined.len() > MAX_BODY_BYTES {
        return Err(PatmatError::new(
            ErrorCode::MessageTooLarge,
            format!("combined first_prompt_prefix exceeds {MAX_BODY_BYTES} bytes"),
        )
        .with_stage("validation"));
    }
    Ok(Some(combined))
}

/// Prepend a persisted `first_prompt_prefix` to a normalized user message body before envelope
/// rendering and final rendered-byte-limit verification.
pub fn compose_first_prompt_body(prefix: &str, normalized_body: &str) -> String {
    let p = prefix.trim();
    if p.is_empty() {
        return normalized_body.to_string();
    }
    format!("{p}\n\n{normalized_body}")
}

/// Returns true ONLY when `raw_version` parses cleanly and matches a recorded verified Codex
/// baseline in [`crate::doctor::TESTED_VERSION_BASELINES`].
pub fn is_verified_codex_version(raw_version: Option<&str>) -> bool {
    let Some(raw) = raw_version else {
        return false;
    };
    let Some(entry) = lookup_tested_version_baseline("codex") else {
        return false;
    };
    if entry.evidence != BaselineEvidence::HistoricalLivePass {
        return false;
    }
    let Some(tested_str) = entry.tested_version else {
        return false;
    };
    let (Some(current), Some(tested)) = (parse_version(raw), parse_version(tested_str)) else {
        return false;
    };
    compare_versions(&current, &tested).is_none()
}

/// Decision for handling a startup version-update dialog on screen (Issue #24 AC3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodexUpdateSkipPlan {
    /// Screen does not show an update dialog.
    NotUpdateDialog,
    /// Verified Codex version AND unambiguous update-menu layout with located cursor & Skip option.
    SkipWithKeys {
        keys: Vec<&'static str>,
        cursor_option: usize,
        skip_option: usize,
    },
    /// Keep the dialog blocked for the user (non-Codex CLI, unverified version, safety keywords,
    /// or unrecognized/ambiguous menu layout). NEVER send blind Enter!
    KeepBlocked { reason: &'static str },
}

/// Strictly gate automatic Skip of a startup version-update dialog (Issue #24 AC3):
/// - ONLY when `kind == "codex"`
/// - ONLY when `installed_version` matches a verified Codex baseline (`0.177.3`)
/// - ONLY when screen positively classifies as `ScreenPromptKind::Update` with ZERO safety/trust/
///   login/hook/approval keywords
/// - ONLY when BOTH the active menu cursor (`›`/`❯`/`>`) AND an unambiguous `Skip` option are
///   positively located so exact navigation keys (`down`/`up` + `enter`) are computed without ever
///   sending blind Enter.
pub fn plan_codex_update_skip(
    kind: &str,
    installed_version: Option<&str>,
    raw_ansi: &str,
) -> CodexUpdateSkipPlan {
    let assessment = assess_screen(raw_ansi);
    if assessment.prompt_kind != ScreenPromptKind::Update {
        return CodexUpdateSkipPlan::NotUpdateDialog;
    }
    if kind != "codex" {
        return CodexUpdateSkipPlan::KeepBlocked {
            reason: "non_codex_cli",
        };
    }
    if !is_verified_codex_version(installed_version) {
        return CodexUpdateSkipPlan::KeepBlocked {
            reason: "unverified_codex_version",
        };
    }

    let plain_lines = strip_ansi_to_plain_lines(raw_ansi);
    let relevant: Vec<String> = plain_lines
        .into_iter()
        .rev()
        .filter(|l| !l.is_empty())
        .take(20)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let combined_lower = relevant.join("\n").to_ascii_lowercase();

    // Defense in depth: refuse if ANY login / trust / hook / approval phrase co-occurs.
    for forbidden in [
        "sign in",
        "log in",
        "login",
        "api key",
        "请登录",
        "授权登录",
        "trust",
        "folder",
        "信任此目录",
        "信任该目录",
        "信任此文件夹",
        "hook",
        "allow once",
        "allow for this session",
        "allow always",
        "yes, allow",
        "do you want to run",
        "do you want to proceed",
        "would you like to run",
        "would you like to make the following edits",
        "approve",
        "awaiting approval",
        "requesting approval",
        "permission",
        "[y/n]",
        "(y/n)",
        "[y/n/a]",
        "允许本次",
        "允许此会话",
        "确认执行",
    ] {
        if combined_lower.contains(forbidden) {
            return CodexUpdateSkipPlan::KeepBlocked {
                reason: "safety_keyword_present",
            };
        }
    }

    // Parse numbered options (`[›|❯|>] N. <label>`).
    struct MenuOption {
        number: usize,
        has_cursor: bool,
        label_lower: String,
    }
    let mut options: Vec<MenuOption> = Vec::new();
    for line in &relevant {
        let (has_cursor, rest) = if let Some(r) = line
            .strip_prefix('›')
            .or_else(|| line.strip_prefix('❯'))
            .or_else(|| line.strip_prefix('>'))
        {
            (true, r.trim_start())
        } else {
            (false, line.as_str())
        };
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_digit()
            && (bytes[1] == b'.' || bytes[1] == b')')
            && bytes[2] == b' '
        {
            let number = (bytes[0] - b'0') as usize;
            let label_lower = rest[3..].trim().to_ascii_lowercase();
            options.push(MenuOption {
                number,
                has_cursor,
                label_lower,
            });
        }
    }

    if options.len() < 2 {
        return CodexUpdateSkipPlan::KeepBlocked {
            reason: "unrecognized_update_menu_layout",
        };
    }

    let cursor_positions: Vec<usize> = options
        .iter()
        .enumerate()
        .filter(|(_, o)| o.has_cursor)
        .map(|(i, _)| i)
        .collect();
    if cursor_positions.len() != 1 {
        return CodexUpdateSkipPlan::KeepBlocked {
            reason: "missing_or_ambiguous_cursor",
        };
    }
    let cursor_idx = cursor_positions[0];

    // Prefer exact `"skip"` (e.g. `2. Skip`), else an unambiguous single option starting with `"skip"`.
    let exact_skips: Vec<usize> = options
        .iter()
        .enumerate()
        .filter(|(_, o)| o.label_lower == "skip" || o.label_lower == "skip for now")
        .map(|(i, _)| i)
        .collect();
    let skip_idx = if exact_skips.len() == 1 {
        exact_skips[0]
    } else {
        let prefix_skips: Vec<usize> = options
            .iter()
            .enumerate()
            .filter(|(_, o)| o.label_lower.starts_with("skip") && !o.label_lower.contains("update"))
            .map(|(i, _)| i)
            .collect();
        if prefix_skips.len() == 1 {
            prefix_skips[0]
        } else {
            return CodexUpdateSkipPlan::KeepBlocked {
                reason: "missing_or_ambiguous_skip_option",
            };
        }
    };

    let mut keys: Vec<&'static str> = match skip_idx.cmp(&cursor_idx) {
        std::cmp::Ordering::Greater => vec!["down"; skip_idx - cursor_idx],
        std::cmp::Ordering::Less => vec!["up"; cursor_idx - skip_idx],
        std::cmp::Ordering::Equal => Vec::new(),
    };
    keys.push("enter");

    CodexUpdateSkipPlan::SkipWithKeys {
        keys,
        cursor_option: options[cursor_idx].number,
        skip_option: options[skip_idx].number,
    }
}

/// Complete observed signals fed into [`evaluate_startup_readiness`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupObservation {
    /// Whether the host reported the agent as verified (`Some(true)`), clean pre-turn-1 pending
    /// (`CreatedIdentityPending`), or unverifiable (`IdentityUnverifiable`).
    pub identity_verified: bool,
    /// True ONLY for clean pre-turn-1 `herdr` `codex` with valid `terminal_id` and `agent_session: null`.
    pub clean_pre_turn1_pending: bool,
    /// Whether the host reports live status for this CLI (`herdr` = true; `hc` = `reported`).
    pub host_reported: bool,
    /// Normalized host status (`"idle"`, `"working"`, `"blocked"`, `"done"`, `"unknown"`).
    pub host_status: String,
    /// Whether the host launch call itself reported a blocked/not-ready condition (e.g. `herdr` `agent_not_ready`).
    pub host_launch_blocked: bool,
    /// In-memory zero-text screen assessment (computed with `assess_screen_for_host`), if screen was read.
    pub screen: Option<ScreenAssessment>,
    /// Whether two consecutive observations separated by the brief idle window agreed that the
    /// agent is stably idle with an empty input box (`InputState::Empty`) and unchanged
    /// state_change_seq/turn.
    pub brief_idle_confirmed: bool,
    /// Whether a verified Codex update dialog was safely skipped during startup.
    pub update_dialog_skipped: bool,
    /// Reserved legacy flag (disabled under frozen SPEC:76). Automatic submission strictly
    /// requires `InputState::Empty`; `InputState::Unknown` (including plain-text `hc` placeholders
    /// without ANSI dim proof) ALWAYS fails closed even if this flag is set to `true`.
    pub fresh_hc_placeholder_allowed: bool,
}

/// Deterministic decision produced by [`evaluate_startup_readiness`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartupReadinessDecision {
    pub identity_stage: StartupIdentityStage,
    pub readiness: StartupReadinessKind,
    pub input_state: InputState,
    pub blocking_prompt: Option<ScreenPromptKind>,
    pub background_working: bool,
    pub brief_idle_confirmed: bool,
    pub update_dialog_skipped: bool,
    /// True ONLY when safe to dispatch an automatic `post_start_once` action without risking
    /// overwriting a user draft, colliding with background work, or answering a user prompt.
    pub safe_for_post_start_once: bool,
}

/// Combine host status, incarnation verification, host-aware screen assessment, and brief-idle
/// confirmation into a single fail-closed startup readiness decision (Issue #24 AC1 & AC3).
pub fn evaluate_startup_readiness(obs: &StartupObservation) -> StartupReadinessDecision {
    let screen = obs.screen;
    let prompt_kind = screen
        .map(|s| s.prompt_kind)
        .filter(|&k| k != ScreenPromptKind::None);
    let input_state = screen.map(|s| s.input_state).unwrap_or(InputState::Unknown);
    let screen_active_work = screen.is_some_and(|s| s.active_work);
    let host_working = obs.host_status == "working";
    let background_working = host_working || screen_active_work;
    let host_blocked = obs.host_launch_blocked || obs.host_status == "blocked";

    // 1. Unverifiable identity always fails closed.
    if !obs.identity_verified && !obs.clean_pre_turn1_pending {
        return StartupReadinessDecision {
            identity_stage: StartupIdentityStage::IdentityUnverifiable,
            readiness: if host_blocked || prompt_kind.is_some() {
                StartupReadinessKind::Blocked
            } else {
                StartupReadinessKind::Unknown
            },
            input_state,
            blocking_prompt: prompt_kind,
            background_working,
            brief_idle_confirmed: false,
            update_dialog_skipped: obs.update_dialog_skipped,
            safe_for_post_start_once: false,
        };
    }

    // 2. Blocking dialogs (login, directory trust, hook, approval, choice, unskipped update) or
    //    host-reported blocked ALWAYS win and forbid automatic submission!
    if host_blocked || prompt_kind.is_some() {
        return StartupReadinessDecision {
            identity_stage: if obs.identity_verified {
                StartupIdentityStage::IdentityVerifiedNotReady
            } else {
                StartupIdentityStage::CreatedIdentityPending
            },
            readiness: StartupReadinessKind::Blocked,
            input_state: InputState::Unknown,
            blocking_prompt: prompt_kind,
            background_working: false,
            brief_idle_confirmed: false,
            update_dialog_skipped: obs.update_dialog_skipped,
            safe_for_post_start_once: false,
        };
    }

    // 3. Active turn or background native subagent/Swarm work -> Working (not ready).
    if background_working {
        return StartupReadinessDecision {
            identity_stage: if obs.identity_verified {
                StartupIdentityStage::IdentityVerifiedNotReady
            } else {
                StartupIdentityStage::CreatedIdentityPending
            },
            readiness: StartupReadinessKind::Working,
            input_state,
            blocking_prompt: None,
            background_working: true,
            brief_idle_confirmed: false,
            update_dialog_skipped: obs.update_dialog_skipped,
            safe_for_post_start_once: false,
        };
    }

    // 4. Non-empty user draft in input box -> InputBusy (NEVER submit!).
    if input_state == InputState::NonEmpty {
        return StartupReadinessDecision {
            identity_stage: if obs.identity_verified {
                StartupIdentityStage::IdentityVerifiedNotReady
            } else {
                StartupIdentityStage::CreatedIdentityPending
            },
            readiness: StartupReadinessKind::InputBusy,
            input_state: InputState::NonEmpty,
            blocking_prompt: None,
            background_working: false,
            brief_idle_confirmed: false,
            update_dialog_skipped: obs.update_dialog_skipped,
            safe_for_post_start_once: false,
        };
    }

    // 5. Clean pre-turn-1 `herdr` `codex` awaiting first-session initialization (Q14).
    //    Ordinary `ask` remains blocked (`identity_unverified`), while controlled `post_start_once`
    //    is allowed ONLY when host is idle, input box is verified empty, and brief idle is confirmed.
    if !obs.identity_verified && obs.clean_pre_turn1_pending {
        let safe_post = obs.host_reported
            && (obs.host_status == "idle" || obs.host_status == "done")
            && input_state == InputState::Empty
            && obs.brief_idle_confirmed;
        return StartupReadinessDecision {
            identity_stage: StartupIdentityStage::CreatedIdentityPending,
            readiness: StartupReadinessKind::IdentityPending,
            input_state,
            blocking_prompt: None,
            background_working: false,
            brief_idle_confirmed: obs.brief_idle_confirmed && input_state == InputState::Empty,
            update_dialog_skipped: obs.update_dialog_skipped,
            safe_for_post_start_once: safe_post,
        };
    }

    // 6. Unreported `hc` CLI -> cannot confirm readiness.
    if !obs.host_reported {
        return StartupReadinessDecision {
            identity_stage: StartupIdentityStage::IdentityVerifiedNotReady,
            readiness: StartupReadinessKind::Unknown,
            input_state,
            blocking_prompt: None,
            background_working: false,
            brief_idle_confirmed: false,
            update_dialog_skipped: obs.update_dialog_skipped,
            safe_for_post_start_once: false,
        };
    }

    // 7. Identity verified + host idle/done + input box STRICTLY verified Empty + brief idle
    //    confirmed -> Ready! Frozen SPEC:76 forbids automatic submission on `InputState::Unknown`
    //    (including plain-text `hc` placeholders without ANSI dim proof).
    let host_idle = obs.host_status == "idle" || obs.host_status == "done";
    if host_idle && input_state == InputState::Empty && obs.brief_idle_confirmed {
        return StartupReadinessDecision {
            identity_stage: StartupIdentityStage::IdentityVerifiedInputSafe,
            readiness: StartupReadinessKind::Ready,
            input_state,
            blocking_prompt: None,
            background_working: false,
            brief_idle_confirmed: true,
            update_dialog_skipped: obs.update_dialog_skipped,
            safe_for_post_start_once: true,
        };
    }

    // 8. Fail closed: input box `unknown` or brief idle not confirmed -> IdentityVerifiedNotReady.
    StartupReadinessDecision {
        identity_stage: StartupIdentityStage::IdentityVerifiedNotReady,
        readiness: StartupReadinessKind::Unknown,
        input_state,
        blocking_prompt: None,
        background_working: false,
        brief_idle_confirmed: false,
        update_dialog_skipped: obs.update_dialog_skipped,
        safe_for_post_start_once: false,
    }
}

/// Decision for whether `herdr agent start` hitting `agent_pane_busy` on a freshly created pane
/// may perform a bounded retry (Issue #24 AC3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaneBusyDecision {
    /// Provably no agent has started on the new pane yet; bounded retry is safe.
    RetryAllowed,
    /// An agent is already registered or running in the pane; MUST NOT retry `agent start`.
    AgentAlreadyPresent,
    /// Could not prove the pane is unstarted (e.g. host error or non-shell process); fail closed.
    CannotVerify,
}

fn token_matches_agent(raw: &str, target_kind: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let target_norm = target_kind.to_ascii_lowercase();
    let target_is_kimi =
        target_norm == "kimi" || recognize_agent_name(&target_norm) == Some("kimi");
    if recognize_agent_name(trimmed).is_some()
        || normalize_process_name(trimmed) == target_norm
        || (target_is_kimi && is_kimi_truncated_process_title(trimmed))
    {
        return true;
    }
    for tok in trimmed.split_whitespace() {
        if recognize_agent_name(tok).is_some()
            || normalize_process_name(tok) == target_norm
            || (target_is_kimi && is_kimi_truncated_process_title(tok))
        {
            return true;
        }
    }
    false
}

fn inspect_foreground_process_entry(entry: &Value, target_kind: &str) -> PaneBusyDecision {
    let Some(obj) = entry.as_object() else {
        return PaneBusyDecision::CannotVerify;
    };
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let argv0 = obj
        .get("argv0")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cmdline = obj
        .get("cmdline")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let argv_strs: Vec<&str> = obj
        .get("argv")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    for candidate in name
        .into_iter()
        .chain(argv0)
        .chain(cmdline)
        .chain(argv_strs.iter().copied())
    {
        if token_matches_agent(candidate, target_kind) {
            return PaneBusyDecision::AgentAlreadyPresent;
        }
    }

    // If a shell is executing `-c <cmd>`, it is not positively sitting idle at an interactive shell.
    if argv_strs.contains(&"-c") || cmdline.is_some_and(|c| c.split_whitespace().any(|t| t == "-c"))
    {
        return PaneBusyDecision::CannotVerify;
    }

    let primary = name
        .or(argv0)
        .or_else(|| argv_strs.first().copied())
        .or_else(|| cmdline.and_then(|c| c.split_whitespace().next()));
    let Some(primary_name) = primary else {
        return PaneBusyDecision::CannotVerify;
    };
    if !is_shell_name(primary_name) {
        return PaneBusyDecision::CannotVerify;
    }
    if let Some(a0) = argv0 {
        if !is_shell_name(a0) {
            return PaneBusyDecision::CannotVerify;
        }
    }
    if let Some(first_arg) = argv_strs.first() {
        if !is_shell_name(first_arg) {
            return PaneBusyDecision::CannotVerify;
        }
    }
    PaneBusyDecision::RetryAllowed
}

/// Prove whether a newly created `herdr` pane that returned `agent_pane_busy` has NOT yet started
/// an agent (Issue #24 AC3: retry ONLY when provably not started!).
///
/// Requires ALL of:
/// 1. `herdr agent get` confirmed `target_not_found` (never succeeded and never transport-failed).
/// 2. `herdr pane get` confirms valid `pane_id` with NO `agent`, NO `display_agent`, NO
///    `agent_session`, and `agent_status` absent/null or `"unknown"`.
/// 3. Positive foreground shell evidence from `herdr pane process-info --pane <pane>`
///    (`result.process_info.foreground_processes`, non-empty, every entry a clean shell with zero
///    agent tokens) — or legacy/test `pane.foreground_process`/`process_name`/`foreground_command`.
///    Missing foreground process evidence ALWAYS fails closed (`CannotVerify`).
pub fn verify_herdr_pane_busy_can_retry(
    agent_get_not_found: bool,
    agent_get_succeeded: bool,
    pane_json: Option<&Value>,
    process_info_json: Option<&Value>,
    target_kind: &str,
) -> PaneBusyDecision {
    if agent_get_succeeded {
        return PaneBusyDecision::AgentAlreadyPresent;
    }
    if !agent_get_not_found {
        return PaneBusyDecision::CannotVerify;
    }
    let Some(val) = pane_json else {
        return PaneBusyDecision::CannotVerify;
    };
    let pane = val.get("result").and_then(|r| r.get("pane")).unwrap_or(val);
    let Some(pane_id) = pane
        .get("pane_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return PaneBusyDecision::CannotVerify;
    };

    // Real `herdr 0.9.5` `PaneInfo` signals: any populated `agent`, `display_agent`,
    // `agent_session`, or active `agent_status` (anything other than absent/null/`"unknown"`)
    // proves an agent is already tracked on the pane!
    if pane
        .get("agent")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return PaneBusyDecision::AgentAlreadyPresent;
    }
    if pane
        .get("display_agent")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return PaneBusyDecision::AgentAlreadyPresent;
    }
    if pane.get("agent_session").is_some_and(|v| !v.is_null()) {
        return PaneBusyDecision::AgentAlreadyPresent;
    }
    if let Some(status) = pane
        .get("agent_status")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !status.eq_ignore_ascii_case("unknown") {
            return PaneBusyDecision::AgentAlreadyPresent;
        }
    }

    // Prefer real `herdr pane process-info --pane <pane>` foreground process evidence.
    if let Some(pinfo_val) = process_info_json {
        let pinfo = pinfo_val
            .get("result")
            .and_then(|r| r.get("process_info"))
            .unwrap_or(pinfo_val);
        if let Some(info_pane_id) = pinfo
            .get("pane_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if info_pane_id != pane_id {
                return PaneBusyDecision::CannotVerify;
            }
        }
        if let Some(fg_list) = pinfo.get("foreground_processes").and_then(Value::as_array) {
            if fg_list.is_empty() {
                return PaneBusyDecision::CannotVerify;
            }
            let mut saw_unverified = false;
            for entry in fg_list {
                match inspect_foreground_process_entry(entry, target_kind) {
                    PaneBusyDecision::AgentAlreadyPresent => {
                        return PaneBusyDecision::AgentAlreadyPresent;
                    }
                    PaneBusyDecision::CannotVerify => {
                        saw_unverified = true;
                    }
                    PaneBusyDecision::RetryAllowed => {}
                }
            }
            return if saw_unverified {
                PaneBusyDecision::CannotVerify
            } else {
                PaneBusyDecision::RetryAllowed
            };
        }
    }

    // Backward-compatible fallback for older/mock `pane get` responses that embed a foreground
    // process string directly.
    let fg_proc = pane
        .get("foreground_process")
        .or_else(|| pane.get("process_name"))
        .or_else(|| pane.get("foreground_command"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(proc_name) = fg_proc {
        if token_matches_agent(proc_name, target_kind) {
            return PaneBusyDecision::AgentAlreadyPresent;
        }
        if proc_name.split_whitespace().any(|t| t == "-c") {
            return PaneBusyDecision::CannotVerify;
        }
        let first_tok = proc_name.split_whitespace().next().unwrap_or(proc_name);
        if is_shell_name(proc_name) || is_shell_name(first_tok) {
            return PaneBusyDecision::RetryAllowed;
        }
        return PaneBusyDecision::CannotVerify;
    }

    // Fail closed: without positive foreground shell evidence, NEVER allow retry!
    PaneBusyDecision::CannotVerify
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::assess_screen_for_host;
    use serde_json::json;

    #[test]
    fn hybrid_context_injection_selects_native_flags_and_degrades_safely() {
        let ctx = build_subagent_context_text(Some("code review"), "alice").unwrap();
        assert!(ctx.contains("role: code review"));
        assert!(ctx.contains("spawned by alice"));

        // 1. claude -> --append-system-prompt; degrades if --system-prompt or --append-system-prompt already present.
        let claude_ok = plan_context_injection(
            "claude",
            &["--model".into(), "sonnet".into()],
            UserInstructionProbe::clean(),
            &ctx,
        );
        assert_eq!(
            claude_ok.summary.strategy,
            ContextInjectionStrategy::NativeFlag
        );
        assert_eq!(claude_ok.cli_args, vec!["--append-system-prompt", &ctx]);
        assert!(claude_ok.first_prompt_context.is_none());

        for conflict in [
            vec!["--system-prompt".into(), "custom".into()],
            vec!["--append-system-prompt=user-extra".into()],
            vec!["--append-system-prompt-file".into(), "/tmp/p.md".into()],
        ] {
            let deg =
                plan_context_injection("claude", &conflict, UserInstructionProbe::clean(), &ctx);
            assert_eq!(
                deg.summary.strategy,
                ContextInjectionStrategy::FirstPromptEnvelope
            );
            assert!(deg.cli_args.is_empty());
            assert_eq!(deg.first_prompt_context.as_deref(), Some(ctx.as_str()));
        }

        // 2. codex -> -c developer_instructions="..."; degrades on arg conflict, --profile, or ~/.codex/config.toml conflict!
        let codex_ok = plan_context_injection(
            "codex",
            &["-s".into(), "read-only".into()],
            UserInstructionProbe::clean(),
            &ctx,
        );
        assert_eq!(
            codex_ok.summary.strategy,
            ContextInjectionStrategy::NativeFlag
        );
        assert_eq!(codex_ok.cli_args[0], "-c");
        assert!(codex_ok.cli_args[1].starts_with("developer_instructions=\""));
        assert!(codex_ok.first_prompt_context.is_none());

        let codex_arg_conflict = plan_context_injection(
            "codex",
            &["-c".into(), "developer_instructions=\"keep me\"".into()],
            UserInstructionProbe::clean(),
            &ctx,
        );
        assert_eq!(
            codex_arg_conflict.summary.strategy,
            ContextInjectionStrategy::FirstPromptEnvelope
        );
        assert_eq!(
            codex_arg_conflict.summary.degraded_reason.as_deref(),
            Some("existing_developer_instructions_arg")
        );

        // Attached clap short-flag forms (`-c<k=v>`, `-p<profile>`), arbitrary whitespace around
        // `=`, and quoted dotted keys MUST also degrade cleanly (#24 MUST-FIX #2).
        for attached_or_quoted in [
            vec!["-cdeveloper_instructions=\"USER_KEEP\"".into()],
            vec![
                "-c".into(),
                "profiles.work.\"developer_instructions\" \t = \"USER_KEEP\"".into(),
            ],
            vec!["--config=developer_instructions_file\t=/tmp/user.md".into()],
        ] {
            let deg = plan_context_injection(
                "codex",
                &attached_or_quoted,
                UserInstructionProbe::clean(),
                &ctx,
            );
            assert_eq!(
                deg.summary.strategy,
                ContextInjectionStrategy::FirstPromptEnvelope,
                "args={attached_or_quoted:?}"
            );
            assert_eq!(
                deg.summary.degraded_reason.as_deref(),
                Some("existing_developer_instructions_arg"),
                "args={attached_or_quoted:?}"
            );
        }

        // Uppercase `-C` (`--cd`) MUST NOT be confused with lowercase `-c` (`--config`).
        let codex_cd_ok = plan_context_injection(
            "codex",
            &["-C".into(), "/tmp/developer_instructions=foo".into()],
            UserInstructionProbe::clean(),
            &ctx,
        );
        assert_eq!(
            codex_cd_ok.summary.strategy,
            ContextInjectionStrategy::NativeFlag
        );

        for prof_args in [
            vec!["--profile".into(), "work".into()],
            vec!["-p".into(), "work".into()],
            vec!["-pwork".into()],
            vec!["-p=work".into()],
        ] {
            let codex_profile =
                plan_context_injection("codex", &prof_args, UserInstructionProbe::clean(), &ctx);
            assert_eq!(
                codex_profile.summary.strategy,
                ContextInjectionStrategy::FirstPromptEnvelope,
                "prof_args={prof_args:?}"
            );
            assert_eq!(
                codex_profile.summary.degraded_reason.as_deref(),
                Some("codex_profile_may_define_developer_instructions"),
                "prof_args={prof_args:?}"
            );
        }

        let codex_user_cfg = plan_context_injection(
            "codex",
            &[],
            UserInstructionProbe {
                codex_config_has_developer_instructions: Some(true),
            },
            &ctx,
        );
        assert_eq!(
            codex_user_cfg.summary.strategy,
            ContextInjectionStrategy::FirstPromptEnvelope
        );
        assert_eq!(
            codex_user_cfg.summary.degraded_reason.as_deref(),
            Some("existing_user_codex_developer_instructions")
        );

        let codex_unverified_cfg = plan_context_injection(
            "codex",
            &[],
            UserInstructionProbe {
                codex_config_has_developer_instructions: None,
            },
            &ctx,
        );
        assert_eq!(
            codex_unverified_cfg.summary.strategy,
            ContextInjectionStrategy::FirstPromptEnvelope
        );

        // 3. grok -> --rules; degrades if --rules already passed.
        let grok_ok = plan_context_injection("grok", &[], UserInstructionProbe::clean(), &ctx);
        assert_eq!(
            grok_ok.summary.strategy,
            ContextInjectionStrategy::NativeFlag
        );
        assert_eq!(grok_ok.cli_args, vec!["--rules", &ctx]);

        let grok_conflict = plan_context_injection(
            "grok",
            &["--rules".into(), "my rules".into()],
            UserInstructionProbe::clean(),
            &ctx,
        );
        assert_eq!(
            grok_conflict.summary.strategy,
            ContextInjectionStrategy::FirstPromptEnvelope
        );

        // 4. CLIs without stable append flag (`gemini`, `agy`, `kimi`) degrade cleanly.
        for other in ["gemini", "agy", "kimi"] {
            let deg = plan_context_injection(other, &[], UserInstructionProbe::clean(), &ctx);
            assert_eq!(
                deg.summary.strategy,
                ContextInjectionStrategy::FirstPromptEnvelope
            );
            assert_eq!(
                deg.summary.degraded_reason.as_deref(),
                Some("no_stable_native_flag")
            );
            assert_eq!(deg.first_prompt_context.as_deref(), Some(ctx.as_str()));
        }
    }

    #[test]
    fn codex_config_probe_detects_developer_instructions_and_ignores_comments() {
        assert_eq!(
            codex_config_defines_developer_instructions(
                "# developer_instructions = \"commented\"\nmodel = \"o3\"\n"
            ),
            Some(false)
        );
        assert_eq!(
            codex_config_defines_developer_instructions(
                "model = \"o3\"\ndeveloper_instructions = \"always run tests\"\n"
            ),
            Some(true)
        );
        assert_eq!(
            codex_config_defines_developer_instructions(
                "[profiles.work]\ndeveloper_instructions_file = \"/tmp/inst.md\"\n"
            ),
            Some(true)
        );
        assert_eq!(
            codex_config_defines_developer_instructions(
                "[profiles]\nwork = { model = \"o3\", developer_instructions = \"KEEP_INLINE\" }\n"
            ),
            Some(true)
        );
        assert_eq!(
            codex_config_defines_developer_instructions(
                "profiles.work.\"developer_instructions\" = \"KEEP_QUOTED\"\n"
            ),
            Some(true)
        );
        assert_eq!(
            codex_config_defines_developer_instructions(
                "profiles.work.'developer_instructions_file' = '/tmp/rules.md'\n"
            ),
            Some(true)
        );
        assert_eq!(
            codex_config_defines_developer_instructions(
                "model = \"o3\"\n[mcp_servers.patmat]\ncommand = \"patmat\"\nargs = [\n  \"mcp\",\n]\n"
            ),
            Some(false)
        );
        assert_eq!(
            codex_config_defines_developer_instructions("broken = \"unterminated"),
            None
        );
    }

    #[test]
    fn codex_update_skip_only_allows_verified_codex_and_never_skips_security_prompts() {
        let update_screen = concat!(
            "Update available! 0.177.3 -> 0.178.0\n",
            "› 1. Update now (runs `npm install -g @openai/codex`)\n",
            "  2. Skip\n",
            "  3. Skip until next version\n"
        );

        // Verified Codex 0.177.3 -> exact minimal navigation keys ["down", "enter"].
        assert_eq!(
            plan_codex_update_skip("codex", Some("codex-cli 0.177.3"), update_screen),
            CodexUpdateSkipPlan::SkipWithKeys {
                keys: vec!["down", "enter"],
                cursor_option: 1,
                skip_option: 2,
            }
        );

        // Unverified / drifted / missing Codex versions MUST remain blocked!
        for bad_ver in [
            None,
            Some("codex-cli 0.178.0"),
            Some("0.119.0"),
            Some("unknown"),
        ] {
            assert_eq!(
                plan_codex_update_skip("codex", bad_ver, update_screen),
                CodexUpdateSkipPlan::KeepBlocked {
                    reason: "unverified_codex_version"
                }
            );
        }

        // Non-Codex CLIs MUST NEVER auto-skip update prompts!
        assert_eq!(
            plan_codex_update_skip("claude", Some("0.177.3"), update_screen),
            CodexUpdateSkipPlan::KeepBlocked {
                reason: "non_codex_cli"
            }
        );

        // Login, Directory Trust, Hook, Approval dialogs (including a stale "Update available"
        // banner above an active approval dialog!) MUST NEVER skip!
        for blocked_screen in [
            "Please sign in to continue.\n› 1. Login\n  2. Skip\n",
            "Do you trust the files in this folder?\n› 1. Yes, proceed\n  2. Skip\n",
            "Pre-tool hook blocked execution.\nWaiting for hook confirmation.\n",
            "Do you want to run this command?\n› 1. Allow once\n  2. Deny\n",
            "Update available! 0.177.3 -> 0.178.0\nDo you want to run this command?\n› 1. Allow once\n  2. Skip\n",
            "Update available! 0.177.3 -> 0.178.0\nWould you like to proceed? [y/n]\n› 1. Yes\n  2. Skip\n",
        ] {
            assert_eq!(
                plan_codex_update_skip("codex", Some("codex-cli 0.177.3"), blocked_screen),
                CodexUpdateSkipPlan::NotUpdateDialog,
                "screen={blocked_screen:?}"
            );
        }

        // Unrecognized layout without cursor MUST fail closed (never blind Enter!).
        let no_cursor = "Update available! 0.177.3 -> 0.178.0\n  1. Update now\n  2. Skip\n";
        assert_eq!(
            plan_codex_update_skip("codex", Some("codex-cli 0.177.3"), no_cursor),
            CodexUpdateSkipPlan::KeepBlocked {
                reason: "missing_or_ambiguous_cursor"
            }
        );
    }

    #[test]
    fn dual_host_screen_ansi_awareness_and_agy_background_swarm_detection() {
        let plain_codex_placeholder = concat!(
            "────────────────────────────────────────\n",
            "› Ask Codex to do anything\n",
            "────────────────────────────────────────\n",
            "  GPT-6.3-Astra · Context 0% used\n"
        );
        // On `hc` (`supports_screen_ansi = false`), plain-text placeholder cannot be proved dim -> Unknown!
        let hc_ph = assess_screen_for_host(plain_codex_placeholder, false);
        assert_eq!(hc_ph.input_state, InputState::Unknown);
        assert!(hc_ph.has_placeholder);
        assert!(!hc_ph.safe_to_submit());

        // Truly blank prompt on `hc` (`supports_screen_ansi = false`) IS verified Empty!
        let plain_blank = concat!(
            "────────────────────────────────────────\n",
            "› \n",
            "────────────────────────────────────────\n",
            "  GPT-6.3-Astra · Context 0% used\n"
        );
        let hc_blank = assess_screen_for_host(plain_blank, false);
        assert_eq!(hc_blank.input_state, InputState::Empty);
        assert!(hc_blank.safe_to_submit());

        // CJK draft on `hc` is NonEmpty!
        let hc_draft = assess_screen_for_host(
            "────────────────────────────────────────\n› 帮我看一下这个bug\n────────────────────────────────────────\n  ? for shortcuts\n",
            false,
        );
        assert_eq!(hc_draft.input_state, InputState::NonEmpty);
        assert!(!hc_draft.safe_to_submit());

        // `agy` native subagent / Swarm active work -> active_work = true, safe_to_submit = false!
        let agy_swarm = concat!(
            "  Swarm running (2 workers active · esc to stop)\n",
            "────────────────────────────────────────\n",
            "❯ \n",
            "────────────────────────────────────────\n"
        );
        let sw = assess_screen_for_host(agy_swarm, true);
        assert!(sw.active_work);
        assert_eq!(sw.input_state, InputState::Unknown);
        assert!(!sw.safe_to_submit());
    }

    #[test]
    fn startup_readiness_distinguishes_all_four_q14_identity_stages_and_brief_idle() {
        let empty_screen = assess_screen(
            "────────────────────────────────────────\n\x1b[1m›\x1b[0m \x1b[2mAsk Codex to do anything\x1b[0m\n────────────────────────────────────────\n  ? for shortcuts\n",
        );

        // 1. Verified + empty + brief idle confirmed -> IdentityVerifiedInputSafe / Ready
        let ready = evaluate_startup_readiness(&StartupObservation {
            identity_verified: true,
            clean_pre_turn1_pending: false,
            host_reported: true,
            host_status: "idle".into(),
            host_launch_blocked: false,
            screen: Some(empty_screen),
            brief_idle_confirmed: true,
            update_dialog_skipped: false,
            fresh_hc_placeholder_allowed: false,
        });
        assert_eq!(
            ready.identity_stage,
            StartupIdentityStage::IdentityVerifiedInputSafe
        );
        assert_eq!(ready.readiness, StartupReadinessKind::Ready);
        assert!(ready.safe_for_post_start_once);

        // 2. Verified + empty BUT brief idle NOT confirmed -> IdentityVerifiedNotReady / Unknown
        let unstable = evaluate_startup_readiness(&StartupObservation {
            identity_verified: true,
            clean_pre_turn1_pending: false,
            host_reported: true,
            host_status: "idle".into(),
            host_launch_blocked: false,
            screen: Some(empty_screen),
            brief_idle_confirmed: false,
            update_dialog_skipped: false,
            fresh_hc_placeholder_allowed: false,
        });
        assert_eq!(
            unstable.identity_stage,
            StartupIdentityStage::IdentityVerifiedNotReady
        );
        assert_eq!(unstable.readiness, StartupReadinessKind::Unknown);
        assert!(!unstable.safe_for_post_start_once);

        // 3. Clean pre-turn-1 herdr codex -> CreatedIdentityPending / IdentityPending
        let pending = evaluate_startup_readiness(&StartupObservation {
            identity_verified: false,
            clean_pre_turn1_pending: true,
            host_reported: true,
            host_status: "idle".into(),
            host_launch_blocked: false,
            screen: Some(empty_screen),
            brief_idle_confirmed: true,
            update_dialog_skipped: false,
            fresh_hc_placeholder_allowed: false,
        });
        assert_eq!(
            pending.identity_stage,
            StartupIdentityStage::CreatedIdentityPending
        );
        assert_eq!(pending.readiness, StartupReadinessKind::IdentityPending);
        assert!(pending.safe_for_post_start_once);

        // 4. Unverifiable identity -> IdentityUnverifiable
        let unv = evaluate_startup_readiness(&StartupObservation {
            identity_verified: false,
            clean_pre_turn1_pending: false,
            host_reported: true,
            host_status: "idle".into(),
            host_launch_blocked: false,
            screen: Some(empty_screen),
            brief_idle_confirmed: true,
            update_dialog_skipped: false,
            fresh_hc_placeholder_allowed: false,
        });
        assert_eq!(
            unv.identity_stage,
            StartupIdentityStage::IdentityUnverifiable
        );
        assert!(!unv.safe_for_post_start_once);

        // 5. Frozen SPEC:76 strict `Empty`-only policy: plain-text `hc` placeholder is recognized
        //    observationally (`is_clean_plain_placeholder() == true`, `input_state == Unknown`),
        //    AND strictly refused for automatic submission (`readiness == Unknown`,
        //    `safe_for_post_start_once == false`) regardless of `fresh_hc_placeholder_allowed`!
        let hc_plain_screen = assess_screen_for_host(
            "›⠁Ask Codex to do anything   ⠈     ⠈    ⠁\n\n  GPT-6.3-Astra · Context 0% used\n[hc] incomplete: older output may be missing\n",
            false,
        );
        assert!(hc_plain_screen.is_clean_plain_placeholder());
        assert_eq!(hc_plain_screen.input_state, InputState::Unknown);
        assert!(!hc_plain_screen.safe_to_submit());

        for fresh_flag in [true, false] {
            let hc_refused = evaluate_startup_readiness(&StartupObservation {
                identity_verified: true,
                clean_pre_turn1_pending: false,
                host_reported: true,
                host_status: "idle".into(),
                host_launch_blocked: false,
                screen: Some(hc_plain_screen),
                brief_idle_confirmed: true,
                update_dialog_skipped: false,
                fresh_hc_placeholder_allowed: fresh_flag,
            });
            assert_eq!(
                hc_refused.identity_stage,
                StartupIdentityStage::IdentityVerifiedNotReady,
                "fresh_flag={fresh_flag}"
            );
            assert_eq!(
                hc_refused.readiness,
                StartupReadinessKind::Unknown,
                "fresh_flag={fresh_flag}"
            );
            assert_eq!(
                hc_refused.input_state,
                InputState::Unknown,
                "fresh_flag={fresh_flag}"
            );
            assert!(
                !hc_refused.safe_for_post_start_once,
                "Unknown input MUST NEVER permit automatic submission (fresh_flag={fresh_flag})"
            );
        }

        // Truly blank prompt on `hc` (`supports_screen_ansi = false`) IS verified `Empty` and Ready!
        let hc_blank_screen = assess_screen_for_host(
            "────────────────────────────────────────\n› \n────────────────────────────────────────\n  GPT-6.3-Astra · Context 0% used\n",
            false,
        );
        assert_eq!(hc_blank_screen.input_state, InputState::Empty);
        assert!(hc_blank_screen.safe_to_submit());
        let hc_blank_ready = evaluate_startup_readiness(&StartupObservation {
            identity_verified: true,
            clean_pre_turn1_pending: false,
            host_reported: true,
            host_status: "idle".into(),
            host_launch_blocked: false,
            screen: Some(hc_blank_screen),
            brief_idle_confirmed: true,
            update_dialog_skipped: false,
            fresh_hc_placeholder_allowed: false,
        });
        assert_eq!(
            hc_blank_ready.identity_stage,
            StartupIdentityStage::IdentityVerifiedInputSafe
        );
        assert_eq!(hc_blank_ready.readiness, StartupReadinessKind::Ready);
        assert_eq!(hc_blank_ready.input_state, InputState::Empty);
        assert!(hc_blank_ready.safe_for_post_start_once);

        // Brief idle NOT confirmed MUST stay fail-closed!
        let hc_fresh_unconfirmed = evaluate_startup_readiness(&StartupObservation {
            identity_verified: true,
            clean_pre_turn1_pending: false,
            host_reported: true,
            host_status: "idle".into(),
            host_launch_blocked: false,
            screen: Some(hc_plain_screen),
            brief_idle_confirmed: false,
            update_dialog_skipped: false,
            fresh_hc_placeholder_allowed: true,
        });
        assert_eq!(
            hc_fresh_unconfirmed.readiness,
            StartupReadinessKind::Unknown
        );
        assert!(!hc_fresh_unconfirmed.safe_for_post_start_once);

        // NonEmpty / Trust / active_work / unrecognized screens / unreported MUST strictly fail closed!
        let hc_draft = assess_screen_for_host("›⠁请检查超时问题  ⠈\n  ? for shortcuts\n", false);
        let d_draft = evaluate_startup_readiness(&StartupObservation {
            identity_verified: true,
            clean_pre_turn1_pending: false,
            host_reported: true,
            host_status: "idle".into(),
            host_launch_blocked: false,
            screen: Some(hc_draft),
            brief_idle_confirmed: true,
            update_dialog_skipped: false,
            fresh_hc_placeholder_allowed: true,
        });
        assert_eq!(d_draft.readiness, StartupReadinessKind::InputBusy);
        assert!(!d_draft.safe_for_post_start_once);

        let hc_trust = assess_screen_for_host(
            "  Folder access\n  Trust this folder?\n› 1. Trust and continue\n  2. Back\n",
            false,
        );
        let d_trust = evaluate_startup_readiness(&StartupObservation {
            identity_verified: true,
            clean_pre_turn1_pending: false,
            host_reported: true,
            host_status: "idle".into(),
            host_launch_blocked: false,
            screen: Some(hc_trust),
            brief_idle_confirmed: true,
            update_dialog_skipped: false,
            fresh_hc_placeholder_allowed: true,
        });
        assert_eq!(d_trust.readiness, StartupReadinessKind::Blocked);
        assert_eq!(
            d_trust.blocking_prompt,
            Some(ScreenPromptKind::DirectoryTrust)
        );
        assert!(!d_trust.safe_for_post_start_once);

        let hc_unrec = assess_screen_for_host("Compiling patmat...\n", false);
        let d_unrec = evaluate_startup_readiness(&StartupObservation {
            identity_verified: true,
            clean_pre_turn1_pending: false,
            host_reported: true,
            host_status: "idle".into(),
            host_launch_blocked: false,
            screen: Some(hc_unrec),
            brief_idle_confirmed: true,
            update_dialog_skipped: false,
            fresh_hc_placeholder_allowed: true,
        });
        assert_eq!(d_unrec.readiness, StartupReadinessKind::Unknown);
        assert!(!d_unrec.safe_for_post_start_once);
    }

    #[test]
    fn herdr_pane_busy_retry_requires_proof_agent_not_started() {
        // Real herdr 0.9.5 `PaneInfo` (NO `foreground_process` field) + `pane process-info` shell proof -> RetryAllowed!
        let real_clean_pane = json!({
            "result": {
                "pane": {
                    "pane_id": "w1:p9",
                    "workspace_id": "w1",
                    "agent": null,
                    "display_agent": null,
                    "agent_session": null,
                    "agent_status": "unknown"
                }
            }
        });
        let real_shell_proc_info = json!({
            "result": {
                "process_info": {
                    "pane_id": "w1:p9",
                    "shell_pid": 27271,
                    "foreground_process_group_id": 27271,
                    "foreground_processes": [
                        {"pid": 27271, "name": "bash", "argv0": "sh", "argv": ["-sh"], "cmdline": "-sh"}
                    ]
                }
            }
        });
        assert_eq!(
            verify_herdr_pane_busy_can_retry(
                true,
                false,
                Some(&real_clean_pane),
                Some(&real_shell_proc_info),
                "codex"
            ),
            PaneBusyDecision::RetryAllowed
        );

        // Missing `process-info` on real herdr 0.9.5 `PaneInfo` (no `foreground_process`) -> MUST FAIL CLOSED!
        assert_eq!(
            verify_herdr_pane_busy_can_retry(true, false, Some(&real_clean_pane), None, "codex"),
            PaneBusyDecision::CannotVerify
        );

        // Real herdr 0.9.5 `PaneInfo` with `display_agent: "codex"` or `agent_status: "working"` -> AgentAlreadyPresent!
        let real_busy_pane = json!({
            "result": {
                "pane": {
                    "pane_id": "w1:p9",
                    "workspace_id": "w1",
                    "agent": null,
                    "display_agent": "codex",
                    "agent_session": null,
                    "agent_status": "working"
                }
            }
        });
        assert_eq!(
            verify_herdr_pane_busy_can_retry(
                true,
                false,
                Some(&real_busy_pane),
                Some(&real_shell_proc_info),
                "codex"
            ),
            PaneBusyDecision::AgentAlreadyPresent
        );

        // `process-info` showing `node /usr/local/bin/codex` -> AgentAlreadyPresent!
        let node_codex_proc_info = json!({
            "result": {
                "process_info": {
                    "pane_id": "w1:p9",
                    "foreground_processes": [
                        {"pid": 27299, "name": "node", "argv0": "node", "argv": ["node", "/usr/local/bin/codex"], "cmdline": "node /usr/local/bin/codex"}
                    ]
                }
            }
        });
        assert_eq!(
            verify_herdr_pane_busy_can_retry(
                true,
                false,
                Some(&real_clean_pane),
                Some(&node_codex_proc_info),
                "codex"
            ),
            PaneBusyDecision::AgentAlreadyPresent
        );

        // `process-info` with empty `foreground_processes` or unknown non-shell `node` -> CannotVerify!
        let empty_proc_info =
            json!({"result": {"process_info": {"pane_id": "w1:p9", "foreground_processes": []}}});
        assert_eq!(
            verify_herdr_pane_busy_can_retry(
                true,
                false,
                Some(&real_clean_pane),
                Some(&empty_proc_info),
                "codex"
            ),
            PaneBusyDecision::CannotVerify
        );
        let unknown_node_proc_info = json!({
            "result": {
                "process_info": {
                    "pane_id": "w1:p9",
                    "foreground_processes": [{"pid": 27300, "name": "node", "argv": ["node", "script.js"]}]
                }
            }
        });
        assert_eq!(
            verify_herdr_pane_busy_can_retry(
                true,
                false,
                Some(&real_clean_pane),
                Some(&unknown_node_proc_info),
                "codex"
            ),
            PaneBusyDecision::CannotVerify
        );

        // Legacy/fallback `pane.foreground_process` compatibility.
        let shell_pane = json!({"result":{"pane":{"pane_id":"w1:p9","workspace_id":"w1","foreground_process":"zsh"}}});
        assert_eq!(
            verify_herdr_pane_busy_can_retry(true, false, Some(&shell_pane), None, "codex"),
            PaneBusyDecision::RetryAllowed
        );
        // Agent already found via `agent get` -> NEVER retry!
        assert_eq!(
            verify_herdr_pane_busy_can_retry(
                false,
                true,
                Some(&real_clean_pane),
                Some(&real_shell_proc_info),
                "codex"
            ),
            PaneBusyDecision::AgentAlreadyPresent
        );
        // Pane already running codex -> NEVER retry!
        let codex_pane = json!({"result":{"pane":{"pane_id":"w1:p9","workspace_id":"w1","foreground_process":"codex"}}});
        assert_eq!(
            verify_herdr_pane_busy_can_retry(true, false, Some(&codex_pane), None, "codex"),
            PaneBusyDecision::AgentAlreadyPresent
        );
        // Transport error on `agent get` (neither not_found nor succeeded) -> fail closed!
        assert_eq!(
            verify_herdr_pane_busy_can_retry(
                false,
                false,
                Some(&real_clean_pane),
                Some(&real_shell_proc_info),
                "codex"
            ),
            PaneBusyDecision::CannotVerify
        );
        // Unknown non-shell process (e.g. node wrapper) -> cannot prove unstarted -> fail closed!
        let node_pane = json!({"result":{"pane":{"pane_id":"w1:p9","workspace_id":"w1","foreground_process":"node"}}});
        assert_eq!(
            verify_herdr_pane_busy_can_retry(true, false, Some(&node_pane), None, "codex"),
            PaneBusyDecision::CannotVerify
        );

        // Kimi aliases, "Kimi Code" process title, and truncated Kimi titles MUST be recognized as
        // `AgentAlreadyPresent` on `agent_pane_busy` so `herdr` never double-spawns Kimi.
        for kimi_proc in [
            "kimi",
            "kimi-code",
            "kimi-cli",
            "Kimi Code",
            "Kimi Cod",
            "kimi-cod",
        ] {
            let kimi_info = json!({
                "result": {
                    "process_info": {
                        "pane_id": "w1:p9",
                        "foreground_processes": [{"pid": 27310, "name": kimi_proc}]
                    }
                }
            });
            assert_eq!(
                verify_herdr_pane_busy_can_retry(
                    true,
                    false,
                    Some(&real_clean_pane),
                    Some(&kimi_info),
                    "kimi"
                ),
                PaneBusyDecision::AgentAlreadyPresent,
                "kimi_proc={kimi_proc:?}"
            );
        }

        // Unreported `hc` Kimi MUST stay `StartupReadinessKind::Unknown` with `safe_for_post_start_once = false`.
        let hc_unreported = evaluate_startup_readiness(&StartupObservation {
            identity_verified: true,
            clean_pre_turn1_pending: false,
            host_reported: false,
            host_status: "unknown".into(),
            host_launch_blocked: false,
            screen: Some(assess_screen_for_host(
                "╭──────────╮\n│ >        │\n╰──────────╯\n",
                false,
            )),
            brief_idle_confirmed: true,
            update_dialog_skipped: false,
            fresh_hc_placeholder_allowed: false,
        });
        assert_eq!(hc_unreported.readiness, StartupReadinessKind::Unknown);
        assert!(!hc_unreported.safe_for_post_start_once);

        // `plan_codex_update_skip` NEVER skips dialogs on Kimi.
        let update_screen = "Update available! 1.15.0 -> 1.16.0\n› 1. Update now\n  2. Skip\n";
        assert_eq!(
            plan_codex_update_skip("kimi", Some("kimi 1.15.0"), update_screen),
            CodexUpdateSkipPlan::KeepBlocked {
                reason: "non_codex_cli"
            }
        );
    }
}
