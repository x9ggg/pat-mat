//! Deterministic CLI startup readiness, first-session initialization (Q14), hybrid non-intrusive
//! context injection, verified Codex update-dialog safe skip, and `agent_pane_busy` retry proofs
//! (Phase 2 Issue #24; spec §26–29).
//!
//! Pure domain logic: no filesystem, process, socket, database, or environment access.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::doctor::{
    BaselineEvidence, compare_versions, lookup_tested_version_baseline, parse_version,
};
use crate::envelope::{
    MAX_BODY_BYTES, MAX_RENDERED_MESSAGE_BYTES, normalize_body, sanitize_single_line,
};
use crate::error::{ErrorCode, PatmatError};
use crate::identity::{is_shell_name, recognize_agent_name};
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

/// Inspect raw `~/.codex/config.toml` text to determine whether the user already configures
/// `developer_instructions` or `developer_instructions_file` (top-level or in any profile).
///
/// Returns:
/// - `Some(true)` when any `developer_instructions` / `developer_instructions_file` assignment is
///   present (must NOT overwrite with `-c developer_instructions=...`).
/// - `Some(false)` when parsed cleanly with no such key.
/// - `None` on malformed/unclosed quotes or ambiguous syntax (fail closed -> degrade safely).
pub fn codex_config_defines_developer_instructions(raw_toml: &str) -> Option<bool> {
    let mut in_multiline_basic = false;
    let mut in_multiline_literal = false;
    let mut bracket_depth: i32 = 0;
    let mut brace_depth: i32 = 0;

    for raw_line in raw_toml.lines() {
        let mut line = raw_line;
        if in_multiline_basic {
            if let Some(end) = line.find("\"\"\"") {
                in_multiline_basic = false;
                line = &line[(end + 3)..];
            } else {
                continue;
            }
        }
        if in_multiline_literal {
            if let Some(end) = line.find("'''") {
                in_multiline_literal = false;
                line = &line[(end + 3)..];
            } else {
                continue;
            }
        }
        let cleaned = strip_toml_comment_and_update_delims(
            line,
            &mut in_multiline_basic,
            &mut in_multiline_literal,
            &mut bracket_depth,
            &mut brace_depth,
        )?;
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Only inspect key=value assignments at top level of a table (not inside multiline arrays).
        if bracket_depth == 0 && brace_depth == 0 && !trimmed.starts_with('[') {
            // If we just closed a multiline array/brace on this line (e.g. `]` or `}`), skip it.
            if trimmed.starts_with(']') || trimmed.starts_with('}') || trimmed.starts_with(',') {
                continue;
            }
            if let Some((lhs, _rhs)) = trimmed.split_once('=') {
                let key = lhs.trim().trim_matches('"').trim_matches('\'');
                let last_seg = key.rsplit('.').next().unwrap_or(key).trim();
                if last_seg == "developer_instructions" || last_seg == "developer_instructions_file"
                {
                    return Some(true);
                }
            } else {
                return None;
            }
        } else if let Some((lhs, _rhs)) = trimmed.split_once('=') {
            // Line started a multiline array/inline-table assignment (`key = [` or `key = {`).
            let key = lhs.trim().trim_matches('"').trim_matches('\'');
            let last_seg = key.rsplit('.').next().unwrap_or(key).trim();
            if last_seg == "developer_instructions" || last_seg == "developer_instructions_file" {
                return Some(true);
            }
        }
    }
    if in_multiline_basic || in_multiline_literal || bracket_depth != 0 || brace_depth != 0 {
        return None;
    }
    Some(false)
}

fn strip_toml_comment_and_update_delims<'a>(
    line: &'a str,
    in_multiline_basic: &mut bool,
    in_multiline_literal: &mut bool,
    bracket_depth: &mut i32,
    brace_depth: &mut i32,
) -> Option<&'a str> {
    let bytes = line.as_bytes();
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    let mut i = 0;
    let mut comment_at = bytes.len();
    let is_table_header =
        *bracket_depth == 0 && *brace_depth == 0 && line.trim_start().starts_with('[');

    while i < bytes.len() {
        let b = bytes[i];
        if *in_multiline_basic {
            if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                *in_multiline_basic = false;
                i += 3;
            } else if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if *in_multiline_literal {
            if bytes.get(i..i + 3) == Some(b"'''") {
                *in_multiline_literal = false;
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        if in_basic {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_basic = false;
            }
            i += 1;
            continue;
        }
        if in_literal {
            if b == b'\'' {
                in_literal = false;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            comment_at = i;
            break;
        }
        if b == b'"' {
            if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                *in_multiline_basic = true;
                i += 3;
                continue;
            }
            in_basic = true;
        } else if b == b'\'' {
            if bytes.get(i..i + 3) == Some(b"'''") {
                *in_multiline_literal = true;
                i += 3;
                continue;
            }
            in_literal = true;
        } else if !is_table_header {
            match b {
                b'[' => *bracket_depth += 1,
                b']' => {
                    *bracket_depth -= 1;
                    if *bracket_depth < 0 {
                        return None;
                    }
                }
                b'{' => *brace_depth += 1,
                b'}' => {
                    *brace_depth -= 1;
                    if *brace_depth < 0 {
                        return None;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    if in_basic || in_literal {
        return None;
    }
    Some(&line[..comment_at])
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
        let trimmed = val.trim().to_ascii_lowercase();
        trimmed.starts_with("developer_instructions=")
            || trimmed.starts_with("developer_instructions =")
            || trimmed.starts_with("developer_instructions_file=")
            || trimmed.starts_with("developer_instructions_file =")
            || trimmed.contains(".developer_instructions=")
            || trimmed.contains(".developer_instructions =")
    };
    for (idx, a) in args.iter().enumerate() {
        let lower = a.to_ascii_lowercase();
        if (lower == "-c" || lower == "--config")
            && args.get(idx + 1).is_some_and(|v| is_dev_instr(v))
        {
            return true;
        }
        if let Some(v) = lower
            .strip_prefix("-c=")
            .or_else(|| lower.strip_prefix("--config="))
        {
            if is_dev_instr(v) {
                return true;
            }
        }
    }
    false
}

fn has_codex_profile_arg(args: &[String]) -> bool {
    args.iter().any(|a| {
        let lower = a.to_ascii_lowercase();
        lower == "-p"
            || lower == "--profile"
            || lower.starts_with("--profile=")
            || lower.starts_with("-p=")
    })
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
        "trust",
        "folder",
        "hook",
        "allow once",
        "allow always",
        "approve",
        "permission",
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
    /// agent is stably idle with an empty input box and unchanged state_change_seq/turn.
    pub brief_idle_confirmed: bool,
    /// Whether a verified Codex update dialog was safely skipped during startup.
    pub update_dialog_skipped: bool,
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

    // 7. Identity verified + host idle/done + input box verified Empty + brief idle confirmed -> Ready!
    let host_idle = obs.host_status == "idle" || obs.host_status == "done";
    if host_idle && input_state == InputState::Empty && obs.brief_idle_confirmed {
        return StartupReadinessDecision {
            identity_stage: StartupIdentityStage::IdentityVerifiedInputSafe,
            readiness: StartupReadinessKind::Ready,
            input_state: InputState::Empty,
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

/// Prove whether a newly created `herdr` pane that returned `agent_pane_busy` has NOT yet started
/// an agent (Issue #24 AC3: retry ONLY when provably not started!).
pub fn verify_herdr_pane_busy_can_retry(
    agent_get_not_found: bool,
    agent_get_succeeded: bool,
    pane_json: Option<&Value>,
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
    if pane
        .get("pane_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        return PaneBusyDecision::CannotVerify;
    }

    // If `pane get` reports an active agent name/kind on the pane -> already started!
    if pane
        .get("agent")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return PaneBusyDecision::AgentAlreadyPresent;
    }

    // If `pane get` exposes a foreground process name, verify it is NOT the target CLI or any
    // recognized coding agent (interactive shells / shell init helpers are still unstarted).
    let fg_proc = pane
        .get("foreground_process")
        .or_else(|| pane.get("process_name"))
        .or_else(|| pane.get("foreground_command"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(proc_name) = fg_proc {
        let first_tok = proc_name.split_whitespace().next().unwrap_or(proc_name);
        if recognize_agent_name(proc_name).is_some()
            || recognize_agent_name(first_tok).is_some()
            || first_tok.eq_ignore_ascii_case(target_kind)
        {
            return PaneBusyDecision::AgentAlreadyPresent;
        }
        if !is_shell_name(proc_name) && !is_shell_name(first_tok) {
            // Non-shell foreground process (e.g. wrapper binary or unknown command): cannot prove
            // the requested agent did not already start; fail closed rather than risking double-start.
            return PaneBusyDecision::CannotVerify;
        }
    }

    PaneBusyDecision::RetryAllowed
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

        let codex_profile = plan_context_injection(
            "codex",
            &["--profile".into(), "work".into()],
            UserInstructionProbe::clean(),
            &ctx,
        );
        assert_eq!(
            codex_profile.summary.strategy,
            ContextInjectionStrategy::FirstPromptEnvelope
        );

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

        // Login, Directory Trust, Hook, Approval dialogs MUST NEVER skip!
        for blocked_screen in [
            "Please sign in to continue.\n› 1. Login\n  2. Skip\n",
            "Do you trust the files in this folder?\n› 1. Yes, proceed\n  2. Skip\n",
            "Pre-tool hook blocked execution.\nWaiting for hook confirmation.\n",
            "Do you want to run this command?\n› 1. Allow once\n  2. Deny\n",
        ] {
            assert_eq!(
                plan_codex_update_skip("codex", Some("codex-cli 0.177.3"), blocked_screen),
                CodexUpdateSkipPlan::NotUpdateDialog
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
        });
        assert_eq!(
            unv.identity_stage,
            StartupIdentityStage::IdentityUnverifiable
        );
        assert!(!unv.safe_for_post_start_once);
    }

    #[test]
    fn herdr_pane_busy_retry_requires_proof_agent_not_started() {
        let shell_pane = json!({"result":{"pane":{"pane_id":"w1:p9","workspace_id":"w1","foreground_process":"zsh"}}});
        assert_eq!(
            verify_herdr_pane_busy_can_retry(true, false, Some(&shell_pane), "codex"),
            PaneBusyDecision::RetryAllowed
        );
        // Agent already found via `agent get` -> NEVER retry!
        assert_eq!(
            verify_herdr_pane_busy_can_retry(false, true, Some(&shell_pane), "codex"),
            PaneBusyDecision::AgentAlreadyPresent
        );
        // Pane already running codex -> NEVER retry!
        let codex_pane = json!({"result":{"pane":{"pane_id":"w1:p9","workspace_id":"w1","foreground_process":"codex"}}});
        assert_eq!(
            verify_herdr_pane_busy_can_retry(true, false, Some(&codex_pane), "codex"),
            PaneBusyDecision::AgentAlreadyPresent
        );
        // Transport error on `agent get` (neither not_found nor succeeded) -> fail closed!
        assert_eq!(
            verify_herdr_pane_busy_can_retry(false, false, Some(&shell_pane), "codex"),
            PaneBusyDecision::CannotVerify
        );
        // Unknown non-shell process (e.g. node wrapper) -> cannot prove unstarted -> fail closed!
        let node_pane = json!({"result":{"pane":{"pane_id":"w1:p9","workspace_id":"w1","foreground_process":"node"}}});
        assert_eq!(
            verify_herdr_pane_busy_can_retry(true, false, Some(&node_pane), "codex"),
            PaneBusyDecision::CannotVerify
        );
    }
}
