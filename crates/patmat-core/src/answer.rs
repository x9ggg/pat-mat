//! Pure deterministic blocking-dialog parsing, structured choice normalization, and key-sequence
//! synthesis for parent-only sub-agent dialog answering (Phase 2 Issue #30).
//!
//! Security & zero-persistence invariants:
//! - Strictly pure domain logic: no filesystem, process, socket, DB, or environment access.
//! - Login, directory trust, hook, and explicit security confirmation prompts NEVER qualify as
//!   parent-answerable (`requires_human = true`, zero `prompt_id` issuance).
//! - [`ParsedAnswerableDialog`] intentionally does NOT implement `Serialize` so terminal modal
//!   lines and canonical fingerprint material can NEVER be serialized into SQLite, logs, or errors.
//! - [`normalize_structured_choice`] NEVER echoes rejected raw user input into error messages,
//!   guaranteeing arbitrary or sensitive choice inputs can never leak into persisted errors or logs.

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, PatmatError};
use crate::screen::{
    DIRECTORY_TRUST_STRONG_PHRASES, DIRECTORY_TRUST_WEAK_PHRASES, HOOK_PROMPT_PHRASES,
    ScreenAssessment, ScreenPromptKind, has_sensitive_text_prompt, strip_ansi_to_indented_lines,
};

/// Strict allowlist of host key names that daemon-synthesized structured dialog actions may emit
/// (`herdr agent send-keys` and `hc keys` both support these canonical names, with `esc` as the
/// shared Escape key).
pub const ALLOWED_DIALOG_KEY_NAMES: &[&str] = &[
    "up", "down", "enter", "esc", "y", "n", "a", "1", "2", "3", "4", "5", "6", "7", "8", "9",
];

/// Hard default maximum UTF-8 byte length for prompt-bounded restricted text dialog answers
/// (Phase 3 Spec #78).
pub const RESTRICTED_TEXT_MAX_BYTES_DEFAULT: usize = 200;

/// Bounded single-line text capability issued ONLY for recognized non-security text-input dialogs.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PromptTextConstraint {
    pub max_bytes: usize,
    pub policy_id: String,
}

/// Structured description of actions permitted for a recognized blocking prompt.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PromptAction {
    Choice { allowed: Vec<String> },
    RestrictedText { max_bytes: usize, policy_id: String },
}

/// Post-answer read-back status returned by `patmat answer <child>` / MCP `answer` (Issue #30 AC2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerStatus {
    /// Target confirmed no longer blocked on a dialog (resumed working/idle).
    Unblocked,
    /// Target is still blocked on a dialog (same prompt, chained approval, or human-only prompt).
    StillBlocked,
    /// Key dispatch or post-answer state read-back could not be confirmed (`retry_safe = false`).
    Unknown,
}

impl AnswerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AnswerStatus::Unblocked => "unblocked",
            AnswerStatus::StillBlocked => "still_blocked",
            AnswerStatus::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for AnswerStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validate that every key in a host key sequence belongs to [`ALLOWED_DIALOG_KEY_NAMES`].
/// Never echoes rejected key text into error messages.
pub fn validate_dialog_keys(keys: &[String]) -> Result<(), PatmatError> {
    if keys.is_empty() || keys.len() > 16 {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "structured dialog key sequence is empty or exceeds maximum length",
        )
        .with_stage("answer"));
    }
    for k in keys {
        if !ALLOWED_DIALOG_KEY_NAMES.contains(&k.as_str()) {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "structured dialog key sequence contains a disallowed key name",
            )
            .with_stage("answer"));
        }
    }
    Ok(())
}

/// Validate and canonicalize a caller-supplied structured `--choice` token against the bounded
/// structured choice vocabulary (`1`..=`9`, `yes`, `no`, `always`, `cancel`, with single-letter
/// aliases `y`/`n`/`a`/`esc`/`escape`).
///
/// Deliberately NEVER echoes the rejected input string into `PatmatError.message` so sensitive or
/// canary choice inputs can never enter errors, logs, or SQLite.
pub fn normalize_structured_choice(raw: &str) -> Result<String, PatmatError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || trimmed.chars().any(char::is_control) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "invalid structured choice; pass one of the allowed_actions returned by `patmat peek` (e.g. 1..9, yes, no, always, cancel).",
        )
        .with_stage("input"));
    }
    let lower = trimmed.to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" => lower,
        "y" | "yes" => "yes".to_string(),
        "n" | "no" => "no".to_string(),
        "a" | "always" => "always".to_string(),
        "esc" | "escape" | "cancel" => "cancel".to_string(),
        _ => {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                "invalid structured choice; pass one of the allowed_actions returned by `patmat peek` (e.g. 1..9, yes, no, always, cancel).",
            )
            .with_stage("input"));
        }
    };
    Ok(canonical)
}

/// Validate a prompt-bounded single-line text answer against the prompt's byte cap and strict
/// no-control / single-line charset rules (Phase 3 Spec #78).
///
/// Deliberately NEVER echoes the rejected raw input string into `PatmatError.message` so
/// sensitive or canary inputs can never leak into errors, logs, or SQLite.
pub fn normalize_restricted_prompt_text(
    raw: &str,
    max_bytes: usize,
) -> Result<String, PatmatError> {
    let limit = max_bytes.clamp(1, RESTRICTED_TEXT_MAX_BYTES_DEFAULT);
    if raw.is_empty()
        || raw.trim().is_empty()
        || raw.len() > limit
        || raw.chars().any(char::is_control)
        || raw.contains('\u{2028}')
        || raw.contains('\u{2029}')
    {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "invalid prompt_text; must be non-empty single-line text without control/escape characters and at most {limit} UTF-8 bytes."
            ),
        )
        .with_stage("input"));
    }
    Ok(raw.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActionKeyPlan {
    action: String,
    keys: Vec<String>,
}

/// In-memory analysis of a parent-answerable blocking dialog.
///
/// Intentionally does NOT derive `Serialize` or `Deserialize` so raw/plain modal lines and
/// fingerprint input bytes can never leave Daemon RAM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAnswerableDialog {
    pub prompt_kind: ScreenPromptKind,
    pub allowed_actions: Vec<String>,
    /// Present ONLY when the recognized prompt explicitly accepts prompt-bounded single-line text.
    pub text_constraint: Option<PromptTextConstraint>,
    /// Canonical unredacted modal bytes hashed in Daemon RAM (SHA-256) to prevent redacted-summary
    /// collisions or prompt drift between `peek` and `answer`.
    pub canonical_material: Vec<u8>,
    action_plans: Vec<ActionKeyPlan>,
}

impl ParsedAnswerableDialog {
    /// Structured list of allowed prompt actions (choices and optional bounded text constraint).
    pub fn prompt_actions(&self) -> Vec<PromptAction> {
        let mut actions = Vec::new();
        if !self.allowed_actions.is_empty() {
            actions.push(PromptAction::Choice {
                allowed: self.allowed_actions.clone(),
            });
        }
        if let Some(ref tc) = self.text_constraint {
            actions.push(PromptAction::RestrictedText {
                max_bytes: tc.max_bytes,
                policy_id: tc.policy_id.clone(),
            });
        }
        actions
    }

    /// Resolve a normalized structured choice (must be in `allowed_actions`) into the exact
    /// allowlisted host key sequence (`herdr agent send-keys` / `hc keys`).
    pub fn plan_keys_for_choice(&self, canonical_choice: &str) -> Result<Vec<String>, PatmatError> {
        for plan in &self.action_plans {
            if plan.action == canonical_choice {
                validate_dialog_keys(&plan.keys)?;
                return Ok(plan.keys.clone());
            }
        }
        Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "choice is not permitted for this prompt; allowed_actions: [{}]",
                self.allowed_actions.join(", ")
            ),
        )
        .with_stage("input"))
    }
}

/// Result of inspecting a terminal screen snapshot for parent-answerability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialogAnalysis {
    /// No blocking dialog detected on screen.
    NotBlocked,
    /// Blocking dialog requires direct human intervention; NEVER issue a `prompt_id`.
    RequiresHuman {
        kind: ScreenPromptKind,
        reason: &'static str,
    },
    /// Structured blocking dialog safe for parent-only one-time `prompt_id` issuance.
    ParentAnswerable(ParsedAnswerableDialog),
}

/// Analyze a terminal screen snapshot (strictly in memory) to determine whether a blocking dialog
/// is safe for parent-only structured answering, or must remain human-handled.
pub fn analyze_blocking_dialog(
    raw_ansi: &str,
    assessment: &ScreenAssessment,
    host_status: &str,
) -> DialogAnalysis {
    let kind = assessment.prompt_kind;
    match kind {
        ScreenPromptKind::None => {
            if host_status == "blocked" {
                return DialogAnalysis::RequiresHuman {
                    kind: ScreenPromptKind::None,
                    reason: "host_blocked_without_recognized_dialog",
                };
            }
            return DialogAnalysis::NotBlocked;
        }
        ScreenPromptKind::Login => {
            return DialogAnalysis::RequiresHuman {
                kind,
                reason: "login_requires_human",
            };
        }
        ScreenPromptKind::DirectoryTrust => {
            return DialogAnalysis::RequiresHuman {
                kind,
                reason: "directory_trust_requires_human",
            };
        }
        ScreenPromptKind::Hook => {
            return DialogAnalysis::RequiresHuman {
                kind,
                reason: "hook_requires_human",
            };
        }
        ScreenPromptKind::Approval | ScreenPromptKind::Choice | ScreenPromptKind::Update => {}
    }

    let relevant = bottom_modal_lines(raw_ansi);
    if relevant.is_empty() {
        return DialogAnalysis::RequiresHuman {
            kind,
            reason: "empty_modal_window",
        };
    }

    let combined_lower = relevant
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    if let Some(reason) = detect_human_only_security_phrase(&combined_lower) {
        return DialogAnalysis::RequiresHuman { kind, reason };
    }

    let (action_plans, text_constraint) =
        match parse_structured_action_plans(&relevant, &combined_lower) {
            Ok(plans) => (plans, None),
            Err("unstructured_prompt_layout") => {
                if let Some(reason) = detect_sensitive_text_prompt_phrase(&combined_lower) {
                    return DialogAnalysis::RequiresHuman { kind, reason };
                }
                match parse_restricted_text_prompt(&relevant, &combined_lower) {
                    Some((plans, constraint)) => (plans, Some(constraint)),
                    None => {
                        return DialogAnalysis::RequiresHuman {
                            kind,
                            reason: "unstructured_prompt_layout",
                        };
                    }
                }
            }
            Err(reason) => {
                return DialogAnalysis::RequiresHuman { kind, reason };
            }
        };

    let allowed_actions: Vec<String> = action_plans.iter().map(|p| p.action.clone()).collect();
    let mut canonical_material = Vec::with_capacity(combined_lower.len() + 96);
    canonical_material.extend_from_slice(kind.as_str().as_bytes());
    canonical_material.push(0x1f);
    canonical_material.extend_from_slice(allowed_actions.join(",").as_bytes());
    canonical_material.push(0x1f);
    if let Some(ref tc) = text_constraint {
        canonical_material
            .extend_from_slice(format!("text:{}:{}", tc.max_bytes, tc.policy_id).as_bytes());
    } else {
        canonical_material.extend_from_slice(b"choice_only");
    }
    canonical_material.push(0x1f);
    for (idx, line) in relevant.iter().enumerate() {
        if idx > 0 {
            canonical_material.push(b'\n');
        }
        canonical_material.extend_from_slice(line.text.as_bytes());
    }

    DialogAnalysis::ParentAnswerable(ParsedAnswerableDialog {
        prompt_kind: kind,
        allowed_actions,
        text_constraint,
        canonical_material,
        action_plans,
    })
}

fn detect_sensitive_text_prompt_phrase(combined: &str) -> Option<&'static str> {
    if has_sensitive_text_prompt(combined) {
        return Some("auth_or_credential_requires_human");
    }
    None
}

fn parse_restricted_text_prompt(
    relevant: &[ModalLine],
    combined_lower: &str,
) -> Option<(Vec<ActionKeyPlan>, PromptTextConstraint)> {
    // Never classify a broken cursor-numbered menu as a text prompt.
    if relevant
        .iter()
        .any(|l| parse_numbered_option_line(&l.text).is_some_and(|o| o.has_cursor))
    {
        return None;
    }
    let normalized = combined_lower
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let has_submit_hint = [
        "enter to submit",
        "press enter to submit",
        "enter to confirm",
        "esc to cancel",
        "esc back",
    ]
    .iter()
    .any(|p| normalized.contains(p));
    let has_text_cue = [
        "type your response",
        "type your answer",
        "enter your answer",
        "enter response",
        "provide feedback",
        "tell claude what to do instead",
        "enter value",
        "[text input]",
        "(single-line text)",
    ]
    .iter()
    .any(|p| normalized.contains(p));
    if !(has_submit_hint && has_text_cue) {
        return None;
    }
    Some((
        vec![ActionKeyPlan {
            action: "cancel".to_string(),
            keys: vec!["esc".to_string()],
        }],
        PromptTextConstraint {
            max_bytes: RESTRICTED_TEXT_MAX_BYTES_DEFAULT,
            policy_id: "single_line_no_control".to_string(),
        },
    ))
}

#[derive(Clone, Debug)]
struct ModalLine {
    indent: usize,
    text: String,
}

/// Extract the bottom-most 20 non-blank ANSI-stripped lines with leading indentation preserved in
/// top-to-bottom order (matching `screen::detect_blocking_prompt`).
fn bottom_modal_lines(raw_ansi: &str) -> Vec<ModalLine> {
    let mut lines: Vec<ModalLine> = strip_ansi_to_indented_lines(raw_ansi)
        .into_iter()
        .rev()
        .filter(|(_, l)| !l.is_empty())
        .take(20)
        .map(|(indent, text)| ModalLine { indent, text })
        .collect();
    lines.reverse();
    lines
}

fn detect_human_only_security_phrase(combined_lower: &str) -> Option<&'static str> {
    // Collapse whitespace across terminal line wraps so wrapped phrases like
    // "your trust\ndecision will be saved." are always caught as defense-in-depth.
    let normalized = combined_lower
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    let login_phrases = [
        "sign in to",
        "sign in with",
        "log in to",
        "login required",
        "please log in",
        "please sign in",
        "enter your api key",
        "enter api key",
        "paste your api key",
        "paste api key",
        "authentication required",
        "open this url in your browser",
        "paste the authorization code",
        "choose a login method",
        "select login method",
        "请登录",
        "授权登录",
        "sudo password",
        "enter password",
        "enter passphrase",
        "keychain",
        "touch id",
    ];
    if login_phrases.iter().any(|p| normalized.contains(p)) {
        return Some("auth_or_credential_requires_human");
    }

    // Defense-in-depth: inside an active blocking dialog, ANY strong or weak directory-trust
    // signal MUST stay human-handled even if an upstream classifier mislabeled the modal as Choice.
    if DIRECTORY_TRUST_STRONG_PHRASES
        .iter()
        .chain(DIRECTORY_TRUST_WEAK_PHRASES.iter())
        .any(|p| normalized.contains(p))
    {
        return Some("directory_trust_requires_human");
    }

    if HOOK_PROMPT_PHRASES.iter().any(|p| normalized.contains(p)) {
        return Some("hook_requires_human");
    }

    let security_phrases = [
        "bypass permissions",
        "dangerously-skip-permissions",
        "disable sandbox",
        "security confirmation",
        "安全确认",
    ];
    if security_phrases.iter().any(|p| normalized.contains(p)) {
        return Some("security_confirmation_requires_human");
    }

    None
}

/// Maximum wrapped continuation lines allowed between two strictly consecutive numbered options
/// (`N` and `N + 1`) before refusing to bridge across them (fail-closed as `RequiresHuman`).
const MAX_WRAPPED_OPTION_CONTINUATIONS: usize = 4;

#[derive(Clone, Debug)]
struct NumberedOption {
    number: usize,
    has_cursor: bool,
}

#[derive(Clone, Debug)]
struct NumberedOptionGroup {
    options: Vec<NumberedOption>,
    start_idx: usize,
    end_idx: usize,
}

fn starts_with_menu_cursor(trimmed: &str) -> bool {
    trimmed.starts_with('›') || trimmed.starts_with('❯') || trimmed.starts_with('>')
}

fn is_box_or_rule_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with('╭')
        || trimmed.starts_with('╰')
        || trimmed.starts_with('┌')
        || trimmed.starts_with('└')
        || trimmed.starts_with('├')
        || trimmed.starts_with('┤')
        || trimmed.starts_with('─')
        || trimmed.starts_with('━')
        || trimmed.starts_with('═')
    {
        return true;
    }
    trimmed
        .chars()
        .all(|c| matches!(c, '-' | '_' | '=' | '─' | '━' | '═' | '·' | ' '))
}

fn is_menu_footer_hint(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("enter to confirm")
        || lower.contains("enter to select")
        || lower.contains("esc to cancel")
        || lower.contains("press enter")
        || lower.contains("use arrow keys")
        || lower.contains("↑/↓")
}

fn is_menu_hard_boundary(line: &ModalLine, base_opt_indent: usize) -> bool {
    let trimmed = line.text.as_str();
    if starts_with_menu_cursor(trimmed)
        || is_box_or_rule_line(trimmed)
        || is_menu_footer_hint(trimmed)
    {
        return true;
    }
    // An unindented / same-indent question line (`Do you want to ...?`) starts a new prompt
    // section rather than continuing a wrapped option label.
    if line.indent <= base_opt_indent && trimmed.ends_with('?') {
        return true;
    }
    false
}

fn parse_numbered_option_line(trimmed: &str) -> Option<NumberedOption> {
    let (has_cursor, rest) = if let Some(r) = trimmed
        .strip_prefix('›')
        .or_else(|| trimmed.strip_prefix('❯'))
        .or_else(|| trimmed.strip_prefix('>'))
    {
        (true, r.trim_start())
    } else if let Some(r) = trimmed.strip_prefix('•') {
        (false, r.trim_start())
    } else {
        (false, trimmed)
    };
    let bytes = rest.as_bytes();
    if bytes.len() >= 3
        && (b'1'..=b'9').contains(&bytes[0])
        && (bytes[1] == b'.' || bytes[1] == b')')
        && bytes[2] == b' '
        && !rest[3..].trim().is_empty()
    {
        Some(NumberedOption {
            number: (bytes[0] - b'0') as usize,
            has_cursor,
        })
    } else {
        None
    }
}

fn parse_structured_action_plans(
    relevant: &[ModalLine],
    combined_lower: &str,
) -> Result<Vec<ActionKeyPlan>, &'static str> {
    // 1. Extract the bottom-most contiguous strictly consecutive numbered option group (`>= 2`
    //    options), allowing up to `MAX_WRAPPED_OPTION_CONTINUATIONS` non-boundary wrapped lines
    //    between option `N` and option `N + 1` (e.g. long approval paths wrapped onto a second
    //    indented line before `❯ 3. No`).
    let mut current_group: Vec<NumberedOption> = Vec::new();
    let mut current_start_idx: usize = 0;
    let mut current_end_idx: usize = 0;
    let mut current_base_indent: usize = 0;
    let mut pending_continuations: usize = 0;
    let mut last_valid_group: Option<NumberedOptionGroup> = None;

    for (idx, line) in relevant.iter().enumerate() {
        if let Some(opt) = parse_numbered_option_line(&line.text) {
            let extends_current = !current_group.is_empty()
                && pending_continuations <= MAX_WRAPPED_OPTION_CONTINUATIONS
                && opt.number == current_group.last().map(|o| o.number + 1).unwrap_or(0);
            if extends_current {
                current_group.push(opt);
                current_end_idx = idx;
                pending_continuations = 0;
            } else {
                if current_group.len() >= 2 {
                    last_valid_group = Some(NumberedOptionGroup {
                        options: std::mem::take(&mut current_group),
                        start_idx: current_start_idx,
                        end_idx: current_end_idx,
                    });
                } else {
                    current_group.clear();
                }
                current_start_idx = idx;
                current_end_idx = idx;
                current_base_indent = line.indent;
                pending_continuations = 0;
                current_group.push(opt);
            }
        } else if !current_group.is_empty() {
            if is_menu_hard_boundary(line, current_base_indent)
                || pending_continuations >= MAX_WRAPPED_OPTION_CONTINUATIONS
            {
                if current_group.len() >= 2 {
                    last_valid_group = Some(NumberedOptionGroup {
                        options: std::mem::take(&mut current_group),
                        start_idx: current_start_idx,
                        end_idx: current_end_idx,
                    });
                } else {
                    current_group.clear();
                }
                pending_continuations = 0;
            } else {
                pending_continuations += 1;
            }
        }
    }
    if current_group.len() >= 2 {
        last_valid_group = Some(NumberedOptionGroup {
            options: current_group,
            start_idx: current_start_idx,
            end_idx: current_end_idx,
        });
    }

    if let Some(group) = last_valid_group {
        // Fail-closed invariant 1: option numbers MUST be strictly consecutive `1..=N`.
        // Partial / scrolled-off menus (e.g. `2. ...`, `3. ...`) MUST stay human-handled.
        let consecutive_from_one = group
            .options
            .iter()
            .enumerate()
            .all(|(i, o)| o.number == i + 1);
        if !consecutive_from_one {
            return Err("unstructured_prompt_layout");
        }

        // Fail-closed invariant 2: NO numbered option or cursor-prefixed menu item may appear
        // after `group.end_idx` (prevents silently dropping a trailing `❯ 3. No` or `❯ Other...`
        // and mis-keying a cursor menu as cursorless).
        for trailing in &relevant[group.end_idx + 1..] {
            if parse_numbered_option_line(&trailing.text).is_some()
                || starts_with_menu_cursor(&trailing.text)
            {
                return Err("unstructured_prompt_layout");
            }
        }

        let cursor_indices: Vec<usize> = group
            .options
            .iter()
            .enumerate()
            .filter(|(_, o)| o.has_cursor)
            .map(|(i, _)| i)
            .collect();
        if cursor_indices.len() > 1 {
            return Err("ambiguous_menu_cursor");
        }
        // Fail-closed invariant 3: if no numbered option holds the cursor, reject when the line
        // immediately preceding `1.` itself starts with a menu cursor (e.g. `❯ Custom` above `1.`).
        if cursor_indices.is_empty()
            && group.start_idx > 0
            && starts_with_menu_cursor(&relevant[group.start_idx - 1].text)
        {
            return Err("unstructured_prompt_layout");
        }

        let mut plans = Vec::with_capacity(group.options.len() + 1);
        if let Some(&cursor_idx) = cursor_indices.first() {
            for (idx, opt) in group.options.iter().enumerate() {
                let mut keys: Vec<String> = match idx.cmp(&cursor_idx) {
                    std::cmp::Ordering::Greater => {
                        vec!["down".to_string(); idx - cursor_idx]
                    }
                    std::cmp::Ordering::Less => vec!["up".to_string(); cursor_idx - idx],
                    std::cmp::Ordering::Equal => Vec::new(),
                };
                keys.push("enter".to_string());
                plans.push(ActionKeyPlan {
                    action: opt.number.to_string(),
                    keys,
                });
            }
        } else {
            for opt in &group.options {
                let digit = opt.number.to_string();
                plans.push(ActionKeyPlan {
                    action: digit.clone(),
                    keys: vec![digit, "enter".to_string()],
                });
            }
        }
        plans.push(ActionKeyPlan {
            action: "cancel".to_string(),
            keys: vec!["esc".to_string()],
        });
        return Ok(plans);
    }

    // Fail closed if a partial/broken cursor-numbered option appeared without forming a complete
    // menu (do not accidentally fall through to `[y/n]`).
    if relevant
        .iter()
        .any(|l| parse_numbered_option_line(&l.text).is_some_and(|o| o.has_cursor))
    {
        return Err("unstructured_prompt_layout");
    }

    // 2. Fallback: explicit inline `[y/n/a]` or `[y/n]` / `(y/n)` confirmation prompts.
    if combined_lower.contains("[y/n/a]")
        || combined_lower.contains("(y/n/a)")
        || combined_lower.contains("[y/n/always]")
    {
        return Ok(vec![
            ActionKeyPlan {
                action: "yes".to_string(),
                keys: vec!["y".to_string(), "enter".to_string()],
            },
            ActionKeyPlan {
                action: "no".to_string(),
                keys: vec!["n".to_string(), "enter".to_string()],
            },
            ActionKeyPlan {
                action: "always".to_string(),
                keys: vec!["a".to_string(), "enter".to_string()],
            },
            ActionKeyPlan {
                action: "cancel".to_string(),
                keys: vec!["esc".to_string()],
            },
        ]);
    }
    if combined_lower.contains("[y/n]") || combined_lower.contains("(y/n)") {
        return Ok(vec![
            ActionKeyPlan {
                action: "yes".to_string(),
                keys: vec!["y".to_string(), "enter".to_string()],
            },
            ActionKeyPlan {
                action: "no".to_string(),
                keys: vec!["n".to_string(), "enter".to_string()],
            },
            ActionKeyPlan {
                action: "cancel".to_string(),
                keys: vec!["esc".to_string()],
            },
        ]);
    }

    Err("unstructured_prompt_layout")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::assess_screen;

    #[test]
    fn numbered_approval_menu_with_cursor_computes_exact_navigation_keys() {
        let screen = concat!(
            "Do you want to run `cargo test`?\n",
            "› 1. Allow once\n",
            "  2. Allow for this session\n",
            "  3. Deny\n",
            "Enter to select · Esc to cancel\n"
        );
        let assess = assess_screen(screen);
        let DialogAnalysis::ParentAnswerable(parsed) =
            analyze_blocking_dialog(screen, &assess, "blocked")
        else {
            panic!("expected ParentAnswerable");
        };
        assert_eq!(parsed.prompt_kind, ScreenPromptKind::Approval);
        assert_eq!(parsed.allowed_actions, vec!["1", "2", "3", "cancel"]);
        assert_eq!(parsed.plan_keys_for_choice("1").unwrap(), vec!["enter"]);
        assert_eq!(
            parsed.plan_keys_for_choice("2").unwrap(),
            vec!["down", "enter"]
        );
        assert_eq!(
            parsed.plan_keys_for_choice("3").unwrap(),
            vec!["down", "down", "enter"]
        );
        assert_eq!(parsed.plan_keys_for_choice("cancel").unwrap(), vec!["esc"]);
        assert!(parsed.plan_keys_for_choice("4").is_err());
    }

    #[test]
    fn cursor_on_second_option_navigates_up_to_first_option() {
        let screen = concat!(
            "Do you want to run `git status`?\n",
            "  1. Allow once\n",
            "❯ 2. Deny\n"
        );
        let assess = assess_screen(screen);
        let DialogAnalysis::ParentAnswerable(parsed) =
            analyze_blocking_dialog(screen, &assess, "blocked")
        else {
            panic!("expected ParentAnswerable");
        };
        assert_eq!(
            parsed.plan_keys_for_choice("1").unwrap(),
            vec!["up", "enter"]
        );
        assert_eq!(parsed.plan_keys_for_choice("2").unwrap(), vec!["enter"]);
    }

    #[test]
    fn cursorless_numbered_menu_and_yn_prompts_produce_structured_keys() {
        let numbered = "Do you want to run command?\n1. Yes\n2. No\n";
        let a1 = assess_screen(numbered);
        let DialogAnalysis::ParentAnswerable(p1) =
            analyze_blocking_dialog(numbered, &a1, "blocked")
        else {
            panic!("expected cursorless numbered menu to be parent-answerable");
        };
        assert_eq!(p1.allowed_actions, vec!["1", "2", "cancel"]);
        assert_eq!(p1.plan_keys_for_choice("1").unwrap(), vec!["1", "enter"]);
        assert_eq!(p1.plan_keys_for_choice("2").unwrap(), vec!["2", "enter"]);

        let yna = "Do you want to run `npm test`? [y/n/a]\n";
        let a2 = assess_screen(yna);
        let DialogAnalysis::ParentAnswerable(p2) = analyze_blocking_dialog(yna, &a2, "blocked")
        else {
            panic!("expected [y/n/a] prompt to be parent-answerable");
        };
        assert_eq!(p2.allowed_actions, vec!["yes", "no", "always", "cancel"]);
        assert_eq!(p2.plan_keys_for_choice("yes").unwrap(), vec!["y", "enter"]);
        assert_eq!(p2.plan_keys_for_choice("no").unwrap(), vec!["n", "enter"]);
        assert_eq!(
            p2.plan_keys_for_choice("always").unwrap(),
            vec!["a", "enter"]
        );
        assert_eq!(p2.plan_keys_for_choice("cancel").unwrap(), vec!["esc"]);
    }

    #[test]
    fn human_only_dialogs_and_security_confirmations_never_qualify() {
        let cases = [
            "Please sign in to continue.\n› 1. Browser login\n  2. Cancel\n",
            "Do you trust the files in this folder?\n› 1. Yes, proceed\n  2. No\n",
            "Pre-tool hook blocked execution.\n› 1. Retry\n  2. Cancel\n",
            "Security confirmation: bypass permissions for this session?\n› 1. Allow once\n  2. Deny\n",
            "Do you want to proceed? Enter sudo password:\n› 1. Allow once\n  2. Deny\n",
        ];
        for screen in cases {
            let assess = assess_screen(screen);
            let res = analyze_blocking_dialog(screen, &assess, "blocked");
            assert!(
                matches!(res, DialogAnalysis::RequiresHuman { .. }),
                "expected RequiresHuman for screen={screen:?}, got {res:?}"
            );
        }

        // Unstructured approval without numbered options or [y/n] fails closed!
        let unstructured = "Permission required: approve tool execution.\n";
        let assess = assess_screen(unstructured);
        assert!(matches!(
            analyze_blocking_dialog(unstructured, &assess, "blocked"),
            DialogAnalysis::RequiresHuman {
                reason: "unstructured_prompt_layout",
                ..
            }
        ));
    }

    #[test]
    fn canonical_material_distinguishes_redacted_summary_collisions_and_cursor_moves() {
        let s1 = "Do you want to run `deploy --env=staging --token=ALPHA`?\n› 1. Allow once\n  2. Deny\n";
        let s2 =
            "Do you want to run `deploy --env=prod --token=BETA`?\n› 1. Allow once\n  2. Deny\n";
        let s3 = "Do you want to run `deploy --env=staging --token=ALPHA`?\n  1. Allow once\n› 2. Deny\n";

        let DialogAnalysis::ParentAnswerable(p1) =
            analyze_blocking_dialog(s1, &assess_screen(s1), "blocked")
        else {
            panic!("p1");
        };
        let DialogAnalysis::ParentAnswerable(p2) =
            analyze_blocking_dialog(s2, &assess_screen(s2), "blocked")
        else {
            panic!("p2");
        };
        let DialogAnalysis::ParentAnswerable(p3) =
            analyze_blocking_dialog(s3, &assess_screen(s3), "blocked")
        else {
            panic!("p3");
        };
        assert_ne!(p1.canonical_material, p2.canonical_material);
        assert_ne!(p1.canonical_material, p3.canonical_material);
    }

    #[test]
    fn choice_normalization_accepts_structured_tokens_and_never_echoes_bad_input() {
        assert_eq!(normalize_structured_choice(" 1 ").unwrap(), "1");
        assert_eq!(normalize_structured_choice("Y").unwrap(), "yes");
        assert_eq!(normalize_structured_choice("No").unwrap(), "no");
        assert_eq!(normalize_structured_choice("a").unwrap(), "always");
        assert_eq!(normalize_structured_choice("ESC").unwrap(), "cancel");
        assert_eq!(normalize_structured_choice("escape").unwrap(), "cancel");

        let canary = "SECRET_BAD_CHOICE_CANARY_999";
        let err = normalize_structured_choice(canary).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(
            !err.message.contains(canary),
            "rejected raw choice input MUST NEVER be echoed into error message"
        );
        assert!(normalize_structured_choice("ctrl+c").is_err());
        assert!(normalize_structured_choice("0").is_err());
        assert!(normalize_structured_choice("").is_err());
    }

    #[test]
    fn scrolled_older_menu_does_not_pollute_active_bottom_menu() {
        let screen = concat!(
            "Previous prompt:\n",
            "1. Old allow\n",
            "2. Old deny\n",
            "Output line...\n",
            "Do you want to run `cargo clippy`?\n",
            "› 1. Allow once\n",
            "  2. Allow for this session\n",
            "  3. Deny\n"
        );
        let assess = assess_screen(screen);
        let DialogAnalysis::ParentAnswerable(parsed) =
            analyze_blocking_dialog(screen, &assess, "blocked")
        else {
            panic!("expected ParentAnswerable");
        };
        assert_eq!(parsed.allowed_actions, vec!["1", "2", "3", "cancel"]);
        assert_eq!(parsed.plan_keys_for_choice("1").unwrap(), vec!["enter"]);
        assert_eq!(
            parsed.plan_keys_for_choice("3").unwrap(),
            vec!["down", "down", "enter"]
        );
    }

    #[test]
    fn wrapped_multiline_option_preserves_trailing_cursor_and_computes_up_navigation() {
        let screen = concat!(
            "Do you want to make this edit to README.md?\n",
            "  1. Yes\n",
            "  2. Yes, and don't ask again for edits in\n",
            "     /tmp/repo/subdir\n",
            "❯ 3. No\n",
            "Enter to confirm · Esc to cancel\n"
        );
        let assess = assess_screen(screen);
        let DialogAnalysis::ParentAnswerable(parsed) =
            analyze_blocking_dialog(screen, &assess, "blocked")
        else {
            panic!("expected wrapped multiline option menu to be ParentAnswerable");
        };
        assert_eq!(parsed.prompt_kind, ScreenPromptKind::Choice);
        assert_eq!(parsed.allowed_actions, vec!["1", "2", "3", "cancel"]);
        assert_eq!(
            parsed.plan_keys_for_choice("1").unwrap(),
            vec!["up", "up", "enter"]
        );
        assert_eq!(
            parsed.plan_keys_for_choice("2").unwrap(),
            vec!["up", "enter"]
        );
        assert_eq!(parsed.plan_keys_for_choice("3").unwrap(), vec!["enter"]);
        assert_eq!(parsed.plan_keys_for_choice("cancel").unwrap(), vec!["esc"]);

        // Also verify wrapped final option text stays intact.
        let wrapped_last = concat!(
            "Do you want to run `git commit`?\n",
            "❯ 1. Yes\n",
            "  2. No, and tell Claude what to do\n",
            "     differently (esc)\n",
            "Enter to confirm · Esc to cancel\n"
        );
        let DialogAnalysis::ParentAnswerable(p_last) =
            analyze_blocking_dialog(wrapped_last, &assess_screen(wrapped_last), "blocked")
        else {
            panic!("expected wrapped final option menu to be ParentAnswerable");
        };
        assert_eq!(p_last.allowed_actions, vec!["1", "2", "cancel"]);
        assert_eq!(p_last.plan_keys_for_choice("1").unwrap(), vec!["enter"]);
        assert_eq!(
            p_last.plan_keys_for_choice("2").unwrap(),
            vec!["down", "enter"]
        );
    }

    #[test]
    fn unparseable_excessively_wrapped_or_partial_menus_fail_closed_as_requires_human() {
        // 1. Excessively wrapped (> 4 continuation lines) before `❯ 3. No`: MUST fail closed,
        //    NEVER silently drop `❯ 3. No` and mis-key `[1, 2]` as cursorless!
        let too_many_wraps = concat!(
            "Do you want to make this edit to README.md?\n",
            "  1. Yes\n",
            "  2. Yes, and don't ask again for edits in\n",
            "     line-1\n",
            "     line-2\n",
            "     line-3\n",
            "     line-4\n",
            "     line-5\n",
            "❯ 3. No\n",
            "Enter to confirm · Esc to cancel\n"
        );
        assert!(matches!(
            analyze_blocking_dialog(too_many_wraps, &assess_screen(too_many_wraps), "blocked"),
            DialogAnalysis::RequiresHuman {
                reason: "unstructured_prompt_layout",
                ..
            }
        ));

        // 2. Non-numbered cursor item after numbered options (`❯ Other...`): MUST fail closed.
        let trailing_cursor = concat!(
            "Do you want to run `cargo test`?\n",
            "  1. Allow once\n",
            "  2. Allow for this session\n",
            "❯ Other (type custom response)\n"
        );
        assert!(matches!(
            analyze_blocking_dialog(trailing_cursor, &assess_screen(trailing_cursor), "blocked"),
            DialogAnalysis::RequiresHuman {
                reason: "unstructured_prompt_layout",
                ..
            }
        ));

        // 3. Partial scrolled-off menu starting at `2.` instead of `1.`: MUST fail closed.
        let non_one_based = concat!(
            "Do you want to run `cargo test`?\n",
            "  2. Allow for this session\n",
            "❯ 3. Deny\n"
        );
        assert!(matches!(
            analyze_blocking_dialog(non_one_based, &assess_screen(non_one_based), "blocked"),
            DialogAnalysis::RequiresHuman {
                reason: "unstructured_prompt_layout",
                ..
            }
        ));

        // 4. Non-consecutive numbering (`1.` then `3.` skipping `2.`): MUST fail closed.
        let skipped_number = concat!(
            "Do you want to run `cargo test`?\n",
            "  1. Allow once\n",
            "❯ 3. Deny\n"
        );
        assert!(matches!(
            analyze_blocking_dialog(skipped_number, &assess_screen(skipped_number), "blocked"),
            DialogAnalysis::RequiresHuman {
                reason: "unstructured_prompt_layout",
                ..
            }
        ));

        // 5. Non-numbered cursor right above cursorless options: MUST fail closed.
        let leading_cursor = concat!(
            "Do you want to run `cargo test`?\n",
            "❯ Custom option\n",
            "  1. Allow once\n",
            "  2. Deny\n"
        );
        assert!(matches!(
            analyze_blocking_dialog(leading_cursor, &assess_screen(leading_cursor), "blocked"),
            DialogAnalysis::RequiresHuman {
                reason: "unstructured_prompt_layout",
                ..
            }
        ));
    }

    #[test]
    fn codex_0177_folder_access_trust_dialog_requires_human_including_defense_in_depth() {
        let live_codex_trust = concat!(
            "  Folder access\n",
            "  /workspace/untrusted-git\n",
            "\n",
            "  Trust this folder? Codex can read, edit, and run files here, subject to your permission settings. Folder settings\n",
            "  can run code automatically, even without a model request. Continue only if you trust these files. Your trust\n",
            "  decision will be saved.\n",
            "\n",
            "› 1. Trust and continue\n",
            "  2. Back to Agent Command Center\n",
            "\n",
            "  enter continue · esc back · ⌃c quit\n"
        );
        let assess = assess_screen(live_codex_trust);
        assert_eq!(assess.prompt_kind, ScreenPromptKind::DirectoryTrust);
        assert_eq!(
            analyze_blocking_dialog(live_codex_trust, &assess, "blocked"),
            DialogAnalysis::RequiresHuman {
                kind: ScreenPromptKind::DirectoryTrust,
                reason: "directory_trust_requires_human",
            }
        );

        // Defense-in-depth: even if an upstream classifier mislabeled this modal as `Choice`,
        // `answer::analyze_blocking_dialog` MUST still refuse parent answering!
        let misclassified_choice = ScreenAssessment {
            input_state: crate::screen::InputState::Unknown,
            prompt_kind: ScreenPromptKind::Choice,
            has_placeholder: false,
            multiline_draft: false,
            recognizable: true,
            active_work: false,
        };
        assert_eq!(
            analyze_blocking_dialog(live_codex_trust, &misclassified_choice, "blocked"),
            DialogAnalysis::RequiresHuman {
                kind: ScreenPromptKind::Choice,
                reason: "directory_trust_requires_human",
            }
        );

        // Wrapped-line phrase across newline must also trip defense-in-depth.
        let wrapped_trust = "  Your trust\n  decision will be saved.\n› 1. Continue\n  2. Back\n";
        assert_eq!(
            analyze_blocking_dialog(wrapped_trust, &misclassified_choice, "blocked"),
            DialogAnalysis::RequiresHuman {
                kind: ScreenPromptKind::Choice,
                reason: "directory_trust_requires_human",
            }
        );

        // Weak-title-only truncated modal misclassified as Choice MUST STILL be blocked by
        // `answer.rs`'s independent human-only defense (NEVER issue a dangerous `prompt_id`!).
        let weak_title_truncated = "  Folder access\n› 1. Continue\n  2. Back\n";
        assert_eq!(
            analyze_blocking_dialog(weak_title_truncated, &misclassified_choice, "blocked"),
            DialogAnalysis::RequiresHuman {
                kind: ScreenPromptKind::Choice,
                reason: "directory_trust_requires_human",
            }
        );
    }

    #[test]
    fn m4_restricted_text_normalization_and_dialog_classification_are_strict() {
        assert_eq!(
            normalize_restricted_prompt_text("staging-env-01", 64).unwrap(),
            "staging-env-01"
        );
        let canary = "SECRET_BAD_TEXT_CANARY_M4";
        for bad in [
            "",
            "   ",
            &format!("{canary}\nrm -rf /"),
            &format!("{canary}\x1b[31m"),
            &format!("{canary}\tbad"),
            &"x".repeat(65),
        ] {
            let err = normalize_restricted_prompt_text(bad, 64).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument);
            assert!(
                !err.message.contains(canary),
                "rejected prompt_text MUST NEVER echo canary"
            );
        }

        // Recognized non-security text-input modal advertises text_constraint + cancel.
        let text_modal =
            "Provide feedback for the next step:\n> \nEnter to submit · Esc to cancel\n";
        let assess_txt = assess_screen(text_modal);
        assert_eq!(assess_txt.prompt_kind, ScreenPromptKind::Choice);
        let DialogAnalysis::ParentAnswerable(parsed_txt) =
            analyze_blocking_dialog(text_modal, &assess_txt, "blocked")
        else {
            panic!("expected ParentAnswerable for non-security text modal");
        };
        assert_eq!(parsed_txt.allowed_actions, vec!["cancel"]);
        let tc = parsed_txt
            .text_constraint
            .as_ref()
            .expect("text modal must carry text_constraint");
        assert_eq!(tc.max_bytes, RESTRICTED_TEXT_MAX_BYTES_DEFAULT);
        assert_eq!(tc.policy_id, "single_line_no_control");

        // Choice-only prompt MUST have text_constraint == None!
        let choice_modal = "Do you want to run `cargo test`?\n› 1. Allow once\n  2. Deny\n";
        let DialogAnalysis::ParentAnswerable(parsed_choice) =
            analyze_blocking_dialog(choice_modal, &assess_screen(choice_modal), "blocked")
        else {
            panic!("expected ParentAnswerable");
        };
        assert!(parsed_choice.text_constraint.is_none());

        // Security / secret / password text prompts MUST stay RequiresHuman!
        for sec in [
            "Enter password to continue:\n> \nEnter to submit · Esc to cancel\n",
            "Enter your API key:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback secret token:\n> \nEnter to submit · Esc to cancel\n",
        ] {
            let res = analyze_blocking_dialog(sec, &assess_screen(sec), "blocked");
            assert!(
                matches!(res, DialogAnalysis::RequiresHuman { .. }),
                "sensitive text prompt must remain RequiresHuman: {sec:?} -> {res:?}"
            );
        }
    }

    #[test]
    fn s_sm1_unified_sensitive_text_phrases_block_text_modals_without_breaking_approvals() {
        let forced_choice = ScreenAssessment {
            input_state: crate::screen::InputState::Unknown,
            prompt_kind: ScreenPromptKind::Choice,
            has_placeholder: false,
            multiline_draft: false,
            recognizable: true,
            active_work: false,
        };

        // Every sensitive text cue (including `sudo`, `API KEY`, wrapped `api\nkey`,
        // `private key`, `password`, `OTP`) MUST stay RequiresHuman both via normal `assess_screen`
        // AND via defense-in-depth when upstream forces `ScreenPromptKind::Choice`.
        for sec in [
            "Provide feedback for sudo escalation:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with API KEY:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with api\nkey:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with private key:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback password:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback OTP:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with API_KEY:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with aws_access_key_id:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with client-secret:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with secret:key:\n> \nEnter to submit · Esc to cancel\n",
            "请输入密码：\n> \nEnter to submit · Esc to cancel\n",
            "请输入访问密钥：\n> \nEnter to submit · Esc to cancel\n",
            "请输入口令：\n> \nEnter to submit · Esc to cancel\n",
            "请输入验证码：\n> \nEnter to submit · Esc to cancel\n",
        ] {
            let res_normal = analyze_blocking_dialog(sec, &assess_screen(sec), "blocked");
            assert!(
                matches!(res_normal, DialogAnalysis::RequiresHuman { .. }),
                "normal assess must require human for {sec:?}, got {res_normal:?}"
            );
            let res_forced = analyze_blocking_dialog(sec, &forced_choice, "blocked");
            assert_eq!(
                res_forced,
                DialogAnalysis::RequiresHuman {
                    kind: ScreenPromptKind::Choice,
                    reason: "auth_or_credential_requires_human",
                },
                "defense-in-depth must require human for {sec:?}"
            );
        }

        // Normal non-security feedback text modal stays ParentAnswerable with text_constraint.
        let normal_feedback =
            "Provide feedback for the next step:\n> \nEnter to submit · Esc to cancel\n";
        let DialogAnalysis::ParentAnswerable(parsed_fb) =
            analyze_blocking_dialog(normal_feedback, &assess_screen(normal_feedback), "blocked")
        else {
            panic!("normal feedback modal should be ParentAnswerable");
        };
        assert!(parsed_fb.text_constraint.is_some());

        // Ordinary structured command approval boxes containing `sudo`, `api key`, or `token`
        // remain ParentAnswerable choice-only (text_constraint == None), never false-positived!
        for approval in [
            "Do you want to run `sudo cargo test`?\n› 1. Allow once\n  2. Deny\n",
            "Do you want to run `deploy --env=staging --token=ALPHA`?\n› 1. Allow once\n  2. Deny\n",
            "Do you want to run `curl -H 'api key header'`?\n› 1. Allow once\n  2. Deny\n",
        ] {
            let DialogAnalysis::ParentAnswerable(parsed_app) =
                analyze_blocking_dialog(approval, &assess_screen(approval), "blocked")
            else {
                panic!("structured approval must stay ParentAnswerable: {approval:?}");
            };
            assert_eq!(parsed_app.prompt_kind, ScreenPromptKind::Approval);
            assert!(parsed_app.text_constraint.is_none());
            assert_eq!(parsed_app.allowed_actions, vec!["1", "2", "cancel"]);
        }
    }
}
