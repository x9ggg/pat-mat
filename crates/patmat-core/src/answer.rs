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
use crate::screen::{ScreenAssessment, ScreenPromptKind, strip_ansi_to_plain_lines};

/// Strict allowlist of host key names that daemon-synthesized structured dialog actions may emit
/// (`herdr agent send-keys` and `hc keys` both support these canonical names, with `esc` as the
/// shared Escape key).
pub const ALLOWED_DIALOG_KEY_NAMES: &[&str] = &[
    "up", "down", "enter", "esc", "y", "n", "a", "1", "2", "3", "4", "5", "6", "7", "8", "9",
];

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
    /// Canonical unredacted modal bytes hashed in Daemon RAM (SHA-256) to prevent redacted-summary
    /// collisions or prompt drift between `peek` and `answer`.
    pub canonical_material: Vec<u8>,
    action_plans: Vec<ActionKeyPlan>,
}

impl ParsedAnswerableDialog {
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

    let combined_lower = relevant.join("\n").to_ascii_lowercase();
    if let Some(reason) = detect_human_only_security_phrase(&combined_lower) {
        return DialogAnalysis::RequiresHuman { kind, reason };
    }

    let action_plans = match parse_structured_action_plans(&relevant, &combined_lower) {
        Ok(plans) => plans,
        Err(reason) => {
            return DialogAnalysis::RequiresHuman { kind, reason };
        }
    };

    let allowed_actions: Vec<String> = action_plans.iter().map(|p| p.action.clone()).collect();
    let mut canonical_material = Vec::with_capacity(combined_lower.len() + 64);
    canonical_material.extend_from_slice(kind.as_str().as_bytes());
    canonical_material.push(0x1f);
    canonical_material.extend_from_slice(allowed_actions.join(",").as_bytes());
    canonical_material.push(0x1f);
    for (idx, line) in relevant.iter().enumerate() {
        if idx > 0 {
            canonical_material.push(b'\n');
        }
        canonical_material.extend_from_slice(line.as_bytes());
    }

    DialogAnalysis::ParentAnswerable(ParsedAnswerableDialog {
        prompt_kind: kind,
        allowed_actions,
        canonical_material,
        action_plans,
    })
}

/// Extract the bottom-most 20 non-blank ANSI-stripped lines in top-to-bottom order (matching
/// `screen::detect_blocking_prompt`).
fn bottom_modal_lines(raw_ansi: &str) -> Vec<String> {
    let mut lines: Vec<String> = strip_ansi_to_plain_lines(raw_ansi)
        .into_iter()
        .rev()
        .filter(|l| !l.is_empty())
        .take(20)
        .collect();
    lines.reverse();
    lines
}

fn detect_human_only_security_phrase(combined_lower: &str) -> Option<&'static str> {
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
    if login_phrases.iter().any(|p| combined_lower.contains(p)) {
        return Some("auth_or_credential_requires_human");
    }

    let trust_phrases = [
        "do you trust the files in this folder",
        "do you trust this folder",
        "trust this directory",
        "trust the files in this",
        "trust this workspace",
        "trust this project",
        "yes, trust this",
        "信任此目录",
        "信任该目录",
        "信任此文件夹",
    ];
    if trust_phrases.iter().any(|p| combined_lower.contains(p)) {
        return Some("directory_trust_requires_human");
    }

    let hook_phrases = [
        "pre-tool hook",
        "post-tool hook",
        "hook blocked",
        "hook failed",
        "waiting for hook",
        "hook confirmation",
        "approve hook",
        "allow this hook",
    ];
    if hook_phrases.iter().any(|p| combined_lower.contains(p)) {
        return Some("hook_requires_human");
    }

    let security_phrases = [
        "bypass permissions",
        "dangerously-skip-permissions",
        "disable sandbox",
        "security confirmation",
        "安全确认",
    ];
    if security_phrases.iter().any(|p| combined_lower.contains(p)) {
        return Some("security_confirmation_requires_human");
    }

    None
}

#[derive(Clone, Debug)]
struct NumberedOption {
    number: usize,
    has_cursor: bool,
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
    relevant: &[String],
    combined_lower: &str,
) -> Result<Vec<ActionKeyPlan>, &'static str> {
    // 1. Extract the bottom-most contiguous numbered option group (`>= 2` distinct digits 1..=9).
    let mut current_group: Vec<NumberedOption> = Vec::new();
    let mut last_valid_group: Vec<NumberedOption> = Vec::new();

    for line in relevant {
        if let Some(opt) = parse_numbered_option_line(line) {
            let duplicate = current_group.iter().any(|o| o.number == opt.number);
            if duplicate {
                if current_group.len() >= 2 {
                    last_valid_group = std::mem::take(&mut current_group);
                } else {
                    current_group.clear();
                }
            }
            current_group.push(opt);
        } else if current_group.len() >= 2 {
            last_valid_group = std::mem::take(&mut current_group);
        } else {
            current_group.clear();
        }
    }
    if current_group.len() >= 2 {
        last_valid_group = current_group;
    }

    if last_valid_group.len() >= 2 {
        let cursor_indices: Vec<usize> = last_valid_group
            .iter()
            .enumerate()
            .filter(|(_, o)| o.has_cursor)
            .map(|(i, _)| i)
            .collect();
        if cursor_indices.len() > 1 {
            return Err("ambiguous_menu_cursor");
        }

        let mut plans = Vec::with_capacity(last_valid_group.len() + 1);
        if let Some(&cursor_idx) = cursor_indices.first() {
            for (idx, opt) in last_valid_group.iter().enumerate() {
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
            for opt in &last_valid_group {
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
}
