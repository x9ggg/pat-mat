//! Pure domain logic for sub-agent compact progress projections and bounded read-only `peek`
//! screen extraction (Phase 2 Issue #28).
//!
//! Security & zero-persistence invariants:
//! - Compact progress labels (`card_projections.label`, `herdr` tokens, `hc` labels) are strictly
//!   constructed from bounded turn numbers and an explicit allowlist of status literals; raw or
//!   redacted terminal output can NEVER enter a persisted projection label.
//! - Ephemeral screen extraction strips ANSI styling and enforces strict line + byte caps strictly
//!   in memory for authorized parent `peek` responses only.

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, PatmatError};
use crate::evidence::{ManagedTurnOutcome, ManagedTurnState};
use crate::screen::{
    DIRECTORY_TRUST_STRONG_PHRASES, ScreenAssessment, ScreenPromptKind,
    is_directory_trust_weak_title,
};

/// Default tail line count for `patmat peek <child>` / MCP `peek`.
pub const PEEK_DEFAULT_LINES: usize = 30;
/// Minimum valid `--lines` count for `peek`.
pub const PEEK_MIN_LINES: usize = 1;
/// Hard upper bound for `--lines` in `peek`.
pub const PEEK_MAX_LINES: usize = 200;
/// Maximum total UTF-8 byte budget for ephemeral `peek` preview lines.
pub const PEEK_MAX_BYTES: usize = 32 * 1024;
/// Maximum byte length of a persisted compact `card_projections.label`.
pub const MAX_PROJECTION_LABEL_BYTES: usize = 96;

/// Canonical `herdr` token keys projected one-way by the daemon (`--source patmat`).
pub const HERDR_PROGRESS_TOKEN_KEYS: &[&str] = &[
    "instance_id",
    "turn",
    "progress_rev",
    "progress_at",
    "progress",
    "turn_state",
    "waiting_on",
    "turn_started_at",
];

/// Canonical `hc` label keys projected one-way by the daemon (`patmat.*`).
pub const HC_PROGRESS_LABEL_KEYS: &[&str] = &[
    "patmat.instance_id",
    "patmat.turn",
    "patmat.progress_rev",
    "patmat.progress_at",
    "patmat.progress",
    "patmat.turn_state",
    "patmat.waiting_on",
    "patmat.turn_started_at",
];

/// Who or what a sub-agent is currently waiting on (shared by `who --mine`, `peek`, and cards).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitingOn {
    #[default]
    None,
    Child,
    Parent,
    User,
}

impl WaitingOn {
    pub fn as_str(self) -> &'static str {
        match self {
            WaitingOn::None => "none",
            WaitingOn::Child => "child",
            WaitingOn::Parent => "parent",
            WaitingOn::User => "user",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "none" => Some(WaitingOn::None),
            "child" => Some(WaitingOn::Child),
            "parent" => Some(WaitingOn::Parent),
            "user" => Some(WaitingOn::User),
            _ => None,
        }
    }
}

impl std::fmt::Display for WaitingOn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Derive the canonical waiting target from normalized host status, managed turn state, and
/// optional in-memory blocking prompt classification.
pub fn derive_waiting_on(
    host_status: &str,
    turn_state: Option<ManagedTurnState>,
    prompt_kind: Option<ScreenPromptKind>,
) -> WaitingOn {
    match turn_state {
        Some(ManagedTurnState::Closed) => return WaitingOn::None,
        Some(ManagedTurnState::Stopping) => return WaitingOn::Child,
        Some(ManagedTurnState::Active) | Some(ManagedTurnState::AwaitingReply) | None => {}
    }
    if let Some(pk) = prompt_kind {
        match pk {
            ScreenPromptKind::Login | ScreenPromptKind::DirectoryTrust | ScreenPromptKind::Hook => {
                return WaitingOn::User;
            }
            ScreenPromptKind::Approval | ScreenPromptKind::Choice | ScreenPromptKind::Update => {
                return WaitingOn::Parent;
            }
            ScreenPromptKind::None => {}
        }
    }
    if host_status == "blocked" {
        return WaitingOn::User;
    }
    match turn_state {
        Some(ManagedTurnState::Active) | Some(ManagedTurnState::Stopping) => WaitingOn::Child,
        Some(ManagedTurnState::AwaitingReply) => WaitingOn::Parent,
        Some(ManagedTurnState::Closed) | None => WaitingOn::None,
    }
}

/// Strict allowlist of compact progress status clauses permitted in `card_projections.label`.
const ALLOWED_PROJECTION_STATUS_CLAUSES: &[&str] = &[
    "active",
    "working",
    "awaiting_reply",
    "stopping",
    "closed",
    "answered",
    "clarification",
    "refused",
    "interrupted",
    "exited",
    "abandoned",
    "auto_failed",
    "ready",
    "idle",
    "done",
    "starting",
    "unknown",
    "blocked",
    "blocked (approval)",
    "blocked (trust)",
    "blocked (login)",
    "blocked (hook)",
    "blocked (update)",
    "blocked (choice)",
];

fn blocked_clause(
    host_status: &str,
    prompt_kind: Option<ScreenPromptKind>,
) -> Option<&'static str> {
    match prompt_kind {
        Some(ScreenPromptKind::Approval) => Some("blocked (approval)"),
        Some(ScreenPromptKind::DirectoryTrust) => Some("blocked (trust)"),
        Some(ScreenPromptKind::Login) => Some("blocked (login)"),
        Some(ScreenPromptKind::Hook) => Some("blocked (hook)"),
        Some(ScreenPromptKind::Update) => Some("blocked (update)"),
        Some(ScreenPromptKind::Choice) => Some("blocked (choice)"),
        None | Some(ScreenPromptKind::None) => {
            if host_status == "blocked" {
                Some("blocked")
            } else {
                None
            }
        }
    }
}

/// Build a compact, strictly screen-text-free progress label for `card_projections.label`,
/// `herdr` sidebar `$progress`, and `hc` `patmat.progress`.
pub fn format_compact_progress_label(
    turn: i64,
    turn_state: Option<ManagedTurnState>,
    terminal_outcome: Option<ManagedTurnOutcome>,
    host_status: &str,
    prompt_kind: Option<ScreenPromptKind>,
) -> String {
    let blocked = blocked_clause(host_status, prompt_kind);
    if turn > 0 {
        let clause = if matches!(
            turn_state,
            Some(ManagedTurnState::Stopping | ManagedTurnState::Closed)
        ) {
            match (turn_state, terminal_outcome) {
                (Some(ManagedTurnState::Stopping), _) => "stopping",
                (Some(ManagedTurnState::Closed), Some(outcome)) => outcome.as_str(),
                (Some(ManagedTurnState::Closed), None) => "closed",
                _ => "unknown",
            }
        } else if let Some(b) = blocked {
            b
        } else {
            match (turn_state, terminal_outcome) {
                (Some(ManagedTurnState::Active), _) => {
                    if host_status == "working" {
                        "working"
                    } else {
                        "active"
                    }
                }
                (Some(ManagedTurnState::AwaitingReply), _) => "awaiting_reply",
                (Some(ManagedTurnState::Stopping), _) => "stopping",
                (Some(ManagedTurnState::Closed), Some(outcome)) => outcome.as_str(),
                (Some(ManagedTurnState::Closed), None) => "closed",
                (None, _) => match host_status {
                    "working" => "working",
                    "idle" => "idle",
                    "done" => "done",
                    "blocked" => "blocked",
                    _ => "unknown",
                },
            }
        };
        format!("T{turn} · {clause}")
    } else if let Some(b) = blocked {
        b.to_string()
    } else {
        match host_status {
            "working" => "working".to_string(),
            "idle" | "done" => "ready".to_string(),
            _ => "starting".to_string(),
        }
    }
}

/// Validate that a `card_projections.label` string strictly adheres to the compact structural
/// progress allowlist (guaranteeing raw or redacted screen excerpts can NEVER be persisted).
pub fn validate_projection_label(label: &str) -> Result<(), PatmatError> {
    if label.is_empty()
        || label.len() > MAX_PROJECTION_LABEL_BYTES
        || label.contains('\n')
        || label.contains('\r')
        || label.contains('\0')
        || label.contains('\x1b')
        || label.chars().any(char::is_control)
    {
        return Err(PatmatError::new(
            ErrorCode::StoreFailure,
            "refusing to persist non-compact or control-bearing card_projections.label",
        )
        .with_stage("store"));
    }

    let clause = if let Some(rest) = label.strip_prefix('T') {
        let Some((digits, tail)) = rest.split_once(" · ") else {
            return Err(PatmatError::new(
                ErrorCode::StoreFailure,
                "refusing to persist malformed turn prefix in card_projections.label",
            )
            .with_stage("store"));
        };
        if digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || digits.parse::<i64>().map_or(true, |n| n <= 0)
        {
            return Err(PatmatError::new(
                ErrorCode::StoreFailure,
                "refusing to persist invalid turn number in card_projections.label",
            )
            .with_stage("store"));
        }
        tail
    } else {
        label
    };

    if !ALLOWED_PROJECTION_STATUS_CLAUSES.contains(&clause) {
        return Err(PatmatError::new(
            ErrorCode::StoreFailure,
            "refusing to persist non-allowlisted clause in card_projections.label",
        )
        .with_stage("store"));
    }
    Ok(())
}

/// Format an elapsed duration in milliseconds into a compact human-readable token (`12s`, `3m4s`, `1h2m`).
pub fn format_elapsed_compact(elapsed_ms: i64) -> String {
    if elapsed_ms <= 0 {
        return "0s".to_string();
    }
    let secs = elapsed_ms / 1000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let mins = secs / 60;
        let rem_secs = secs % 60;
        format!("{mins}m{rem_secs}s")
    } else {
        let hrs = secs / 3600;
        let rem_mins = (secs % 3600) / 60;
        format!("{hrs}h{rem_mins}m")
    }
}

/// Validate a `peek` `--lines` request against `PEEK_MIN_LINES..=PEEK_MAX_LINES`.
pub fn validate_peek_lines(lines: Option<usize>) -> Result<usize, PatmatError> {
    let requested = lines.unwrap_or(PEEK_DEFAULT_LINES);
    if !(PEEK_MIN_LINES..=PEEK_MAX_LINES).contains(&requested) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "peek --lines must be between {PEEK_MIN_LINES} and {PEEK_MAX_LINES} (got {requested})"
            ),
        )
        .with_stage("input"));
    }
    Ok(requested)
}

/// Pure structural blocking-location extraction result (used by `peek` and reserved for `#30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedBlockingLocation {
    pub kind: ScreenPromptKind,
    pub requires_human: bool,
    pub parent_answerable: bool,
    pub line_start: Option<usize>,
    pub line_end: Option<usize>,
    pub location: String,
}

/// Bounded in-memory screen extraction result for `peek`. Intentionally does NOT implement
/// `Serialize` so callers must map it explicitly into ephemeral response envelopes only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeekScreenExtraction {
    pub lines: Vec<String>,
    pub total_lines: usize,
    pub truncated: bool,
    pub blocking: Option<ExtractedBlockingLocation>,
}

/// Strip ANSI escape sequences from a single line while preserving readable leading indentation
/// and expanding tabs to spaces (scrubbing stray control chars).
fn sanitize_display_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some('P' | '_' | '^' | 'X') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(c) if (' '..='~').contains(&c) => {
                    chars.next();
                    if (' '..='/').contains(&c) {
                        for next_c in chars.by_ref() {
                            if ('0'..='~').contains(&next_c) {
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
        } else if ch == '\u{009b}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else if ch == '\u{009d}' {
            for c in chars.by_ref() {
                if c == '\x07' || c == '\u{009c}' {
                    break;
                }
            }
        } else if ch == '\t' {
            out.push_str("  ");
        } else if ch == '\r' || ch.is_control() {
            // Strip CR and stray control bytes.
        } else {
            out.push(ch);
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn clamp_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes <= 3 {
        return ".".repeat(max_bytes);
    }
    let limit = max_bytes - 3;
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > limit {
            break;
        }
        end = next;
    }
    format!("{}...", &s[..end])
}

fn line_matches_prompt_kind(line_lc: &str, trimmed: &str, kind: ScreenPromptKind) -> bool {
    let is_choice = {
        let rest = trimmed
            .strip_prefix('›')
            .or_else(|| trimmed.strip_prefix('❯'))
            .or_else(|| trimmed.strip_prefix('>'))
            .or_else(|| trimmed.strip_prefix('•'))
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let b = rest.as_bytes();
        b.len() >= 3 && b[0].is_ascii_digit() && (b[1] == b'.' || b[1] == b')') && b[2] == b' '
    };
    let is_nav = [
        "enter to select",
        "enter to confirm",
        "enter continue",
        "use arrow keys",
        "↑/↓",
        "up/down to navigate",
        "esc to cancel",
    ]
    .iter()
    .any(|n| line_lc.contains(n));

    match kind {
        ScreenPromptKind::None => false,
        ScreenPromptKind::Login => {
            is_choice
                || is_nav
                || [
                    "sign in",
                    "log in",
                    "login required",
                    "api key",
                    "authentication required",
                    "open this url in your browser",
                    "authorization code",
                    "login method",
                    "请登录",
                    "授权登录",
                ]
                .iter()
                .any(|n| line_lc.contains(n))
        }
        ScreenPromptKind::DirectoryTrust => {
            is_choice
                || is_nav
                || line_lc.contains("trust the files")
                || DIRECTORY_TRUST_STRONG_PHRASES
                    .iter()
                    .any(|n| line_lc.contains(n))
                || is_directory_trust_weak_title(trimmed)
        }
        ScreenPromptKind::Hook => {
            is_choice
                || is_nav
                || [
                    "pre-tool hook",
                    "post-tool hook",
                    "hook blocked",
                    "hook failed",
                    "waiting for hook",
                    "hook confirmation",
                    "approve hook",
                    "allow this hook",
                ]
                .iter()
                .any(|n| line_lc.contains(n))
        }
        ScreenPromptKind::Approval => {
            is_choice
                || is_nav
                || [
                    "allow once",
                    "allow for this session",
                    "allow always",
                    "yes, allow",
                    "do you want to run",
                    "do you want to proceed",
                    "approve this command",
                    "approve command",
                    "approve tool",
                    "would you like to run",
                    "would you like to make the following edits",
                    "permission required",
                    "requesting approval",
                    "awaiting approval",
                    "[y/n]",
                    "(y/n)",
                    "[y/n/a]",
                    "允许本次",
                    "允许此会话",
                    "确认执行",
                ]
                .iter()
                .any(|n| line_lc.contains(n))
        }
        ScreenPromptKind::Update => {
            is_choice
                || is_nav
                || [
                    "update available",
                    "new version available",
                    "a new version of",
                    "upgrade available",
                    "update now",
                    "skip",
                    "remind me",
                    "press enter",
                ]
                .iter()
                .any(|n| line_lc.contains(n))
        }
        ScreenPromptKind::Choice => is_choice || is_nav,
    }
}

/// Extract bounded, ANSI-stripped tail lines and structured blocking-dialog location strictly in
/// memory for `peek`.
pub fn extract_peek_lines_and_blocking(
    raw_ansi: &str,
    max_lines: usize,
    max_bytes: usize,
    assessment: &ScreenAssessment,
    host_status: &str,
) -> PeekScreenExtraction {
    let mut cleaned: Vec<String> = raw_ansi.split('\n').map(sanitize_display_line).collect();
    while cleaned.last().is_some_and(|l| l.is_empty()) {
        cleaned.pop();
    }

    let total_lines = cleaned.len();
    let keep = max_lines.max(1);
    let line_start_idx = total_lines.saturating_sub(keep);
    let mut truncated = line_start_idx > 0;
    let tail = &cleaned[line_start_idx..];

    // Enforce bounded byte budget keeping the newest (bottom-most) lines.
    let mut selected_rev: Vec<String> = Vec::with_capacity(tail.len());
    let mut used_bytes = 0usize;
    for line in tail.iter().rev() {
        let line_bytes = line.len() + usize::from(!selected_rev.is_empty());
        if used_bytes + line_bytes <= max_bytes {
            used_bytes += line_bytes;
            selected_rev.push(line.clone());
        } else if selected_rev.is_empty() {
            selected_rev.push(clamp_utf8_bytes(line, max_bytes));
            truncated = true;
            break;
        } else {
            truncated = true;
            break;
        }
    }
    selected_rev.reverse();
    let lines = selected_rev;

    let blocking = if assessment.prompt_kind != ScreenPromptKind::None {
        let kind = assessment.prompt_kind;
        let requires_human = matches!(
            kind,
            ScreenPromptKind::Login | ScreenPromptKind::DirectoryTrust | ScreenPromptKind::Hook
        );
        let parent_answerable = matches!(
            kind,
            ScreenPromptKind::Approval | ScreenPromptKind::Choice | ScreenPromptKind::Update
        );
        let mut first_hit: Option<usize> = None;
        let mut last_hit: Option<usize> = None;
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lc = trimmed.to_ascii_lowercase();
            if line_matches_prompt_kind(&lc, trimmed, kind) {
                let one_based = idx + 1;
                if first_hit.is_none() {
                    first_hit = Some(one_based);
                }
                last_hit = Some(one_based);
            }
        }
        Some(ExtractedBlockingLocation {
            kind,
            requires_human,
            parent_answerable,
            line_start: first_hit,
            line_end: last_hit,
            location: "bottom_modal".to_string(),
        })
    } else if host_status == "blocked" {
        Some(ExtractedBlockingLocation {
            kind: ScreenPromptKind::None,
            requires_human: true,
            parent_answerable: false,
            line_start: None,
            line_end: None,
            location: "host_status".to_string(),
        })
    } else {
        None
    };

    PeekScreenExtraction {
        lines,
        total_lines,
        truncated,
        blocking,
    }
}

/// Build a compact, strictly screen-text-free one-line summary for `PeekResult.summary`.
#[allow(clippy::too_many_arguments)]
pub fn format_peek_summary(
    turn: Option<i64>,
    turn_state: Option<ManagedTurnState>,
    terminal_outcome: Option<ManagedTurnOutcome>,
    elapsed_ms: Option<i64>,
    host_status: &str,
    waiting_on: WaitingOn,
    blocking: Option<&ExtractedBlockingLocation>,
    assessment: &ScreenAssessment,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(t) = turn {
        let state_str = match (turn_state, terminal_outcome) {
            (Some(ManagedTurnState::Closed), Some(out)) => format!("closed ({})", out.as_str()),
            (Some(ts), _) => ts.as_str().to_string(),
            (None, _) => host_status.to_string(),
        };
        if let Some(ms) = elapsed_ms {
            parts.push(format!(
                "turn {t} {state_str} ({})",
                format_elapsed_compact(ms)
            ));
        } else {
            parts.push(format!("turn {t} {state_str}"));
        }
    } else {
        parts.push(format!("no managed turn ({host_status})"));
    }

    if let Some(blk) = blocking {
        let kind_str = if blk.kind == ScreenPromptKind::None {
            "host-reported block"
        } else {
            blk.kind.as_str()
        };
        let loc_str = match (blk.line_start, blk.line_end) {
            (Some(s), Some(e)) if s == e => format!(" at line {s}"),
            (Some(s), Some(e)) => format!(" at lines {s}-{e}"),
            _ => format!(" ({})", blk.location),
        };
        parts.push(format!("blocked: {kind_str}{loc_str}"));
    } else if assessment.active_work {
        parts.push("active background work detected".to_string());
    } else {
        parts.push(format!("input {}", assessment.input_state.as_str()));
    }

    parts.push(format!("waiting on {}", waiting_on.as_str()));
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::assess_screen_for_host;

    #[test]
    fn compact_progress_labels_are_strictly_allowlisted_and_reject_screen_text() {
        let cases = [
            (
                1,
                Some(ManagedTurnState::Active),
                None,
                "working",
                None,
                "T1 · working",
            ),
            (
                1,
                Some(ManagedTurnState::Active),
                None,
                "idle",
                Some(ScreenPromptKind::Approval),
                "T1 · blocked (approval)",
            ),
            (
                2,
                Some(ManagedTurnState::AwaitingReply),
                None,
                "idle",
                None,
                "T2 · awaiting_reply",
            ),
            (
                3,
                Some(ManagedTurnState::Closed),
                Some(ManagedTurnOutcome::Answered),
                "idle",
                None,
                "T3 · answered",
            ),
            (
                0,
                None,
                None,
                "blocked",
                Some(ScreenPromptKind::Login),
                "blocked (login)",
            ),
            (0, None, None, "idle", None, "ready"),
        ];
        for (turn, ts, out, status, pk, expected) in cases {
            let lbl = format_compact_progress_label(turn, ts, out, status, pk);
            assert_eq!(lbl, expected);
            validate_projection_label(&lbl).expect("generated label must pass strict allowlist");
        }

        // Every ManagedTurnOutcome variant MUST round-trip through format_compact_progress_label
        // and pass validate_projection_label (prevents schema v7 outcomes like Clarification /
        // AutoFailed from silently failing projection writes).
        for outcome in [
            ManagedTurnOutcome::Answered,
            ManagedTurnOutcome::Clarification,
            ManagedTurnOutcome::Refused,
            ManagedTurnOutcome::Interrupted,
            ManagedTurnOutcome::Exited,
            ManagedTurnOutcome::Abandoned,
            ManagedTurnOutcome::AutoFailed,
        ] {
            let lbl = format_compact_progress_label(
                1,
                Some(ManagedTurnState::Closed),
                Some(outcome),
                "idle",
                None,
            );
            assert_eq!(lbl, format!("T1 · {}", outcome.as_str()));
            validate_projection_label(&lbl).unwrap_or_else(|e| {
                panic!("projection label for {outcome:?} ({lbl:?}) must pass allowlist: {e}")
            });
        }

        // Arbitrary screen excerpts, multiline text, ANSI escapes, or injected freeform text fail closed!
        for bad in [
            "",
            "T1 · fatal: missing auth SECRET_CANARY",
            "T1 · working\nSECRET_LINE",
            "\x1b[31mT1 · working\x1b[0m",
            "T0 · working",
            "T-1 · working",
            "Do you want to run rm -rf / ?",
        ] {
            assert!(
                validate_projection_label(bad).is_err(),
                "expected invalid projection label to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn waiting_on_separates_human_only_and_parent_answerable_blocks() {
        assert_eq!(
            derive_waiting_on(
                "blocked",
                Some(ManagedTurnState::Active),
                Some(ScreenPromptKind::Login)
            ),
            WaitingOn::User
        );
        assert_eq!(
            derive_waiting_on(
                "blocked",
                Some(ManagedTurnState::Active),
                Some(ScreenPromptKind::DirectoryTrust)
            ),
            WaitingOn::User
        );
        assert_eq!(
            derive_waiting_on(
                "blocked",
                Some(ManagedTurnState::Active),
                Some(ScreenPromptKind::Hook)
            ),
            WaitingOn::User
        );
        assert_eq!(
            derive_waiting_on(
                "blocked",
                Some(ManagedTurnState::Active),
                Some(ScreenPromptKind::Approval)
            ),
            WaitingOn::Parent
        );
        assert_eq!(
            derive_waiting_on("working", Some(ManagedTurnState::Active), None),
            WaitingOn::Child
        );
        assert_eq!(
            derive_waiting_on("idle", Some(ManagedTurnState::AwaitingReply), None),
            WaitingOn::Parent
        );
        assert_eq!(
            derive_waiting_on("idle", Some(ManagedTurnState::Closed), None),
            WaitingOn::None
        );
    }

    #[test]
    fn peek_extraction_bounds_lines_bytes_and_locates_blocking_modal() {
        let mut raw = String::new();
        for i in 1..=50 {
            raw.push_str(&format!("\x1b[32moutput line {i}\x1b[0m\n"));
        }
        raw.push_str("Do you want to run `cargo test`?\n");
        raw.push_str("› 1. Allow once\n");
        raw.push_str("  2. Allow for this session\n");
        raw.push_str("Enter to select · Esc to cancel\n\n\n");

        let assess = assess_screen_for_host(&raw, true);
        assert_eq!(assess.prompt_kind, ScreenPromptKind::Approval);

        let extracted =
            extract_peek_lines_and_blocking(&raw, 10, PEEK_MAX_BYTES, &assess, "blocked");
        assert_eq!(extracted.total_lines, 54);
        assert_eq!(extracted.lines.len(), 10);
        assert!(extracted.truncated);
        assert!(extracted.lines[0].contains("output line 45"));
        assert!(!extracted.lines[0].contains('\x1b'));

        let blk = extracted.blocking.expect("blocking prompt detected");
        assert_eq!(blk.kind, ScreenPromptKind::Approval);
        assert!(!blk.requires_human);
        assert!(blk.parent_answerable);
        assert_eq!(blk.location, "bottom_modal");
        assert_eq!(blk.line_start, Some(7));
        assert_eq!(blk.line_end, Some(10));

        // Tiny byte budget still enforces hard truncation safely on UTF-8 boundaries.
        let tight = extract_peek_lines_and_blocking(
            "你好世界这是一行非常长的终端输出\n第二行测试\n",
            10,
            20,
            &assess,
            "idle",
        );
        assert!(tight.truncated);
        assert!(tight.lines.iter().map(String::len).sum::<usize>() <= 20);
    }

    #[test]
    fn peek_lines_validation_rejects_zero_and_above_max() {
        assert_eq!(validate_peek_lines(None).unwrap(), PEEK_DEFAULT_LINES);
        assert_eq!(validate_peek_lines(Some(1)).unwrap(), 1);
        assert_eq!(
            validate_peek_lines(Some(PEEK_MAX_LINES)).unwrap(),
            PEEK_MAX_LINES
        );
        assert!(validate_peek_lines(Some(0)).is_err());
        assert!(validate_peek_lines(Some(PEEK_MAX_LINES + 1)).is_err());
    }

    #[test]
    fn directory_trust_highlighting_matches_standalone_weak_title_not_prose() {
        let raw = concat!(
            "Previous note: we fixed the folder access bug yesterday.\n",
            "\n",
            "  Folder access\n",
            "  /workspace/untrusted-git\n",
            "  Trust this folder?\n",
            "› 1. Trust and continue\n",
            "  2. Back to Agent Command Center\n",
            "  enter continue · esc back · ⌃c quit\n"
        );
        let assess = assess_screen_for_host(raw, false);
        assert_eq!(assess.prompt_kind, ScreenPromptKind::DirectoryTrust);
        let extracted =
            extract_peek_lines_and_blocking(raw, 20, PEEK_MAX_BYTES, &assess, "blocked");
        let blk = extracted.blocking.expect("directory_trust blocking");
        assert_eq!(blk.kind, ScreenPromptKind::DirectoryTrust);
        assert!(blk.requires_human);
        assert!(!blk.parent_answerable);
        // Line 1 is prose mentioning "folder access" — MUST NOT be matched; modal starts at line 3 (`Folder access`).
        assert_eq!(blk.line_start, Some(3));
        assert_eq!(blk.line_end, Some(8));
    }
}
