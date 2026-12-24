//! Offline, zero-persistence terminal screen & input-box tri-state classifier
//! (Phase 2 Issue #26 AC3 & parent checklist #52).
//!
//! Pure deterministic domain logic operating solely on in-memory ANSI/UTF-8 terminal snapshots:
//! - Classifies input readiness strictly into `empty` / `nonempty` / `unknown` (fail-closed:
//!   only `empty` with no blocking prompt is safe to submit).
//! - Distinguishes dim/muted placeholders (e.g. `\x1b[2mAsk Codex to do anything\x1b[0m`) from
//!   real single-line or multiline user drafts (including CJK multiline drafts and draft + dim
//!   autocomplete ghost text).
//! - Prioritizes blocking interactive dialogs (approval, directory trust, login, hook, version
//!   update, generic choice menus) so menu selection cursors like `› 1. Allow` are NEVER mistaken
//!   for an empty or editable input prompt.
//! - Intentionally returns a text-free [`ScreenAssessment`] struct so raw or redacted screen
//!   lines can NEVER leak into errors, logs, or SQLite.

use serde::{Deserialize, Serialize};

/// Tri-state input box readiness. Only `Empty` permits submitting a new message without risking
/// overwriting a user's in-progress draft.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InputState {
    Empty,
    NonEmpty,
    Unknown,
}

impl InputState {
    pub fn as_str(self) -> &'static str {
        match self {
            InputState::Empty => "empty",
            InputState::NonEmpty => "nonempty",
            InputState::Unknown => "unknown",
        }
    }
}

/// Blocking interactive dialog / confirmation prompt category detected on screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenPromptKind {
    None,
    Approval,
    DirectoryTrust,
    Login,
    Hook,
    Update,
    Choice,
}

impl ScreenPromptKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ScreenPromptKind::None => "none",
            ScreenPromptKind::Approval => "approval",
            ScreenPromptKind::DirectoryTrust => "directory_trust",
            ScreenPromptKind::Login => "login",
            ScreenPromptKind::Hook => "hook",
            ScreenPromptKind::Update => "update",
            ScreenPromptKind::Choice => "choice",
        }
    }
}

/// Structured, zero-text screen classification result.
///
/// By design, carries NO raw or redacted screen strings so callers cannot accidentally serialize
/// terminal contents into errors, logs, or SQLite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenAssessment {
    pub input_state: InputState,
    pub prompt_kind: ScreenPromptKind,
    pub has_placeholder: bool,
    pub multiline_draft: bool,
    pub recognizable: bool,
    #[serde(default)]
    pub active_work: bool,
}

impl ScreenAssessment {
    /// True ONLY when the screen was reliably recognized, no blocking dialog is present,
    /// no active/background work indicator is showing, and the input box is verified empty
    /// (never submit on `NonEmpty` or `Unknown`).
    pub fn safe_to_submit(&self) -> bool {
        self.recognizable
            && self.prompt_kind == ScreenPromptKind::None
            && !self.active_work
            && self.input_state == InputState::Empty
    }

    /// True ONLY when a plain-text host (`hc`, `supports_screen_ansi = false`) recognized a clean,
    /// single-line fixture-proven exact CLI placeholder with no blocking dialog, no active work,
    /// and no multiline draft (`input_state == Unknown && has_placeholder`).
    ///
    /// Observational/diagnostic ONLY: under frozen SPEC:76, `InputState::Unknown` MUST NEVER
    /// authorize automatic `post_start_once` or initial prompt submission (`safe_to_submit()`
    /// stays strictly `false`).
    pub fn is_clean_plain_placeholder(&self) -> bool {
        self.recognizable
            && self.prompt_kind == ScreenPromptKind::None
            && !self.active_work
            && !self.multiline_draft
            && self.input_state == InputState::Unknown
            && self.has_placeholder
    }
}

/// Strictly zero-text result of checking an in-memory terminal snapshot for a pat&mat
/// `input_marker` during automatic `delivery_unknown` verification (Phase 3 Issue #42; ADR 0008).
///
/// Distinguishes a marker submitted into conversation history ABOVE the input box from a marker
/// still sitting unsent inside the bottom composer/draft box. Never retains screen strings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenMarkerInspection {
    /// True if `marker` appeared anywhere in the in-memory terminal snapshot.
    pub marker_on_screen: bool,
    /// True ONLY if `marker` appeared in submitted conversation history (strictly above any
    /// bottom composer/input box, or in active work output).
    pub marker_submitted: bool,
    /// True if `marker` appeared ONLY inside the unsent bottom composer/draft box.
    pub marker_only_in_draft: bool,
}

/// Inspect an in-memory terminal snapshot for an exact `input_marker` (zero persistence).
///
/// Separates submitted conversation history from the bottom composer input box so a message stuck
/// unsent in the draft box is NEVER falsely classified as submitted/received.
pub fn inspect_screen_for_input_marker(raw_ansi: &str, marker: &str) -> ScreenMarkerInspection {
    if marker.is_empty() || raw_ansi.trim().is_empty() {
        return ScreenMarkerInspection::default();
    }
    let report = parse_ansi_lines(raw_ansi);
    if report.total_chars == 0 {
        return ScreenMarkerInspection::default();
    }
    let mut end = report.lines.len();
    while end > 0 && report.lines[end - 1].is_blank() {
        end -= 1;
    }
    if end == 0 {
        return ScreenMarkerInspection::default();
    }
    let all_lines = &report.lines[..end];

    // Locate the bottom composer input region (boxed `╭─...╰─` or ruled/bottom prompt) if any.
    let window_start = end.saturating_sub(32);
    let window = &all_lines[window_start..end];
    let composer_start_in_all = locate_bottom_composer_start(window).map(|idx| window_start + idx);

    let (history_lines, draft_lines): (&[ParsedLine], &[ParsedLine]) = match composer_start_in_all {
        Some(split_idx) => (&all_lines[..split_idx], &all_lines[split_idx..]),
        None => (all_lines, &[]),
    };

    let in_history = lines_contain_marker(history_lines, marker);
    let in_draft = lines_contain_marker(draft_lines, marker);

    // If there was no structured composer box, guard against a bare single-line unsubmitted prompt
    // at the very bottom (`› [pat&mat ask ...]`) when no active work indicator or subsequent lines
    // follow it.
    if composer_start_in_all.is_none() && in_history {
        let active_work = has_active_work_indicator(window);
        if !active_work {
            let mut last_non_status = end;
            while last_non_status > 0
                && (all_lines[last_non_status - 1].is_blank()
                    || is_status_bar_line(&all_lines[last_non_status - 1].plain_trimmed))
            {
                last_non_status -= 1;
            }
            if last_non_status > 0 {
                let last_idx = last_non_status - 1;
                if strip_leading_prompt(&all_lines[last_idx].chars).is_some()
                    && lines_contain_marker(&all_lines[last_idx..last_non_status], marker)
                    && !lines_contain_marker(&all_lines[..last_idx], marker)
                {
                    return ScreenMarkerInspection {
                        marker_on_screen: true,
                        marker_submitted: false,
                        marker_only_in_draft: true,
                    };
                }
            }
        }
    }

    ScreenMarkerInspection {
        marker_on_screen: in_history || in_draft,
        marker_submitted: in_history,
        marker_only_in_draft: !in_history && in_draft,
    }
}

fn lines_contain_marker(lines: &[ParsedLine], marker: &str) -> bool {
    if lines.is_empty() || marker.is_empty() {
        return false;
    }
    if lines.iter().any(|l| l.plain_trimmed.contains(marker)) {
        return true;
    }
    // Catch markers soft-wrapped across consecutive narrow terminal lines (both raw concatenation
    // and single-space join after stripping box borders).
    let mut compact = String::new();
    let mut spaced = String::new();
    for line in lines {
        if line.is_blank() {
            continue;
        }
        let interior: String = strip_box_borders(&line.chars)
            .iter()
            .map(|sc| sc.ch)
            .collect();
        let trimmed = interior.trim();
        if trimmed.is_empty() {
            continue;
        }
        compact.push_str(trimmed);
        if !spaced.is_empty() {
            spaced.push(' ');
        }
        spaced.push_str(trimmed);
    }
    compact.contains(marker) || spaced.contains(marker)
}

/// Locate the starting line index within `window` of the bottom composer input box (if present),
/// mirroring `assess_boxed_input` and `assess_ruled_prompt_input`.
fn locate_bottom_composer_start(window: &[ParsedLine]) -> Option<usize> {
    if window.is_empty() {
        return None;
    }
    // 1. Boxed input (`╭─` ... `╰─`).
    let mut bottom_box = None;
    let search_floor = window.len().saturating_sub(8);
    for idx in (search_floor..window.len()).rev() {
        let trimmed = &window[idx].plain_trimmed;
        if is_box_bottom(trimmed) {
            bottom_box = Some(idx);
            break;
        }
        if !is_status_bar_line(trimmed) {
            break;
        }
    }
    if let Some(bottom) = bottom_box {
        let top_floor = bottom.saturating_sub(14);
        for idx in (top_floor..bottom).rev() {
            let trimmed = &window[idx].plain_trimmed;
            if is_box_top(trimmed) {
                if bottom > idx + 1
                    && window[(idx + 1)..bottom]
                        .iter()
                        .any(|l| strip_leading_prompt(strip_box_borders(&l.chars)).is_some())
                {
                    return Some(idx);
                }
                break;
            }
            if !is_box_side(trimmed) {
                break;
            }
        }
    }

    // 2. Ruled or bottom-anchored prompt (`────` + `›`/`❯`/`>`/`»`).
    let mut cursor = window.len();
    let mut skipped_status = 0usize;
    while cursor > 0 && skipped_status < 8 {
        let trimmed = &window[cursor - 1].plain_trimmed;
        if trimmed.is_empty() || is_status_bar_line(trimmed) {
            cursor -= 1;
            skipped_status += 1;
        } else {
            break;
        }
    }
    if cursor == 0 {
        return None;
    }
    let has_bottom_rule = is_horizontal_rule(&window[cursor - 1].plain_trimmed);
    if has_bottom_rule {
        cursor -= 1;
    }
    if cursor == 0 {
        return None;
    }
    let area_end = cursor;
    let scan_floor = area_end.saturating_sub(10);
    for idx in (scan_floor..area_end).rev() {
        let trimmed = &window[idx].plain_trimmed;
        if is_horizontal_rule(trimmed) {
            return None;
        }
        if strip_leading_prompt(&window[idx].chars).is_some() {
            let has_top_rule = idx > 0 && is_horizontal_rule(&window[idx - 1].plain_trimmed);
            let prompt_glyph = trimmed.chars().next().unwrap_or(' ');
            let strong_tui_glyph = matches!(prompt_glyph, '›' | '❯' | '»');
            if has_top_rule || has_bottom_rule || strong_tui_glyph || skipped_status > 0 {
                return Some(if has_top_rule { idx - 1 } else { idx });
            }
            return None;
        }
    }
    None
}

#[derive(Clone, Copy, Debug)]
struct StyledChar {
    ch: char,
    dimmed: bool,
}

struct ParsedLine {
    chars: Vec<StyledChar>,
    plain_trimmed: String,
}

impl ParsedLine {
    fn is_blank(&self) -> bool {
        self.plain_trimmed.is_empty()
    }
}

struct AnsiParseReport {
    lines: Vec<ParsedLine>,
    unrecognizable_controls: usize,
    total_chars: usize,
    unterminated_escape: bool,
}

/// Parse an ANSI-styled terminal snapshot into per-character dim/muted attributes and plain lines.
fn parse_ansi_lines(raw: &str) -> AnsiParseReport {
    let bytes = raw.as_bytes();
    let mut lines: Vec<ParsedLine> = Vec::new();
    let mut cur_chars: Vec<StyledChar> = Vec::new();
    let mut cur_plain = String::new();

    let mut sgr_dim = false;
    let mut fg_muted = false;
    let mut unrecognizable_controls = 0usize;
    let mut total_chars = 0usize;
    let mut unterminated_escape = false;

    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 >= bytes.len() {
                unterminated_escape = true;
                break;
            }
            match bytes[i + 1] {
                b'[' => {
                    // CSI sequence: ESC [ params intermediates final (@..=~)
                    let param_start = i + 2;
                    let mut j = param_start;
                    while j < bytes.len() && !(0x40..=0x7e).contains(&bytes[j]) {
                        j += 1;
                    }
                    if j >= bytes.len() {
                        unterminated_escape = true;
                        break;
                    }
                    let final_byte = bytes[j];
                    if final_byte == b'm' {
                        let params = &raw[param_start..j];
                        apply_sgr(params, &mut sgr_dim, &mut fg_muted);
                    }
                    i = j + 1;
                    continue;
                }
                b']' => {
                    // OSC sequence: ESC ] ... BEL or ST (ESC \)
                    let mut j = i + 2;
                    let mut closed = false;
                    while j < bytes.len() {
                        if bytes[j] == 0x07 {
                            j += 1;
                            closed = true;
                            break;
                        }
                        if bytes[j] == 0x1b && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                            j += 2;
                            closed = true;
                            break;
                        }
                        j += 1;
                    }
                    if !closed {
                        unterminated_escape = true;
                        break;
                    }
                    i = j;
                    continue;
                }
                b if (0x40..=0x5f).contains(&b) => {
                    i += 2;
                    continue;
                }
                _ => {
                    unrecognizable_controls += 1;
                    i += 1;
                    continue;
                }
            }
        }

        let ch = raw[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        i += ch_len;

        if ch == '\r' {
            continue;
        }
        if ch == '\n' {
            let trimmed = cur_plain.trim().to_string();
            cur_plain.clear();
            lines.push(ParsedLine {
                chars: std::mem::take(&mut cur_chars),
                plain_trimmed: trimmed,
            });
            continue;
        }
        if ch == '\t' {
            total_chars += 1;
            cur_chars.push(StyledChar {
                ch: ' ',
                dimmed: sgr_dim || fg_muted,
            });
            cur_plain.push(' ');
            continue;
        }
        if ch == '\0' || ch == '\u{FFFD}' || ch.is_control() {
            unrecognizable_controls += 1;
            continue;
        }

        total_chars += 1;
        cur_chars.push(StyledChar {
            ch,
            dimmed: sgr_dim || fg_muted,
        });
        cur_plain.push(ch);
    }

    if !cur_chars.is_empty() || !cur_plain.is_empty() {
        let trimmed = cur_plain.trim().to_string();
        lines.push(ParsedLine {
            chars: cur_chars,
            plain_trimmed: trimmed,
        });
    }

    AnsiParseReport {
        lines,
        unrecognizable_controls,
        total_chars,
        unterminated_escape,
    }
}

/// Apply ANSI SGR parameters to `(sgr_dim, fg_muted)`.
fn apply_sgr(params: &str, sgr_dim: &mut bool, fg_muted: &mut bool) {
    if params.is_empty() {
        *sgr_dim = false;
        *fg_muted = false;
        return;
    }
    // Support both `;` and `:` subparameter delimiters.
    let nums: Vec<u16> = params
        .split([';', ':'])
        .map(|tok| {
            if tok.is_empty() {
                0
            } else {
                tok.parse::<u16>().unwrap_or(u16::MAX)
            }
        })
        .collect();
    let mut idx = 0usize;
    while idx < nums.len() {
        match nums[idx] {
            0 => {
                *sgr_dim = false;
                *fg_muted = false;
                idx += 1;
            }
            2 => {
                *sgr_dim = true;
                idx += 1;
            }
            22 => {
                *sgr_dim = false;
                idx += 1;
            }
            39 => {
                *fg_muted = false;
                idx += 1;
            }
            90 => {
                // Bright black / dark gray commonly used for placeholders.
                *fg_muted = true;
                idx += 1;
            }
            30..=37 | 91..=97 => {
                *fg_muted = false;
                idx += 1;
            }
            38 => {
                // Extended foreground color: 38;5;N or 38;2;R;G;B
                if idx + 2 < nums.len() && nums[idx + 1] == 5 {
                    let color = nums[idx + 2];
                    *fg_muted = color == 8 || (236..=250).contains(&color);
                    idx += 3;
                } else if idx + 4 < nums.len() && nums[idx + 1] == 2 {
                    let r = nums[idx + 2];
                    let g = nums[idx + 3];
                    let b = nums[idx + 4];
                    let max_c = r.max(g).max(b);
                    let min_c = r.min(g).min(b);
                    // Neutral gray with low-to-medium luminance (e.g. 128,128,128).
                    *fg_muted = max_c <= 175 && max_c.saturating_sub(min_c) <= 18;
                    idx += 5;
                } else {
                    idx += 1;
                }
            }
            _ => {
                idx += 1;
            }
        }
    }
}

/// Strip ANSI styling into trimmed plain lines strictly in memory (used by `readiness` dialog
/// layout analysis; never persisted).
pub(crate) fn strip_ansi_to_plain_lines(raw_ansi: &str) -> Vec<String> {
    parse_ansi_lines(raw_ansi)
        .lines
        .into_iter()
        .map(|l| l.plain_trimmed)
        .collect()
}

/// Strip ANSI styling into `(leading_indent_cols, plain_trimmed)` pairs strictly in memory so
/// dialog menu parsing can distinguish indented wrapped option continuations from unindented
/// prompt boundaries (never persisted).
pub(crate) fn strip_ansi_to_indented_lines(raw_ansi: &str) -> Vec<(usize, String)> {
    parse_ansi_lines(raw_ansi)
        .lines
        .into_iter()
        .map(|l| {
            let indent = l
                .chars
                .iter()
                .take_while(|sc| sc.ch.is_whitespace())
                .count();
            (indent, l.plain_trimmed)
        })
        .collect()
}

/// Classify a terminal screen snapshot into tri-state input readiness + blocking prompt category
/// assuming ANSI styling is preserved (`herdr`).
///
/// Strictly fail-closed: unrecognizable, empty, streaming-only, garbled, or active-working screens
/// return `InputState::Unknown` (never `Empty`).
pub fn assess_screen(raw_ansi: &str) -> ScreenAssessment {
    assess_screen_for_host(raw_ansi, true)
}

/// Host-aware screen classifier accounting for `HostCapabilities::supports_screen_ansi`
/// (`herdr` = `true`, `hc 0.1.23` plain text = `false`).
///
/// When `supports_screen_ansi == false`:
/// - Blocking dialogs (`Login`, `DirectoryTrust`, `Hook`, `Update`, `Approval`, `Choice`) and
///   background work indicators (including `agy` native subagent/Swarm) remain fully detectable.
/// - A literally blank prompt line is verified `InputState::Empty`.
/// - Single-line text matching a known CLI dim placeholder cannot be proved dimmed without ANSI
///   SGR, so it fails closed as `InputState::Unknown` (with `has_placeholder = true`) rather than
///   falsely claiming `Empty`.
/// - Multiline or non-placeholder text is classified `InputState::NonEmpty`.
pub fn assess_screen_for_host(raw_ansi: &str, supports_screen_ansi: bool) -> ScreenAssessment {
    let report = parse_ansi_lines(raw_ansi);
    let unknown_unrecognized = ScreenAssessment {
        input_state: InputState::Unknown,
        prompt_kind: ScreenPromptKind::None,
        has_placeholder: false,
        multiline_draft: false,
        recognizable: false,
        active_work: false,
    };

    if report.total_chars == 0 {
        return unknown_unrecognized;
    }
    // High ratio of stray control characters or truncated ANSI escape -> garbled/unrecognizable.
    if report.unterminated_escape
        || report.unrecognizable_controls >= 4
        || (report.unrecognizable_controls > 0 && report.total_chars < 16)
    {
        return unknown_unrecognized;
    }

    // Trim trailing completely blank lines, then focus on the bottom visible viewport (<= 32 lines).
    let mut end = report.lines.len();
    while end > 0 && report.lines[end - 1].is_blank() {
        end -= 1;
    }
    if end == 0 {
        return unknown_unrecognized;
    }
    let start = end.saturating_sub(32);
    let window = &report.lines[start..end];

    // 1. Blocking interactive dialogs ALWAYS win over input-prompt detection so menu cursors like
    //    `› 1. Allow once` or `❯ Yes, proceed` are never misclassified as an input box.
    let prompt_kind = detect_blocking_prompt(window);
    if prompt_kind != ScreenPromptKind::None {
        return ScreenAssessment {
            input_state: InputState::Unknown,
            prompt_kind,
            has_placeholder: false,
            multiline_draft: false,
            recognizable: true,
            active_work: false,
        };
    }

    // 2. Check whether the bottom status bar indicates an active turn / background native subagent.
    let active_work_indicator = has_active_work_indicator(window);

    // 3. Try boxed input region (`╭─` / `│ ... │` / `╰─`) first, then horizontal-rule / prompt
    //    bottom input region (Codex `›`, Claude `❯`, `>`).
    let parsed_input = assess_boxed_input(window).or_else(|| assess_ruled_prompt_input(window));

    match parsed_input {
        Some(InputBoxResult {
            has_user_text: true,
            has_placeholder,
            multiline,
            plain_content,
        }) => {
            if !supports_screen_ansi
                && !multiline
                && is_known_plain_text_placeholder(&plain_content)
            {
                // Plain-text host (`hc`): cannot prove dimness without ANSI SGR; fail closed.
                ScreenAssessment {
                    input_state: InputState::Unknown,
                    prompt_kind: ScreenPromptKind::None,
                    has_placeholder: true,
                    multiline_draft: false,
                    recognizable: true,
                    active_work: active_work_indicator,
                }
            } else {
                ScreenAssessment {
                    input_state: InputState::NonEmpty,
                    prompt_kind: ScreenPromptKind::None,
                    has_placeholder,
                    multiline_draft: multiline,
                    recognizable: true,
                    active_work: active_work_indicator,
                }
            }
        }
        Some(InputBoxResult {
            has_user_text: false,
            has_placeholder,
            ..
        }) => {
            if active_work_indicator {
                // Background work or native subagent still running; do not report ready/empty.
                ScreenAssessment {
                    input_state: InputState::Unknown,
                    prompt_kind: ScreenPromptKind::None,
                    has_placeholder,
                    multiline_draft: false,
                    recognizable: true,
                    active_work: true,
                }
            } else {
                ScreenAssessment {
                    input_state: InputState::Empty,
                    prompt_kind: ScreenPromptKind::None,
                    has_placeholder,
                    multiline_draft: false,
                    recognizable: true,
                    active_work: false,
                }
            }
        }
        None => {
            if active_work_indicator {
                ScreenAssessment {
                    input_state: InputState::Unknown,
                    prompt_kind: ScreenPromptKind::None,
                    has_placeholder: false,
                    multiline_draft: false,
                    recognizable: true,
                    active_work: true,
                }
            } else {
                unknown_unrecognized
            }
        }
    }
}

/// Strong directory/workspace trust phrases (always human-handled in active prompts; reused by
/// `answer.rs` defense-in-depth and `projection.rs` modal line highlighting).
pub(crate) const DIRECTORY_TRUST_STRONG_PHRASES: &[&str] = &[
    "do you trust the files in this folder",
    "do you trust this folder",
    "trust this folder",
    "trust this directory",
    "trust the files in this",
    "trust these files",
    "trust this workspace",
    "trust this project",
    "trust and continue",
    "your trust decision will be saved",
    "your trust decision",
    "yes, trust this",
    "信任此目录",
    "信任该目录",
    "信任此文件夹",
];

/// Weak directory-trust modal titles that can also appear in ordinary chat prose (e.g.
/// "The folder access bug has been fixed."). In `screen.rs`, weak titles ONLY trigger
/// `DirectoryTrust` when presented as a standalone title accompanied by active modal cues
/// (numbered choices, menu cursor, modal navigation hints, or path + trust/action wording).
/// `answer.rs` defense-in-depth still rejects both strong and weak phrases inside active modals.
pub(crate) const DIRECTORY_TRUST_WEAK_PHRASES: &[&str] = &["folder access"];

/// Hook dialog phrases that ALWAYS require human handling (shared by `screen` and `answer`).
pub(crate) const HOOK_PROMPT_PHRASES: &[&str] = &[
    "pre-tool hook",
    "post-tool hook",
    "pretooluse hook",
    "posttooluse hook",
    "userpromptsubmit hook",
    "sessionstart hook",
    "subagentstop hook",
    "permissionrequest hook",
    "hook blocked",
    "hook failed",
    "waiting for hook",
    "hook confirmation",
    "hook requires approval",
    "approve hook",
    "allow hook",
    "allow this hook",
    "run this hook",
];

/// Sensitive credential / secret / privilege-escalation phrases that MUST NEVER qualify for
/// prompt-bounded restricted text answering (shared between `screen.rs` and `answer.rs`).
pub(crate) const SENSITIVE_TEXT_PROMPT_PHRASES: &[&str] = &[
    "password",
    "passphrase",
    "secret",
    "token",
    "credential",
    "passcode",
    "otp",
    "verification code",
    "2fa",
    "mfa",
    "private key",
    "ssh key",
    "api key",
    "access key",
    "secret key",
    "client secret",
    "sudo",
    "密码",
    "密钥",
    "口令",
    "验证码",
];

/// Normalize ASCII case, punctuation separators (`_`, `-`, `:`, `=`, `/`, `.`), consecutive
/// whitespace, and terminal line wraps before checking [`SENSITIVE_TEXT_PROMPT_PHRASES`].
pub(crate) fn has_sensitive_text_prompt(text: &str) -> bool {
    let mut normalized = String::with_capacity(text.len());
    let mut prev_space = true;
    for ch in text.chars() {
        if ch.is_whitespace() || matches!(ch, '_' | '-' | ':' | '=' | '/' | '.') {
            if !prev_space {
                normalized.push(' ');
                prev_space = true;
            }
        } else {
            normalized.push(ch.to_ascii_lowercase());
            prev_space = false;
        }
    }
    if normalized.ends_with(' ') {
        normalized.pop();
    }
    contains_any(&normalized, SENSITIVE_TEXT_PROMPT_PHRASES)
}

/// True when `trimmed` is a standalone weak directory-trust modal title (e.g. `"Folder access"`,
/// `"│ Folder access │"`, `"Folder access:"`), NOT embedded inside ordinary conversation prose.
pub(crate) fn is_directory_trust_weak_title(trimmed: &str) -> bool {
    let stripped = trimmed
        .trim_matches(|c: char| {
            c.is_whitespace() || matches!(c, '│' | '┃' | '║' | '•' | '·' | '⚠' | ':' | '—' | '-')
        })
        .to_ascii_lowercase();
    DIRECTORY_TRUST_WEAK_PHRASES
        .iter()
        .any(|&title| stripped == title)
}

fn is_standalone_directory_path_line(trimmed: &str) -> bool {
    let inner = trimmed.trim_matches(|c: char| c.is_whitespace() || matches!(c, '│' | '┃' | '║'));
    if inner.len() < 2
        || inner.ends_with('.')
        || inner.ends_with('?')
        || inner.ends_with('!')
        || inner.contains(", ")
        || inner.contains("; ")
    {
        return false;
    }
    inner.starts_with('/')
        || inner.starts_with("~/")
        || inner.starts_with("./")
        || inner.starts_with("../")
        || (inner.len() >= 3
            && inner.as_bytes()[0].is_ascii_alphabetic()
            && inner.as_bytes()[1] == b':'
            && matches!(inner.as_bytes()[2], b'\\' | b'/'))
}

fn has_modal_nav_hint(combined: &str) -> bool {
    contains_any(
        combined,
        &[
            "enter to select",
            "enter to confirm",
            "enter continue",
            "use arrow keys",
            "↑/↓",
            "up/down to navigate",
            "esc to cancel",
            "esc back",
        ],
    )
}

fn has_inline_yn_prompt(combined: &str) -> bool {
    contains_any(combined, &["[y/n]", "(y/n)", "[y/n/a]", "(y/n/a)"])
}

/// If `window` ends with a clearly framed bottom coding-agent input box (either boxed `╭─`/`╰─`
/// or top-ruled `────` + prompt) accompanied by either a recognized coding-agent status bar line
/// (not merely `[hc] incomplete:`) or a dimmed placeholder, AND neither the box nor lines below
/// it contain numbered choices, modal navigation hints, or `[y/n]`, return the starting line index
/// of that input box so historical chat lines strictly above it quoting a trust dialog are not
/// mistaken for an active `DirectoryTrust` modal.
fn framed_idle_chat_input_top_idx(window: &[ParsedLine]) -> Option<usize> {
    if window.is_empty() {
        return None;
    }
    // Try boxed input (`╭─` ... `╰─`).
    let mut bottom_box = None;
    let mut has_agent_status = false;
    let search_floor = window.len().saturating_sub(8);
    for idx in (search_floor..window.len()).rev() {
        let trimmed = &window[idx].plain_trimmed;
        if is_box_bottom(trimmed) {
            bottom_box = Some(idx);
            break;
        }
        if !is_status_bar_line(trimmed) {
            break;
        }
        if !trimmed.is_empty() && !trimmed.to_ascii_lowercase().starts_with("[hc] incomplete:") {
            has_agent_status = true;
        }
    }
    if let Some(bottom) = bottom_box {
        let top_floor = bottom.saturating_sub(14);
        let mut top_box = None;
        for idx in (top_floor..bottom).rev() {
            let trimmed = &window[idx].plain_trimmed;
            if is_box_top(trimmed) {
                top_box = Some(idx);
                break;
            }
            if !is_box_side(trimmed) {
                break;
            }
        }
        if let Some(top) = top_box {
            let mut found_non_choice_prompt = false;
            let mut has_dim_placeholder = false;
            for line in &window[(top + 1)..bottom] {
                let interior = strip_box_borders(&line.chars);
                if let Some(after) = strip_leading_prompt(interior) {
                    let plain_interior: String = interior.iter().map(|c| c.ch).collect();
                    if is_numbered_choice_line(plain_interior.trim()) {
                        return None;
                    }
                    found_non_choice_prompt = true;
                    let (_, d, _) = inspect_styled_content(after);
                    if d {
                        has_dim_placeholder = true;
                    }
                }
            }
            if found_non_choice_prompt && (has_agent_status || has_dim_placeholder) {
                return Some(top);
            }
        }
    }

    // Try top-ruled input (`────` above prompt line + optional bottom rule + coding-agent status).
    let mut cursor = window.len();
    let mut skipped_status = 0usize;
    let mut ruled_agent_status = false;
    while cursor > 0 && skipped_status < 8 {
        let trimmed = &window[cursor - 1].plain_trimmed;
        if trimmed.is_empty() || is_status_bar_line(trimmed) {
            if !trimmed.is_empty() && !trimmed.to_ascii_lowercase().starts_with("[hc] incomplete:")
            {
                ruled_agent_status = true;
            }
            cursor -= 1;
            skipped_status += 1;
        } else {
            break;
        }
    }
    if cursor == 0 {
        return None;
    }
    if is_horizontal_rule(&window[cursor - 1].plain_trimmed) {
        cursor -= 1;
    }
    if cursor == 0 {
        return None;
    }
    let area_end = cursor;
    let scan_floor = area_end.saturating_sub(10);
    for idx in (scan_floor..area_end).rev() {
        let trimmed = &window[idx].plain_trimmed;
        if is_horizontal_rule(trimmed) {
            return None;
        }
        if let Some(after) = strip_leading_prompt(&window[idx].chars) {
            if is_numbered_choice_line(trimmed) {
                return None;
            }
            if idx > 0 && is_horizontal_rule(&window[idx - 1].plain_trimmed) {
                let (_, d, _) = inspect_styled_content(after);
                if ruled_agent_status || d {
                    return Some(idx - 1);
                }
            }
            return None;
        }
    }
    None
}

fn detect_directory_trust(window: &[ParsedLine], relevant: &[&str], combined: &str) -> bool {
    let numbered_choices = relevant
        .iter()
        .filter(|line| is_numbered_choice_line(line))
        .count();
    let has_choices_or_cursor = numbered_choices >= 2 || has_menu_cursor_line(relevant);
    let has_nav = has_modal_nav_hint(combined);
    let has_yn = has_inline_yn_prompt(combined);

    if contains_any(combined, DIRECTORY_TRUST_STRONG_PHRASES) {
        // If there are NO dialog choices, NO menu cursor, NO modal nav hints, and NO `[y/n]`
        // anywhere in the bottom region, AND the screen clearly terminates in a framed idle
        // coding-agent input box whose interior/footer contains ZERO trust phrases, treat a
        // historical trust phrase strictly above the input box divider as ordinary chat context.
        if !has_choices_or_cursor && !has_nav && !has_yn {
            if let Some(input_top) = framed_idle_chat_input_top_idx(window) {
                let in_or_below_input = window[input_top..]
                    .iter()
                    .filter(|l| !l.is_blank())
                    .flat_map(|l| l.plain_trimmed.split_whitespace())
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_ascii_lowercase();
                if !contains_any(&in_or_below_input, DIRECTORY_TRUST_STRONG_PHRASES)
                    && !window[input_top..]
                        .iter()
                        .any(|l| is_directory_trust_weak_title(&l.plain_trimmed))
                {
                    return false;
                }
            }
        }
        return true;
    }

    // Weak directory-trust modal titles (e.g. `"Folder access"`) require a standalone heading
    // line plus active modal cues (options/cursor, modal nav hints, or standalone path + trust/
    // permission/continue wording) so ordinary prose like "The folder access bug has been fixed."
    // never false-positives.
    let has_weak_title = relevant
        .iter()
        .any(|line| is_directory_trust_weak_title(line));
    if !has_weak_title {
        return false;
    }
    if has_choices_or_cursor || has_nav || has_yn {
        return true;
    }
    let has_path = relevant
        .iter()
        .any(|line| is_standalone_directory_path_line(line));
    has_path
        && (numbered_choices >= 1
            || contains_any(
                combined,
                &[
                    "trust",
                    "permission",
                    "continue",
                    "proceed",
                    "back",
                    "cancel",
                    "exit",
                ],
            ))
}

fn detect_blocking_prompt(window: &[ParsedLine]) -> ScreenPromptKind {
    // Inspect the bottom-most 20 non-blank lines (where active prompts/modals render).
    let relevant: Vec<&str> = window
        .iter()
        .rev()
        .filter(|l| !l.is_blank())
        .take(20)
        .map(|l| l.plain_trimmed.as_str())
        .collect();
    // Collapse whitespace across terminal line wraps so multi-word phrases like
    // "Your trust\ndecision will be saved." still match reliably at narrow widths.
    let combined = relevant
        .iter()
        .rev()
        .copied()
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    // 1. Login / authentication prompts (always human-handled).
    if contains_any(
        &combined,
        &[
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
        ],
    ) {
        return ScreenPromptKind::Login;
    }

    // 2. Directory / workspace trust prompts (always human-handled).
    if detect_directory_trust(window, &relevant, &combined) {
        return ScreenPromptKind::DirectoryTrust;
    }

    // 3. Hook blocking prompts (always human-handled).
    if contains_any(&combined, HOOK_PROMPT_PHRASES) {
        return ScreenPromptKind::Hook;
    }

    // 4. Command / tool / file edit approval prompts (MUST take precedence over Update so a
    //    historical "Update available" banner above an active approval dialog never masks Approval!).
    if contains_any(
        &combined,
        &[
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
        ],
    ) {
        return ScreenPromptKind::Approval;
    }

    // 5. Version update prompts (e.g. Codex startup update dialog).
    if contains_any(
        &combined,
        &[
            "update available",
            "new version available",
            "a new version of",
            "upgrade available",
        ],
    ) && contains_any(
        &combined,
        &[
            "skip",
            "update now",
            "later",
            "press enter",
            "1.",
            "2.",
            "remind me",
        ],
    ) {
        return ScreenPromptKind::Update;
    }

    // 6. Generic interactive selection menu (`↑/↓` + numbered options or `Enter to select`).
    let has_nav_hint = contains_any(
        &combined,
        &[
            "enter to select",
            "enter to confirm",
            "use arrow keys",
            "↑/↓",
            "up/down to navigate",
            "esc to cancel",
        ],
    );
    let numbered_choices = relevant
        .iter()
        .filter(|line| is_numbered_choice_line(line))
        .count();
    if numbered_choices >= 2 && (has_nav_hint || has_menu_cursor_line(&relevant)) {
        return ScreenPromptKind::Choice;
    }

    // 7. Explicit non-security prompt-bounded single-line text modal (Phase 3 Spec #78).
    //    Requires BOTH an explicit text-input prompt cue AND an explicit modal submit/cancel hint,
    //    must NOT be a framed idle coding-agent chat composer, and must NEVER match credential/
    //    secret/security prompts.
    let has_text_submit_hint = contains_any(
        &combined,
        &[
            "enter to submit",
            "press enter to submit",
            "enter to confirm",
            "esc to cancel",
            "esc back",
        ],
    );
    let has_text_prompt_cue = contains_any(
        &combined,
        &[
            "type your response",
            "type your answer",
            "enter your answer",
            "enter response",
            "provide feedback",
            "tell claude what to do instead",
            "enter value",
            "[text input]",
            "(single-line text)",
        ],
    );
    if has_text_submit_hint
        && has_text_prompt_cue
        && framed_idle_chat_input_top_idx(window).is_none()
    {
        if has_sensitive_text_prompt(&combined) {
            return ScreenPromptKind::Login;
        }
        return ScreenPromptKind::Choice;
    }

    ScreenPromptKind::None
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn is_numbered_choice_line(trimmed: &str) -> bool {
    let rest = trimmed
        .strip_prefix('›')
        .or_else(|| trimmed.strip_prefix('❯'))
        .or_else(|| trimmed.strip_prefix('>'))
        .or_else(|| trimmed.strip_prefix('•'))
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let bytes = rest.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_digit()
        && (bytes[1] == b'.' || bytes[1] == b')')
        && bytes[2] == b' '
}

fn has_menu_cursor_line(lines: &[&str]) -> bool {
    lines.iter().any(|line| {
        let has_cursor = line.starts_with('›') || line.starts_with('❯') || line.starts_with('>');
        has_cursor && is_numbered_choice_line(line)
    })
}

fn has_active_work_indicator(window: &[ParsedLine]) -> bool {
    // Only inspect the bottom 8 lines (status area + last output line before input box).
    let tail_start = window.len().saturating_sub(8);
    for line in &window[tail_start..] {
        let lc = line.plain_trimmed.to_ascii_lowercase();
        if contains_any(
            &lc,
            &[
                "esc to interrupt",
                "esc to stop",
                "ctrl+c to interrupt",
                "ctrl+c to cancel",
                "working…",
                "working...",
                "thinking…",
                "thinking...",
                "delegating…",
                "delegating...",
                "running subagent",
                "subagent running",
                "subagents running",
                "subagent working",
                "waiting for subagent",
                "swarm running",
                "swarm active",
                "swarm working",
                "waiting for swarm",
                "workers active",
                "background task running",
                "background tasks running",
                "background agent",
                "agents working",
                "waiting for agents",
            ],
        ) {
            return true;
        }
    }
    false
}

fn is_braille_char(ch: char) -> bool {
    ('\u{2800}'..='\u{28FF}').contains(&ch)
}

/// True ONLY for a single-dot Braille snowfall particle (`⠁⠂⠄⠈⠐⠠⡀⢀`) observed in Codex
/// 0.177.3 startup overlay animation. Excludes blank Braille (`⠀`) and multi-dot Braille letters
/// (e.g. `⠓⠑⠇⠇⠕`) so real Braille user input is never mistaken for startup animation.
fn is_braille_snowfall_dot(ch: char) -> bool {
    is_braille_char(ch) && ((ch as u32) - 0x2800).count_ones() == 1
}

/// True ONLY when `chars[idx]` is an isolated single-dot Braille snowfall particle (neither
/// preceded nor followed by another Braille character), preventing consecutive Braille sequences
/// like `⠁⠂` or `⠓⠑⠇⠇⠕` from being stripped as snowfall noise.
fn is_isolated_snowfall_dot_at(chars: &[StyledChar], idx: usize) -> bool {
    if !is_braille_snowfall_dot(chars[idx].ch) {
        return false;
    }
    let prev_is_braille = idx > 0 && is_braille_char(chars[idx - 1].ch);
    let next_is_braille = idx + 1 < chars.len() && is_braille_char(chars[idx + 1].ch);
    !prev_is_braille && !next_is_braille
}

fn is_isolated_snowfall_char_at(chars: &[char], idx: usize) -> bool {
    if !is_braille_snowfall_dot(chars[idx]) {
        return false;
    }
    let prev_is_braille = idx > 0 && is_braille_char(chars[idx - 1]);
    let next_is_braille = idx + 1 < chars.len() && is_braille_char(chars[idx + 1]);
    !prev_is_braille && !next_is_braille
}

/// Normalize a single-line plain-text placeholder candidate strictly by stripping ONLY leading
/// and trailing whitespace and isolated single-dot Braille snowfall particles (`⠁⠂⠄⠈⠐⠠⡀⢀`).
///
/// Rejects multiline strings, any Braille character inside the core text, multi-dot Braille,
/// or consecutive Braille sequences so real user drafts can NEVER collapse into a placeholder.
fn normalize_placeholder_candidate(raw: &str) -> Option<String> {
    if raw.contains('\n') || raw.contains('\r') {
        return None;
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut start = 0usize;
    while start < chars.len()
        && (chars[start].is_whitespace() || is_isolated_snowfall_char_at(&chars, start))
    {
        start += 1;
    }
    let mut end = chars.len();
    while end > start
        && (chars[end - 1].is_whitespace() || is_isolated_snowfall_char_at(&chars, end - 1))
    {
        end -= 1;
    }
    if start >= end {
        return None;
    }
    let core = &chars[start..end];
    if core.iter().any(|&c| is_braille_char(c)) {
        return None;
    }
    let s: String = core.iter().collect();
    Some(s.to_ascii_lowercase())
}

/// Known exact complete single-line placeholder strings rendered dimmed inside coding-agent input
/// boxes. Used ONLY when `supports_screen_ansi == false` (`hc`) so plain-text placeholders degrade
/// to `InputState::Unknown` (fail-closed) rather than falsely reporting `Empty` or `NonEmpty`.
///
/// Broad prefixes (`starts_with("ask ... ")`, `starts_with("try \"")`) are strictly forbidden so
/// user drafts like `"Ask Codex to review my pending changes"` stay `InputState::NonEmpty`.
fn is_known_plain_text_placeholder(trimmed: &str) -> bool {
    let Some(lc) = normalize_placeholder_candidate(trimmed) else {
        return false;
    };
    matches!(
        lc.as_str(),
        "ask codex to do anything"
            | "ask anything"
            | "ask anything..."
            | "ask anything…"
            | "ask kimi anything..."
            | "ask kimi anything…"
            | "type your message..."
            | "type your message…"
            | "type a message..."
            | "type a message…"
            | "send a message..."
            | "send a message…"
            | "message claude..."
            | "message claude…"
            | "message kimi..."
            | "message kimi…"
            | "what would you like to do?"
    )
}

struct InputBoxResult {
    has_user_text: bool,
    has_placeholder: bool,
    multiline: bool,
    plain_content: String,
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    if trimmed.chars().count() < 8 {
        return false;
    }
    trimmed
        .chars()
        .all(|c| matches!(c, '─' | '━' | '═' | '-' | '_' | '╌' | '╍' | '┄' | '┅'))
}

fn is_box_top(trimmed: &str) -> bool {
    let mut chars = trimmed.chars();
    let first = chars.next();
    let last = chars.next_back();
    matches!(first, Some('╭' | '┌' | '┏' | '╔'))
        && matches!(last, Some('╮' | '┐' | '┓' | '╗'))
        && trimmed.chars().count() >= 6
}

fn is_box_bottom(trimmed: &str) -> bool {
    let mut chars = trimmed.chars();
    let first = chars.next();
    let last = chars.next_back();
    matches!(first, Some('╰' | '└' | '┗' | '╚'))
        && matches!(last, Some('╯' | '┘' | '┛' | '╝'))
        && trimmed.chars().count() >= 6
}

fn is_box_side(trimmed: &str) -> bool {
    let mut chars = trimmed.chars();
    matches!(chars.next(), Some('│' | '┃' | '║'))
        && matches!(chars.next_back(), Some('│' | '┃' | '║'))
}

fn is_status_bar_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    let lc = trimmed.to_ascii_lowercase();
    lc.starts_with("[hc] incomplete:")
        || contains_any(
            &lc,
            &[
                "for shortcuts",
                "for agents",
                "context ",
                "% used",
                "% left",
                "window",
                "shift+tab",
                "ctrl+",
                "esc to ",
                "tab to queue",
                "enter to send",
                "enter continue",
                "bypass permissions",
                "auto-accept",
                "plan mode",
                "accept edits",
                "tokens",
                "cost:",
                "model:",
                "warning",
                "f2 to view",
            ],
        )
}

fn is_prompt_glyph(ch: char) -> bool {
    matches!(ch, '›' | '❯' | '>' | '»')
}

/// Strip leading/trailing vertical box borders (`│` / `┃` / `║`) from a styled line.
fn strip_box_borders(chars: &[StyledChar]) -> &[StyledChar] {
    let mut start = 0usize;
    let mut end = chars.len();
    while start < end && chars[start].ch.is_whitespace() {
        start += 1;
    }
    while end > start && chars[end - 1].ch.is_whitespace() {
        end -= 1;
    }
    if start < end && matches!(chars[start].ch, '│' | '┃' | '║') {
        start += 1;
    }
    if end > start && matches!(chars[end - 1].ch, '│' | '┃' | '║') {
        end -= 1;
    }
    &chars[start..end]
}

/// Strip an optional leading prompt glyph (`›`, `❯`, `>`, `»`) if followed by whitespace, end of
/// line, or (for strong TUI glyphs `›`/`❯`/`»`) a Braille startup animation cell (`U+2800..U+28FF`).
/// Returns `Some(slice_after_prompt)` when a prompt glyph was present.
fn strip_leading_prompt(chars: &[StyledChar]) -> Option<&[StyledChar]> {
    let mut i = 0usize;
    while i < chars.len() && chars[i].ch.is_whitespace() {
        i += 1;
    }
    if i >= chars.len() || !is_prompt_glyph(chars[i].ch) {
        return None;
    }
    let after = i + 1;
    if after == chars.len()
        || chars[after].ch.is_whitespace()
        || (matches!(chars[i].ch, '›' | '❯' | '»')
            && is_braille_snowfall_dot(chars[after].ch)
            && (after + 1 == chars.len() || !is_braille_char(chars[after + 1].ch)))
    {
        Some(&chars[after..])
    } else {
        None
    }
}

/// Inspect styled characters inside an input line (after prompt glyph).
/// Returns `(has_non_dim_text, has_dim_text, has_isolated_non_dim_snowfall)`.
fn inspect_styled_content(chars: &[StyledChar]) -> (bool, bool, bool) {
    let mut has_user = false;
    let mut has_dim = false;
    let mut has_braille = false;
    for (idx, sc) in chars.iter().enumerate() {
        if sc.ch.is_whitespace()
            || matches!(sc.ch, '█' | '▉' | '▊' | '▋' | '▌' | '▍' | '▎' | '▏' | '▕')
        {
            continue;
        }
        if is_isolated_snowfall_dot_at(chars, idx) {
            if !sc.dimmed {
                has_braille = true;
            }
            continue;
        }
        if sc.dimmed {
            has_dim = true;
        } else {
            has_user = true;
        }
    }
    (has_user, has_dim, has_braille)
}

/// Recognize a boxed input region (`╭───╮` / `│ › ... │` / `╰───╯`) near the bottom of the screen.
fn assess_boxed_input(window: &[ParsedLine]) -> Option<InputBoxResult> {
    // Allow up to 7 status/blank lines below the box bottom (including `[hc] incomplete:`).
    let mut bottom_idx = None;
    let search_floor = window.len().saturating_sub(8);
    for idx in (search_floor..window.len()).rev() {
        let trimmed = &window[idx].plain_trimmed;
        if is_box_bottom(trimmed) {
            bottom_idx = Some(idx);
            break;
        }
        if !is_status_bar_line(trimmed) {
            break;
        }
    }
    let bottom = bottom_idx?;

    let mut top_idx = None;
    let top_floor = bottom.saturating_sub(14);
    for idx in (top_floor..bottom).rev() {
        let trimmed = &window[idx].plain_trimmed;
        if is_box_top(trimmed) {
            top_idx = Some(idx);
            break;
        }
        if !is_box_side(trimmed) {
            return None;
        }
    }
    let top = top_idx?;
    if bottom <= top + 1 {
        return None;
    }

    let inner = &window[(top + 1)..bottom];
    let mut found_prompt = false;
    let mut has_user_text = false;
    let mut has_placeholder = false;
    let mut user_lines = 0usize;
    let mut plain_parts: Vec<String> = Vec::new();

    for line in inner {
        let interior = strip_box_borders(&line.chars);
        let content = if !found_prompt {
            if let Some(after) = strip_leading_prompt(interior) {
                found_prompt = true;
                after
            } else {
                interior
            }
        } else {
            interior
        };
        let (u, d, b) = inspect_styled_content(content);
        let braille_snowfall_noise = !u
            && !d
            && b
            && ((!has_user_text && has_placeholder)
                || (user_lines == 1
                    && plain_parts
                        .first()
                        .is_some_and(|p| is_known_plain_text_placeholder(p))));
        let line_has_user = u || (b && !d && !braille_snowfall_noise);
        if line_has_user {
            has_user_text = true;
            user_lines += 1;
            let txt: String = content
                .iter()
                .map(|sc| sc.ch)
                .filter(|c| !matches!(c, '█' | '▉' | '▊' | '▋' | '▌' | '▍' | '▎' | '▏' | '▕'))
                .collect();
            let trimmed = txt.trim();
            if !trimmed.is_empty() {
                plain_parts.push(trimmed.to_string());
            }
        }
        if d {
            has_placeholder = true;
        }
    }

    // Require at least a prompt glyph inside the box so an unrelated summary box is not mistaken
    // for an input box.
    if !found_prompt {
        return None;
    }

    Some(InputBoxResult {
        has_user_text,
        has_placeholder,
        multiline: user_lines >= 2,
        plain_content: plain_parts.join("\n"),
    })
}

/// Recognize a horizontal-rule or bottom-anchored prompt input area (Codex `›`, Claude `❯`, `>`).
fn assess_ruled_prompt_input(window: &[ParsedLine]) -> Option<InputBoxResult> {
    // 1. Skip bottom status bar / blank lines (up to 8 lines, including `[hc] incomplete:`).
    let mut cursor = window.len();
    let mut skipped_status = 0usize;
    while cursor > 0 && skipped_status < 8 {
        let trimmed = &window[cursor - 1].plain_trimmed;
        if trimmed.is_empty() || is_status_bar_line(trimmed) {
            cursor -= 1;
            skipped_status += 1;
        } else {
            break;
        }
    }
    if cursor == 0 {
        return None;
    }

    // 2. Check for an optional bottom horizontal rule immediately below the input area.
    let has_bottom_rule = is_horizontal_rule(&window[cursor - 1].plain_trimmed);
    if has_bottom_rule {
        cursor -= 1;
    }
    if cursor == 0 {
        return None;
    }

    // 3. Scan upward across up to 10 lines for the input prompt line (`›`/`❯`/`>`/`»`), stopping
    //    at a top horizontal rule.
    let area_end = cursor;
    let scan_floor = area_end.saturating_sub(10);
    let mut prompt_idx = None;
    let mut has_top_rule = false;
    for idx in (scan_floor..area_end).rev() {
        let trimmed = &window[idx].plain_trimmed;
        if is_horizontal_rule(trimmed) {
            has_top_rule = true;
            break;
        }
        if strip_leading_prompt(&window[idx].chars).is_some() {
            prompt_idx = Some(idx);
            if idx > 0 && is_horizontal_rule(&window[idx - 1].plain_trimmed) {
                has_top_rule = true;
            }
            break;
        }
    }
    let p_idx = prompt_idx?;

    // Guard against random log lines like `> cargo test` buried above unrelated output:
    // accept when bounded by rules (`has_top_rule || has_bottom_rule`), OR when the prompt uses a
    // dedicated TUI prompt glyph (`›` / `❯` / `»`) near the bottom, OR when `>` is on the very
    // last non-status area with a recognized status bar underneath.
    let prompt_glyph = window[p_idx].plain_trimmed.chars().next().unwrap_or(' ');
    let strong_tui_glyph = matches!(prompt_glyph, '›' | '❯' | '»');
    if !has_top_rule && !has_bottom_rule && !strong_tui_glyph && skipped_status == 0 {
        return None;
    }

    let first_after = strip_leading_prompt(&window[p_idx].chars)?;
    let (u0, d0, b0) = inspect_styled_content(first_after);
    // Pure non-dim Braille with NO dimmed placeholder (e.g. `› ⠓⠑⠇⠇⠕`) stays fail-closed as user
    // text, whereas Braille animation particles flanking a dimmed placeholder do not.
    let first_has_user = u0 || (b0 && !d0);
    let mut has_user_text = first_has_user;
    let mut has_placeholder = d0;
    let mut user_lines = usize::from(first_has_user);
    let mut plain_parts: Vec<String> = Vec::new();
    if first_has_user {
        let txt: String = first_after
            .iter()
            .map(|sc| sc.ch)
            .filter(|c| !matches!(c, '█' | '▉' | '▊' | '▋' | '▌' | '▍' | '▎' | '▏' | '▕'))
            .collect();
        let trimmed = txt.trim();
        if !trimmed.is_empty() {
            plain_parts.push(trimmed.to_string());
        }
    }

    // Inspect continuation lines between the prompt line and `area_end` (multiline drafts,
    // including CJK multiline drafts, indented continuations, or trailing-backslash continuations).
    for line in &window[(p_idx + 1)..area_end] {
        if line.is_blank() {
            continue;
        }
        if is_horizontal_rule(&line.plain_trimmed) {
            break;
        }
        // Strip optional soft continuation prefix (`…` or `·`) if present on wrapped lines.
        let (u, d, b) = inspect_styled_content(&line.chars);
        let braille_snowfall_noise = !u
            && !d
            && b
            && ((!has_user_text && has_placeholder)
                || (user_lines == 1
                    && plain_parts
                        .first()
                        .is_some_and(|p| is_known_plain_text_placeholder(p))));
        let line_has_user = u || (b && !d && !braille_snowfall_noise);
        if line_has_user {
            has_user_text = true;
            user_lines += 1;
            if !line.plain_trimmed.is_empty() {
                plain_parts.push(line.plain_trimmed.clone());
            }
        }
        if d {
            has_placeholder = true;
        }
    }

    Some(InputBoxResult {
        has_user_text,
        has_placeholder,
        multiline: user_lines >= 2,
        plain_content: plain_parts.join("\n"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_probe_empty_dim_placeholder_is_empty_and_safe() {
        let sample = concat!(
            "\x1b[0m\x1b[38;2;128;128;128m────────────────────────────────────────────────────────\x1b[0m\n",
            "\x1b[0m\x1b[1m›\x1b[0m \x1b[0m\x1b[2mAsk Codex to do anything\x1b[0m\n",
            "\x1b[0m\x1b[38;2;128;128;128m────────────────────────────────────────────────────────\x1b[0m\n",
            "  \x1b[0m\x1b[38;2;246;226;183mGPT-6.3-Astra\x1b[0m · \x1b[0m\x1b[38;2;242;181;144mContext 0% used\x1b[0m · 500K window\n",
            "  ← for agents · ? for shortcuts\n"
        );
        let a = assess_screen(sample);
        assert_eq!(a.input_state, InputState::Empty);
        assert_eq!(a.prompt_kind, ScreenPromptKind::None);
        assert!(a.has_placeholder);
        assert!(!a.multiline_draft);
        assert!(a.recognizable);
        assert!(a.safe_to_submit());
    }

    #[test]
    fn cjk_multiline_draft_is_nonempty_and_never_safe_to_submit() {
        let sample = concat!(
            "────────────────────────────────────────\n",
            "› 请先检查登录接口的超时逻辑，\n",
            "  再确认 orders_v2 索引是否命中\n",
            "────────────────────────────────────────\n",
            "  GPT-6.3-Astra · Context 12% used\n"
        );
        let a = assess_screen(sample);
        assert_eq!(a.input_state, InputState::NonEmpty);
        assert_eq!(a.prompt_kind, ScreenPromptKind::None);
        assert!(a.multiline_draft);
        assert!(a.recognizable);
        assert!(!a.safe_to_submit());
    }

    #[test]
    fn user_draft_with_dim_ghost_completion_stays_nonempty() {
        let sample = concat!(
            "────────────────────────────────────────\n",
            "❯ 检查一下 auth\x1b[2m middleware 超时配置\x1b[0m\n",
            "────────────────────────────────────────\n",
            "  ? for shortcuts\n"
        );
        let a = assess_screen(sample);
        assert_eq!(a.input_state, InputState::NonEmpty);
        assert!(a.has_placeholder);
        assert!(!a.safe_to_submit());
    }

    #[test]
    fn dialogs_never_masquerade_as_empty_or_editable_input() {
        let approval = concat!(
            "Do you want to run this command?\n",
            "  git status\n",
            "› 1. Allow once\n",
            "  2. Allow for this session\n",
            "  3. Deny\n",
            "Use arrow keys · Enter to confirm\n"
        );
        let a = assess_screen(approval);
        assert_eq!(a.prompt_kind, ScreenPromptKind::Approval);
        assert_eq!(a.input_state, InputState::Unknown);
        assert!(!a.safe_to_submit());

        let trust = "Do you trust the files in this folder?\n› 1. Yes, proceed\n  2. No, exit\n";
        let t = assess_screen(trust);
        assert_eq!(t.prompt_kind, ScreenPromptKind::DirectoryTrust);
        assert!(!t.safe_to_submit());

        let update = "Update available! 0.177.3 -> 0.178.0\n› 1. Update now\n  2. Skip\n";
        let u = assess_screen(update);
        assert_eq!(u.prompt_kind, ScreenPromptKind::Update);
        assert!(!u.safe_to_submit());

        let login = "Please sign in to continue.\nOpen this URL in your browser to authorize.\n";
        let l = assess_screen(login);
        assert_eq!(l.prompt_kind, ScreenPromptKind::Login);
        assert!(!l.safe_to_submit());

        let hook = "Pre-tool hook blocked execution.\nWaiting for hook confirmation.\n";
        let h = assess_screen(hook);
        assert_eq!(h.prompt_kind, ScreenPromptKind::Hook);
        assert!(!h.safe_to_submit());

        let pre_tool_use_hook = "PreToolUse hook requires approval before executing shell hook script\nAllow hook `.claude/hooks/pre_tool.sh` to run?\n  ❯ 1. Yes\n    2. No\n";
        let h2 = assess_screen(pre_tool_use_hook);
        assert_eq!(h2.prompt_kind, ScreenPromptKind::Hook);
        assert!(!h2.safe_to_submit());

        // Historical "Update available" banner above an active Approval dialog MUST classify as
        // Approval (NEVER Update!), preventing auto-skip from ever touching an approval prompt.
        let stale_update_with_approval = concat!(
            "Update available! 0.177.3 -> 0.178.0\n",
            "Do you want to run this command?\n",
            "› 1. Allow once\n",
            "  2. Skip\n"
        );
        let su = assess_screen(stale_update_with_approval);
        assert_eq!(su.prompt_kind, ScreenPromptKind::Approval);
        assert!(!su.safe_to_submit());
    }

    #[test]
    fn unrecognizable_empty_streaming_and_garbled_screens_fail_closed() {
        for raw in [
            "",
            "   \n\n  ",
            "Compiling patmat v0.1.0\nwarning: unused\n> running 12 tests\ntest ok\n",
            "\x1b[38;2;255;0", // unterminated CSI
            "abc\x01\x02\x03\x04\x05def",
        ] {
            let a = assess_screen(raw);
            assert_eq!(a.input_state, InputState::Unknown, "raw={raw:?}");
            assert!(!a.recognizable, "raw={raw:?}");
            assert!(!a.safe_to_submit(), "raw={raw:?}");
        }
    }

    #[test]
    fn input_state_serde_matches_as_str_and_spec_contract() {
        for (variant, expected) in [
            (InputState::Empty, "empty"),
            (InputState::NonEmpty, "nonempty"),
            (InputState::Unknown, "unknown"),
        ] {
            assert_eq!(variant.as_str(), expected);
            let encoded = serde_json::to_value(variant).unwrap();
            assert_eq!(encoded, serde_json::Value::String(expected.to_string()));
            let decoded: InputState = serde_json::from_value(encoded).unwrap();
            assert_eq!(decoded, variant);
        }
    }

    #[test]
    fn kimi_plain_text_placeholder_fails_closed_on_hc_and_dim_succeeds_on_herdr() {
        let dim =
            "────────────────────\n› \x1b[2mAsk Kimi anything...\x1b[0m\n────────────────────\n";
        let on_herdr = assess_screen_for_host(dim, true);
        assert_eq!(on_herdr.input_state, InputState::Empty);
        assert!(on_herdr.has_placeholder);
        assert!(on_herdr.safe_to_submit());

        let plain = "────────────────────\n› Ask Kimi anything...\n────────────────────\n";
        let on_hc = assess_screen_for_host(plain, false);
        assert_eq!(on_hc.input_state, InputState::Unknown);
        assert!(on_hc.has_placeholder);
        assert!(!on_hc.safe_to_submit());
    }

    #[test]
    fn codex_0177_folder_access_trust_dialog_is_directory_trust_not_choice() {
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
        for supports_ansi in [true, false] {
            let a = assess_screen_for_host(live_codex_trust, supports_ansi);
            assert_eq!(
                a.prompt_kind,
                ScreenPromptKind::DirectoryTrust,
                "supports_ansi={supports_ansi}"
            );
            assert_eq!(a.input_state, InputState::Unknown);
            assert!(a.recognizable);
            assert!(!a.safe_to_submit());
        }

        // Wrapped sentence across terminal line break MUST still classify as DirectoryTrust.
        let wrapped_only = concat!(
            "  Your trust\n",
            "  decision will be saved.\n",
            "› 1. Continue\n",
            "  2. Back\n"
        );
        assert_eq!(
            assess_screen(wrapped_only).prompt_kind,
            ScreenPromptKind::DirectoryTrust
        );

        let folder_access_header = "  Folder access\n  /workspace/repo\n› 1. Continue\n  2. Back\n";
        assert_eq!(
            assess_screen(folder_access_header).prompt_kind,
            ScreenPromptKind::DirectoryTrust
        );
    }

    #[test]
    fn codex_0177_cjk_multiline_draft_with_tab_to_queue_footer_is_nonempty_multiline() {
        let live_cjk_draft = concat!(
            "───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────\n",
            "› 第一行中文草稿 CANARY_DRAFT\n",
            "  第二行未发送续行\n",
            "───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────\n",
            "  GPT-6.3-Astra · Context 0% used · 500K window · low · 5h 92% left · weekly 40% left\n",
            "  tab to queue message\n"
        );
        for supports_ansi in [true, false] {
            let a = assess_screen_for_host(live_cjk_draft, supports_ansi);
            assert_eq!(
                a.input_state,
                InputState::NonEmpty,
                "supports_ansi={supports_ansi}"
            );
            assert_eq!(a.prompt_kind, ScreenPromptKind::None);
            assert!(a.multiline_draft, "supports_ansi={supports_ansi}");
            assert!(a.recognizable, "supports_ansi={supports_ansi}");
            assert!(!a.safe_to_submit(), "supports_ansi={supports_ansi}");
        }

        // Same real draft on `hc` with trailing `[hc] incomplete:` notice must stay NonEmpty + multiline!
        let live_cjk_draft_hc =
            format!("{live_cjk_draft}[hc] incomplete: older output may be missing\n");
        let a_hc = assess_screen_for_host(&live_cjk_draft_hc, false);
        assert_eq!(a_hc.input_state, InputState::NonEmpty);
        assert!(a_hc.multiline_draft);
        assert!(a_hc.recognizable);
        assert!(!a_hc.safe_to_submit());
    }

    #[test]
    fn hc_0123_codex_0177_plain_and_braille_placeholders_preserve_fail_closed_and_draft_safety() {
        // Real `hc 0.1.23` `hc read` on fresh idle `codex 0.177.3` (no ANSI, trailing `[hc] incomplete:`).
        let hc_plain = concat!(
            "› Ask Codex to do anything\n",
            "\n",
            "  GPT-6.3-Astra · Context 0% used · 500K window · low · 5h 90% left · weekly 39% left\n",
            "  ← for agents · ? for shortcuts                                           ⚠ 2 warnings · f2 to view\n",
            "[hc] incomplete: older output may be missing\n"
        );
        let a_plain = assess_screen_for_host(hc_plain, false);
        assert_eq!(a_plain.input_state, InputState::Unknown);
        assert_eq!(a_plain.prompt_kind, ScreenPromptKind::None);
        assert!(a_plain.has_placeholder);
        assert!(!a_plain.multiline_draft);
        assert!(a_plain.recognizable);
        assert!(!a_plain.active_work);
        assert!(!a_plain.safe_to_submit());
        assert!(a_plain.is_clean_plain_placeholder());

        // Real `codex 0.177.3` startup Braille snowfall animation (`U+2800..U+28FF`) on `hc` plain read.
        let hc_braille = concat!(
            "›⠁Ask Codex to do anything   ⠈     ⠈    ⠁\n",
            "     ⠈        ⠂   \n",
            "  GPT-6.3-Astra · Context 0% used · 500K window · low · 5h 90% left · weekly 39% left\n",
            "  ← for agents · ? for shortcuts                                           ⚠ 2 warnings · f2 to view\n",
            "[hc] incomplete: older output may be missing\n"
        );
        let a_braille = assess_screen_for_host(hc_braille, false);
        assert_eq!(a_braille.input_state, InputState::Unknown);
        assert_eq!(a_braille.prompt_kind, ScreenPromptKind::None);
        assert!(a_braille.has_placeholder);
        assert!(!a_braille.multiline_draft);
        assert!(a_braille.recognizable);
        assert!(!a_braille.active_work);
        assert!(!a_braille.safe_to_submit());
        assert!(a_braille.is_clean_plain_placeholder());

        // Same Braille snowfall around dimmed placeholder on `herdr` (ANSI preserved) -> Empty & safe!
        let herdr_braille_dim = concat!(
            "›⠁\x1b[2mAsk Codex to do anything\x1b[0m   ⠈     ⠈    ⠁\n",
            "     ⠈        ⠂   \n",
            "  GPT-6.3-Astra · Context 0% used · 500K window\n",
            "  ← for agents · ? for shortcuts\n"
        );
        let a_herdr = assess_screen_for_host(herdr_braille_dim, true);
        assert_eq!(a_herdr.input_state, InputState::Empty);
        assert!(a_herdr.has_placeholder);
        assert!(!a_herdr.multiline_draft);
        assert!(a_herdr.safe_to_submit());

        // Real user draft mixed with Braille dots MUST stay NonEmpty (NEVER clean placeholder)!
        let hc_braille_draft = concat!(
            "›⠁请帮我检查登录超时问题   ⠈     ⠁\n",
            "\n",
            "  GPT-6.3-Astra · Context 0% used · 500K window\n",
            "[hc] incomplete: older output may be missing\n"
        );
        let a_draft = assess_screen_for_host(hc_braille_draft, false);
        assert_eq!(a_draft.input_state, InputState::NonEmpty);
        assert!(!a_draft.safe_to_submit());
        assert!(!a_draft.is_clean_plain_placeholder());

        // Pure Braille characters without any placeholder MUST stay NonEmpty (fail-closed)!
        let pure_braille = "› ⠓⠑⠇⠇⠕\n  ? for shortcuts\n";
        for supports_ansi in [true, false] {
            let a_pb = assess_screen_for_host(pure_braille, supports_ansi);
            assert_eq!(a_pb.input_state, InputState::NonEmpty);
            assert!(!a_pb.safe_to_submit());
            assert!(!a_pb.is_clean_plain_placeholder());
        }

        // Multiline draft whose first line mimics a placeholder MUST stay NonEmpty + multiline!
        let multiline_after_ph = concat!(
            "›⠁Ask Codex to do anything   ⠈\n",
            "  第二行真实草稿\n",
            "  ? for shortcuts\n"
        );
        let a_ml = assess_screen_for_host(multiline_after_ph, false);
        assert_eq!(a_ml.input_state, InputState::NonEmpty);
        assert!(a_ml.multiline_draft);
        assert!(!a_ml.safe_to_submit());
        assert!(!a_ml.is_clean_plain_placeholder());
    }

    #[test]
    fn spec_w4_broad_prefixes_and_tightened_braille_never_masquerade_as_placeholder() {
        // Every previously-broad prefix followed by a real user draft MUST stay NonEmpty
        // with `has_placeholder == false` and `safe_to_submit() == false`!
        let real_drafts = [
            "Ask Codex to review my pending changes",
            "Ask Claude to fix the login timeout",
            "Ask Grok to explain this diff",
            "Ask Gemini to summarize the PR",
            "Ask Kimi to check unit tests",
            "Try \"cargo test --locked\"",
            "Try \"fix lint errors\" and commit",
            // Braille inserted inside or appended as multi-dot / consecutive Braille MUST stay NonEmpty!
            "Ask⠁Codex to do anything",
            "Ask Codex to do anything ⠓⠑⠇⠇⠕",
            "Ask Codex to do anything ⠁⠂",
            "Ask Codex to do anything\u{2800}",
        ];
        for draft in real_drafts {
            let screen = format!(
                "────────────────────────────────────────\n› {draft}\n────────────────────────────────────────\n  ? for shortcuts\n"
            );
            let a = assess_screen_for_host(&screen, false);
            assert_eq!(
                a.input_state,
                InputState::NonEmpty,
                "draft must stay NonEmpty on plain-text host: {draft:?}"
            );
            assert!(
                !a.has_placeholder,
                "real user draft must not set has_placeholder: {draft:?}"
            );
            assert!(!a.safe_to_submit(), "draft={draft:?}");
            assert!(!a.is_clean_plain_placeholder(), "draft={draft:?}");
        }

        // Non-dim multi-dot or consecutive Braille next to a dimmed placeholder on ANSI host (`herdr`)
        // MUST be treated as real user text (`NonEmpty`), NOT snowfall animation!
        for braille_user in [
            "› \x1b[2mAsk Codex to do anything\x1b[0m ⠓⠑⠇⠇⠕\n  ? for shortcuts\n",
            "› \x1b[2mAsk Codex to do anything\x1b[0m ⠁⠂\n  ? for shortcuts\n",
            "› \x1b[2mAsk Codex to do anything\x1b[0m\n  ⠓⠑⠇⠇⠕\n  ? for shortcuts\n",
        ] {
            let a = assess_screen_for_host(braille_user, true);
            assert_eq!(
                a.input_state,
                InputState::NonEmpty,
                "real Braille next to dim placeholder must stay NonEmpty: {braille_user:?}"
            );
            assert!(!a.safe_to_submit(), "screen={braille_user:?}");
        }
    }

    #[test]
    fn spec_w4_directory_trust_splits_strong_and_weak_signals_without_chat_false_positives() {
        // 1. Ordinary idle chat mentioning "folder access" MUST NOT false-positive as DirectoryTrust!
        let bare_chat = "The folder access bug has been fixed.\n\n› \n";
        let a_bare = assess_screen(bare_chat);
        assert_eq!(a_bare.prompt_kind, ScreenPromptKind::None);
        assert_eq!(a_bare.input_state, InputState::Empty);
        assert!(a_bare.safe_to_submit());

        let framed_chat_weak = concat!(
            "We audited folder access permissions for /workspace/repo and fixed the regression.\n",
            "────────────────────────────────────────\n",
            "› \x1b[2mAsk Codex to do anything\x1b[0m\n",
            "────────────────────────────────────────\n",
            "  GPT-6.3-Astra · Context 4% used\n",
            "  ← for agents · ? for shortcuts\n"
        );
        let a_fw = assess_screen(framed_chat_weak);
        assert_eq!(a_fw.prompt_kind, ScreenPromptKind::None);
        assert_eq!(a_fw.input_state, InputState::Empty);
        assert!(a_fw.safe_to_submit());

        // 2. Chat quoting historical trust dialog strictly above a framed coding-agent input box
        //    with ZERO modal choices or nav hints MUST NOT false-positive as DirectoryTrust!
        let historical_trust_chat = concat!(
            "Earlier Codex showed \"Do you trust the files in this folder?\" and we added a fixture.\n",
            "All regression tests are now green.\n",
            "────────────────────────────────────────\n",
            "› \x1b[2mAsk Codex to do anything\x1b[0m\n",
            "────────────────────────────────────────\n",
            "  GPT-6.3-Astra · Context 8% used\n",
            "  ← for agents · ? for shortcuts\n"
        );
        let a_hist = assess_screen(historical_trust_chat);
        assert_eq!(a_hist.prompt_kind, ScreenPromptKind::None);
        assert_eq!(a_hist.input_state, InputState::Empty);
        assert!(a_hist.safe_to_submit());

        // 3. Standalone weak title WITHOUT modal options, nav hints, or trust/action cues in idle chat
        //    MUST NOT false-positive as DirectoryTrust!
        let prose_heading = concat!(
            "Folder access\n",
            "We documented the new read-only rules.\n",
            "────────────────────────────────────────\n",
            "› \n",
            "────────────────────────────────────────\n",
            "  ? for shortcuts\n"
        );
        let a_ph = assess_screen(prose_heading);
        assert_eq!(a_ph.prompt_kind, ScreenPromptKind::None);
        assert_eq!(a_ph.input_state, InputState::Empty);

        // 4. Truncated real modal retaining ONLY standalone title + options OR title + path + nav
        //    MUST STILL classify as DirectoryTrust (NEVER weaken LIVE-1 P0 protection)!
        for real_modal in [
            "  Folder access\n› 1. Continue\n  2. Back\n",
            "  Folder access\n  /workspace/repo\n› 1. Continue\n  2. Back\n",
            "  Folder access\n  /workspace/repo\n  enter continue · esc back · ⌃c quit\n",
            "Do you trust the files in this folder?\n/workspace/untrusted-git\n",
            "Do you trust the files in this folder? [y/n]\n────────────────────────────────────────\n› \n────────────────────────────────────────\n",
        ] {
            let a = assess_screen(real_modal);
            assert_eq!(
                a.prompt_kind,
                ScreenPromptKind::DirectoryTrust,
                "real trust modal MUST remain DirectoryTrust: {real_modal:?}"
            );
            assert!(!a.safe_to_submit(), "modal={real_modal:?}");
        }

        // 5. Incomplete / ambiguous partial screen without input box STILL fails closed (never Empty).
        let partial_ambiguous = "  Folder access\n  /workspace/repo\n";
        let a_part = assess_screen(partial_ambiguous);
        assert_eq!(a_part.input_state, InputState::Unknown);
        assert!(!a_part.safe_to_submit());
    }

    #[test]
    fn screen_marker_inspection_distinguishes_submitted_history_from_unsent_draft() {
        let marker = "[pat&mat ask web-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]";

        // 1. Marker submitted in history above an empty composer -> submitted = true.
        let submitted_screen = format!(
            concat!(
                "• {marker} from web — Check auth\n",
                "Working on it now.\n",
                "────────────────────────────────────────\n",
                "› \x1b[2mAsk Codex to do anything\x1b[0m\n",
                "────────────────────────────────────────\n",
                "  ? for shortcuts\n"
            ),
            marker = marker
        );
        let r_sub = inspect_screen_for_input_marker(&submitted_screen, marker);
        assert!(r_sub.marker_on_screen);
        assert!(r_sub.marker_submitted);
        assert!(!r_sub.marker_only_in_draft);

        // 2. Marker stuck ONLY inside the unsent bottom composer draft -> submitted = false!
        let draft_only_screen = format!(
            concat!(
                "Earlier unrelated output.\n",
                "────────────────────────────────────────\n",
                "› {marker} from web — Check auth\n",
                "  Please inspect auth.rs\n",
                "────────────────────────────────────────\n",
                "  ? for shortcuts\n"
            ),
            marker = marker
        );
        let r_draft = inspect_screen_for_input_marker(&draft_only_screen, marker);
        assert!(r_draft.marker_on_screen);
        assert!(!r_draft.marker_submitted);
        assert!(r_draft.marker_only_in_draft);

        // 3. Marker absent -> all false.
        let empty_screen = "────────────────────────────────────────\n› \x1b[2mAsk Codex to do anything\x1b[0m\n────────────────────────────────────────\n";
        let r_none = inspect_screen_for_input_marker(empty_screen, marker);
        assert!(!r_none.marker_on_screen);
        assert!(!r_none.marker_submitted);
        assert!(!r_none.marker_only_in_draft);

        // 4. Marker submitted while agent is actively working without an idle composer box -> submitted = true.
        let working_screen = format!("{marker} from web — Run checks\nWorking… Esc to interrupt\n");
        let r_work = inspect_screen_for_input_marker(&working_screen, marker);
        assert!(r_work.marker_on_screen);
        assert!(r_work.marker_submitted);
        assert!(!r_work.marker_only_in_draft);

        // 5. Marker wrapped across narrow lines in history -> still matched as submitted.
        let wrapped_history = concat!(
            "• [pat&mat ask web-aaaaaaaaaaaaaaaa\n",
            "aaaaaaaaaaaaaaaa] from web — Wrapped\n",
            "╭──────────────────────────────────╮\n",
            "│ › \x1b[2mAsk anything\x1b[0m                   │\n",
            "╰──────────────────────────────────╯\n"
        );
        let r_wrap = inspect_screen_for_input_marker(wrapped_history, marker);
        assert!(r_wrap.marker_on_screen);
        assert!(r_wrap.marker_submitted);
        assert!(!r_wrap.marker_only_in_draft);
    }

    #[test]
    fn s_sm1_sensitive_text_prompt_phrases_unified_and_preserve_structured_approvals() {
        // 0. Direct shared helper normalization checks (ASCII case, newlines, consecutive spaces).
        for hit in [
            "sudo",
            "SUDO",
            "API KEY",
            "api\nkey",
            "api   \t\n  key",
            "private key",
            "PRIVATE\nKEY",
            "password",
            "OTP",
            "API_KEY",
            "api-key",
            "AWS_ACCESS_KEY_ID",
            "secret:key",
            "client_secret=1",
            "ssh.key/path",
            "请输入密码：",
            "请输入访问密钥",
            "输入口令",
            "短信验证码:",
        ] {
            assert!(
                has_sensitive_text_prompt(hit),
                "has_sensitive_text_prompt must match {hit:?}"
            );
        }
        assert!(!has_sensitive_text_prompt(
            "Provide feedback for the next step"
        ));

        // 1. Sensitive text-input prompts (including `sudo`, `API KEY`, wrapped `api\nkey`,
        //    `private key`, `password`, `OTP`) MUST classify as human-only Login, NEVER Choice
        //    and NEVER safe_to_submit.
        for sensitive in [
            "Provide feedback for sudo escalation:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with API KEY:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with api\nkey:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with private key:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback password:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback OTP:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with OPENAI_API_KEY:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback with client-secret:\n> \nEnter to submit · Esc to cancel\n",
            "Provide feedback 请输入密码：\n> \nEnter to submit · Esc to cancel\n",
            "Enter value 请输入一次性验证码：\n> \nEnter to submit · Esc to cancel\n",
        ] {
            let a = assess_screen(sensitive);
            assert_eq!(
                a.prompt_kind,
                ScreenPromptKind::Login,
                "sensitive text prompt MUST classify as Login: {sensitive:?}"
            );
            assert!(!a.safe_to_submit());
        }

        // 2. Ordinary non-security text feedback modal still classifies as Choice.
        let normal_feedback =
            "Provide feedback for the next step:\n> \nEnter to submit · Esc to cancel\n";
        let a_fb = assess_screen(normal_feedback);
        assert_eq!(a_fb.prompt_kind, ScreenPromptKind::Choice);

        // 3. Ordinary structured command approval boxes containing `sudo`, `api key`, or `token`
        //    MUST NOT be misclassified or suppressed (still Approval!).
        for approval in [
            "Do you want to run `sudo cargo test`?\n› 1. Allow once\n  2. Deny\n",
            "Do you want to run `deploy --env=staging --token=ALPHA`?\n› 1. Allow once\n  2. Deny\n",
            "Do you want to run `curl -H 'api key header'`?\n› 1. Allow once\n  2. Deny\n",
        ] {
            let a_app = assess_screen(approval);
            assert_eq!(
                a_app.prompt_kind,
                ScreenPromptKind::Approval,
                "structured approval box must remain Approval: {approval:?}"
            );
        }
    }
}
