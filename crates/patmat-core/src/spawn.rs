//! Deterministic validation, normalization, naming, and launch-flag logic for `spawn` and
//! `dismiss` (rulings Q13, Q20, Q24, Q25, and board #25 Q1).
//!
//! Modeled separately from `identity::KNOWN_AGENT_NAMES` so spawnable kinds and read-only
//! recognizable process names can evolve independently. `dsh` remains disabled per Q25.

use crate::error::{ErrorCode, PatmatError};
use crate::identity::HostKind;

/// Canonical coding-agent kinds allowed for `patmat spawn` (excludes `dsh` per rulings Q25).
pub const SPAWNABLE_KINDS: &[&str] = &[
    "claude",
    "codex",
    "gemini",
    "grok",
    "kimi",
    "agy",
    "pi",
    "cursor",
    "devin",
    "cline",
    "omp",
    "mastracode",
    "opencode",
    "copilot",
    "kiro",
    "droid",
    "amp",
    "hermes",
    "kilo",
    "qodercli",
    "qwen",
    "letta",
    "maki",
    "muse",
];

/// Spawn kind aliases (`alias -> canonical`, rulings Q24).
pub const SPAWN_KIND_ALIASES: &[(&str, &str)] = &[
    ("claude-code", "claude"),
    ("antigravity", "agy"),
    ("antigravity-cli", "agy"),
];

/// Maximum display columns allowed for `--name` / short label (rulings Q13).
pub const MAX_DISPLAY_COLS: usize = 12;

/// Normalize and validate a `spawn` kind against the allowlist (rulings Q24, Q25).
///
/// - `dsh` returns `client_unsupported` (exit 12, rulings Q25).
/// - All other disallowed kinds (shells, arbitrary commands) return `unsupported_kind` (exit 2).
pub fn normalize_spawn_kind(raw: &str) -> Result<&'static str, PatmatError> {
    if raw.eq_ignore_ascii_case("dsh") {
        return Err(PatmatError::new(
            ErrorCode::ClientUnsupported,
            "Unsupported agent kind: dsh is not enabled for spawning until a verified host adapter is available.",
        )
        .with_stage("validation")
        .with_next_step("Use a supported coding agent CLI (e.g. codex, claude, gemini, grok, kimi, agy)."));
    }
    let resolved = SPAWN_KIND_ALIASES
        .iter()
        .find(|&&(alias, _)| alias == raw)
        .map(|&(_, canonical)| canonical)
        .unwrap_or(raw);
    if let Some(&kind) = SPAWNABLE_KINDS.iter().find(|&&k| k == resolved) {
        return Ok(kind);
    }
    Err(PatmatError::new(
        ErrorCode::UnsupportedKind,
        format!(
            "Unsupported agent kind: {raw}. Expected a supported coding agent CLI (e.g. codex, claude, gemini, grok, kimi, agy)."
        ),
    )
    .with_stage("validation"))
}

/// Returns true when `name` matches `^[a-z][a-z0-9_-]{0,31}$` (rulings Q13).
pub fn is_valid_full_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Returns true when `name` matches `^t[0-9]+[a-z]*$` (reserved Herdr app terminal address shape,
/// rulings Q13).
pub fn is_hc_reserved_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('t') else {
        return false;
    };
    let mut chars = rest.bytes().peekable();
    let mut digits = 0usize;
    while let Some(&b) = chars.peek() {
        if b.is_ascii_digit() {
            digits += 1;
            chars.next();
        } else {
            break;
        }
    }
    if digits == 0 {
        return false;
    }
    chars.all(|b| b.is_ascii_lowercase())
}

/// Compute display column width matching baseline `scripts/patmat:display_cols` (rulings Q13).
pub fn display_cols(s: &str) -> usize {
    s.chars()
        .map(|ch| {
            let cp = ch as u32;
            if (768..=879).contains(&cp)
                || (6832..=6911).contains(&cp)
                || (7616..=7679).contains(&cp)
                || (8400..=8447).contains(&cp)
                || (65024..=65039).contains(&cp)
                || (65056..=65071).contains(&cp)
            {
                0
            } else if (4352..=4447).contains(&cp)
                || cp == 9001
                || cp == 9002
                || (11904..=12350).contains(&cp)
                || (12352..=13247).contains(&cp)
                || (13312..=19903).contains(&cp)
                || (19968..=42191).contains(&cp)
                || (43360..=43388).contains(&cp)
                || (44032..=55203).contains(&cp)
                || (63744..=64255).contains(&cp)
                || (65040..=65049).contains(&cp)
                || (65072..=65131).contains(&cp)
                || (65281..=65376).contains(&cp)
                || (65504..=65510).contains(&cp)
                || (126976..=129791).contains(&cp)
                || (131072..=262141).contains(&cp)
            {
                2
            } else {
                1
            }
        })
        .sum()
}

/// Enforce the 12-display-column limit on `--name` (rulings Q13).
pub fn check_display_name_width(name: &str) -> Result<(), PatmatError> {
    if name.is_empty() {
        return Ok(());
    }
    let cols = display_cols(name);
    if cols > MAX_DISPLAY_COLS {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("--name must be at most {MAX_DISPLAY_COLS} display columns wide (got {cols}): {name}"),
        )
        .with_stage("validation"));
    }
    Ok(())
}

/// Flatten newlines and control characters into a single safe line (matches baseline `one_line`
/// and rulings Q19 single-line sanitization).
pub fn sanitize_one_line(raw: &str) -> Result<String, PatmatError> {
    if raw.contains('\0') {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "argument must not contain NUL bytes",
        )
        .with_stage("validation"));
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\r' | '\n' | '\u{2028}' | '\u{2029}') || (ch.is_control() && ch != '\t') {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Squash arbitrary text into a valid agent name prefix of at most 28 ASCII bytes (mirrors
/// baseline `scripts/patmat:slug`).
pub fn slug(input: &str) -> String {
    let mut collapsed = String::with_capacity(input.len());
    let mut prev_sep = false;
    for ch in input.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '_' || lower == '-' {
            collapsed.push(lower);
            prev_sep = false;
        } else if !prev_sep {
            collapsed.push('-');
            prev_sep = true;
        }
    }
    let trimmed_start = collapsed.trim_start_matches(|c: char| !c.is_ascii_lowercase());
    let trimmed = trimmed_start.trim_end_matches('-');
    trimmed.chars().take(28).collect()
}

/// Derive the spawn base name: explicit `--full-name` when given, else `slug("{parent}-{kind}")`,
/// else `slug(kind)`, else `"agent"`.
pub fn derive_spawn_base(
    explicit_full_name: Option<&str>,
    parent_addr: &str,
    kind: &str,
) -> String {
    if let Some(name) = explicit_full_name.filter(|s| !s.is_empty()) {
        return name.to_string();
    }
    let combined = slug(&format!("{parent_addr}-{kind}"));
    if !combined.is_empty() {
        return combined;
    }
    let fallback = slug(kind);
    if !fallback.is_empty() {
        return fallback;
    }
    "agent".to_string()
}

/// Ordered candidate names for collision fallback: `[base]` when explicit, else
/// `[base, base-2, ..., base-9]` (rulings Q13).
pub fn candidate_spawn_names(base: &str, explicit: bool) -> Vec<String> {
    if explicit {
        return vec![base.to_string()];
    }
    let mut out = Vec::with_capacity(9);
    out.push(base.to_string());
    for n in 2..=9 {
        out.push(format!("{base}-{n}"));
    }
    out
}

/// Build the exact CLI argument vector passed to the spawned agent binary (rulings Q24):
/// - Codex on both hosts: prepend `-c check_for_update_on_startup=false`
/// - Codex on `hc`: additionally prepend `--no-daemon` ahead of `-c ...`
pub fn build_spawn_cli_args(host: HostKind, kind: &str, extra: &[String]) -> Vec<String> {
    let mut args = Vec::with_capacity(extra.len() + 3);
    if kind == "codex" {
        if host == HostKind::Hc {
            args.push("--no-daemon".to_string());
        }
        args.push("-c".to_string());
        args.push("check_for_update_on_startup=false".to_string());
    }
    args.extend(extra.iter().cloned());
    args
}

/// Format a path using `~` when under `home`.
pub fn tilde_path(path: &str, home: &str) -> String {
    if !home.is_empty() && path == home {
        "~".to_string()
    } else if !home.is_empty() {
        if let Some(rest) = path.strip_prefix(&format!("{home}/")) {
            return format!("~/{rest}");
        }
        path.to_string()
    } else {
        path.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_aliases_and_blocks_dsh_and_shells() {
        assert_eq!(normalize_spawn_kind("claude").unwrap(), "claude");
        assert_eq!(normalize_spawn_kind("claude-code").unwrap(), "claude");
        assert_eq!(normalize_spawn_kind("antigravity").unwrap(), "agy");
        assert_eq!(normalize_spawn_kind("antigravity-cli").unwrap(), "agy");
        assert_eq!(normalize_spawn_kind("codex").unwrap(), "codex");

        let dsh = normalize_spawn_kind("dsh").unwrap_err();
        assert_eq!(dsh.code, ErrorCode::ClientUnsupported);
        assert_eq!(dsh.exit_code, 12);

        for bad in ["sh", "bash", "zsh", "python3", "node", "/bin/sh", "./evil"] {
            let err = normalize_spawn_kind(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::UnsupportedKind, "bad kind: {bad}");
            assert_eq!(err.exit_code, 2);
        }
    }

    #[test]
    fn validates_full_names_hc_reserved_and_display_width() {
        assert!(is_valid_full_name("web-codex_2"));
        assert!(!is_valid_full_name(""));
        assert!(!is_valid_full_name("Web"));
        assert!(!is_valid_full_name("1abc"));
        assert!(!is_valid_full_name(&"a".repeat(33)));

        assert!(is_hc_reserved_name("t1"));
        assert!(is_hc_reserved_name("t99a"));
        assert!(!is_hc_reserved_name("test1"));
        assert!(!is_hc_reserved_name("t"));

        assert_eq!(display_cols("六个汉字刚好"), 12);
        assert_eq!(display_cols("twelve-chars"), 12);
        assert!(check_display_name_width("六个汉字刚好").is_ok());
        let err = check_display_name_width("七个汉字超出了").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("(got 14)"));
    }

    #[test]
    fn builds_codex_launch_flags_and_slugs() {
        assert_eq!(
            build_spawn_cli_args(HostKind::Herdr, "codex", &["-m".into(), "o3".into()]),
            vec!["-c", "check_for_update_on_startup=false", "-m", "o3"]
        );
        assert_eq!(
            build_spawn_cli_args(HostKind::Hc, "codex", &["--model".into(), "o3".into()]),
            vec![
                "--no-daemon",
                "-c",
                "check_for_update_on_startup=false",
                "--model",
                "o3"
            ]
        );
        assert_eq!(
            build_spawn_cli_args(HostKind::Hc, "claude", &["--foo".into()]),
            vec!["--foo"]
        );
        assert_eq!(slug("Web UI!"), "web-ui");
        assert_eq!(derive_spawn_base(None, "web", "agy"), "web-agy");
        assert_eq!(derive_spawn_base(Some("custom"), "web", "agy"), "custom");
        assert_eq!(candidate_spawn_names("web-agy", true), vec!["web-agy"]);
        assert_eq!(candidate_spawn_names("web-agy", false).len(), 9);
    }
}
