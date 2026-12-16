//! Deterministic validation, normalization, naming, and launch-flag logic for `spawn` and
//! `dismiss` (rulings Q13, Q20, Q24, Q25, and board #25 Q1).
//!
//! Modeled separately from `identity::KNOWN_AGENT_NAMES` so spawnable kinds and read-only
//! recognizable process names can evolve independently. `dsh` remains disabled per Q25.

use crate::error::{ErrorCode, PatmatError};
use crate::identity::HostKind;

pub use crate::address::{
    MAX_DISPLAY_COLS, display_cols, is_hc_reserved_name, is_valid_full_name, slug,
    validate_display_name as check_display_name_width,
};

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

/// Spawn kind aliases (`alias -> canonical`, rulings Q24 & Phase 2 Issue #25).
pub const SPAWN_KIND_ALIASES: &[(&str, &str)] = &[
    ("claude-code", "claude"),
    ("kimi-code", "kimi"),
    ("kimi-cli", "kimi"),
    ("antigravity", "agy"),
    ("antigravity-cli", "agy"),
];

/// Executable names searched (in canonical-before-alias order) when probing a Kimi installation.
pub const KIMI_EXECUTABLE_CANDIDATES: &[&str] = &["kimi", "kimi-code", "kimi-cli"];

/// Return candidate executable filenames to probe for a CLI kind (canonical name first, then
/// supported executable aliases).
pub fn cli_executable_candidates(kind: &str) -> Vec<&str> {
    match kind.trim() {
        "kimi" | "kimi-code" | "kimi-cli" => KIMI_EXECUTABLE_CANDIDATES.to_vec(),
        "claude" | "claude-code" => vec!["claude"],
        "agy" | "antigravity" | "antigravity-cli" => vec!["agy"],
        other if !other.is_empty() => vec![other],
        _ => Vec::new(),
    }
}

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

/// Flatten newlines, tabs, and control characters into a single trimmed safe line (delegates to
/// `envelope::sanitize_single_line` per rulings Q19).
pub fn sanitize_one_line(raw: &str) -> Result<String, PatmatError> {
    crate::envelope::sanitize_single_line(raw)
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

/// Build the exact CLI argument vector passed to the spawned agent binary (rulings Q24, #23, #25):
/// - Codex on both hosts: prepend `-c check_for_update_on_startup=false` (unless already supplied)
/// - Codex on `hc`: additionally prepend `--no-daemon` ahead of `-c ...` (unless already supplied)
/// - Kimi on both hosts: NEVER inject a hardcoded paid fallback model (`-m`/`--model`) or
///   unverified approval-bypass flags (`-y`/`--yolo`/`--auto`); pass caller/preset args verbatim.
///   Process-title truncation without `--model` is handled via full executable path launch on `hc`
///   and corroborated truncated-title recognition in `patmat_core::identity`.
pub fn build_spawn_cli_args(host: HostKind, kind: &str, extra: &[String]) -> Vec<String> {
    let mut args = Vec::with_capacity(extra.len() + 3);
    if kind == "codex" {
        if host == HostKind::Hc && !extra.iter().any(|a| a == "--no-daemon") {
            args.push("--no-daemon".to_string());
        }
        let has_update_cfg = extra.windows(2).any(|w| {
            (w[0] == "-c" || w[0] == "--config") && w[1] == "check_for_update_on_startup=false"
        }) || extra.iter().any(|a| {
            a == "-c=check_for_update_on_startup=false"
                || a == "--config=check_for_update_on_startup=false"
        });
        if !has_update_cfg {
            args.push("-c".to_string());
            args.push("check_for_update_on_startup=false".to_string());
        }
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
        assert_eq!(normalize_spawn_kind("kimi").unwrap(), "kimi");
        assert_eq!(normalize_spawn_kind("kimi-code").unwrap(), "kimi");
        assert_eq!(normalize_spawn_kind("kimi-cli").unwrap(), "kimi");
        assert_eq!(normalize_spawn_kind("antigravity").unwrap(), "agy");
        assert_eq!(normalize_spawn_kind("antigravity-cli").unwrap(), "agy");
        assert_eq!(normalize_spawn_kind("codex").unwrap(), "codex");

        assert_eq!(
            cli_executable_candidates("kimi"),
            vec!["kimi", "kimi-code", "kimi-cli"]
        );
        assert_eq!(
            cli_executable_candidates("kimi-code"),
            vec!["kimi", "kimi-code", "kimi-cli"]
        );
        assert_eq!(
            cli_executable_candidates("kimi-cli"),
            vec!["kimi", "kimi-code", "kimi-cli"]
        );

        let dsh = normalize_spawn_kind("dsh").unwrap_err();
        assert_eq!(dsh.code, ErrorCode::ClientUnsupported);
        assert_eq!(dsh.exit_code, 12);

        for bad in [
            "sh", "bash", "zsh", "python3", "node", "/bin/sh", "./evil", "kimi-1.2",
        ] {
            let err = normalize_spawn_kind(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::UnsupportedKind, "bad kind: {bad}");
            assert_eq!(err.exit_code, 2);
        }

        // Kimi launch args NEVER inject a hardcoded paid fallback model or unverified risky flags.
        assert!(build_spawn_cli_args(HostKind::Herdr, "kimi", &[]).is_empty());
        assert!(build_spawn_cli_args(HostKind::Hc, "kimi", &[]).is_empty());
        assert_eq!(
            build_spawn_cli_args(HostKind::Hc, "kimi", &["--model".into(), "custom".into()]),
            vec!["--model", "custom"]
        );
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

    #[test]
    fn sanitize_one_line_strips_tabs_collapses_whitespace_and_trims() {
        assert_eq!(sanitize_one_line("\t ").unwrap(), "");
        assert_eq!(
            sanitize_one_line("  a\t\tb\r\nc\u{2028}d  ").unwrap(),
            "a b c d"
        );
        assert_eq!(sanitize_one_line("\x07hi\tthere\x1b").unwrap(), "hi there");
        let err = sanitize_one_line("bad\0arg").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }
}
