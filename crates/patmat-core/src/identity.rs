//! Caller claims and ordinary entry selection (rulings Q11-Q13).
//!
//! The CLI and MCP adapters only *collect* claims from their environment; the daemon verifies them
//! against live host evidence on every call. Nothing here grants authority.

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, PatmatError};

/// Shell process names always excluded from rosters and delivery (rulings Q13 & board #25).
pub const SHELL_NAMES: &[&str] = &[
    "sh", "bash", "zsh", "fish", "dash", "ash", "ksh", "mksh", "csh", "tcsh", "nu", "elvish",
    "xonsh", "pwsh",
];

/// Canonical recognizable coding agent process names (board #25 Q1; excludes `dsh` per Q25).
/// Modeled separately from spawnable kinds so future tickets can diverge safely.
pub const KNOWN_AGENT_NAMES: &[&str] = &[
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

/// Exact recognizable aliases (`alias -> canonical`).
pub const RECOGNIZABLE_AGENT_ALIASES: &[(&str, &str)] = &[
    ("claude-code", "claude"),
    ("kimi-code", "kimi"),
    ("kimi-cli", "kimi"),
    ("kimi code", "kimi"),
    ("antigravity", "agy"),
    ("antigravity-cli", "agy"),
];

/// Known Kimi process titles that may be truncated by OS `setproctitle` / short `argv` buffers
/// when launched without `--model` or extra flags (Phase 2 Issue #25).
const KIMI_TRUNCATABLE_PROCESS_TITLES: &[&str] = &["kimi code", "kimi-code", "kimi-cli"];

/// Generic runtimes, interpreters, editors, and unmanaged CLIs that must never be classified as
/// coding agents on `hc` via stale `reported=true` or self-matching `status.app` (excludes `dsh`
/// per Q25; managed `dsh` uses dedicated daemon ACP bindings).
pub const EXCLUDED_NON_AGENT_NAMES: &[&str] = &[
    "dsh", "node", "nodejs", "bun", "deno", "python", "python3", "ruby", "perl", "java", "vim",
    "nvim", "vi", "nano", "less", "more", "cat", "git", "cargo", "make", "ssh", "tmux", "screen",
];

/// Normalize a host process name: trim, basename, strip one leading `-`, ASCII lowercase.
/// No argv parsing, no version/wrapper stripping.
pub fn normalize_process_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let stripped = base.strip_prefix('-').unwrap_or(base);
    stripped.to_ascii_lowercase()
}

/// True when `raw` normalizes to one of the known interactive shells.
pub fn is_shell_name(raw: &str) -> bool {
    let norm = normalize_process_name(raw);
    SHELL_NAMES.contains(&norm.as_str())
}

/// True when `raw` normalizes to an excluded non-agent runtime/tool or unmanaged `dsh`.
pub fn is_excluded_non_agent_name(raw: &str) -> bool {
    let norm = normalize_process_name(raw);
    EXCLUDED_NON_AGENT_NAMES.contains(&norm.as_str())
}

/// Returns the canonical agent kind if `raw` is an exact match for a known agent name or alias.
pub fn recognize_agent_name(raw: &str) -> Option<&'static str> {
    let norm = normalize_process_name(raw);
    if let Some(&k) = KNOWN_AGENT_NAMES.iter().find(|&&k| k == norm) {
        return Some(k);
    }
    RECOGNIZABLE_AGENT_ALIASES
        .iter()
        .find(|&&(alias, _)| alias == norm)
        .map(|&(_, canonical)| canonical)
}

/// True when `raw` normalizes to a strict proper prefix (length >= 3) of a known Kimi process
/// title (`"kimi code"`, `"kimi-code"`, `"kimi-cli"`), such as `"kim"`, `"kimi c"`, `"kimi co"`,
/// `"kimi cod"`, `"kimi-"`, `"kimi-c"`, `"kimi-co"`, `"kimi-cod"`, or `"kimi-cl"`.
///
/// Explicitly rejects exact known names (handled by [`recognize_agent_name`]), versioned/wrapper
/// binaries (`"kimi-1.2"`, `"kimi-wrapper"`, `"kimi-code-worker"`), shells, and excluded runtimes.
/// Callers MUST require independent corroboration (`program.name` resolving to `"kimi"` or
/// `reported == true` with `status.app` resolving to `"kimi"`) before treating a truncated title
/// as Kimi.
pub fn is_kimi_truncated_process_title(raw: &str) -> bool {
    let norm = normalize_process_name(raw);
    if norm.len() < 3
        || is_shell_name(&norm)
        || is_excluded_non_agent_name(&norm)
        || recognize_agent_name(&norm).is_some()
    {
        return false;
    }
    KIMI_TRUNCATABLE_PROCESS_TITLES
        .iter()
        .any(|&title| title.len() > norm.len() && title.starts_with(norm.as_str()))
}

/// Recognize a live terminal's canonical agent kind from `foreground.name` and optional
/// `program.name`, supporting exact known names/aliases (including `kimi`, `kimi-code`,
/// `kimi-cli`, and `Kimi Code`) plus program-corroborated truncated Kimi process titles
/// (Issue #25) without loosening shell, excluded-runtime, versioned-binary (`kimi-1.2`), or
/// uncorroborated-name rejection.
pub fn recognize_agent_process(
    foreground_name: Option<&str>,
    program_name: Option<&str>,
) -> Option<&'static str> {
    let fg = foreground_name.map(str::trim).filter(|s| !s.is_empty());
    let prog = program_name.map(str::trim).filter(|s| !s.is_empty());

    if let Some(fg_name) = fg {
        if is_shell_name(fg_name) || is_excluded_non_agent_name(fg_name) {
            return None;
        }
        if let Some(known) = recognize_agent_name(fg_name) {
            return Some(known);
        }
        if is_kimi_truncated_process_title(fg_name)
            && prog.and_then(recognize_agent_name) == Some("kimi")
        {
            return Some("kimi");
        }
        return None;
    }

    let prog_name = prog?;
    if is_shell_name(prog_name) || is_excluded_non_agent_name(prog_name) {
        return None;
    }
    recognize_agent_name(prog_name)
}

/// Canonicalize a `status.app` identifier for corroboration against live process names.
fn canonical_status_app_name(raw: &str) -> String {
    let norm = normalize_process_name(raw.trim());
    let hyphenated = norm.replace('_', "-");
    recognize_agent_name(&hyphenated)
        .map(str::to_string)
        .unwrap_or(norm)
}

/// Verify whether a live `hc` terminal process corroborates `reported == true` and optional
/// `status.app`, rejecting stale `reported=true` / stale `status.app` left behind after an old
/// agent exits and the terminal is reused for an unmanaged process (e.g. `node`, `dsh`, `python3`)
/// or a different agent.
pub fn corroborated_reported_agent_kind(
    proc_name: &str,
    status_app: Option<&str>,
) -> Option<String> {
    if proc_name.is_empty() || is_shell_name(proc_name) || is_excluded_non_agent_name(proc_name) {
        return None;
    }

    let norm_proc = normalize_process_name(proc_name);
    let recognized_proc = recognize_agent_name(proc_name);
    let canonical_proc = recognized_proc
        .map(str::to_string)
        .unwrap_or_else(|| norm_proc.clone());

    if let Some(raw_app) = status_app.map(str::trim).filter(|s| !s.is_empty()) {
        if is_shell_name(raw_app) || is_excluded_non_agent_name(raw_app) {
            return None;
        }
        let canonical_app = canonical_status_app_name(raw_app);
        if is_shell_name(&canonical_app) || is_excluded_non_agent_name(&canonical_app) {
            return None;
        }
        if canonical_proc == canonical_app {
            return Some(canonical_proc);
        }
        return None;
    }

    recognized_proc.map(str::to_string)
}

/// Program-aware variant of [`corroborated_reported_agent_kind`] that also accepts truncated Kimi
/// process titles when independently corroborated by a Kimi `program.name` and/or matching
/// `status.app = "kimi"` (or Kimi alias), while still rejecting stale `reported=true` /
/// mismatched `status.app`, shells, excluded runtimes, and uncorroborated truncated names.
pub fn corroborated_reported_agent_kind_with_program(
    foreground_name: Option<&str>,
    program_name: Option<&str>,
    status_app: Option<&str>,
) -> Option<String> {
    let fg = foreground_name.map(str::trim).filter(|s| !s.is_empty());
    let prog = program_name.map(str::trim).filter(|s| !s.is_empty());
    let proc_name = fg.or(prog).unwrap_or("");
    if proc_name.is_empty() || is_shell_name(proc_name) || is_excluded_non_agent_name(proc_name) {
        return None;
    }

    if let Some(kind) = corroborated_reported_agent_kind(proc_name, status_app) {
        return Some(kind);
    }

    if let Some(fg_name) = fg {
        if is_kimi_truncated_process_title(fg_name) {
            let prog_is_kimi = prog.and_then(recognize_agent_name) == Some("kimi");
            if let Some(raw_app) = status_app.map(str::trim).filter(|s| !s.is_empty()) {
                if !is_shell_name(raw_app)
                    && !is_excluded_non_agent_name(raw_app)
                    && canonical_status_app_name(raw_app) == "kimi"
                {
                    return Some("kimi".to_string());
                }
                return None;
            }
            if prog_is_kimi {
                return Some("kimi".to_string());
            }
        }
    }

    None
}

/// Separate classification dimensions for a host terminal/agent (board #25 Q1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HcTerminalClassification {
    pub listed: bool,
    pub identity_verified: bool,
    pub delivery_eligible: bool,
}

/// Classify a live `hc` terminal for roster inclusion and delivery eligibility (board #25 Q1).
///
/// Precedence:
/// 1. Only `state == "live"` can ever be listed or delivery-eligible.
/// 2. Process name is `foreground.name` if non-empty, else `program.name` if non-empty, else `""`.
/// 3. Live non-shell, non-excluded process evidence is required FIRST: empty process names,
///    shells, generic runtimes (`node`, `python3`, etc.), and unmanaged `dsh` are ALWAYS excluded
///    even if stale `reported == true`, stale `status.app`, or `patmat.name` exists.
/// 4. Path 1 (`reported == true`): listed and delivery-eligible ONLY when live process identity
///    corroborates `status.app` (or is a recognized coding agent when `status.app` is absent).
/// 5. Path 2 (`reported == false` or uncorroborated stale `reported == true`): listed ONLY for
///    read-only discovery when `patmat.name` is non-empty AND normalized process name is an exact
///    known agent name or alias; `delivery_eligible` remains `false`.
pub fn classify_hc_terminal(
    state: &str,
    reported: bool,
    foreground_name: Option<&str>,
    program_name: Option<&str>,
    patmat_name: Option<&str>,
    has_incarnation: bool,
) -> HcTerminalClassification {
    classify_hc_terminal_with_status(
        state,
        reported,
        foreground_name,
        program_name,
        patmat_name,
        None,
        has_incarnation,
    )
}

/// Status-aware variant of [`classify_hc_terminal`] that also checks `status.app` corroboration
/// against the live process so stale `reported=true` + stale `status.app` left behind in a reused
/// terminal cannot misidentify an unmanaged process or a different agent.
pub fn classify_hc_terminal_with_status(
    state: &str,
    reported: bool,
    foreground_name: Option<&str>,
    program_name: Option<&str>,
    patmat_name: Option<&str>,
    status_app: Option<&str>,
    has_incarnation: bool,
) -> HcTerminalClassification {
    let none = HcTerminalClassification {
        listed: false,
        identity_verified: false,
        delivery_eligible: false,
    };
    if state != "live" {
        return none;
    }

    let proc_name = foreground_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| program_name.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("");

    // Require live non-shell, non-excluded process evidence FIRST, even when reported=true or patmat.name is set.
    if proc_name.is_empty() || is_shell_name(proc_name) || is_excluded_non_agent_name(proc_name) {
        return none;
    }

    if reported
        && corroborated_reported_agent_kind_with_program(foreground_name, program_name, status_app)
            .is_some()
    {
        return HcTerminalClassification {
            listed: true,
            identity_verified: has_incarnation,
            delivery_eligible: true,
        };
    }

    let has_label = patmat_name.is_some_and(|s| !s.is_empty());
    if has_label && recognize_agent_process(foreground_name, program_name).is_some() {
        return HcTerminalClassification {
            listed: true,
            identity_verified: has_incarnation,
            // Read-only discovery only; label + process name (or stale reported) never authorizes `hc send`.
            delivery_eligible: false,
        };
    }

    none
}

/// The two terminal hosts patmat collaborates through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostKind {
    /// The terminal herdr (named sessions, `herdr agent ...`).
    Herdr,
    /// herdr-core, which runs the Herdr app's terminals (`hc ...`).
    Hc,
}

impl HostKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HostKind::Herdr => "herdr",
            HostKind::Hc => "hc",
        }
    }
}

/// What an ordinary client claims about where it runs. Collected from the environment named in
/// rulings Q12; verified by the daemon before use.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerClaims {
    pub host: Option<HostKind>,
    /// herdr pane id (`HERDR_PANE_ID`) or hc terminal address (`HC_TERMINAL_ID`).
    pub pane_id: Option<String>,
    /// herdr session socket (`HERDR_SOCKET_PATH`).
    pub socket_path: Option<String>,
    /// herdr-core endpoint (`HC_TERMINAL_SOCKET`).
    pub hc_terminal_socket: Option<String>,
    /// hc routing scope (`HC_SCOPE`); routing evidence only, never broadens scope.
    pub hc_scope: Option<String>,
    /// Codex thread id: the per-call MCP `_meta` value, else `CODEX_THREAD_ID`.
    pub thread_id: Option<String>,
    pub cwd: Option<String>,
    pub pid: Option<u32>,
}

/// Agent incarnation evidence (rulings Q11): what distinguishes this agent from a replacement in the
/// same pane. `kind` is `host_session` (a host-provided agent session id) or `process` (foreground
/// pid plus creation time). Absent evidence means the identity is unverified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incarnation {
    pub kind: String,
    pub value: String,
    /// Where the evidence came from, e.g. `herdr:agent_session` or `hc:foreground_pid`.
    pub source: String,
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.is_empty())
}

/// Select the ordinary entry from an environment lookup (rulings Q13):
///
/// ```text
/// HERDR_ENV=1 and HERDR_PANE_ID present  -> herdr
/// HERDR_ENV=1 and HERDR_PANE_ID absent   -> missing_pane (no fall-through to the outer app)
/// otherwise HC_TERMINAL_ID present       -> hc
/// otherwise                              -> not_in_host
/// ```
///
/// `thread_override` is a per-call Codex thread id (MCP `_meta`), which wins over `CODEX_THREAD_ID`.
pub fn select_entry(
    env: impl Fn(&str) -> Option<String>,
    thread_override: Option<String>,
) -> Result<CallerClaims, PatmatError> {
    let thread_id = non_empty(thread_override).or_else(|| non_empty(env("CODEX_THREAD_ID")));
    let cwd = non_empty(env("PWD"));
    if env("HERDR_ENV").as_deref() == Some("1") {
        let Some(pane) = non_empty(env("HERDR_PANE_ID")) else {
            return Err(PatmatError::new(
                ErrorCode::MissingPane,
                "HERDR_ENV=1 is set, but HERDR_PANE_ID is empty. Start this agent inside a herdr pane (or pass HERDR_PANE_ID to the MCP server), then try again.",
            ));
        };
        return Ok(CallerClaims {
            host: Some(HostKind::Herdr),
            pane_id: Some(pane),
            socket_path: non_empty(env("HERDR_SOCKET_PATH")),
            thread_id,
            cwd,
            ..CallerClaims::default()
        });
    }
    if let Some(term) = non_empty(env("HC_TERMINAL_ID")) {
        return Ok(CallerClaims {
            host: Some(HostKind::Hc),
            pane_id: Some(term),
            hc_terminal_socket: non_empty(env("HC_TERMINAL_SOCKET")),
            hc_scope: non_empty(env("HC_SCOPE")),
            thread_id,
            cwd,
            ..CallerClaims::default()
        });
    }
    Err(PatmatError::new(
        ErrorCode::NotInHost,
        "Not inside herdr or the Herdr app (neither HERDR_ENV=1 nor HC_TERMINAL_ID is set). Start this agent inside one of them, then try again.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn herdr_wins_when_nested_inside_the_app() {
        let claims = select_entry(
            env_of(&[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", "w1:p2"),
                ("HERDR_SOCKET_PATH", "/s/herdr.sock"),
                ("HC_TERMINAL_ID", "t7"),
            ]),
            None,
        )
        .unwrap();
        assert_eq!(claims.host, Some(HostKind::Herdr));
        assert_eq!(claims.pane_id.as_deref(), Some("w1:p2"));
        assert_eq!(claims.socket_path.as_deref(), Some("/s/herdr.sock"));
        assert_eq!(claims.hc_terminal_socket, None);
    }

    #[test]
    fn incomplete_inner_herdr_does_not_fall_through_to_the_app() {
        let err = select_entry(
            env_of(&[("HERDR_ENV", "1"), ("HC_TERMINAL_ID", "t7")]),
            None,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::MissingPane);
        assert!(err.message.contains("HERDR_PANE_ID is empty"));
    }

    #[test]
    fn app_terminal_and_outside_host() {
        let claims = select_entry(
            env_of(&[
                ("HERDR_ENV", "0"),
                ("HC_TERMINAL_ID", "t1"),
                ("HC_SCOPE", "s"),
            ]),
            None,
        )
        .unwrap();
        assert_eq!(claims.host, Some(HostKind::Hc));
        assert_eq!(claims.hc_scope.as_deref(), Some("s"));
        let err = select_entry(env_of(&[]), None).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotInHost);
        assert!(err.message.contains("Not inside herdr or the Herdr app"));
    }

    #[test]
    fn per_call_thread_id_wins_over_inherited_one() {
        let env = env_of(&[
            ("HERDR_ENV", "1"),
            ("HERDR_PANE_ID", "w1:p1"),
            ("CODEX_THREAD_ID", "old"),
        ]);
        assert_eq!(
            select_entry(&env, Some("new".into()))
                .unwrap()
                .thread_id
                .as_deref(),
            Some("new")
        );
        assert_eq!(
            select_entry(&env, Some(String::new()))
                .unwrap()
                .thread_id
                .as_deref(),
            Some("old")
        );
    }

    #[test]
    fn hc_classification_edge_case_matrix() {
        // Path 1: reported=true with non-shell foreground
        let c = classify_hc_terminal("live", true, Some("claude"), None, Some("app"), true);
        assert_eq!(
            c,
            HcTerminalClassification {
                listed: true,
                identity_verified: true,
                delivery_eligible: true
            }
        );

        // Reported=true without patmat.name for a custom reporter requires matching status.app;
        // without status.app corroboration, unrecognized processes fail closed!
        let c_uncorroborated =
            classify_hc_terminal("live", true, Some("custom-reporter"), None, None, false);
        assert!(
            !c_uncorroborated.listed && !c_uncorroborated.delivery_eligible,
            "unrecognized process with reported=true but no status.app must fail closed"
        );
        let c_corroborated = classify_hc_terminal_with_status(
            "live",
            true,
            Some("custom-reporter"),
            None,
            None,
            Some("custom-reporter"),
            false,
        );
        assert!(
            c_corroborated.listed
                && c_corroborated.delivery_eligible
                && !c_corroborated.identity_verified
        );

        // Shell exclusion FIRST: even reported=true + patmat.name is excluded when foreground is a shell
        for shell in [
            "sh",
            "-zsh",
            "/bin/bash",
            "/opt/homebrew/bin/FISH",
            "-pwsh",
            "nu",
            "elvish",
            "xonsh",
        ] {
            let c = classify_hc_terminal(
                "live",
                true,
                Some(shell),
                Some("codex"),
                Some("ghost"),
                true,
            );
            assert!(
                !c.listed && !c.delivery_eligible,
                "shell {shell} must be excluded"
            );
        }

        // Shell foreground + codex program: foreground wins -> excluded!
        let c = classify_hc_terminal(
            "live",
            false,
            Some("zsh"),
            Some("codex"),
            Some("ghost"),
            true,
        );
        assert!(!c.listed);

        // Missing/empty foreground + kimi program -> falls back to program.name -> listed (read-only)
        let c = classify_hc_terminal(
            "live",
            false,
            None,
            Some("/usr/local/bin/KIMI"),
            Some("kimi-dev"),
            true,
        );
        assert_eq!(
            c,
            HcTerminalClassification {
                listed: true,
                identity_verified: true,
                delivery_eligible: false
            }
        );
        let c = classify_hc_terminal(
            "live",
            false,
            Some(""),
            Some("kimi"),
            Some("kimi-dev"),
            false,
        );
        assert!(c.listed && !c.delivery_eligible);

        // Both missing -> excluded
        let c = classify_hc_terminal("live", false, None, None, Some("ghost"), true);
        assert!(!c.listed);

        // Aliases & paths & casing
        for alias in [
            "antigravity",
            "/opt/bin/antigravity-cli",
            "-CLAUDE-CODE",
            "AGY",
        ] {
            let c = classify_hc_terminal("live", false, Some(alias), None, Some("a"), true);
            assert!(
                c.listed && !c.delivery_eligible,
                "alias {alias} must be listed read-only"
            );
        }

        // R1 & non-exact names MUST be excluded when reported=false
        for bad in [
            "node",
            "dsh",
            "python3",
            "kimi-1.2",
            "codex-wrapper",
            "claude-helper",
            "vim",
        ] {
            let c = classify_hc_terminal("live", false, Some(bad), Some("claude"), Some("x"), true);
            assert!(
                !c.listed && !c.delivery_eligible,
                "{bad} must NOT be listed"
            );
        }

        // Non-live state -> always excluded
        let c = classify_hc_terminal("exited", true, Some("claude"), None, Some("app"), true);
        assert!(!c.listed);

        // Empty patmat.name with reported=false -> excluded
        let c = classify_hc_terminal("live", false, Some("kimi"), None, Some(""), true);
        assert!(!c.listed);
        let c = classify_hc_terminal("live", false, Some("kimi"), None, None, true);
        assert!(!c.listed);
    }

    #[test]
    fn stale_reported_and_status_app_terminal_reuse_and_unmanaged_dsh_rejected() {
        // Reused terminal after old `claude` exited leaves stale `reported=true`, stale
        // `status.app="claude"`, and `patmat.name="app"`: unmanaged runtimes/CLIs MUST be excluded!
        for unmanaged in [
            "node",
            "/opt/homebrew/bin/node",
            "dsh",
            "/opt/homebrew/bin/dsh",
            "-DSH",
            "python3",
            "vim",
            "cargo",
            "custom-other",
        ] {
            let c = classify_hc_terminal_with_status(
                "live",
                true,
                Some(unmanaged),
                Some("zsh"),
                Some("app"),
                Some("claude"),
                true,
            );
            assert!(
                !c.listed && !c.identity_verified && !c.delivery_eligible,
                "stale reported+status.app must NOT classify reused terminal running {unmanaged}"
            );
        }

        // Unmanaged `dsh` and generic runtime `node` MUST remain excluded even if `status.app`
        // matches their own name!
        for (proc_name, app) in [("dsh", "dsh"), ("node", "node"), ("python3", "python3")] {
            let c = classify_hc_terminal_with_status(
                "live",
                true,
                Some(proc_name),
                None,
                Some("x"),
                Some(app),
                true,
            );
            assert!(
                !c.listed && !c.identity_verified && !c.delivery_eligible,
                "excluded process {proc_name} with status.app={app} must stay unlisted"
            );
        }

        // Missing both foreground and program names must fail closed even with reported=true.
        let empty_proc = classify_hc_terminal_with_status(
            "live",
            true,
            None,
            None,
            Some("app"),
            Some("claude"),
            true,
        );
        assert!(!empty_proc.listed && !empty_proc.delivery_eligible);

        // Reused terminal running unreported `kimi` with stale `reported=true, status.app="claude"`:
        // MUST downgrade to read-only discovery (`delivery_eligible=false`) when labeled, and NOT
        // inherit stale `delivery_eligible=true` from dead `claude`!
        let reused_kimi_labeled = classify_hc_terminal_with_status(
            "live",
            true,
            Some("kimi"),
            Some("zsh"),
            Some("app"),
            Some("claude"),
            true,
        );
        assert_eq!(
            reused_kimi_labeled,
            HcTerminalClassification {
                listed: true,
                identity_verified: true,
                delivery_eligible: false,
            }
        );
        let reused_kimi_unlabeled = classify_hc_terminal_with_status(
            "live",
            true,
            Some("kimi"),
            Some("zsh"),
            None,
            Some("claude"),
            true,
        );
        assert!(!reused_kimi_unlabeled.listed && !reused_kimi_unlabeled.delivery_eligible);

        // Corroborated alias matches remain listed & delivery-eligible.
        for (proc_name, app) in [
            ("claude-code", "claude"),
            ("claude", "claude_code"),
            ("/opt/bin/antigravity-cli", "agy"),
            ("agy", "antigravity_cli"),
        ] {
            let c = classify_hc_terminal_with_status(
                "live",
                true,
                Some(proc_name),
                None,
                None,
                Some(app),
                true,
            );
            assert_eq!(
                c,
                HcTerminalClassification {
                    listed: true,
                    identity_verified: true,
                    delivery_eligible: true,
                },
                "corroborated alias {proc_name} / {app} must remain eligible"
            );
        }
    }

    #[test]
    fn kimi_aliases_truncated_process_titles_and_hc_readonly_boundary() {
        // 1. Exact Kimi aliases and process titles normalize to canonical "kimi".
        for alias in [
            "kimi",
            "/Users/alice/.kimi-code/bin/kimi",
            "kimi-code",
            "/Users/alice/.kimi-code/bin/kimi-code",
            "-KIMI-CODE",
            "kimi-cli",
            "/opt/homebrew/bin/kimi-cli",
            "Kimi Code",
            "Kimi ",
        ] {
            assert_eq!(recognize_agent_name(alias), Some("kimi"), "alias={alias:?}");
            assert!(
                !is_kimi_truncated_process_title(alias),
                "exact alias {alias:?} must not be classified as truncated"
            );
        }

        // 2. Strict truncated Kimi process titles require independent corroboration.
        for truncated in [
            "kim", "Kimi C", "Kimi Co", "Kimi Cod", "kimi-", "kimi-c", "kimi-co", "kimi-cod",
            "kimi-cl",
        ] {
            assert!(
                is_kimi_truncated_process_title(truncated),
                "expected truncated Kimi title: {truncated:?}"
            );
            assert_eq!(
                recognize_agent_name(truncated),
                None,
                "truncated {truncated:?} must NOT match standalone without corroboration"
            );
            // Uncorroborated (no Kimi program) -> rejected on hc!
            let uncorroborated = classify_hc_terminal(
                "live",
                false,
                Some(truncated),
                Some("zsh"),
                Some("kimi-dev"),
                true,
            );
            assert!(
                !uncorroborated.listed && !uncorroborated.delivery_eligible,
                "uncorroborated truncated {truncated:?} must fail closed"
            );
            // Corroborated by Kimi program.name -> listed read-only ONLY when labeled, NEVER delivery_eligible!
            let corroborated = classify_hc_terminal(
                "live",
                false,
                Some(truncated),
                Some("/Users/alice/.kimi-code/bin/kimi"),
                Some("kimi-dev"),
                true,
            );
            assert_eq!(
                corroborated,
                HcTerminalClassification {
                    listed: true,
                    identity_verified: true,
                    delivery_eligible: false,
                },
                "program-corroborated {truncated:?} must be listed read-only"
            );
            assert_eq!(
                recognize_agent_process(Some(truncated), Some("kimi-code")),
                Some("kimi")
            );
            // Unlabeled even with Kimi program -> stays unlisted!
            let unlabeled =
                classify_hc_terminal("live", false, Some(truncated), Some("kimi"), None, true);
            assert!(!unlabeled.listed && !unlabeled.delivery_eligible);
        }

        // 3. Versioned/wrapper/worker binaries and shells MUST stay rejected even with Kimi program.
        for rejected in [
            "ki",
            "kimi-1.2",
            "kimi-wrapper",
            "kimi-helper",
            "kimi-code-worker",
            "zsh",
            "bash",
            "node",
            "dsh",
            "python3",
        ] {
            assert!(
                !is_kimi_truncated_process_title(rejected),
                "{rejected:?} must not match truncated Kimi title"
            );
            assert_eq!(
                recognize_agent_process(Some(rejected), Some("kimi")),
                None,
                "{rejected:?} must fail closed even with program=kimi"
            );
            let c = classify_hc_terminal(
                "live",
                false,
                Some(rejected),
                Some("kimi"),
                Some("kimi-dev"),
                true,
            );
            assert!(!c.listed && !c.delivery_eligible, "{rejected:?} rejected");
        }

        // 4. Stale `reported=true` + `status.app="claude"` on reused terminal running Kimi alias or
        //    corroborated truncated title downgrades to read-only (never inherits claude delivery!).
        for fg in ["kimi-code", "kimi-cli", "Kimi Code", "Kimi Cod"] {
            let stale = classify_hc_terminal_with_status(
                "live",
                true,
                Some(fg),
                Some("kimi"),
                Some("kimi-dev"),
                Some("claude"),
                true,
            );
            assert_eq!(
                stale,
                HcTerminalClassification {
                    listed: true,
                    identity_verified: true,
                    delivery_eligible: false,
                },
                "stale claude status must never make Kimi ({fg}) delivery_eligible"
            );
        }

        // 5. Genuine host-reported Kimi (`reported=true` + matching `status.app`) IS delivery-eligible,
        //    including truncated `Kimi Cod` with `program=zsh` when `status.app` corroborates Kimi.
        for (fg, prog, app) in [
            ("kimi-code", None, Some("kimi")),
            ("kimi-cli", None, Some("kimi_cli")),
            ("Kimi Code", Some("zsh"), Some("kimi_code")),
            ("Kimi Cod", Some("zsh"), Some("kimi")),
            ("Kimi Cod", Some("kimi"), Some("kimi")),
            ("kimi-", Some("zsh"), Some("kimi-code")),
            ("kimi-cod", Some("kimi-code"), None),
        ] {
            let ok =
                classify_hc_terminal_with_status("live", true, Some(fg), prog, None, app, true);
            assert_eq!(
                ok,
                HcTerminalClassification {
                    listed: true,
                    identity_verified: true,
                    delivery_eligible: true,
                },
                "reported Kimi fg={fg} prog={prog:?} app={app:?}"
            );
        }
    }
}
