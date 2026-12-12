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
    ("antigravity", "agy"),
    ("antigravity-cli", "agy"),
];

/// Normalize a host process name: basename, strip one leading `-`, ASCII lowercase.
/// No argv parsing, no version/wrapper stripping.
pub fn normalize_process_name(raw: &str) -> String {
    let base = raw.rsplit('/').next().unwrap_or(raw);
    let stripped = base.strip_prefix('-').unwrap_or(base);
    stripped.to_ascii_lowercase()
}

/// True when `raw` normalizes to one of the known interactive shells.
pub fn is_shell_name(raw: &str) -> bool {
    let norm = normalize_process_name(raw);
    SHELL_NAMES.contains(&norm.as_str())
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
/// 3. Shell exclusion runs FIRST: any shell foreground/program excludes the terminal even if
///    `reported == true` or `patmat.name` exists.
/// 4. Path 1 (`reported == true`): listed and eligible (unless status contradicts, e.g. missing).
/// 5. Path 2 (`reported == false`): listed ONLY for read-only discovery when `patmat.name` is
///    non-empty AND normalized process name is an exact known agent name or alias;
///    `delivery_eligible` remains `false`.
pub fn classify_hc_terminal(
    state: &str,
    reported: bool,
    foreground_name: Option<&str>,
    program_name: Option<&str>,
    patmat_name: Option<&str>,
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
        .filter(|s| !s.is_empty())
        .or_else(|| program_name.filter(|s| !s.is_empty()))
        .unwrap_or("");

    // Shell exclusion FIRST, even when reported=true or patmat.name is set.
    if !proc_name.is_empty() && is_shell_name(proc_name) {
        return none;
    }

    if reported {
        return HcTerminalClassification {
            listed: true,
            identity_verified: has_incarnation,
            delivery_eligible: true,
        };
    }

    let has_label = patmat_name.is_some_and(|s| !s.is_empty());
    if has_label && !proc_name.is_empty() && recognize_agent_name(proc_name).is_some() {
        return HcTerminalClassification {
            listed: true,
            identity_verified: has_incarnation,
            // Read-only discovery only; label + process name alone never authorizes `hc send`.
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

        // Reported=true without patmat.name and non-allowlist program is still listed
        let c = classify_hc_terminal("live", true, Some("custom-reporter"), None, None, false);
        assert!(c.listed && c.delivery_eligible && !c.identity_verified);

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
}
