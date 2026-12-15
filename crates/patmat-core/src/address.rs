//! Target addressing, disambiguation, card name validation, and auto-name derivation (rulings Q13).

use crate::error::{ErrorCode, PatmatError};
use crate::identity::{HostKind, recognize_agent_name};
use crate::ids::{IdKind, is_id};
use crate::naming_config::DefaultFullNameRule;

/// Allowed Phase 1 desktop management client IDs and their display names (rulings Q22).
pub const DESKTOP_CLIENTS: &[(&str, &str)] = &[
    ("antigravity-desktop", "Antigravity Desktop"),
    ("codex-desktop", "Codex Desktop"),
    ("deepseek-desktop", "DeepSeek Harness Desktop"),
    ("claude-desktop", "Claude Desktop"),
];

/// Return the canonical display name for an allowed desktop management client ID (rulings Q22).
pub fn desktop_display_name(client_id: &str) -> Option<&'static str> {
    DESKTOP_CLIENTS
        .iter()
        .find(|&&(id, _)| id == client_id)
        .map(|&(_, display)| display)
}

/// Maximum display columns for `--name` / short label (mirrors `scripts/patmat` and `patmat-proto`).
pub const MAX_DISPLAY_COLS: usize = 12;

/// Validate an agent full name against `^[a-z][a-z0-9_-]{0,31}$` (rulings Q13).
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
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Validate a full name and return a structured `InvalidArgument` error on failure.
pub fn validate_full_name(name: &str) -> Result<(), PatmatError> {
    if !is_valid_full_name(name) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("The full name must match [a-z][a-z0-9_-]{{0,31}}: {name}"),
        )
        .with_stage("validation"));
    }
    Ok(())
}

/// True when `name` matches the reserved `hc` terminal-address pattern `^t[0-9]+[a-z]*$` (Q13).
pub fn is_hc_reserved_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('t') else {
        return false;
    };
    let mut digits = 0usize;
    let mut in_suffix = false;
    for b in rest.bytes() {
        if !in_suffix && b.is_ascii_digit() {
            digits += 1;
        } else if digits > 0 && b.is_ascii_lowercase() {
            in_suffix = true;
        } else {
            return false;
        }
    }
    digits > 0
}

/// Validate a full name against host-specific rules (e.g. `hc` rejects `^t[0-9]+[a-z]*$`).
pub fn validate_full_name_for_host(name: &str, host: HostKind) -> Result<(), PatmatError> {
    validate_full_name(name)?;
    if host == HostKind::Hc && is_hc_reserved_name(name) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{name} looks like a terminal address"),
        )
        .with_stage("validation")
        .with_host("hc"));
    }
    Ok(())
}

/// Display column width matching the baseline `display_cols` table in `scripts/patmat`.
pub fn display_cols(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

fn char_display_width(ch: char) -> usize {
    let cp = ch as u32;
    if matches!(
        cp,
        768..=879
            | 6832..=6911
            | 7616..=7679
            | 8400..=8447
            | 65024..=65039
            | 65056..=65071
    ) {
        0
    } else if matches!(
        cp,
        4352..=4447
            | 9001
            | 9002
            | 11904..=12350
            | 12352..=13247
            | 13312..=19903
            | 19968..=42191
            | 43360..=43388
            | 44032..=55203
            | 63744..=64255
            | 65040..=65049
            | 65072..=65131
            | 65281..=65376
            | 65504..=65510
            | 126976..=129791
            | 131072..=262141
    ) {
        2
    } else {
        1
    }
}

/// Validate a `--name` / short label against the 12-display-column limit (empty is allowed to clear).
pub fn validate_display_name(short: &str) -> Result<(), PatmatError> {
    if short.is_empty() {
        return Ok(());
    }
    let cols = display_cols(short);
    if cols > MAX_DISPLAY_COLS {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("--name must be at most {MAX_DISPLAY_COLS} display columns wide (got {cols}): {short}"),
        )
        .with_stage("validation"));
    }
    Ok(())
}

/// Maximum length of a valid full name (`^[a-z][a-z0-9_-]{0,31}$`).
pub const MAX_FULL_NAME_LEN: usize = 32;

/// Squash arbitrary text into an unbounded lowercase slug matching `[a-z][a-z0-9_-]*` (empty if
/// no ASCII letter is present).
fn slug_unbounded(input: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in input.chars() {
        let lc = ch.to_ascii_lowercase();
        if lc.is_ascii_lowercase() || lc.is_ascii_digit() || lc == '_' || lc == '-' {
            out.push(lc);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_start_matches(|c: char| !c.is_ascii_lowercase())
        .trim_end_matches('-')
        .to_string()
}

/// Squash arbitrary text into a valid agent name base (up to 28 ASCII chars); returns empty when
/// impossible (matches `slug()` in `scripts/patmat`).
pub fn slug(input: &str) -> String {
    slug_unbounded(input)
        .chars()
        .take(28)
        .collect::<String>()
        .trim_end_matches('-')
        .to_string()
}

/// Candidate full names for automatic naming (`base`, `base-2` .. `base-9`, rulings Q13).
/// Uses the Phase 1 `project` rule by default.
pub fn auto_name_candidates(cwd: Option<&str>, home: Option<&str>, kind: &str) -> Vec<String> {
    auto_name_candidates_with_rule(cwd, home, kind, DefaultFullNameRule::Project)
}

/// Candidate full names for automatic naming under the configured [`DefaultFullNameRule`]:
/// - `DefaultFullNameRule::Project`: Phase 1 baseline (`<project>`, `<project>-2`..`-9`, fallback `<kind>`/`agent`).
/// - `DefaultFullNameRule::ProjectCli`: `<project>-<cli>` (and `<project>-<cli>-2`..`-9`),
///   truncating the project segment first so CLI and collision suffix remain intact within 32 chars.
pub fn auto_name_candidates_with_rule(
    cwd: Option<&str>,
    home: Option<&str>,
    kind: &str,
    rule: DefaultFullNameRule,
) -> Vec<String> {
    let cwd_trimmed = cwd.map(|c| c.trim_end_matches('/'));
    let home_trimmed = home.map(|h| h.trim_end_matches('/'));
    let raw_project = if let Some(c) = cwd_trimmed.filter(|s| !s.is_empty()) {
        if home_trimmed == Some(c) {
            String::new()
        } else {
            let bn = c.rsplit('/').next().unwrap_or(c);
            slug_unbounded(bn)
        }
    } else {
        String::new()
    };

    match rule {
        DefaultFullNameRule::Project => {
            let mut base = raw_project
                .chars()
                .take(28)
                .collect::<String>()
                .trim_end_matches('-')
                .to_string();
            if base.is_empty() {
                base = slug(kind);
            }
            if base.is_empty() {
                base = "agent".to_string();
            }

            let mut out = Vec::with_capacity(9);
            out.push(base.clone());
            for n in 2..=9 {
                out.push(format!("{base}-{n}"));
            }
            out
        }
        DefaultFullNameRule::ProjectCli => {
            let raw_cli = slug_unbounded(kind);
            let canonical_cli = recognize_agent_name(&raw_cli)
                .map(str::to_string)
                .unwrap_or(raw_cli);
            let cli = if canonical_cli.is_empty() {
                "agent".to_string()
            } else {
                // Keep enough budget for `-2`..`-9` suffix even if an exotic custom CLI name is long.
                canonical_cli
                    .chars()
                    .take(MAX_FULL_NAME_LEN - 2)
                    .collect::<String>()
                    .trim_end_matches('-')
                    .to_string()
            };
            let cli = if cli.is_empty() {
                "agent".to_string()
            } else {
                cli
            };

            let build_slot = |suffix: Option<u8>| -> String {
                let suffix_str = suffix.map(|n| format!("-{n}")).unwrap_or_default();
                if raw_project.is_empty() {
                    let cli_budget = MAX_FULL_NAME_LEN.saturating_sub(suffix_str.len());
                    let cli_part = cli
                        .chars()
                        .take(cli_budget)
                        .collect::<String>()
                        .trim_end_matches('-')
                        .to_string();
                    let head = if cli_part.is_empty() {
                        "agent".to_string()
                    } else {
                        cli_part
                    };
                    return format!("{head}{suffix_str}");
                }
                // Reserve exact budget for `-<cli>` + optional `-<n>` first; truncate ONLY project.
                let tail = format!("-{cli}{suffix_str}");
                let proj_budget = MAX_FULL_NAME_LEN.saturating_sub(tail.len());
                if proj_budget == 0 {
                    let cli_budget = MAX_FULL_NAME_LEN.saturating_sub(suffix_str.len());
                    let cli_part = cli
                        .chars()
                        .take(cli_budget)
                        .collect::<String>()
                        .trim_end_matches('-')
                        .to_string();
                    let head = if cli_part.is_empty() {
                        "agent".to_string()
                    } else {
                        cli_part
                    };
                    return format!("{head}{suffix_str}");
                }
                let proj_part = raw_project
                    .chars()
                    .take(proj_budget)
                    .collect::<String>()
                    .trim_end_matches('-')
                    .to_string();
                if proj_part.is_empty() {
                    let cli_budget = MAX_FULL_NAME_LEN.saturating_sub(suffix_str.len());
                    let cli_part = cli
                        .chars()
                        .take(cli_budget)
                        .collect::<String>()
                        .trim_end_matches('-')
                        .to_string();
                    format!("{cli_part}{suffix_str}")
                } else {
                    format!("{proj_part}{tail}")
                }
            };

            let mut out = Vec::with_capacity(9);
            out.push(build_slot(None));
            for n in 2..=9 {
                out.push(build_slot(Some(n)));
            }
            out
        }
    }
}

/// A live same-session roster entry considered during target resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterCandidate {
    pub pane_id: String,
    pub full_name: Option<String>,
    pub short_label: Option<String>,
    pub kind: String,
    pub status: String,
    pub cwd: Option<String>,
    pub delivery_eligible: bool,
    pub identity_verified: bool,
    pub instance_id: Option<String>,
}

impl RosterCandidate {
    /// Human-readable display address (`name` if present, else `pane_id`).
    pub fn display_addr(&self) -> &str {
        self.full_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.pane_id)
    }

    /// Qualified address (`name@pane` if named, else `pane`).
    pub fn qualified_addr(&self) -> String {
        match self.full_name.as_deref().filter(|s| !s.is_empty()) {
            Some(n) => format!("{n}@{}", self.pane_id),
            None => self.pane_id.clone(),
        }
    }

    /// Baseline target summary used in `Delivered tell <id> → <brief>.`
    pub fn brief(&self) -> String {
        format!("{} ({}, {})", self.display_addr(), self.kind, self.status)
    }
}

/// Parsed ordinary target selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetQuery<'a> {
    /// `fullname@pane`: requires that exact live pane and its matching live full name.
    Qualified {
        full_name: &'a str,
        pane_id: &'a str,
    },
    /// Unqualified: matched in order pane/terminal -> full name -> unique short label.
    Unqualified(&'a str),
}

/// Parse an ordinary target string (rulings Q13).
pub fn parse_target(raw: &str) -> Result<TargetQuery<'_>, PatmatError> {
    if raw.is_empty() || raw.starts_with('-') {
        return Err(
            PatmatError::new(ErrorCode::InvalidArgument, format!("Invalid target: {raw}"))
                .with_stage("address")
                .with_target(raw),
        );
    }
    if let Some((first, pane)) = raw.split_once('@') {
        if first.is_empty() || pane.is_empty() || pane.starts_with('-') || pane.contains('@') {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid target: {raw}"),
            )
            .with_stage("address")
            .with_target(raw));
        }
        return Ok(TargetQuery::Qualified {
            full_name: first,
            pane_id: pane,
        });
    }
    Ok(TargetQuery::Unqualified(raw))
}

/// Resolve an ordinary same-session target per rulings Q13:
/// 1. `fullname@pane`: exact live pane + exact matching live full name. Missing pane or changed
///    name returns `stale_instance` (NEVER silently falls back to full name!).
/// 2. Exact pane or terminal address.
/// 3. Exact full name (multiple matches -> `ambiguous_target` listing candidates).
/// 4. Unique short label (multiple matches -> `ambiguous_target` listing candidates).
///
/// Also enforces self-delivery rejection (by instance ID or pane ID).
pub fn resolve_target<'a>(
    raw: &str,
    candidates: &'a [RosterCandidate],
    self_pane_id: &str,
    self_instance_id: Option<&str>,
    self_addr: &str,
) -> Result<&'a RosterCandidate, PatmatError> {
    let query = parse_target(raw)?;
    let matched = match query {
        TargetQuery::Qualified { full_name, pane_id } => {
            let Some(found) = candidates.iter().find(|c| c.pane_id == pane_id) else {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "{raw} is not on the roster (pane {pane_id} is no longer a live agent). Run patmat who to see who is online."
                    ),
                )
                .with_stage("address")
                .with_target(raw)
                .with_next_step("Run patmat who to check live panes before resending."));
            };
            let cur = found.full_name.as_deref().unwrap_or("");
            if cur != full_name {
                let msg = if cur.is_empty() {
                    format!(
                        "Pane {pane_id} is no longer {full_name} (now unnamed); the message was not delivered. Run patmat who to check."
                    )
                } else {
                    format!(
                        "Pane {pane_id} is now {cur}, not {full_name}; the message was not delivered. Run patmat who to check."
                    )
                };
                return Err(PatmatError::new(ErrorCode::StaleInstance, msg)
                    .with_stage("address")
                    .with_target(raw)
                    .with_next_step("Run patmat who to verify the recipient's current address."));
            }
            found
        }
        TargetQuery::Unqualified(tok) => {
            if let Some(by_pane) = candidates.iter().find(|c| c.pane_id == tok) {
                by_pane
            } else {
                let by_name: Vec<&RosterCandidate> = candidates
                    .iter()
                    .filter(|c| c.full_name.as_deref() == Some(tok))
                    .collect();
                if by_name.len() == 1 {
                    by_name[0]
                } else if by_name.len() > 1 {
                    let list = format_candidate_list(&by_name);
                    return Err(PatmatError::new(
                        ErrorCode::AmbiguousTarget,
                        format!(
                            "multiple agents are named {tok}: {list}; use a pane id or fullname@pane from patmat who --json"
                        ),
                    )
                    .with_stage("address")
                    .with_target(raw)
                    .with_next_step("Specify a pane id or fullname@pane from patmat who --json."));
                } else {
                    let by_short: Vec<&RosterCandidate> = candidates
                        .iter()
                        .filter(|c| c.short_label.as_deref() == Some(tok))
                        .collect();
                    if by_short.len() == 1 {
                        by_short[0]
                    } else if by_short.len() > 1 {
                        let list = format_candidate_list(&by_short);
                        return Err(PatmatError::new(
                            ErrorCode::AmbiguousTarget,
                            format!(
                                "multiple agents have --name {tok}: {list}; use a full name or pane id from patmat who"
                            ),
                        )
                        .with_stage("address")
                        .with_target(raw)
                        .with_next_step("Specify a full name or pane id from patmat who."));
                    } else {
                        return Err(PatmatError::new(
                            ErrorCode::TargetNotFound,
                            format!(
                                "{raw} is not on the roster. Run patmat who to see who is online."
                            ),
                        )
                        .with_stage("address")
                        .with_target(raw)
                        .with_next_step("Run patmat who to see who is online."));
                    }
                }
            }
        }
    };

    // Reject self-delivery by instance ID (Q13) or pane ID.
    let same_instance = match (self_instance_id, matched.instance_id.as_deref()) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    if same_instance || matched.pane_id == self_pane_id {
        return Err(PatmatError::new(
            ErrorCode::SelfTarget,
            format!("Cannot send a message to yourself ({self_addr})."),
        )
        .with_stage("address")
        .with_target(raw));
    }

    Ok(matched)
}

/// Validate a legacy explicit reply target (`patmat reply <target> --re <id>` or MCP `reply{to,re}`)
/// against the recorded original requester (rulings Q15):
/// - Accept the exact stored full name, pane, qualified address, or management reply address.
/// - Accept a current live address that resolves uniquely to the original requester instance.
/// - An original qualified address remains valid as a historical assertion after a rename.
/// - If a supplied unqualified name currently identifies a different live instance, return `target_mismatch`.
/// - Never derive the actual notification destination from the supplied text.
pub fn validate_legacy_reply_target(
    explicit_target: &str,
    from_type: &str,
    from_id: &str,
    from_address: &str,
    from_pane_id: Option<&str>,
    live_roster: &[RosterCandidate],
) -> Result<(), PatmatError> {
    let query = parse_target(explicit_target)?;

    if from_type == "management" {
        if explicit_target == from_address || explicit_target == from_id {
            return Ok(());
        }
        return Err(PatmatError::new(
            ErrorCode::TargetMismatch,
            format!(
                "explicit reply target {explicit_target} does not match the original requester of this ask; no reply was saved or delivered."
            ),
        )
        .with_stage("identity")
        .with_target(explicit_target));
    }

    let original_full_name = from_address
        .split_once('@')
        .map(|(n, _)| n)
        .filter(|s| !s.is_empty());

    match query {
        TargetQuery::Qualified { full_name, pane_id } => {
            // 1. Live qualified address uniquely pointing to the original sender instance.
            if let Some(live) = live_roster.iter().find(|c| c.pane_id == pane_id) {
                if live.instance_id.as_deref() == Some(from_id)
                    && live.full_name.as_deref() == Some(full_name)
                {
                    return Ok(());
                }
            }
            // 2. Exact historical qualified address stored on the ask (remains valid after rename or exit).
            if explicit_target == from_address {
                return Ok(());
            }
            Err(PatmatError::new(
                ErrorCode::TargetMismatch,
                format!(
                    "explicit reply target {explicit_target} does not match the original requester; the message was not delivered."
                ),
            )
            .with_stage("identity")
            .with_target(explicit_target))
        }
        TargetQuery::Unqualified(tok) => {
            // 1. Live pane match: if a live pane exists with this ID, it MUST be the original sender instance.
            if let Some(by_pane) = live_roster.iter().find(|c| c.pane_id == tok) {
                if by_pane.instance_id.as_deref() == Some(from_id) {
                    return Ok(());
                }
                return Err(PatmatError::new(
                    ErrorCode::TargetMismatch,
                    format!(
                        "explicit reply target {explicit_target} currently identifies a different live agent; the message was not delivered."
                    ),
                )
                .with_stage("identity")
                .with_target(explicit_target));
            }

            // 2. Live full-name match: if any live agent has this name, it MUST uniquely be the original sender.
            let by_name: Vec<&RosterCandidate> = live_roster
                .iter()
                .filter(|c| c.full_name.as_deref() == Some(tok))
                .collect();
            if !by_name.is_empty() {
                if by_name.len() == 1 && by_name[0].instance_id.as_deref() == Some(from_id) {
                    return Ok(());
                }
                return Err(PatmatError::new(
                    ErrorCode::TargetMismatch,
                    format!(
                        "explicit reply target {explicit_target} currently identifies a different or ambiguous live agent; the message was not delivered."
                    ),
                )
                .with_stage("identity")
                .with_target(explicit_target));
            }

            // 3. Live short-label match: if any live agent has this label, it MUST uniquely be the original sender.
            let by_short: Vec<&RosterCandidate> = live_roster
                .iter()
                .filter(|c| c.short_label.as_deref() == Some(tok))
                .collect();
            if !by_short.is_empty() {
                if by_short.len() == 1 && by_short[0].instance_id.as_deref() == Some(from_id) {
                    return Ok(());
                }
                return Err(PatmatError::new(
                    ErrorCode::TargetMismatch,
                    format!(
                        "explicit reply target {explicit_target} currently identifies a different or ambiguous live agent; the message was not delivered."
                    ),
                )
                .with_stage("identity")
                .with_target(explicit_target));
            }

            // 4. Historical fallback when the original sender renamed or went offline and no other live agent holds `tok`.
            if from_pane_id == Some(tok) || original_full_name == Some(tok) || from_address == tok {
                return Ok(());
            }

            Err(PatmatError::new(
                ErrorCode::TargetMismatch,
                format!(
                    "explicit reply target {explicit_target} does not match the original requester; the message was not delivered."
                ),
            )
            .with_stage("identity")
            .with_target(explicit_target))
        }
    }
}

fn format_candidate_list(cands: &[&RosterCandidate]) -> String {
    cands
        .iter()
        .map(|c| {
            let cwd = c.cwd.as_deref().unwrap_or("?");
            format!("{} ({cwd})", c.qualified_addr())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Percent-encode a herdr session name as UTF-8 outside RFC 3986 unreserved characters
/// (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) per rulings Q23.
pub fn percent_encode_session_name(name: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(name.len());
    for &b in name.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Decode a percent-encoded herdr session name into UTF-8 (rulings Q23).
pub fn percent_decode_session_name(encoded: &str) -> Result<String, PatmatError> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid percent-encoded session name: {encoded}"),
                )
                .with_stage("address"));
            }
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push((h << 4) | l);
                    i += 3;
                }
                _ => {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("invalid percent-encoded session name: {encoded}"),
                    )
                    .with_stage("address"));
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("session name is not valid UTF-8: {encoded}"),
        )
        .with_stage("address")
    })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Format the canonical Q23 management address for an agent:
/// - `herdr/<percent-encoded-session-name>/<fullname@pane or pane>`
/// - `hc/app/<fullname@pane or pane>`
pub fn format_management_address(
    host: HostKind,
    session_name: &str,
    full_name: Option<&str>,
    pane_id: &str,
) -> String {
    let ordinary = match full_name.filter(|s| !s.is_empty()) {
        Some(n) => format!("{n}@{pane_id}"),
        None => pane_id.to_string(),
    };
    match host {
        HostKind::Herdr => format!(
            "herdr/{}/{}",
            percent_encode_session_name(session_name),
            ordinary
        ),
        HostKind::Hc => format!("hc/app/{ordinary}"),
    }
}

/// Cross-session management candidate used by `ask_agent` resolution (rulings Q23).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagementCandidate {
    pub host: HostKind,
    pub session_id: String,
    pub session_name: String,
    pub address: String,
    pub ordinary: RosterCandidate,
}

/// Parsed cross-session management target selector (rulings Q23).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManagementTargetQuery {
    /// `instance:<instance_id>` (preferred selector from `list_agents`).
    Instance(String),
    /// `herdr/<percent-encoded-session-name>/<ordinary-address>`.
    Herdr {
        session_name: String,
        ordinary: String,
    },
    /// `hc/app/<ordinary-address>`.
    Hc { ordinary: String },
    /// Unqualified name, label, pane, or `name@pane` (permitted only when globally unique and
    /// discovery is complete across reachable configured hosts).
    Unqualified(String),
}

/// Parse a cross-session management target string (rulings Q23).
pub fn parse_management_target(raw: &str) -> Result<ManagementTargetQuery, PatmatError> {
    if raw.is_empty() || raw.starts_with('-') {
        return Err(
            PatmatError::new(ErrorCode::InvalidArgument, format!("Invalid target: {raw}"))
                .with_stage("address")
                .with_target(raw),
        );
    }
    if let Some(inst) = raw.strip_prefix("instance:") {
        if !is_id(IdKind::Instance, inst) {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid instance selector: {raw}"),
            )
            .with_stage("address")
            .with_target(raw));
        }
        return Ok(ManagementTargetQuery::Instance(inst.to_string()));
    }
    if let Some(rest) = raw.strip_prefix("herdr/") {
        let Some((enc_session, ordinary)) = rest.split_once('/') else {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid herdr management target {raw}; expected herdr/<session>/<target>"),
            )
            .with_stage("address")
            .with_target(raw));
        };
        if enc_session.is_empty() || ordinary.is_empty() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid herdr management target {raw}; expected herdr/<session>/<target>"),
            )
            .with_stage("address")
            .with_target(raw));
        }
        let session_name = percent_decode_session_name(enc_session)?;
        parse_target(ordinary)?;
        return Ok(ManagementTargetQuery::Herdr {
            session_name,
            ordinary: ordinary.to_string(),
        });
    }
    if let Some(rest) = raw.strip_prefix("hc/") {
        let Some(ordinary) = rest.strip_prefix("app/") else {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid hc management target {raw}; expected hc/app/<target>"),
            )
            .with_stage("address")
            .with_target(raw));
        };
        if ordinary.is_empty() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("Invalid hc management target {raw}; expected hc/app/<target>"),
            )
            .with_stage("address")
            .with_target(raw));
        }
        parse_target(ordinary)?;
        return Ok(ManagementTargetQuery::Hc {
            ordinary: ordinary.to_string(),
        });
    }
    if raw.contains('/') {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "Invalid qualified management target {raw}; use herdr/<session>/<target>, hc/app/<target>, or instance:<id>"
            ),
        )
        .with_stage("address")
        .with_target(raw));
    }
    parse_target(raw)?;
    Ok(ManagementTargetQuery::Unqualified(raw.to_string()))
}

fn format_management_candidate_list(cands: &[&ManagementCandidate]) -> String {
    cands
        .iter()
        .map(|c| {
            let cwd = c.ordinary.cwd.as_deref().unwrap_or("?");
            match c.ordinary.instance_id.as_deref() {
                Some(iid) => format!("{} (instance:{iid}, {cwd})", c.address),
                None => format!("{} ({cwd})", c.address),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Resolve a cross-session management target per rulings Q23:
/// - `instance:<id>` selects the exact reconciled live instance (missing -> `stale_instance`).
/// - `herdr/<session>/<ordinary>` and `hc/app/<ordinary>` scope resolution to that exact host
///   session, preserving `stale_instance` for missing/renamed `name@pane`.
/// - Unqualified names/labels/panes succeed ONLY when `discovery_complete` is true AND there is
///   exactly one match across all live sessions; otherwise returns `ambiguous_target` with
///   qualified candidate addresses so callers never mis-deliver across sessions.
pub fn resolve_management_target<'a>(
    raw: &str,
    candidates: &'a [ManagementCandidate],
    discovery_complete: bool,
) -> Result<&'a ManagementCandidate, PatmatError> {
    let query = parse_management_target(raw)?;
    match query {
        ManagementTargetQuery::Instance(inst_id) => candidates
            .iter()
            .find(|c| c.ordinary.instance_id.as_deref() == Some(inst_id.as_str()))
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "instance {inst_id} is no longer a live verified agent; run patmat manage who (or list_agents) to refresh."
                    ),
                )
                .with_stage("address")
                .with_target(raw)
                .with_next_step("Run list_agents / patmat manage who to inspect live targets.")
            }),
        ManagementTargetQuery::Herdr {
            session_name,
            ordinary,
        } => {
            let scoped: Vec<&ManagementCandidate> = candidates
                .iter()
                .filter(|c| c.host == HostKind::Herdr && c.session_name == session_name)
                .collect();
            resolve_within_management_scope(raw, &ordinary, &scoped, HostKind::Herdr)
        }
        ManagementTargetQuery::Hc { ordinary } => {
            let scoped: Vec<&ManagementCandidate> = candidates
                .iter()
                .filter(|c| c.host == HostKind::Hc)
                .collect();
            resolve_within_management_scope(raw, &ordinary, &scoped, HostKind::Hc)
        }
        ManagementTargetQuery::Unqualified(tok) => {
            if !discovery_complete {
                return Err(PatmatError::new(
                    ErrorCode::AmbiguousTarget,
                    format!(
                        "cannot resolve unqualified target {raw} while one or more workspace sessions are unavailable; qualify with herdr/<session>/<target>, hc/app/<target>, or instance:<id>."
                    ),
                )
                .with_stage("address")
                .with_target(raw)
                .with_next_step(
                    "Use a session-qualified address or instance:<id> from list_agents / patmat manage who.",
                ));
            }
            let parsed = parse_target(&tok)?;
            match parsed {
                TargetQuery::Qualified { full_name, pane_id } => {
                    let matches: Vec<&ManagementCandidate> = candidates
                        .iter()
                        .filter(|c| {
                            c.ordinary.pane_id == pane_id
                                && c.ordinary.full_name.as_deref() == Some(full_name)
                        })
                        .collect();
                    match matches.len() {
                        1 => Ok(matches[0]),
                        n if n > 1 => Err(PatmatError::new(
                            ErrorCode::AmbiguousTarget,
                            format!(
                                "multiple workspace sessions match {raw}: {}; qualify with herdr/<session>/<target>, hc/app/<target>, or instance:<id>",
                                format_management_candidate_list(&matches)
                            ),
                        )
                        .with_stage("address")
                        .with_target(raw)
                        .with_next_step(
                            "Specify a qualified address or instance:<id> from list_agents / patmat manage who.",
                        )),
                        _ => Err(PatmatError::new(
                            ErrorCode::StaleInstance,
                            format!(
                                "{raw} does not match any live agent across discovered sessions; the message was not delivered."
                            ),
                        )
                        .with_stage("address")
                        .with_target(raw)
                        .with_next_step(
                            "Run list_agents / patmat manage who to inspect live targets.",
                        )),
                    }
                }
                TargetQuery::Unqualified(tok) => {
                    let by_pane: Vec<&ManagementCandidate> = candidates
                        .iter()
                        .filter(|c| c.ordinary.pane_id == tok)
                        .collect();
                    if by_pane.len() == 1 {
                        return Ok(by_pane[0]);
                    }
                    if by_pane.len() > 1 {
                        return Err(PatmatError::new(
                            ErrorCode::AmbiguousTarget,
                            format!(
                                "multiple workspace sessions have pane/terminal {tok}: {}; qualify with herdr/<session>/<target>, hc/app/<target>, or instance:<id>",
                                format_management_candidate_list(&by_pane)
                            ),
                        )
                        .with_stage("address")
                        .with_target(raw)
                        .with_next_step(
                            "Specify a qualified address or instance:<id> from list_agents / patmat manage who.",
                        ));
                    }

                    let by_name: Vec<&ManagementCandidate> = candidates
                        .iter()
                        .filter(|c| c.ordinary.full_name.as_deref() == Some(tok))
                        .collect();
                    if by_name.len() == 1 {
                        return Ok(by_name[0]);
                    }
                    if by_name.len() > 1 {
                        return Err(PatmatError::new(
                            ErrorCode::AmbiguousTarget,
                            format!(
                                "multiple agents across sessions are named {tok}: {}; qualify with herdr/<session>/<target>, hc/app/<target>, or instance:<id>",
                                format_management_candidate_list(&by_name)
                            ),
                        )
                        .with_stage("address")
                        .with_target(raw)
                        .with_next_step(
                            "Specify a qualified address or instance:<id> from list_agents / patmat manage who.",
                        ));
                    }

                    let by_short: Vec<&ManagementCandidate> = candidates
                        .iter()
                        .filter(|c| c.ordinary.short_label.as_deref() == Some(tok))
                        .collect();
                    if by_short.len() == 1 {
                        return Ok(by_short[0]);
                    }
                    if by_short.len() > 1 {
                        return Err(PatmatError::new(
                            ErrorCode::AmbiguousTarget,
                            format!(
                                "multiple agents across sessions have label {tok}: {}; qualify with herdr/<session>/<target>, hc/app/<target>, or instance:<id>",
                                format_management_candidate_list(&by_short)
                            ),
                        )
                        .with_stage("address")
                        .with_target(raw)
                        .with_next_step(
                            "Specify a qualified address or instance:<id> from list_agents / patmat manage who.",
                        ));
                    }

                    Err(PatmatError::new(
                        ErrorCode::TargetNotFound,
                        format!(
                            "{raw} is not on the cross-session roster. Run list_agents / patmat manage who to see who is online."
                        ),
                    )
                    .with_stage("address")
                    .with_target(raw)
                    .with_next_step("Run list_agents / patmat manage who to see who is online."))
                }
            }
        }
    }
}

fn resolve_within_management_scope<'a>(
    raw: &str,
    ordinary: &str,
    scoped: &[&'a ManagementCandidate],
    host: HostKind,
) -> Result<&'a ManagementCandidate, PatmatError> {
    if scoped.is_empty() {
        return Err(PatmatError::new(
            ErrorCode::TargetNotFound,
            format!(
                "{raw} did not match any live agent in that workspace session. Run list_agents / patmat manage who to check."
            ),
        )
        .with_stage("address")
        .with_host(host.as_str())
        .with_target(raw)
        .with_next_step("Run list_agents / patmat manage who to inspect live sessions."));
    }
    let query = parse_target(ordinary)?;
    match query {
        TargetQuery::Qualified { full_name, pane_id } => {
            let Some(&found) = scoped.iter().find(|c| c.ordinary.pane_id == pane_id) else {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "{raw} is not on that session's roster (pane {pane_id} is no longer a live agent); the message was not delivered."
                    ),
                )
                .with_stage("address")
                .with_host(host.as_str())
                .with_target(raw)
                .with_next_step("Run list_agents / patmat manage who to refresh live targets."));
            };
            let cur = found.ordinary.full_name.as_deref().unwrap_or("");
            if cur != full_name {
                return Err(PatmatError::new(
                    ErrorCode::StaleInstance,
                    format!(
                        "Pane {pane_id} in {} is now {}, not {full_name}; the message was not delivered.",
                        found.session_name,
                        if cur.is_empty() { "unnamed" } else { cur }
                    ),
                )
                .with_stage("address")
                .with_host(host.as_str())
                .with_target(raw)
                .with_next_step("Run list_agents / patmat manage who to refresh live targets."));
            }
            Ok(found)
        }
        TargetQuery::Unqualified(tok) => {
            if let Some(&by_pane) = scoped.iter().find(|c| c.ordinary.pane_id == tok) {
                return Ok(by_pane);
            }
            let by_name: Vec<&ManagementCandidate> = scoped
                .iter()
                .copied()
                .filter(|c| c.ordinary.full_name.as_deref() == Some(tok))
                .collect();
            if by_name.len() == 1 {
                return Ok(by_name[0]);
            }
            if by_name.len() > 1 {
                return Err(PatmatError::new(
                    ErrorCode::AmbiguousTarget,
                    format!(
                        "multiple agents in that session are named {tok}: {}; specify pane or instance:<id>",
                        format_management_candidate_list(&by_name)
                    ),
                )
                .with_stage("address")
                .with_host(host.as_str())
                .with_target(raw));
            }
            let by_short: Vec<&ManagementCandidate> = scoped
                .iter()
                .copied()
                .filter(|c| c.ordinary.short_label.as_deref() == Some(tok))
                .collect();
            if by_short.len() == 1 {
                return Ok(by_short[0]);
            }
            if by_short.len() > 1 {
                return Err(PatmatError::new(
                    ErrorCode::AmbiguousTarget,
                    format!(
                        "multiple agents in that session have label {tok}: {}; specify full name, pane, or instance:<id>",
                        format_management_candidate_list(&by_short)
                    ),
                )
                .with_stage("address")
                .with_host(host.as_str())
                .with_target(raw));
            }
            Err(PatmatError::new(
                ErrorCode::TargetNotFound,
                format!(
                    "{raw} is not on that session's roster. Run list_agents / patmat manage who to check."
                ),
            )
            .with_stage("address")
            .with_host(host.as_str())
            .with_target(raw))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(
        pane: &str,
        name: Option<&str>,
        short: Option<&str>,
        cwd: &str,
        inst: &str,
    ) -> RosterCandidate {
        RosterCandidate {
            pane_id: pane.into(),
            full_name: name.map(str::to_string),
            short_label: short.map(str::to_string),
            kind: "codex".into(),
            status: "idle".into(),
            cwd: Some(cwd.into()),
            delivery_eligible: true,
            identity_verified: true,
            instance_id: Some(inst.into()),
        }
    }

    #[test]
    fn validates_full_names_display_widths_and_slugs() {
        assert!(is_valid_full_name("web"));
        assert!(is_valid_full_name("a_1-2"));
        assert!(!is_valid_full_name(""));
        assert!(!is_valid_full_name("1abc"));
        assert!(!is_valid_full_name("Web"));
        assert!(!is_valid_full_name(&"a".repeat(33)));

        assert!(is_hc_reserved_name("t7"));
        assert!(is_hc_reserved_name("t12a"));
        assert!(!is_hc_reserved_name("team1"));
        assert_eq!(
            validate_full_name_for_host("t9", HostKind::Hc)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert!(validate_full_name_for_host("t9", HostKind::Herdr).is_ok());

        assert_eq!(display_cols("六个汉字刚好"), 12);
        assert!(validate_display_name("六个汉字刚好").is_ok());
        assert_eq!(display_cols("七个汉字超出了"), 14);
        assert_eq!(
            validate_display_name("七个汉字超出了").unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        assert!(validate_display_name("twelve-chars").is_ok());
        assert!(validate_display_name("thirteenchars").is_err());

        assert_eq!(slug("Claude Code"), "claude-code");
        assert_eq!(slug("测试项目"), "");
        assert_eq!(slug("123-My_App---"), "my_app");
        let auto = auto_name_candidates(Some("/tmp/测试项目"), Some("/home/u"), "Claude Code");
        assert_eq!(auto[0], "claude-code");
        assert_eq!(auto[1], "claude-code-2");
        assert_eq!(auto[8], "claude-code-9");
    }

    #[test]
    fn resolves_targets_in_q13_precedence_and_forbids_stale_qualified_fallback() {
        let roster = vec![
            cand("w1:p1", Some("web"), Some("前端"), "/tmp/web", "i_1"),
            cand("w1:p2", Some("db"), Some("数据库"), "/tmp/db", "i_2"),
            cand("w1:p3", Some("rev-a"), Some("审查"), "/tmp/a", "i_3"),
            cand("w1:p4", Some("rev-b"), Some("审查"), "/tmp/b", "i_4"),
            cand("w1:p5", Some("dup"), Some("重复A"), "/tmp/d1", "i_5"),
            cand("w1:p6", Some("dup"), Some("重复B"), "/tmp/d2", "i_6"),
        ];

        // 1. Qualified match
        assert_eq!(
            resolve_target("db@w1:p2", &roster, "w1:p1", Some("i_1"), "web")
                .unwrap()
                .pane_id,
            "w1:p2"
        );
        // Qualified with disappeared pane MUST NOT fall back to `db` on another pane!
        let err = resolve_target("db@w1:p99", &roster, "w1:p1", Some("i_1"), "web").unwrap_err();
        assert_eq!(err.code, ErrorCode::StaleInstance);
        // Qualified where pane changed name -> StaleInstance
        let err =
            resolve_target("someone@w1:p2", &roster, "w1:p1", Some("i_1"), "web").unwrap_err();
        assert_eq!(err.code, ErrorCode::StaleInstance);
        assert!(err.message.contains("Pane w1:p2 is now db, not someone"));

        // 2. Exact pane
        assert_eq!(
            resolve_target("w1:p2", &roster, "w1:p1", Some("i_1"), "web")
                .unwrap()
                .pane_id,
            "w1:p2"
        );
        // 3. Exact full name (unique vs duplicate)
        assert_eq!(
            resolve_target("db", &roster, "w1:p1", Some("i_1"), "web")
                .unwrap()
                .pane_id,
            "w1:p2"
        );
        let err = resolve_target("dup", &roster, "w1:p1", Some("i_1"), "web").unwrap_err();
        assert_eq!(err.code, ErrorCode::AmbiguousTarget);
        assert!(err.message.contains("dup@w1:p5") && err.message.contains("/tmp/d1"));

        // 4. Unique short label vs duplicate short label
        assert_eq!(
            resolve_target("数据库", &roster, "w1:p1", Some("i_1"), "web")
                .unwrap()
                .pane_id,
            "w1:p2"
        );
        let err = resolve_target("审查", &roster, "w1:p1", Some("i_1"), "web").unwrap_err();
        assert_eq!(err.code, ErrorCode::AmbiguousTarget);
        assert!(err.message.contains("rev-a@w1:p3") && err.message.contains("/tmp/a"));

        // Self-target rejection
        assert_eq!(
            resolve_target("web", &roster, "w1:p1", Some("i_1"), "web")
                .unwrap_err()
                .code,
            ErrorCode::SelfTarget
        );
        assert_eq!(
            resolve_target("前端", &roster, "w1:p1", Some("i_1"), "web")
                .unwrap_err()
                .code,
            ErrorCode::SelfTarget
        );
    }

    #[test]
    fn validates_legacy_reply_target_across_rename_replacement_and_offline() {
        // Original requester was i_1 (web@w1:p1), later renamed to frontend@w1:p1,
        // and a NEW live instance i_9 on w1:p9 took the unqualified name "web".
        let roster = vec![
            cand("w1:p1", Some("frontend"), Some("新前端"), "/tmp/web", "i_1"),
            cand("w1:p2", Some("db"), Some("数据库"), "/tmp/db", "i_2"),
            cand("w1:p9", Some("web"), Some("旧名新人"), "/tmp/new", "i_9"),
        ];

        // Historical qualified address remains valid after rename (Q15).
        assert!(
            validate_legacy_reply_target(
                "web@w1:p1",
                "agent",
                "i_1",
                "web@w1:p1",
                Some("w1:p1"),
                &roster,
            )
            .is_ok()
        );
        // Current live addresses uniquely resolving to i_1 are valid.
        for ok_target in ["frontend@w1:p1", "frontend", "w1:p1", "新前端"] {
            assert!(
                validate_legacy_reply_target(
                    ok_target,
                    "agent",
                    "i_1",
                    "web@w1:p1",
                    Some("w1:p1"),
                    &roster,
                )
                .is_ok(),
                "expected {ok_target} to match original requester i_1"
            );
        }
        // Unqualified "web" now identifies a DIFFERENT live instance i_9 -> target_mismatch!
        assert_eq!(
            validate_legacy_reply_target(
                "web",
                "agent",
                "i_1",
                "web@w1:p1",
                Some("w1:p1"),
                &roster
            )
            .unwrap_err()
            .code,
            ErrorCode::TargetMismatch
        );
        // Wrong target -> target_mismatch.
        for bad in ["db", "w1:p2", "db@w1:p2", "web@w1:p9", "nobody"] {
            assert_eq!(
                validate_legacy_reply_target(
                    bad,
                    "agent",
                    "i_1",
                    "web@w1:p1",
                    Some("w1:p1"),
                    &roster,
                )
                .unwrap_err()
                .code,
                ErrorCode::TargetMismatch,
                "expected {bad} to fail with target_mismatch"
            );
        }

        // Offline original requester: historical name, pane, and qualified address all remain valid.
        let offline_roster = vec![cand("w1:p2", Some("db"), Some("数据库"), "/tmp/db", "i_2")];
        for ok_hist in ["web@w1:p1", "web", "w1:p1"] {
            assert!(
                validate_legacy_reply_target(
                    ok_hist,
                    "agent",
                    "i_1",
                    "web@w1:p1",
                    Some("w1:p1"),
                    &offline_roster,
                )
                .is_ok()
            );
        }

        // Management requester: only exact management address or principal ID matches.
        assert!(
            validate_legacy_reply_target(
                "mgr:codex-desktop#c_111",
                "management",
                "mgr:codex-desktop",
                "mgr:codex-desktop#c_111",
                None,
                &roster,
            )
            .is_ok()
        );
        assert_eq!(
            validate_legacy_reply_target(
                "frontend",
                "management",
                "mgr:codex-desktop",
                "mgr:codex-desktop#c_111",
                None,
                &roster,
            )
            .unwrap_err()
            .code,
            ErrorCode::TargetMismatch
        );
    }

    #[test]
    fn percent_encodes_and_disambiguates_cross_session_management_targets() {
        let enc = percent_encode_session_name("work/main 项目");
        assert_eq!(percent_decode_session_name(&enc).unwrap(), "work/main 项目");
        assert_eq!(
            format_management_address(HostKind::Herdr, "work/main", Some("db"), "w1:p2"),
            "herdr/work%2Fmain/db@w1:p2"
        );
        assert_eq!(
            format_management_address(HostKind::Hc, "app", Some("db"), "t2"),
            "hc/app/db@t2"
        );

        let iid_a = "i_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let iid_b = "i_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let iid_c = "i_cccccccccccccccccccccccccccccccc";
        let cands = vec![
            ManagementCandidate {
                host: HostKind::Herdr,
                session_id: "ws_11111111111111111111111111111111".into(),
                session_name: "alpha".into(),
                address: "herdr/alpha/db@w1:p2".into(),
                ordinary: cand("w1:p2", Some("db"), Some("数据库"), "/tmp/a", iid_a),
            },
            ManagementCandidate {
                host: HostKind::Herdr,
                session_id: "ws_22222222222222222222222222222222".into(),
                session_name: "beta".into(),
                address: "herdr/beta/db@w1:p2".into(),
                ordinary: cand("w1:p2", Some("db"), Some("数据库"), "/tmp/b", iid_b),
            },
            ManagementCandidate {
                host: HostKind::Hc,
                session_id: "ws_33333333333333333333333333333333".into(),
                session_name: "app".into(),
                address: "hc/app/web@t1".into(),
                ordinary: cand("t1", Some("web"), Some("前端"), "/tmp/web", iid_c),
            },
        ];

        // Ambiguous unqualified `db` across two sessions -> AmbiguousTarget listing both qualified addresses.
        let err = resolve_management_target("db", &cands, true).unwrap_err();
        assert_eq!(err.code, ErrorCode::AmbiguousTarget);
        assert!(err.message.contains("herdr/alpha/db@w1:p2"));
        assert!(err.message.contains("herdr/beta/db@w1:p2"));

        // Ambiguous unqualified `db@w1:p2` across two sessions -> AmbiguousTarget.
        assert_eq!(
            resolve_management_target("db@w1:p2", &cands, true)
                .unwrap_err()
                .code,
            ErrorCode::AmbiguousTarget
        );

        // Session-qualified disambiguates cleanly.
        assert_eq!(
            resolve_management_target("herdr/beta/db@w1:p2", &cands, true)
                .unwrap()
                .ordinary
                .instance_id
                .as_deref(),
            Some(iid_b)
        );
        // Instance selector disambiguates cleanly even when discovery is incomplete.
        assert_eq!(
            resolve_management_target(&format!("instance:{iid_a}"), &cands, false)
                .unwrap()
                .session_name,
            "alpha"
        );
        // Globally unique unqualified `web` succeeds ONLY when discovery is complete.
        assert_eq!(
            resolve_management_target("web", &cands, true)
                .unwrap()
                .address,
            "hc/app/web@t1"
        );
        assert_eq!(
            resolve_management_target("web", &cands, false)
                .unwrap_err()
                .code,
            ErrorCode::AmbiguousTarget
        );
        // Qualified `hc/app/web@t1` works even when discovery is incomplete.
        assert_eq!(
            resolve_management_target("hc/app/web@t1", &cands, false)
                .unwrap()
                .address,
            "hc/app/web@t1"
        );
        // Stale qualified pane in a session -> StaleInstance.
        assert_eq!(
            resolve_management_target("herdr/alpha/other@w1:p2", &cands, true)
                .unwrap_err()
                .code,
            ErrorCode::StaleInstance
        );
    }

    #[test]
    fn project_cli_auto_name_preserves_cli_and_collision_suffix_within_32_chars() {
        // Default `project` rule keeps Phase 1 behavior intact.
        let proj = auto_name_candidates_with_rule(
            Some("/work/payments"),
            Some("/home/u"),
            "claude",
            DefaultFullNameRule::Project,
        );
        assert_eq!(proj[0], "payments");
        assert_eq!(proj[1], "payments-2");

        // `project-cli` distinguishes Claude and Codex in the same repository.
        let claude = auto_name_candidates_with_rule(
            Some("/work/payments"),
            Some("/home/u"),
            "Claude Code",
            DefaultFullNameRule::ProjectCli,
        );
        let codex = auto_name_candidates_with_rule(
            Some("/work/payments"),
            Some("/home/u"),
            "codex",
            DefaultFullNameRule::ProjectCli,
        );
        assert_eq!(claude[0], "payments-claude");
        assert_eq!(claude[1], "payments-claude-2");
        assert_eq!(codex[0], "payments-codex");
        assert_eq!(codex[1], "payments-codex-2");

        // Very long project name truncates ONLY the project segment while preserving CLI + `-2`..`-9`.
        let long = auto_name_candidates_with_rule(
            Some("/work/super-long-enterprise-microservice-platform"),
            Some("/home/u"),
            "claude",
            DefaultFullNameRule::ProjectCli,
        );
        assert_eq!(long.len(), 9);
        assert!(long[0].ends_with("-claude"), "slot 1: {}", long[0]);
        assert!(long[0].len() <= MAX_FULL_NAME_LEN);
        assert!(is_valid_full_name(&long[0]));
        assert!(!long[0].contains("--"));
        for (idx, cand) in long.iter().enumerate().skip(1) {
            let suffix = format!("-claude-{}", idx + 1);
            assert!(
                cand.ends_with(&suffix),
                "slot {} must preserve CLI and collision suffix: {cand}",
                idx + 1
            );
            assert!(
                cand.len() <= MAX_FULL_NAME_LEN,
                "slot {} exceeds 32 chars: {cand} (len {})",
                idx + 1,
                cand.len()
            );
            assert!(is_valid_full_name(cand), "invalid full name: {cand}");
            assert!(!cand.contains("--"), "double dash in {cand}");
        }

        // Non-ASCII directory falls back cleanly to CLI name without empty prefix.
        let cjk = auto_name_candidates_with_rule(
            Some("/tmp/测试项目"),
            Some("/home/u"),
            "codex",
            DefaultFullNameRule::ProjectCli,
        );
        assert_eq!(cjk[0], "codex");
        assert_eq!(cjk[1], "codex-2");
    }
}
