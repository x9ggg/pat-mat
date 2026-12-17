//! The ordinary roster as users see it (`patmat who` / `patmat find`) plus card completeness
//! evaluation (Phase 1 rulings Q13 + Phase 2 Issue #21).
//!
//! Agents are kept in the exact host-normalized JSON shape so `who --json` stays byte-compatible
//! with the baseline.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::address::format_management_address;
use crate::error::{ErrorCode, PatmatError};
use crate::identity::HostKind;

/// jq's rendering of a value inside `join`: strings as-is, `null` as empty, scalars as JSON text.
fn jq_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// jq truthiness: everything except `null` and `false`.
fn truthy(v: Option<&Value>) -> Option<&Value> {
    v.filter(|v| !matches!(v, Value::Null | Value::Bool(false)))
}

/// `a // b` in jq.
fn alt<'a>(a: Option<&'a Value>, b: Option<&'a Value>) -> Option<&'a Value> {
    truthy(a).or(b)
}

fn token<'a>(agent: &'a Value, key: &str) -> Option<&'a Value> {
    agent.get("tokens").and_then(|t| t.get(key))
}

/// A non-empty token rendered as text, the way `(.tokens.x // "") != ""` reads it.
fn token_text(agent: &Value, key: &str) -> Option<String> {
    truthy(token(agent, key))
        .map(jq_text)
        .filter(|s| !s.is_empty())
}

/// Format compact projected sub-agent progress tokens (`progress`, `waiting_on`) when present on
/// an agent's host token map. Returns `None` for Main Agents without projected progress so Phase 1
/// roster rows remain byte-for-byte unchanged.
fn format_token_progress_summary(agent: &Value) -> Option<String> {
    let label = token_text(agent, "progress")?;
    let waiting = token_text(agent, "waiting_on").filter(|w| w != "none");
    match waiting {
        Some(w) => Some(format!("{label} (wait: {w})")),
        None => Some(label),
    }
}

fn non_empty_str(agent: &Value, key: &str) -> Option<String> {
    truthy(agent.get(key))
        .map(jq_text)
        .filter(|s| !s.is_empty())
}

fn display_name(agent: &Value) -> String {
    alt(agent.get("name"), agent.get("pane_id"))
        .map(jq_text)
        .unwrap_or_default()
}

pub fn tilde_path(cwd: &str, home: &str) -> String {
    if !home.is_empty() && cwd == home {
        "~".to_string()
    } else if !home.is_empty() {
        if let Some(rest) = cwd.strip_prefix(&format!("{home}/")) {
            return format!("~/{rest}");
        }
        cwd.to_string()
    } else {
        cwd.to_string()
    }
}

/// Card completeness evaluation used by `me`, `ask`, `tell`, `spawn`, and no-match diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardCompleteness {
    pub full_name: Option<String>,
    pub short: Option<String>,
    pub role: Option<String>,
    pub doing: Option<String>,
    /// True when the card provides both a user-facing short label (`--name`) and responsibility (`--role`).
    pub complete: bool,
    /// Missing card fields in deterministic order (e.g. `["name", "role"]`).
    pub missing_fields: Vec<String>,
}

/// Inspect a host-normalized agent JSON object and determine whether its collaboration card is complete.
pub fn evaluate_card_completeness(agent_raw: &Value) -> CardCompleteness {
    let full_name = non_empty_str(agent_raw, "name").or_else(|| token_text(agent_raw, "name"));
    let short = token_text(agent_raw, "short");
    let role = token_text(agent_raw, "role");
    let doing = token_text(agent_raw, "doing");

    let mut missing_fields = Vec::new();
    if short.is_none() {
        missing_fields.push("name".to_string());
    }
    if role.is_none() {
        missing_fields.push("role".to_string());
    }
    let complete = missing_fields.is_empty();
    CardCompleteness {
        full_name,
        short,
        role,
        doing,
        complete,
        missing_fields,
    }
}

/// Format a concise actionable hint when a card is missing required collaboration fields.
pub fn format_missing_card_hint(card: &CardCompleteness) -> Option<String> {
    if card.complete {
        return None;
    }
    let has_missing_name = card.missing_fields.iter().any(|f| f == "name");
    let has_missing_role = card.missing_fields.iter().any(|f| f == "role");
    match (has_missing_name, has_missing_role) {
        (true, true) => Some(
            "Card is missing name and role. Run `patmat card --name \"<topic, <=12 cols>\" --role \"<what you own>\"` so colleagues can identify and find you by responsibility."
                .to_string(),
        ),
        (false, true) => Some(
            "Card is missing role. Run `patmat card --role \"<what you own>\"` so colleagues can find you by responsibility."
                .to_string(),
        ),
        (true, false) => Some(
            "Card is missing name. Run `patmat card --name \"<topic, <=12 cols>\"` so colleagues and users can recognize you."
                .to_string(),
        ),
        (false, false) => None,
    }
}

/// Construct the canonical `CardIncomplete` error for strict mode (`card.strict = true`).
/// Never used on `reply`, `me`, `who`, `find`, `card`, `result`, or `doctor`.
pub fn card_incomplete_error(card: &CardCompleteness, action: &str, host: &str) -> PatmatError {
    let missing = if card.missing_fields.is_empty() {
        "name and role".to_string()
    } else {
        card.missing_fields.join(" and ")
    };
    let next = format_missing_card_hint(card).unwrap_or_else(|| {
        "Post your card with `patmat card --name \"<topic, <=12 cols>\" --role \"<what you own>\"`, then retry."
            .to_string()
    });
    PatmatError::new(
        ErrorCode::CardIncomplete,
        format!(
            "Strict card mode blocked {action}: your card is missing {missing}. Complete your card before initiating collaboration."
        ),
    )
    .with_stage("card")
    .with_host(host)
    .with_next_step(next)
    .normalized()
}

/// Visibility filter for `who` / `find`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RosterScope {
    #[default]
    All,
    Peers,
    Mine,
}

impl RosterScope {
    pub fn as_str(self) -> &'static str {
        match self {
            RosterScope::All => "all",
            RosterScope::Peers => "peers",
            RosterScope::Mine => "mine",
        }
    }
}

/// Exact vs fuzzy match classification for `who` / `find` search results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RosterMatchKind {
    Exact,
    Fuzzy,
}

impl RosterMatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RosterMatchKind::Exact => "exact",
            RosterMatchKind::Fuzzy => "fuzzy",
        }
    }
}

/// Authoritative daemon-side ownership metadata for one live agent in the session roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterAgentMeta {
    pub pane_id: String,
    pub instance_id: Option<String>,
    pub is_sub_agent: bool,
    pub parent_instance_id: Option<String>,
    pub parent_pane_id: Option<String>,
}

/// Matched agent summary produced by [`search_roster`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterSearchEntry {
    pub index: usize,
    pub pane_id: String,
    pub full_name: Option<String>,
    pub short: Option<String>,
    pub qualified_address: String,
    pub session_address: String,
    pub kind: String,
    pub status: String,
    pub cwd: Option<String>,
    pub role: Option<String>,
    pub doing: Option<String>,
    pub is_sub_agent: bool,
    pub parent_pane_id: Option<String>,
    pub is_me: bool,
    pub duplicate_name: bool,
    pub match_kind: Option<RosterMatchKind>,
    pub matched_fields: Vec<String>,
    pub progress_text: Option<String>,
}

/// Concise summary of an available candidate listed when a query returns zero matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterSearchCandidateSummary {
    pub pane_id: String,
    pub qualified_address: String,
    pub short: Option<String>,
    pub kind: String,
    pub cwd: Option<String>,
    pub role: Option<String>,
    pub doing: Option<String>,
    pub missing_card_fields: Vec<String>,
}

/// Structured explanation when a filtered `who` / `find` search matches zero agents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterNoMatchReport {
    pub reason: String,
    pub missing_info: Vec<String>,
    pub candidates: Vec<RosterSearchCandidateSummary>,
    pub auto_dispatched: bool,
}

/// Combined outcome of [`search_roster`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterSearchOutcome {
    pub entries: Vec<RosterSearchEntry>,
    pub ambiguous: bool,
    pub no_match: Option<RosterNoMatchReport>,
}

/// Input context for [`search_roster`].
#[derive(Clone, Debug)]
pub struct RosterSearchContext<'a> {
    pub host: HostKind,
    pub session_name: &'a str,
    pub caller_pane_id: Option<&'a str>,
    pub caller_instance_id: Option<&'a str>,
    pub caller_is_sub_agent: bool,
    pub scope: RosterScope,
    pub query: &'a [String],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum TermStrength {
    Substring = 1,
    TokenExact = 2,
    FieldExact = 3,
}

fn format_session_label(host: HostKind, session_name: &str) -> String {
    match host {
        HostKind::Herdr => format!("herdr/{session_name}"),
        HostKind::Hc => "hc/app".to_string(),
    }
}

fn duplicate_full_names(agents: &[Value]) -> HashSet<String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for a in agents {
        if let Some(name) = non_empty_str(a, "name") {
            *counts.entry(name).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .filter_map(|(name, count)| if count > 1 { Some(name) } else { None })
        .collect()
}

fn match_field_term(field_val: &str, term_lc: &str) -> Option<TermStrength> {
    let val_lc = field_val.trim().to_lowercase();
    if val_lc.is_empty() || term_lc.is_empty() {
        return None;
    }
    if val_lc == term_lc {
        return Some(TermStrength::FieldExact);
    }
    // Check delimited whole tokens (whitespace, path separators, punctuation, hyphens/underscores).
    let token_exact = val_lc
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '/' | '\\' | ':' | ',' | ';' | '|' | '(' | ')' | '-' | '_'
                )
        })
        .any(|tok| !tok.is_empty() && tok == term_lc);
    if token_exact {
        return Some(TermStrength::TokenExact);
    }
    if val_lc.contains(term_lc) {
        return Some(TermStrength::Substring);
    }
    None
}

fn eval_query_match(
    agent: &Value,
    qualified_addr: &str,
    session_name: &str,
    session_label: &str,
    host: HostKind,
    query: &[String],
) -> Option<(RosterMatchKind, u8, u8, Vec<String>)> {
    let pane_id = non_empty_str(agent, "pane_id").unwrap_or_default();
    let full_name = non_empty_str(agent, "name").unwrap_or_default();
    let short = token_text(agent, "short").unwrap_or_default();
    let role = token_text(agent, "role").unwrap_or_default();
    let cwd = non_empty_str(agent, "cwd").unwrap_or_default();
    let cwd_base = cwd
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    let doing = token_text(agent, "doing")
        .or_else(|| non_empty_str(agent, "terminal_title_stripped"))
        .unwrap_or_default();
    let kind = non_empty_str(agent, "agent").unwrap_or_default();

    // Ordered by field priority (higher = stronger tie-breaker).
    let fields: [(&str, u8, &str); 11] = [
        ("pane_id", 10, &pane_id),
        ("address", 10, qualified_addr),
        ("full_name", 9, &full_name),
        ("short", 9, &short),
        ("role", 8, &role),
        ("cwd", 7, &cwd_base),
        ("cwd", 7, &cwd),
        ("doing", 6, &doing),
        ("agent", 5, &kind),
        ("session", 4, session_name),
        ("session", 4, session_label),
    ];

    let host_str = host.as_str();
    let terms_lc: Vec<String> = query
        .iter()
        .map(|q| q.trim().to_lowercase())
        .filter(|q| !q.is_empty())
        .collect();
    if terms_lc.is_empty() {
        return None;
    }

    let mut all_field_exact = true;
    let mut token_exact_count: u8 = 0;
    let mut best_priority: u8 = 0;
    let mut matched_fields: Vec<String> = Vec::new();

    for term in &terms_lc {
        let mut best_for_term: Option<(TermStrength, u8, &str)> = None;
        for &(fname, prio, val) in &fields {
            if let Some(strength) = match_field_term(val, term) {
                let candidate = (strength, prio, fname);
                if best_for_term.is_none_or(|cur| (strength, prio) > (cur.0, cur.1)) {
                    best_for_term = Some(candidate);
                }
            }
        }
        if let Some(strength) = match_field_term(host_str, term) {
            let candidate = (strength, 3, "session");
            if best_for_term.is_none_or(|cur| (strength, 3) > (cur.0, cur.1)) {
                best_for_term = Some(candidate);
            }
        }

        let (strength, prio, fname) = best_for_term?;
        if strength != TermStrength::FieldExact {
            all_field_exact = false;
        }
        if strength >= TermStrength::TokenExact {
            token_exact_count = token_exact_count.saturating_add(1);
        }
        if prio > best_priority {
            best_priority = prio;
        }
        if !matched_fields.iter().any(|f| f == fname) {
            matched_fields.push(fname.to_string());
        }
    }

    // Also treat a multi-word query whose joined text equals an entire field (e.g. `who SQL migrations`
    // against `role: "SQL migrations"`) as an exact match!
    let joined_lc = terms_lc.join(" ");
    let joined_exact = fields
        .iter()
        .any(|&(_, _, val)| !val.is_empty() && val.trim().to_lowercase() == joined_lc);

    let kind_match = if all_field_exact || joined_exact {
        RosterMatchKind::Exact
    } else {
        RosterMatchKind::Fuzzy
    };
    Some((kind_match, token_exact_count, best_priority, matched_fields))
}

/// Filter and search the live session roster according to `scope` (`all`/`peers`/`mine`) and
/// free-text `query` terms, distinguishing exact vs fuzzy matches, duplicate names, ambiguity,
/// and no-match missing-info diagnostics (Phase 2 Issue #21).
pub fn search_roster(
    agents: &[Value],
    meta_by_pane: &HashMap<String, RosterAgentMeta>,
    ctx: &RosterSearchContext<'_>,
) -> RosterSearchOutcome {
    let dup_names = duplicate_full_names(agents);
    let session_label = format_session_label(ctx.host, ctx.session_name);

    let build_entry = |index: usize, a: &Value| -> RosterSearchEntry {
        let pane_id = non_empty_str(a, "pane_id").unwrap_or_default();
        let full_name = non_empty_str(a, "name");
        let short = token_text(a, "short");
        let qualified_address = match full_name.as_deref() {
            Some(n) => format!("{n}@{pane_id}"),
            None => pane_id.clone(),
        };
        let session_address =
            format_management_address(ctx.host, ctx.session_name, full_name.as_deref(), &pane_id);
        let kind = non_empty_str(a, "agent").unwrap_or_default();
        let status = non_empty_str(a, "agent_status").unwrap_or_default();
        let cwd = non_empty_str(a, "cwd");
        let role = token_text(a, "role");
        let doing = token_text(a, "doing").or_else(|| non_empty_str(a, "terminal_title_stripped"));
        let meta = meta_by_pane.get(&pane_id);
        let is_sub_agent = meta.is_some_and(|m| m.is_sub_agent);
        let parent_pane_id = meta.and_then(|m| m.parent_pane_id.clone());
        let is_me = ctx.caller_pane_id.is_some_and(|me| me == pane_id);
        let duplicate_name = full_name.as_deref().is_some_and(|n| dup_names.contains(n));
        let progress_text = format_token_progress_summary(a);

        RosterSearchEntry {
            index,
            pane_id,
            full_name,
            short,
            qualified_address,
            session_address,
            kind,
            status,
            cwd,
            role,
            doing,
            is_sub_agent,
            parent_pane_id,
            is_me,
            duplicate_name,
            match_kind: None,
            matched_fields: Vec::new(),
            progress_text,
        }
    };

    // 1. Scope filtering using authoritative daemon ownership (`spawn_relations`).
    let mut scoped_entries: Vec<RosterSearchEntry> = Vec::new();
    for (idx, a) in agents.iter().enumerate() {
        let entry = build_entry(idx, a);
        let meta = meta_by_pane.get(&entry.pane_id);
        let in_scope = match ctx.scope {
            RosterScope::All => true,
            RosterScope::Peers => {
                if ctx.caller_is_sub_agent {
                    false
                } else {
                    !entry.is_me && !entry.is_sub_agent
                }
            }
            RosterScope::Mine => {
                if ctx.caller_is_sub_agent {
                    false
                } else {
                    match (
                        ctx.caller_instance_id,
                        meta.and_then(|m| m.parent_instance_id.as_deref()),
                    ) {
                        (Some(caller_iid), Some(parent_iid)) => {
                            entry.is_sub_agent && parent_iid == caller_iid
                        }
                        _ => false,
                    }
                }
            }
        };
        if in_scope {
            scoped_entries.push(entry);
        }
    }

    // 2. Free-text query matching (when terms were provided).
    let has_query = !ctx.query.is_empty();
    let entries: Vec<RosterSearchEntry> = if !has_query {
        scoped_entries.clone()
    } else {
        let mut ranked: Vec<(u8, u8, u8, usize, RosterSearchEntry)> = Vec::new();
        for mut entry in scoped_entries.clone() {
            if let Some((mk, tok_hits, prio, fields)) = eval_query_match(
                &agents[entry.index],
                &entry.qualified_address,
                ctx.session_name,
                &session_label,
                ctx.host,
                ctx.query,
            ) {
                let kind_rank = match mk {
                    RosterMatchKind::Exact => 2,
                    RosterMatchKind::Fuzzy => 1,
                };
                entry.match_kind = Some(mk);
                entry.matched_fields = fields;
                ranked.push((kind_rank, tok_hits, prio, entry.index, entry));
            }
        }
        ranked.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.3.cmp(&b.3))
        });
        ranked.into_iter().map(|(_, _, _, _, e)| e).collect()
    };

    let ambiguous = (has_query && entries.len() > 1)
        || (entries.len() > 1 && entries.iter().any(|e| e.duplicate_name));

    let no_match = if entries.is_empty() && (has_query || ctx.scope != RosterScope::All) {
        let reason = if has_query {
            format!(
                "No matching agents for query \"{}\" (scope: {}, session: {session_label}).",
                ctx.query.join(" "),
                ctx.scope.as_str()
            )
        } else {
            match ctx.scope {
                RosterScope::Mine => {
                    format!("No active sub-agents owned by you in session {session_label}.")
                }
                RosterScope::Peers if ctx.caller_is_sub_agent => format!(
                    "No peer Main Agents visible in session {session_label}: this agent is a sub-agent and should reply to its parent instead of contacting peers directly."
                ),
                RosterScope::Peers => {
                    format!("No other Main Agents are online in session {session_label}.")
                }
                RosterScope::All => {
                    format!("No online agents in session {session_label}.")
                }
            }
        };

        let mut missing_info = Vec::new();
        if ctx.scope == RosterScope::Peers && ctx.caller_is_sub_agent {
            missing_info.push(
                "Sub-agents are isolated to their parent agent and cannot contact peer Main Agents directly."
                    .to_string(),
            );
        } else if scoped_entries.is_empty() {
            match ctx.scope {
                RosterScope::Mine => missing_info.push(
                    "You have not spawned any currently live sub-agents in this workspace session."
                        .to_string(),
                ),
                RosterScope::Peers => missing_info.push(
                    "No other Main Agents are currently online in this workspace session."
                        .to_string(),
                ),
                RosterScope::All => missing_info.push(
                    "No live agents are currently registered in this workspace session."
                        .to_string(),
                ),
            }
        }

        let mut missing_role_addrs = Vec::new();
        let mut missing_name_addrs = Vec::new();
        let mut candidates = Vec::new();
        for cand in &scoped_entries {
            let card = evaluate_card_completeness(&agents[cand.index]);
            if card.role.is_none() {
                missing_role_addrs.push(cand.qualified_address.clone());
            }
            if card.short.is_none() {
                missing_name_addrs.push(cand.qualified_address.clone());
            }
            candidates.push(RosterSearchCandidateSummary {
                pane_id: cand.pane_id.clone(),
                qualified_address: cand.qualified_address.clone(),
                short: cand.short.clone(),
                kind: cand.kind.clone(),
                cwd: cand.cwd.clone(),
                role: cand.role.clone(),
                doing: cand.doing.clone(),
                missing_card_fields: card.missing_fields,
            });
        }

        if has_query && !missing_role_addrs.is_empty() {
            missing_info.push(format!(
                "{} online agent(s) in scope lack a card role ({}); they cannot match responsibility queries until they run `patmat card --role`.",
                missing_role_addrs.len(),
                missing_role_addrs.join(", ")
            ));
        }
        if has_query && !missing_name_addrs.is_empty() {
            missing_info.push(format!(
                "{} online agent(s) in scope lack a display name ({}).",
                missing_name_addrs.len(),
                missing_name_addrs.join(", ")
            ));
        }
        if has_query && ctx.scope != RosterScope::All {
            let outside_matches = agents
                .iter()
                .enumerate()
                .filter(|(idx, a)| {
                    let e = build_entry(*idx, a);
                    !scoped_entries.iter().any(|s| s.pane_id == e.pane_id)
                        && eval_query_match(
                            a,
                            &e.qualified_address,
                            ctx.session_name,
                            &session_label,
                            ctx.host,
                            ctx.query,
                        )
                        .is_some()
                })
                .count();
            if outside_matches > 0 {
                missing_info.push(format!(
                    "{outside_matches} match(es) exist in session {session_label} outside scope '{}' (e.g. self or another agent role); rerun without --{} to inspect.",
                    ctx.scope.as_str(),
                    ctx.scope.as_str()
                ));
            }
        }
        if has_query {
            missing_info.push(
                "No task was auto-dispatched. Verify the target project, workspace session, or card role before sending."
                    .to_string(),
            );
        }

        Some(RosterNoMatchReport {
            reason,
            missing_info,
            candidates,
            auto_dispatched: false,
        })
    } else {
        None
    };

    RosterSearchOutcome {
        entries,
        ambiguous,
        no_match,
    }
}

/// Render `patmat who` rows: one line per agent, fields joined by `  |  `. `me` is the caller's own
/// pane when it was identified; `home` is the caller's `HOME`.
pub fn render_who_lines(agents: &[Value], me: Option<&str>, home: &str) -> Vec<String> {
    render_who_lines_with_session(agents, me, home, None)
}

/// Render `patmat who` rows with optional session label. Keeps exact Phase 1 row format when names
/// are unique, and appends qualified address + session tag when duplicate `full_name`s exist in the
/// same session so users can distinguish them immediately.
pub fn render_who_lines_with_session(
    agents: &[Value],
    me: Option<&str>,
    home: &str,
    session_label: Option<&str>,
) -> Vec<String> {
    let dup_names = duplicate_full_names(agents);
    let names: Vec<(String, Option<String>)> = agents
        .iter()
        .map(|a| {
            let pane = a.get("pane_id").map(jq_text).unwrap_or_default();
            (pane, alt(a.get("name"), a.get("pane_id")).map(jq_text))
        })
        .collect();
    let name_of = |pane: &str| {
        names
            .iter()
            .rev()
            .find(|(p, _)| p == pane)
            .and_then(|(_, n)| n.clone())
    };

    agents
        .iter()
        .map(|a| {
            let pane = a.get("pane_id").and_then(Value::as_str);
            let full_name = non_empty_str(a, "name");
            let is_dup = full_name.as_deref().is_some_and(|n| dup_names.contains(n));
            let mut first = display_name(a);
            if let Some(short) = token_text(a, "short") {
                first.push_str(&format!(" \"{short}\""));
            }
            if me.is_some() && pane == me {
                first.push_str(" (me)");
            }
            let cwd = alt(a.get("cwd"), None).map(jq_text).unwrap_or_default();
            let role = token_text(a, "role").unwrap_or_else(|| "(none)".to_string());
            let doing = token_text(a, "doing").unwrap_or_else(|| {
                alt(a.get("terminal_title_stripped"), None)
                    .map(jq_text)
                    .unwrap_or_else(|| "(none)".to_string())
            });
            let parent = truthy(token(a, "parent")).map(|p| {
                let p = jq_text(p);
                format!("sub-agent of {}", name_of(&p).unwrap_or(p))
            });
            let progress_col = format_token_progress_summary(a)
                .map(|p| format!("progress: {p}"))
                .unwrap_or_default();
            let dup_addr = if is_dup {
                match (full_name.as_deref(), pane) {
                    (Some(n), Some(p)) => match session_label {
                        Some(sess) => format!("addr: {n}@{p} ({sess})"),
                        None => format!("addr: {n}@{p}"),
                    },
                    _ => String::new(),
                }
            } else {
                String::new()
            };
            // jq keeps `null` fields (rendered empty) and drops only empty strings.
            let fields: Vec<Option<String>> = vec![
                Some(first),
                a.get("agent").filter(|v| !v.is_null()).map(jq_text),
                a.get("agent_status").filter(|v| !v.is_null()).map(jq_text),
                Some(tilde_path(&cwd, home)),
                Some(format!("role: {role}")),
                Some(format!("doing: {doing}")),
                Some(progress_col),
                Some(parent.unwrap_or_default()),
                Some(dup_addr),
            ];
            fields
                .into_iter()
                .filter(|f| f.as_deref() != Some(""))
                .map(Option::unwrap_or_default)
                .collect::<Vec<_>>()
                .join("  |  ")
        })
        .collect()
}

/// Render human-readable text output for a filtered `patmat who` / `patmat find` result.
pub fn render_who_filtered_text(
    entries: &[RosterSearchEntry],
    no_match: Option<&RosterNoMatchReport>,
    host: HostKind,
    session_name: &str,
    home: &str,
    has_query: bool,
) -> String {
    let session_label = format_session_label(host, session_name);
    if entries.is_empty() {
        let Some(report) = no_match else {
            return format!(
                "No matching agents in session {session_label}. Nothing was dispatched."
            );
        };
        let mut lines = vec![report.reason.clone()];
        lines.push("Nothing was dispatched.".to_string());
        if !report.missing_info.is_empty() {
            lines.push("Missing info:".to_string());
            for item in &report.missing_info {
                lines.push(format!("  - {item}"));
            }
        }
        if !report.candidates.is_empty() {
            lines.push("Available candidates in scope:".to_string());
            for c in &report.candidates {
                let short_part = match c.short.as_deref() {
                    Some(s) => format!(" \"{s}\""),
                    None => String::new(),
                };
                let cwd = c
                    .cwd
                    .as_deref()
                    .map(|p| tilde_path(p, home))
                    .unwrap_or_else(|| "(unknown)".to_string());
                let role = c.role.as_deref().unwrap_or("(none)");
                let doing = c.doing.as_deref().unwrap_or("(none)");
                lines.push(format!(
                    "  - {}{}  |  {}  |  {}  |  role: {}  |  doing: {}",
                    c.qualified_address, short_part, c.kind, cwd, role, doing
                ));
            }
        }
        return lines.join("\n");
    }

    let show_qualified_lead = entries.len() > 1 || entries.iter().any(|e| e.duplicate_name);
    let mut lines = Vec::with_capacity(entries.len() + 1);
    for e in entries {
        let mut first = if show_qualified_lead {
            e.qualified_address.clone()
        } else {
            e.full_name.clone().unwrap_or_else(|| e.pane_id.clone())
        };
        if let Some(short) = e.short.as_deref() {
            first.push_str(&format!(" \"{short}\""));
        }
        if e.is_me {
            first.push_str(" (me)");
        }
        let cwd = e
            .cwd
            .as_deref()
            .map(|p| tilde_path(p, home))
            .unwrap_or_else(|| "(unknown)".to_string());
        let role = e.role.as_deref().unwrap_or("(none)");
        let doing = e.doing.as_deref().unwrap_or("(none)");
        let mut cols = vec![
            first,
            e.kind.clone(),
            e.status.clone(),
            cwd,
            format!("role: {role}"),
            format!("doing: {doing}"),
        ];
        if !show_qualified_lead {
            cols.push(format!("addr: {}", e.qualified_address));
        }
        if let Some(prog) = e.progress_text.as_deref().filter(|s| !s.is_empty()) {
            cols.push(format!("progress: {prog}"));
        }
        cols.push(format!("session: {session_label}"));
        if e.is_sub_agent {
            let parent_str = e.parent_pane_id.as_deref().unwrap_or("parent");
            cols.push(format!("sub-agent of {parent_str}"));
        }
        if let Some(mk) = e.match_kind {
            if e.matched_fields.is_empty() {
                cols.push(format!("match: {}", mk.as_str()));
            } else {
                cols.push(format!(
                    "match: {} ({})",
                    mk.as_str(),
                    e.matched_fields.join(", ")
                ));
            }
        }
        lines.push(cols.join("  |  "));
    }

    if has_query && entries.len() > 1 {
        let exact_cnt = entries
            .iter()
            .filter(|e| e.match_kind == Some(RosterMatchKind::Exact))
            .count();
        let fuzzy_cnt = entries
            .iter()
            .filter(|e| e.match_kind == Some(RosterMatchKind::Fuzzy))
            .count();
        lines.push(format!(
            "Multiple matches ({} total: {exact_cnt} exact, {fuzzy_cnt} fuzzy). Inspect cwd and use a qualified address (fullname@pane) before sending.",
            entries.len()
        ));
    } else if entries.len() > 1 && entries.iter().any(|e| e.duplicate_name) {
        lines.push(
            "Duplicate full names detected in this session. Inspect cwd and use a qualified address (fullname@pane) before sending."
                .to_string(),
        );
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn agents() -> Vec<Value> {
        vec![
            json!({"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/home/u/web","tokens":{"name":"web","short":"前端","role":"Web UI","doing":"修样式"}}),
            json!({"pane_id":"w1:p2","name":"db","agent":"codex","agent_status":"idle","cwd":"/tmp/db","terminal_title_stripped":"psql","tokens":{"short":"数据库","role":"SQL migrations","doing":""}}),
            json!({"pane_id":"w1:p3","name":"web-codex","agent":"codex","agent_status":"idle","cwd":"/home/u/review","tokens":{"parent":"w1:p1","short":"审查","role":"review"}}),
            json!({"pane_id":"w1:p4","name":"worker","agent":"claude","agent_status":"idle","cwd":"/home/u/payments","tokens":{"name":"worker"}}),
        ]
    }

    fn meta_map() -> HashMap<String, RosterAgentMeta> {
        let mut m = HashMap::new();
        m.insert(
            "w1:p1".into(),
            RosterAgentMeta {
                pane_id: "w1:p1".into(),
                instance_id: Some("inst_1".into()),
                is_sub_agent: false,
                parent_instance_id: None,
                parent_pane_id: None,
            },
        );
        m.insert(
            "w1:p2".into(),
            RosterAgentMeta {
                pane_id: "w1:p2".into(),
                instance_id: Some("inst_2".into()),
                is_sub_agent: false,
                parent_instance_id: None,
                parent_pane_id: None,
            },
        );
        m.insert(
            "w1:p3".into(),
            RosterAgentMeta {
                pane_id: "w1:p3".into(),
                instance_id: Some("inst_3".into()),
                is_sub_agent: true,
                parent_instance_id: Some("inst_1".into()),
                parent_pane_id: Some("w1:p1".into()),
            },
        );
        m.insert(
            "w1:p4".into(),
            RosterAgentMeta {
                pane_id: "w1:p4".into(),
                instance_id: Some("inst_4".into()),
                is_sub_agent: false,
                parent_instance_id: None,
                parent_pane_id: None,
            },
        );
        m
    }

    #[test]
    fn renders_the_baseline_rows() {
        let baseline_agents = vec![
            json!({"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/home/u/web","tokens":{"name":"web","short":"前端","role":"Web UI","doing":"修样式"}}),
            json!({"pane_id":"w1:p2","name":"db","agent":"codex","agent_status":"idle","cwd":"/tmp/db","terminal_title_stripped":"psql","tokens":{"short":"数据库","doing":""}}),
            json!({"pane_id":"w1:p3","agent":"codex","agent_status":"idle","cwd":"/home/u","tokens":{"parent":"w1:p1"}}),
        ];
        let lines = render_who_lines(&baseline_agents, Some("w1:p1"), "/home/u");
        assert_eq!(
            lines[0],
            "web \"前端\" (me)  |  claude  |  working  |  ~/web  |  role: Web UI  |  doing: 修样式"
        );
        assert_eq!(
            lines[1],
            "db \"数据库\"  |  codex  |  idle  |  /tmp/db  |  role: (none)  |  doing: psql"
        );
        assert_eq!(
            lines[2],
            "w1:p3  |  codex  |  idle  |  ~  |  role: (none)  |  doing: (none)  |  sub-agent of web"
        );
    }

    #[test]
    fn unidentified_caller_marks_no_row() {
        let lines = render_who_lines(&agents(), None, "/home/u");
        assert!(lines.iter().all(|l| !l.contains("(me)")));
    }

    #[test]
    fn card_completeness_detects_missing_name_and_role() {
        let complete = evaluate_card_completeness(&agents()[0]);
        assert!(complete.complete);
        assert!(complete.missing_fields.is_empty());
        assert!(format_missing_card_hint(&complete).is_none());

        let missing_both = evaluate_card_completeness(&agents()[3]);
        assert!(!missing_both.complete);
        assert_eq!(missing_both.missing_fields, vec!["name", "role"]);
        let hint = format_missing_card_hint(&missing_both).unwrap();
        assert!(hint.contains("patmat card"));

        let err = card_incomplete_error(&missing_both, "ask", "herdr");
        assert_eq!(err.code, ErrorCode::CardIncomplete);
        assert_eq!(err.exit_code, 11);
        assert_eq!(err.recovery, crate::ErrorRecovery::NeedsUser);
        assert!(err.retry_safe);
    }

    #[test]
    fn duplicate_full_names_are_tagged_with_qualified_address_and_session() {
        let dups = vec![
            json!({"pane_id":"t2","name":"api","agent":"claude","agent_status":"idle","cwd":"/work/a","tokens":{"short":"主仓","role":"API"}}),
            json!({"pane_id":"t3","name":"api","agent":"codex","agent_status":"idle","cwd":"/work/b","tokens":{"short":"工作树","role":"API tests"}}),
        ];
        let lines = render_who_lines_with_session(&dups, Some("t1"), "/home/u", Some("hc/app"));
        assert!(lines[0].contains("addr: api@t2 (hc/app)"));
        assert!(lines[1].contains("addr: api@t3 (hc/app)"));
    }

    #[test]
    fn search_roster_scopes_peers_mine_exact_fuzzy_and_no_match() {
        let list = agents();
        let meta = meta_map();

        // --peers excludes self (w1:p1) and sub-agent (w1:p3), keeping db (w1:p2) and worker (w1:p4).
        let peers = search_roster(
            &list,
            &meta,
            &RosterSearchContext {
                host: HostKind::Herdr,
                session_name: "dev",
                caller_pane_id: Some("w1:p1"),
                caller_instance_id: Some("inst_1"),
                caller_is_sub_agent: false,
                scope: RosterScope::Peers,
                query: &[],
            },
        );
        let peer_panes: Vec<&str> = peers.entries.iter().map(|e| e.pane_id.as_str()).collect();
        assert_eq!(peer_panes, vec!["w1:p2", "w1:p4"]);

        // --mine returns only authoritative sub-agents of inst_1 (w1:p3).
        let mine = search_roster(
            &list,
            &meta,
            &RosterSearchContext {
                host: HostKind::Herdr,
                session_name: "dev",
                caller_pane_id: Some("w1:p1"),
                caller_instance_id: Some("inst_1"),
                caller_is_sub_agent: false,
                scope: RosterScope::Mine,
                query: &[],
            },
        );
        let mine_panes: Vec<&str> = mine.entries.iter().map(|e| e.pane_id.as_str()).collect();
        assert_eq!(mine_panes, vec!["w1:p3"]);

        // Exact vs fuzzy: query "web" matches w1:p1 (exact) ahead of w1:p3 (fuzzy) and sets ambiguous=true.
        let q = vec!["web".to_string()];
        let web = search_roster(
            &list,
            &meta,
            &RosterSearchContext {
                host: HostKind::Herdr,
                session_name: "dev",
                caller_pane_id: Some("w1:p2"),
                caller_instance_id: Some("inst_2"),
                caller_is_sub_agent: false,
                scope: RosterScope::All,
                query: &q,
            },
        );
        assert!(web.ambiguous);
        assert_eq!(web.entries.len(), 2);
        assert_eq!(web.entries[0].pane_id, "w1:p1");
        assert_eq!(web.entries[0].match_kind, Some(RosterMatchKind::Exact));
        assert_eq!(web.entries[1].pane_id, "w1:p3");
        assert_eq!(web.entries[1].match_kind, Some(RosterMatchKind::Fuzzy));
        let rendered =
            render_who_filtered_text(&web.entries, None, HostKind::Herdr, "dev", "/home/u", true);
        assert!(rendered.contains("web@w1:p1"));
        assert!(rendered.contains("web-codex@w1:p3"));
        assert!(rendered.contains("1 exact, 1 fuzzy"));

        // Multi-word exact role match ("SQL" "migrations") -> Exact on w1:p2.
        let sql_q = vec!["sql".to_string(), "migrations".to_string()];
        let sql = search_roster(
            &list,
            &meta,
            &RosterSearchContext {
                host: HostKind::Herdr,
                session_name: "dev",
                caller_pane_id: Some("w1:p1"),
                caller_instance_id: Some("inst_1"),
                caller_is_sub_agent: false,
                scope: RosterScope::Peers,
                query: &sql_q,
            },
        );
        assert!(!sql.ambiguous);
        assert_eq!(sql.entries.len(), 1);
        assert_eq!(sql.entries[0].pane_id, "w1:p2");
        assert_eq!(sql.entries[0].match_kind, Some(RosterMatchKind::Exact));

        // Partial substring query ("migrat") -> Fuzzy match on w1:p2 role.
        let fuzzy_q = vec!["migrat".to_string()];
        let fuzzy = search_roster(
            &list,
            &meta,
            &RosterSearchContext {
                host: HostKind::Herdr,
                session_name: "dev",
                caller_pane_id: Some("w1:p1"),
                caller_instance_id: Some("inst_1"),
                caller_is_sub_agent: false,
                scope: RosterScope::Peers,
                query: &fuzzy_q,
            },
        );
        assert_eq!(fuzzy.entries.len(), 1);
        assert_eq!(fuzzy.entries[0].pane_id, "w1:p2");
        assert_eq!(fuzzy.entries[0].match_kind, Some(RosterMatchKind::Fuzzy));
        assert_eq!(fuzzy.entries[0].matched_fields, vec!["role"]);

        // No match reports missing card role on worker@w1:p4, lists candidates, and sets auto_dispatched=false.
        let miss_q = vec!["billing".to_string()];
        let miss = search_roster(
            &list,
            &meta,
            &RosterSearchContext {
                host: HostKind::Herdr,
                session_name: "dev",
                caller_pane_id: Some("w1:p1"),
                caller_instance_id: Some("inst_1"),
                caller_is_sub_agent: false,
                scope: RosterScope::Peers,
                query: &miss_q,
            },
        );
        assert!(miss.entries.is_empty());
        let report = miss.no_match.as_ref().unwrap();
        assert!(!report.auto_dispatched);
        assert!(
            report
                .missing_info
                .iter()
                .any(|m| m.contains("worker@w1:p4"))
        );
        assert_eq!(report.candidates.len(), 2);
        let miss_text = render_who_filtered_text(
            &miss.entries,
            miss.no_match.as_ref(),
            HostKind::Herdr,
            "dev",
            "/home/u",
            true,
        );
        assert!(miss_text.contains("Nothing was dispatched"));
        assert!(miss_text.contains("worker@w1:p4"));

        // Sub-agent calling --peers gets empty + isolation explanation.
        let sub_peers = search_roster(
            &list,
            &meta,
            &RosterSearchContext {
                host: HostKind::Herdr,
                session_name: "dev",
                caller_pane_id: Some("w1:p3"),
                caller_instance_id: Some("inst_3"),
                caller_is_sub_agent: true,
                scope: RosterScope::Peers,
                query: &[],
            },
        );
        assert!(sub_peers.entries.is_empty());
        assert!(sub_peers.no_match.unwrap().reason.contains("sub-agent"));
    }
}
