//! The ordinary roster as users see it (`patmat who`). Agents are kept in the exact host-normalized
//! JSON shape so `who --json` stays byte-compatible with the baseline (rulings Q13).

use serde_json::Value;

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

fn display_name(agent: &Value) -> String {
    alt(agent.get("name"), agent.get("pane_id"))
        .map(jq_text)
        .unwrap_or_default()
}

fn tilde_path(cwd: &str, home: &str) -> String {
    if cwd == home {
        "~".to_string()
    } else if let Some(rest) = cwd.strip_prefix(&format!("{home}/")) {
        format!("~/{rest}")
    } else {
        cwd.to_string()
    }
}

/// Render `patmat who` rows: one line per agent, fields joined by `  |  `. `me` is the caller's own
/// pane when it was identified; `home` is the caller's `HOME`.
pub fn render_who_lines(agents: &[Value], me: Option<&str>, home: &str) -> Vec<String> {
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
            // jq keeps `null` fields (rendered empty) and drops only empty strings.
            let fields: Vec<Option<String>> = vec![
                Some(first),
                a.get("agent").filter(|v| !v.is_null()).map(jq_text),
                a.get("agent_status").filter(|v| !v.is_null()).map(jq_text),
                Some(tilde_path(&cwd, home)),
                Some(format!("role: {role}")),
                Some(format!("doing: {doing}")),
                Some(parent.unwrap_or_default()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn agents() -> Vec<Value> {
        vec![
            json!({"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/home/u/web","tokens":{"name":"web","short":"前端","role":"Web UI","doing":"修样式"}}),
            json!({"pane_id":"w1:p2","name":"db","agent":"codex","agent_status":"idle","cwd":"/tmp/db","terminal_title_stripped":"psql","tokens":{"short":"数据库","doing":""}}),
            json!({"pane_id":"w1:p3","agent":"codex","agent_status":"idle","cwd":"/home/u","tokens":{"parent":"w1:p1"}}),
        ]
    }

    #[test]
    fn renders_the_baseline_rows() {
        let lines = render_who_lines(&agents(), Some("w1:p1"), "/home/u");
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
}
