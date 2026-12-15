//! Dedicated pure-Rust parser for `~/.config/patmat/config.toml` sections owned by Issue #21:
//! - `[naming]`: `default_full_name = "project" | "project-cli"`
//! - `[card]`: `strict = true | false` and/or `mode = "hint" | "warn" | "strict" | "off"`
//!
//! Zero external dependencies and zero filesystem/env I/O. Unrelated sections (`[presets]`,
//! `[main]`, `[concurrency]`, `[retention]`, etc.) are parsed and ignored cleanly so future
//! Phase 2 tickets share the exact same `config.toml` file without conflict.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Default automatic English full-name rule when an agent has no explicit `--full-name`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefaultFullNameRule {
    /// Phase 1 baseline: derive from project directory basename (`<project>`, `<project>-2`..`-9`).
    #[default]
    Project,
    /// Phase 2 opt-in (`naming.default_full_name = "project-cli"`): `<project>-<cli>`, truncating
    /// the project segment first so CLI and collision suffix (`-2`..`-9`) stay intact within 32 chars.
    ProjectCli,
}

impl DefaultFullNameRule {
    pub fn as_str(self) -> &'static str {
        match self {
            DefaultFullNameRule::Project => "project",
            DefaultFullNameRule::ProjectCli => "project-cli",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "project" => Some(DefaultFullNameRule::Project),
            "project-cli" => Some(DefaultFullNameRule::ProjectCli),
            _ => None,
        }
    }
}

/// Policy when a caller initiates new collaboration (`ask` / `tell` / `spawn`) with a missing or
/// incomplete card. Never blocks `reply`, `me`, `who`, `find`, `card`, `result`, or `doctor`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingCardPolicy {
    /// Default: allow the operation and return an actionable hint in CLI/MCP return values.
    #[default]
    Hint,
    /// Strict mode: block new `ask`, `tell`, and `spawn` until the caller posts a complete card.
    Strict,
    /// Explicitly suppress missing-card hints.
    Off,
}

impl MissingCardPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            MissingCardPolicy::Hint => "hint",
            MissingCardPolicy::Strict => "strict",
            MissingCardPolicy::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "hint" | "warn" => Some(MissingCardPolicy::Hint),
            "strict" => Some(MissingCardPolicy::Strict),
            "off" | "none" => Some(MissingCardPolicy::Off),
            _ => None,
        }
    }
}

/// Parsed `[naming]` and `[card]` configuration from `~/.config/patmat/config.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamingCardConfig {
    pub default_full_name: DefaultFullNameRule,
    pub missing_card_policy: MissingCardPolicy,
}

/// Structured parse/validation error for `[naming]` / `[card]` config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamingConfigError {
    pub line: usize,
    pub message: String,
}

impl NamingConfigError {
    fn at(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for NamingConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "config.toml error at line {}: {}",
            self.line, self.message
        )
    }
}

impl std::error::Error for NamingConfigError {}

#[derive(Clone, Debug, PartialEq)]
enum SimpleTomlVal {
    Str(String),
    Bool(bool),
    InlineTable(Vec<(Vec<String>, SimpleTomlVal)>),
    Other,
}

/// Parse `[naming]` and `[card]` settings from `config.toml` text.
///
/// Supports:
/// - `[naming]` with `default_full_name = "project" | "project-cli"`
/// - `[card]` with `strict = true | false` and/or `mode = "hint" | "warn" | "strict" | "off"`
/// - Dotted root keys (`naming.default_full_name = ...`, `card.strict = ...`, `card.mode = ...`)
/// - Inline tables (`naming = { default_full_name = "project-cli" }`, `card = { strict = true }`)
/// - Unrelated tables, array-of-tables (`[[...]]`), multiline strings, and multiline arrays.
pub fn parse_naming_card_config(src: &str) -> Result<NamingCardConfig, NamingConfigError> {
    let mut parser = Parser::new(src);
    let mut current_table: Vec<String> = Vec::new();
    let mut cfg = NamingCardConfig::default();
    let mut card_strict: Option<(bool, usize)> = None;
    let mut card_mode: Option<(MissingCardPolicy, usize)> = None;
    let mut naming_rule_set = false;

    loop {
        parser.skip_ws_and_comments();
        if parser.is_eof() {
            break;
        }
        let line = parser.line;
        match parser.peek() {
            Some(b'[') => {
                parser.advance();
                let is_array_table = parser.peek() == Some(b'[');
                if is_array_table {
                    parser.advance();
                }
                let path = parser.parse_key_path()?;
                parser.skip_inline_ws();
                if parser.peek() != Some(b']') {
                    return Err(NamingConfigError::at(
                        parser.line,
                        "expected ']' to close table header",
                    ));
                }
                parser.advance();
                if is_array_table {
                    if parser.peek() != Some(b']') {
                        return Err(NamingConfigError::at(
                            parser.line,
                            "expected ']]' to close array-of-tables header",
                        ));
                    }
                    parser.advance();
                }
                parser.expect_line_end()?;
                if is_array_table {
                    // Array-of-tables cannot define scalar [naming] or [card] settings.
                    current_table = vec!["__array_table__".to_string()];
                } else {
                    current_table = path;
                }
            }
            _ => {
                let rel_path = parser.parse_key_path()?;
                parser.skip_inline_ws();
                if parser.peek() != Some(b'=') {
                    return Err(NamingConfigError::at(parser.line, "expected '=' after key"));
                }
                parser.advance();
                parser.skip_inline_ws();
                let val = parser.parse_value()?;
                parser.expect_line_end()?;

                let mut full_path = current_table.clone();
                full_path.extend(rel_path);
                apply_entry(
                    &full_path,
                    val,
                    line,
                    &mut cfg,
                    &mut naming_rule_set,
                    &mut card_strict,
                    &mut card_mode,
                )?;
            }
        }
    }

    if let (Some((strict, strict_line)), Some((mode, _))) = (card_strict, card_mode) {
        let mode_is_strict = mode == MissingCardPolicy::Strict;
        if strict != mode_is_strict {
            return Err(NamingConfigError::at(
                strict_line,
                format!(
                    "conflicting [card] settings: strict={strict} contradicts mode=\"{}\"",
                    mode.as_str()
                ),
            ));
        }
    }
    if let Some((mode, _)) = card_mode {
        cfg.missing_card_policy = mode;
    } else if let Some((strict, _)) = card_strict {
        cfg.missing_card_policy = if strict {
            MissingCardPolicy::Strict
        } else {
            MissingCardPolicy::Hint
        };
    }

    Ok(cfg)
}

fn apply_entry(
    full_path: &[String],
    val: SimpleTomlVal,
    line: usize,
    cfg: &mut NamingCardConfig,
    naming_rule_set: &mut bool,
    card_strict: &mut Option<(bool, usize)>,
    card_mode: &mut Option<(MissingCardPolicy, usize)>,
) -> Result<(), NamingConfigError> {
    if let SimpleTomlVal::InlineTable(entries) = val {
        for (sub_path, sub_val) in entries {
            let mut nested = full_path.to_vec();
            nested.extend(sub_path);
            apply_entry(
                &nested,
                sub_val,
                line,
                cfg,
                naming_rule_set,
                card_strict,
                card_mode,
            )?;
        }
        return Ok(());
    }

    match full_path {
        [sec, key] if sec == "naming" && key == "default_full_name" => {
            if *naming_rule_set {
                return Err(NamingConfigError::at(
                    line,
                    "duplicate key naming.default_full_name",
                ));
            }
            let SimpleTomlVal::Str(raw) = val else {
                return Err(NamingConfigError::at(
                    line,
                    "naming.default_full_name must be a string (\"project\" or \"project-cli\")",
                ));
            };
            let Some(rule) = DefaultFullNameRule::parse(&raw) else {
                return Err(NamingConfigError::at(
                    line,
                    format!(
                        "invalid naming.default_full_name \"{raw}\"; expected \"project\" or \"project-cli\""
                    ),
                ));
            };
            cfg.default_full_name = rule;
            *naming_rule_set = true;
        }
        [sec, key] if sec == "card" && key == "strict" => {
            if card_strict.is_some() {
                return Err(NamingConfigError::at(line, "duplicate key card.strict"));
            }
            let SimpleTomlVal::Bool(b) = val else {
                return Err(NamingConfigError::at(
                    line,
                    "card.strict must be a boolean (true or false)",
                ));
            };
            *card_strict = Some((b, line));
        }
        [sec, key] if sec == "card" && key == "mode" => {
            if card_mode.is_some() {
                return Err(NamingConfigError::at(line, "duplicate key card.mode"));
            }
            let SimpleTomlVal::Str(raw) = val else {
                return Err(NamingConfigError::at(
                    line,
                    "card.mode must be a string (\"hint\", \"warn\", \"strict\", or \"off\")",
                ));
            };
            let Some(mode) = MissingCardPolicy::parse(&raw) else {
                return Err(NamingConfigError::at(
                    line,
                    format!(
                        "invalid card.mode \"{raw}\"; expected \"hint\", \"warn\", \"strict\", or \"off\""
                    ),
                ));
            };
            *card_mode = Some((mode, line));
        }
        _ => {}
    }
    Ok(())
}

struct Parser<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        let start = if src.starts_with('\u{feff}') { 3 } else { 0 };
        Self {
            bytes: src.as_bytes(),
            src,
            pos: start,
            line: 1,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn advance(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.advance();
        }
    }

    fn skip_comment(&mut self) {
        if self.peek() == Some(b'#') {
            while let Some(b) = self.peek() {
                if b == b'\n' {
                    break;
                }
                self.advance();
            }
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.advance();
            }
            if self.peek() == Some(b'#') {
                self.skip_comment();
            } else {
                break;
            }
        }
    }

    fn expect_line_end(&mut self) -> Result<(), NamingConfigError> {
        self.skip_inline_ws();
        if self.peek() == Some(b'#') {
            self.skip_comment();
        }
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.advance();
                Ok(())
            }
            Some(b'\r') => {
                self.advance();
                if self.peek() == Some(b'\n') {
                    self.advance();
                }
                Ok(())
            }
            Some(other) => Err(NamingConfigError::at(
                self.line,
                format!("unexpected trailing character '{}'", other as char),
            )),
        }
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>, NamingConfigError> {
        let mut path = Vec::new();
        loop {
            self.skip_inline_ws();
            let seg = match self.peek() {
                Some(b'"') => self.parse_basic_string(false)?,
                Some(b'\'') => self.parse_literal_string(false)?,
                Some(_) => self.parse_bare_key()?,
                None => {
                    return Err(NamingConfigError::at(self.line, "unexpected EOF in key"));
                }
            };
            path.push(seg);
            self.skip_inline_ws();
            if self.peek() == Some(b'.') {
                self.advance();
            } else {
                break;
            }
        }
        Ok(path)
    }

    fn parse_bare_key(&mut self) -> Result<String, NamingConfigError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.advance();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(NamingConfigError::at(self.line, "expected valid TOML key"));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_value(&mut self) -> Result<SimpleTomlVal, NamingConfigError> {
        match self.peek() {
            Some(b'"') => {
                let multiline = self.peek_at(1) == Some(b'"') && self.peek_at(2) == Some(b'"');
                Ok(SimpleTomlVal::Str(self.parse_basic_string(multiline)?))
            }
            Some(b'\'') => {
                let multiline = self.peek_at(1) == Some(b'\'') && self.peek_at(2) == Some(b'\'');
                Ok(SimpleTomlVal::Str(self.parse_literal_string(multiline)?))
            }
            Some(b'[') => {
                self.skip_array()?;
                Ok(SimpleTomlVal::Other)
            }
            Some(b'{') => self.parse_inline_table(),
            Some(_) => self.parse_bare_value(),
            None => Err(NamingConfigError::at(self.line, "expected TOML value")),
        }
    }

    fn parse_basic_string(&mut self, multiline: bool) -> Result<String, NamingConfigError> {
        let start_line = self.line;
        if multiline {
            self.advance();
            self.advance();
            self.advance();
            if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
                self.advance();
                self.advance();
            } else if self.peek() == Some(b'\n') {
                self.advance();
            }
        } else {
            self.advance();
        }
        let mut out = String::new();
        while !self.is_eof() {
            if multiline {
                if self.peek() == Some(b'"')
                    && self.peek_at(1) == Some(b'"')
                    && self.peek_at(2) == Some(b'"')
                {
                    self.advance();
                    self.advance();
                    self.advance();
                    return Ok(out);
                }
            } else if self.peek() == Some(b'"') {
                self.advance();
                return Ok(out);
            } else if matches!(self.peek(), Some(b'\n' | b'\r')) {
                return Err(NamingConfigError::at(
                    start_line,
                    "unterminated basic string",
                ));
            }
            if self.peek() == Some(b'\\') {
                self.advance();
                let esc = self.advance().ok_or_else(|| {
                    NamingConfigError::at(self.line, "unterminated escape sequence")
                })?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'u' => out.push(self.parse_unicode_escape(4)?),
                    b'U' => out.push(self.parse_unicode_escape(8)?),
                    b'\n' | b'\r' | b' ' | b'\t' if multiline => {
                        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                            self.advance();
                        }
                    }
                    _ => {
                        return Err(NamingConfigError::at(
                            self.line,
                            format!("invalid escape sequence \\{}", esc as char),
                        ));
                    }
                }
            } else {
                let ch = self.src[self.pos..].chars().next().ok_or_else(|| {
                    NamingConfigError::at(start_line, "unterminated basic string")
                })?;
                self.pos += ch.len_utf8();
                if ch == '\n' {
                    self.line += 1;
                }
                out.push(ch);
            }
        }
        Err(NamingConfigError::at(
            start_line,
            "unterminated basic string",
        ))
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<char, NamingConfigError> {
        let start = self.pos;
        for _ in 0..digits {
            match self.advance() {
                Some(b) if b.is_ascii_hexdigit() => {}
                _ => {
                    return Err(NamingConfigError::at(
                        self.line,
                        "invalid unicode escape sequence",
                    ));
                }
            }
        }
        let code = u32::from_str_radix(&self.src[start..self.pos], 16)
            .map_err(|_| NamingConfigError::at(self.line, "invalid unicode escape value"))?;
        char::from_u32(code)
            .ok_or_else(|| NamingConfigError::at(self.line, "invalid unicode scalar value"))
    }

    fn parse_literal_string(&mut self, multiline: bool) -> Result<String, NamingConfigError> {
        let start_line = self.line;
        if multiline {
            self.advance();
            self.advance();
            self.advance();
            if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
                self.advance();
                self.advance();
            } else if self.peek() == Some(b'\n') {
                self.advance();
            }
        } else {
            self.advance();
        }
        let start = self.pos;
        while !self.is_eof() {
            if multiline {
                if self.peek() == Some(b'\'')
                    && self.peek_at(1) == Some(b'\'')
                    && self.peek_at(2) == Some(b'\'')
                {
                    let s = self.src[start..self.pos].to_string();
                    self.advance();
                    self.advance();
                    self.advance();
                    return Ok(s);
                }
            } else if self.peek() == Some(b'\'') {
                let s = self.src[start..self.pos].to_string();
                self.advance();
                return Ok(s);
            } else if matches!(self.peek(), Some(b'\n' | b'\r')) {
                return Err(NamingConfigError::at(
                    start_line,
                    "unterminated literal string",
                ));
            }
            self.advance();
        }
        Err(NamingConfigError::at(
            start_line,
            "unterminated literal string",
        ))
    }

    fn skip_array(&mut self) -> Result<(), NamingConfigError> {
        let start_line = self.line;
        self.advance(); // '['
        loop {
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b']') => {
                    self.advance();
                    return Ok(());
                }
                None => return Err(NamingConfigError::at(start_line, "unterminated array")),
                _ => {
                    let _ = self.parse_value()?;
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b',') {
                        self.advance();
                    } else if self.peek() != Some(b']') {
                        return Err(NamingConfigError::at(
                            self.line,
                            "expected ',' or ']' in array",
                        ));
                    }
                }
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<SimpleTomlVal, NamingConfigError> {
        let start_line = self.line;
        self.advance(); // '{'
        let mut entries = Vec::new();
        loop {
            self.skip_inline_ws();
            match self.peek() {
                Some(b'}') => {
                    self.advance();
                    return Ok(SimpleTomlVal::InlineTable(entries));
                }
                None | Some(b'\n' | b'\r') => {
                    return Err(NamingConfigError::at(
                        start_line,
                        "unterminated inline table",
                    ));
                }
                _ => {
                    let key_path = self.parse_key_path()?;
                    self.skip_inline_ws();
                    if self.peek() != Some(b'=') {
                        return Err(NamingConfigError::at(
                            self.line,
                            "expected '=' in inline table",
                        ));
                    }
                    self.advance();
                    self.skip_inline_ws();
                    let val = self.parse_value()?;
                    entries.push((key_path, val));
                    self.skip_inline_ws();
                    if self.peek() == Some(b',') {
                        self.advance();
                    } else if self.peek() != Some(b'}') {
                        return Err(NamingConfigError::at(
                            self.line,
                            "expected ',' or '}' in inline table",
                        ));
                    }
                }
            }
        }
    }

    fn parse_bare_value(&mut self) -> Result<SimpleTomlVal, NamingConfigError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'#' | b',' | b']' | b'}') {
                break;
            }
            self.advance();
        }
        let token = &self.src[start..self.pos];
        if token.is_empty() {
            return Err(NamingConfigError::at(self.line, "expected TOML value"));
        }
        match token {
            "true" => Ok(SimpleTomlVal::Bool(true)),
            "false" => Ok(SimpleTomlVal::Bool(false)),
            _ => {
                // Accept numeric / datetime literals cleanly in unrelated sections (and reject as
                // wrong type if assigned to [naming]/[card] keys).
                let looks_scalar = token.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'+' | b'-' | b'_' | b'.' | b':' | b'T' | b'Z')
                });
                if !looks_scalar {
                    return Err(NamingConfigError::at(
                        self.line,
                        format!("invalid TOML literal '{token}'"),
                    ));
                }
                Ok(SimpleTomlVal::Other)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_unrelated_sections_use_phase1_defaults() {
        let cfg = parse_naming_card_config("").unwrap();
        assert_eq!(cfg.default_full_name, DefaultFullNameRule::Project);
        assert_eq!(cfg.missing_card_policy, MissingCardPolicy::Hint);

        let with_other = r#"
# Phase 2 sections from #23 / #31 / #33
[presets.review]
kind = "codex"
args = [
  "--model",
  "o3",
]
instructions = """
multiline instructions with [naming]
default_full_name = "project-cli" inside string
"""

[[hooks]]
name = "noop"

[concurrency]
per_parent = 4
global = 10
"#;
        let cfg = parse_naming_card_config(with_other).unwrap();
        assert_eq!(cfg.default_full_name, DefaultFullNameRule::Project);
        assert_eq!(cfg.missing_card_policy, MissingCardPolicy::Hint);
    }

    #[test]
    fn parses_table_dotted_and_inline_naming_and_card_settings() {
        let table = r#"
[naming]
default_full_name = "project-cli"

[card]
strict = true
"#;
        let cfg = parse_naming_card_config(table).unwrap();
        assert_eq!(cfg.default_full_name, DefaultFullNameRule::ProjectCli);
        assert_eq!(cfg.missing_card_policy, MissingCardPolicy::Strict);

        let dotted = r#"
naming.default_full_name = 'project-cli'
card.mode = "strict"
"#;
        let cfg = parse_naming_card_config(dotted).unwrap();
        assert_eq!(cfg.default_full_name, DefaultFullNameRule::ProjectCli);
        assert_eq!(cfg.missing_card_policy, MissingCardPolicy::Strict);

        let inline = r#"
naming = { default_full_name = "project" }
card = { mode = "off" }
"#;
        let cfg = parse_naming_card_config(inline).unwrap();
        assert_eq!(cfg.default_full_name, DefaultFullNameRule::Project);
        assert_eq!(cfg.missing_card_policy, MissingCardPolicy::Off);
    }

    #[test]
    fn rejects_invalid_values_wrong_types_and_conflicts() {
        assert!(
            parse_naming_card_config("[naming]\ndefault_full_name = \"unknown\"\n")
                .unwrap_err()
                .message
                .contains("invalid naming.default_full_name")
        );
        assert!(
            parse_naming_card_config("[naming]\ndefault_full_name = true\n")
                .unwrap_err()
                .message
                .contains("must be a string")
        );
        assert!(
            parse_naming_card_config("[card]\nstrict = \"yes\"\n")
                .unwrap_err()
                .message
                .contains("must be a boolean")
        );
        assert!(
            parse_naming_card_config("[card]\nstrict = true\nmode = \"hint\"\n")
                .unwrap_err()
                .message
                .contains("conflicting [card] settings")
        );
        assert!(parse_naming_card_config("[naming\ndefault_full_name = \"project\"\n").is_err());
    }
}
