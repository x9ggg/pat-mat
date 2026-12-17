//! Strict configuration parsers, validators, and surgical patchers for `patmat install`,
//! `patmat uninstall`, and `patmat doctor` (Issue #32).
//!
//! Pure deterministic logic: zero filesystem or environment I/O. Every edit re-parses its own
//! output before returning so malformed TOML or JSON can never be written to disk.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Canonical card pointer section written into each CLI's global instruction file.
/// Must match `scripts/patmat:pointer_text` and contain literal `patmat card`.
pub const POINTER_TEXT: &str = "## pat&mat\n\nInside herdr or the Herdr app (`HERDR_ENV=1` or `HC_TERMINAL_ID` set), post your card on receiving a task: `patmat card --name \"<topic, <=12 cols>\" --role \"<what you own>\" --doing \"<current task>\"` (update `--doing` on task switch; use the user's language, key point in first ~20 cols). For multi-agent work, `patmat`/`pat&mat` requests, or `[pat&mat` messages, use the `pat-mat` skill (or `patmat help`).";

/// Legacy Phase 1 (`v0.1.0` / `e26067a` / `0060b45`) canonical card pointer section.
pub const LEGACY_V010_POINTER_TEXT: &str = "## pat&mat\n\nWhen working inside herdr or the Herdr app (environment variable HERDR_ENV=1, or HC_TERMINAL_ID set), on receiving a task first run `patmat card --name \"<a name that lets the user recognize this session at a glance, at most 12 columns wide: about 6 CJK characters or 12 Latin letters>\" --role \"<what you own>\" --doing \"<what you are doing>\"` to post your card, and update --doing when you switch tasks. Write the name, role, and doing in the user's language, putting the key point first: the sidebar shows only the first ~20 columns of role and doing. To collaborate with other agents, or when you receive a message starting with [pat&mat (the Herdr app wraps it in an <hc> tag), use the pat-mat skill; if that skill is not available, run `patmat help`.";

/// Known SHA-256 digests of released Phase 1 (`938b06b`, `v0.1.0`, `0060b45`) Herdr app cards
/// mod files used strictly for `LegacyWithoutManifest` compatibility (SPEC-W1).
pub const PHASE1_MOD_MAIN_JS_SHA256S: &[&str] = &[
    "903b48017180dec357158d379d2805c5f3d863a8de19304584d34f8281db86df", // 938b06b / b47756b
    "f9e51223ccc73f4cb00f421a3996d3449dc50fe5947fb6323d9514c131852942", // v0.1.0 / e26067a
    "54e76b4e72ac11d460f1aa2542b98fdf2bb57fbe7580fb17abf06b33c92a2754", // 0060b45
];
pub const PHASE1_MOD_JSON_SHA256S: &[&str] = &[
    "9230c13c36a3a67f1ba358f2a86c8320d37853155d1f4d013fb607856b82d6b2", // 938b06b / v0.1.0 / 0060b45
];

/// Return true when `(filename, sha256)` matches a known released Phase 1 Herdr app cards mod file.
pub fn is_known_phase1_mod_file(filename: &str, sha256: Option<&str>) -> bool {
    let Some(sha) = sha256 else {
        return false;
    };
    match filename {
        "main.js" => PHASE1_MOD_MAIN_JS_SHA256S.contains(&sha),
        "mod.json" => PHASE1_MOD_JSON_SHA256S.contains(&sha),
        _ => false,
    }
}

/// Pure ownership classification passed from manifest evidence to uninstall config patchers
/// (SPEC-W1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UninstallOwnership<'a> {
    /// No `install-manifest.json` exists (`Ok(None)`): remove only if the existing section matches
    /// a known Phase 1 (`938b06b` / `v0.1.0`) standard shape.
    LegacyWithoutManifest,
    /// Manifest exists (or is corrupt) and lacks a matching installer-owned entry: ALWAYS preserve.
    Untracked,
    /// Manifest recorded this artifact as pre-existing before install: ALWAYS preserve.
    Preexisting,
    /// Manifest tracks this artifact as `Created`/`Modified`; `expected_sha` MUST be `Some(...)`
    /// and match the current section/rule digest (missing digest preserves conservatively).
    Managed { expected_sha: Option<&'a str> },
}

/// Pure ownership classification passed from manifest evidence to install pointer patchers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallOwnership<'a> {
    LegacyWithoutManifest,
    Untracked,
    Preexisting,
    Managed { expected_sha: Option<&'a str> },
}

/// Required environment variables passed through Codex's `[mcp_servers.patmat]` sandbox config.
pub const CODEX_MCP_ENV_VARS: &[&str] = &[
    "HERDR_ENV",
    "HERDR_PANE_ID",
    "HERDR_SOCKET_PATH",
    "HC_TERMINAL_ID",
    "HC_TERMINAL_SOCKET",
    "HC_SCOPE",
];

/// Legacy Phase 1 `[ui.sidebar.agents]` block (before `$progress` token was added in #28).
pub const LEGACY_SIDEBAR_CONFIG_TEXT: &str = "\
[ui.sidebar.agents]
rows = [
  [\"state_icon\", { token = \"$short\", bold = true }, { token = \"workspace\", bold = false }, \"machine\"],
  [\"agent\", \"$role\"],
  [\"$doing\"],
]";

/// Canonical `[ui.sidebar.agents]` block appended to `~/.config/herdr/config.toml`.
pub const SIDEBAR_CONFIG_TEXT: &str = "\
[ui.sidebar.agents]
rows = [
  [\"state_icon\", { token = \"$short\", bold = true }, { token = \"workspace\", bold = false }, \"machine\"],
  [\"agent\", \"$role\"],
  [\"$progress\", \"$doing\"],
]";

/// Supported CLI metadata shared by `install`, `uninstall`, and `doctor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownCli {
    pub bin: &'static str,
    pub herdr_id: &'static str,
    pub skills_rel: &'static str,
    pub instructions_rel: &'static str,
}

pub const KNOWN_CLIS: &[KnownCli] = &[
    KnownCli {
        bin: "claude",
        herdr_id: "claude",
        skills_rel: ".claude/skills",
        instructions_rel: ".claude/CLAUDE.md",
    },
    KnownCli {
        bin: "codex",
        herdr_id: "codex",
        skills_rel: ".agents/skills",
        instructions_rel: ".codex/AGENTS.md",
    },
    KnownCli {
        bin: "grok",
        herdr_id: "grok",
        skills_rel: ".grok/skills",
        instructions_rel: ".grok/AGENTS.md",
    },
    KnownCli {
        bin: "agy",
        herdr_id: "antigravity-cli",
        skills_rel: ".agents/skills",
        instructions_rel: ".gemini/config/AGENTS.md",
    },
];

/// Structured parse/validation error with optional 1-based line and column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigParseError {
    pub format: &'static str,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub message: String,
}

impl ConfigParseError {
    pub fn new(format: &'static str, message: impl Into<String>) -> Self {
        Self {
            format,
            line: None,
            column: None,
            message: message.into(),
        }
    }

    pub fn at(
        format: &'static str,
        line: usize,
        column: usize,
        message: impl Into<String>,
    ) -> Self {
        Self {
            format,
            line: Some(line),
            column: Some(column),
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.column) {
            (Some(l), Some(c)) => write!(
                f,
                "{} parse error at line {}, col {}: {}",
                self.format, l, c, self.message
            ),
            (Some(l), None) => write!(
                f,
                "{} parse error at line {}: {}",
                self.format, l, self.message
            ),
            _ => write!(f, "{} parse error: {}", self.format, self.message),
        }
    }
}

/// Compute lowercase hex SHA-256 of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Compute a whitespace-normalized section digest (ignoring blank lines and `\r\n` vs `\n`)
/// so insignificant trailing blank lines never cause false user-edit positives.
pub fn normalized_section_sha256(section: &str) -> String {
    let normalized = section
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    sha256_hex(normalized.as_bytes())
}

// =============================================================================
// Strict TOML 1.0 Parser & AST with Byte Spans
// =============================================================================

#[derive(Clone, Debug, PartialEq)]
pub enum TomlValue {
    String(String),
    Integer(i64),
    Float(f64),
    Bool(bool),
    Datetime(String),
    Array(Vec<TomlValue>),
    InlineTable(Vec<(String, TomlValue)>),
}

impl TomlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            TomlValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_string_array(&self) -> Option<Vec<String>> {
        match self {
            TomlValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.as_str()?.to_string());
                }
                Some(out)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TomlEntry {
    pub key_path: Vec<String>,
    pub line_start: usize,
    pub span_end: usize,
    pub value: TomlValue,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TomlSection {
    pub path: Vec<String>,
    pub is_array_table: bool,
    pub header_start: usize,
    pub header_end: usize,
    pub section_end: usize,
    pub entries: Vec<TomlEntry>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TomlDocument {
    pub root_entries: Vec<TomlEntry>,
    pub sections: Vec<TomlSection>,
}

impl TomlDocument {
    /// Find an explicit standard `[a.b]` table section matching `path`.
    pub fn find_table(&self, path: &[&str]) -> Option<&TomlSection> {
        self.sections.iter().find(|s| {
            !s.is_array_table
                && s.path.len() == path.len()
                && s.path.iter().zip(path.iter()).all(|(a, b)| a == b)
        })
    }

    /// Look up a key inside `table_path`, checking both the explicit `[table]` section and
    /// dotted keys defined in parent tables or at the document root.
    pub fn get_in_table(&self, table_path: &[&str], key: &str) -> Option<&TomlValue> {
        if let Some(sec) = self.find_table(table_path) {
            if let Some(entry) = sec
                .entries
                .iter()
                .find(|e| e.key_path.len() == 1 && e.key_path[0] == key)
            {
                return Some(&entry.value);
            }
        }
        let mut full: Vec<&str> = table_path.to_vec();
        full.push(key);
        // Check root dotted keys
        for e in &self.root_entries {
            if e.key_path.len() == full.len()
                && e.key_path.iter().zip(full.iter()).all(|(a, b)| a == b)
            {
                return Some(&e.value);
            }
        }
        // Check ancestor tables with dotted keys
        for sec in &self.sections {
            if sec.is_array_table || sec.path.len() >= full.len() {
                continue;
            }
            if sec
                .path
                .iter()
                .zip(full.iter())
                .all(|(a, b)| a.as_str() == *b)
            {
                let rem = &full[sec.path.len()..];
                for e in &sec.entries {
                    if e.key_path.len() == rem.len()
                        && e.key_path.iter().zip(rem.iter()).all(|(a, b)| a == b)
                    {
                        return Some(&e.value);
                    }
                }
            }
        }
        None
    }

    /// True if any explicit section OR dotted key defines anything under `table_path`.
    pub fn has_table_or_dotted(&self, table_path: &[&str]) -> bool {
        if self.find_table(table_path).is_some() {
            return true;
        }
        for e in &self.root_entries {
            if e.key_path.len() > table_path.len()
                && e.key_path
                    .iter()
                    .zip(table_path.iter())
                    .all(|(a, b)| a == b)
            {
                return true;
            }
        }
        for sec in &self.sections {
            if !sec.is_array_table
                && sec.path.len() < table_path.len()
                && sec.path.iter().zip(table_path.iter()).all(|(a, b)| a == b)
            {
                let rem = &table_path[sec.path.len()..];
                for e in &sec.entries {
                    if e.key_path.len() > rem.len()
                        && e.key_path.iter().zip(rem.iter()).all(|(a, b)| a == b)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Raw text slice of an explicit `[table]` section from its header line to the next header/EOF.
    pub fn section_raw_text<'a>(&self, src: &'a str, path: &[&str]) -> Option<&'a str> {
        let sec = self.find_table(path)?;
        Some(&src[sec.header_start..sec.section_end])
    }
}

/// Strictly parse and validate a TOML 1.0 document, returning syntax/structure errors with
/// exact 1-based line & column numbers.
pub fn parse_toml(src: &str) -> Result<TomlDocument, ConfigParseError> {
    let mut parser = TomlParser::new(src);
    parser.parse_document()
}

struct TomlParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> TomlParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn err(&self, msg: impl Into<String>) -> ConfigParseError {
        ConfigParseError::at("toml", self.line, self.col, msg)
    }

    fn eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn starts_with(&self, s: &str) -> bool {
        self.src[self.pos..].starts_with(s)
    }

    fn bump_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.src[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' {
                self.bump_byte();
            } else {
                break;
            }
        }
    }

    fn skip_comment_to_eol(&mut self) -> Result<(), ConfigParseError> {
        if self.peek() == Some(b'#') {
            self.bump_byte();
            while let Some(ch) = self.src[self.pos..].chars().next() {
                if ch == '\n' {
                    break;
                }
                if ch == '\r' && self.peek_at(1) == Some(b'\n') {
                    break;
                }
                if (ch as u32) <= 0x08
                    || ((ch as u32) >= 0x0A && (ch as u32) <= 0x1F)
                    || ch as u32 == 0x7F
                {
                    return Err(self.err("control character not allowed in comment"));
                }
                self.bump_char();
            }
        }
        Ok(())
    }

    fn skip_ws_and_newlines_and_comments(&mut self) -> Result<(), ConfigParseError> {
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'#') => {
                    self.skip_comment_to_eol()?;
                }
                Some(b'\n') => {
                    self.bump_byte();
                }
                Some(b'\r') if self.peek_at(1) == Some(b'\n') => {
                    self.bump_byte();
                    self.bump_byte();
                }
                Some(b'\r') => {
                    return Err(self.err("bare CR without LF is invalid in TOML"));
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn expect_line_end(&mut self) -> Result<(), ConfigParseError> {
        self.skip_ws();
        self.skip_comment_to_eol()?;
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.bump_byte();
                Ok(())
            }
            Some(b'\r') if self.peek_at(1) == Some(b'\n') => {
                self.bump_byte();
                self.bump_byte();
                Ok(())
            }
            Some(other) => Err(self.err(format!(
                "unexpected character '{}' after expression",
                other as char
            ))),
        }
    }

    fn parse_document(&mut self) -> Result<TomlDocument, ConfigParseError> {
        type ScopedPath = Vec<(String, usize)>;

        fn qualify_parent_prefix(
            path: &[String],
            counts: &HashMap<ScopedPath, usize>,
        ) -> ScopedPath {
            let mut scoped = Vec::with_capacity(path.len());
            for seg in path {
                let mut probe = scoped.clone();
                probe.push((seg.clone(), 0));
                if let Some(&idx) = counts.get(&probe) {
                    scoped.push((seg.clone(), idx));
                } else {
                    scoped.push((seg.clone(), 0));
                }
            }
            scoped
        }

        let mut root_entries = Vec::new();
        let mut sections: Vec<TomlSection> = Vec::new();

        // TOML 1.0 instance-scoped semantic uniqueness tracking:
        // - explicit_tables: scoped standard [a.b] headers already defined
        // - array_table_counts: scoped [[a.b]] paths -> current active instance index (1-based)
        // - defined_leaves: scoped leaf key paths already assigned values
        let mut explicit_tables: HashSet<ScopedPath> = HashSet::new();
        let mut array_table_counts: HashMap<ScopedPath, usize> = HashMap::new();
        let mut defined_leaves: HashSet<ScopedPath> = HashSet::new();
        let mut current_table_keys: HashSet<Vec<String>> = HashSet::new();
        let mut current_scoped_prefix: ScopedPath = Vec::new();

        // Strip optional UTF-8 BOM
        if self.starts_with("\u{feff}") {
            self.bump_char();
        }

        loop {
            self.skip_ws_and_newlines_and_comments()?;
            if self.eof() {
                break;
            }
            let stmt_line_start = self.line_start_offset();

            if self.peek() == Some(b'[') {
                let is_array = self.peek_at(1) == Some(b'[');
                self.bump_byte();
                if is_array {
                    self.bump_byte();
                }
                self.skip_ws();
                let path = self.parse_key_path()?;
                self.skip_ws();
                if is_array {
                    if !self.starts_with("]]") {
                        return Err(self.err("expected ']]' to close array table header"));
                    }
                    self.bump_byte();
                    self.bump_byte();
                } else {
                    if self.peek() != Some(b']') {
                        return Err(self.err("expected ']' to close table header"));
                    }
                    self.bump_byte();
                }
                self.expect_line_end()?;
                let header_end = self.pos;

                if is_array {
                    let parent_scoped =
                        qualify_parent_prefix(&path[..path.len() - 1], &array_table_counts);
                    let mut array_key = parent_scoped.clone();
                    array_key.push((path[path.len() - 1].clone(), 0));
                    for prefix_len in 1..array_key.len() {
                        if defined_leaves.contains(&array_key[..prefix_len]) {
                            return Err(self.err(format!(
                                "array table [[{}]] conflicts with existing key",
                                path.join(".")
                            )));
                        }
                    }
                    if explicit_tables.contains(&array_key) || defined_leaves.contains(&array_key) {
                        return Err(self.err(format!(
                            "array table [[{}]] conflicts with existing table or key",
                            path.join(".")
                        )));
                    }
                    let next_idx = array_table_counts
                        .entry(array_key)
                        .and_modify(|c| *c += 1)
                        .or_insert(1);
                    let mut active_scoped = parent_scoped;
                    active_scoped.push((path[path.len() - 1].clone(), *next_idx));
                    current_scoped_prefix = active_scoped;
                } else {
                    let parent_scoped =
                        qualify_parent_prefix(&path[..path.len() - 1], &array_table_counts);
                    let mut table_scoped = parent_scoped;
                    table_scoped.push((path[path.len() - 1].clone(), 0));
                    for prefix_len in 1..table_scoped.len() {
                        if defined_leaves.contains(&table_scoped[..prefix_len]) {
                            return Err(self.err(format!(
                                "table [{}] conflicts with existing key",
                                path.join(".")
                            )));
                        }
                    }
                    if array_table_counts.contains_key(&table_scoped)
                        || defined_leaves.contains(&table_scoped)
                    {
                        return Err(self.err(format!(
                            "table [{}] conflicts with existing array table or key",
                            path.join(".")
                        )));
                    }
                    if !explicit_tables.insert(table_scoped.clone()) {
                        return Err(
                            self.err(format!("duplicate table header [{}]", path.join(".")))
                        );
                    }
                    current_scoped_prefix = table_scoped;
                }

                current_table_keys.clear();
                sections.push(TomlSection {
                    path,
                    is_array_table: is_array,
                    header_start: stmt_line_start,
                    header_end,
                    // Bounded strictly to the header/last assignment of this section so trailing
                    // blank lines and comments belonging to the next section are never absorbed.
                    section_end: header_end,
                    entries: Vec::new(),
                });
            } else {
                let key_path = self.parse_key_path()?;
                self.skip_ws();
                if self.peek() != Some(b'=') {
                    return Err(self.err("expected '=' after key"));
                }
                self.bump_byte();
                self.skip_ws();
                let value = self.parse_value()?;
                self.expect_line_end()?;
                let span_end = self.pos;

                // Validate duplicate keys in current table and conflicts with existing leaves/tables.
                if !current_table_keys.insert(key_path.clone()) {
                    return Err(self.err(format!("duplicate key '{}'", key_path.join("."))));
                }
                // Check prefix conflicts within current table (e.g., `a = 1` then `a.b = 2`).
                for existing in &current_table_keys {
                    if existing == &key_path {
                        continue;
                    }
                    if (existing.len() < key_path.len() && key_path.starts_with(existing))
                        || (key_path.len() < existing.len() && existing.starts_with(&key_path))
                    {
                        return Err(self.err(format!(
                            "key '{}' conflicts with '{}'",
                            key_path.join("."),
                            existing.join(".")
                        )));
                    }
                }
                let mut full_scoped = current_scoped_prefix.clone();
                for seg in &key_path {
                    full_scoped.push((seg.clone(), 0));
                }
                if explicit_tables.contains(&full_scoped)
                    || array_table_counts.contains_key(&full_scoped)
                {
                    return Err(self.err(format!(
                        "key '{}' conflicts with existing table",
                        key_path.join(".")
                    )));
                }
                if !defined_leaves.insert(full_scoped) {
                    return Err(self.err(format!("duplicate key '{}'", key_path.join("."))));
                }

                let entry = TomlEntry {
                    key_path,
                    line_start: stmt_line_start,
                    span_end,
                    value,
                };
                if let Some(sec) = sections.last_mut() {
                    sec.section_end = span_end;
                    sec.entries.push(entry);
                } else {
                    root_entries.push(entry);
                }
            }
        }

        Ok(TomlDocument {
            root_entries,
            sections,
        })
    }

    fn line_start_offset(&self) -> usize {
        let mut i = self.pos;
        while i > 0 && self.bytes[i - 1] != b'\n' {
            i -= 1;
        }
        i
    }

    fn parse_key_path(&mut self) -> Result<Vec<String>, ConfigParseError> {
        let mut parts = Vec::new();
        parts.push(self.parse_simple_key()?);
        loop {
            self.skip_ws();
            if self.peek() == Some(b'.') {
                self.bump_byte();
                self.skip_ws();
                parts.push(self.parse_simple_key()?);
            } else {
                break;
            }
        }
        Ok(parts)
    }

    fn parse_simple_key(&mut self) -> Result<String, ConfigParseError> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            Some(b) if is_bare_key_byte(b) => {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if is_bare_key_byte(c) {
                        self.bump_byte();
                    } else {
                        break;
                    }
                }
                Ok(self.src[start..self.pos].to_string())
            }
            Some(other) => Err(self.err(format!("invalid key character '{}'", other as char))),
            None => Err(self.err("unexpected end of input while parsing key")),
        }
    }

    fn parse_value(&mut self) -> Result<TomlValue, ConfigParseError> {
        match self.peek() {
            Some(b'"') => {
                if self.starts_with("\"\"\"") {
                    self.parse_multiline_basic_string().map(TomlValue::String)
                } else {
                    self.parse_basic_string().map(TomlValue::String)
                }
            }
            Some(b'\'') => {
                if self.starts_with("'''") {
                    self.parse_multiline_literal_string().map(TomlValue::String)
                } else {
                    self.parse_literal_string().map(TomlValue::String)
                }
            }
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_inline_table(),
            Some(_) => self.parse_scalar(),
            None => Err(self.err("expected value before end of input")),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, ConfigParseError> {
        self.bump_byte(); // opening '"'
        let mut out = String::new();
        while let Some(ch) = self.src[self.pos..].chars().next() {
            match ch {
                '"' => {
                    self.bump_char();
                    return Ok(out);
                }
                '\\' => {
                    self.bump_char();
                    self.parse_escape(&mut out)?;
                }
                '\n' | '\r' => {
                    return Err(self.err("unclosed basic string before end of line"));
                }
                c if (c as u32) <= 0x08
                    || ((c as u32) >= 0x0A && (c as u32) <= 0x1F)
                    || c as u32 == 0x7F =>
                {
                    return Err(self.err("unescaped control character in basic string"));
                }
                c => {
                    self.bump_char();
                    out.push(c);
                }
            }
        }
        Err(self.err("unclosed basic string"))
    }

    fn parse_multiline_basic_string(&mut self) -> Result<String, ConfigParseError> {
        for _ in 0..3 {
            self.bump_byte();
        }
        // Trim immediate newline after opening delimiter.
        if self.peek() == Some(b'\n') {
            self.bump_byte();
        } else if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
            self.bump_byte();
            self.bump_byte();
        }
        let mut out = String::new();
        while !self.eof() {
            if self.starts_with("\"\"\"") {
                let mut quote_count = 0;
                while self.peek() == Some(b'"') {
                    self.bump_byte();
                    quote_count += 1;
                }
                if quote_count > 5 {
                    return Err(self.err("too many consecutive quotes in multiline basic string"));
                }
                for _ in 0..(quote_count - 3) {
                    out.push('"');
                }
                return Ok(out);
            }
            let ch = self.src[self.pos..].chars().next().unwrap();
            if ch == '\\' {
                self.bump_char();
                // Line-ending backslash trims whitespace and newlines.
                let save_pos = self.pos;
                let save_line = self.line;
                let save_col = self.col;
                self.skip_ws();
                if self.peek() == Some(b'\n')
                    || (self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n'))
                {
                    while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                        if self.peek() == Some(b'\r') && self.peek_at(1) != Some(b'\n') {
                            return Err(self.err("bare CR in multiline basic string"));
                        }
                        self.bump_byte();
                    }
                } else {
                    self.pos = save_pos;
                    self.line = save_line;
                    self.col = save_col;
                    self.parse_escape(&mut out)?;
                }
            } else if ch == '\r' {
                if self.peek_at(1) == Some(b'\n') {
                    self.bump_byte();
                    self.bump_byte();
                    out.push('\n');
                } else {
                    return Err(self.err("bare CR in multiline basic string"));
                }
            } else if (ch as u32) <= 0x08
                || ((ch as u32) >= 0x0B && (ch as u32) <= 0x1F)
                || ch as u32 == 0x7F
            {
                return Err(self.err("unescaped control character in multiline basic string"));
            } else {
                self.bump_char();
                out.push(ch);
            }
        }
        Err(self.err("unclosed multiline basic string"))
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), ConfigParseError> {
        let Some(ch) = self.bump_char() else {
            return Err(self.err("unexpected end of input in escape sequence"));
        };
        match ch {
            'b' => out.push('\u{0008}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{000C}'),
            'r' => out.push('\r'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'u' => {
                let code = self.parse_hex_digits(4)?;
                let c = char::from_u32(code)
                    .ok_or_else(|| self.err("invalid Unicode scalar in \\u escape"))?;
                out.push(c);
            }
            'U' => {
                let code = self.parse_hex_digits(8)?;
                let c = char::from_u32(code)
                    .ok_or_else(|| self.err("invalid Unicode scalar in \\U escape"))?;
                out.push(c);
            }
            other => return Err(self.err(format!("invalid escape sequence '\\{other}'"))),
        }
        Ok(())
    }

    fn parse_hex_digits(&mut self, count: usize) -> Result<u32, ConfigParseError> {
        let mut val = 0u32;
        for _ in 0..count {
            let Some(b) = self.bump_byte() else {
                return Err(self.err("truncated unicode escape sequence"));
            };
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => return Err(self.err("invalid hex digit in unicode escape")),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn parse_literal_string(&mut self) -> Result<String, ConfigParseError> {
        self.bump_byte(); // opening '\''
        let mut out = String::new();
        while let Some(ch) = self.src[self.pos..].chars().next() {
            match ch {
                '\'' => {
                    self.bump_char();
                    return Ok(out);
                }
                '\n' | '\r' => {
                    return Err(self.err("unclosed literal string before end of line"));
                }
                c if (c as u32) <= 0x08
                    || ((c as u32) >= 0x0A && (c as u32) <= 0x1F)
                    || c as u32 == 0x7F =>
                {
                    return Err(self.err("control character in literal string"));
                }
                c => {
                    self.bump_char();
                    out.push(c);
                }
            }
        }
        Err(self.err("unclosed literal string"))
    }

    fn parse_multiline_literal_string(&mut self) -> Result<String, ConfigParseError> {
        for _ in 0..3 {
            self.bump_byte();
        }
        if self.peek() == Some(b'\n') {
            self.bump_byte();
        } else if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
            self.bump_byte();
            self.bump_byte();
        }
        let mut out = String::new();
        while !self.eof() {
            if self.starts_with("'''") {
                let mut count = 0;
                while self.peek() == Some(b'\'') {
                    self.bump_byte();
                    count += 1;
                }
                if count > 5 {
                    return Err(self.err("too many consecutive quotes in multiline literal string"));
                }
                for _ in 0..(count - 3) {
                    out.push('\'');
                }
                return Ok(out);
            }
            let ch = self.src[self.pos..].chars().next().unwrap();
            if ch == '\r' {
                if self.peek_at(1) == Some(b'\n') {
                    self.bump_byte();
                    self.bump_byte();
                    out.push('\n');
                } else {
                    return Err(self.err("bare CR in multiline literal string"));
                }
            } else if (ch as u32) <= 0x08
                || ((ch as u32) >= 0x0B && (ch as u32) <= 0x1F)
                || ch as u32 == 0x7F
            {
                return Err(self.err("control character in multiline literal string"));
            } else {
                self.bump_char();
                out.push(ch);
            }
        }
        Err(self.err("unclosed multiline literal string"))
    }

    fn parse_array(&mut self) -> Result<TomlValue, ConfigParseError> {
        self.bump_byte(); // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_newlines_and_comments()?;
            if self.peek() == Some(b']') {
                self.bump_byte();
                return Ok(TomlValue::Array(items));
            }
            if self.eof() {
                return Err(self.err("unclosed array '['"));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_newlines_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.bump_byte();
                }
                Some(b']') => {
                    self.bump_byte();
                    return Ok(TomlValue::Array(items));
                }
                Some(other) => {
                    return Err(self.err(format!(
                        "expected ',' or ']' in array, found '{}'",
                        other as char
                    )));
                }
                None => return Err(self.err("unclosed array '['")),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<TomlValue, ConfigParseError> {
        self.bump_byte(); // '{'
        let mut pairs = Vec::new();
        let mut seen = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump_byte();
            return Ok(TomlValue::InlineTable(pairs));
        }
        loop {
            self.skip_ws();
            if matches!(self.peek(), Some(b'\n' | b'\r') | None) {
                return Err(self
                    .err("unclosed inline table '{' (newlines are not allowed in inline tables)"));
            }
            let key_parts = self.parse_key_path()?;
            let joined = key_parts.join(".");
            if !seen.insert(joined.clone()) {
                return Err(self.err(format!("duplicate key '{joined}' in inline table")));
            }
            self.skip_ws();
            if self.peek() != Some(b'=') {
                return Err(self.err("expected '=' inside inline table"));
            }
            self.bump_byte();
            self.skip_ws();
            let val = self.parse_value()?;
            pairs.push((joined, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.bump_byte();
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return Err(
                            self.err("trailing comma is not allowed in TOML 1.0 inline table")
                        );
                    }
                }
                Some(b'}') => {
                    self.bump_byte();
                    return Ok(TomlValue::InlineTable(pairs));
                }
                Some(other) => {
                    return Err(self.err(format!(
                        "expected ',' or '}}' in inline table, found '{}'",
                        other as char
                    )));
                }
                None => return Err(self.err("unclosed inline table '{'")),
            }
        }
    }

    fn parse_scalar(&mut self) -> Result<TomlValue, ConfigParseError> {
        let start = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'#' | b',' | b']' | b'}') {
                break;
            }
            self.bump_byte();
        }
        // Handle space-separated TOML datetime (e.g. `2026-01-02 12:34:56Z`)
        let raw_first = &self.src[start..self.pos];
        if looks_like_iso_date(raw_first) && self.peek() == Some(b' ') {
            if let Some(next_b) = self.peek_at(1) {
                if next_b.is_ascii_digit() {
                    self.bump_byte(); // space
                    while let Some(b) = self.peek() {
                        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'#' | b',' | b']' | b'}') {
                            break;
                        }
                        self.bump_byte();
                    }
                }
            }
        }
        let token = &self.src[start..self.pos];
        if token.is_empty() {
            return Err(ConfigParseError::at(
                "toml",
                start_line,
                start_col,
                "expected value",
            ));
        }
        match token {
            "true" => return Ok(TomlValue::Bool(true)),
            "false" => return Ok(TomlValue::Bool(false)),
            "inf" | "+inf" => return Ok(TomlValue::Float(f64::INFINITY)),
            "-inf" => return Ok(TomlValue::Float(f64::NEG_INFINITY)),
            "nan" | "+nan" | "-nan" => return Ok(TomlValue::Float(f64::NAN)),
            _ => {}
        }
        if is_valid_toml_datetime(token) {
            return Ok(TomlValue::Datetime(token.to_string()));
        }
        if let Some(i) = parse_toml_integer(token) {
            return Ok(TomlValue::Integer(i));
        }
        if let Some(f) = parse_toml_float(token) {
            return Ok(TomlValue::Float(f));
        }
        Err(ConfigParseError::at(
            "toml",
            start_line,
            start_col,
            format!("invalid TOML value '{token}'"),
        ))
    }
}

fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn strip_underscores_strict(s: &str, radix_check: impl Fn(u8) -> bool) -> Option<String> {
    if s.is_empty() || s.starts_with('_') || s.ends_with('_') {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    let mut prev_underscore = false;
    for b in s.bytes() {
        if b == b'_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
        } else if radix_check(b) {
            prev_underscore = false;
            out.push(b as char);
        } else {
            return None;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn parse_toml_integer(token: &str) -> Option<i64> {
    if let Some(rest) = token.strip_prefix("0x") {
        let clean = strip_underscores_strict(rest, |b| b.is_ascii_hexdigit())?;
        return i64::from_str_radix(&clean, 16).ok();
    }
    if let Some(rest) = token.strip_prefix("0o") {
        let clean = strip_underscores_strict(rest, |b| matches!(b, b'0'..=b'7'))?;
        return i64::from_str_radix(&clean, 8).ok();
    }
    if let Some(rest) = token.strip_prefix("0b") {
        let clean = strip_underscores_strict(rest, |b| b == b'0' || b == b'1')?;
        return i64::from_str_radix(&clean, 2).ok();
    }
    let (neg, digits) = if let Some(r) = token.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = token.strip_prefix('+') {
        (false, r)
    } else {
        (false, token)
    };
    let clean = strip_underscores_strict(digits, |b| b.is_ascii_digit())?;
    if clean.len() > 1 && clean.starts_with('0') {
        return None;
    }
    let signed = if neg { format!("-{clean}") } else { clean };
    signed.parse::<i64>().ok()
}

fn parse_toml_float(token: &str) -> Option<f64> {
    if !token.contains('.') && !token.contains('e') && !token.contains('E') {
        return None;
    }
    let (sign, rest) = if let Some(r) = token.strip_prefix('-') {
        ("-", r)
    } else if let Some(r) = token.strip_prefix('+') {
        ("+", r)
    } else {
        ("", token)
    };
    let (mantissa, exp_part) = match rest.find(['e', 'E']) {
        Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
        None => (rest, None),
    };
    let clean_mantissa = if let Some((int_p, frac_p)) = mantissa.split_once('.') {
        if frac_p.contains('.') {
            return None;
        }
        let ci = strip_underscores_strict(int_p, |b| b.is_ascii_digit())?;
        if ci.len() > 1 && ci.starts_with('0') {
            return None;
        }
        let cf = strip_underscores_strict(frac_p, |b| b.is_ascii_digit())?;
        format!("{ci}.{cf}")
    } else {
        let ci = strip_underscores_strict(mantissa, |b| b.is_ascii_digit())?;
        if ci.len() > 1 && ci.starts_with('0') {
            return None;
        }
        ci
    };
    let full = if let Some(exp) = exp_part {
        let (esign, edigits) = if let Some(r) = exp.strip_prefix('-') {
            ("-", r)
        } else if let Some(r) = exp.strip_prefix('+') {
            ("+", r)
        } else {
            ("", exp)
        };
        let ce = strip_underscores_strict(edigits, |b| b.is_ascii_digit())?;
        format!("{sign}{clean_mantissa}e{esign}{ce}")
    } else {
        format!("{sign}{clean_mantissa}")
    };
    full.parse::<f64>().ok().filter(|f| f.is_finite())
}

fn looks_like_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_valid_iso_time(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 8 {
        return false;
    }
    if !(b[0..2].iter().all(u8::is_ascii_digit)
        && b[2] == b':'
        && b[3..5].iter().all(u8::is_ascii_digit)
        && b[5] == b':'
        && b[6..8].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let rest = &s[8..];
    if rest.is_empty() {
        return true;
    }
    if let Some(frac) = rest.strip_prefix('.') {
        !frac.is_empty() && frac.bytes().all(|c| c.is_ascii_digit())
    } else {
        false
    }
}

fn is_valid_toml_datetime(token: &str) -> bool {
    if looks_like_iso_date(token) || is_valid_iso_time(token) {
        return true;
    }
    if token.len() < 19 {
        return false;
    }
    if !looks_like_iso_date(&token[..10]) {
        return false;
    }
    let sep = token.as_bytes()[10];
    if !matches!(sep, b'T' | b't' | b' ') {
        return false;
    }
    let rest = &token[11..];
    if let Some(time_part) = rest.strip_suffix(['Z', 'z']) {
        return is_valid_iso_time(time_part);
    }
    if let Some(tz_idx) = rest.rfind(['+', '-']) {
        let time_part = &rest[..tz_idx];
        let tz = &rest[tz_idx + 1..];
        let tb = tz.as_bytes();
        let tz_ok = tb.len() == 5
            && tb[0..2].iter().all(u8::is_ascii_digit)
            && tb[2] == b':'
            && tb[3..5].iter().all(u8::is_ascii_digit);
        return tz_ok && is_valid_iso_time(time_part);
    }
    is_valid_iso_time(rest)
}

/// Escape a Rust string as a TOML basic string (`"..."`).
pub fn toml_quote_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_toml_string_array(items: &[String]) -> String {
    let inner = items
        .iter()
        .map(|s| toml_quote_string(s))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{inner}]")
}

/// Surgically remove one explicit `[table]` section from a validated TOML document, preserving
/// surrounding tables, comments, and clean blank-line spacing.
pub fn remove_toml_table_section(
    src: &str,
    path: &[&str],
) -> Result<Option<String>, ConfigParseError> {
    let doc = parse_toml(src)?;
    let Some(sec) = doc.find_table(path) else {
        return Ok(None);
    };

    let mut cut_start = sec.header_start;
    let cut_end = sec.section_end;

    // Trim at most one blank line immediately preceding the removed header so we don't leave
    // double blank lines behind.
    let before = &src[..cut_start];
    if let Some(stripped) = before.strip_suffix("\n\n") {
        cut_start = stripped.len() + 1;
    } else if let Some(stripped) = before.strip_suffix("\r\n\r\n") {
        cut_start = stripped.len() + 2;
    }

    let mut out = String::with_capacity(src.len());
    out.push_str(&src[..cut_start]);
    let after = &src[cut_end..];
    if after.trim().is_empty() {
        // Nothing meaningful follows the removed section; avoid leaving trailing blank lines.
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
    } else if out.is_empty() {
        let trimmed_after = after.trim_start_matches(['\r', '\n']);
        out.push_str(trimmed_after);
    } else {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.ends_with("\n\n") && !after.starts_with('\n') && !after.starts_with("\r\n") {
            out.push('\n');
        }
        out.push_str(after);
    }
    // Validate edited TOML before returning!
    parse_toml(&out)?;
    Ok(Some(out))
}

// =============================================================================
// Codex `[mcp_servers.patmat]` Patchers & Inspectors
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodexMcpInspection {
    pub present: bool,
    pub command: Option<String>,
    pub args: Option<Vec<String>>,
    pub env_vars: Option<Vec<String>>,
    pub missing_env_vars: Vec<String>,
    pub section_sha256: Option<String>,
}

/// Parse `~/.codex/config.toml` strictly and inspect `[mcp_servers.patmat]`.
pub fn inspect_codex_mcp(src: &str) -> Result<CodexMcpInspection, ConfigParseError> {
    let doc = parse_toml(src)?;
    let path = &["mcp_servers", "patmat"];
    if !doc.has_table_or_dotted(path) {
        return Ok(CodexMcpInspection {
            present: false,
            command: None,
            args: None,
            env_vars: None,
            missing_env_vars: CODEX_MCP_ENV_VARS.iter().map(|s| s.to_string()).collect(),
            section_sha256: None,
        });
    }

    let command = match doc.get_in_table(path, "command") {
        Some(TomlValue::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(ConfigParseError::new(
                "toml",
                "[mcp_servers.patmat].command must be a string",
            ));
        }
        None => None,
    };

    let args = match doc.get_in_table(path, "args") {
        Some(v) => match v.as_string_array() {
            Some(arr) => Some(arr),
            None => {
                return Err(ConfigParseError::new(
                    "toml",
                    "[mcp_servers.patmat].args must be an array of strings",
                ));
            }
        },
        None => None,
    };

    let env_vars = match doc.get_in_table(path, "env_vars") {
        Some(v) => match v.as_string_array() {
            Some(arr) => Some(arr),
            None => {
                return Err(ConfigParseError::new(
                    "toml",
                    "[mcp_servers.patmat].env_vars must be an array of strings",
                ));
            }
        },
        None => None,
    };

    let missing_env_vars = CODEX_MCP_ENV_VARS
        .iter()
        .filter(|req| {
            !env_vars
                .as_ref()
                .is_some_and(|have| have.iter().any(|h| h == **req))
        })
        .map(|s| s.to_string())
        .collect();

    let section_sha256 = doc
        .section_raw_text(src, path)
        .map(normalized_section_sha256);

    Ok(CodexMcpInspection {
        present: true,
        command,
        args,
        env_vars,
        missing_env_vars,
        section_sha256,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodexMcpInstallPatch {
    Ready {
        section_sha256: Option<String>,
    },
    Wrote {
        new_content: String,
        section_sha256: String,
    },
    UpdatedEnvVars {
        new_content: String,
        section_sha256: String,
    },
}

pub fn patch_codex_mcp_install(
    src: Option<&str>,
    cmd_path: &str,
) -> Result<CodexMcpInstallPatch, ConfigParseError> {
    let existing = src.unwrap_or("");
    let doc = parse_toml(existing)?;
    let info = inspect_codex_mcp(existing)?;

    if !info.present {
        let env_line = format!(
            "env_vars = {}",
            format_toml_string_array(
                &CODEX_MCP_ENV_VARS
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            )
        );
        let block = format!(
            "[mcp_servers.patmat]\ncommand = {}\nargs = [\"mcp\"]\n{env_line}\n",
            toml_quote_string(cmd_path)
        );
        let mut out = String::with_capacity(existing.len() + block.len() + 2);
        out.push_str(existing);
        if !existing.trim().is_empty() {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.ends_with("\n\n") {
                out.push('\n');
            }
        }
        out.push_str(&block);
        let updated_doc = parse_toml(&out)?;
        let sha = updated_doc
            .section_raw_text(&out, &["mcp_servers", "patmat"])
            .map(normalized_section_sha256)
            .unwrap_or_else(|| normalized_section_sha256(&block));
        return Ok(CodexMcpInstallPatch::Wrote {
            new_content: out,
            section_sha256: sha,
        });
    }

    if info.missing_env_vars.is_empty() {
        return Ok(CodexMcpInstallPatch::Ready {
            section_sha256: info.section_sha256,
        });
    }

    // Merge user's existing env_vars in order + missing required vars.
    let mut merged = info.env_vars.clone().unwrap_or_default();
    for req in CODEX_MCP_ENV_VARS {
        if !merged.iter().any(|v| v == req) {
            merged.push((*req).to_string());
        }
    }
    let env_line = format!("env_vars = {}\n", format_toml_string_array(&merged));

    let Some(sec) = doc.find_table(&["mcp_servers", "patmat"]) else {
        return Err(ConfigParseError::new(
            "toml",
            "codex config defines mcp_servers.patmat via dotted keys; add missing env_vars manually",
        ));
    };

    let out = if let Some(entry) = sec
        .entries
        .iter()
        .find(|e| e.key_path.len() == 1 && e.key_path[0] == "env_vars")
    {
        let mut s = String::with_capacity(existing.len() + env_line.len());
        s.push_str(&existing[..entry.line_start]);
        s.push_str(&env_line);
        s.push_str(&existing[entry.span_end..]);
        s
    } else {
        // `sec.section_end` ends right after this section's last entry (or header), strictly
        // before any trailing blank lines or comments belonging to the next section.
        let insert_at = sec.section_end;
        let mut s = String::with_capacity(existing.len() + env_line.len() + 1);
        s.push_str(&existing[..insert_at]);
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(&env_line);
        s.push_str(&existing[insert_at..]);
        s
    };

    let updated_doc = parse_toml(&out)?;
    let sha = updated_doc
        .section_raw_text(&out, &["mcp_servers", "patmat"])
        .map(normalized_section_sha256)
        .unwrap_or_default();
    Ok(CodexMcpInstallPatch::UpdatedEnvVars {
        new_content: out,
        section_sha256: sha,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TomlUninstallPatch {
    AlreadyAbsent,
    Removed { new_content: String },
    PreservedUserModified,
    PreservedCustom,
    PreservedPreexisting,
    PreservedUntracked,
    PreservedInsufficientEvidence,
}

/// Return `true` when `src` defines a standard Phase 1 (`938b06b`) `[mcp_servers.patmat]`
/// table (only `command`, `args = ["mcp"]`, optional standard `env_vars`, and `command` matching
/// `legacy_allowed_commands`). Used strictly under `LegacyWithoutManifest`.
pub fn is_legacy_phase1_codex_mcp_config(src: &str, legacy_allowed_commands: &[&str]) -> bool {
    let Ok(doc) = parse_toml(src) else {
        return false;
    };
    let Ok(info) = inspect_codex_mcp(src) else {
        return false;
    };
    info.present && is_legacy_phase1_codex_mcp(&doc, &info, legacy_allowed_commands)
}

fn is_legacy_phase1_codex_mcp(
    doc: &TomlDocument,
    info: &CodexMcpInspection,
    legacy_allowed_commands: &[&str],
) -> bool {
    let Some(sec) = doc.find_table(&["mcp_servers", "patmat"]) else {
        return false;
    };
    if !sec.entries.iter().all(|e| {
        e.key_path.len() == 1 && matches!(e.key_path[0].as_str(), "command" | "args" | "env_vars")
    }) {
        return false;
    }
    if info.args.as_deref() != Some(&["mcp".to_string()][..]) {
        return false;
    }
    let Some(cmd) = info.command.as_deref() else {
        return false;
    };
    if !legacy_allowed_commands.iter().any(|allowed| {
        *allowed == cmd
            || crate::paths::normalize_tmp_path(std::path::Path::new(allowed))
                == crate::paths::normalize_tmp_path(std::path::Path::new(cmd))
    }) {
        return false;
    }
    if let Some(ref vars) = info.env_vars {
        if !vars
            .iter()
            .all(|v| CODEX_MCP_ENV_VARS.contains(&v.as_str()))
        {
            return false;
        }
    }
    true
}

pub fn patch_codex_mcp_uninstall(
    src: &str,
    ownership: UninstallOwnership<'_>,
    legacy_allowed_commands: &[&str],
) -> Result<TomlUninstallPatch, ConfigParseError> {
    let doc = parse_toml(src)?;
    let info = inspect_codex_mcp(src)?;
    if !info.present {
        return Ok(TomlUninstallPatch::AlreadyAbsent);
    }
    match ownership {
        UninstallOwnership::Preexisting => return Ok(TomlUninstallPatch::PreservedPreexisting),
        UninstallOwnership::Untracked => return Ok(TomlUninstallPatch::PreservedUntracked),
        UninstallOwnership::Managed { expected_sha } => {
            let Some(expected) = expected_sha else {
                return Ok(TomlUninstallPatch::PreservedInsufficientEvidence);
            };
            if info.section_sha256.as_deref() != Some(expected) {
                return Ok(TomlUninstallPatch::PreservedUserModified);
            }
        }
        UninstallOwnership::LegacyWithoutManifest => {
            if !is_legacy_phase1_codex_mcp(&doc, &info, legacy_allowed_commands) {
                return Ok(TomlUninstallPatch::PreservedCustom);
            }
        }
    }
    match remove_toml_table_section(src, &["mcp_servers", "patmat"])? {
        Some(new_content) => Ok(TomlUninstallPatch::Removed { new_content }),
        None => Ok(TomlUninstallPatch::PreservedCustom),
    }
}

// =============================================================================
// Herdr `[ui.sidebar.agents]` Patchers & Inspectors
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidebarInspection {
    pub has_section: bool,
    pub has_short: bool,
    pub has_role: bool,
    pub has_doing: bool,
    pub has_progress: bool,
    pub is_default: bool,
    pub is_legacy_default: bool,
    pub has_legacy_sidebar_table: bool,
    pub legacy_tokens: Vec<String>,
    pub section_sha256: Option<String>,
}

impl SidebarInspection {
    /// True when the core Phase 1 card tokens (`$short`, `$role`, `$doing`) are all present.
    pub fn has_all_tokens(&self) -> bool {
        self.has_short && self.has_role && self.has_doing
    }

    /// True when the sidebar has all Phase 2 tokens (`$short`, `$role`, `$doing`, `$progress`)
    /// with zero legacy sidebar table or `$patmat.*` token remnants (#28).
    pub fn has_phase2_progress(&self) -> bool {
        self.has_all_tokens()
            && self.has_progress
            && !self.has_legacy_sidebar_table
            && self.legacy_tokens.is_empty()
    }

    pub fn missing_tokens(&self) -> Vec<&'static str> {
        let mut m = Vec::new();
        if !self.has_short {
            m.push("$short");
        }
        if !self.has_role {
            m.push("$role");
        }
        if !self.has_doing {
            m.push("$doing");
        }
        m
    }
}

fn collect_sidebar_tokens(val: &TomlValue, tokens: &mut HashSet<String>) {
    match val {
        TomlValue::String(s) => {
            tokens.insert(s.clone());
        }
        TomlValue::Array(items) => {
            for it in items {
                collect_sidebar_tokens(it, tokens);
            }
        }
        TomlValue::InlineTable(pairs) => {
            for (k, v) in pairs {
                if k == "token" {
                    if let TomlValue::String(s) = v {
                        tokens.insert(s.clone());
                    }
                } else {
                    collect_sidebar_tokens(v, tokens);
                }
            }
        }
        _ => {}
    }
}

pub fn inspect_herdr_sidebar(src: &str) -> Result<SidebarInspection, ConfigParseError> {
    let doc = parse_toml(src)?;
    let path = &["ui", "sidebar", "agents"];
    let has_section = doc.has_table_or_dotted(path);
    let has_legacy_sidebar_table = doc.has_table_or_dotted(&["sidebar", "agents"])
        || doc.get_in_table(&["ui", "sidebar"], "rows").is_some();
    let mut tokens = HashSet::new();
    if let Some(rows_val) = doc.get_in_table(path, "rows") {
        collect_sidebar_tokens(rows_val, &mut tokens);
    }
    let mut legacy_tokens: Vec<String> = tokens
        .iter()
        .filter(|t| t.starts_with("$patmat."))
        .cloned()
        .collect();
    legacy_tokens.sort();
    let section_raw = doc.section_raw_text(src, path);
    let section_sha256 = section_raw.map(normalized_section_sha256);
    let is_default = section_sha256
        .as_deref()
        .is_some_and(|sha| sha == normalized_section_sha256(SIDEBAR_CONFIG_TEXT));
    let is_legacy_default = section_sha256
        .as_deref()
        .is_some_and(|sha| sha == normalized_section_sha256(LEGACY_SIDEBAR_CONFIG_TEXT));

    Ok(SidebarInspection {
        has_section,
        has_short: tokens.contains("$short"),
        has_role: tokens.contains("$role"),
        has_doing: tokens.contains("$doing"),
        has_progress: tokens.contains("$progress"),
        is_default,
        is_legacy_default,
        has_legacy_sidebar_table,
        legacy_tokens,
        section_sha256,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidebarInstallPatch {
    Ready {
        section_sha256: Option<String>,
    },
    CustomTodo,
    Wrote {
        new_content: String,
        section_sha256: String,
    },
}

pub fn patch_herdr_sidebar_install(
    src: Option<&str>,
) -> Result<SidebarInstallPatch, ConfigParseError> {
    let existing = src.unwrap_or("");
    let info = inspect_herdr_sidebar(existing)?;
    if info.has_all_tokens() && !info.is_legacy_default {
        return Ok(SidebarInstallPatch::Ready {
            section_sha256: info.section_sha256,
        });
    }
    if info.has_section && !info.is_legacy_default {
        return Ok(SidebarInstallPatch::CustomTodo);
    }

    let base = if info.is_legacy_default {
        remove_toml_table_section(existing, &["ui", "sidebar", "agents"])?
            .unwrap_or_else(|| existing.to_string())
    } else {
        existing.to_string()
    };

    let mut out = String::with_capacity(base.len() + SIDEBAR_CONFIG_TEXT.len() + 3);
    out.push_str(&base);
    if !base.trim().is_empty() {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.ends_with("\n\n") {
            out.push('\n');
        }
    }
    out.push_str(SIDEBAR_CONFIG_TEXT);
    out.push('\n');
    let updated_doc = parse_toml(&out)?;
    let sha = updated_doc
        .section_raw_text(&out, &["ui", "sidebar", "agents"])
        .map(normalized_section_sha256)
        .unwrap_or_else(|| normalized_section_sha256(SIDEBAR_CONFIG_TEXT));
    Ok(SidebarInstallPatch::Wrote {
        new_content: out,
        section_sha256: sha,
    })
}

pub fn patch_herdr_sidebar_uninstall(
    src: &str,
    ownership: UninstallOwnership<'_>,
) -> Result<TomlUninstallPatch, ConfigParseError> {
    let info = inspect_herdr_sidebar(src)?;
    if !info.has_section {
        return Ok(TomlUninstallPatch::AlreadyAbsent);
    }
    match ownership {
        UninstallOwnership::Preexisting => return Ok(TomlUninstallPatch::PreservedPreexisting),
        UninstallOwnership::Untracked => return Ok(TomlUninstallPatch::PreservedUntracked),
        UninstallOwnership::Managed { expected_sha } => {
            let Some(expected) = expected_sha else {
                return Ok(TomlUninstallPatch::PreservedInsufficientEvidence);
            };
            if !info.is_default && !info.is_legacy_default {
                return Ok(TomlUninstallPatch::PreservedCustom);
            }
            if info.section_sha256.as_deref() != Some(expected) {
                return Ok(TomlUninstallPatch::PreservedUserModified);
            }
        }
        UninstallOwnership::LegacyWithoutManifest => {
            // Only the exact Phase 1 (`938b06b`) default sidebar matches legacy uninstall.
            if !info.is_legacy_default {
                return Ok(TomlUninstallPatch::PreservedCustom);
            }
        }
    }
    match remove_toml_table_section(src, &["ui", "sidebar", "agents"])? {
        Some(new_content) => Ok(TomlUninstallPatch::Removed { new_content }),
        None => Ok(TomlUninstallPatch::PreservedCustom),
    }
}

// =============================================================================
// Antigravity `settings.json` Strict JSON Patchers
// =============================================================================

pub const AGY_ALLOW_RULE: &str = "command(patmat)";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgyInstallPatch {
    Ready,
    Wrote { new_content: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgyUninstallPatch {
    AlreadyAbsent,
    Removed { new_content: String },
    PreservedPreexisting,
    PreservedUntracked,
    PreservedInsufficientEvidence,
    PreservedAmbiguousDuplicate,
}

fn parse_and_validate_agy_json(src: &str) -> Result<Value, ConfigParseError> {
    let val: Value = serde_json::from_str(src)
        .map_err(|e| ConfigParseError::at("json", e.line(), e.column(), e.to_string()))?;
    let Some(obj) = val.as_object() else {
        return Err(ConfigParseError::new(
            "json",
            "settings.json root must be a JSON object",
        ));
    };
    if let Some(perms) = obj.get("permissions") {
        if !perms.is_null() {
            let Some(pobj) = perms.as_object() else {
                return Err(ConfigParseError::new(
                    "json",
                    "settings.json \"permissions\" must be a JSON object",
                ));
            };
            if let Some(allow) = pobj.get("allow") {
                if !allow.is_null() {
                    let Some(arr) = allow.as_array() else {
                        return Err(ConfigParseError::new(
                            "json",
                            "settings.json \"permissions.allow\" must be an array of strings",
                        ));
                    };
                    if !arr.iter().all(|v| v.is_string()) {
                        return Err(ConfigParseError::new(
                            "json",
                            "settings.json \"permissions.allow\" must contain only strings",
                        ));
                    }
                }
            }
        }
    }
    Ok(val)
}

pub fn inspect_agy_allows_patmat(src: &str) -> Result<bool, ConfigParseError> {
    if src.trim().is_empty() {
        return Ok(false);
    }
    let val = parse_and_validate_agy_json(src)?;
    let allowed = val
        .get("permissions")
        .and_then(|p| p.get("allow"))
        .and_then(|a| a.as_array())
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(AGY_ALLOW_RULE)));
    Ok(allowed)
}

pub fn patch_agy_settings_install(src: Option<&str>) -> Result<AgyInstallPatch, ConfigParseError> {
    let mut root = match src {
        None => Value::Object(Map::new()),
        Some(s) if s.trim().is_empty() => Value::Object(Map::new()),
        Some(s) => parse_and_validate_agy_json(s)?,
    };

    let already = root
        .get("permissions")
        .and_then(|p| p.get("allow"))
        .and_then(|a| a.as_array())
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(AGY_ALLOW_RULE)));
    if already {
        return Ok(AgyInstallPatch::Ready);
    }

    let obj = root.as_object_mut().expect("validated object");
    if !obj.get("permissions").is_some_and(|v| v.is_object()) {
        obj.insert("permissions".to_string(), Value::Object(Map::new()));
    }
    let perms = obj
        .get_mut("permissions")
        .and_then(Value::as_object_mut)
        .expect("permissions object");
    if !perms.get("allow").is_some_and(|v| v.is_array()) {
        perms.insert("allow".to_string(), Value::Array(Vec::new()));
    }
    let allow = perms
        .get_mut("allow")
        .and_then(Value::as_array_mut)
        .expect("allow array");
    allow.push(Value::String(AGY_ALLOW_RULE.to_string()));

    let mut rendered = serde_json::to_string_pretty(&root)
        .map_err(|e| ConfigParseError::new("json", e.to_string()))?;
    rendered.push('\n');
    // Re-parse rendered JSON to guarantee output validity.
    parse_and_validate_agy_json(&rendered)?;
    Ok(AgyInstallPatch::Wrote {
        new_content: rendered,
    })
}

pub fn patch_agy_settings_uninstall(
    src: &str,
    ownership: UninstallOwnership<'_>,
) -> Result<AgyUninstallPatch, ConfigParseError> {
    if src.trim().is_empty() {
        return Ok(AgyUninstallPatch::AlreadyAbsent);
    }
    let mut root = parse_and_validate_agy_json(src)?;
    let match_count = root
        .get("permissions")
        .and_then(|p| p.get("allow"))
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|v| v.as_str() == Some(AGY_ALLOW_RULE))
                .count()
        })
        .unwrap_or(0);
    if match_count == 0 {
        return Ok(AgyUninstallPatch::AlreadyAbsent);
    }
    match ownership {
        UninstallOwnership::Preexisting => return Ok(AgyUninstallPatch::PreservedPreexisting),
        UninstallOwnership::Untracked => return Ok(AgyUninstallPatch::PreservedUntracked),
        UninstallOwnership::LegacyWithoutManifest => {
            // Phase 1 never recorded Agy rule ownership and a bare allow string cannot prove
            // installer provenance; preserve conservatively with manual cleanup guidance.
            return Ok(AgyUninstallPatch::PreservedInsufficientEvidence);
        }
        UninstallOwnership::Managed { expected_sha } => {
            let rule_sha = sha256_hex(AGY_ALLOW_RULE.as_bytes());
            if expected_sha != Some(rule_sha.as_str()) {
                return Ok(AgyUninstallPatch::PreservedInsufficientEvidence);
            }
            if match_count > 1 {
                return Ok(AgyUninstallPatch::PreservedAmbiguousDuplicate);
            }
        }
    }
    if let Some(arr) = root
        .get_mut("permissions")
        .and_then(Value::as_object_mut)
        .and_then(|p| p.get_mut("allow"))
        .and_then(Value::as_array_mut)
    {
        if let Some(pos) = arr.iter().rposition(|v| v.as_str() == Some(AGY_ALLOW_RULE)) {
            arr.remove(pos);
        }
    }
    let mut rendered = serde_json::to_string_pretty(&root)
        .map_err(|e| ConfigParseError::new("json", e.to_string()))?;
    rendered.push('\n');
    parse_and_validate_agy_json(&rendered)?;
    Ok(AgyUninstallPatch::Removed {
        new_content: rendered,
    })
}

// =============================================================================
// Markdown `## pat&mat` Card Pointer Patchers & Inspectors
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerInspection {
    pub has_heading: bool,
    pub has_card_cmd: bool,
    pub is_current: bool,
    pub section_sha256: Option<String>,
}

/// Find the byte span `(start, end)` of the `## pat&mat` section (from its heading line up to,
/// not including, the next `# ` or `## ` heading line or EOF).
fn find_pointer_section_span(content: &str) -> Option<(usize, usize)> {
    let mut offset = 0usize;
    let mut start: Option<usize> = None;
    for raw_line in content.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if let Some(sec_start) = start {
            if line.starts_with("# ") || line.starts_with("## ") {
                return Some((sec_start, offset));
            }
        } else if line == "## pat&mat" {
            start = Some(offset);
        }
        offset += raw_line.len();
    }
    start.map(|s| (s, content.len()))
}

pub fn inspect_pointer(content: &str) -> PointerInspection {
    let has_card_cmd = content.contains("patmat card");
    if let Some((start, end)) = find_pointer_section_span(content) {
        let sec = &content[start..end];
        let sec_sha = normalized_section_sha256(sec);
        let expected_sha = normalized_section_sha256(POINTER_TEXT);
        PointerInspection {
            has_heading: true,
            has_card_cmd,
            is_current: sec_sha == expected_sha,
            section_sha256: Some(sec_sha),
        }
    } else {
        PointerInspection {
            has_heading: false,
            has_card_cmd,
            is_current: has_card_cmd,
            section_sha256: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PointerInstallPatch {
    Ready {
        section_sha256: Option<String>,
    },
    Wrote {
        new_content: String,
        section_sha256: String,
    },
    Updated {
        new_content: String,
        section_sha256: String,
    },
    PreservedUserModified,
}

pub fn is_known_phase1_pointer_sha256(section_sha256: Option<&str>) -> bool {
    let Some(sha) = section_sha256 else {
        return false;
    };
    sha == normalized_section_sha256(POINTER_TEXT)
        || sha == normalized_section_sha256(LEGACY_V010_POINTER_TEXT)
}

pub fn patch_pointer_install(
    src: Option<&str>,
    ownership: InstallOwnership<'_>,
) -> PointerInstallPatch {
    let expected_sha = normalized_section_sha256(POINTER_TEXT);
    let existing = src.unwrap_or("");
    let info = inspect_pointer(existing);

    if info.has_card_cmd && info.is_current {
        return PointerInstallPatch::Ready {
            section_sha256: info.section_sha256,
        };
    }

    if let Some((start, end)) = find_pointer_section_span(existing) {
        let cur_sha = info.section_sha256.as_deref().unwrap_or("");
        match ownership {
            InstallOwnership::Managed { expected_sha } => {
                if expected_sha != Some(cur_sha) {
                    return PointerInstallPatch::PreservedUserModified;
                }
            }
            InstallOwnership::Preexisting | InstallOwnership::Untracked => {
                return PointerInstallPatch::PreservedUserModified;
            }
            InstallOwnership::LegacyWithoutManifest => {
                if !is_known_phase1_pointer_sha256(info.section_sha256.as_deref()) {
                    return PointerInstallPatch::PreservedUserModified;
                }
            }
        }

        let before = &existing[..start];
        let after = &existing[end..];
        let mut out = String::with_capacity(existing.len() + POINTER_TEXT.len() + 4);
        out.push_str(before);
        out.push_str(POINTER_TEXT);
        out.push('\n');
        if !after.is_empty() {
            out.push('\n');
            out.push_str(after);
        }
        return PointerInstallPatch::Updated {
            new_content: out,
            section_sha256: expected_sha,
        };
    }

    // No `## pat&mat` heading and no hand-added `patmat card` -> append section cleanly.
    let mut out = String::with_capacity(existing.len() + POINTER_TEXT.len() + 3);
    out.push_str(existing);
    if !existing.is_empty() {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.ends_with("\n\n") {
            out.push('\n');
        }
    }
    out.push_str(POINTER_TEXT);
    out.push('\n');
    PointerInstallPatch::Wrote {
        new_content: out,
        section_sha256: expected_sha,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PointerUninstallPatch {
    AlreadyAbsent,
    Removed { new_content: String },
    PreservedUserModified,
    PreservedCustomPointer,
    PreservedPreexisting,
    PreservedUntracked,
    PreservedInsufficientEvidence,
}

pub fn patch_pointer_uninstall(
    src: &str,
    ownership: UninstallOwnership<'_>,
) -> PointerUninstallPatch {
    let info = inspect_pointer(src);
    if let Some((start, end)) = find_pointer_section_span(src) {
        match ownership {
            UninstallOwnership::Preexisting => return PointerUninstallPatch::PreservedPreexisting,
            UninstallOwnership::Untracked => return PointerUninstallPatch::PreservedUntracked,
            UninstallOwnership::Managed { expected_sha } => {
                let Some(expected) = expected_sha else {
                    return PointerUninstallPatch::PreservedInsufficientEvidence;
                };
                if info.section_sha256.as_deref() != Some(expected) {
                    return PointerUninstallPatch::PreservedUserModified;
                }
            }
            UninstallOwnership::LegacyWithoutManifest => {
                if !is_known_phase1_pointer_sha256(info.section_sha256.as_deref()) {
                    return PointerUninstallPatch::PreservedCustomPointer;
                }
            }
        }
        let mut cut_start = start;
        let before = &src[..cut_start];
        if let Some(stripped) = before.strip_suffix("\n\n") {
            cut_start = stripped.len() + 1;
        } else if let Some(stripped) = before.strip_suffix("\r\n\r\n") {
            cut_start = stripped.len() + 2;
        }
        let after = &src[end..];
        let mut out = String::with_capacity(src.len());
        out.push_str(&src[..cut_start]);
        if out.is_empty() {
            out.push_str(after.trim_start_matches(['\r', '\n']));
        } else if !after.is_empty() {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.ends_with("\n\n") && !after.starts_with('\n') {
                out.push('\n');
            }
            out.push_str(after);
        }
        return PointerUninstallPatch::Removed { new_content: out };
    }

    if info.has_card_cmd {
        return PointerUninstallPatch::PreservedCustomPointer;
    }
    PointerUninstallPatch::AlreadyAbsent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_parser_accepts_complex_codex_and_herdr_configs() {
        let codex = r#"
# Top comment
model = "o3"
approval_policy = "on-request"

[mcp_servers.patmat]
command = "/Users/dev/.local/bin/patmat"
args = ["mcp"]
startup_timeout_sec = 30
env_vars = [
  "HERDR_ENV",
  "HERDR_PANE_ID", # inline comment
  "HERDR_SOCKET_PATH",
]

[sandbox_workspace_write]
network_access = false
"#;
        let doc = parse_toml(codex).expect("valid codex TOML");
        assert!(doc.find_table(&["mcp_servers", "patmat"]).is_some());
        let info = inspect_codex_mcp(codex).unwrap();
        assert!(info.present);
        assert_eq!(
            info.command.as_deref(),
            Some("/Users/dev/.local/bin/patmat")
        );
        assert_eq!(info.args, Some(vec!["mcp".to_string()]));
        assert_eq!(
            info.missing_env_vars,
            vec!["HC_TERMINAL_ID", "HC_TERMINAL_SOCKET", "HC_SCOPE"]
        );

        let herdr = format!("# sidebar\n[ui]\ntheme = 'dark'\n\n{SIDEBAR_CONFIG_TEXT}\n");
        let sinfo = inspect_herdr_sidebar(&herdr).expect("valid herdr TOML");
        assert!(sinfo.has_section);
        assert!(sinfo.has_all_tokens());
        assert!(sinfo.is_default);
    }

    #[test]
    fn toml_parser_rejects_malformed_syntax_with_location() {
        let bad_cases = [
            "model = \"unclosed",
            "[mcp_servers.patmat\ncommand = \"a\"",
            "env_vars = [\"HERDR_ENV\"",
            "model = bare_unquoted_value",
            "a = 1\na = 2\n",
            "[t]\nx = 1\n[t]\ny = 2\n",
            "x = { a = 1, }\n",
            "x = \"bad \\q escape\"\n",
            "x = 01\n",
        ];
        for bad in bad_cases {
            let err = parse_toml(bad).expect_err(&format!("must reject invalid TOML: {bad:?}"));
            assert_eq!(err.format, "toml");
            assert!(
                err.line.is_some(),
                "expected line number for {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn codex_mcp_patch_updates_multiline_env_vars_preserving_custom_vars_and_tables() {
        let orig = r#"# keep comment
model = "o3"

[mcp_servers.patmat]
command = "/Users/dev/.local/bin/patmat"
args = ["mcp"]
startup_timeout_sec = 45
env_vars = [
  "CUSTOM_USER_VAR",
  "HERDR_ENV",
  "HERDR_PANE_ID",
]

[sandbox_workspace_write]
network_access = false
"#;
        let patch = patch_codex_mcp_install(Some(orig), "/ignored").unwrap();
        let CodexMcpInstallPatch::UpdatedEnvVars {
            new_content,
            section_sha256,
        } = patch
        else {
            panic!("expected UpdatedEnvVars, got {patch:?}");
        };
        assert!(new_content.contains("# keep comment"));
        assert!(new_content.contains("model = \"o3\""));
        assert!(new_content.contains("startup_timeout_sec = 45"));
        assert!(new_content.contains("[sandbox_workspace_write]"));
        assert!(new_content.contains("network_access = false"));
        let info = inspect_codex_mcp(&new_content).unwrap();
        assert!(info.missing_env_vars.is_empty());
        assert_eq!(info.env_vars.as_ref().unwrap()[0], "CUSTOM_USER_VAR");

        // Idempotent rerun -> Ready
        let rerun = patch_codex_mcp_install(Some(&new_content), "/ignored").unwrap();
        assert!(matches!(rerun, CodexMcpInstallPatch::Ready { .. }));

        // Uninstall with unchanged section removes only [mcp_servers.patmat]
        let removed = patch_codex_mcp_uninstall(
            &new_content,
            UninstallOwnership::Managed {
                expected_sha: Some(&section_sha256),
            },
            &[],
        )
        .unwrap();
        let TomlUninstallPatch::Removed {
            new_content: cleaned,
        } = removed
        else {
            panic!("expected Removed, got {removed:?}");
        };
        assert!(!cleaned.contains("[mcp_servers.patmat]"));
        assert!(cleaned.contains("model = \"o3\""));
        assert!(cleaned.contains("[sandbox_workspace_write]"));

        // Uninstall after user edits [mcp_servers.patmat] preserves user's edit!
        let user_edited =
            new_content.replace("startup_timeout_sec = 45", "startup_timeout_sec = 90");
        let preserved = patch_codex_mcp_uninstall(
            &user_edited,
            UninstallOwnership::Managed {
                expected_sha: Some(&section_sha256),
            },
            &[],
        )
        .unwrap();
        assert_eq!(preserved, TomlUninstallPatch::PreservedUserModified);

        // Missing digest or Untracked ALWAYS preserves!
        assert_eq!(
            patch_codex_mcp_uninstall(
                &new_content,
                UninstallOwnership::Managed { expected_sha: None },
                &[],
            )
            .unwrap(),
            TomlUninstallPatch::PreservedInsufficientEvidence
        );
        assert_eq!(
            patch_codex_mcp_uninstall(&new_content, UninstallOwnership::Untracked, &[]).unwrap(),
            TomlUninstallPatch::PreservedUntracked
        );
        // Custom user keys (startup_timeout_sec, CUSTOM_USER_VAR) are NEVER removed by legacy branch!
        assert_eq!(
            patch_codex_mcp_uninstall(
                &new_content,
                UninstallOwnership::LegacyWithoutManifest,
                &["/Users/dev/.local/bin/patmat"],
            )
            .unwrap(),
            TomlUninstallPatch::PreservedCustom
        );
    }

    #[test]
    fn agy_settings_patch_preserves_key_order_allow_order_and_rejects_bad_json() {
        let orig = "{\n  \"theme\": \"dark\",\n  \"permissions\": {\n    \"allow\": [\"command(zsh)\", \"command(alpha)\"],\n    \"deny\": [\"command(patmat)\"]\n  }\n}\n";
        let patch = patch_agy_settings_install(Some(orig)).unwrap();
        let AgyInstallPatch::Wrote { new_content } = patch else {
            panic!("expected Wrote");
        };
        let parsed: Value = serde_json::from_str(&new_content).unwrap();
        assert_eq!(
            parsed["permissions"]["allow"],
            serde_json::json!(["command(zsh)", "command(alpha)", "command(patmat)"])
        );
        assert_eq!(
            parsed["permissions"]["deny"],
            serde_json::json!(["command(patmat)"])
        );
        // Key order preserved: "theme" appears before "permissions".
        assert!(
            new_content.find("\"theme\"").unwrap() < new_content.find("\"permissions\"").unwrap()
        );

        // Uninstall removes only command(patmat) when Managed with matching rule digest
        let rule_sha = sha256_hex(AGY_ALLOW_RULE.as_bytes());
        let un = patch_agy_settings_uninstall(
            &new_content,
            UninstallOwnership::Managed {
                expected_sha: Some(&rule_sha),
            },
        )
        .unwrap();
        let AgyUninstallPatch::Removed {
            new_content: cleaned,
        } = un
        else {
            panic!("expected Removed");
        };
        let cleaned_val: Value = serde_json::from_str(&cleaned).unwrap();
        assert_eq!(
            cleaned_val["permissions"]["allow"],
            serde_json::json!(["command(zsh)", "command(alpha)"])
        );

        // Preexisting, Untracked, missing-digest, legacy-without-manifest, and duplicate-rule cases
        // are all preserved conservatively!
        assert_eq!(
            patch_agy_settings_uninstall(&new_content, UninstallOwnership::Preexisting).unwrap(),
            AgyUninstallPatch::PreservedPreexisting
        );
        assert_eq!(
            patch_agy_settings_uninstall(&new_content, UninstallOwnership::Untracked).unwrap(),
            AgyUninstallPatch::PreservedUntracked
        );
        assert_eq!(
            patch_agy_settings_uninstall(
                &new_content,
                UninstallOwnership::Managed { expected_sha: None },
            )
            .unwrap(),
            AgyUninstallPatch::PreservedInsufficientEvidence
        );
        assert_eq!(
            patch_agy_settings_uninstall(&new_content, UninstallOwnership::LegacyWithoutManifest)
                .unwrap(),
            AgyUninstallPatch::PreservedInsufficientEvidence
        );
        let dup_rules = "{\"permissions\":{\"allow\":[\"command(git)\",\"command(patmat)\",\"command(patmat)\"]}}\n";
        assert_eq!(
            patch_agy_settings_uninstall(
                dup_rules,
                UninstallOwnership::Managed {
                    expected_sha: Some(&rule_sha),
                },
            )
            .unwrap(),
            AgyUninstallPatch::PreservedAmbiguousDuplicate
        );

        // Malformed JSON and wrong-typed permissions.allow are rejected cleanly
        assert!(patch_agy_settings_install(Some("{ broken json")).is_err());
        assert!(
            patch_agy_settings_install(Some(r#"{"permissions":{"allow":"not-an-array"}}"#))
                .is_err()
        );
        assert!(patch_agy_settings_install(Some(r#"{"permissions":{"allow":[123]}}"#)).is_err());
    }

    #[test]
    fn pointer_patch_preserves_h1_headings_and_user_modifications() {
        let orig = format!(
            "# Intro\n\nBefore.\n\n{LEGACY_V010_POINTER_TEXT}\n\n# Critical H1\n\nKeep me.\n\n## Later H2\n\nKeep H2.\n"
        );
        let updated = patch_pointer_install(Some(&orig), InstallOwnership::LegacyWithoutManifest);
        let PointerInstallPatch::Updated {
            new_content,
            section_sha256,
        } = updated
        else {
            panic!("expected Updated, got {updated:?}");
        };
        assert!(new_content.contains("# Intro"));
        assert!(new_content.contains("# Critical H1"));
        assert!(new_content.contains("Keep me."));
        assert!(new_content.contains("## Later H2"));
        assert!(new_content.contains("Keep H2."));
        assert!(!new_content.contains("at most 12 columns wide"));
        assert!(new_content.contains(POINTER_TEXT));

        // Custom/unrecognized ## pat&mat text (even when containing `patmat card`) must NEVER be
        // overwritten under LegacyWithoutManifest!
        let fabricated_legacy = "# Intro\n\nBefore.\n\n## pat&mat\n\nOld patmat card line.\n\n# Critical H1\n\nKeep me.\n";
        assert_eq!(
            patch_pointer_install(
                Some(fabricated_legacy),
                InstallOwnership::LegacyWithoutManifest,
            ),
            PointerInstallPatch::PreservedUserModified
        );

        // Body text mentioning `patmat card` without a `## pat&mat` heading stays Ready with no digest.
        let body_only = "# Intro\n\nRemember to run `patmat card` manually.\n";
        assert_eq!(
            patch_pointer_install(Some(body_only), InstallOwnership::LegacyWithoutManifest),
            PointerInstallPatch::Ready {
                section_sha256: None
            }
        );

        // User edits outside ## pat&mat (appending footer) -> uninstall still removes ## pat&mat cleanly!
        let with_footer = format!("{new_content}\n# Footer\n\nKeep footer.\n");
        let un = patch_pointer_uninstall(
            &with_footer,
            UninstallOwnership::Managed {
                expected_sha: Some(&section_sha256),
            },
        );
        let PointerUninstallPatch::Removed {
            new_content: cleaned,
        } = un
        else {
            panic!("expected Removed, got {un:?}");
        };
        assert!(cleaned.contains("# Intro"));
        assert!(cleaned.contains("# Critical H1"));
        assert!(cleaned.contains("# Footer"));
        assert!(!cleaned.contains("## pat&mat"));

        // User edits INSIDE ## pat&mat -> BOTH install and uninstall preserve user's edit!
        let user_custom = new_content.replace("post your card", "post your CUSTOM card");
        assert_eq!(
            patch_pointer_install(
                Some(&user_custom),
                InstallOwnership::Managed {
                    expected_sha: Some(&section_sha256),
                },
            ),
            PointerInstallPatch::PreservedUserModified
        );
        assert_eq!(
            patch_pointer_uninstall(
                &user_custom,
                UninstallOwnership::Managed {
                    expected_sha: Some(&section_sha256),
                },
            ),
            PointerUninstallPatch::PreservedUserModified
        );
        // Untracked, missing digest, and custom legacy pointer are NEVER removed!
        assert_eq!(
            patch_pointer_uninstall(&with_footer, UninstallOwnership::Untracked),
            PointerUninstallPatch::PreservedUntracked
        );
        assert_eq!(
            patch_pointer_uninstall(
                &with_footer,
                UninstallOwnership::Managed { expected_sha: None },
            ),
            PointerUninstallPatch::PreservedInsufficientEvidence
        );
        assert_eq!(
            patch_pointer_uninstall(&user_custom, UninstallOwnership::LegacyWithoutManifest),
            PointerUninstallPatch::PreservedCustomPointer
        );
        // Known Phase 1 (938b06b and v0.1.0) pointer sections DO match LegacyWithoutManifest.
        assert!(matches!(
            patch_pointer_uninstall(&with_footer, UninstallOwnership::LegacyWithoutManifest),
            PointerUninstallPatch::Removed { .. }
        ));
        let v010_doc = format!("# Top\n\n{LEGACY_V010_POINTER_TEXT}\n");
        assert!(matches!(
            patch_pointer_uninstall(&v010_doc, UninstallOwnership::LegacyWithoutManifest),
            PointerUninstallPatch::Removed { .. }
        ));
    }

    #[test]
    fn sidebar_patch_handles_default_custom_and_degraded_rows() {
        let base = "[ui]\ntheme = \"dark\"\n";
        let wrote = patch_herdr_sidebar_install(Some(base)).unwrap();
        let SidebarInstallPatch::Wrote {
            new_content,
            section_sha256,
        } = wrote
        else {
            panic!("expected Wrote");
        };
        assert!(new_content.contains("theme = \"dark\""));
        let info = inspect_herdr_sidebar(&new_content).unwrap();
        assert!(info.has_all_tokens());
        assert!(info.is_default);

        // Uninstall removes default sidebar
        let un = patch_herdr_sidebar_uninstall(
            &new_content,
            UninstallOwnership::Managed {
                expected_sha: Some(&section_sha256),
            },
        )
        .unwrap();
        let TomlUninstallPatch::Removed {
            new_content: cleaned,
        } = un
        else {
            panic!("expected Removed");
        };
        assert!(cleaned.contains("theme = \"dark\""));
        assert!(!cleaned.contains("[ui.sidebar.agents]"));

        // Untracked or missing digest preserves even default sidebar!
        assert_eq!(
            patch_herdr_sidebar_uninstall(&new_content, UninstallOwnership::Untracked).unwrap(),
            TomlUninstallPatch::PreservedUntracked
        );
        assert_eq!(
            patch_herdr_sidebar_uninstall(
                &new_content,
                UninstallOwnership::Managed { expected_sha: None },
            )
            .unwrap(),
            TomlUninstallPatch::PreservedInsufficientEvidence
        );
        // Phase 2 default sidebar does NOT match Phase 1 legacy branch when manifest is absent.
        assert_eq!(
            patch_herdr_sidebar_uninstall(&new_content, UninstallOwnership::LegacyWithoutManifest)
                .unwrap(),
            TomlUninstallPatch::PreservedCustom
        );

        // Custom sidebar missing $doing -> CustomTodo on install, PreservedCustom on uninstall
        let custom = "[ui.sidebar.agents]\nrows = [[\"state_icon\", \"$short\", \"$role\"]]\n";
        let cinfo = inspect_herdr_sidebar(custom).unwrap();
        assert_eq!(cinfo.missing_tokens(), vec!["$doing"]);
        assert_eq!(
            patch_herdr_sidebar_install(Some(custom)).unwrap(),
            SidebarInstallPatch::CustomTodo
        );
        assert_eq!(
            patch_herdr_sidebar_uninstall(
                custom,
                UninstallOwnership::Managed {
                    expected_sha: Some(&section_sha256),
                },
            )
            .unwrap(),
            TomlUninstallPatch::PreservedCustom
        );

        // Phase 2 #28: legacy Phase 1 default sidebar is detected and cleanly upgraded to include
        // `$progress` while preserving surrounding TOML; custom Phase 1 sidebars stay untouched.
        let legacy_file = format!("[ui]\ntheme = \"dark\"\n\n{LEGACY_SIDEBAR_CONFIG_TEXT}\n");
        let linfo = inspect_herdr_sidebar(&legacy_file).unwrap();
        assert!(linfo.has_all_tokens());
        assert!(!linfo.has_progress);
        assert!(linfo.is_legacy_default);
        assert!(!linfo.has_phase2_progress());
        // Phase 1 legacy default sidebar DOES match LegacyWithoutManifest uninstall.
        assert!(matches!(
            patch_herdr_sidebar_uninstall(&legacy_file, UninstallOwnership::LegacyWithoutManifest)
                .unwrap(),
            TomlUninstallPatch::Removed { .. }
        ));

        let upgraded = patch_herdr_sidebar_install(Some(&legacy_file)).unwrap();
        let SidebarInstallPatch::Wrote {
            new_content: up_content,
            ..
        } = upgraded
        else {
            panic!("expected legacy default sidebar upgrade to return Wrote");
        };
        assert!(up_content.contains("theme = \"dark\""));
        let up_info = inspect_herdr_sidebar(&up_content).unwrap();
        assert!(up_info.has_phase2_progress());
        assert!(up_info.is_default);

        // Custom sidebar with $short/$role/$doing (no $progress) is NOT overwritten on install.
        let custom_p1 = "[ui.sidebar.agents]\nrows = [[\"state_icon\", \"$short\", \"$role\", \"$doing\", \"custom\"]]\n";
        let cp1 = inspect_herdr_sidebar(custom_p1).unwrap();
        assert!(cp1.has_all_tokens());
        assert!(!cp1.has_progress);
        assert!(!cp1.is_legacy_default);
        assert!(matches!(
            patch_herdr_sidebar_install(Some(custom_p1)).unwrap(),
            SidebarInstallPatch::Ready { .. }
        ));

        // Legacy `[sidebar.agents]` table and `$patmat.*` tokens are explicitly flagged.
        let legacy_tbl = "[sidebar.agents]\nrows = [[\"$short\"]]\n";
        let lt_info = inspect_herdr_sidebar(legacy_tbl).unwrap();
        assert!(!lt_info.has_section);
        assert!(lt_info.has_legacy_sidebar_table);

        let legacy_tok = "[ui.sidebar.agents]\nrows = [[\"$short\", \"$role\", \"$doing\", \"$patmat.progress\"]]\n";
        let ltok_info = inspect_herdr_sidebar(legacy_tok).unwrap();
        assert_eq!(ltok_info.legacy_tokens, vec!["$patmat.progress"]);
        assert!(!ltok_info.has_phase2_progress());
    }

    #[test]
    fn toml_section_bounds_preserve_following_section_comments_and_hash() {
        let orig = r#"model = "gpt-5"

[mcp_servers.patmat]
command = "patmat"
args = ["mcp"]

# IMPORTANT USER COMMENT FOR SANDBOX
[sandbox_workspace_write]
writable_roots = ["/tmp"]
"#;
        // 1. Adding missing env_vars inserts INSIDE [mcp_servers.patmat], strictly BEFORE the
        //    next section's leading comment!
        let patched = patch_codex_mcp_install(Some(orig), "/bin/patmat").unwrap();
        let CodexMcpInstallPatch::UpdatedEnvVars {
            new_content,
            section_sha256,
        } = patched
        else {
            panic!("expected UpdatedEnvVars, got {patched:?}");
        };
        let env_pos = new_content.find("env_vars =").unwrap();
        let comment_pos = new_content
            .find("# IMPORTANT USER COMMENT FOR SANDBOX")
            .unwrap();
        let sandbox_pos = new_content.find("[sandbox_workspace_write]").unwrap();
        assert!(
            env_pos < comment_pos && comment_pos < sandbox_pos,
            "env_vars must appear before next section's leading comment:\n{new_content}"
        );

        // 2. Editing the next section's comment must NOT change [mcp_servers.patmat]'s section_sha256!
        let edited_comment = new_content.replace(
            "# IMPORTANT USER COMMENT FOR SANDBOX",
            "# USER EDITED COMMENT FOR SANDBOX",
        );
        let inspected = inspect_codex_mcp(&edited_comment).unwrap();
        assert_eq!(
            inspected.section_sha256.as_deref(),
            Some(section_sha256.as_str()),
            "comment above next section must not pollute [mcp_servers.patmat] digest"
        );

        // 3. Removing [mcp_servers.patmat] must preserve the comment above [sandbox_workspace_write]!
        let removed = patch_codex_mcp_uninstall(
            &edited_comment,
            UninstallOwnership::Managed {
                expected_sha: Some(&section_sha256),
            },
            &[],
        )
        .unwrap();
        let TomlUninstallPatch::Removed {
            new_content: cleaned,
        } = removed
        else {
            panic!("expected Removed, got {removed:?}");
        };
        assert!(!cleaned.contains("[mcp_servers.patmat]"));
        assert!(cleaned.contains("model = \"gpt-5\""));
        assert!(cleaned.contains("# USER EDITED COMMENT FOR SANDBOX"));
        assert!(cleaned.contains("[sandbox_workspace_write]"));
        assert!(cleaned.contains("writable_roots = [\"/tmp\"]"));
    }

    #[test]
    fn toml_accepts_repeated_array_table_subtables_and_rejects_intra_instance_dups() {
        let valid_array_subtables = r#"
[[plugins]]
name = "alpha"

[plugins.cfg]
enabled = true
retries = 3

[[plugins.items]]
id = 1

[[plugins.items]]
id = 2

[[plugins]]
name = "beta"

[plugins.cfg]
enabled = false
retries = 1

[[plugins.items]]
id = 10
"#;
        let doc = parse_toml(valid_array_subtables)
            .expect("valid TOML 1.0 repeated [[plugins]] + [plugins.cfg] must parse");
        assert_eq!(doc.sections.len(), 7);

        // Patching Codex MCP into a config containing repeated array-table sub-tables must succeed.
        let patched = patch_codex_mcp_install(Some(valid_array_subtables), "/bin/patmat")
            .expect("patching TOML with repeated array-table subtables must succeed");
        let CodexMcpInstallPatch::Wrote { new_content, .. } = patched else {
            panic!("expected Wrote");
        };
        assert!(new_content.contains("[[plugins]]"));
        assert!(new_content.contains("[plugins.cfg]"));
        assert!(new_content.contains("[mcp_servers.patmat]"));

        // Duplicate [plugins.cfg] within the SAME [[plugins]] instance MUST still be rejected!
        let intra_instance_dup = r#"
[[plugins]]
name = "alpha"

[plugins.cfg]
enabled = true

[plugins.cfg]
retries = 2
"#;
        let err = parse_toml(intra_instance_dup)
            .expect_err("duplicate subtable within the same array-table instance must fail");
        assert!(
            err.message.contains("duplicate table header"),
            "unexpected error: {err}"
        );

        // Scalar key shadowing table header prefix must also be rejected!
        assert!(parse_toml("a = 1\n[a.b]\nc = 2\n").is_err());
    }
}
