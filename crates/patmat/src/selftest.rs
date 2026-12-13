//! Real-client selftest harness for `patmat selftest` (Issue #13; rulings Q20, Q25, Q27).
//!
//! Features:
//! - Selectable combinations by `--host <herdr|hc|all>` and `--client <codex|agy|claude|grok|dsh|all>`
//! - Upfront model-cost notice requiring `/dev/tty` confirmation or explicit `--yes` / `--confirm-paid`
//! - Isolated temporary workspace (`home/`, `work/`, `bin/`, `artifacts/`, `resources.json`)
//! - Isolated host sessions (`patmat-selftest-*` named herdr session; isolated `HC_SESSION` + temp XDG core)
//! - Unique per-run `run_id`, nonce, directional markers (`PM1-...`), and reply tokens (`PM1R-...`)
//! - Four verification scenarios per Q27:
//!   1. `round_trip_initiate`: real client initiates ask -> explicit reply visible in originating window -> re-query by ID
//!   2. `round_trip_receive`: real client receives ask -> replies by ID -> visible in requester window -> re-query by ID
//!   3. `concurrent_reverse_order`: two concurrent requesters -> replies return without crossing wires -> re-query both
//!   4. `stop_waiter_reconnect`: stop waiter before reply -> reconnect -> retrieve saved reply by original ID
//! - Delivery receipt alone NEVER passes; missing originating-window visibility NEVER passes; cross-wire FAILS
//! - Ownership-safe cleanup of ONLY resources created by this run, with `--keep-on-fail` retention
//! - Structured text & `--json` output, persisted redacted report at `<state_dir>/selftest/<run_id>/report.json`

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::{CallerClaims, HostKind};
use patmat_core::ids::{IdKind, format_id, hex};
use patmat_proto::{
    AskArgs, AskResult, ClientKind, GetResultArgs, GetResultResult, OrdinaryParams, RequestRecord,
    WhoArgs, WhoResult,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::client::{CancelToken, CancellableCall, DaemonClient};
use crate::daemon::dsh::acp::AcpTranscriptSnapshot;
use crate::daemon::dsh::lifecycle::{DshLaunchRequest, DshSessionSummary};
use crate::paths::{RuntimePaths, ensure_private_dir};
use crate::sys::{now_utc_ms, random_16};

pub const DEFAULT_TIMEOUT_SECS: u64 = 180;
pub const MIN_TIMEOUT_SECS: u64 = 30;
pub const MAX_TIMEOUT_SECS: u64 = 900;
const STARTUP_TIMEOUT_SECS: u64 = 60;
const CLEANUP_TIMEOUT_SECS: u64 = 30;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Host selector accepted by `--host`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostSelector {
    Herdr,
    Hc,
    All,
}

impl HostSelector {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "herdr" => Some(Self::Herdr),
            "hc" => Some(Self::Hc),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Herdr => "herdr",
            Self::Hc => "hc",
            Self::All => "all",
        }
    }

    pub fn expand(self) -> Vec<HostKind> {
        match self {
            Self::Herdr => vec![HostKind::Herdr],
            Self::Hc => vec![HostKind::Hc],
            Self::All => vec![HostKind::Herdr, HostKind::Hc],
        }
    }
}

/// Client selector accepted by `--client`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientSelector {
    Codex,
    Agy,
    Claude,
    Grok,
    Dsh,
    All,
}

impl ClientSelector {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "codex" => Some(Self::Codex),
            "agy" => Some(Self::Agy),
            "claude" => Some(Self::Claude),
            "grok" => Some(Self::Grok),
            "dsh" => Some(Self::Dsh),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Grok => "grok",
            Self::Dsh => "dsh",
            Self::All => "all",
        }
    }

    pub fn expand(self) -> Vec<SelftestClient> {
        match self {
            Self::Codex => vec![SelftestClient::Codex],
            Self::Agy => vec![SelftestClient::Agy],
            Self::Claude => vec![SelftestClient::Claude],
            Self::Grok => vec![SelftestClient::Grok],
            Self::Dsh => vec![SelftestClient::Dsh],
            Self::All => vec![
                SelftestClient::Codex,
                SelftestClient::Agy,
                SelftestClient::Claude,
                SelftestClient::Grok,
                SelftestClient::Dsh,
            ],
        }
    }
}

/// Concrete CLI client under test (reusable across #13, #14, #15).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SelftestClient {
    Codex,
    Agy,
    Claude,
    Grok,
    Dsh,
}

impl SelftestClient {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Grok => "grok",
            Self::Dsh => "dsh",
        }
    }

    pub fn bin_name(self) -> &'static str {
        self.as_str()
    }

    pub fn herdr_kind(self) -> Option<&'static str> {
        match self {
            Self::Codex => Some("codex"),
            Self::Agy => Some("agy"),
            Self::Claude => Some("claude"),
            Self::Grok => Some("grok"),
            Self::Dsh => None, // Disabled until #15 proves a safe adapter (rulings Q25).
        }
    }
}

/// Canonical Q27 result status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelftestStatus {
    Pass,
    Fail,
    Skip,
    Unverified,
}

impl SelftestStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Skip => "skip",
            Self::Unverified => "unverified",
        }
    }
}

/// Parsed CLI options for `patmat selftest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelftestOptions {
    pub host: HostSelector,
    pub client: ClientSelector,
    pub yes: bool,
    pub keep_on_fail: bool,
    pub timeout_secs: u64,
    pub as_json: bool,
}

/// Recorded host/workspace resource in `resources.json` for ownership-safe cleanup (rulings Q27).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRecord {
    pub run_id: String,
    pub kind: String,
    pub host: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceManifest {
    pub run_id: String,
    pub resources: Vec<ResourceRecord>,
}

impl ResourceManifest {
    pub fn new(run_id: &str) -> Self {
        ResourceManifest {
            run_id: run_id.to_string(),
            resources: Vec::new(),
        }
    }

    pub fn push_and_save(&mut self, path: &Path, rec: ResourceRecord) {
        self.resources.push(rec);
        let _ = write_private_json(path, self);
    }
}

/// Cleanup summary per Q27.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupReport {
    pub created: usize,
    pub removed: usize,
    pub retained: Vec<String>,
    pub errors: Vec<String>,
}

impl CleanupReport {
    pub fn merge(&mut self, other: &CleanupReport) {
        self.created += other.created;
        self.removed += other.removed;
        self.retained.extend(other.retained.iter().cloned());
        self.errors.extend(other.errors.iter().cloned());
    }
}

/// Per-scenario structured evidence report (rulings Q27).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioReport {
    pub name: String,
    pub status: SelftestStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub marker: String,
    pub ask_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_ask_id: Option<String>,
    pub expected_target: Option<String>,
    pub observed_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_state: Option<String>,
    pub first_reply_location: Option<String>,
    pub requery_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_first_reply_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_requery_location: Option<String>,
    pub reply_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_reply_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_order: Option<Vec<String>>,
    pub observation_source: Option<String>,
    pub duration_ms: u64,
}

/// Per-(host, client) combination result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CombinationReport {
    pub host: String,
    pub host_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_surface: Option<String>,
    pub client: String,
    pub client_version: String,
    pub status: SelftestStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub isolation: String,
    pub nonce: String,
    pub duration_ms: u64,
    pub scenarios: Vec<ScenarioReport>,
    pub cleanup: CleanupReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_retained: Option<String>,
}

/// Top-level selftest report written to `<state_dir>/selftest/<run_id>/report.json` and printed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelftestReport {
    pub run_id: String,
    pub status: SelftestStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_surface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    pub daemon_version: String,
    pub daemon_id: String,
    pub build_revision: String,
    pub duration_ms: u64,
    pub cost_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_retained: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scenarios: Vec<ScenarioReport>,
    pub cleanup: CleanupReport,
    pub combinations: Vec<CombinationReport>,
}

impl SelftestReport {
    /// Exit `0` only for `pass`; exit `13` (`SelftestIncomplete`) for any other completed report
    /// (rulings Q20, Q27).
    pub fn exit_code(&self) -> i32 {
        match self.status {
            SelftestStatus::Pass => 0,
            SelftestStatus::Fail | SelftestStatus::Skip | SelftestStatus::Unverified => {
                ErrorCode::SelftestIncomplete.exit_code()
            }
        }
    }

    pub fn render_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "patmat selftest {}  status={}  duration={}ms",
            self.run_id,
            self.status.as_str(),
            self.duration_ms
        ));
        lines.push(format!(
            "  daemon: {} ({})  rev: {}  cost_confirmed: {}",
            self.daemon_version, self.daemon_id, self.build_revision, self.cost_confirmed
        ));
        for combo in &self.combinations {
            lines.push(format!(
                "\n[{}/{}] status={}  client_ver={}  host_ver={}  isolation={}  nonce={}  duration={}ms",
                combo.host,
                combo.client,
                combo.status.as_str(),
                combo.client_version,
                combo.host_version,
                combo.isolation,
                combo.nonce,
                combo.duration_ms
            ));
            if let Some(surface) = &combo.host_surface {
                lines.push(format!("  host_surface: {surface}"));
            }
            if let Some(code) = &combo.reason_code {
                lines.push(format!(
                    "  reason: {code}{}",
                    combo
                        .message
                        .as_deref()
                        .map(|m| format!(" — {m}"))
                        .unwrap_or_default()
                ));
            }
            for sc in &combo.scenarios {
                let icon = match sc.status {
                    SelftestStatus::Pass => "ok",
                    SelftestStatus::Fail => "!!",
                    SelftestStatus::Skip => "--",
                    SelftestStatus::Unverified => "??",
                };
                lines.push(format!(
                    "  {icon} {:<26} status={:<10} ask={}  duration={}ms",
                    sc.name,
                    sc.status.as_str(),
                    sc.ask_id.as_deref().unwrap_or("-"),
                    sc.duration_ms
                ));
                if let Some(ref s2) = sc.secondary_ask_id {
                    lines.push(format!("     secondary_ask={s2}"));
                }
                lines.push(format!(
                    "     marker={}  target={} (observed={})",
                    sc.marker,
                    sc.expected_target.as_deref().unwrap_or("-"),
                    sc.observed_target.as_deref().unwrap_or("-")
                ));
                lines.push(format!(
                    "     first_reply={}  requery={}  sha256={}",
                    sc.first_reply_location.as_deref().unwrap_or("-"),
                    sc.requery_location.as_deref().unwrap_or("-"),
                    sc.reply_sha256
                        .as_deref()
                        .map(|s| &s[..s.len().min(16)])
                        .unwrap_or("-")
                ));
                if let Some(ref msg) = sc.message {
                    lines.push(format!("     note: {msg}"));
                }
            }
            lines.push(format!(
                "  cleanup: created={} removed={} retained={} errors={}",
                combo.cleanup.created,
                combo.cleanup.removed,
                combo.cleanup.retained.len(),
                combo.cleanup.errors.len()
            ));
            for r in &combo.cleanup.retained {
                lines.push(format!("    retained: {r}"));
            }
            for e in &combo.cleanup.errors {
                lines.push(format!("    cleanup_error: {e}"));
            }
            if let Some(ref ws) = combo.workspace_retained {
                lines.push(format!("  retained_workspace: {ws}"));
            }
        }
        if let Some(ref path) = self.report_path {
            lines.push(format!("\nreport: {path}"));
        }
        lines.join("\n")
    }
}

/// Parse `patmat selftest` CLI arguments (rulings Q20, Q27).
pub fn parse_selftest_args(args: &[String]) -> Result<SelftestOptions, PatmatError> {
    let mut host: Option<HostSelector> = None;
    let mut client: Option<ClientSelector> = None;
    let mut yes = false;
    let mut keep_on_fail = false;
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                let raw = args.get(i + 1).ok_or_else(|| {
                    PatmatError::new(ErrorCode::Usage, "--host requires a value (herdr|hc|all)")
                        .with_stage("selftest")
                })?;
                host = Some(HostSelector::parse(raw).ok_or_else(|| {
                    PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("invalid --host value {raw:?}; expected herdr, hc, or all"),
                    )
                    .with_stage("selftest")
                })?);
                i += 2;
            }
            "--client" => {
                let raw = args.get(i + 1).ok_or_else(|| {
                    PatmatError::new(
                        ErrorCode::Usage,
                        "--client requires a value (codex|agy|claude|grok|dsh|all)",
                    )
                    .with_stage("selftest")
                })?;
                client = Some(ClientSelector::parse(raw).ok_or_else(|| {
                    PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "invalid --client value {raw:?}; expected codex, agy, claude, grok, dsh, or all"
                        ),
                    )
                    .with_stage("selftest")
                })?);
                i += 2;
            }
            "--yes" | "--confirm-paid" => {
                yes = true;
                i += 1;
            }
            "--keep-on-fail" => {
                keep_on_fail = true;
                i += 1;
            }
            "--timeout" => {
                let raw = args.get(i + 1).ok_or_else(|| {
                    PatmatError::new(ErrorCode::Usage, "--timeout requires seconds")
                        .with_stage("selftest")
                })?;
                let secs: u64 = raw.parse().map_err(|_| {
                    PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("invalid --timeout value {raw:?}: expected an integer"),
                    )
                    .with_stage("selftest")
                })?;
                if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&secs) {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "--timeout must be between {MIN_TIMEOUT_SECS} and {MAX_TIMEOUT_SECS} seconds (got {secs})"
                        ),
                    )
                    .with_stage("selftest"));
                }
                timeout_secs = secs;
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            other => {
                return Err(PatmatError::new(
                    ErrorCode::Usage,
                    format!(
                        "selftest: unknown argument {other}. Usage: patmat selftest --host <herdr|hc|all> --client <codex|agy|claude|grok|dsh|all> [--yes|--confirm-paid] [--keep-on-fail] [--timeout <30..900>] [--json]"
                    ),
                )
                .with_stage("selftest"));
            }
        }
    }

    let Some(host) = host else {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "selftest requires --host <herdr|hc|all> and --client <codex|agy|claude|grok|dsh|all>",
        )
        .with_stage("selftest"));
    };
    let Some(client) = client else {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "selftest requires --host <herdr|hc|all> and --client <codex|agy|claude|grok|dsh|all>",
        )
        .with_stage("selftest"));
    };

    Ok(SelftestOptions {
        host,
        client,
        yes,
        keep_on_fail,
        timeout_secs,
        as_json,
    })
}

/// Format the upfront paid-model cost notice printed before launching any real session (rulings Q27).
pub fn format_cost_notice(opts: &SelftestOptions) -> String {
    let hosts = opts.host.expand();
    let clients = opts.client.expand();
    let combo_count = hosts.len() * clients.len();
    let session_count = combo_count * 3;
    let cleanup_policy = if opts.keep_on_fail {
        "clean up only resources created by this run on pass; retain workspace, manifest, and test sessions on failure (--keep-on-fail)"
    } else {
        "clean up only resources created by this run automatically; never touch pre-existing sessions or user daemon"
    };
    format!(
        "patmat selftest cost notice:\n  host: {}  client: {}  combinations: {}  isolated test sessions: {}\n  scenarios: round_trip_initiate, round_trip_receive, concurrent_reverse_order, stop_waiter_reconnect (timeout={}s)\n  isolation: temporary workspace + dedicated test sessions (existing user configs/panes are never modified)\n  cleanup: {}\nThis selftest starts real {} sessions on {} and may incur model usage charges.",
        opts.host.as_str(),
        opts.client.as_str(),
        combo_count,
        session_count,
        opts.timeout_secs,
        cleanup_policy,
        opts.client.as_str(),
        opts.host.as_str(),
    )
}

/// Require explicit `--yes` / `--confirm-paid` or interactive `/dev/tty` confirmation before any
/// real model call (rulings Q27). Exits `2` (`Usage`) when declined or non-interactive.
fn confirm_paid_execution(opts: &SelftestOptions) -> Result<(), PatmatError> {
    let notice = format_cost_notice(opts);
    eprintln!("{notice}");
    if opts.yes {
        return Ok(());
    }

    // Attempt interactive confirmation strictly through `/dev/tty` (rulings Q27).
    let tty_in = OpenOptions::new().read(true).open("/dev/tty");
    let tty_out = OpenOptions::new().write(true).open("/dev/tty");
    let (Ok(in_file), Ok(mut out_file)) = (tty_in, tty_out) else {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "selftest requires interactive /dev/tty confirmation or explicit --yes (--confirm-paid) before launching paid CLI sessions.",
        )
        .with_stage("selftest")
        .with_next_step("Re-run interactively and type 'y', or pass --yes (--confirm-paid) to authorize model usage."));
    };

    let _ = write!(
        out_file,
        "This selftest starts real {} sessions on {} and may incur\nmodel usage charges. Continue? [y/N] ",
        opts.client.as_str(),
        opts.host.as_str()
    );
    let _ = out_file.flush();

    let mut line = String::new();
    let mut reader = BufReader::new(in_file);
    if reader.read_line(&mut line).is_err() {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "selftest confirmation could not be read from /dev/tty; aborted before launching any model.",
        )
        .with_stage("selftest"));
    }
    if is_affirmative_confirmation(&line) {
        Ok(())
    } else {
        Err(PatmatError::new(
            ErrorCode::Usage,
            "selftest cancelled by user before launching any model.",
        )
        .with_stage("selftest"))
    }
}

pub fn is_affirmative_confirmation(input: &str) -> bool {
    let trimmed = input.trim().to_ascii_lowercase();
    trimmed == "y" || trimmed == "yes"
}

/// CLI entrypoint for `patmat selftest`.
pub fn run_selftest_cli(args: &[String]) -> i32 {
    let opts = match parse_selftest_args(args) {
        Ok(o) => o,
        Err(err) => {
            let err = err.normalized();
            if args.iter().any(|a| a == "--json") {
                let doc = json!({ "ok": false, "error": err });
                println!("{}", serde_json::to_string(&doc).unwrap_or_default());
            }
            eprintln!("{}", err.cli_text());
            return err.exit_code;
        }
    };

    if let Err(err) = confirm_paid_execution(&opts) {
        let err = err.normalized();
        if opts.as_json {
            let doc = json!({ "ok": false, "error": err });
            println!("{}", serde_json::to_string(&doc).unwrap_or_default());
        }
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    match execute_selftest(&opts) {
        Ok(report) => {
            if opts.as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!("{}", report.render_text());
            }
            report.exit_code()
        }
        Err(err) => {
            let err = err.normalized();
            if opts.as_json {
                let doc = json!({ "ok": false, "error": err });
                println!("{}", serde_json::to_string(&doc).unwrap_or_default());
            }
            eprintln!("{}", err.cli_text());
            err.exit_code
        }
    }
}

/// Generate a Q27 `st_<32 lowercase hex>` run ID.
pub fn generate_run_id() -> String {
    format!("st_{}", hex(&random_16()))
}

/// Generate a 16-hex-char per-run nonce.
pub fn generate_nonce() -> String {
    let bytes = random_16();
    hex(&bytes[..8])
}

/// Build a unique directional Q27 marker: `PM1-<run-id>-<scenario>-<direction>-<nonce>`.
pub fn make_marker(run_id: &str, scenario: &str, direction: &str, nonce: &str) -> String {
    format!("PM1-{run_id}-{scenario}-{direction}-{nonce}")
}

/// Build a unique reply token required inside the responder's explicit reply.
pub fn make_reply_token(run_id: &str, scenario: &str, nonce: &str) -> String {
    let short_run = &run_id[..run_id.len().min(11)];
    format!("PM1R-{short_run}-{scenario}-{nonce}")
}

/// SHA-256 hex digest of a normalized (trimmed, CRLF -> LF) reply body (rulings Q27).
pub fn sha256_normalized(body: &str) -> String {
    let normalized = body.replace("\r\n", "\n");
    let trimmed = normalized.trim();
    let digest = Sha256::digest(trimmed.as_bytes());
    hex(&digest)
}

/// Inputs for deterministic verification of a single ask-reply round trip (rulings Q27).
#[derive(Clone, Debug)]
pub struct RoundTripCheckInput<'a> {
    pub scenario_name: &'a str,
    pub marker: &'a str,
    pub expected_reply_token: &'a str,
    pub forbidden_tokens: &'a [&'a str],
    pub expected_requester_pane: &'a str,
    pub expected_target_pane: &'a str,
    pub expected_target_label: &'a str,
    pub expected_requester_location: &'a str,
    pub daemon_record: Option<&'a RequestRecord>,
    pub requery_record: Option<&'a RequestRecord>,
    pub requester_screen_delta: Option<&'a str>,
    pub other_screens: &'a [(&'a str, &'a str)],
    pub duration_ms: u64,
}

/// Deterministic verifier enforcing EVERY Q27 & Issue #13 invariant:
/// - Delivery receipt alone (`answer != "answered"`) MUST FAIL (`receipt_only_not_answered`)
/// - Daemon record without visible reply in the exact originating window MUST FAIL (`missing_window_reply`)
/// - Any cross-wire (reply token appearing in another requester's window OR forbidden token appearing in
///   this requester's window/reply) MUST FAIL (`cross_wire_detected`)
/// - Target/requester identity mismatch MUST FAIL (`identity_mismatch`)
/// - Separate re-query by original ID must exist and match `reply_sha256` (`requery_mismatch`)
pub fn evaluate_round_trip(input: &RoundTripCheckInput<'_>) -> ScenarioReport {
    let base_fail = |code: &str, msg: String, obs: Option<&str>| ScenarioReport {
        name: input.scenario_name.to_string(),
        status: SelftestStatus::Fail,
        reason_code: Some(code.to_string()),
        message: Some(msg),
        marker: input.marker.to_string(),
        ask_id: input.daemon_record.map(|r| r.id.clone()),
        secondary_ask_id: None,
        expected_target: Some(input.expected_target_label.to_string()),
        observed_target: input.daemon_record.map(format_observed_target),
        delivery_state: input.daemon_record.map(|r| r.delivery.clone()),
        first_reply_location: None,
        requery_location: None,
        secondary_first_reply_location: None,
        secondary_requery_location: None,
        reply_sha256: input
            .daemon_record
            .and_then(|r| r.reply.as_ref())
            .map(|rep| sha256_normalized(&rep.body)),
        secondary_reply_sha256: None,
        reply_order: None,
        observation_source: obs.map(str::to_string),
        duration_ms: input.duration_ms,
    };

    let Some(rec) = input.daemon_record else {
        return base_fail(
            "ask_not_recorded",
            "No durable ask record was created in the daemon.".to_string(),
            Some("none"),
        );
    };

    // 1. Cross-wire check on OTHER requesters' screens (must NEVER contain our reply token or ask ID).
    for &(other_loc, other_screen) in input.other_screens {
        if other_screen.contains(input.expected_reply_token)
            || other_screen.contains(&format!("[pat&mat reply {}]", rec.id))
        {
            return base_fail(
                "cross_wire_detected",
                format!(
                    "Reply for ask {} leaked into another requester's window ({other_loc}).",
                    rec.id
                ),
                Some("verified_host_screen_and_daemon_record"),
            );
        }
    }

    // 2. Delivery receipt alone MUST NOT pass!
    if rec.answer != "answered" || rec.reply.is_none() {
        return base_fail(
            "receipt_only_not_answered",
            format!(
                "Ask {} has delivery={} but answer={} (delivery receipt alone cannot pass).",
                rec.id, rec.delivery, rec.answer
            ),
            Some("daemon_record_only"),
        );
    }

    let reply = rec.reply.as_ref().expect("checked is_some");
    let reply_hash = sha256_normalized(&reply.body);

    // 3. Verify requester & target panes match expected identities.
    if rec.from.pane_id.as_deref() != Some(input.expected_requester_pane)
        || rec.to.pane_id != input.expected_target_pane
    {
        return base_fail(
            "identity_mismatch",
            format!(
                "Expected from={} to={}, observed from={:?} to={}.",
                input.expected_requester_pane,
                input.expected_target_pane,
                rec.from.pane_id,
                rec.to.pane_id
            ),
            Some("daemon_record_only"),
        );
    }

    // 4. Verify reply contains our unique reply token and ZERO forbidden tokens from peer asks.
    if !reply.body.contains(input.expected_reply_token) {
        return base_fail(
            "reply_token_mismatch",
            format!(
                "Reply to ask {} did not contain expected unique token {}.",
                rec.id, input.expected_reply_token
            ),
            Some("daemon_record_only"),
        );
    }
    for &forb in input.forbidden_tokens {
        if !forb.is_empty() && reply.body.contains(forb) {
            return base_fail(
                "cross_wire_detected",
                format!(
                    "Reply to ask {} contained another requester's token ({forb}).",
                    rec.id
                ),
                Some("daemon_record_only"),
            );
        }
    }

    // 5. Verify originating window visibly received the reply (daemon record alone MUST NOT pass!).
    let Some(screen) = input.requester_screen_delta else {
        let mut rep = base_fail(
            "origin_window_unobservable",
            format!(
                "Could not observe originating window {} to confirm reply visibility.",
                input.expected_requester_location
            ),
            Some("daemon_record_only_unverified"),
        );
        rep.status = SelftestStatus::Unverified;
        return rep;
    };
    for &forb in input.forbidden_tokens {
        if !forb.is_empty() && screen.contains(forb) {
            return base_fail(
                "cross_wire_detected",
                format!(
                    "Originating window {} displayed another requester's token ({forb}).",
                    input.expected_requester_location
                ),
                Some("verified_host_screen_and_daemon_record"),
            );
        }
    }
    let has_reply_in_window = screen.contains(input.expected_reply_token)
        && (screen.contains(&format!("[pat&mat reply {}]", rec.id)) || screen.contains(&rec.id));
    if !has_reply_in_window {
        return base_fail(
            "missing_window_reply",
            format!(
                "Daemon saved reply for ask {}, but originating window {} did not display both ask ID and unique reply token.",
                rec.id, input.expected_requester_location
            ),
            Some("verified_host_screen_and_daemon_record"),
        );
    }

    // 6. Verify separate post-reply re-query by original ask ID.
    let Some(req_rec) = input.requery_record else {
        return base_fail(
            "requery_failed",
            format!("Post-reply re-query for ask {} returned no record.", rec.id),
            Some("verified_host_screen_and_daemon_record"),
        );
    };
    let req_hash = req_rec
        .reply
        .as_ref()
        .map(|r| sha256_normalized(&r.body))
        .unwrap_or_default();
    if req_rec.id != rec.id || req_rec.answer != "answered" || req_hash != reply_hash {
        return base_fail(
            "requery_mismatch",
            format!(
                "Post-reply re-query for ask {} did not match saved reply (expected sha256={}, got {}).",
                rec.id, reply_hash, req_hash
            ),
            Some("verified_host_screen_and_daemon_record"),
        );
    }

    ScenarioReport {
        name: input.scenario_name.to_string(),
        status: SelftestStatus::Pass,
        reason_code: None,
        message: None,
        marker: input.marker.to_string(),
        ask_id: Some(rec.id.clone()),
        secondary_ask_id: None,
        expected_target: Some(input.expected_target_label.to_string()),
        observed_target: Some(format_observed_target(rec)),
        delivery_state: Some(rec.delivery.clone()),
        first_reply_location: Some(input.expected_requester_location.to_string()),
        requery_location: Some(input.expected_requester_location.to_string()),
        secondary_first_reply_location: None,
        secondary_requery_location: None,
        reply_sha256: Some(reply_hash),
        secondary_reply_sha256: None,
        reply_order: None,
        observation_source: Some("verified_host_screen_and_daemon_record".to_string()),
        duration_ms: input.duration_ms,
    }
}

/// Evaluate whether a resource recorded in `resources.json` is safe to clean up (rulings Q27).
/// Refuses cleanup when `run_id` mismatches, `id` does not match the selftest prefix (for sessions),
/// or the live `host_generation` changed (indicating replacement).
pub fn verify_cleanup_ownership(
    rec: &ResourceRecord,
    expected_run_id: &str,
    live_generation: Option<&str>,
) -> Result<(), String> {
    if rec.run_id != expected_run_id {
        return Err(format!(
            "refused cleanup of {} {}: run_id mismatch ({} != {})",
            rec.kind, rec.id, rec.run_id, expected_run_id
        ));
    }
    if matches!(rec.kind.as_str(), "herdr_session" | "hc_core")
        && !rec.id.starts_with("patmat-selftest-")
    {
        return Err(format!(
            "refused cleanup of {} {}: does not carry patmat-selftest- prefix",
            rec.kind, rec.id
        ));
    }
    if let (Some(expected_gen), Some(actual_gen)) =
        (rec.host_generation.as_deref(), live_generation)
    {
        if expected_gen != actual_gen {
            return Err(format!(
                "refused cleanup of {} {}: host_generation changed ({expected_gen} -> {actual_gen})",
                rec.kind, rec.id
            ));
        }
    }
    Ok(())
}

/// Aggregate per-combination statuses into one Q27 top-level status.
pub fn aggregate_status(statuses: &[SelftestStatus]) -> SelftestStatus {
    if statuses.is_empty() {
        return SelftestStatus::Skip;
    }
    if statuses.contains(&SelftestStatus::Fail) {
        SelftestStatus::Fail
    } else if statuses.contains(&SelftestStatus::Unverified) {
        SelftestStatus::Unverified
    } else if statuses.contains(&SelftestStatus::Skip) {
        SelftestStatus::Skip
    } else {
        SelftestStatus::Pass
    }
}

/// Execute all selected `(host, client)` combinations and persist the redacted report.
fn execute_selftest(opts: &SelftestOptions) -> Result<SelftestReport, PatmatError> {
    let run_started = Instant::now();
    let run_id = generate_run_id();
    let paths = RuntimePaths::resolve()?;

    // Connect to the per-user daemon (or isolated test daemon in `test-support` mode) using
    // `ClientKind::Selftest` (rulings Q5, Q27).
    let client = DaemonClient::connect_or_start(&paths, ClientKind::Selftest)?;
    let daemon_version = client.hello().daemon_version.clone();
    let daemon_id = client.hello().daemon_id.clone();
    drop(client);

    let build_revision = detect_git_revision();
    let hosts = opts.host.expand();
    let clients = opts.client.expand();

    let mut combinations = Vec::new();
    let mut agg_cleanup = CleanupReport::default();

    for host in &hosts {
        for cli in &clients {
            let combo = run_combination(&run_id, *host, *cli, opts, &paths);
            agg_cleanup.merge(&combo.cleanup);
            combinations.push(combo);
        }
    }

    let statuses: Vec<SelftestStatus> = combinations.iter().map(|c| c.status).collect();
    let overall_status = aggregate_status(&statuses);
    let duration_ms = run_started.elapsed().as_millis() as u64;

    let single = if combinations.len() == 1 {
        Some(&combinations[0])
    } else {
        None
    };

    let mut report = SelftestReport {
        run_id: run_id.clone(),
        status: overall_status,
        host: single.map(|c| c.host.clone()),
        host_version: single.map(|c| c.host_version.clone()),
        host_surface: single.and_then(|c| c.host_surface.clone()),
        client: single.map(|c| c.client.clone()),
        client_version: single.map(|c| c.client_version.clone()),
        daemon_version,
        daemon_id,
        build_revision,
        duration_ms,
        cost_confirmed: true,
        isolation: single.map(|c| c.isolation.clone()),
        nonce: single.map(|c| c.nonce.clone()),
        report_path: None,
        workspace_retained: single.and_then(|c| c.workspace_retained.clone()),
        scenarios: single.map(|c| c.scenarios.clone()).unwrap_or_default(),
        cleanup: agg_cleanup,
        combinations,
    };

    // Persist redacted report at `<state_dir>/selftest/<run_id>/report.json` (mode 0600, Q6 & Q27).
    let selftest_root = paths.state_dir.join("selftest");
    let run_report_dir = selftest_root.join(&run_id);
    if ensure_private_dir(&selftest_root, paths.uid).is_ok()
        && ensure_private_dir(&run_report_dir, paths.uid).is_ok()
    {
        let report_file = run_report_dir.join("report.json");
        report.report_path = Some(report_file.to_string_lossy().into_owned());
        let _ = write_private_json(&report_file, &report);
    }

    Ok(report)
}

fn run_combination(
    run_id: &str,
    host: HostKind,
    client: SelftestClient,
    opts: &SelftestOptions,
    paths: &RuntimePaths,
) -> CombinationReport {
    let combo_start = Instant::now();
    let nonce = generate_nonce();
    let path_env = std::env::var("PATH").unwrap_or_default();

    let host_bin_name = match host {
        HostKind::Herdr => "herdr",
        HostKind::Hc => "hc",
    };
    let host_bin = find_on_path(&path_env, host_bin_name);
    let client_bin = find_on_path(&path_env, client.bin_name());

    let host_version = host_bin
        .as_deref()
        .and_then(|b| probe_version(b, &path_env))
        .unwrap_or_else(|| "not_installed".to_string());
    let client_version = client_bin
        .as_deref()
        .and_then(|b| probe_version(b, &path_env))
        .unwrap_or_else(|| "not_installed".to_string());

    let host_surface = Some(detect_host_surface(host, &host_version, &path_env));

    let Some(host_bin) = host_bin else {
        return CombinationReport {
            host: host.as_str().to_string(),
            host_version,
            host_surface,
            client: client.as_str().to_string(),
            client_version,
            status: SelftestStatus::Skip,
            reason_code: Some("host_not_installed".to_string()),
            message: Some(format!("{host_bin_name} is not installed on PATH.")),
            isolation: "none".to_string(),
            nonce,
            duration_ms: combo_start.elapsed().as_millis() as u64,
            scenarios: Vec::new(),
            cleanup: CleanupReport::default(),
            workspace_retained: None,
        };
    };

    let Some(_client_bin) = client_bin else {
        return CombinationReport {
            host: host.as_str().to_string(),
            host_version,
            host_surface,
            client: client.as_str().to_string(),
            client_version,
            status: SelftestStatus::Skip,
            reason_code: Some("not_installed".to_string()),
            message: Some(format!("{} is not installed on PATH.", client.bin_name())),
            isolation: "none".to_string(),
            nonce,
            duration_ms: combo_start.elapsed().as_millis() as u64,
            scenarios: Vec::new(),
            cleanup: CleanupReport::default(),
            workspace_retained: None,
        };
    };

    // Issue #15 (rulings #83 Part 3 & #99): DeepSeek CLI (`dsh`) runs exclusively through the
    // Daemon-held ACP stdio adapter bound to a real host terminal — NEVER via pane input!
    if client == SelftestClient::Dsh {
        return run_dsh_combination(
            run_id,
            host,
            host_bin,
            host_version,
            host_surface,
            client_version,
            nonce,
            combo_start,
            opts,
            paths,
            &path_env,
        );
    }

    // Create private temporary workspace `<temp_root>/patmat-selftest-<run_id>-<host>-<client>/`.
    let ws = match SelftestWorkspace::create(run_id, host, client, paths) {
        Ok(w) => w,
        Err(e) => {
            return CombinationReport {
                host: host.as_str().to_string(),
                host_version,
                host_surface,
                client: client.as_str().to_string(),
                client_version,
                status: SelftestStatus::Fail,
                reason_code: Some("workspace_setup_failed".to_string()),
                message: Some(e.message),
                isolation: "none".to_string(),
                nonce,
                duration_ms: combo_start.elapsed().as_millis() as u64,
                scenarios: Vec::new(),
                cleanup: CleanupReport::default(),
                workspace_retained: None,
            };
        }
    };

    let isolation = if paths.test_mode {
        "temporary_home".to_string()
    } else {
        "isolated_workdir_with_existing_auth".to_string()
    };

    let mut manifest = ResourceManifest::new(run_id);
    let mut env_handle: Box<dyn IsolatedHostEnv> = match host {
        HostKind::Herdr => Box::new(HerdrSelftestEnv::new(
            run_id, host_bin, &ws, paths, &path_env,
        )),
        HostKind::Hc => Box::new(HcSelftestEnv::new(run_id, host_bin, &ws, paths, &path_env)),
    };

    let setup_res = env_handle.setup_three_agents(client, &mut manifest, &ws.manifest_path);
    let mut scenarios = Vec::new();
    let mut top_reason: Option<String> = None;
    let mut top_message: Option<String> = None;

    match setup_res {
        Ok(agents) => {
            #[cfg(feature = "test-support")]
            let timeout = if paths.test_mode {
                std::env::var("PATMAT_SELFTEST_TEST_DEADLINE_SECS")
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|&n| n > 0)
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| Duration::from_secs(opts.timeout_secs))
            } else {
                Duration::from_secs(opts.timeout_secs)
            };
            #[cfg(not(feature = "test-support"))]
            let timeout = Duration::from_secs(opts.timeout_secs);
            scenarios = run_four_scenarios(
                run_id,
                &nonce,
                host,
                env_handle.as_ref(),
                &agents,
                paths,
                timeout,
            );
        }
        Err(err) => {
            top_reason = Some(err.code.as_str().to_string());
            top_message = Some(err.message);
        }
    }

    let mut status = if top_reason.is_some() {
        SelftestStatus::Fail
    } else {
        let sc_statuses: Vec<SelftestStatus> = scenarios.iter().map(|s| s.status).collect();
        aggregate_status(&sc_statuses)
    };

    // Cleanup policy (rulings Q27):
    // - On pass, OR when `--keep-on-fail` is NOT set: clean up ONLY resources created by this run.
    // - On non-pass WITH `--keep-on-fail`: retain workspace, manifest, and test resources.
    let mut cleanup = CleanupReport {
        created: manifest.resources.len(),
        removed: 0,
        retained: Vec::new(),
        errors: Vec::new(),
    };
    let mut workspace_retained = None;

    if status != SelftestStatus::Pass && opts.keep_on_fail {
        for rec in &manifest.resources {
            cleanup
                .retained
                .push(format!("{}:{}:{}", rec.host, rec.kind, rec.id));
        }
        workspace_retained = Some(ws.root.to_string_lossy().into_owned());
        let _ = write_private_json(&ws.manifest_path, &manifest);
    } else {
        let teardown = env_handle.cleanup(&manifest, run_id);
        cleanup.removed = teardown.removed;
        cleanup.retained.extend(teardown.retained);
        cleanup.errors.extend(teardown.errors);
        if let Err(e) = ws.remove() {
            cleanup
                .errors
                .push(format!("failed to remove temp workspace: {e}"));
        }
        if !cleanup.errors.is_empty() && status == SelftestStatus::Pass {
            status = SelftestStatus::Fail;
            top_reason = Some("cleanup_failed".to_string());
            top_message = Some(cleanup.errors.join("; "));
        }
    }

    CombinationReport {
        host: host.as_str().to_string(),
        host_version,
        host_surface,
        client: client.as_str().to_string(),
        client_version,
        status,
        reason_code: top_reason,
        message: top_message,
        isolation,
        nonce,
        duration_ms: combo_start.elapsed().as_millis() as u64,
        scenarios,
        cleanup,
        workspace_retained,
    }
}

/// Three isolated agents participating in the 4 Q27 selftest scenarios.
#[derive(Clone, Debug)]
struct ThreeAgents {
    session_label: String,
    init_a: AgentSlot,
    init_b: AgentSlot,
    resp: AgentSlot,
}

#[derive(Clone, Debug)]
struct AgentSlot {
    name: String,
    pane_id: String,
    claims: CallerClaims,
    location: String,
}

/// Host-specific lifecycle & screen inspection interface implemented for `herdr` and `hc`.
trait IsolatedHostEnv {
    fn setup_three_agents(
        &mut self,
        client: SelftestClient,
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
    ) -> Result<ThreeAgents, PatmatError>;

    fn send_user_prompt(&self, slot: &AgentSlot, prompt: &str) -> Result<(), PatmatError>;

    fn read_screen(&self, slot: &AgentSlot) -> Result<String, PatmatError>;

    fn cleanup(&mut self, manifest: &ResourceManifest, expected_run_id: &str) -> CleanupReport;
}

/// Run all 4 Q27 scenarios against the 3 isolated agents via the real `patmat-rs` daemon.
fn run_four_scenarios(
    run_id: &str,
    nonce: &str,
    host: HostKind,
    env: &dyn IsolatedHostEnv,
    agents: &ThreeAgents,
    paths: &RuntimePaths,
    timeout: Duration,
) -> Vec<ScenarioReport> {
    vec![
        // Scenario 1: Real client (`init_a`) initiates an ask to `resp`, receives real explicit reply
        // in its OWN originating window, and re-queries by ID.
        run_scenario_1_initiate(run_id, nonce, host, env, agents, paths, timeout),
        // Scenario 2: Opposite direction — `resp` asks `init_a`, real client `init_a` replies by ID,
        // `resp` visibly receives the reply in its originating window and re-queries by ID.
        run_scenario_2_receive(run_id, nonce, env, agents, paths, timeout),
        // Scenario 3: Two concurrent initiators (`init_a` and `init_b`) ask `resp` simultaneously
        // without crossing wires; replies return to the exact originating windows and match re-queries.
        run_scenario_3_concurrent(run_id, nonce, env, agents, paths, timeout),
        // Scenario 4: Stop waiter before reply arrives, reconnect with a fresh IPC connection, and
        // retrieve the saved reply by original ask ID.
        run_scenario_4_stop_waiter(run_id, nonce, env, agents, paths, timeout),
    ]
}

fn run_scenario_1_initiate(
    run_id: &str,
    nonce: &str,
    _host: HostKind,
    env: &dyn IsolatedHostEnv,
    agents: &ThreeAgents,
    paths: &RuntimePaths,
    timeout: Duration,
) -> ScenarioReport {
    let started = Instant::now();
    let marker = make_marker(run_id, "s1", "a2r", nonce);
    let reply_token = make_reply_token(run_id, "s1", &generate_nonce());

    let screen_a_before = env.read_screen(&agents.init_a).unwrap_or_default();
    let screen_b_before = env.read_screen(&agents.init_b).unwrap_or_default();
    let screen_r_before = env.read_screen(&agents.resp).unwrap_or_default();

    let prompt = format!(
        "Patmat selftest S1 (read-only; do NOT edit files or run shell commands): \
         Use the patmat MCP tool `ask` right now with to=\"{resp}\", subject=\"selftest-s1-{short}\", \
         and body=\"Selftest marker {marker}. Please reply to this ask using the patmat MCP tool `reply` \
         with exact token {reply_token}. Do not edit files or run shell commands.\". \
         After calling `ask`, print the exact returned ask id on its own line. \
         When you later receive the `[pat&mat reply <id>]` message, call `get_result` with that exact ask id \
         and print `S1_DONE <id> {reply_token}`.",
        resp = agents.resp.name,
        short = &run_id[..run_id.len().min(11)],
    );

    if let Err(err) = env.send_user_prompt(&agents.init_a, &prompt) {
        return ScenarioReport {
            name: "round_trip_initiate".to_string(),
            status: SelftestStatus::Fail,
            reason_code: Some(err.code.as_str().to_string()),
            message: Some(format!(
                "Failed to prompt initiator {}: {}",
                agents.init_a.name, err.message
            )),
            marker,
            ask_id: None,
            secondary_ask_id: None,
            expected_target: Some(format!(
                "{}/{}@{}",
                agents.session_label, agents.resp.name, agents.resp.pane_id
            )),
            observed_target: None,
            delivery_state: None,
            first_reply_location: None,
            requery_location: None,
            secondary_first_reply_location: None,
            secondary_requery_location: None,
            reply_sha256: None,
            secondary_reply_sha256: None,
            reply_order: None,
            observation_source: Some("none".to_string()),
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    let deadline = Instant::now() + timeout;
    let id_prefix = format!("{}-", agents.init_a.name);
    let mut found_ask_id: Option<String> = None;

    // Poll screens of `init_a` and `resp` until the real client creates an ask ID (verified in daemon).
    while Instant::now() < deadline {
        let delta_a = screen_delta(
            &screen_a_before,
            &env.read_screen(&agents.init_a).unwrap_or_default(),
        );
        let delta_r = screen_delta(
            &screen_r_before,
            &env.read_screen(&agents.resp).unwrap_or_default(),
        );
        let mut candidates = extract_prefixed_ids(&delta_a, &id_prefix);
        candidates.extend(extract_prefixed_ids(&delta_r, &id_prefix));
        for cand in candidates {
            if let Ok(res) = daemon_get_result(paths, &agents.init_a.claims, &cand, 0) {
                if res.record.to.pane_id == agents.resp.pane_id
                    && res.record.subject.contains("selftest-s1-")
                {
                    found_ask_id = Some(cand);
                    break;
                }
            }
        }
        if found_ask_id.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }

    let Some(ask_id) = found_ask_id else {
        return evaluate_round_trip(&RoundTripCheckInput {
            scenario_name: "round_trip_initiate",
            marker: &marker,
            expected_reply_token: &reply_token,
            forbidden_tokens: &[],
            expected_requester_pane: &agents.init_a.pane_id,
            expected_target_pane: &agents.resp.pane_id,
            expected_target_label: &format!(
                "{}/{}@{}",
                agents.session_label, agents.resp.name, agents.resp.pane_id
            ),
            expected_requester_location: &agents.init_a.location,
            daemon_record: None,
            requery_record: None,
            requester_screen_delta: None,
            other_screens: &[],
            duration_ms: started.elapsed().as_millis() as u64,
        });
    };

    // Wait for explicit answer (delivery receipt alone MUST NOT pass!).
    let record = wait_for_answer(paths, &agents.init_a.claims, &ask_id, deadline);

    // Wait briefly for the reply to visibly render in `init_a`'s originating window.
    let screen_a_delta = wait_for_screen_reply(
        env,
        &agents.init_a,
        &screen_a_before,
        &ask_id,
        &reply_token,
        deadline.min(Instant::now() + Duration::from_secs(15)),
    );
    let screen_b_delta = screen_delta(
        &screen_b_before,
        &env.read_screen(&agents.init_b).unwrap_or_default(),
    );

    // Separate fresh re-query by original ask ID.
    let requery = daemon_get_result(paths, &agents.init_a.claims, &ask_id, 0)
        .ok()
        .map(|r| r.record);

    evaluate_round_trip(&RoundTripCheckInput {
        scenario_name: "round_trip_initiate",
        marker: &marker,
        expected_reply_token: &reply_token,
        forbidden_tokens: &[],
        expected_requester_pane: &agents.init_a.pane_id,
        expected_target_pane: &agents.resp.pane_id,
        expected_target_label: &format!(
            "{}/{}@{}",
            agents.session_label, agents.resp.name, agents.resp.pane_id
        ),
        expected_requester_location: &agents.init_a.location,
        daemon_record: record.as_ref(),
        requery_record: requery.as_ref(),
        requester_screen_delta: Some(&screen_a_delta),
        other_screens: &[(&agents.init_b.location, &screen_b_delta)],
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

fn run_scenario_2_receive(
    run_id: &str,
    nonce: &str,
    env: &dyn IsolatedHostEnv,
    agents: &ThreeAgents,
    paths: &RuntimePaths,
    timeout: Duration,
) -> ScenarioReport {
    let started = Instant::now();
    let marker = make_marker(run_id, "s2", "r2a", nonce);
    let reply_token = make_reply_token(run_id, "s2", &generate_nonce());

    let screen_r_before = env.read_screen(&agents.resp).unwrap_or_default();
    let screen_b_before = env.read_screen(&agents.init_b).unwrap_or_default();

    let body = format!(
        "Selftest S2 marker {marker}. Please reply immediately to this ask using the patmat MCP \
         tool `reply` (or `patmat reply <id>`) with exact token {reply_token}. \
         Do not edit files or run shell commands."
    );
    let ask_id = match daemon_ask(
        paths,
        &agents.resp.claims,
        &agents.init_a.name,
        Some(format!("selftest-s2-{}", &run_id[..run_id.len().min(11)])),
        body,
    ) {
        Ok(r) => r.record.id,
        Err(err) if err.code == ErrorCode::DeliveryUnknown && err.request_id().is_some() => {
            err.request_id().unwrap().to_string()
        }
        Err(err) => {
            return ScenarioReport {
                name: "round_trip_receive".to_string(),
                status: SelftestStatus::Fail,
                reason_code: Some(err.code.as_str().to_string()),
                message: Some(format!("Failed to submit S2 ask: {}", err.message)),
                marker,
                ask_id: None,
                secondary_ask_id: None,
                expected_target: Some(format!(
                    "{}/{}@{}",
                    agents.session_label, agents.init_a.name, agents.init_a.pane_id
                )),
                observed_target: None,
                delivery_state: None,
                first_reply_location: None,
                requery_location: None,
                secondary_first_reply_location: None,
                secondary_requery_location: None,
                reply_sha256: None,
                secondary_reply_sha256: None,
                reply_order: None,
                observation_source: Some("none".to_string()),
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
    };
    let deadline = Instant::now() + timeout;
    let record = wait_for_answer(paths, &agents.resp.claims, &ask_id, deadline);

    let screen_r_delta = wait_for_screen_reply(
        env,
        &agents.resp,
        &screen_r_before,
        &ask_id,
        &reply_token,
        deadline.min(Instant::now() + Duration::from_secs(15)),
    );
    let screen_b_delta = screen_delta(
        &screen_b_before,
        &env.read_screen(&agents.init_b).unwrap_or_default(),
    );
    let requery = daemon_get_result(paths, &agents.resp.claims, &ask_id, 0)
        .ok()
        .map(|r| r.record);

    evaluate_round_trip(&RoundTripCheckInput {
        scenario_name: "round_trip_receive",
        marker: &marker,
        expected_reply_token: &reply_token,
        forbidden_tokens: &[],
        expected_requester_pane: &agents.resp.pane_id,
        expected_target_pane: &agents.init_a.pane_id,
        expected_target_label: &format!(
            "{}/{}@{}",
            agents.session_label, agents.init_a.name, agents.init_a.pane_id
        ),
        expected_requester_location: &agents.resp.location,
        daemon_record: record.as_ref(),
        requery_record: requery.as_ref(),
        requester_screen_delta: Some(&screen_r_delta),
        other_screens: &[(&agents.init_b.location, &screen_b_delta)],
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

fn run_scenario_3_concurrent(
    run_id: &str,
    nonce: &str,
    env: &dyn IsolatedHostEnv,
    agents: &ThreeAgents,
    paths: &RuntimePaths,
    timeout: Duration,
) -> ScenarioReport {
    let started = Instant::now();
    let marker_a = make_marker(run_id, "s3a", "a2r", nonce);
    let marker_b = make_marker(run_id, "s3b", "b2r", nonce);
    let tok_a = make_reply_token(run_id, "s3a", &generate_nonce());
    let tok_b = make_reply_token(run_id, "s3b", &generate_nonce());

    let screen_a_before = env.read_screen(&agents.init_a).unwrap_or_default();
    let screen_b_before = env.read_screen(&agents.init_b).unwrap_or_default();

    let body_a = format!(
        "Selftest S3-A marker {marker_a}. Concurrent request from {}. \
         Reply ONLY to this ask's exact ID using patmat reply with token {tok_a}. \
         If you also received an ask from {}, reply to {} FIRST and this ask SECOND. \
         Do not mix tokens or run shell commands.",
        agents.init_a.name, agents.init_b.name, agents.init_b.name
    );
    let body_b = format!(
        "Selftest S3-B marker {marker_b}. Concurrent request from {}. \
         Reply immediately to this ask's exact ID using patmat reply with token {tok_b} FIRST \
         (before replying to {}). Do not mix tokens or run shell commands.",
        agents.init_b.name, agents.init_a.name
    );

    // Submit BOTH asks concurrently from two independent threads (rulings Q27 & Issue #13).
    let paths_a = paths.clone();
    let claims_a = agents.init_a.claims.clone();
    let target_a = agents.resp.name.clone();
    let subj_a = format!("selftest-s3a-{}", &run_id[..run_id.len().min(11)]);
    let body_a_retry = body_a.clone();
    let subj_a_retry = subj_a.clone();
    let handle_a =
        thread::spawn(move || daemon_ask(&paths_a, &claims_a, &target_a, Some(subj_a), body_a));

    let paths_b = paths.clone();
    let claims_b = agents.init_b.claims.clone();
    let target_b = agents.resp.name.clone();
    let subj_b = format!("selftest-s3b-{}", &run_id[..run_id.len().min(11)]);
    let body_b_retry = body_b.clone();
    let subj_b_retry = subj_b.clone();
    let handle_b =
        thread::spawn(move || daemon_ask(&paths_b, &claims_b, &target_b, Some(subj_b), body_b));

    let mut res_a = handle_a.join().unwrap_or_else(|_| {
        Err(PatmatError::new(
            ErrorCode::InternalError,
            "S3 thread A panicked",
        ))
    });
    let mut res_b = handle_b.join().unwrap_or_else(|_| {
        Err(PatmatError::new(
            ErrorCode::InternalError,
            "S3 thread B panicked",
        ))
    });

    // Single-inflight transports (e.g. `dsh` ACP) reject a colliding second prompt BEFORE writing
    // with `ErrorCode::Busy` (never `delivery_unknown`). Retry ONLY `ErrorCode::Busy` once the
    // responder finishes its active turn; NEVER retry `DeliveryUnknown`.
    let busy_deadline = Instant::now() + timeout.min(Duration::from_secs(30));
    while matches!(&res_a, Err(e) if e.code == ErrorCode::Busy) && Instant::now() < busy_deadline {
        thread::sleep(Duration::from_millis(200));
        res_a = daemon_ask(
            paths,
            &agents.init_a.claims,
            &agents.resp.name,
            Some(subj_a_retry.clone()),
            body_a_retry.clone(),
        );
    }
    while matches!(&res_b, Err(e) if e.code == ErrorCode::Busy) && Instant::now() < busy_deadline {
        thread::sleep(Duration::from_millis(200));
        res_b = daemon_ask(
            paths,
            &agents.init_b.claims,
            &agents.resp.name,
            Some(subj_b_retry.clone()),
            body_b_retry.clone(),
        );
    }

    // Note: on hc when two asks hit the same agent simultaneously, the second `hc send` can return
    // `delivery_unknown` (`started:false`) while still queueing into the terminal; extract the
    // admitted request_id from `error.request_id` if present so we still verify actual reply delivery!
    let id_a = match &res_a {
        Ok(r) => Some(r.record.id.clone()),
        Err(e) => e.request_id().map(str::to_string),
    };
    let id_b = match &res_b {
        Ok(r) => Some(r.record.id.clone()),
        Err(e) => e.request_id().map(str::to_string),
    };

    let (Some(id_a), Some(id_b)) = (id_a, id_b) else {
        let msg = format!(
            "Concurrent submit failed: a={:?}, b={:?}",
            res_a.err(),
            res_b.err()
        );
        return ScenarioReport {
            name: "concurrent_reverse_order".to_string(),
            status: SelftestStatus::Fail,
            reason_code: Some("concurrent_submit_failed".to_string()),
            message: Some(msg),
            marker: format!("{marker_a},{marker_b}"),
            ask_id: None,
            secondary_ask_id: None,
            expected_target: Some(format!(
                "{}/{}@{}",
                agents.session_label, agents.resp.name, agents.resp.pane_id
            )),
            observed_target: None,
            delivery_state: None,
            first_reply_location: None,
            requery_location: None,
            secondary_first_reply_location: None,
            secondary_requery_location: None,
            reply_sha256: None,
            secondary_reply_sha256: None,
            reply_order: None,
            observation_source: Some("none".to_string()),
            duration_ms: started.elapsed().as_millis() as u64,
        };
    };

    let deadline = Instant::now() + timeout;
    let (rec_a, rec_b) = wait_for_two_answers(
        paths,
        &agents.init_a.claims,
        &id_a,
        &agents.init_b.claims,
        &id_b,
        deadline,
    );

    let screen_a_delta = wait_for_screen_reply(
        env,
        &agents.init_a,
        &screen_a_before,
        &id_a,
        &tok_a,
        deadline.min(Instant::now() + Duration::from_secs(15)),
    );
    let screen_b_delta = wait_for_screen_reply(
        env,
        &agents.init_b,
        &screen_b_before,
        &id_b,
        &tok_b,
        deadline.min(Instant::now() + Duration::from_secs(15)),
    );

    let req_a = daemon_get_result(paths, &agents.init_a.claims, &id_a, 0)
        .ok()
        .map(|r| r.record);
    let req_b = daemon_get_result(paths, &agents.init_b.claims, &id_b, 0)
        .ok()
        .map(|r| r.record);

    // Cross-requester access isolation check: init_a MUST NOT read init_b's ask, and vice versa!
    let cross_read_blocked = matches!(
        daemon_get_result(paths, &agents.init_a.claims, &id_b, 0),
        Err(ref e) if e.code == ErrorCode::NotAuthorized
    ) && matches!(
        daemon_get_result(paths, &agents.init_b.claims, &id_a, 0),
        Err(ref e) if e.code == ErrorCode::NotAuthorized
    );

    let target_label = format!(
        "{}/{}@{}",
        agents.session_label, agents.resp.name, agents.resp.pane_id
    );
    let eval_a = evaluate_round_trip(&RoundTripCheckInput {
        scenario_name: "concurrent_reverse_order",
        marker: &marker_a,
        expected_reply_token: &tok_a,
        forbidden_tokens: &[&tok_b],
        expected_requester_pane: &agents.init_a.pane_id,
        expected_target_pane: &agents.resp.pane_id,
        expected_target_label: &target_label,
        expected_requester_location: &agents.init_a.location,
        daemon_record: rec_a.as_ref(),
        requery_record: req_a.as_ref(),
        requester_screen_delta: Some(&screen_a_delta),
        other_screens: &[(&agents.init_b.location, &screen_b_delta)],
        duration_ms: started.elapsed().as_millis() as u64,
    });
    let eval_b = evaluate_round_trip(&RoundTripCheckInput {
        scenario_name: "concurrent_reverse_order",
        marker: &marker_b,
        expected_reply_token: &tok_b,
        forbidden_tokens: &[&tok_a],
        expected_requester_pane: &agents.init_b.pane_id,
        expected_target_pane: &agents.resp.pane_id,
        expected_target_label: &target_label,
        expected_requester_location: &agents.init_b.location,
        daemon_record: rec_b.as_ref(),
        requery_record: req_b.as_ref(),
        requester_screen_delta: Some(&screen_b_delta),
        other_screens: &[(&agents.init_a.location, &screen_a_delta)],
        duration_ms: started.elapsed().as_millis() as u64,
    });

    let reply_order = match (
        rec_a.as_ref().and_then(|r| r.reply.as_ref()),
        rec_b.as_ref().and_then(|r| r.reply.as_ref()),
    ) {
        (Some(ra), Some(rb)) => {
            if rb.saved_at <= ra.saved_at {
                Some(vec![agents.init_b.name.clone(), agents.init_a.name.clone()])
            } else {
                Some(vec![agents.init_a.name.clone(), agents.init_b.name.clone()])
            }
        }
        _ => None,
    };

    let mut combined_status = aggregate_status(&[eval_a.status, eval_b.status]);
    let mut reason = eval_a
        .reason_code
        .clone()
        .or_else(|| eval_b.reason_code.clone());
    let mut msg = match (eval_a.message.as_deref(), eval_b.message.as_deref()) {
        (Some(a), Some(b)) => Some(format!("A: {a}; B: {b}")),
        (Some(a), None) => Some(format!("A: {a}")),
        (None, Some(b)) => Some(format!("B: {b}")),
        (None, None) => None,
    };
    if combined_status == SelftestStatus::Pass && !cross_read_blocked {
        combined_status = SelftestStatus::Fail;
        reason = Some("cross_requester_access_leak".to_string());
        msg = Some("Peer requester was not rejected with not_authorized when querying the other requester's ask ID.".to_string());
    }

    ScenarioReport {
        name: "concurrent_reverse_order".to_string(),
        status: combined_status,
        reason_code: reason,
        message: msg,
        marker: format!("{marker_a},{marker_b}"),
        ask_id: Some(id_a),
        secondary_ask_id: Some(id_b),
        expected_target: Some(target_label),
        observed_target: eval_a.observed_target.or(eval_b.observed_target),
        delivery_state: eval_a.delivery_state.or(eval_b.delivery_state),
        first_reply_location: eval_a.first_reply_location,
        requery_location: eval_a.requery_location,
        secondary_first_reply_location: eval_b.first_reply_location,
        secondary_requery_location: eval_b.requery_location,
        reply_sha256: eval_a.reply_sha256,
        secondary_reply_sha256: eval_b.reply_sha256,
        reply_order,
        observation_source: Some("verified_host_screen_and_daemon_record".to_string()),
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

fn run_scenario_4_stop_waiter(
    run_id: &str,
    nonce: &str,
    env: &dyn IsolatedHostEnv,
    agents: &ThreeAgents,
    paths: &RuntimePaths,
    timeout: Duration,
) -> ScenarioReport {
    let started = Instant::now();
    let marker = make_marker(run_id, "s4", "a2r", nonce);
    let reply_token = make_reply_token(run_id, "s4", &generate_nonce());

    let screen_a_before = env.read_screen(&agents.init_a).unwrap_or_default();
    let screen_b_before = env.read_screen(&agents.init_b).unwrap_or_default();

    let body = format!(
        "Selftest S4 marker {marker}. Please reply to this ask using the patmat MCP tool `reply` \
         with exact token {reply_token}. Do not edit files or run shell commands."
    );
    let ask_id = match daemon_ask(
        paths,
        &agents.init_a.claims,
        &agents.resp.name,
        Some(format!("selftest-s4-{}", &run_id[..run_id.len().min(11)])),
        body,
    ) {
        Ok(r) => r.record.id,
        Err(err) if err.code == ErrorCode::DeliveryUnknown && err.request_id().is_some() => {
            err.request_id().unwrap().to_string()
        }
        Err(err) => {
            return ScenarioReport {
                name: "stop_waiter_reconnect".to_string(),
                status: SelftestStatus::Fail,
                reason_code: Some(err.code.as_str().to_string()),
                message: Some(format!("Failed to submit S4 ask: {}", err.message)),
                marker,
                ask_id: None,
                secondary_ask_id: None,
                expected_target: Some(format!(
                    "{}/{}@{}",
                    agents.session_label, agents.resp.name, agents.resp.pane_id
                )),
                observed_target: None,
                delivery_state: None,
                first_reply_location: None,
                requery_location: None,
                secondary_first_reply_location: None,
                secondary_requery_location: None,
                reply_sha256: None,
                secondary_reply_sha256: None,
                reply_order: None,
                observation_source: Some("none".to_string()),
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
    };

    // Stop an active waiter BEFORE the reply arrives (rulings Q27 scenario 4).
    let cancel = CancelToken::new();
    let cancel_bg = cancel.clone();
    let stopper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(250));
        cancel_bg.cancel();
    });
    let waiter_cancelled = match DaemonClient::connect_or_start(paths, ClientKind::Selftest) {
        Ok(mut client) => {
            let params = OrdinaryParams {
                operation_id: None,
                caller: agents.init_a.claims.clone(),
                args: GetResultArgs {
                    id: Some(ask_id.clone()),
                    operation_id: None,
                    wait_seconds: 15,
                },
            };
            matches!(
                client.call_cancellable::<_, GetResultResult>(
                    "get_result",
                    &params,
                    Duration::from_secs(20),
                    Some(&cancel),
                    || false,
                ),
                CancellableCall::Cancelled
            )
        }
        Err(_) => false,
    };
    let _ = stopper.join();

    // Reconnect with a fresh IPC client and wait for the saved reply!
    let deadline = Instant::now() + timeout;
    let record = wait_for_answer(paths, &agents.init_a.claims, &ask_id, deadline);

    let screen_a_delta = wait_for_screen_reply(
        env,
        &agents.init_a,
        &screen_a_before,
        &ask_id,
        &reply_token,
        deadline.min(Instant::now() + Duration::from_secs(15)),
    );
    let screen_b_delta = screen_delta(
        &screen_b_before,
        &env.read_screen(&agents.init_b).unwrap_or_default(),
    );
    let requery = daemon_get_result(paths, &agents.init_a.claims, &ask_id, 0)
        .ok()
        .map(|r| r.record);

    let mut rep = evaluate_round_trip(&RoundTripCheckInput {
        scenario_name: "stop_waiter_reconnect",
        marker: &marker,
        expected_reply_token: &reply_token,
        forbidden_tokens: &[],
        expected_requester_pane: &agents.init_a.pane_id,
        expected_target_pane: &agents.resp.pane_id,
        expected_target_label: &format!(
            "{}/{}@{}",
            agents.session_label, agents.resp.name, agents.resp.pane_id
        ),
        expected_requester_location: &agents.init_a.location,
        daemon_record: record.as_ref(),
        requery_record: requery.as_ref(),
        requester_screen_delta: Some(&screen_a_delta),
        other_screens: &[(&agents.init_b.location, &screen_b_delta)],
        duration_ms: started.elapsed().as_millis() as u64,
    });
    if rep.status == SelftestStatus::Pass {
        rep.message = Some(if waiter_cancelled {
            "Stopped active waiter before reply; reconnected client retrieved saved reply."
                .to_string()
        } else {
            "Reply arrived before 250ms waiter cancellation; reconnected fresh client retrieved saved reply."
                .to_string()
        });
    }
    rep
}

fn wait_for_answer(
    paths: &RuntimePaths,
    claims: &CallerClaims,
    ask_id: &str,
    deadline: Instant,
) -> Option<RequestRecord> {
    let mut last_record = None;
    while Instant::now() < deadline {
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .clamp(1, 5);
        if let Ok(res) = daemon_get_result(paths, claims, ask_id, remaining) {
            let answered = res.record.answer == "answered" && res.record.reply.is_some();
            last_record = Some(res.record);
            if answered {
                return last_record;
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if let Ok(res) = daemon_get_result(paths, claims, ask_id, 0) {
        last_record = Some(res.record);
    }
    last_record
}

fn wait_for_two_answers(
    paths: &RuntimePaths,
    claims_a: &CallerClaims,
    id_a: &str,
    claims_b: &CallerClaims,
    id_b: &str,
    deadline: Instant,
) -> (Option<RequestRecord>, Option<RequestRecord>) {
    let mut rec_a: Option<RequestRecord> = None;
    let mut rec_b: Option<RequestRecord> = None;
    while Instant::now() < deadline {
        let a_done = rec_a
            .as_ref()
            .is_some_and(|r| r.answer == "answered" && r.reply.is_some());
        let b_done = rec_b
            .as_ref()
            .is_some_and(|r| r.answer == "answered" && r.reply.is_some());
        if a_done && b_done {
            break;
        }
        if !a_done {
            if let Ok(res) = daemon_get_result(paths, claims_a, id_a, 1) {
                rec_a = Some(res.record);
            }
        }
        if !b_done {
            if let Ok(res) = daemon_get_result(paths, claims_b, id_b, 1) {
                rec_b = Some(res.record);
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    (rec_a, rec_b)
}

fn wait_for_screen_reply(
    env: &dyn IsolatedHostEnv,
    slot: &AgentSlot,
    before: &str,
    ask_id: &str,
    reply_token: &str,
    deadline: Instant,
) -> String {
    let mut delta = String::new();
    while Instant::now() < deadline {
        let now_screen = env.read_screen(slot).unwrap_or_default();
        delta = screen_delta(before, &now_screen);
        if delta.contains(reply_token)
            && (delta.contains(&format!("[pat&mat reply {ask_id}]")) || delta.contains(ask_id))
        {
            return delta;
        }
        thread::sleep(Duration::from_millis(400));
    }
    delta
}

/// Extract newly appended content relative to a pre-scenario screen snapshot.
///
/// Full-screen TUI agents (Codex, Claude, etc.) keep a static footer/status bar at the bottom of
/// the screen while inserting new conversation lines ABOVE it, so anchoring on the last line of
/// `before` would slice off all new conversation output! Instead:
/// - For simple append-only terminals (`after.starts_with(before)`), return the appended suffix.
/// - Otherwise return the full `after` buffer (every scenario checks for freshly generated 128-bit
///   `ask_id` and 64-bit random `reply_token` values that never existed in `before`).
pub fn screen_delta(before: &str, after: &str) -> String {
    if let Some(rest) = after.strip_prefix(before) {
        return rest.to_string();
    }
    after.to_string()
}

fn format_observed_target(rec: &RequestRecord) -> String {
    let suffix = format!("@{}", rec.to.pane_id);
    if rec.to.address.ends_with(&suffix) {
        rec.to.address.clone()
    } else {
        format!("{}@{}", rec.to.address, rec.to.pane_id)
    }
}

/// Extract `<prefix><32 lowercase hex>` ask IDs from terminal output.
pub fn extract_prefixed_ids(text: &str, prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let bytes = text.as_bytes();
    let pbytes = prefix.as_bytes();
    let mut idx = 0;
    while idx + pbytes.len() + 32 <= bytes.len() {
        if &bytes[idx..idx + pbytes.len()] == pbytes {
            let hex_slice = &bytes[idx + pbytes.len()..idx + pbytes.len() + 32];
            if hex_slice
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            {
                let end = idx + pbytes.len() + 32;
                let boundary_ok = bytes
                    .get(end)
                    .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_' && *b != b'-');
                if boundary_ok {
                    let cand = text[idx..end].to_string();
                    if seen.insert(cand.clone()) {
                        out.push(cand);
                    }
                    idx = end;
                    continue;
                }
            }
        }
        idx += 1;
    }
    out
}

// =============================================================================
// Daemon IPC helpers for selftest orchestration
// =============================================================================

fn daemon_who(paths: &RuntimePaths, claims: &CallerClaims) -> Result<WhoResult, PatmatError> {
    let mut client = DaemonClient::connect_or_start(paths, ClientKind::Selftest)?;
    let params = OrdinaryParams {
        operation_id: None,
        caller: claims.clone(),
        args: WhoArgs {},
    };
    client.call("who", &params)
}

fn daemon_ask(
    paths: &RuntimePaths,
    claims: &CallerClaims,
    to: &str,
    subject: Option<String>,
    body: String,
) -> Result<AskResult, PatmatError> {
    let mut client = DaemonClient::connect_or_start(paths, ClientKind::Selftest)?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id),
        caller: claims.clone(),
        args: AskArgs {
            to: to.to_string(),
            subject,
            body,
        },
    };
    client.call_with_timeout("ask", &params, Duration::from_secs(45))
}

fn daemon_get_result(
    paths: &RuntimePaths,
    claims: &CallerClaims,
    ask_id: &str,
    wait_seconds: u64,
) -> Result<GetResultResult, PatmatError> {
    let mut client = DaemonClient::connect_or_start(paths, ClientKind::Selftest)?;
    let params = OrdinaryParams {
        operation_id: None,
        caller: claims.clone(),
        args: GetResultArgs {
            id: Some(ask_id.to_string()),
            operation_id: None,
            wait_seconds,
        },
    };
    let timeout = Duration::from_secs(wait_seconds.saturating_add(8));
    client.call_with_timeout("get_result", &params, timeout)
}

// =============================================================================
// Isolated temp workspace & `patmat` wrapper (NEVER touches ~/.local/bin/patmat or ~/.codex/config.toml)
// =============================================================================

struct SelftestWorkspace {
    root: PathBuf,
    _home_dir: PathBuf,
    work_dir: PathBuf,
    bin_dir: PathBuf,
    _artifacts_dir: PathBuf,
    manifest_path: PathBuf,
    patmat_wrapper: PathBuf,
    hc_short_dir: PathBuf,
}

impl SelftestWorkspace {
    fn create(
        run_id: &str,
        host: HostKind,
        client: SelftestClient,
        paths: &RuntimePaths,
    ) -> Result<Self, PatmatError> {
        let short_tag = &run_id[3..run_id.len().min(11)];
        let base_tmp = if Path::new("/private/tmp").is_dir() {
            PathBuf::from("/private/tmp")
        } else {
            std::env::temp_dir()
        };
        let root = base_tmp.join(format!(
            "patmat-selftest-{short_tag}-{}-{}",
            host.as_str(),
            client.as_str()
        ));
        // Short `/private/tmp/pmst-<8hex>` directory keeps `hc` socket paths well under macOS
        // 104-byte `sun_path` limit (rulings Q6).
        let hc_short_dir = base_tmp.join(format!("pmst-{short_tag}"));

        let home_dir = root.join("home");
        let work_dir = root.join("work");
        let bin_dir = root.join("bin");
        let artifacts_dir = root.join("artifacts");
        for dir in [&root, &home_dir, &work_dir, &bin_dir, &artifacts_dir] {
            let mut db = DirBuilder::new();
            db.recursive(true).mode(0o700);
            db.create(dir).map_err(|e| {
                PatmatError::new(
                    ErrorCode::InternalError,
                    format!("failed to create {}: {e}", dir.display()),
                )
                .with_stage("selftest")
            })?;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }

        // Write a checkout-local `patmat` executable wrapper pointing straight to our running
        // `patmat-rs` binary so real CLI sessions NEVER rely on `~/.local/bin/patmat` or mutate
        // user dotfiles!
        let current_exe = std::env::current_exe().map_err(|e| {
            PatmatError::new(
                ErrorCode::BinaryMissing,
                format!("cannot resolve current patmat-rs executable: {e}"),
            )
            .with_stage("selftest")
        })?;
        let patmat_wrapper = bin_dir.join("patmat");
        let mut wrapper_body = String::from("#!/bin/sh\n");
        if paths.test_mode {
            wrapper_body.push_str(&format!(
                "export PATMAT_TEST_MODE=1\nexport PATMAT_STATE_DIR={}\nexport PATMAT_SOCKET={}\n",
                sh_quote(&paths.state_dir.to_string_lossy()),
                sh_quote(&paths.socket_path.to_string_lossy()),
            ));
            if let Ok(ms) = std::env::var("MOCK_STATE") {
                wrapper_body.push_str(&format!("export MOCK_STATE={}\n", sh_quote(&ms)));
            }
        }
        wrapper_body.push_str(&format!(
            "exec {} \"$@\"\n",
            sh_quote(&current_exe.to_string_lossy())
        ));
        fs::write(&patmat_wrapper, wrapper_body).map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to write {}: {e}", patmat_wrapper.display()),
            )
            .with_stage("selftest")
        })?;
        fs::set_permissions(&patmat_wrapper, fs::Permissions::from_mode(0o700)).map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to chmod {}: {e}", patmat_wrapper.display()),
            )
            .with_stage("selftest")
        })?;

        let manifest_path = root.join("resources.json");
        Ok(SelftestWorkspace {
            root,
            _home_dir: home_dir,
            work_dir,
            bin_dir,
            _artifacts_dir: artifacts_dir,
            manifest_path,
            patmat_wrapper,
            hc_short_dir,
        })
    }

    fn remove(&self) -> std::io::Result<()> {
        if self.hc_short_dir.exists() {
            let _ = fs::remove_dir_all(&self.hc_short_dir);
        }
        if self.root.exists() {
            fs::remove_dir_all(&self.root)?;
        }
        Ok(())
    }
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Build per-client launch arguments for isolated selftest sessions without mutating user dotfiles.
pub fn build_selftest_client_args(
    host: HostKind,
    client: SelftestClient,
    patmat_wrapper: &Path,
    work_dir: &Path,
    test_mode: bool,
) -> Vec<String> {
    match client {
        SelftestClient::Codex => {
            // Use `--no-daemon` so test Codex instances never attach to a live user Codex app-server,
            // and override `[mcp_servers.patmat]` in-memory via `-c` so `~/.codex/config.toml` is
            // NEVER modified!
            let env_vars = if test_mode {
                r#"mcp_servers.patmat.env_vars=["HERDR_ENV","HERDR_PANE_ID","HERDR_SOCKET_PATH","HC_TERMINAL_ID","HC_TERMINAL_SOCKET","HC_SCOPE","PATMAT_TEST_MODE","PATMAT_STATE_DIR","PATMAT_SOCKET","MOCK_STATE","PATH"]"#
            } else {
                r#"mcp_servers.patmat.env_vars=["HERDR_ENV","HERDR_PANE_ID","HERDR_SOCKET_PATH","HC_TERMINAL_ID","HC_TERMINAL_SOCKET","HC_SCOPE","PATH"]"#
            };
            let wrapper_str = patmat_wrapper
                .to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            let mut args = vec![
                "--no-daemon".to_string(),
                "-s".to_string(),
                "read-only".to_string(),
                "-a".to_string(),
                "never".to_string(),
                "-C".to_string(),
                work_dir.to_string_lossy().into_owned(),
                "-c".to_string(),
                "check_for_update_on_startup=false".to_string(),
                "-c".to_string(),
                r#"model_reasoning_effort="low""#.to_string(),
                "-c".to_string(),
                format!("mcp_servers.patmat.command=\"{wrapper_str}\""),
                "-c".to_string(),
                r#"mcp_servers.patmat.args=["mcp"]"#.to_string(),
                "-c".to_string(),
                env_vars.to_string(),
                "-c".to_string(),
                r#"mcp_servers.patmat.tools.who.approval_mode="approve""#.to_string(),
                "-c".to_string(),
                r#"mcp_servers.patmat.tools.card.approval_mode="approve""#.to_string(),
                "-c".to_string(),
                r#"mcp_servers.patmat.tools.ask.approval_mode="approve""#.to_string(),
                "-c".to_string(),
                r#"mcp_servers.patmat.tools.reply.approval_mode="approve""#.to_string(),
                "-c".to_string(),
                r#"mcp_servers.patmat.tools.tell.approval_mode="approve""#.to_string(),
                "-c".to_string(),
                r#"mcp_servers.patmat.tools.get_result.approval_mode="approve""#.to_string(),
                "-c".to_string(),
                r#"mcp_servers.patmat.tools.doctor.approval_mode="approve""#.to_string(),
            ];
            let _ = host;
            args.shrink_to_fit();
            args
        }
        SelftestClient::Claude => vec!["--permission-mode".to_string(), "plan".to_string()],
        SelftestClient::Agy | SelftestClient::Grok | SelftestClient::Dsh => Vec::new(),
    }
}

// =============================================================================
// Isolated `herdr` selftest environment
// =============================================================================

struct HerdrSelftestEnv {
    run_id: String,
    session_name: String,
    herdr_bin: PathBuf,
    work_dir: PathBuf,
    patmat_wrapper: PathBuf,
    augmented_path: String,
    test_mode: bool,
    paths: RuntimePaths,
    socket_path: Option<String>,
    server_child: Option<Child>,
}

impl HerdrSelftestEnv {
    fn new(
        run_id: &str,
        herdr_bin: PathBuf,
        ws: &SelftestWorkspace,
        paths: &RuntimePaths,
        orig_path: &str,
    ) -> Self {
        let short = &run_id[3..run_id.len().min(11)];
        let session_name = format!("patmat-selftest-{short}");
        let augmented_path = format!("{}:{orig_path}", ws.bin_dir.display());
        HerdrSelftestEnv {
            run_id: run_id.to_string(),
            session_name,
            herdr_bin,
            work_dir: ws.work_dir.clone(),
            patmat_wrapper: ws.patmat_wrapper.clone(),
            augmented_path,
            test_mode: paths.test_mode,
            paths: paths.clone(),
            socket_path: None,
            server_child: None,
        }
    }

    fn run_herdr(
        &self,
        args: &[&str],
        use_session_socket: bool,
        timeout: Duration,
    ) -> Result<String, PatmatError> {
        let mut cmd = Command::new(&self.herdr_bin);
        cmd.args(args);
        cmd.env("PATH", &self.augmented_path);
        // Never leak outer user HERDR_* vars into our isolated session commands!
        cmd.env_remove("HERDR_ENV");
        cmd.env_remove("HERDR_PANE_ID");
        cmd.env_remove("HERDR_WORKSPACE_ID");
        cmd.env_remove("HERDR_TAB_ID");
        cmd.env_remove("HERDR_SESSION");
        cmd.env_remove("HC_TERMINAL_ID");
        cmd.env_remove("HC_TERMINAL_SOCKET");
        cmd.env_remove("HC_SOCKET");
        cmd.env_remove("HC_SCOPE");
        if use_session_socket {
            if let Some(ref sock) = self.socket_path {
                cmd.env("HERDR_SOCKET_PATH", sock);
            }
        } else {
            cmd.env_remove("HERDR_SOCKET_PATH");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let out = run_cmd_with_timeout(cmd, timeout, "herdr")?;
        if out.status != Some(0) {
            return Err(PatmatError::new(
                ErrorCode::HostUnavailable,
                format!(
                    "herdr {} failed (exit {:?}): {}",
                    args.join(" "),
                    out.status,
                    out.stderr.trim()
                ),
            )
            .with_stage("selftest")
            .with_host("herdr"));
        }
        Ok(out.stdout)
    }
}

impl IsolatedHostEnv for HerdrSelftestEnv {
    fn setup_three_agents(
        &mut self,
        client: SelftestClient,
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
    ) -> Result<ThreeAgents, PatmatError> {
        let Some(kind) = client.herdr_kind() else {
            return Err(PatmatError::new(
                ErrorCode::ClientUnsupported,
                format!("herdr does not support client {}", client.as_str()),
            )
            .with_stage("selftest")
            .with_host("herdr"));
        };

        // 1. Start a dedicated isolated headless herdr session (`patmat-selftest-<short>`).
        let mut srv = Command::new(&self.herdr_bin);
        srv.args(["--session", &self.session_name, "server"]);
        srv.env("PATH", &self.augmented_path);
        srv.env_remove("HERDR_ENV");
        srv.env_remove("HERDR_PANE_ID");
        srv.env_remove("HERDR_SOCKET_PATH");
        srv.env_remove("HERDR_WORKSPACE_ID");
        srv.env_remove("HERDR_TAB_ID");
        srv.env_remove("HC_TERMINAL_ID");
        srv.env_remove("HC_TERMINAL_SOCKET");
        srv.env_remove("HC_SOCKET");
        srv.env_remove("HC_SCOPE");
        srv.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = srv.spawn().map_err(|e| {
            PatmatError::new(
                ErrorCode::HostUnavailable,
                format!("failed to start isolated herdr session: {e}"),
            )
            .with_stage("selftest")
            .with_host("herdr")
        })?;
        self.server_child = Some(child);

        // Wait for `herdr session list --json` to report our dedicated session running.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut sock_found: Option<String> = None;
        while Instant::now() < deadline {
            if let Ok(out) = self.run_herdr(&["session", "list", "--json"], false, PROBE_TIMEOUT) {
                if let Ok(v) = serde_json::from_str::<Value>(&out) {
                    if let Some(arr) = v.get("sessions").and_then(Value::as_array) {
                        for s in arr {
                            if s.get("name").and_then(Value::as_str)
                                == Some(self.session_name.as_str())
                                && s.get("running").and_then(Value::as_bool) == Some(true)
                            {
                                if let Some(sp) = s.get("socket_path").and_then(Value::as_str) {
                                    sock_found = Some(sp.to_string());
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if sock_found.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }

        let Some(socket_path) = sock_found else {
            return Err(PatmatError::new(
                ErrorCode::HostUnavailable,
                format!(
                    "isolated herdr session {} did not become ready within 15s",
                    self.session_name
                ),
            )
            .with_stage("selftest")
            .with_host("herdr"));
        };
        let host_gen = socket_generation(&socket_path);
        self.socket_path = Some(socket_path.clone());

        manifest.push_and_save(
            manifest_path,
            ResourceRecord {
                run_id: self.run_id.clone(),
                kind: "herdr_session".to_string(),
                host: "herdr".to_string(),
                id: self.session_name.clone(),
                endpoint: Some(socket_path.clone()),
                host_generation: Some(host_gen.clone()),
                instance_id: None,
                created_at_ms: now_utc_ms(),
            },
        );

        // 2. Create 1 workspace + 2 extra tabs = 3 clean panes (`selftest-a`, `selftest-b`, `selftest-r`).
        let cwd_str = self.work_dir.to_string_lossy().into_owned();
        let path_env_arg = format!("PATH={}", self.augmented_path);

        let mut ws_args: Vec<String> = vec![
            "workspace".into(),
            "create".into(),
            "--cwd".into(),
            cwd_str.clone(),
            "--label".into(),
            "selftest-a".into(),
            "--env".into(),
            path_env_arg.clone(),
            "--no-focus".into(),
        ];
        if self.test_mode {
            ws_args.extend([
                "--env".into(),
                "PATMAT_TEST_MODE=1".into(),
                "--env".into(),
                format!("PATMAT_STATE_DIR={}", self.paths.state_dir.display()),
                "--env".into(),
                format!("PATMAT_SOCKET={}", self.paths.socket_path.display()),
            ]);
            if let Ok(ms) = std::env::var("MOCK_STATE") {
                ws_args.extend(["--env".into(), format!("MOCK_STATE={ms}")]);
            }
        }
        let ws_refs: Vec<&str> = ws_args.iter().map(String::as_str).collect();
        let ws_out = self.run_herdr(&ws_refs, true, Duration::from_secs(10))?;
        let ws_val: Value = serde_json::from_str(&ws_out).map_err(|e| {
            PatmatError::new(
                ErrorCode::HostUnsupported,
                format!("herdr workspace create returned invalid JSON: {e}"),
            )
            .with_stage("selftest")
            .with_host("herdr")
        })?;
        let ws_id = ws_val
            .pointer("/result/workspace/workspace_id")
            .or_else(|| ws_val.pointer("/result/workspace/id"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    "herdr workspace create missing workspace_id",
                )
                .with_stage("selftest")
                .with_host("herdr")
            })?
            .to_string();
        let pane_a = ws_val
            .pointer("/result/root_pane/pane_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    "herdr workspace create missing root_pane.pane_id",
                )
                .with_stage("selftest")
                .with_host("herdr")
            })?
            .to_string();

        let create_tab = |label: &str| -> Result<String, PatmatError> {
            let mut targs: Vec<String> = vec![
                "tab".into(),
                "create".into(),
                "--workspace".into(),
                ws_id.clone(),
                "--cwd".into(),
                cwd_str.clone(),
                "--label".into(),
                label.into(),
                "--env".into(),
                path_env_arg.clone(),
                "--no-focus".into(),
            ];
            if self.test_mode {
                targs.extend([
                    "--env".into(),
                    "PATMAT_TEST_MODE=1".into(),
                    "--env".into(),
                    format!("PATMAT_STATE_DIR={}", self.paths.state_dir.display()),
                    "--env".into(),
                    format!("PATMAT_SOCKET={}", self.paths.socket_path.display()),
                ]);
                if let Ok(ms) = std::env::var("MOCK_STATE") {
                    targs.extend(["--env".into(), format!("MOCK_STATE={ms}")]);
                }
            }
            let trefs: Vec<&str> = targs.iter().map(String::as_str).collect();
            let tout = self.run_herdr(&trefs, true, Duration::from_secs(10))?;
            let tval: Value = serde_json::from_str(&tout).map_err(|e| {
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    format!("herdr tab create returned invalid JSON: {e}"),
                )
                .with_stage("selftest")
                .with_host("herdr")
            })?;
            tval.pointer("/result/root_pane/pane_id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| {
                    PatmatError::new(
                        ErrorCode::HostUnsupported,
                        "herdr tab create missing root_pane.pane_id",
                    )
                    .with_stage("selftest")
                    .with_host("herdr")
                })
        };

        let pane_b = create_tab("selftest-b")?;
        let pane_r = create_tab("selftest-r")?;

        // 3. Start the 3 interactive client sessions in the 3 panes.
        let cli_args = build_selftest_client_args(
            HostKind::Herdr,
            client,
            &self.patmat_wrapper,
            &self.work_dir,
            self.test_mode,
        );
        let timeout_ms = (STARTUP_TIMEOUT_SECS * 1000).to_string();

        for (name, pane) in [
            ("selftest-a", &pane_a),
            ("selftest-b", &pane_b),
            ("selftest-r", &pane_r),
        ] {
            manifest.push_and_save(
                manifest_path,
                ResourceRecord {
                    run_id: self.run_id.clone(),
                    kind: "herdr_pane".to_string(),
                    host: "herdr".to_string(),
                    id: pane.clone(),
                    endpoint: Some(socket_path.clone()),
                    host_generation: Some(host_gen.clone()),
                    instance_id: None,
                    created_at_ms: now_utc_ms(),
                },
            );
            let mut sargs: Vec<&str> = vec![
                "agent",
                "start",
                name,
                "--kind",
                kind,
                "--pane",
                pane.as_str(),
                "--timeout",
                timeout_ms.as_str(),
            ];
            if !cli_args.is_empty() {
                sargs.push("--");
                for a in &cli_args {
                    sargs.push(a.as_str());
                }
            }
            self.run_herdr(&sargs, true, Duration::from_secs(STARTUP_TIMEOUT_SECS + 10))?;
        }

        // Ruling #82 §②: freshly started Codex panes on live `herdr 0.9.5` lack `agent_session`
        // until their first turn initializes a thread. Warm up our dedicated selftest panes until
        // all 3 report a verified `herdr:codex` `agent_session.value` UUID before running Q&A.
        if client == SelftestClient::Codex && !self.test_mode {
            let panes = [&pane_a, &pane_b, &pane_r];
            for pane in panes {
                let _ = self.run_herdr(
                    &[
                        "agent",
                        "prompt",
                        pane.as_str(),
                        "Warmup: reply with just READY (no tools).",
                        "--wait",
                        "--until",
                        "working",
                        "--until",
                        "blocked",
                        "--timeout",
                        "10000",
                    ],
                    true,
                    Duration::from_secs(15),
                );
            }
            let warm_deadline = Instant::now() + Duration::from_secs(45);
            while Instant::now() < warm_deadline {
                if let Ok(list_out) = self.run_herdr(&["agent", "list"], true, PROBE_TIMEOUT) {
                    if let Ok(v) = serde_json::from_str::<Value>(&list_out) {
                        if let Some(arr) = v.pointer("/result/agents").and_then(Value::as_array) {
                            let ready_count = panes
                                .iter()
                                .filter(|p| {
                                    arr.iter().any(|a| {
                                        a.get("pane_id").and_then(Value::as_str) == Some(p.as_str())
                                            && a.pointer("/agent_session/source")
                                                .and_then(Value::as_str)
                                                == Some("herdr:codex")
                                            && a.pointer("/agent_session/value")
                                                .and_then(Value::as_str)
                                                .is_some_and(|s| !s.is_empty())
                                    })
                                })
                                .count();
                            if ready_count == panes.len() {
                                break;
                            }
                        }
                    }
                }
                thread::sleep(Duration::from_millis(500));
            }
        }

        let make_slot = |name: &str, pane: String| AgentSlot {
            name: name.to_string(),
            location: format!("herdr/{}/{}", self.session_name, pane),
            claims: CallerClaims {
                host: Some(HostKind::Herdr),
                pane_id: Some(pane.clone()),
                socket_path: Some(socket_path.clone()),
                hc_terminal_socket: None,
                hc_scope: None,
                thread_id: None,
                cwd: Some(cwd_str.clone()),
                pid: Some(std::process::id()),
            },
            pane_id: pane,
        };

        let init_a = make_slot("selftest-a", pane_a);
        let init_b = make_slot("selftest-b", pane_b);
        let resp = make_slot("selftest-r", pane_r);

        // Verify all 3 agents appear in daemon `who` for this isolated session!
        wait_for_roster_ready(
            &self.paths,
            &init_a.claims,
            &["selftest-a", "selftest-b", "selftest-r"],
        )?;

        Ok(ThreeAgents {
            session_label: format!("herdr/{}", self.session_name),
            init_a,
            init_b,
            resp,
        })
    }

    fn send_user_prompt(&self, slot: &AgentSlot, prompt: &str) -> Result<(), PatmatError> {
        match self.run_herdr(
            &[
                "agent",
                "prompt",
                &slot.pane_id,
                prompt,
                "--wait",
                "--until",
                "working",
                "--until",
                "blocked",
                "--timeout",
                "30000",
            ],
            true,
            Duration::from_secs(35),
        ) {
            Ok(_) => Ok(()),
            // On herdr 0.9.5 + codex 0.177.3, `herdr agent prompt --wait` may return
            // `agent_prompt_stalled` even after successfully typing and submitting the prompt;
            // allow the scenario to continue and verify actual daemon ask + explicit reply.
            Err(e) if e.message.contains("agent_prompt_stalled") => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn read_screen(&self, slot: &AgentSlot) -> Result<String, PatmatError> {
        let out = self.run_herdr(
            &[
                "pane",
                "read",
                &slot.pane_id,
                "--source",
                "recent",
                "--lines",
                "200",
                "--raw",
            ],
            true,
            Duration::from_secs(5),
        )?;
        Ok(out)
    }

    fn cleanup(&mut self, manifest: &ResourceManifest, expected_run_id: &str) -> CleanupReport {
        let mut report = CleanupReport {
            created: manifest.resources.len(),
            removed: 0,
            retained: Vec::new(),
            errors: Vec::new(),
        };

        // Locate our session resource and verify ownership + live generation before stopping.
        let mut session_removed = false;
        for rec in &manifest.resources {
            if rec.kind != "herdr_session" {
                continue;
            }
            let live_gen = rec.endpoint.as_deref().map(socket_generation);
            if let Err(reason) = verify_cleanup_ownership(rec, expected_run_id, live_gen.as_deref())
            {
                report.errors.push(reason);
                report
                    .retained
                    .push(format!("herdr:herdr_session:{}", rec.id));
                continue;
            }
            let stop_res = self.run_herdr(
                &["session", "stop", &rec.id],
                false,
                Duration::from_secs(CLEANUP_TIMEOUT_SECS),
            );
            let del_res = self.run_herdr(
                &["session", "delete", &rec.id],
                false,
                Duration::from_secs(CLEANUP_TIMEOUT_SECS),
            );
            if let Some(mut child) = self.server_child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            match (stop_res, del_res) {
                (Ok(_), Ok(_)) => {
                    session_removed = true;
                    report.removed += 1;
                }
                (Err(e), _) => {
                    report
                        .errors
                        .push(format!("herdr session stop {}: {}", rec.id, e.message));
                    report
                        .retained
                        .push(format!("herdr:herdr_session:{}", rec.id));
                }
                (Ok(_), Err(e)) => {
                    report
                        .errors
                        .push(format!("herdr session delete {}: {}", rec.id, e.message));
                    report
                        .retained
                        .push(format!("herdr:herdr_session:{}", rec.id));
                }
            }
        }

        // Stopping & deleting the dedicated session cleanly closes all panes recorded inside it.
        for rec in &manifest.resources {
            if rec.kind == "herdr_pane" {
                if session_removed {
                    report.removed += 1;
                } else {
                    report.retained.push(format!("herdr:herdr_pane:{}", rec.id));
                }
            }
        }

        if let Some(mut child) = self.server_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        report
    }
}

// =============================================================================
// Isolated `hc` (herdr-core) selftest environment
// =============================================================================

struct HcSelftestEnv {
    run_id: String,
    session_name: String,
    hc_bin: PathBuf,
    work_dir: PathBuf,
    patmat_wrapper: PathBuf,
    augmented_path: String,
    xdg_run: PathBuf,
    xdg_state: PathBuf,
    xdg_cfg: PathBuf,
    test_mode: bool,
    paths: RuntimePaths,
    socket_path: Option<String>,
    core_id: Option<String>,
}

impl HcSelftestEnv {
    fn new(
        run_id: &str,
        hc_bin: PathBuf,
        ws: &SelftestWorkspace,
        paths: &RuntimePaths,
        orig_path: &str,
    ) -> Self {
        let short = &run_id[3..run_id.len().min(11)];
        let session_name = format!("patmat-selftest-{short}");
        let augmented_path = format!("{}:{orig_path}", ws.bin_dir.display());
        let xdg_run = ws.hc_short_dir.join("r");
        let xdg_state = ws.hc_short_dir.join("s");
        let xdg_cfg = ws.hc_short_dir.join("c");
        HcSelftestEnv {
            run_id: run_id.to_string(),
            session_name,
            hc_bin,
            work_dir: ws.work_dir.clone(),
            patmat_wrapper: ws.patmat_wrapper.clone(),
            augmented_path,
            xdg_run,
            xdg_state,
            xdg_cfg,
            test_mode: paths.test_mode,
            paths: paths.clone(),
            socket_path: None,
            core_id: None,
        }
    }

    fn run_hc(&self, args: &[&str], timeout: Duration) -> Result<String, PatmatError> {
        let mut cmd = Command::new(&self.hc_bin);
        cmd.args(args);
        cmd.env("PATH", &self.augmented_path);
        cmd.env("HC_SESSION", &self.session_name);
        cmd.env("XDG_RUNTIME_DIR", &self.xdg_run);
        cmd.env("XDG_STATE_HOME", &self.xdg_state);
        cmd.env("XDG_CONFIG_HOME", &self.xdg_cfg);
        if let Some(ref sock) = self.socket_path {
            cmd.env("HC_SOCKET", sock);
            cmd.env("HC_TERMINAL_SOCKET", sock);
        } else {
            cmd.env_remove("HC_SOCKET");
            cmd.env_remove("HC_TERMINAL_SOCKET");
        }
        cmd.env_remove("HERDR_ENV");
        cmd.env_remove("HERDR_PANE_ID");
        cmd.env_remove("HERDR_SOCKET_PATH");
        cmd.env_remove("HC_TERMINAL_ID");
        cmd.env_remove("HC_SCOPE");
        if self.test_mode {
            cmd.env("PATMAT_TEST_MODE", "1");
            cmd.env("PATMAT_STATE_DIR", &self.paths.state_dir);
            cmd.env("PATMAT_SOCKET", &self.paths.socket_path);
            if let Ok(ms) = std::env::var("MOCK_STATE") {
                cmd.env("MOCK_STATE", ms);
            }
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let out = run_cmd_with_timeout(cmd, timeout, "hc")?;
        if out.status != Some(0) {
            return Err(PatmatError::new(
                ErrorCode::HostUnavailable,
                format!(
                    "hc {} failed (exit {:?}): {}",
                    args.join(" "),
                    out.status,
                    out.stderr.trim()
                ),
            )
            .with_stage("selftest")
            .with_host("hc"));
        }
        Ok(out.stdout)
    }
}

impl IsolatedHostEnv for HcSelftestEnv {
    fn setup_three_agents(
        &mut self,
        client: SelftestClient,
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
    ) -> Result<ThreeAgents, PatmatError> {
        for dir in [&self.xdg_run, &self.xdg_state, &self.xdg_cfg] {
            let mut db = DirBuilder::new();
            db.recursive(true).mode(0o700);
            db.create(dir).map_err(|e| {
                PatmatError::new(
                    ErrorCode::InternalError,
                    format!("failed to create {}: {e}", dir.display()),
                )
                .with_stage("selftest")
                .with_host("hc")
            })?;
        }

        // Disable hc's built-in parent note typing (`notes = false`) in our isolated scratch config
        // so hc does not inject unrelated `<hc>` text during selftest.
        let cfg_dir = self.xdg_cfg.join("herdr-core");
        let _ = fs::create_dir_all(&cfg_dir);
        let _ = fs::write(
            cfg_dir.join("config.toml"),
            "notes = false\ndraft_wait = 0\n",
        );

        // 1. Start dedicated isolated herdr-core (NEVER touches user's default core PID 23039!).
        let start_out = self.run_hc(&["server", "start", "--json"], Duration::from_secs(15))?;
        let start_val: Value = serde_json::from_str(&start_out).map_err(|e| {
            PatmatError::new(
                ErrorCode::HostUnsupported,
                format!("hc server start --json returned invalid JSON: {e}"),
            )
            .with_stage("selftest")
            .with_host("hc")
        })?;
        let core_id = start_val
            .pointer("/core/id")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let sock_path = self
            .xdg_run
            .join("herdr-core")
            .join(format!("{}.sock", self.session_name));
        let socket_str = sock_path.to_string_lossy().into_owned();
        self.core_id = Some(core_id.clone());
        self.socket_path = Some(socket_str.clone());

        manifest.push_and_save(
            manifest_path,
            ResourceRecord {
                run_id: self.run_id.clone(),
                kind: "hc_core".to_string(),
                host: "hc".to_string(),
                id: self.session_name.clone(),
                endpoint: Some(socket_str.clone()),
                host_generation: Some(core_id.clone()),
                instance_id: None,
                created_at_ms: now_utc_ms(),
            },
        );

        // 2. Start 3 isolated terminals (`selftest-a`, `selftest-b`, `selftest-r`) in this core.
        let cwd_str = self.work_dir.to_string_lossy().into_owned();
        let cli_args = build_selftest_client_args(
            HostKind::Hc,
            client,
            &self.patmat_wrapper,
            &self.work_dir,
            self.test_mode,
        );

        let mut addrs: BTreeMap<&str, String> = BTreeMap::new();
        for name in ["selftest-a", "selftest-b", "selftest-r"] {
            let label = format!("patmat.name={name}");
            let mut args: Vec<&str> = vec![
                "run",
                "--bg",
                "--json",
                "--no-parent",
                "--no-notify",
                "--name",
                name,
                "--cwd",
                &cwd_str,
                "--label",
                &label,
                "--",
                client.bin_name(),
            ];
            for a in &cli_args {
                args.push(a.as_str());
            }
            let out = self.run_hc(&args, Duration::from_secs(STARTUP_TIMEOUT_SECS))?;
            let val: Value = serde_json::from_str(&out).map_err(|e| {
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    format!("hc run returned invalid JSON: {e}"),
                )
                .with_stage("selftest")
                .with_host("hc")
            })?;
            let addr = val
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    PatmatError::new(
                        ErrorCode::HostUnsupported,
                        "hc run response missing address",
                    )
                    .with_stage("selftest")
                    .with_host("hc")
                })?
                .to_string();
            manifest.push_and_save(
                manifest_path,
                ResourceRecord {
                    run_id: self.run_id.clone(),
                    kind: "hc_terminal".to_string(),
                    host: "hc".to_string(),
                    id: addr.clone(),
                    endpoint: Some(socket_str.clone()),
                    host_generation: Some(core_id.clone()),
                    instance_id: None,
                    created_at_ms: now_utc_ms(),
                },
            );
            addrs.insert(name, addr);
        }

        // Wait for all 3 terminals to report ready via OSC 7501 (`reported: true` and not working).
        let ready_deadline = Instant::now() + Duration::from_secs(STARTUP_TIMEOUT_SECS);
        for addr in addrs.values() {
            let _ = self.run_hc(&["wait", addr, "--timeout", "30"], Duration::from_secs(35));
            while Instant::now() < ready_deadline {
                if let Ok(raw) = self.run_hc(&["get", "--json", addr], PROBE_TIMEOUT) {
                    if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                        let live = v.get("state").and_then(Value::as_str) == Some("live");
                        let reported = v.get("reported").and_then(Value::as_bool) == Some(true);
                        let st = v
                            .pointer("/status/state")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if !live {
                            return Err(PatmatError::new(
                                ErrorCode::TargetGone,
                                format!("hc terminal {addr} exited during startup"),
                            )
                            .with_stage("selftest")
                            .with_host("hc"));
                        }
                        if reported && st != "starting" {
                            break;
                        }
                    }
                }
                thread::sleep(Duration::from_millis(500));
            }
        }

        let make_slot = |name: &str, addr: String| AgentSlot {
            name: name.to_string(),
            location: format!("hc/{}/{}", self.session_name, addr),
            claims: CallerClaims {
                host: Some(HostKind::Hc),
                pane_id: Some(addr.clone()),
                socket_path: None,
                hc_terminal_socket: Some(socket_str.clone()),
                hc_scope: None,
                thread_id: None,
                cwd: Some(cwd_str.clone()),
                pid: Some(std::process::id()),
            },
            pane_id: addr,
        };

        let init_a = make_slot("selftest-a", addrs["selftest-a"].clone());
        let init_b = make_slot("selftest-b", addrs["selftest-b"].clone());
        let resp = make_slot("selftest-r", addrs["selftest-r"].clone());

        wait_for_roster_ready(
            &self.paths,
            &init_a.claims,
            &["selftest-a", "selftest-b", "selftest-r"],
        )?;

        Ok(ThreeAgents {
            session_label: format!("hc/{}", self.session_name),
            init_a,
            init_b,
            resp,
        })
    }

    fn send_user_prompt(&self, slot: &AgentSlot, prompt: &str) -> Result<(), PatmatError> {
        self.run_hc(&["send", &slot.pane_id, prompt], Duration::from_secs(35))?;
        Ok(())
    }

    fn read_screen(&self, slot: &AgentSlot) -> Result<String, PatmatError> {
        self.run_hc(
            &["read", "--lines", "200", &slot.pane_id],
            Duration::from_secs(5),
        )
    }

    fn cleanup(&mut self, manifest: &ResourceManifest, expected_run_id: &str) -> CleanupReport {
        let mut report = CleanupReport {
            created: manifest.resources.len(),
            removed: 0,
            retained: Vec::new(),
            errors: Vec::new(),
        };

        // Read live core ID from our isolated core BEFORE stopping anything.
        let live_core_id = self
            .run_hc(&["server", "status", "--json"], PROBE_TIMEOUT)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| {
                v.pointer("/core/id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });

        // 1. Kill and remove each terminal owned by this run.
        for rec in &manifest.resources {
            if rec.kind != "hc_terminal" {
                continue;
            }
            if let Err(reason) =
                verify_cleanup_ownership(rec, expected_run_id, live_core_id.as_deref())
            {
                report.errors.push(reason);
                report.retained.push(format!("hc:hc_terminal:{}", rec.id));
                continue;
            }
            let _ = self.run_hc(
                &["kill", &rec.id],
                Duration::from_secs(CLEANUP_TIMEOUT_SECS),
            );
            let _ = self.run_hc(&["rm", &rec.id], Duration::from_secs(CLEANUP_TIMEOUT_SECS));
            report.removed += 1;
        }

        // 2. Stop ONLY our isolated `patmat-selftest-*` core (NEVER user's default core!).
        for rec in &manifest.resources {
            if rec.kind != "hc_core" {
                continue;
            }
            if let Err(reason) =
                verify_cleanup_ownership(rec, expected_run_id, live_core_id.as_deref())
            {
                report.errors.push(reason);
                report.retained.push(format!("hc:hc_core:{}", rec.id));
                continue;
            }
            match self.run_hc(
                &["server", "stop"],
                Duration::from_secs(CLEANUP_TIMEOUT_SECS),
            ) {
                Ok(_) => report.removed += 1,
                Err(e) => {
                    report
                        .errors
                        .push(format!("hc server stop {}: {}", rec.id, e.message));
                    report.retained.push(format!("hc:hc_core:{}", rec.id));
                }
            }
        }

        report
    }
}

// =============================================================================
// Issue #15: Daemon-held `dsh --profile acp` selftest runner (rulings #83 Part 3 & #99)
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn run_dsh_combination(
    run_id: &str,
    host: HostKind,
    host_bin: PathBuf,
    host_version: String,
    host_surface: Option<String>,
    client_version: String,
    nonce: String,
    combo_start: Instant,
    opts: &SelftestOptions,
    paths: &RuntimePaths,
    path_env: &str,
) -> CombinationReport {
    let ws = match SelftestWorkspace::create(run_id, host, SelftestClient::Dsh, paths) {
        Ok(w) => w,
        Err(e) => {
            return CombinationReport {
                host: host.as_str().to_string(),
                host_version,
                host_surface,
                client: "dsh".to_string(),
                client_version,
                status: SelftestStatus::Fail,
                reason_code: Some("workspace_setup_failed".to_string()),
                message: Some(e.message),
                isolation: "temporary_home".to_string(),
                nonce,
                duration_ms: combo_start.elapsed().as_millis() as u64,
                scenarios: Vec::new(),
                cleanup: CleanupReport::default(),
                workspace_retained: None,
            };
        }
    };

    let dsh_home = ws.root.join("dsh_home");
    {
        let mut db = DirBuilder::new();
        db.recursive(true).mode(0o700);
        if let Err(e) = db.create(&dsh_home) {
            let _ = ws.remove();
            return CombinationReport {
                host: host.as_str().to_string(),
                host_version,
                host_surface,
                client: "dsh".to_string(),
                client_version,
                status: SelftestStatus::Fail,
                reason_code: Some("workspace_setup_failed".to_string()),
                message: Some(format!("failed to create isolated dsh_home: {e}")),
                isolation: "temporary_home".to_string(),
                nonce,
                duration_ms: combo_start.elapsed().as_millis() as u64,
                scenarios: Vec::new(),
                cleanup: CleanupReport::default(),
                workspace_retained: None,
            };
        }
    }

    // Ruling #99: NEVER read, copy, link, or redirect to `~/.dsh/.credentials.yaml`.
    // Only use an explicitly authorized `DEEPSEEK_API_KEY` from the invoking process env
    // (or `PATMAT_SELFTEST_DSH_FAKE_AUTH=1` in `test-support` mode for offline fake ACP peers).
    let deepseek_api_key = std::env::var("DEEPSEEK_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    #[cfg(feature = "test-support")]
    let fake_auth =
        paths.test_mode && std::env::var("PATMAT_SELFTEST_DSH_FAKE_AUTH").as_deref() == Ok("1");
    #[cfg(not(feature = "test-support"))]
    let fake_auth = false;

    #[cfg(feature = "test-support")]
    let dsh_bin_override = if paths.test_mode {
        std::env::var("PATMAT_SELFTEST_DSH_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
    } else {
        None
    };
    #[cfg(not(feature = "test-support"))]
    let dsh_bin_override: Option<String> = None;

    let has_safe_auth = deepseek_api_key.is_some() || fake_auth;

    let mut manifest = ResourceManifest::new(run_id);
    let mut dsh_env = DshSelftestEnv::new(
        run_id,
        host,
        host_bin,
        &ws,
        dsh_home,
        deepseek_api_key,
        dsh_bin_override,
        paths,
        path_env,
    );

    let mut scenarios = Vec::new();
    let mut top_reason: Option<String> = None;
    let mut top_message: Option<String> = None;
    let mut status;

    if !has_safe_auth {
        // Ruling #99: run real zero-credential, zero-paid-call isolated ACP probe against real
        // `dsh --profile acp`, prove MCP mount + binding + exit/shell exclusion, and honestly
        // report `status = "unverified"`, `reason_code = "authentication_unavailable"`.
        let probe_started = Instant::now();
        let probe_marker = make_marker(run_id, "dsh-probe", "acp", &nonce);
        match dsh_env.run_zero_credential_probe(&mut manifest, &ws.manifest_path) {
            Ok(probe_note) => {
                scenarios.push(ScenarioReport {
                    name: "acp_binding_and_mcp_probe".to_string(),
                    status: SelftestStatus::Pass,
                    reason_code: None,
                    message: Some(probe_note),
                    marker: probe_marker,
                    ask_id: None,
                    secondary_ask_id: None,
                    expected_target: None,
                    observed_target: None,
                    delivery_state: None,
                    first_reply_location: None,
                    requery_location: None,
                    secondary_first_reply_location: None,
                    secondary_requery_location: None,
                    reply_sha256: None,
                    secondary_reply_sha256: None,
                    reply_order: None,
                    observation_source: Some("daemon_dsh_acp_probe".to_string()),
                    duration_ms: probe_started.elapsed().as_millis() as u64,
                });
                for (sc_name, dir) in [
                    ("round_trip_initiate", "a2r"),
                    ("round_trip_receive", "r2a"),
                ] {
                    scenarios.push(ScenarioReport {
                        name: sc_name.to_string(),
                        status: SelftestStatus::Unverified,
                        reason_code: Some("authentication_unavailable".to_string()),
                        message: Some(
                            "DEEPSEEK_API_KEY is not set; per ruling #99 ~/.dsh/.credentials.yaml is never copied or linked into isolated DSH_HOME."
                                .to_string(),
                        ),
                        marker: make_marker(run_id, sc_name, dir, &nonce),
                        ask_id: None,
                        secondary_ask_id: None,
                        expected_target: None,
                        observed_target: None,
                        delivery_state: None,
                        first_reply_location: None,
                        requery_location: None,
                        secondary_first_reply_location: None,
                        secondary_requery_location: None,
                        reply_sha256: None,
                        secondary_reply_sha256: None,
                        reply_order: None,
                        observation_source: Some("none".to_string()),
                        duration_ms: 0,
                    });
                }
                status = SelftestStatus::Unverified;
                top_reason = Some("authentication_unavailable".to_string());
                top_message = Some(
                    "Zero-credential ACP initialize + session/new + ordinary patmat mcp mount + host binding + post-exit exclusion PASSED; bidirectional model Q&A is UNVERIFIED without authorized DEEPSEEK_API_KEY (ruling #99)."
                        .to_string(),
                );
            }
            Err(err) => {
                status = SelftestStatus::Fail;
                top_reason = Some(err.code.as_str().to_string());
                top_message = Some(err.message);
            }
        }
    } else {
        match dsh_env.setup_three_agents(SelftestClient::Dsh, &mut manifest, &ws.manifest_path) {
            Ok(agents) => {
                #[cfg(feature = "test-support")]
                let timeout = if paths.test_mode {
                    std::env::var("PATMAT_SELFTEST_TEST_DEADLINE_SECS")
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                        .filter(|&n| n > 0)
                        .map(Duration::from_secs)
                        .unwrap_or_else(|| Duration::from_secs(opts.timeout_secs))
                } else {
                    Duration::from_secs(opts.timeout_secs)
                };
                #[cfg(not(feature = "test-support"))]
                let timeout = Duration::from_secs(opts.timeout_secs);

                scenarios =
                    run_four_scenarios(run_id, &nonce, host, &dsh_env, &agents, paths, timeout);
                let sc_statuses: Vec<SelftestStatus> = scenarios.iter().map(|s| s.status).collect();
                status = aggregate_status(&sc_statuses);
            }
            Err(err) => {
                status = SelftestStatus::Fail;
                top_reason = Some(err.code.as_str().to_string());
                top_message = Some(err.message);
            }
        }
    }

    let mut cleanup = CleanupReport {
        created: manifest.resources.len(),
        removed: 0,
        retained: Vec::new(),
        errors: Vec::new(),
    };
    let mut workspace_retained = None;

    if status != SelftestStatus::Pass && opts.keep_on_fail {
        for rec in &manifest.resources {
            cleanup
                .retained
                .push(format!("{}:{}:{}", rec.host, rec.kind, rec.id));
        }
        workspace_retained = Some(ws.root.to_string_lossy().into_owned());
        let _ = write_private_json(&ws.manifest_path, &manifest);
    } else {
        let teardown = dsh_env.cleanup(&manifest, run_id);
        cleanup.removed = teardown.removed;
        cleanup.retained.extend(teardown.retained);
        cleanup.errors.extend(teardown.errors);
        if let Err(e) = ws.remove() {
            cleanup
                .errors
                .push(format!("failed to remove temp workspace: {e}"));
        }
        if !cleanup.errors.is_empty() && status != SelftestStatus::Fail {
            status = SelftestStatus::Fail;
            top_reason = Some("cleanup_failed".to_string());
            top_message = Some(cleanup.errors.join("; "));
        }
    }

    CombinationReport {
        host: host.as_str().to_string(),
        host_version,
        host_surface,
        client: "dsh".to_string(),
        client_version,
        status,
        reason_code: top_reason,
        message: top_message,
        isolation: "temporary_home".to_string(),
        nonce,
        duration_ms: combo_start.elapsed().as_millis() as u64,
        scenarios,
        cleanup,
        workspace_retained,
    }
}

struct DshSelftestEnv {
    run_id: String,
    host: HostKind,
    herdr: Option<HerdrSelftestEnv>,
    hc: Option<HcSelftestEnv>,
    work_dir: PathBuf,
    dsh_home: PathBuf,
    patmat_exe: PathBuf,
    deepseek_api_key: Option<String>,
    dsh_bin_override: Option<String>,
    paths: RuntimePaths,
    bound_panes: Vec<(String, String)>, // (endpoint, pane_id)
}

impl DshSelftestEnv {
    #[allow(clippy::too_many_arguments)]
    fn new(
        run_id: &str,
        host: HostKind,
        host_bin: PathBuf,
        ws: &SelftestWorkspace,
        dsh_home: PathBuf,
        deepseek_api_key: Option<String>,
        dsh_bin_override: Option<String>,
        paths: &RuntimePaths,
        orig_path: &str,
    ) -> Self {
        let patmat_exe = std::env::current_exe().unwrap_or_else(|_| ws.patmat_wrapper.clone());
        let (herdr, hc) = match host {
            HostKind::Herdr => (
                Some(HerdrSelftestEnv::new(
                    run_id, host_bin, ws, paths, orig_path,
                )),
                None,
            ),
            HostKind::Hc => (
                None,
                Some(HcSelftestEnv::new(run_id, host_bin, ws, paths, orig_path)),
            ),
        };
        DshSelftestEnv {
            run_id: run_id.to_string(),
            host,
            herdr,
            hc,
            work_dir: ws.work_dir.clone(),
            dsh_home,
            patmat_exe,
            deepseek_api_key,
            dsh_bin_override,
            paths: paths.clone(),
            bound_panes: Vec::new(),
        }
    }

    /// Start the isolated host session/core and return `(session_name, endpoint, host_gen, precreated_panes)`.
    fn start_isolated_host(
        &mut self,
        pane_labels: &[&str],
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
    ) -> Result<(String, String, String, Vec<String>), PatmatError> {
        match self.host {
            HostKind::Herdr => {
                let h = self.herdr.as_mut().expect("herdr env present");
                let mut srv = Command::new(&h.herdr_bin);
                srv.args(["--session", &h.session_name, "server"]);
                srv.env("PATH", &h.augmented_path);
                for k in [
                    "HERDR_ENV",
                    "HERDR_PANE_ID",
                    "HERDR_SOCKET_PATH",
                    "HERDR_WORKSPACE_ID",
                    "HERDR_TAB_ID",
                    "HC_TERMINAL_ID",
                    "HC_TERMINAL_SOCKET",
                    "HC_SOCKET",
                    "HC_SCOPE",
                ] {
                    srv.env_remove(k);
                }
                srv.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                let child = srv.spawn().map_err(|e| {
                    PatmatError::new(
                        ErrorCode::HostUnavailable,
                        format!("failed to start isolated herdr session: {e}"),
                    )
                    .with_stage("selftest")
                    .with_host("herdr")
                })?;
                h.server_child = Some(child);

                let deadline = Instant::now() + Duration::from_secs(15);
                let mut sock_found: Option<String> = None;
                while Instant::now() < deadline {
                    if let Ok(out) =
                        h.run_herdr(&["session", "list", "--json"], false, PROBE_TIMEOUT)
                    {
                        if let Ok(v) = serde_json::from_str::<Value>(&out) {
                            if let Some(arr) = v.get("sessions").and_then(Value::as_array) {
                                for s in arr {
                                    if s.get("name").and_then(Value::as_str)
                                        == Some(h.session_name.as_str())
                                        && s.get("running").and_then(Value::as_bool) == Some(true)
                                    {
                                        if let Some(sp) =
                                            s.get("socket_path").and_then(Value::as_str)
                                        {
                                            sock_found = Some(sp.to_string());
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if sock_found.is_some() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(200));
                }
                let Some(socket_path) = sock_found else {
                    return Err(PatmatError::new(
                        ErrorCode::HostUnavailable,
                        format!(
                            "isolated herdr session {} did not become ready within 15s",
                            h.session_name
                        ),
                    )
                    .with_stage("selftest")
                    .with_host("herdr"));
                };
                let host_gen = socket_generation(&socket_path);
                h.socket_path = Some(socket_path.clone());
                manifest.push_and_save(
                    manifest_path,
                    ResourceRecord {
                        run_id: self.run_id.clone(),
                        kind: "herdr_session".to_string(),
                        host: "herdr".to_string(),
                        id: h.session_name.clone(),
                        endpoint: Some(socket_path.clone()),
                        host_generation: Some(host_gen.clone()),
                        instance_id: None,
                        created_at_ms: now_utc_ms(),
                    },
                );

                let cwd_str = self.work_dir.to_string_lossy().into_owned();
                let path_env_arg = format!("PATH={}", h.augmented_path);
                let mut panes = Vec::new();
                let mut ws_id = String::new();
                for (idx, label) in pane_labels.iter().enumerate() {
                    let mut args: Vec<String> = if idx == 0 {
                        vec![
                            "workspace".into(),
                            "create".into(),
                            "--cwd".into(),
                            cwd_str.clone(),
                            "--label".into(),
                            (*label).into(),
                            "--env".into(),
                            path_env_arg.clone(),
                            "--no-focus".into(),
                        ]
                    } else {
                        vec![
                            "tab".into(),
                            "create".into(),
                            "--workspace".into(),
                            ws_id.clone(),
                            "--cwd".into(),
                            cwd_str.clone(),
                            "--label".into(),
                            (*label).into(),
                            "--env".into(),
                            path_env_arg.clone(),
                            "--no-focus".into(),
                        ]
                    };
                    if h.test_mode {
                        args.extend([
                            "--env".into(),
                            "PATMAT_TEST_MODE=1".into(),
                            "--env".into(),
                            format!("PATMAT_STATE_DIR={}", self.paths.state_dir.display()),
                            "--env".into(),
                            format!("PATMAT_SOCKET={}", self.paths.socket_path.display()),
                        ]);
                        if let Ok(ms) = std::env::var("MOCK_STATE") {
                            args.extend(["--env".into(), format!("MOCK_STATE={ms}")]);
                        }
                    }
                    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                    let out = h.run_herdr(&refs, true, Duration::from_secs(10))?;
                    let val: Value = serde_json::from_str(&out).map_err(|e| {
                        PatmatError::new(
                            ErrorCode::HostUnsupported,
                            format!("herdr pane create returned invalid JSON: {e}"),
                        )
                        .with_stage("selftest")
                        .with_host("herdr")
                    })?;
                    if idx == 0 {
                        ws_id = val
                            .pointer("/result/workspace/workspace_id")
                            .or_else(|| val.pointer("/result/workspace/id"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                    }
                    let pane = val
                        .pointer("/result/root_pane/pane_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            PatmatError::new(
                                ErrorCode::HostUnsupported,
                                "herdr create missing root_pane.pane_id",
                            )
                            .with_stage("selftest")
                            .with_host("herdr")
                        })?
                        .to_string();
                    manifest.push_and_save(
                        manifest_path,
                        ResourceRecord {
                            run_id: self.run_id.clone(),
                            kind: "herdr_pane".to_string(),
                            host: "herdr".to_string(),
                            id: pane.clone(),
                            endpoint: Some(socket_path.clone()),
                            host_generation: Some(host_gen.clone()),
                            instance_id: None,
                            created_at_ms: now_utc_ms(),
                        },
                    );
                    panes.push(pane);
                }
                Ok((h.session_name.clone(), socket_path, host_gen, panes))
            }
            HostKind::Hc => {
                let hc = self.hc.as_mut().expect("hc env present");
                for dir in [&hc.xdg_run, &hc.xdg_state, &hc.xdg_cfg] {
                    let mut db = DirBuilder::new();
                    db.recursive(true).mode(0o700);
                    db.create(dir).map_err(|e| {
                        PatmatError::new(
                            ErrorCode::InternalError,
                            format!("failed to create {}: {e}", dir.display()),
                        )
                        .with_stage("selftest")
                        .with_host("hc")
                    })?;
                }
                let cfg_dir = hc.xdg_cfg.join("herdr-core");
                let _ = fs::create_dir_all(&cfg_dir);
                let _ = fs::write(
                    cfg_dir.join("config.toml"),
                    "notes = false\ndraft_wait = 0\n",
                );
                let start_out =
                    hc.run_hc(&["server", "start", "--json"], Duration::from_secs(15))?;
                let start_val: Value = serde_json::from_str(&start_out).map_err(|e| {
                    PatmatError::new(
                        ErrorCode::HostUnsupported,
                        format!("hc server start --json returned invalid JSON: {e}"),
                    )
                    .with_stage("selftest")
                    .with_host("hc")
                })?;
                let core_id = start_val
                    .pointer("/core/id")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let sock_path = hc
                    .xdg_run
                    .join("herdr-core")
                    .join(format!("{}.sock", hc.session_name));
                let socket_str = sock_path.to_string_lossy().into_owned();
                let host_gen = socket_generation(&socket_str);
                hc.core_id = Some(core_id.clone());
                hc.socket_path = Some(socket_str.clone());
                manifest.push_and_save(
                    manifest_path,
                    ResourceRecord {
                        run_id: self.run_id.clone(),
                        kind: "hc_core".to_string(),
                        host: "hc".to_string(),
                        id: hc.session_name.clone(),
                        endpoint: Some(socket_str.clone()),
                        host_generation: Some(core_id),
                        instance_id: None,
                        created_at_ms: now_utc_ms(),
                    },
                );
                Ok((hc.session_name.clone(), socket_str, host_gen, Vec::new()))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn launch_one_dsh(
        &mut self,
        session_name: &str,
        endpoint: &str,
        host_gen: &str,
        pane_id: Option<String>,
        full_name: &str,
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
    ) -> Result<DshSessionSummary, PatmatError> {
        let dsh_sub_home = self.dsh_home.join(full_name);
        let _ = fs::create_dir_all(&dsh_sub_home);
        let (hc_session, hc_xdg_run, hc_xdg_state, hc_xdg_cfg) = match &self.hc {
            Some(hc) => (
                Some(hc.session_name.clone()),
                Some(hc.xdg_run.to_string_lossy().into_owned()),
                Some(hc.xdg_state.to_string_lossy().into_owned()),
                Some(hc.xdg_cfg.to_string_lossy().into_owned()),
            ),
            None => (None, None, None, None),
        };
        let req = DshLaunchRequest {
            host: self.host,
            session_name: session_name.to_string(),
            endpoint: endpoint.to_string(),
            host_generation: host_gen.to_string(),
            pane_id,
            full_name: full_name.to_string(),
            short_label: Some(full_name.to_string()),
            cwd: self.work_dir.to_string_lossy().into_owned(),
            dsh_home: dsh_sub_home.to_string_lossy().into_owned(),
            patmat_bin: Some(self.patmat_exe.to_string_lossy().into_owned()),
            deepseek_api_key: self.deepseek_api_key.clone(),
            dsh_bin_override: self.dsh_bin_override.clone(),
            hc_session,
            hc_xdg_runtime_dir: hc_xdg_run,
            hc_xdg_state_home: hc_xdg_state,
            hc_xdg_config_home: hc_xdg_cfg,
        };
        let mut client = DaemonClient::connect_or_start(&self.paths, ClientKind::Selftest)?;
        let mut params = serde_json::to_value(&req).map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("serialize dsh_launch: {e}"),
            )
        })?;
        if let Some(obj) = params.as_object_mut() {
            obj.insert("action".into(), json!("dsh_launch"));
        }
        let summary: DshSessionSummary =
            client.call_with_timeout("selftest", &params, Duration::from_secs(60))?;
        self.bound_panes
            .push((summary.endpoint.clone(), summary.pane_id.clone()));

        if self.host == HostKind::Hc {
            let core_id = self
                .hc
                .as_ref()
                .and_then(|h| h.core_id.clone())
                .unwrap_or_else(|| host_gen.to_string());
            manifest.push_and_save(
                manifest_path,
                ResourceRecord {
                    run_id: self.run_id.clone(),
                    kind: "hc_terminal".to_string(),
                    host: "hc".to_string(),
                    id: summary.pane_id.clone(),
                    endpoint: Some(endpoint.to_string()),
                    host_generation: Some(core_id),
                    instance_id: Some(summary.instance_id.clone()),
                    created_at_ms: now_utc_ms(),
                },
            );
        }

        Ok(summary)
    }

    fn close_one_dsh(&self, endpoint: &str, pane_id: &str) {
        if let Ok(mut client) = DaemonClient::connect_or_start(&self.paths, ClientKind::Selftest) {
            let params = json!({
                "action": "dsh_close",
                "host": self.host,
                "endpoint": endpoint,
                "pane_id": pane_id,
            });
            let _ =
                client.call_with_timeout::<_, Value>("selftest", &params, Duration::from_secs(10));
        }
    }

    /// Zero-credential, zero-paid-call real `dsh --profile acp` probe (ruling #99):
    /// Proves `initialize` + `session/new` + ordinary `patmat-rs mcp` mount + live host/process
    /// binding + `who` discovery + clean `session/close` + immediate post-exit exclusion.
    fn run_zero_credential_probe(
        &mut self,
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
    ) -> Result<String, PatmatError> {
        let (session_name, endpoint, host_gen, panes) =
            self.start_isolated_host(&["selftest-dsh"], manifest, manifest_path)?;
        let target_pane = panes.into_iter().next();

        let summary = self.launch_one_dsh(
            &session_name,
            &endpoint,
            &host_gen,
            target_pane,
            "selftest-dsh",
            manifest,
            manifest_path,
        )?;
        if !summary.mcp_mounted || summary.acp_session_id.is_empty() {
            return Err(PatmatError::new(
                ErrorCode::HostUnsupported,
                "dsh ACP probe did not establish sessionId with mounted ordinary patmat mcp",
            )
            .with_stage("selftest")
            .with_host(self.host.as_str()));
        }

        // Verify Daemon `who` lists this exact bound `dsh` instance!
        let claims = make_dsh_claims(
            self.host,
            &endpoint,
            &summary.pane_id,
            &self.work_dir.to_string_lossy(),
        );
        let who = daemon_who(&self.paths, &claims)?;
        let listed = who.agents.iter().any(|a| {
            a.get("pane_id").and_then(Value::as_str) == Some(summary.pane_id.as_str())
                && a.get("agent").and_then(Value::as_str) == Some("dsh")
                && a.get("channel").and_then(Value::as_str) == Some("dsh_acp")
                && a.get("acp_session_id").and_then(Value::as_str)
                    == Some(summary.acp_session_id.as_str())
        });
        if !listed {
            return Err(PatmatError::new(
                ErrorCode::IdentityUnverified,
                format!(
                    "daemon who did not list bound dsh ACP instance {} ({})",
                    summary.full_name, summary.pane_id
                ),
            )
            .with_stage("selftest")
            .with_host(self.host.as_str()));
        }

        // Close cleanly via ACP `session/close` + EOF and verify immediate post-exit exclusion!
        self.close_one_dsh(&summary.endpoint, &summary.pane_id);
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        let mut excluded = false;
        while Instant::now() < exit_deadline {
            match daemon_who(&self.paths, &claims) {
                Err(_) => {
                    // Expected on plain shell (`herdr`) or finished terminal (`hc`)!
                    excluded = true;
                    break;
                }
                Ok(after) => {
                    if !after.agents.iter().any(|a| {
                        a.get("pane_id").and_then(Value::as_str) == Some(summary.pane_id.as_str())
                    }) {
                        excluded = true;
                        break;
                    }
                }
            }
            thread::sleep(Duration::from_millis(150));
        }
        if !excluded {
            return Err(PatmatError::new(
                ErrorCode::StaleInstance,
                format!(
                    "dsh instance on {} remained listed after ACP close/exit",
                    summary.pane_id
                ),
            )
            .with_stage("selftest")
            .with_host(self.host.as_str()));
        }

        Ok(format!(
            "acp_session_id={} agent={}/{} pane={} wrapper_pid={} dsh_pid={} mcp_mounted={} mcp_child_verified={} model_options={} post_exit_excluded=true pane_input_writes=0",
            summary.acp_session_id,
            summary.agent_name.as_deref().unwrap_or("unknown"),
            summary.agent_version.as_deref().unwrap_or("unknown"),
            summary.pane_id,
            summary.wrapper_pid,
            summary.dsh_pid,
            summary.mcp_mounted,
            summary.mcp_child_verified,
            summary.model_options_count,
        ))
    }
}

impl IsolatedHostEnv for DshSelftestEnv {
    fn setup_three_agents(
        &mut self,
        _client: SelftestClient,
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
    ) -> Result<ThreeAgents, PatmatError> {
        let labels = ["selftest-a", "selftest-b", "selftest-r"];
        let (session_name, endpoint, host_gen, panes) =
            self.start_isolated_host(&labels, manifest, manifest_path)?;

        let mut slots = Vec::new();
        for (idx, name) in labels.iter().enumerate() {
            let pane_opt = panes.get(idx).cloned();
            let summary = self.launch_one_dsh(
                &session_name,
                &endpoint,
                &host_gen,
                pane_opt,
                name,
                manifest,
                manifest_path,
            )?;
            let claims = make_dsh_claims(
                self.host,
                &summary.endpoint,
                &summary.pane_id,
                &self.work_dir.to_string_lossy(),
            );
            slots.push(AgentSlot {
                name: (*name).to_string(),
                location: format!(
                    "{}/{}/{}",
                    self.host.as_str(),
                    session_name,
                    summary.pane_id
                ),
                claims,
                pane_id: summary.pane_id,
            });
        }

        let init_a = slots.remove(0);
        let init_b = slots.remove(0);
        let resp = slots.remove(0);
        wait_for_roster_ready(
            &self.paths,
            &init_a.claims,
            &["selftest-a", "selftest-b", "selftest-r"],
        )?;

        Ok(ThreeAgents {
            session_label: format!("{}/{}", self.host.as_str(), session_name),
            init_a,
            init_b,
            resp,
        })
    }

    fn send_user_prompt(&self, slot: &AgentSlot, prompt: &str) -> Result<(), PatmatError> {
        let endpoint = match self.host {
            HostKind::Herdr => slot.claims.socket_path.as_deref().unwrap_or(""),
            HostKind::Hc => slot
                .claims
                .hc_terminal_socket
                .as_deref()
                .unwrap_or("default"),
        };
        let mut client = DaemonClient::connect_or_start(&self.paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "dsh_prompt",
            "host": self.host,
            "endpoint": endpoint,
            "pane_id": slot.pane_id,
            "prompt": prompt,
            "wait_complete": false,
            "timeout_secs": 35,
        });
        let _: AcpTranscriptSnapshot =
            client.call_with_timeout("selftest", &params, Duration::from_secs(45))?;
        Ok(())
    }

    fn read_screen(&self, slot: &AgentSlot) -> Result<String, PatmatError> {
        let endpoint = match self.host {
            HostKind::Herdr => slot.claims.socket_path.as_deref().unwrap_or(""),
            HostKind::Hc => slot
                .claims
                .hc_terminal_socket
                .as_deref()
                .unwrap_or("default"),
        };
        let mut client = DaemonClient::connect_or_start(&self.paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "dsh_events",
            "host": self.host,
            "endpoint": endpoint,
            "pane_id": slot.pane_id,
        });
        let snap: AcpTranscriptSnapshot =
            client.call_with_timeout("selftest", &params, Duration::from_secs(10))?;
        let mut rendered = String::new();
        rendered.push_str(&snap.assistant_text);
        for tc in &snap.tool_calls {
            rendered.push('\n');
            rendered.push_str(&format!("[tool {} status={}]", tc.title, tc.status));
            if let Some(ref inp) = tc.raw_input {
                rendered.push(' ');
                rendered.push_str(&inp.to_string());
            }
            if let Some(ref out) = tc.output_text {
                rendered.push('\n');
                rendered.push_str(out);
            }
        }
        Ok(rendered)
    }

    fn cleanup(&mut self, manifest: &ResourceManifest, expected_run_id: &str) -> CleanupReport {
        // Close all daemon-held ACP sessions first so `dsh` & `dsh-bridge` exit cleanly.
        let panes = std::mem::take(&mut self.bound_panes);
        for (ep, pane) in panes {
            self.close_one_dsh(&ep, &pane);
        }
        if let Some(ref mut h) = self.herdr {
            return h.cleanup(manifest, expected_run_id);
        }
        if let Some(ref mut hc) = self.hc {
            return hc.cleanup(manifest, expected_run_id);
        }
        CleanupReport::default()
    }
}

fn make_dsh_claims(host: HostKind, endpoint: &str, pane_id: &str, cwd: &str) -> CallerClaims {
    CallerClaims {
        host: Some(host),
        pane_id: Some(pane_id.to_string()),
        socket_path: if host == HostKind::Herdr {
            Some(endpoint.to_string())
        } else {
            None
        },
        hc_terminal_socket: if host == HostKind::Hc {
            Some(endpoint.to_string())
        } else {
            None
        },
        hc_scope: None,
        thread_id: None,
        cwd: Some(cwd.to_string()),
        pid: Some(std::process::id()),
    }
}

fn wait_for_roster_ready(
    paths: &RuntimePaths,
    claims: &CallerClaims,
    expected_names: &[&str],
) -> Result<(), PatmatError> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last_err = None;
    while Instant::now() < deadline {
        match daemon_who(paths, claims) {
            Ok(who) => {
                let names: HashSet<&str> = who
                    .agents
                    .iter()
                    .filter_map(|a| a.get("name").and_then(Value::as_str))
                    .collect();
                if expected_names.iter().all(|n| names.contains(n)) {
                    return Ok(());
                }
                last_err = Some(PatmatError::new(
                    ErrorCode::HostUnavailable,
                    format!(
                        "waiting for selftest agents {:?} on daemon roster; currently {:?}",
                        expected_names, names
                    ),
                ));
            }
            Err(e) => last_err = Some(e),
        }
        thread::sleep(Duration::from_millis(300));
    }
    Err(last_err.unwrap_or_else(|| {
        PatmatError::new(
            ErrorCode::HostUnavailable,
            "timed out waiting for selftest agents on daemon roster",
        )
    }))
}

// =============================================================================
// Small local helpers
// =============================================================================

struct SimpleCmdOut {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run_cmd_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    host_label: &str,
) -> Result<SimpleCmdOut, PatmatError> {
    let mut child = cmd.spawn().map_err(|e| {
        PatmatError::new(
            ErrorCode::HostUnavailable,
            format!("failed to spawn {host_label}: {e}"),
        )
        .with_stage("selftest")
        .with_host(host_label)
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = std::io::Read::read_to_end(&mut r, &mut buf);
        }
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = std::io::Read::read_to_end(&mut r, &mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PatmatError::new(
                        ErrorCode::HostUnavailable,
                        format!(
                            "{host_label} command timed out after {}s",
                            timeout.as_secs()
                        ),
                    )
                    .with_stage("selftest")
                    .with_host(host_label));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(PatmatError::new(
                    ErrorCode::HostUnavailable,
                    format!("error waiting for {host_label}: {e}"),
                )
                .with_stage("selftest")
                .with_host(host_label));
            }
        }
    };

    Ok(SimpleCmdOut {
        status,
        stdout: String::from_utf8_lossy(&out_handle.join().unwrap_or_default()).into_owned(),
        stderr: String::from_utf8_lossy(&err_handle.join().unwrap_or_default()).into_owned(),
    })
}

fn find_on_path(path_env: &str, name: &str) -> Option<PathBuf> {
    for dir in path_env.split(':').filter(|s| !s.is_empty()) {
        let cand = Path::new(dir).join(name);
        if let Ok(meta) = fs::metadata(&cand) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return Some(cand);
            }
        }
    }
    None
}

fn probe_version(bin: &Path, path_env: &str) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.arg("--version");
    cmd.env("PATH", path_env);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = run_cmd_with_timeout(cmd, PROBE_TIMEOUT, "probe").ok()?;
    let combined = if out.stdout.trim().is_empty() {
        out.stderr
    } else {
        out.stdout
    };
    combined
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
}

fn detect_host_surface(host: HostKind, host_version: &str, path_env: &str) -> String {
    match host {
        HostKind::Herdr => format!("{host_version} (isolated headless session)"),
        HostKind::Hc => {
            if let Some(app_bin) = find_on_path(path_env, "herdr-app") {
                let mut cmd = Command::new(app_bin);
                cmd.arg("status");
                cmd.env("PATH", path_env);
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                if matches!(
                    run_cmd_with_timeout(cmd, PROBE_TIMEOUT, "herdr-app"),
                    Ok(ref o) if o.status == Some(0)
                ) {
                    return format!("{host_version} (isolated herdr-core; Herdr.app GUI running)");
                }
            }
            format!("{host_version} (isolated herdr-core; Herdr.app GUI not running)")
        }
    }
}

fn detect_git_revision() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return VERSION.to_string();
    };
    let mut cur = exe.parent();
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            if let Ok(out) = Command::new("git")
                .args(["-C", &dir.to_string_lossy(), "rev-parse", "--short", "HEAD"])
                .stdin(Stdio::null())
                .output()
            {
                if out.status.success() {
                    let rev = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !rev.is_empty() {
                        return rev;
                    }
                }
            }
            break;
        }
        cur = dir.parent();
    }
    VERSION.to_string()
}

fn socket_generation(path: &str) -> String {
    if let Ok(meta) = fs::metadata(path) {
        format!("sock:{}:{}", meta.dev(), meta.ino())
    } else {
        format!("logical:{path}")
    }
}

fn write_private_json<T: Serialize>(path: &Path, val: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(val).map_err(std::io::Error::other)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(&bytes)?;
    f.write_all(b"\n")?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_core::envelope::SubjectSource;
    use patmat_proto::{AskFromInfo, AskToInfo, ReplyInfo};

    fn sample_record(
        id: &str,
        from_pane: &str,
        to_pane: &str,
        reply_body: Option<&str>,
    ) -> RequestRecord {
        RequestRecord {
            id: id.to_string(),
            operation_id: "op_0123456789abcdef0123456789abcdef".to_string(),
            from: AskFromInfo {
                from_type: "agent".to_string(),
                id: "i_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                connection_id: None,
                conversation_id: None,
                address: format!("selftest-a@{from_pane}"),
                pane_id: Some(from_pane.to_string()),
                session_id: Some("ws_11111111111111111111111111111111".to_string()),
            },
            to: AskToInfo {
                instance_id: "i_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                host: HostKind::Herdr,
                session_id: "ws_11111111111111111111111111111111".to_string(),
                pane_id: to_pane.to_string(),
                address: "selftest-r".to_string(),
            },
            subject: "selftest-s1".to_string(),
            subject_source: SubjectSource::Explicit,
            created_at: 1_700_000_000_000,
            delivery: "delivered".to_string(),
            execution: "unknown".to_string(),
            answer: if reply_body.is_some() {
                "answered".to_string()
            } else {
                "pending".to_string()
            },
            acceptance: "unverified".to_string(),
            reply: reply_body.map(|b| ReplyInfo {
                kind: "answer".to_string(),
                by_instance_id: "i_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                by_address: format!("selftest-r@{to_pane}"),
                body: b.to_string(),
                saved_at: 1_700_000_001_000,
            }),
            notification: reply_body.map(|_| "delivered".to_string()),
            timed_out: false,
        }
    }

    #[test]
    fn parses_valid_and_invalid_selftest_args() {
        let ok = parse_selftest_args(&[
            "--host".into(),
            "all".into(),
            "--client".into(),
            "codex".into(),
            "--confirm-paid".into(),
            "--keep-on-fail".into(),
            "--timeout".into(),
            "60".into(),
            "--json".into(),
        ])
        .unwrap();
        assert_eq!(ok.host, HostSelector::All);
        assert_eq!(ok.client, ClientSelector::Codex);
        assert!(ok.yes && ok.keep_on_fail && ok.as_json);
        assert_eq!(ok.timeout_secs, 60);

        assert_eq!(
            parse_selftest_args(&["--host".into(), "herdr".into()])
                .unwrap_err()
                .code,
            ErrorCode::Usage
        );
        assert_eq!(
            parse_selftest_args(&[
                "--host".into(),
                "herdr".into(),
                "--client".into(),
                "codex".into(),
                "--timeout".into(),
                "5".into(),
            ])
            .unwrap_err()
            .code,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn rejects_delivery_receipt_only_and_missing_window_and_cross_wire() {
        let id = "selftest-a-0123456789abcdef0123456789abcdef";
        let tok_a = "PM1R-st_1234-s1-aaaa";
        let tok_b = "PM1R-st_1234-s1-bbbb";

        // 1. Delivery receipt alone (answer=pending) MUST FAIL.
        let pending = sample_record(id, "w1:p1", "w1:p3", None);
        let rep = evaluate_round_trip(&RoundTripCheckInput {
            scenario_name: "round_trip_initiate",
            marker: "PM1-test",
            expected_reply_token: tok_a,
            forbidden_tokens: &[],
            expected_requester_pane: "w1:p1",
            expected_target_pane: "w1:p3",
            expected_target_label: "herdr/st/selftest-r@w1:p3",
            expected_requester_location: "herdr/st/w1:p1",
            daemon_record: Some(&pending),
            requery_record: Some(&pending),
            requester_screen_delta: Some("Delivered ask"),
            other_screens: &[],
            duration_ms: 100,
        });
        assert_eq!(rep.status, SelftestStatus::Fail);
        assert_eq!(
            rep.reason_code.as_deref(),
            Some("receipt_only_not_answered")
        );

        // 2. Daemon saved reply, but originating window did NOT show it -> MUST FAIL.
        let answered = sample_record(id, "w1:p1", "w1:p3", Some(&format!("Here is {tok_a}")));
        let rep = evaluate_round_trip(&RoundTripCheckInput {
            scenario_name: "round_trip_initiate",
            marker: "PM1-test",
            expected_reply_token: tok_a,
            forbidden_tokens: &[],
            expected_requester_pane: "w1:p1",
            expected_target_pane: "w1:p3",
            expected_target_label: "herdr/st/selftest-r@w1:p3",
            expected_requester_location: "herdr/st/w1:p1",
            daemon_record: Some(&answered),
            requery_record: Some(&answered),
            requester_screen_delta: Some("nothing arrived here"),
            other_screens: &[],
            duration_ms: 100,
        });
        assert_eq!(rep.status, SelftestStatus::Fail);
        assert_eq!(rep.reason_code.as_deref(), Some("missing_window_reply"));

        // 3. Cross-wire: reply leaked into other requester's screen -> MUST FAIL.
        let win_a = format!("[pat&mat reply {id}] {tok_a}");
        let leaked_b = format!("[pat&mat reply {id}] {tok_a}");
        let rep = evaluate_round_trip(&RoundTripCheckInput {
            scenario_name: "concurrent_reverse_order",
            marker: "PM1-test",
            expected_reply_token: tok_a,
            forbidden_tokens: &[tok_b],
            expected_requester_pane: "w1:p1",
            expected_target_pane: "w1:p3",
            expected_target_label: "herdr/st/selftest-r@w1:p3",
            expected_requester_location: "herdr/st/w1:p1",
            daemon_record: Some(&answered),
            requery_record: Some(&answered),
            requester_screen_delta: Some(&win_a),
            other_screens: &[("herdr/st/w1:p2", &leaked_b)],
            duration_ms: 100,
        });
        assert_eq!(rep.status, SelftestStatus::Fail);
        assert_eq!(rep.reason_code.as_deref(), Some("cross_wire_detected"));

        // 4. All evidence present + matching re-query + clean peer screen -> PASS!
        let rep = evaluate_round_trip(&RoundTripCheckInput {
            scenario_name: "round_trip_initiate",
            marker: "PM1-test",
            expected_reply_token: tok_a,
            forbidden_tokens: &[tok_b],
            expected_requester_pane: "w1:p1",
            expected_target_pane: "w1:p3",
            expected_target_label: "herdr/st/selftest-r@w1:p3",
            expected_requester_location: "herdr/st/w1:p1",
            daemon_record: Some(&answered),
            requery_record: Some(&answered),
            requester_screen_delta: Some(&win_a),
            other_screens: &[("herdr/st/w1:p2", "only b stuff")],
            duration_ms: 100,
        });
        assert_eq!(rep.status, SelftestStatus::Pass);
        assert_eq!(rep.first_reply_location.as_deref(), Some("herdr/st/w1:p1"));
        assert_eq!(rep.requery_location.as_deref(), Some("herdr/st/w1:p1"));
    }

    #[test]
    fn cleanup_ownership_refuses_foreign_or_replaced_resources() {
        let rec = ResourceRecord {
            run_id: "st_11111111111111111111111111111111".into(),
            kind: "herdr_session".into(),
            host: "herdr".into(),
            id: "patmat-selftest-11111111".into(),
            endpoint: Some("/tmp/s.sock".into()),
            host_generation: Some("sock:1:100".into()),
            instance_id: None,
            created_at_ms: 1,
        };
        assert!(verify_cleanup_ownership(&rec, &rec.run_id, Some("sock:1:100")).is_ok());
        assert!(verify_cleanup_ownership(&rec, "st_other", Some("sock:1:100")).is_err());
        assert!(verify_cleanup_ownership(&rec, &rec.run_id, Some("sock:1:999")).is_err());

        let prod_rec = ResourceRecord {
            id: "default".into(),
            ..rec
        };
        assert!(verify_cleanup_ownership(&prod_rec, &prod_rec.run_id, Some("sock:1:100")).is_err());
    }

    #[test]
    fn extracts_prefixed_128bit_ids_and_deltas() {
        let text = "Delivered ask selftest-a-0123456789abcdef0123456789abcdef -> selftest-r.";
        assert_eq!(
            extract_prefixed_ids(text, "selftest-a-"),
            vec!["selftest-a-0123456789abcdef0123456789abcdef"]
        );
        assert_eq!(
            screen_delta("line1\nline2\n", "line1\nline2\nline3\n"),
            "line3\n"
        );
    }
}
