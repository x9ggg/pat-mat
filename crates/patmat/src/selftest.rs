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
use crate::daemon::dsh::lifecycle::{
    DshDeliveryAudit, DshLaunchRequest, DshSessionSummary, extract_readonly_account_credentials,
};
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

/// Collaboration transport used by a client during selftest (ruling #106 Q1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelftestTransport {
    PatmatMcp,
    PatmatCli,
}

impl SelftestTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PatmatMcp => "patmat_mcp",
            Self::PatmatCli => "patmat_cli",
        }
    }

    pub fn for_client(client: SelftestClient) -> Self {
        match client {
            SelftestClient::Agy => Self::PatmatCli,
            SelftestClient::Codex
            | SelftestClient::Claude
            | SelftestClient::Grok
            | SelftestClient::Dsh => Self::PatmatMcp,
        }
    }
}

pub fn mcp_status_for_client(client: SelftestClient) -> &'static str {
    match client {
        SelftestClient::Codex | SelftestClient::Claude | SelftestClient::Grok => {
            "isolated_mcp_configured"
        }
        SelftestClient::Agy => "unverified_dotfile_freeze",
        SelftestClient::Dsh => "blocked",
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
    pub allow_existing_auth: bool,
    pub keep_on_fail: bool,
    pub timeout_secs: u64,
    pub as_json: bool,
    pub workspace_root: Option<PathBuf>,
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
    pub transport: String,
    pub mcp_status: String,
    pub workspace_strategy: String,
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
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_strategy: Option<String>,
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
                "\n[{}/{}] status={}  client_ver={}  host_ver={}  transport={}  mcp={}  isolation={} ({})  nonce={}  duration={}ms",
                combo.host,
                combo.client,
                combo.status.as_str(),
                combo.client_version,
                combo.host_version,
                combo.transport,
                combo.mcp_status,
                combo.isolation,
                combo.workspace_strategy,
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

/// Parse `patmat selftest` CLI arguments (rulings Q20, Q27, #147).
pub fn parse_selftest_args(args: &[String]) -> Result<SelftestOptions, PatmatError> {
    let mut host: Option<HostSelector> = None;
    let mut client: Option<ClientSelector> = None;
    let mut yes = false;
    let mut allow_existing_auth = false;
    let mut keep_on_fail = false;
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut as_json = false;
    let mut workspace_root: Option<PathBuf> = None;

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
            "--allow-existing-auth" => {
                allow_existing_auth = true;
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
            "--workspace-root" => {
                let raw = args.get(i + 1).ok_or_else(|| {
                    PatmatError::new(
                        ErrorCode::Usage,
                        "--workspace-root requires an existing trusted directory path",
                    )
                    .with_stage("selftest")
                })?;
                if raw.trim().is_empty() {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "--workspace-root path cannot be empty",
                    )
                    .with_stage("selftest"));
                }
                workspace_root = Some(PathBuf::from(raw));
                i += 2;
            }
            other => {
                return Err(PatmatError::new(
                    ErrorCode::Usage,
                    format!(
                        "selftest: unknown argument {other}. Usage: patmat selftest --host <herdr|hc|all> --client <codex|agy|claude|grok|dsh|all> [--yes|--confirm-paid] [--allow-existing-auth] [--keep-on-fail] [--timeout <30..900>] [--workspace-root <dir>] [--json]"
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
        allow_existing_auth,
        keep_on_fail,
        timeout_secs,
        as_json,
        workspace_root,
    })
}

/// Clients that reuse existing `$HOME` authenticated profiles in live mode (`!test_mode`) and
/// therefore require explicit separate authorization (`--allow-existing-auth` or interactive
/// `/dev/tty` confirmation) per rulings #100 & #147.
pub fn clients_requiring_existing_auth(
    opts: &SelftestOptions,
    test_mode: bool,
) -> Vec<SelftestClient> {
    if test_mode {
        return Vec::new();
    }
    opts.client
        .expand()
        .into_iter()
        .filter(|c| {
            matches!(
                c,
                SelftestClient::Codex
                    | SelftestClient::Agy
                    | SelftestClient::Claude
                    | SelftestClient::Grok
            )
        })
        .collect()
}

/// Format the upfront paid-model cost notice printed before launching any real session (rulings Q27, #147).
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
    let only_dsh = clients.iter().all(|c| *c == SelftestClient::Dsh);
    let includes_dsh = clients.contains(&SelftestClient::Dsh);
    let isolation_note = if only_dsh {
        let base_note = if opts.allow_existing_auth {
            "isolated_workdir_with_existing_auth (isolated temp HOME, DSH_HOME, and ephemeral ACP profile; read-only in-memory Cordis CredentialProvider exposes only deepseek-account-platform grant without modifying ~/.dsh/.credentials.yaml; DEEPSEEK_API_KEY takes priority if set)"
        } else {
            "temporary_home (isolated temp HOME and DSH_HOME; ~/.dsh credentials are never read, copied, or linked; uses DEEPSEEK_API_KEY only if provided; pass --allow-existing-auth for read-only account reuse)"
        };
        match &opts.workspace_root {
            Some(root) => format!("{base_note}; trusted_subdirectory under {}", root.display()),
            None => base_note.to_string(),
        }
    } else {
        let dsh_suffix = if includes_dsh {
            if opts.allow_existing_auth {
                "; dsh uses read-only in-memory account credential provider (isolated_workdir_with_existing_auth) unless DEEPSEEK_API_KEY is set"
            } else {
                "; dsh runs in temporary_home without reusing ~/.dsh"
            }
        } else {
            ""
        };
        match &opts.workspace_root {
            Some(root) => format!(
                "reduced isolation (isolated_workdir_with_existing_auth for existing-auth clients, requires --allow-existing-auth or /dev/tty confirmation; trusted_subdirectory under {}; existing user dotfiles are never modified{dsh_suffix})",
                root.display()
            ),
            None => format!(
                "reduced isolation in live mode (isolated_workdir_with_existing_auth for existing-auth clients, requires --allow-existing-auth or /dev/tty confirmation; isolated system temp workspace + dedicated test sessions; existing user dotfiles are never modified{dsh_suffix})"
            ),
        }
    };
    format!(
        "patmat selftest cost notice:\n  host: {}  client: {}  combinations: {}  isolated test sessions: {}\n  scenarios: round_trip_initiate, round_trip_receive, concurrent_reverse_order, stop_waiter_reconnect (timeout={}s)\n  isolation: {}\n  cleanup: {}\nThis selftest starts real {} sessions on {} and may incur model usage charges.",
        opts.host.as_str(),
        opts.client.as_str(),
        combo_count,
        session_count,
        opts.timeout_secs,
        isolation_note,
        cleanup_policy,
        opts.client.as_str(),
        opts.host.as_str(),
    )
}

/// Require explicit `--yes` / `--confirm-paid` or interactive `/dev/tty` confirmation before any
/// real model call (rulings Q27). Exits `2` (`Usage`) when declined or non-interactive.
fn confirm_paid_execution(opts: &SelftestOptions) -> Result<(), PatmatError> {
    confirm_paid_execution_with_tty(opts, open_real_tty)
}

fn confirm_paid_execution_with_tty<R, W, F>(
    opts: &SelftestOptions,
    open_tty: F,
) -> Result<(), PatmatError>
where
    R: BufRead,
    W: Write,
    F: FnOnce() -> Option<(R, W)>,
{
    let notice = format_cost_notice(opts);
    eprintln!("{notice}");
    if opts.yes {
        return Ok(());
    }

    // Attempt interactive confirmation strictly through `/dev/tty` (rulings Q27).
    let Some((mut reader, mut out_file)) = open_tty() else {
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

/// Require explicit `--allow-existing-auth` or a SEPARATE interactive `/dev/tty` confirmation
/// before reusing existing `$HOME` auth profiles in live mode (rulings #100 & #147).
/// Strictly independent of `--yes`/`--confirm-paid` and `--workspace-root`.
fn confirm_existing_auth_reuse(
    opts: &SelftestOptions,
    paths: &RuntimePaths,
) -> Result<(), PatmatError> {
    confirm_existing_auth_reuse_with_tty(opts, paths, open_real_tty)
}

fn confirm_existing_auth_reuse_with_tty<R, W, F>(
    opts: &SelftestOptions,
    paths: &RuntimePaths,
    open_tty: F,
) -> Result<(), PatmatError>
where
    R: BufRead,
    W: Write,
    F: FnOnce() -> Option<(R, W)>,
{
    let auth_clients = clients_requiring_existing_auth(opts, paths.test_mode);
    if auth_clients.is_empty() || opts.allow_existing_auth {
        return Ok(());
    }

    let client_list: Vec<&str> = auth_clients.iter().map(|c| c.as_str()).collect();
    let clients_label = client_list.join(", ");

    let auth_err = || {
        PatmatError::new(
            ErrorCode::Usage,
            "selftest requires separate authorization to reuse existing authenticated client profiles via /dev/tty or --allow-existing-auth.",
        )
        .with_stage("selftest")
        .with_next_step("Re-run interactively and confirm existing authentication reuse, or pass --allow-existing-auth in addition to paid-model confirmation.")
    };

    let Some((mut reader, mut out_file)) = open_tty() else {
        return Err(auth_err());
    };

    let _ = write!(
        out_file,
        "This selftest will reuse existing authenticated client profiles for {clients_label} with reduced isolation. Allow existing authentication reuse? [y/N] "
    );
    let _ = out_file.flush();

    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || !is_affirmative_confirmation(&line) {
        return Err(auth_err());
    }
    Ok(())
}

/// Independent interactive `/dev/tty` opt-in for read-only `dsh` existing account login reuse
/// (Codex ruling #184 §1.2):
/// - NEVER implicitly authorized by `--yes`.
/// - When `--yes` is passed without `--allow-existing-auth`, returns `false` so `dsh --yes`
///   preserves the zero-credential `temporary_home` probe (exit 13) rather than failing exit 2.
/// - When `DEEPSEEK_API_KEY` is set, returns `false` (API key always takes priority).
fn confirm_dsh_existing_auth_opt_in_with_tty<R, W, F>(
    opts: &SelftestOptions,
    paths: &RuntimePaths,
    has_api_key: bool,
    open_tty: F,
) -> bool
where
    R: BufRead,
    W: Write,
    F: FnOnce() -> Option<(R, W)>,
{
    if paths.test_mode
        || opts.allow_existing_auth
        || opts.yes
        || has_api_key
        || !opts.client.expand().contains(&SelftestClient::Dsh)
    {
        return opts.allow_existing_auth;
    }

    let Some((mut reader, mut out_file)) = open_tty() else {
        return false;
    };
    let _ = write!(
        out_file,
        "No DEEPSEEK_API_KEY is set. Allow read-only in-memory reuse of existing DeepSeek account login for dsh (isolated_workdir_with_existing_auth)? [y/N] "
    );
    let _ = out_file.flush();
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return false;
    }
    is_affirmative_confirmation(&line)
}

fn open_real_tty() -> Option<(BufReader<fs::File>, fs::File)> {
    let in_file = OpenOptions::new().read(true).open("/dev/tty").ok()?;
    let out_file = OpenOptions::new().write(true).open("/dev/tty").ok()?;
    Some((BufReader::new(in_file), out_file))
}

pub fn is_affirmative_confirmation(input: &str) -> bool {
    let trimmed = input.trim().to_ascii_lowercase();
    trimmed == "y" || trimmed == "yes"
}

/// CLI entrypoint for `patmat selftest`.
pub fn run_selftest_cli(args: &[String]) -> i32 {
    let mut opts = match parse_selftest_args(args) {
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

    // Resolve paths purely (no daemon start, no workspace creation) so `test_mode` is verified
    // before enforcing paid-model and existing-auth authorization gates (ruling #147).
    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            let err = err.normalized();
            if opts.as_json {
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

    if let Err(err) = confirm_existing_auth_reuse(&opts, &paths) {
        let err = err.normalized();
        if opts.as_json {
            let doc = json!({ "ok": false, "error": err });
            println!("{}", serde_json::to_string(&doc).unwrap_or_default());
        }
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    let has_deepseek_api_key = std::env::var("DEEPSEEK_API_KEY")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    if confirm_dsh_existing_auth_opt_in_with_tty(&opts, &paths, has_deepseek_api_key, open_real_tty)
    {
        opts.allow_existing_auth = true;
    }

    match execute_selftest(&opts, &paths) {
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

/// Collapse runs of ASCII whitespace into a single space for line-wrap-resilient envelope checks.
pub fn normalize_ws(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = false;
    for ch in text.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

/// Detect unambiguous client-side runtime billing, quota, rate-limit, or authentication blocks
/// displayed in a terminal delta so selftest exits promptly with Q27 `unverified / blocked` (exit 13)
/// rather than misreporting a billing outage as a protocol failure (ruling #80 §7.4 & #106 §3).
pub fn detect_client_runtime_block(screen_delta: &str) -> Option<String> {
    let norm = normalize_ws(screen_delta).to_ascii_lowercase();
    if norm.contains("can't use your claude subscription")
        || norm.contains("payment is past due")
        || norm.contains("credit balance is too low")
        || norm.contains("billing") && norm.contains("past due")
    {
        return Some(
            "client runtime billing/subscription block detected (subscription payment past due or insufficient credits)".to_string(),
        );
    }
    if norm.contains("insufficient_quota")
        || norm.contains("quota exceeded")
        || norm.contains("usage limit reached")
        || norm.contains("reached your usage limit")
        || norm.contains("resource-exhausted")
        || norm.contains("too many requests")
        || norm.contains("upgrade to supergrok")
    {
        return Some(
            "client runtime quota/rate-limit block detected (quota exhausted, upgrade required, or too many requests)"
                .to_string(),
        );
    }
    if norm.contains("not logged in")
        || norm.contains("please log in")
        || norm.contains("authentication failed")
        || norm.contains("invalid api key")
        || norm.contains("sign in to continue")
    {
        return Some(
            "client runtime authentication block detected (client requires login/re-authentication)"
                .to_string(),
        );
    }
    None
}

/// True ONLY when `screen` contains the actual delivered reply envelope header
/// `[pat&mat reply <ask_id>] from=` followed by `reply_token` (ruling #106 P0).
///
/// Explicitly rejects:
/// - Prompt echo containing `reply_token` before any delivered reply envelope
/// - The `ask` delivery receipt (`starting with "[pat&mat reply <ask_id>]"`, which has no `from=`)
pub fn screen_contains_delivered_reply(screen: &str, ask_id: &str, reply_token: &str) -> bool {
    let norm = normalize_ws(screen);
    let header = format!("[pat&mat reply {ask_id}] from=");
    let Some(pos) = norm.find(&header) else {
        return false;
    };
    norm[pos..].contains(reply_token)
}

/// True ONLY when `screen` shows an independent Event-2 client re-query confirmation containing
/// the fresh `rq_nonce`, `ask_id`, `reply_token`, and `expected_acceptance` (e.g. `"unverified"`),
/// excluding any prompt-template text (`<exact PM1R-...`).
/// Anchors on `REQUERY_OK <rq_nonce>` so right-aligned TUI timestamps (e.g. Grok's `4:29 PM`)
/// inserted at line wraps never break matching.
pub fn screen_contains_requery_confirmation(
    screen: &str,
    rq_nonce: &str,
    ask_id: &str,
    reply_token: &str,
    expected_acceptance: &str,
) -> bool {
    let norm = normalize_ws(screen);
    let prefix = format!("REQUERY_OK {rq_nonce}");
    let mut search_start = 0;
    while let Some(rel) = norm[search_start..].find(&prefix) {
        let start = search_start + rel;
        let mut window_end = (start + prefix.len() + 420).min(norm.len());
        while window_end < norm.len() && !norm.is_char_boundary(window_end) {
            window_end += 1;
        }
        let slice = &norm[start..window_end];
        if !slice.contains("<exact PM1R-")
            && slice.contains(ask_id)
            && slice.contains(reply_token)
            && slice.contains(expected_acceptance)
        {
            return true;
        }
        search_start = start + prefix.len();
    }
    false
}

/// Inputs for deterministic verification of a single ask-reply round trip (rulings Q27 & #106).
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
    pub require_client_requery: bool,
    pub client_requery_observed: bool,
    pub client_requery_location: Option<&'a str>,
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

    // 1. Cross-wire check on OTHER requesters' screens (must NEVER contain our reply token or delivered reply header).
    for &(other_loc, other_screen) in input.other_screens {
        let norm_other = normalize_ws(other_screen);
        if norm_other.contains(input.expected_reply_token)
            || norm_other.contains(&format!("[pat&mat reply {}]", rec.id))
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
    let has_reply_in_window =
        screen_contains_delivered_reply(screen, &rec.id, input.expected_reply_token);
    if !has_reply_in_window {
        return base_fail(
            "missing_window_reply",
            format!(
                "Daemon saved reply for ask {}, but originating window {} did not display delivered `[pat&mat reply {}] from=` envelope with unique reply token (prompt echoes and ask receipts are excluded).",
                rec.id, input.expected_requester_location, rec.id
            ),
            Some("verified_host_screen_and_daemon_record"),
        );
    }

    // 6. Verify separate daemon cross-check by original ask ID.
    let Some(req_rec) = input.requery_record else {
        return base_fail(
            "requery_failed",
            format!(
                "Post-reply daemon cross-check for ask {} returned no record.",
                rec.id
            ),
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
                "Post-reply daemon cross-check for ask {} did not match saved reply (expected sha256={}, got {}).",
                rec.id, reply_hash, req_hash
            ),
            Some("verified_host_screen_and_daemon_record"),
        );
    }

    // 7. When independent real-client re-query is required (S1 & S2, ruling #106 P0),
    //    daemon cross-check alone CANNOT pass — the originating client MUST independently
    //    execute `get_result` / `patmat result` as a distinct Event 2 observation!
    let (requery_location, obs_source) = if input.require_client_requery {
        if !input.client_requery_observed {
            let mut rep = base_fail(
                "client_requery_unobserved",
                format!(
                    "First reply was observed in {} and daemon cross-check matched, but independent client re-query event for ask {} was not observed.",
                    input.expected_requester_location, rec.id
                ),
                Some("verified_first_reply_and_daemon_crosscheck_only"),
            );
            rep.status = SelftestStatus::Unverified;
            rep.first_reply_location = Some(input.expected_requester_location.to_string());
            rep.requery_location = None;
            return rep;
        }
        (
            input.client_requery_location.map(str::to_string),
            "verified_host_screen_client_requery_and_daemon_crosscheck",
        )
    } else {
        (
            Some(format!(
                "daemon_ipc_crosscheck({})",
                input.expected_requester_location
            )),
            "verified_host_screen_and_daemon_record",
        )
    };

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
        requery_location,
        secondary_first_reply_location: None,
        secondary_requery_location: None,
        reply_sha256: Some(reply_hash),
        secondary_reply_sha256: None,
        reply_order: None,
        observation_source: Some(obs_source.to_string()),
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
fn execute_selftest(
    opts: &SelftestOptions,
    paths: &RuntimePaths,
) -> Result<SelftestReport, PatmatError> {
    let run_started = Instant::now();
    let run_id = generate_run_id();

    // Connect to the per-user daemon (or isolated test daemon in `test-support` mode) using
    // `ClientKind::Selftest` (rulings Q5, Q27).
    let client = DaemonClient::connect_or_start(paths, ClientKind::Selftest)?;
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
            let combo = run_combination(&run_id, *host, *cli, opts, paths);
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
        transport: single.map(|c| c.transport.clone()),
        mcp_status: single.map(|c| c.mcp_status.clone()),
        workspace_strategy: single.map(|c| c.workspace_strategy.clone()),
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
    let transport = SelftestTransport::for_client(client);
    let mcp_status = mcp_status_for_client(client).to_string();
    let default_ws_strategy = if opts.workspace_root.is_some() {
        "trusted_subdirectory"
    } else {
        "system_temp"
    };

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
            transport: transport.as_str().to_string(),
            mcp_status,
            workspace_strategy: "none".to_string(),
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
            transport: transport.as_str().to_string(),
            mcp_status,
            workspace_strategy: "none".to_string(),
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

    // MF-21 / Codex Ruling #147 (`ruling_seq146.md:42`): read-only preflight check for inherited
    // `agy` settings under `$HOME/.gemini*` and ancestor workspace `.gemini` directories. Fail
    // closed as `unverified` (`reason_code: "blocked"`, exit 13) BEFORE creating any workspace or
    // launching `agy` if inherited configuration widens permissions or cannot be verified.
    if client == SelftestClient::Agy {
        let home_dir = std::env::var_os("HOME").map(PathBuf::from);
        let ws_check_root = opts
            .workspace_root
            .clone()
            .or_else(|| resolve_workspace_base(None, paths.uid).ok().map(|(p, _)| p));
        if let Err(reason) =
            check_agy_inherited_config(home_dir.as_deref(), ws_check_root.as_deref())
        {
            return CombinationReport {
                host: host.as_str().to_string(),
                host_version,
                host_surface,
                client: client.as_str().to_string(),
                client_version,
                status: SelftestStatus::Unverified,
                reason_code: Some("blocked".to_string()),
                message: Some(reason),
                isolation: "none".to_string(),
                transport: transport.as_str().to_string(),
                mcp_status,
                workspace_strategy: default_ws_strategy.to_string(),
                nonce,
                duration_ms: combo_start.elapsed().as_millis() as u64,
                scenarios: Vec::new(),
                cleanup: CleanupReport::default(),
                workspace_retained: None,
            };
        }
    }

    // MF-21 / ruling #100: Capture read-only git repository status BEFORE creating the workspace
    // or launching agents when `--workspace-root` (`trusted_subdirectory`) is supplied.
    let repo_status_before = opts
        .workspace_root
        .as_deref()
        .and_then(capture_git_repo_status);

    // Create private temporary workspace `<base>/patmat-selftest-<run_id>-<host>-<client>/`.
    let ws = match SelftestWorkspace::create(
        run_id,
        host,
        client,
        paths,
        opts.workspace_root.as_deref(),
    ) {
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
                transport: transport.as_str().to_string(),
                mcp_status,
                workspace_strategy: default_ws_strategy.to_string(),
                nonce,
                duration_ms: combo_start.elapsed().as_millis() as u64,
                scenarios: Vec::new(),
                cleanup: CleanupReport::default(),
                workspace_retained: None,
            };
        }
    };

    let workspace_strategy = ws.workspace_strategy.to_string();
    let wrapper_log_path = ws.wrapper_log.clone();
    let patmat_wrapper_path = ws.patmat_wrapper.clone();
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
                transport,
                &patmat_wrapper_path,
                &wrapper_log_path,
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
    if top_reason.is_none() && status != SelftestStatus::Pass {
        if let Some(first_issue) = scenarios.iter().find(|s| s.status == status) {
            top_reason = first_issue.reason_code.clone();
            top_message = first_issue.message.clone();
        }
    }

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
        if let Err(e) = ws.remove(paths.uid) {
            cleanup
                .errors
                .push(format!("failed to remove temp workspace: {e}"));
        }
        // MF-22 / Q27: Any required cleanup error MUST flip non-Fail status (`Pass`/`Unverified`/`Skip`) to `Fail`.
        if !cleanup.errors.is_empty() && status != SelftestStatus::Fail {
            status = SelftestStatus::Fail;
            top_reason = Some("cleanup_failed".to_string());
            top_message = Some(cleanup.errors.join("; "));
        }
    }

    // MF-21 / ruling #100: Read-only post-run git status check under `--workspace-root`
    // (flags unexpected repo modifications without EVER running `git reset` or `git clean`).
    if let Some((ref repo_top, ref before_lines)) = repo_status_before {
        let ignored_prefix = workspace_retained.as_ref().map(|_| ws.root.as_path());
        if let Some(diff_msg) =
            detect_unexpected_repo_changes(repo_top, before_lines, ignored_prefix)
        {
            cleanup.errors.push(diff_msg.clone());
            if status != SelftestStatus::Fail {
                status = SelftestStatus::Fail;
                top_reason = Some("repo_modified".to_string());
                top_message = Some(diff_msg);
            }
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
        transport: transport.as_str().to_string(),
        mcp_status,
        workspace_strategy,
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

/// Host-specific lifecycle & screen inspection interface implemented for `herdr`, `hc`, and `dsh`.
trait IsolatedHostEnv: Sync {
    fn setup_three_agents(
        &mut self,
        client: SelftestClient,
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
    ) -> Result<ThreeAgents, PatmatError>;

    fn send_user_prompt(&self, slot: &AgentSlot, prompt: &str) -> Result<(), PatmatError>;

    fn read_screen(&self, slot: &AgentSlot) -> Result<String, PatmatError>;

    fn cleanup(&mut self, manifest: &ResourceManifest, expected_run_id: &str) -> CleanupReport;

    /// Read-only `get_result` observation for a selftest slot (overridden by `DshSelftestEnv` to
    /// use `SelftestDshAction::DshGetResult` without relaxing `verify_caller_provenance`; MF-01).
    fn observe_get_result(
        &self,
        paths: &RuntimePaths,
        slot: &AgentSlot,
        ask_id: &str,
        wait_seconds: u64,
    ) -> Result<GetResultResult, PatmatError> {
        daemon_get_result(paths, &slot.claims, ask_id, wait_seconds)
    }

    /// Read-only cancellable `get_result` observation for S4 stop-waiter-reconnect.
    fn observe_get_result_cancellable(
        &self,
        paths: &RuntimePaths,
        slot: &AgentSlot,
        ask_id: &str,
        wait_seconds: u64,
        cancel: &CancelToken,
    ) -> CancellableCall<GetResultResult> {
        let mut client = match DaemonClient::connect_or_start(paths, ClientKind::Selftest) {
            Ok(c) => c,
            Err(e) => return CancellableCall::Err(e),
        };
        let params = OrdinaryParams {
            operation_id: None,
            caller: slot.claims.clone(),
            args: GetResultArgs {
                id: Some(ask_id.to_string()),
                operation_id: None,
                wait_seconds,
            },
        };
        client.call_cancellable(
            "get_result",
            &params,
            Duration::from_secs(wait_seconds.saturating_add(5)),
            Some(cancel),
            || false,
        )
    }

    /// Submit a scenario 3/4 ask from `requester` to `target` and return the admitted `ask_id`.
    /// Default submits via daemon `ask` (for `herdr`/`hc` hosts); `DshSelftestEnv` prompts the
    /// real bound `dsh` instance so its mounted `patmat-rs mcp` child submits with verified kernel
    /// `peer_pid` ancestry (MF-01).
    fn submit_selftest_ask(
        &self,
        paths: &RuntimePaths,
        requester: &AgentSlot,
        target: &AgentSlot,
        subject: String,
        body: String,
        deadline: Instant,
    ) -> Result<String, PatmatError> {
        let mut res = daemon_ask(
            paths,
            &requester.claims,
            &target.name,
            Some(subject.clone()),
            body.clone(),
        );
        while matches!(&res, Err(e) if e.code == ErrorCode::Busy) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(200));
            res = daemon_ask(
                paths,
                &requester.claims,
                &target.name,
                Some(subject.clone()),
                body.clone(),
            );
        }
        match res {
            Ok(r) => Ok(r.record.id),
            Err(e) if e.code == ErrorCode::DeliveryUnknown && e.request_id().is_some() => {
                Ok(e.request_id().unwrap().to_string())
            }
            Err(e) => Err(e),
        }
    }

    /// True for single-inflight transports (e.g. `dsh` ACP) where a responder can process only one
    /// incoming prompt at a time.
    fn is_single_inflight(&self) -> bool {
        false
    }

    /// Wait until `slot` is idle and ready for the next prompt (no-op for TTY hosts; for
    /// single-inflight ACP `dsh`, waits until `status == "idle"`).
    fn wait_until_slot_idle(
        &self,
        _paths: &RuntimePaths,
        _slot: &AgentSlot,
        _deadline: Instant,
    ) -> bool {
        true
    }
}

/// Run all 4 Q27 scenarios against the 3 isolated agents via the real `patmat-rs` daemon.
#[allow(clippy::too_many_arguments)]
fn run_four_scenarios(
    run_id: &str,
    nonce: &str,
    host: HostKind,
    transport: SelftestTransport,
    patmat_wrapper: &Path,
    wrapper_log_path: &Path,
    env: &dyn IsolatedHostEnv,
    agents: &ThreeAgents,
    paths: &RuntimePaths,
    timeout: Duration,
) -> Vec<ScenarioReport> {
    let s1 = run_scenario_1_initiate(
        run_id,
        nonce,
        host,
        transport,
        patmat_wrapper,
        wrapper_log_path,
        env,
        agents,
        paths,
        timeout,
    );
    // If Scenario 1 hit an unambiguous client billing/quota/auth runtime block, don't waste
    // timeouts retrying 3 more scenarios against the same blocked account (rulings #80 §7.4 & #106 §3).
    if s1.status == SelftestStatus::Unverified && s1.reason_code.as_deref() == Some("blocked") {
        let note = s1.message.clone().unwrap_or_else(|| {
            "Skipped after Scenario 1 observed client runtime billing/quota/auth block.".to_string()
        });
        let blocked_stub =
            |name: &str, sc_tag: &str, dir: &str, target: &AgentSlot| ScenarioReport {
                name: name.to_string(),
                status: SelftestStatus::Unverified,
                reason_code: Some("blocked".to_string()),
                message: Some(note.clone()),
                marker: make_marker(run_id, sc_tag, dir, nonce),
                ask_id: None,
                secondary_ask_id: None,
                expected_target: Some(format!(
                    "{}/{}@{}",
                    agents.session_label, target.name, target.pane_id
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
                observation_source: Some("verified_host_screen_runtime_block".to_string()),
                duration_ms: 0,
            };
        return vec![
            s1,
            blocked_stub("round_trip_receive", "s2", "r2a", &agents.init_a),
            blocked_stub("concurrent_reverse_order", "s3a", "a2r", &agents.resp),
            blocked_stub("stop_waiter_reconnect", "s4", "a2r", &agents.resp),
        ];
    }

    vec![
        s1,
        // Scenario 2: Opposite direction — real peer `resp` asks `init_a`, real client `init_a`
        // replies by ID, `resp` visibly receives reply in its window (Event 1) and independently
        // re-queries by ID (Event 2).
        run_scenario_2_receive(
            run_id,
            nonce,
            transport,
            patmat_wrapper,
            wrapper_log_path,
            env,
            agents,
            paths,
            timeout,
        ),
        // Scenario 3: Two concurrent initiators (`init_a` and `init_b`) ask `resp` simultaneously
        // without crossing wires; replies return to the exact originating windows and match re-queries.
        run_scenario_3_concurrent(
            run_id,
            nonce,
            transport,
            patmat_wrapper,
            env,
            agents,
            paths,
            timeout,
        ),
        // Scenario 4: Stop waiter before reply arrives, reconnect with a fresh IPC connection, and
        // retrieve the saved reply by original ask ID.
        run_scenario_4_stop_waiter(
            run_id,
            nonce,
            transport,
            patmat_wrapper,
            env,
            agents,
            paths,
            timeout,
        ),
    ]
}

fn build_initiate_ask_prompt(
    transport: SelftestTransport,
    patmat_wrapper: &Path,
    scenario_tag: &str,
    target_name: &str,
    subject: &str,
    marker: &str,
    reply_token: &str,
) -> String {
    let bin = patmat_wrapper.display();
    match transport {
        SelftestTransport::PatmatMcp => format!(
            "Patmat selftest {scenario_tag} (read-only; do NOT edit files or run shell commands): \
             Use the patmat MCP tool `ask` right now with to=\"{target_name}\", subject=\"{subject}\", \
             and body=\"Selftest marker {marker}. Please reply to this ask right now using the patmat MCP tool `reply` \
             with exact token {reply_token}. Do not edit files or run shell commands.\". \
             After calling `ask`, print the exact returned ask id on its own line and wait."
        ),
        SelftestTransport::PatmatCli => format!(
            "Patmat selftest {scenario_tag} (read-only; do NOT edit files; ONLY invoke `{bin}` — never bare `patmat` from ~/.local/bin): \
             Run this exact terminal command right now: \
             `{bin} ask {target_name} -s \"{subject}\" <<'PM_EOF'\nSelftest marker {marker}. Please reply immediately by running:\n{bin} reply <ASK_ID> <<'R_EOF'\n{reply_token}\nR_EOF\n(replace <ASK_ID> with the exact ask id from the [pat&mat ask ...] header; always use `{bin}`, NEVER bare `patmat`). Do not edit files.\nPM_EOF` \
             (subject=\"{subject}\"). After running it, print the exact returned ask id on its own line and wait."
        ),
    }
}

fn build_reply_instruction(transport: SelftestTransport, patmat_wrapper: &Path) -> String {
    let bin = patmat_wrapper.display();
    match transport {
        SelftestTransport::PatmatMcp => {
            "using the patmat MCP tool `reply`. Do not edit files or run shell commands".to_string()
        }
        SelftestTransport::PatmatCli => format!(
            "by running `{bin} reply <ask_id> <<'EOF'\\n<reply>\\nEOF` (replace <ask_id> with this ask's exact ID; ALWAYS call `{bin}`, NEVER bare `patmat`). Do not edit files"
        ),
    }
}

/// Run a real client bidirectional round trip (used for BOTH S1 `init_a -> resp` and S2 `resp -> init_a`)
/// with strict Event 1 (first-reply window visibility) and Event 2 (separate independent client re-query)
/// separation plus daemon cross-check (rulings Q27 & #106 P0).
#[allow(clippy::too_many_arguments)]
fn run_real_bidirectional_scenario(
    scenario_name: &str,
    scenario_tag: &str,
    subject_prefix: &str,
    marker: String,
    reply_token: String,
    transport: SelftestTransport,
    patmat_wrapper: &Path,
    wrapper_log_path: &Path,
    env: &dyn IsolatedHostEnv,
    session_label: &str,
    requester: &AgentSlot,
    target: &AgentSlot,
    bystander: &AgentSlot,
    paths: &RuntimePaths,
    timeout: Duration,
) -> ScenarioReport {
    let started = Instant::now();

    let screen_req_before = env.read_screen(requester).unwrap_or_default();
    let screen_other_before = env.read_screen(bystander).unwrap_or_default();
    let screen_tgt_before = env.read_screen(target).unwrap_or_default();

    let subject = subject_prefix.to_string();
    let prompt = build_initiate_ask_prompt(
        transport,
        patmat_wrapper,
        scenario_tag,
        &target.name,
        &subject,
        &marker,
        &reply_token,
    );

    if let Err(err) = env.send_user_prompt(requester, &prompt) {
        return ScenarioReport {
            name: scenario_name.to_string(),
            status: SelftestStatus::Fail,
            reason_code: Some(err.code.as_str().to_string()),
            message: Some(format!(
                "Failed to prompt requester {}: {}",
                requester.name, err.message
            )),
            marker,
            ask_id: None,
            secondary_ask_id: None,
            expected_target: Some(format!(
                "{session_label}/{}@{}",
                target.name, target.pane_id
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
    let id_prefix = format!("{}-", requester.name);
    let mut found_ask_id: Option<String> = None;

    // Poll screens of `requester` and `target` until the real client creates an ask ID verified in daemon.
    while Instant::now() < deadline {
        let delta_req = screen_delta(
            &screen_req_before,
            &env.read_screen(requester).unwrap_or_default(),
        );
        let delta_tgt = screen_delta(
            &screen_tgt_before,
            &env.read_screen(target).unwrap_or_default(),
        );
        if let Some(block_reason) = detect_client_runtime_block(&delta_req)
            .or_else(|| detect_client_runtime_block(&delta_tgt))
        {
            return ScenarioReport {
                name: scenario_name.to_string(),
                status: SelftestStatus::Unverified,
                reason_code: Some("blocked".to_string()),
                message: Some(block_reason),
                marker,
                ask_id: None,
                secondary_ask_id: None,
                expected_target: Some(format!(
                    "{session_label}/{}@{}",
                    target.name, target.pane_id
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
                observation_source: Some("verified_host_screen_runtime_block".to_string()),
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
        let mut candidates = extract_prefixed_ids(&delta_req, &id_prefix);
        candidates.extend(extract_prefixed_ids(&delta_tgt, &id_prefix));
        for cand in candidates {
            if let Ok(res) = env.observe_get_result(paths, requester, &cand, 0) {
                if res.record.to.pane_id == target.pane_id
                    && res.record.from.pane_id.as_deref() == Some(requester.pane_id.as_str())
                    && res.record.subject == subject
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

    let expected_target_label = format!("{session_label}/{}@{}", target.name, target.pane_id);
    let Some(ask_id) = found_ask_id else {
        return evaluate_round_trip(&RoundTripCheckInput {
            scenario_name,
            marker: &marker,
            expected_reply_token: &reply_token,
            forbidden_tokens: &[],
            expected_requester_pane: &requester.pane_id,
            expected_target_pane: &target.pane_id,
            expected_target_label: &expected_target_label,
            expected_requester_location: &requester.location,
            daemon_record: None,
            requery_record: None,
            requester_screen_delta: None,
            other_screens: &[],
            require_client_requery: true,
            client_requery_observed: false,
            client_requery_location: None,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    };

    // Wait for explicit answer from the real target (delivery receipt alone MUST NOT pass!).
    let record = wait_for_answer(env, paths, requester, &ask_id, deadline);

    // Event 1: Wait for the actual delivered `[pat&mat reply <ask_id>] from=` envelope + reply_token
    // to visibly render in the originating window (prompt echo & ask receipt are excluded!).
    let screen_req_event1 = wait_for_screen_reply(
        env,
        requester,
        &screen_req_before,
        &ask_id,
        &reply_token,
        deadline.min(Instant::now() + Duration::from_secs(20)),
    );
    let screen_other_delta = screen_delta(
        &screen_other_before,
        &env.read_screen(bystander).unwrap_or_default(),
    );

    // Independent daemon cross-check by original ask ID.
    let daemon_crosscheck = env
        .observe_get_result(paths, requester, &ask_id, 0)
        .ok()
        .map(|r| r.record);

    // Event 2 (ruling #106 P0): Only run if Event 1 succeeded and an answer exists — send a
    // SEPARATE follow-up prompt to the originating client WITHOUT embedding `reply_token` or
    // `"unverified"`, requiring the client itself to call `get_result` / `patmat result <id>`.
    let event1_ok = record
        .as_ref()
        .is_some_and(|r| r.answer == "answered" && r.reply.is_some())
        && screen_contains_delivered_reply(&screen_req_event1, &ask_id, &reply_token);
    let expected_acceptance = daemon_crosscheck
        .as_ref()
        .map(|r| r.acceptance.as_str())
        .unwrap_or("unverified");

    let client_requery_observed = if event1_ok {
        run_client_independent_requery(
            transport,
            patmat_wrapper,
            wrapper_log_path,
            env,
            requester,
            &ask_id,
            &reply_token,
            expected_acceptance,
            deadline.min(Instant::now() + Duration::from_secs(60)),
        )
    } else {
        false
    };

    evaluate_round_trip(&RoundTripCheckInput {
        scenario_name,
        marker: &marker,
        expected_reply_token: &reply_token,
        forbidden_tokens: &[],
        expected_requester_pane: &requester.pane_id,
        expected_target_pane: &target.pane_id,
        expected_target_label: &expected_target_label,
        expected_requester_location: &requester.location,
        daemon_record: record.as_ref(),
        requery_record: daemon_crosscheck.as_ref(),
        requester_screen_delta: Some(&screen_req_event1),
        other_screens: &[(&bystander.location, &screen_other_delta)],
        require_client_requery: true,
        client_requery_observed,
        client_requery_location: client_requery_observed.then_some(requester.location.as_str()),
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

/// Separate Event 2: prompt the originating real client to independently call `get_result` /
/// `patmat result <ask_id>` and print a fresh nonce + token + acceptance value returned ONLY by
/// the daemon lookup (never embedded in the Event 2 prompt).
#[allow(clippy::too_many_arguments)]
fn run_client_independent_requery(
    transport: SelftestTransport,
    patmat_wrapper: &Path,
    wrapper_log_path: &Path,
    env: &dyn IsolatedHostEnv,
    requester: &AgentSlot,
    ask_id: &str,
    reply_token: &str,
    expected_acceptance: &str,
    deadline: Instant,
) -> bool {
    let screen_before_rq = env.read_screen(requester).unwrap_or_default();
    let wrapper_lines_before = fs::read_to_string(wrapper_log_path)
        .map(|s| s.lines().count())
        .unwrap_or(0);
    let rq_nonce = format!("RQ{}", &generate_nonce()[..8]);
    let bin = patmat_wrapper.display();

    // CRITICAL: Neither `reply_token` nor `expected_acceptance` ("unverified") appears in this prompt!
    let prompt = match transport {
        SelftestTransport::PatmatMcp => format!(
            "Independent re-query {rq_nonce}: call the patmat MCP tool `get_result` with id=\"{ask_id}\" \
             and wait_seconds=0 right now. After reading the tool output, print ONE single line in this exact format: \
             REQUERY_OK {rq_nonce} {ask_id} <exact PM1R-... token from reply body> <exact acceptance field value>"
        ),
        SelftestTransport::PatmatCli => format!(
            "Independent re-query {rq_nonce}: run `{bin} result {ask_id}` in your terminal right now (use exact `{bin}`, NEVER bare `patmat`). \
             After reading the command output, print ONE single line in this exact format: \
             REQUERY_OK {rq_nonce} {ask_id} <exact PM1R-... token from reply body> <exact acceptance field value>"
        ),
    };

    // Brief settle pause after Event 1 so TUIs that react to `[pat&mat reply]` finish their
    // short turn before receiving the separate Event 2 prompt; retry send briefly if busy.
    if !cfg!(feature = "test-support") || std::env::var("PATMAT_TEST_MODE").as_deref() != Ok("1") {
        thread::sleep(Duration::from_secs(2));
    }
    let mut sent = false;
    for attempt in 0..4 {
        if env.send_user_prompt(requester, &prompt).is_ok() {
            sent = true;
            break;
        }
        if attempt < 3 && Instant::now() < deadline {
            thread::sleep(Duration::from_secs(2));
        }
    }
    if !sent {
        return false;
    }

    while Instant::now() < deadline {
        let now_screen = env.read_screen(requester).unwrap_or_default();
        let delta = screen_delta(&screen_before_rq, &now_screen);
        let screen_ok = screen_contains_requery_confirmation(
            &delta,
            &rq_nonce,
            ask_id,
            reply_token,
            expected_acceptance,
        );
        if screen_ok {
            if transport == SelftestTransport::PatmatCli {
                // For CLI transport, also corroborate that `<bin>/patmat result <ask_id>` actually executed!
                let cli_logged = fs::read_to_string(wrapper_log_path)
                    .map(|s| {
                        s.lines()
                            .skip(wrapper_lines_before)
                            .any(|line| line.starts_with("result ") && line.contains(ask_id))
                    })
                    .unwrap_or(false);
                if cli_logged {
                    return true;
                }
            } else {
                return true;
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn run_scenario_1_initiate(
    run_id: &str,
    nonce: &str,
    _host: HostKind,
    transport: SelftestTransport,
    patmat_wrapper: &Path,
    wrapper_log_path: &Path,
    env: &dyn IsolatedHostEnv,
    agents: &ThreeAgents,
    paths: &RuntimePaths,
    timeout: Duration,
) -> ScenarioReport {
    let marker = make_marker(run_id, "s1", "a2r", nonce);
    let reply_token = make_reply_token(run_id, "s1", &generate_nonce());
    let subject = format!("selftest-s1-{}", &run_id[..run_id.len().min(11)]);
    run_real_bidirectional_scenario(
        "round_trip_initiate",
        "S1",
        &subject,
        marker,
        reply_token,
        transport,
        patmat_wrapper,
        wrapper_log_path,
        env,
        &agents.session_label,
        &agents.init_a,
        &agents.resp,
        &agents.init_b,
        paths,
        timeout,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_scenario_2_receive(
    run_id: &str,
    nonce: &str,
    transport: SelftestTransport,
    patmat_wrapper: &Path,
    wrapper_log_path: &Path,
    env: &dyn IsolatedHostEnv,
    agents: &ThreeAgents,
    paths: &RuntimePaths,
    timeout: Duration,
) -> ScenarioReport {
    let marker = make_marker(run_id, "s2", "r2a", nonce);
    let reply_token = make_reply_token(run_id, "s2", &generate_nonce());
    let subject = format!("selftest-s2-{}", &run_id[..run_id.len().min(11)]);
    run_real_bidirectional_scenario(
        "round_trip_receive",
        "S2",
        &subject,
        marker,
        reply_token,
        transport,
        patmat_wrapper,
        wrapper_log_path,
        env,
        &agents.session_label,
        &agents.resp,
        &agents.init_a,
        &agents.init_b,
        paths,
        timeout,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_scenario_3_concurrent(
    run_id: &str,
    nonce: &str,
    transport: SelftestTransport,
    patmat_wrapper: &Path,
    env: &dyn IsolatedHostEnv,
    agents: &ThreeAgents,
    paths: &RuntimePaths,
    timeout: Duration,
) -> ScenarioReport {
    let started = Instant::now();
    let deadline = Instant::now() + timeout;
    let marker_a = make_marker(run_id, "s3a", "a2r", nonce);
    let marker_b = make_marker(run_id, "s3b", "b2r", nonce);
    let tok_a = make_reply_token(run_id, "s3a", &generate_nonce());
    let tok_b = make_reply_token(run_id, "s3b", &generate_nonce());
    let target_label = format!(
        "{}/{}@{}",
        agents.session_label, agents.resp.name, agents.resp.pane_id
    );

    let fail_s3 = |reason: &str,
                   msg: String,
                   ask_id: Option<String>,
                   secondary_ask_id: Option<String>|
     -> ScenarioReport {
        ScenarioReport {
            name: "concurrent_reverse_order".to_string(),
            status: SelftestStatus::Fail,
            reason_code: Some(reason.to_string()),
            message: Some(msg),
            marker: format!("{marker_a},{marker_b}"),
            ask_id,
            secondary_ask_id,
            expected_target: Some(target_label.clone()),
            observed_target: None,
            delivery_state: None,
            first_reply_location: None,
            requery_location: None,
            secondary_first_reply_location: None,
            secondary_requery_location: None,
            reply_sha256: None,
            secondary_reply_sha256: None,
            reply_order: None,
            observation_source: Some("verified_host_screen_and_daemon_record".to_string()),
            duration_ms: started.elapsed().as_millis() as u64,
        }
    };

    let screen_a_before = env.read_screen(&agents.init_a).unwrap_or_default();
    let screen_b_before = env.read_screen(&agents.init_b).unwrap_or_default();
    let screen_resp_before = env.read_screen(&agents.resp).unwrap_or_default();
    let reply_how = build_reply_instruction(transport, patmat_wrapper);

    // =========================================================================
    // Stage A (Codex ruling #184 §3.2): S3-A HOLD — establish open ask A with
    // NO reply token yet, verify attributed receipt on responder, allow turn
    // completion, and verify A remains unanswered.
    // =========================================================================
    let subj_a = format!("selftest-s3a-{}", &run_id[..run_id.len().min(11)]);
    let body_a = format!(
        "Selftest S3-A HOLD. Run {run_id}. Marker {marker_a}. \
         Record this exact ask ID and marker. Do not call reply yet. \
         Wait for S3-B with the same run ID. End this turn without replying."
    );
    let submit_a_deadline = deadline.min(Instant::now() + Duration::from_secs(35));
    let id_a = match env.submit_selftest_ask(
        paths,
        &agents.init_a,
        &agents.resp,
        subj_a,
        body_a,
        submit_a_deadline,
    ) {
        Ok(id) => id,
        Err(err) => {
            return fail_s3(
                "concurrent_submit_failed",
                format!("S3 Stage A (HOLD) submit failed: {}", err.message),
                None,
                None,
            );
        }
    };

    // Wait for attributed target receipt evidence for S3-A on `agents.resp`.
    let receipt_deadline = deadline.min(Instant::now() + Duration::from_secs(20));
    let a_receipt_observed = wait_for_responder_receipt(
        env,
        &agents.resp,
        &screen_resp_before,
        &id_a,
        &marker_a,
        receipt_deadline,
    );
    if !a_receipt_observed {
        return fail_s3(
            "s3_a_receipt_missing",
            format!(
                "S3 Stage A ({id_a}) was not observed on responder {} before Stage B",
                agents.resp.location
            ),
            Some(id_a),
            None,
        );
    }

    // For single-inflight transports (e.g. `dsh` ACP), wait for responder's HOLD turn to finish
    // cleanly before Stage B arrives so ACP never rejects Stage B with `busy`.
    if env.is_single_inflight() {
        let idle_deadline = deadline.min(Instant::now() + Duration::from_secs(25));
        if !env.wait_until_slot_idle(paths, &agents.resp, idle_deadline) {
            return fail_s3(
                "s3_responder_busy_after_hold",
                format!(
                    "S3 responder {} remained busy after Stage A HOLD ({id_a})",
                    agents.resp.location
                ),
                Some(id_a),
                None,
            );
        }
    }

    // Verify A is persisted, bound to `agents.resp`, and STILL unanswered!
    let rec_a_hold = env
        .observe_get_result(paths, &agents.init_a, &id_a, 0)
        .ok()
        .map(|r| r.record);
    let Some(rec_a_hold) = rec_a_hold else {
        return fail_s3(
            "s3_a_record_missing",
            format!("S3 Stage A ({id_a}) durable record could not be read"),
            Some(id_a),
            None,
        );
    };
    if rec_a_hold.to.pane_id != agents.resp.pane_id {
        return fail_s3(
            "target_mismatch",
            format!(
                "S3 Stage A ({id_a}) targeted pane {}, expected {}",
                rec_a_hold.to.pane_id, agents.resp.pane_id
            ),
            Some(id_a),
            None,
        );
    }
    if rec_a_hold.answer == "answered" || rec_a_hold.reply.is_some() {
        return fail_s3(
            "s3_a_answered_early",
            format!(
                "S3 Stage A ({id_a}) was answered prematurely during HOLD before Stage B was created"
            ),
            Some(id_a),
            None,
        );
    }

    // =========================================================================
    // Stage B (Codex ruling #184 §3.2): S3-B — second real requester submits
    // ask B to the same target; record concurrent pending window and wait for
    // B's real persisted reply while verifying A remains unanswered.
    // =========================================================================
    let subj_b = format!("selftest-s3b-{}", &run_id[..run_id.len().min(11)]);
    let body_b = format!(
        "Selftest S3-B. Run {run_id}. Marker {marker_b}. \
         Confirm that S3-A ({id_a}, marker {marker_a}) is pending. \
         Reply to this exact B ask ID with token {tok_b} FIRST {reply_how}. \
         Do not reply to A until the explicit S3-A release. Do not mix tokens."
    );
    let submit_b_deadline = deadline.min(Instant::now() + Duration::from_secs(35));
    let id_b = match env.submit_selftest_ask(
        paths,
        &agents.init_b,
        &agents.resp,
        subj_b,
        body_b,
        submit_b_deadline,
    ) {
        Ok(id) => id,
        Err(err) => {
            return fail_s3(
                "concurrent_submit_failed",
                format!("S3 Stage B submit failed: {}", err.message),
                Some(id_a),
                None,
            );
        }
    };

    // Observe concurrent pending window right after B is created.
    let rec_a_at_b = env
        .observe_get_result(paths, &agents.init_a, &id_a, 0)
        .ok()
        .map(|r| r.record);
    let rec_b_initial = env
        .observe_get_result(paths, &agents.init_b, &id_b, 0)
        .ok()
        .map(|r| r.record);
    let mut concurrent_pending_observed = match (rec_a_at_b.as_ref(), rec_b_initial.as_ref()) {
        (Some(ra), Some(rb)) => {
            ra.id != rb.id
                && ra.to.pane_id == agents.resp.pane_id
                && rb.to.pane_id == agents.resp.pane_id
                && ra.to.instance_id == rb.to.instance_id
                && ra.created_at <= rb.created_at
                && ra.answer != "answered"
                && ra.reply.is_none()
        }
        _ => false,
    };

    // Wait for B's real persisted reply.
    let rec_b = wait_for_answer(env, paths, &agents.init_b, &id_b, deadline);

    // Re-check A IMMEDIATELY after B is answered (BEFORE sending Stage C release!).
    let rec_a_before_release = env
        .observe_get_result(paths, &agents.init_a, &id_a, 0)
        .ok()
        .map(|r| r.record);
    let a_open_before_release = rec_a_before_release
        .as_ref()
        .is_some_and(|r| r.answer != "answered" && r.reply.is_none());

    // Even if a fast responder answered B before our initial post-submit poll completed,
    // `A.created_at <= B.created_at <= B.reply.saved_at` with A STILL open after B answered
    // proves both asks overlapped in the open state before B replied.
    if !concurrent_pending_observed {
        if let (Some(ra), Some(rb)) = (rec_a_before_release.as_ref(), rec_b.as_ref()) {
            if let Some(ref b_rep) = rb.reply {
                if ra.id != rb.id
                    && ra.to.pane_id == agents.resp.pane_id
                    && rb.to.pane_id == agents.resp.pane_id
                    && ra.to.instance_id == rb.to.instance_id
                    && ra.created_at <= rb.created_at
                    && rb.created_at <= b_rep.saved_at
                    && a_open_before_release
                {
                    concurrent_pending_observed = true;
                }
            }
        }
    }

    if rec_b.as_ref().and_then(|r| r.reply.as_ref()).is_none() {
        return fail_s3(
            "s3_b_reply_timeout",
            format!("Timed out waiting for S3 Stage B ({id_b}) reply before releasing A ({id_a})"),
            Some(id_a),
            Some(id_b),
        );
    }

    if !a_open_before_release {
        let (reply_order, reverse_ok) = evaluate_reverse_reply_order(
            rec_a_before_release.as_ref().and_then(|r| r.reply.as_ref()),
            rec_b.as_ref().and_then(|r| r.reply.as_ref()),
            &agents.init_a.name,
            &agents.init_b.name,
        );
        let reason = if !reverse_ok {
            "reply_order_not_reversed"
        } else {
            "s3_a_answered_before_release"
        };
        let mut rep = fail_s3(
            reason,
            format!(
                "S3 Stage A ({id_a}) was answered before Stage C explicit release (observed order {:?})",
                reply_order
            ),
            Some(id_a),
            Some(id_b),
        );
        rep.reply_order = reply_order;
        return rep;
    }

    // For single-inflight ACP `dsh`, wait until responder finishes B's turn cleanly before Stage C!
    if env.is_single_inflight() {
        let idle_deadline = deadline.min(Instant::now() + Duration::from_secs(25));
        if !env.wait_until_slot_idle(paths, &agents.resp, idle_deadline) {
            return fail_s3(
                "s3_responder_busy_before_release",
                format!(
                    "S3 responder {} remained busy after Stage B ({id_b}) before releasing A ({id_a})",
                    agents.resp.location
                ),
                Some(id_a),
                Some(id_b),
            );
        }
    }

    // =========================================================================
    // Stage C (Codex ruling #184 §3.2): S3-A RELEASE — send explicit release
    // instruction with token A to the original responder over its normal prompt
    // channel (bound ACP for `dsh`, zero pane input); wait for responder's real
    // persisted reply to A.
    // =========================================================================
    let release_prompt = format!(
        "Selftest S3-A RELEASE. Run {run_id}. \
         Reply now to the previously held S3-A ask ID {id_a} (marker {marker_a}) with exact token {tok_a} {reply_how}. \
         Do not mix tokens."
    );
    let release_deadline = deadline.min(Instant::now() + Duration::from_secs(30));
    let mut release_err: Option<PatmatError> = None;
    let mut release_sent = false;
    while Instant::now() < release_deadline {
        match env.send_user_prompt(&agents.resp, &release_prompt) {
            Ok(()) => {
                release_sent = true;
                break;
            }
            Err(e) if e.code == ErrorCode::Busy => {
                // Definite pre-delivery rejection (`acp_session_busy`): safe to wait for idle & retry once idle.
                release_err = Some(e);
                let _ = env.wait_until_slot_idle(
                    paths,
                    &agents.resp,
                    release_deadline.min(Instant::now() + Duration::from_secs(5)),
                );
                thread::sleep(Duration::from_millis(120));
            }
            Err(e) => {
                release_err = Some(e);
                break;
            }
        }
    }
    if !release_sent {
        return fail_s3(
            "s3_a_release_failed",
            format!(
                "Failed to deliver S3 Stage C release for A ({id_a}): {}",
                release_err
                    .map(|e| e.message)
                    .unwrap_or_else(|| "timed out waiting for idle responder".to_string())
            ),
            Some(id_a),
            Some(id_b),
        );
    }

    let rec_a = wait_for_answer(env, paths, &agents.init_a, &id_a, deadline);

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

    let req_a = env
        .observe_get_result(paths, &agents.init_a, &id_a, 0)
        .ok()
        .map(|r| r.record);
    let req_b = env
        .observe_get_result(paths, &agents.init_b, &id_b, 0)
        .ok()
        .map(|r| r.record);

    // Cross-requester access isolation check: init_a MUST NOT read init_b's ask, and vice versa!
    let cross_read_blocked = matches!(
        env.observe_get_result(paths, &agents.init_a, &id_b, 0),
        Err(ref e) if e.code == ErrorCode::NotAuthorized
    ) && matches!(
        env.observe_get_result(paths, &agents.init_b, &id_a, 0),
        Err(ref e) if e.code == ErrorCode::NotAuthorized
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
        require_client_requery: false,
        client_requery_observed: false,
        client_requery_location: None,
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
        require_client_requery: false,
        client_requery_observed: false,
        client_requery_location: None,
        duration_ms: started.elapsed().as_millis() as u64,
    });

    let staging = evaluate_s3_staging_invariants(&S3StagingCheckInput {
        rec_a: rec_a.as_ref(),
        rec_b: rec_b.as_ref(),
        expected_target_pane: &agents.resp.pane_id,
        a_receipt_observed,
        concurrent_pending_observed,
        a_open_before_release,
        name_a: &agents.init_a.name,
        name_b: &agents.init_b.name,
    });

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
    if combined_status == SelftestStatus::Pass {
        if let Err((err_reason, err_msg)) = staging.result {
            combined_status = SelftestStatus::Fail;
            reason = Some(err_reason.to_string());
            msg = Some(err_msg);
        }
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
        reply_order: staging.reply_order,
        observation_source: Some("verified_host_screen_and_daemon_record".to_string()),
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

fn wait_for_responder_receipt(
    env: &dyn IsolatedHostEnv,
    resp: &AgentSlot,
    before: &str,
    ask_id: &str,
    marker: &str,
    deadline: Instant,
) -> bool {
    while Instant::now() < deadline {
        let now = env.read_screen(resp).unwrap_or_default();
        let delta = normalize_ws(&screen_delta(before, &now));
        if delta.contains(ask_id) && delta.contains(marker) {
            return true;
        }
        thread::sleep(Duration::from_millis(120));
    }
    let now = env.read_screen(resp).unwrap_or_default();
    let delta = normalize_ws(&screen_delta(before, &now));
    delta.contains(ask_id) && delta.contains(marker)
}

#[allow(clippy::too_many_arguments)]
fn run_scenario_4_stop_waiter(
    run_id: &str,
    nonce: &str,
    transport: SelftestTransport,
    patmat_wrapper: &Path,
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
    let reply_how = build_reply_instruction(transport, patmat_wrapper);

    let body = format!(
        "Selftest S4 marker {marker}. Please reply to this ask with exact token {reply_token} {reply_how}."
    );
    let submit_deadline = Instant::now() + timeout.min(Duration::from_secs(30));
    let ask_id = match env.submit_selftest_ask(
        paths,
        &agents.init_a,
        &agents.resp,
        format!("selftest-s4-{}", &run_id[..run_id.len().min(11)]),
        body,
        submit_deadline,
    ) {
        Ok(id) => id,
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
    let waiter_cancelled = matches!(
        env.observe_get_result_cancellable(paths, &agents.init_a, &ask_id, 15, &cancel),
        CancellableCall::Cancelled
    );
    let _ = stopper.join();

    // Reconnect with a fresh IPC client and wait for the saved reply!
    let deadline = Instant::now() + timeout;
    let record = wait_for_answer(env, paths, &agents.init_a, &ask_id, deadline);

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
    let requery = env
        .observe_get_result(paths, &agents.init_a, &ask_id, 0)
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
        require_client_requery: false,
        client_requery_observed: false,
        client_requery_location: None,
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

/// Evaluate whether Scenario 3 (`concurrent_reverse_order`) strictly answered `B` before `A`
/// (`rb.saved_at < ra.saved_at`; MF-22 / Q27).
pub fn evaluate_reverse_reply_order(
    reply_a: Option<&patmat_proto::ReplyInfo>,
    reply_b: Option<&patmat_proto::ReplyInfo>,
    name_a: &str,
    name_b: &str,
) -> (Option<Vec<String>>, bool) {
    match (reply_a, reply_b) {
        (Some(ra), Some(rb)) => {
            if rb.saved_at < ra.saved_at {
                (Some(vec![name_b.to_string(), name_a.to_string()]), true)
            } else {
                (Some(vec![name_a.to_string(), name_b.to_string()]), false)
            }
        }
        _ => (None, false),
    }
}

/// Pure input for validating all Scenario 3 two-stage HOLD + explicit RELEASE invariants
/// (Codex ruling #184 §3.3).
pub struct S3StagingCheckInput<'a> {
    pub rec_a: Option<&'a RequestRecord>,
    pub rec_b: Option<&'a RequestRecord>,
    pub expected_target_pane: &'a str,
    pub a_receipt_observed: bool,
    pub concurrent_pending_observed: bool,
    pub a_open_before_release: bool,
    pub name_a: &'a str,
    pub name_b: &'a str,
}

pub struct S3StagingOutcome {
    pub reply_order: Option<Vec<String>>,
    pub result: Result<(), (&'static str, String)>,
}

/// Strictly enforce all Codex ruling #184 §3.3 invariants:
/// - `a_receipt_observed`, `concurrent_pending_observed`, `a_open_before_release`
/// - distinct ask IDs targeting the same responder pane & instance
/// - `A.created_at <= B.created_at <= B.reply.saved_at < A.reply.saved_at`
pub fn evaluate_s3_staging_invariants(input: &S3StagingCheckInput<'_>) -> S3StagingOutcome {
    let (reply_order, reverse_ok) = evaluate_reverse_reply_order(
        input.rec_a.and_then(|r| r.reply.as_ref()),
        input.rec_b.and_then(|r| r.reply.as_ref()),
        input.name_a,
        input.name_b,
    );
    if !input.a_receipt_observed {
        return S3StagingOutcome {
            reply_order,
            result: Err((
                "s3_a_receipt_missing",
                "S3 Stage A attributed receipt on responder was not observed.".to_string(),
            )),
        };
    }
    if !input.concurrent_pending_observed {
        return S3StagingOutcome {
            reply_order,
            result: Err((
                "s3_concurrent_pending_missing",
                "S3 failed to observe both A and B simultaneously pending before B replied."
                    .to_string(),
            )),
        };
    }
    if !input.a_open_before_release {
        return S3StagingOutcome {
            reply_order,
            result: Err((
                "s3_a_answered_before_release",
                "S3 Stage A was answered before Stage C explicit release.".to_string(),
            )),
        };
    }
    let (Some(ra), Some(rb)) = (input.rec_a, input.rec_b) else {
        return S3StagingOutcome {
            reply_order,
            result: Err((
                "s3_record_missing",
                "S3 missing durable request record for A or B.".to_string(),
            )),
        };
    };
    if ra.id == rb.id {
        return S3StagingOutcome {
            reply_order,
            result: Err((
                "s3_duplicate_ask_id",
                format!(
                    "S3 asks A and B must have distinct IDs (both were {})",
                    ra.id
                ),
            )),
        };
    }
    if ra.to.pane_id != input.expected_target_pane || rb.to.pane_id != input.expected_target_pane {
        return S3StagingOutcome {
            reply_order,
            result: Err((
                "target_mismatch",
                format!(
                    "S3 asks targeted ({}, {}), expected both on {}",
                    ra.to.pane_id, rb.to.pane_id, input.expected_target_pane
                ),
            )),
        };
    }
    if ra.to.instance_id != rb.to.instance_id {
        return S3StagingOutcome {
            reply_order,
            result: Err((
                "target_instance_mismatch",
                format!(
                    "S3 asks targeted different responder instances ({} vs {})",
                    ra.to.instance_id, rb.to.instance_id
                ),
            )),
        };
    }
    if ra.created_at > rb.created_at {
        return S3StagingOutcome {
            reply_order,
            result: Err((
                "s3_creation_order_invalid",
                format!(
                    "Expected A.created_at ({}) <= B.created_at ({})",
                    ra.created_at, rb.created_at
                ),
            )),
        };
    }
    let (Some(rep_a), Some(rep_b)) = (ra.reply.as_ref(), rb.reply.as_ref()) else {
        return S3StagingOutcome {
            reply_order,
            result: Err((
                "reply_missing",
                "S3 missing persisted reply for A or B.".to_string(),
            )),
        };
    };
    if rb.created_at > rep_b.saved_at {
        return S3StagingOutcome {
            reply_order,
            result: Err((
                "s3_reply_before_create",
                format!(
                    "Expected B.created_at ({}) <= B.reply.saved_at ({})",
                    rb.created_at, rep_b.saved_at
                ),
            )),
        };
    }
    if !reverse_ok {
        return S3StagingOutcome {
            reply_order: reply_order.clone(),
            result: Err((
                "reply_order_not_reversed",
                format!(
                    "Expected strict reverse reply order (B.reply.saved_at {} < A.reply.saved_at {}, {} strictly before {}), observed {:?}",
                    rep_b.saved_at, rep_a.saved_at, input.name_b, input.name_a, reply_order
                ),
            )),
        };
    }
    S3StagingOutcome {
        reply_order,
        result: Ok(()),
    }
}

fn wait_for_answer(
    env: &dyn IsolatedHostEnv,
    paths: &RuntimePaths,
    slot: &AgentSlot,
    ask_id: &str,
    deadline: Instant,
) -> Option<RequestRecord> {
    let mut last_record = None;
    while Instant::now() < deadline {
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .clamp(1, 5);
        if let Ok(res) = env.observe_get_result(paths, slot, ask_id, remaining) {
            let answered = res.record.answer == "answered" && res.record.reply.is_some();
            last_record = Some(res.record);
            if answered {
                return last_record;
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if let Ok(res) = env.observe_get_result(paths, slot, ask_id, 0) {
        last_record = Some(res.record);
    }
    last_record
}

fn wait_for_screen_reply(
    env: &dyn IsolatedHostEnv,
    slot: &AgentSlot,
    before: &str,
    ask_id: &str,
    reply_token: &str,
    deadline: Instant,
) -> String {
    loop {
        let now_screen = env.read_screen(slot).unwrap_or_default();
        let delta = screen_delta(before, &now_screen);
        if screen_contains_delivered_reply(&delta, ask_id, reply_token)
            || Instant::now() >= deadline
        {
            return delta;
        }
        thread::sleep(Duration::from_millis(400));
    }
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
// Isolated temp workspace & `patmat` wrapper (NEVER touches ~/.local/bin/patmat or user dotfiles)
// =============================================================================

/// Validated per-client isolated launch files created inside the private selftest workspace.
#[derive(Clone, Debug)]
pub struct SelftestLaunchConfig {
    pub patmat_wrapper: PathBuf,
    pub work_dir: PathBuf,
    pub claude_mcp_config: PathBuf,
    pub agy_settings_json: PathBuf,
    pub grok_leader_socket: PathBuf,
    pub test_mode: bool,
}

struct SelftestWorkspace {
    root: PathBuf,
    base_parent: PathBuf,
    home_dir: PathBuf,
    work_dir: PathBuf,
    bin_dir: PathBuf,
    _artifacts_dir: PathBuf,
    manifest_path: PathBuf,
    patmat_wrapper: PathBuf,
    wrapper_log: PathBuf,
    claude_mcp_config: PathBuf,
    agy_settings_json: PathBuf,
    grok_leader_socket: PathBuf,
    hc_short_dir: PathBuf,
    short_parent: PathBuf,
    workspace_strategy: &'static str,
}

/// Validate an optional `--workspace-root` or fall back to system temp (ruling #106 Q2).
/// Rejects nonexistent paths, symlinks, non-directories, and foreign-owned roots.
pub fn resolve_workspace_base(
    override_root: Option<&Path>,
    uid: u32,
) -> Result<(PathBuf, &'static str), PatmatError> {
    if let Some(root) = override_root {
        let meta = fs::symlink_metadata(root).map_err(|e| {
            PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("--workspace-root {} is inaccessible: {e}", root.display()),
            )
            .with_stage("selftest")
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "--workspace-root {} must be an existing non-symlink directory",
                    root.display()
                ),
            )
            .with_stage("selftest"));
        }
        if meta.uid() != uid {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "--workspace-root {} is owned by uid {}, expected current uid {uid}",
                    root.display(),
                    meta.uid()
                ),
            )
            .with_stage("selftest"));
        }
        let canon = fs::canonicalize(root).map_err(|e| {
            PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "cannot canonicalize --workspace-root {}: {e}",
                    root.display()
                ),
            )
            .with_stage("selftest")
        })?;
        return Ok((canon, "trusted_subdirectory"));
    }

    let raw_tmp = if Path::new("/private/tmp").is_dir() {
        PathBuf::from("/private/tmp")
    } else {
        std::env::temp_dir()
    };
    let canon = fs::canonicalize(&raw_tmp).unwrap_or(raw_tmp);
    Ok((canon, "system_temp"))
}

/// Create a private directory exclusively (`0700`, non-recursive so existing paths/symlinks fail closed)
/// and verify non-symlink directory type, owner UID, and canonical containment under `expected_parent`.
fn create_exclusive_private_dir(
    dir: &Path,
    expected_parent: &Path,
    uid: u32,
) -> Result<(), PatmatError> {
    let mut db = DirBuilder::new();
    db.mode(0o700);
    db.create(dir).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!(
                "failed to exclusively create private dir {}: {e}",
                dir.display()
            ),
        )
        .with_stage("selftest")
    })?;
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("failed to inspect {}: {e}", dir.display()),
        )
        .with_stage("selftest")
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != uid {
        return Err(PatmatError::new(
            ErrorCode::InternalError,
            format!("unsafe directory ownership or symlink at {}", dir.display()),
        )
        .with_stage("selftest"));
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let canon_dir = fs::canonicalize(dir).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("failed to canonicalize {}: {e}", dir.display()),
        )
        .with_stage("selftest")
    })?;
    if !canon_dir.starts_with(expected_parent) {
        return Err(PatmatError::new(
            ErrorCode::InternalError,
            format!(
                "refusing workspace {} outside expected parent {}",
                canon_dir.display(),
                expected_parent.display()
            ),
        )
        .with_stage("selftest"));
    }
    Ok(())
}

/// Write a private `0600` file using `O_NOFOLLOW` so symlinks are never followed.
fn write_private_file(path: &Path, content: &str) -> Result<(), PatmatError> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to write {}: {e}", path.display()),
            )
            .with_stage("selftest")
        })?;
    f.write_all(content.as_bytes()).map_err(|e| {
        PatmatError::new(
            ErrorCode::InternalError,
            format!("failed to write {}: {e}", path.display()),
        )
        .with_stage("selftest")
    })?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Safely remove an owned temporary directory after re-verifying non-symlink, UID, prefix, and
/// parent containment (ruling #106 Q2 cleanup hardening).
pub fn safe_remove_owned_dir(
    path: &Path,
    expected_parent: &Path,
    expected_prefix: &str,
    expected_uid: u32,
) -> Result<(), String> {
    if !path.exists() && fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {} before removal: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refused removal of symlink {}", path.display()));
    }
    if !meta.file_type().is_dir() {
        return Err(format!(
            "refused removal of non-directory {}",
            path.display()
        ));
    }
    if meta.uid() != expected_uid {
        return Err(format!(
            "refused removal of {}: owner uid {} != expected {expected_uid}",
            path.display(),
            meta.uid()
        ));
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if !name.starts_with(expected_prefix) {
        return Err(format!(
            "refused removal of {}: basename {name:?} missing prefix {expected_prefix:?}",
            path.display()
        ));
    }
    let canon_parent = path
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .ok_or_else(|| format!("cannot verify parent of {}", path.display()))?;
    let canon_expected =
        fs::canonicalize(expected_parent).unwrap_or_else(|_| expected_parent.to_path_buf());
    if canon_parent != canon_expected {
        return Err(format!(
            "refused removal of {}: parent {} != expected {}",
            path.display(),
            canon_parent.display(),
            canon_expected.display()
        ));
    }
    fs::remove_dir_all(path).map_err(|e| format!("remove_dir_all {}: {e}", path.display()))
}

/// Capture a read-only git repository status snapshot (`git status --porcelain --untracked-files=all`)
/// for `--workspace-root` before/after diff checking (MF-21 / ruling #100). Never mutates git state.
pub fn capture_git_repo_status(dir: &Path) -> Option<(PathBuf, Vec<String>)> {
    let top_out = Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "rev-parse", "--show-toplevel"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !top_out.status.success() {
        return None;
    }
    let top_str = String::from_utf8_lossy(&top_out.stdout).trim().to_string();
    if top_str.is_empty() {
        return None;
    }
    let repo_top = fs::canonicalize(&top_str).unwrap_or_else(|_| PathBuf::from(&top_str));
    let status_out = Command::new("git")
        .args([
            "-C",
            &repo_top.to_string_lossy(),
            "status",
            "--porcelain",
            "--untracked-files=all",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !status_out.status.success() {
        return None;
    }
    let lines = String::from_utf8_lossy(&status_out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    Some((repo_top, lines))
}

/// Compare post-run read-only git status against the pre-run snapshot and return an error summary
/// if unexpected repository changes occurred outside an optionally retained workspace directory.
/// NEVER executes `git reset` or `git clean` (MF-21 / ruling #100).
pub fn detect_unexpected_repo_changes(
    repo_top: &Path,
    before_lines: &[String],
    retained_workspace: Option<&Path>,
) -> Option<String> {
    let (_, after_lines) = capture_git_repo_status(repo_top)?;
    let before_set: HashSet<&str> = before_lines.iter().map(String::as_str).collect();
    let retained_rel: Option<String> = retained_workspace.and_then(|ws| {
        let canon_ws = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
        canon_ws
            .strip_prefix(repo_top)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    });

    let mut unexpected = Vec::new();
    for line in &after_lines {
        if before_set.contains(line.as_str()) {
            continue;
        }
        let path_part = line.get(3..).unwrap_or(line).trim();
        if let Some(ref rel) = retained_rel {
            let rel_slash = format!("{rel}/");
            if path_part == rel || path_part.starts_with(&rel_slash) {
                continue;
            }
        }
        unexpected.push(line.clone());
    }

    if unexpected.is_empty() {
        None
    } else {
        Some(format!(
            "unexpected repository changes detected under --workspace-root (not auto-cleaned): {}",
            unexpected.join(", ")
        ))
    }
}

/// Build the restricted `<bin>/patmat` wrapper script for selftest sessions (rulings #106 Q1 & #147 Q1).
///
/// Permits ONLY ordinary `mcp` (no `--manage` or extra flags), `who`, `doctor`, `ask` (only to
/// selftest agent/pane targets with allowlisted flags), `reply` (valid request ID & allowlisted
/// flags), and `result` (valid request ID & allowlisted flags). Rejects `manage`, `spawn`,
/// `dismiss`, `daemon`, `selftest`, `card`, `tell`, `install`, `uninstall`, and any unknown
/// subcommand/flag with exit 2.
pub fn build_restricted_patmat_wrapper(
    current_exe: &Path,
    wrapper_log: &Path,
    paths: &RuntimePaths,
) -> String {
    let mut body = String::from("#!/bin/sh\nset -eu\n");
    if paths.test_mode {
        body.push_str(&format!(
            "export PATMAT_TEST_MODE=1\nexport PATMAT_STATE_DIR={}\nexport PATMAT_SOCKET={}\n",
            sh_quote(&paths.state_dir.to_string_lossy()),
            sh_quote(&paths.socket_path.to_string_lossy()),
        ));
        if let Ok(ms) = std::env::var("MOCK_STATE") {
            body.push_str(&format!("export MOCK_STATE={}\n", sh_quote(&ms)));
        }
    }
    body.push_str(&format!(
        "LOG_FILE={}\n",
        sh_quote(&wrapper_log.to_string_lossy())
    ));
    body.push_str(
        r#"valid_id() {
  case "$1" in
    selftest-a-*|selftest-b-*|selftest-r-*)
      _suffix=${1#selftest-?-}
      case "$_suffix" in
        ""|*[!0-9a-fA-F]*) return 1 ;;
        *) return 0 ;;
      esac
      ;;
    *) return 1 ;;
  esac
}
valid_pane() {
  case "$1" in
    w[0-9]*:p[0-9]*)
      _w=${1#w}
      _p=${_w#*:p}
      _w=${_w%%:p*}
      case "$_w$_p" in
        ""|*[!0-9]*) return 1 ;;
        *) return 0 ;;
      esac
      ;;
    t[0-9]*)
      _t=${1#t}
      case "$_t" in
        ""|*[!0-9]*) return 1 ;;
        *) return 0 ;;
      esac
      ;;
    *) return 1 ;;
  esac
}
valid_target() {
  case "$1" in
    selftest-a|selftest-b|selftest-r) return 0 ;;
    selftest-a@*|selftest-b@*|selftest-r@*)
      valid_pane "${1#*@}"
      ;;
    *)
      valid_pane "$1"
      ;;
  esac
}
validate_and_log() {
  subcmd=${1:-}
  case "$subcmd" in
    mcp)
      if [ "$#" -ne 1 ]; then
        echo "patmat selftest wrapper: only plain 'patmat mcp' (without extra flags) is permitted" >&2
        exit 2
      fi
      ;;
    who)
      shift
      while [ "$#" -gt 0 ]; do
        case "$1" in
          --json) shift ;;
          *)
            echo "patmat selftest wrapper: disallowed who flag '$1'" >&2
            exit 2
            ;;
        esac
      done
      ;;
    doctor)
      shift
      while [ "$#" -gt 0 ]; do
        case "$1" in
          --no-start|--json) shift ;;
          *)
            echo "patmat selftest wrapper: disallowed doctor flag '$1'" >&2
            exit 2
            ;;
        esac
      done
      ;;
    ask)
      shift
      target=""
      while [ "$#" -gt 0 ]; do
        case "$1" in
          -s|--subject|--wait|--timeout)
            if [ "$#" -lt 2 ]; then
              echo "patmat selftest wrapper: $1 requires a value" >&2
              exit 2
            fi
            shift 2
            ;;
          --json)
            shift
            ;;
          -*)
            echo "patmat selftest wrapper: disallowed ask flag '$1'" >&2
            exit 2
            ;;
          *)
            if [ -n "$target" ]; then
              echo "patmat selftest wrapper: unexpected extra ask positional '$1'" >&2
              exit 2
            fi
            target=$1
            shift
            ;;
        esac
      done
      if ! valid_target "$target"; then
        echo "patmat selftest wrapper: disallowed ask target '$target'" >&2
        exit 2
      fi
      printf 'ask %s\n' "$target" >>"$LOG_FILE" 2>/dev/null || true
      ;;
    reply)
      shift
      re_id=""
      pos_arg=""
      while [ "$#" -gt 0 ]; do
        case "$1" in
          --re)
            if [ -n "$re_id" ]; then
              echo "patmat selftest wrapper: duplicate --re option" >&2
              exit 2
            fi
            if [ "$#" -lt 2 ]; then
              echo "patmat selftest wrapper: --re requires a request id" >&2
              exit 2
            fi
            re_id=$2
            shift 2
            ;;
          --json|--refuse)
            shift
            ;;
          -*)
            echo "patmat selftest wrapper: disallowed reply flag '$1'" >&2
            exit 2
            ;;
          *)
            if [ -n "$pos_arg" ]; then
              echo "patmat selftest wrapper: unexpected extra reply positional '$1'" >&2
              exit 2
            fi
            pos_arg=$1
            shift
            ;;
        esac
      done
      if [ -n "$re_id" ]; then
        req_id=$re_id
        if [ -n "$pos_arg" ] && ! valid_target "$pos_arg"; then
          echo "patmat selftest wrapper: disallowed reply target '$pos_arg'" >&2
          exit 2
        fi
      else
        req_id=$pos_arg
      fi
      if ! valid_id "$req_id"; then
        echo "patmat selftest wrapper: invalid reply request id '$req_id'" >&2
        exit 2
      fi
      printf 'reply %s\n' "$req_id" >>"$LOG_FILE" 2>/dev/null || true
      ;;
    result)
      shift
      req_id=""
      while [ "$#" -gt 0 ]; do
        case "$1" in
          --wait|--timeout)
            if [ "$#" -lt 2 ]; then
              echo "patmat selftest wrapper: $1 requires a value" >&2
              exit 2
            fi
            shift 2
            ;;
          --json)
            shift
            ;;
          -*)
            echo "patmat selftest wrapper: disallowed result flag '$1'" >&2
            exit 2
            ;;
          *)
            if [ -n "$req_id" ]; then
              echo "patmat selftest wrapper: unexpected extra result positional '$1'" >&2
              exit 2
            fi
            req_id=$1
            shift
            ;;
        esac
      done
      if ! valid_id "$req_id"; then
        echo "patmat selftest wrapper: invalid result request id '$req_id'" >&2
        exit 2
      fi
      printf 'result %s\n' "$req_id" >>"$LOG_FILE" 2>/dev/null || true
      ;;
    *)
      echo "patmat selftest wrapper: subcommand '$subcmd' is forbidden in selftest mode" >&2
      exit 2
      ;;
  esac
}
validate_and_log "$@"
"#,
    );
    body.push_str(&format!(
        "exec {} \"$@\"\n",
        sh_quote(&current_exe.to_string_lossy())
    ));
    body
}

impl SelftestWorkspace {
    fn create(
        run_id: &str,
        host: HostKind,
        client: SelftestClient,
        paths: &RuntimePaths,
        workspace_root_override: Option<&Path>,
    ) -> Result<Self, PatmatError> {
        let short_tag = &run_id[3..run_id.len().min(11)];
        let (base_parent, workspace_strategy) =
            resolve_workspace_base(workspace_root_override, paths.uid)?;

        let short_parent_raw = if Path::new("/private/tmp").is_dir() {
            PathBuf::from("/private/tmp")
        } else {
            std::env::temp_dir()
        };
        let short_parent = fs::canonicalize(&short_parent_raw).unwrap_or(short_parent_raw);

        // Unique per-combo suffix prevents collisions even across multi-host `--host all` runs.
        let combo_nonce = &generate_nonce()[..6];
        let root = base_parent.join(format!(
            "patmat-selftest-{short_tag}-{combo_nonce}-{}-{}",
            host.as_str(),
            client.as_str()
        ));
        // Short `/private/tmp/pmst-<8hex>-<2hex>` directory keeps `hc` and `grok` socket paths
        // well under macOS 103-byte `sun_path` limit (rulings Q6 & #106 Q2).
        let hc_short_dir = short_parent.join(format!("pmst-{short_tag}-{}", &combo_nonce[..2]));

        create_exclusive_private_dir(&root, &base_parent, paths.uid)?;
        if let Err(e) = create_exclusive_private_dir(&hc_short_dir, &short_parent, paths.uid) {
            let _ = safe_remove_owned_dir(&root, &base_parent, "patmat-selftest-", paths.uid);
            return Err(e);
        }

        let home_dir = root.join("home");
        let work_dir = root.join("work");
        let bin_dir = root.join("bin");
        let artifacts_dir = root.join("artifacts");
        for dir in [&home_dir, &work_dir, &bin_dir, &artifacts_dir] {
            create_exclusive_private_dir(dir, &root, paths.uid)?;
        }

        // Write a checkout-local, scope-restricted `patmat` executable wrapper pointing straight
        // to our running `patmat-rs` binary so real CLI sessions NEVER rely on `~/.local/bin/patmat`
        // or mutate user dotfiles (rulings Q27 & #106 Q1).
        let current_exe = std::env::current_exe().map_err(|e| {
            PatmatError::new(
                ErrorCode::BinaryMissing,
                format!("cannot resolve current patmat-rs executable: {e}"),
            )
            .with_stage("selftest")
        })?;
        let wrapper_log = artifacts_dir.join("wrapper-calls.log");
        write_private_file(&wrapper_log, "")?;
        let patmat_wrapper = bin_dir.join("patmat");
        let wrapper_body = build_restricted_patmat_wrapper(&current_exe, &wrapper_log, paths);
        write_private_file(&patmat_wrapper, &wrapper_body)?;
        fs::set_permissions(&patmat_wrapper, fs::Permissions::from_mode(0o700)).map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to chmod {}: {e}", patmat_wrapper.display()),
            )
            .with_stage("selftest")
        })?;

        // Client-specific isolated config files (all 0600 inside private workspace; zero user dotfile writes!).
        let claude_mcp_config = root.join("claude-mcp.json");
        let agy_settings_json = root.join("agy-settings.json");
        let grok_leader_socket = hc_short_dir.join("gl.sock");

        if client == SelftestClient::Claude {
            let cfg = json!({
                "mcpServers": {
                    "patmat": {
                        "command": patmat_wrapper.to_string_lossy(),
                        "args": ["mcp"]
                    }
                }
            });
            write_private_file(
                &claude_mcp_config,
                &format!(
                    "{}\n",
                    serde_json::to_string_pretty(&cfg).unwrap_or_default()
                ),
            )?;
        }

        if client == SelftestClient::Grok {
            let grok_dir = work_dir.join(".grok");
            create_exclusive_private_dir(&grok_dir, &work_dir, paths.uid)?;
            let wrapper_escaped = patmat_wrapper
                .to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            let grok_toml = format!(
                "[mcp_servers.patmat]\ncommand = \"{wrapper_escaped}\"\nargs = [\"mcp\"]\nenabled = true\n"
            );
            write_private_file(&grok_dir.join("config.toml"), &grok_toml)?;
        }

        if client == SelftestClient::Agy {
            let canon_work = fs::canonicalize(&work_dir).unwrap_or_else(|_| work_dir.clone());
            let cfg = build_agy_selftest_settings(&canon_work, &patmat_wrapper);
            write_private_file(
                &agy_settings_json,
                &format!(
                    "{}\n",
                    serde_json::to_string_pretty(&cfg).unwrap_or_default()
                ),
            )?;
        }

        let manifest_path = root.join("resources.json");
        Ok(SelftestWorkspace {
            root,
            base_parent,
            home_dir,
            work_dir,
            bin_dir,
            _artifacts_dir: artifacts_dir,
            manifest_path,
            patmat_wrapper,
            wrapper_log,
            claude_mcp_config,
            agy_settings_json,
            grok_leader_socket,
            hc_short_dir,
            short_parent,
            workspace_strategy,
        })
    }

    fn launch_config(&self, test_mode: bool) -> SelftestLaunchConfig {
        SelftestLaunchConfig {
            patmat_wrapper: self.patmat_wrapper.clone(),
            work_dir: self.work_dir.clone(),
            claude_mcp_config: self.claude_mcp_config.clone(),
            agy_settings_json: self.agy_settings_json.clone(),
            grok_leader_socket: self.grok_leader_socket.clone(),
            test_mode,
        }
    }

    fn remove(&self, expected_uid: u32) -> Result<(), String> {
        let mut errs = Vec::new();
        if let Err(e) = safe_remove_owned_dir(
            &self.hc_short_dir,
            &self.short_parent,
            "pmst-",
            expected_uid,
        ) {
            errs.push(e);
        }
        if let Err(e) = safe_remove_owned_dir(
            &self.root,
            &self.base_parent,
            "patmat-selftest-",
            expected_uid,
        ) {
            errs.push(e);
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }
}

/// Read-only preflight check for inherited `agy` settings files (MF-21 / Codex Ruling #147,
/// `ruling_seq146.md:42`).
///
/// Inspects user-level `$HOME/.gemini*/settings.json` (including
/// `$HOME/.gemini/antigravity-cli/settings.json` and `$HOME/.gemini/antigravity/settings.json`)
/// and ancestor workspace `.gemini/settings.json` files relative to `workspace_root`. Fails closed
/// (`Err(...)`, mapped to `status = "unverified"`, `reason_code = "blocked"`, exit `13`) whenever
/// an inherited config file cannot be read/parsed OR widens permissions beyond the isolated
/// selftest policy (`request-review`, `agentMode: ""`, `allowNonWorkspaceAccess: false`, no extra
/// `permissions.allow` rules outside the ephemeral selftest wrapper).
pub fn check_agy_inherited_config(
    home_dir: Option<&Path>,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut push_candidate = |p: PathBuf| {
        let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen.insert(key) {
            candidates.push(p);
        }
    };

    if let Some(home) = home_dir {
        for rel in [
            ".gemini/settings.json",
            ".gemini/antigravity-cli/settings.json",
            ".gemini/antigravity/settings.json",
            ".gemini/antigravity-ide/settings.json",
            ".gemini/config/settings.json",
        ] {
            push_candidate(home.join(rel));
        }
        match fs::read_dir(home) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if !name_str.starts_with(".gemini") {
                        continue;
                    }
                    let path = entry.path();
                    push_candidate(path.join("settings.json"));
                    if path.is_dir() {
                        match fs::read_dir(&path) {
                            Ok(sub_entries) => {
                                for sub in sub_entries.flatten() {
                                    let sub_path = sub.path();
                                    if sub_path.is_dir() {
                                        push_candidate(sub_path.join("settings.json"));
                                    }
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => {
                                return Err(format!(
                                    "agy selftest blocked: cannot inspect inherited config directory {}: {e}",
                                    path.display()
                                ));
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "agy selftest blocked: cannot inspect HOME directory {} for inherited agy settings: {e}",
                    home.display()
                ));
            }
        }
    }

    if let Some(ws_root) = workspace_root {
        let start = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
        for ancestor in start.ancestors() {
            for rel in [
                ".gemini/settings.json",
                ".gemini/antigravity-cli/settings.json",
                ".gemini/antigravity/settings.json",
                ".antigravity/settings.json",
            ] {
                push_candidate(ancestor.join(rel));
            }
        }
    }

    let mut violations: Vec<String> = Vec::new();
    for path in candidates {
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) => {
                violations.push(format!(
                    "{}: cannot stat inherited config ({e})",
                    path.display()
                ));
                continue;
            }
        }

        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                violations.push(format!(
                    "{}: unreadable inherited config ({e})",
                    path.display()
                ));
                continue;
            }
        };
        let val: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => {
                violations.push(format!(
                    "{}: invalid JSON in inherited config ({e})",
                    path.display()
                ));
                continue;
            }
        };
        if let Err(msg) = check_agy_inherited_settings_value(&path, &val) {
            violations.push(msg);
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "agy selftest blocked: inherited configuration widens permissions beyond the isolated selftest boundary ({}). Refuse to widen permissions; run with clean inherited agy settings or isolated config.",
            violations.join("; ")
        ))
    }
}

/// Inspect one parsed inherited `agy` settings JSON document for permission widening relative to
/// the restricted Ruling #147 selftest boundary.
pub fn check_agy_inherited_settings_value(path: &Path, val: &Value) -> Result<(), String> {
    let Some(root) = val.as_object() else {
        return Err(format!(
            "{}: expected top-level JSON object",
            path.display()
        ));
    };

    let mut issues: Vec<String> = Vec::new();
    inspect_agy_settings_scope(root, "", &mut issues);
    if let Some(sec) = root.get("security") {
        if let Some(sec_obj) = sec.as_object() {
            inspect_agy_settings_scope(sec_obj, "security.", &mut issues);
        } else if !sec.is_null() {
            issues.push("security must be an object".to_string());
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(format!("{}: {}", path.display(), issues.join(", ")))
    }
}

fn inspect_agy_settings_scope(
    obj: &serde_json::Map<String, Value>,
    prefix: &str,
    issues: &mut Vec<String>,
) {
    if let Some(tp) = obj.get("toolPermission") {
        if !tp.is_null() {
            match tp.as_str() {
                Some("request-review" | "strict") => {}
                Some(other) => issues.push(format!(
                    "{prefix}toolPermission={other:?} widens beyond request-review"
                )),
                None => issues.push(format!("{prefix}toolPermission has non-string value")),
            }
        }
    }

    if let Some(mode) = obj.get("agentMode") {
        if !mode.is_null() {
            match mode.as_str() {
                Some("" | "default" | "plan") => {}
                Some(other) => issues.push(format!(
                    "{prefix}agentMode={other:?} widens beyond default mode"
                )),
                None => issues.push(format!("{prefix}agentMode has non-string value")),
            }
        }
    }

    if let Some(nwa) = obj.get("allowNonWorkspaceAccess") {
        if !nwa.is_null() {
            match nwa.as_bool() {
                Some(false) => {}
                Some(true) => issues.push(format!("{prefix}allowNonWorkspaceAccess=true")),
                None => issues.push(format!(
                    "{prefix}allowNonWorkspaceAccess has non-boolean value"
                )),
            }
        }
    }

    for bool_key in ["dangerouslySkipPermissions", "autoApprove", "yolo"] {
        if let Some(flag) = obj.get(bool_key) {
            if !flag.is_null() {
                match flag.as_bool() {
                    Some(false) => {}
                    Some(true) => issues.push(format!("{prefix}{bool_key}=true")),
                    None => issues.push(format!("{prefix}{bool_key} has non-boolean value")),
                }
            }
        }
    }

    if let Some(tw) = obj.get("trustedWorkspaces") {
        if !tw.is_null() {
            match tw.as_array() {
                Some(arr) => {
                    for entry in arr {
                        match entry.as_str() {
                            Some(s) if s.trim() == "*" || s.trim() == "/" => {
                                issues.push(format!(
                                    "{prefix}trustedWorkspaces contains broad wildcard/root {s:?}"
                                ));
                            }
                            Some(_) => {}
                            None => issues.push(format!(
                                "{prefix}trustedWorkspaces contains non-string entry"
                            )),
                        }
                    }
                }
                None => issues.push(format!("{prefix}trustedWorkspaces must be an array")),
            }
        }
    }

    if let Some(perms) = obj.get("permissions") {
        if !perms.is_null() {
            match perms.as_object() {
                Some(pobj) => {
                    if let Some(allow) = pobj.get("allow") {
                        if !allow.is_null() {
                            match allow.as_array() {
                                Some(arr) if arr.is_empty() => {}
                                Some(arr) => issues.push(format!(
                                    "{prefix}permissions.allow adds {} inherited rule(s) outside the selftest wrapper",
                                    arr.len()
                                )),
                                None => issues.push(format!(
                                    "{prefix}permissions.allow must be an array"
                                )),
                            }
                        }
                    }
                    if let Some(dm) = pobj.get("defaultMode") {
                        if !dm.is_null() {
                            match dm.as_str() {
                                Some("default" | "request-review" | "strict") => {}
                                Some(other) => issues.push(format!(
                                    "{prefix}permissions.defaultMode={other:?} widens permissions"
                                )),
                                None => issues.push(format!(
                                    "{prefix}permissions.defaultMode has non-string value"
                                )),
                            }
                        }
                    }
                }
                None => issues.push(format!("{prefix}permissions must be an object")),
            }
        }
    }
}

/// Build the strict `agy --settings` JSON object (MF-21 / ruling #147 Q1):
/// - NEVER sets `"toolPermission": "always-proceed"` (or leaves it unset, since `agy v1.5.7+`
///   defaults to `auto` mode).
/// - Uses `"agentMode": ""`, `"toolPermission": "request-review"`, `"allowNonWorkspaceAccess": false`,
///   explicitly allows ONLY `command(<absolute_patmat_wrapper>)`, and denies destructive/file/net/MCP tools.
pub fn build_agy_selftest_settings(canon_work: &Path, patmat_wrapper: &Path) -> Value {
    let wrapper_cmd = format!("command({})", patmat_wrapper.display());
    json!({
        "model": "Gemini 4 Neon (Low)",
        "agentMode": "",
        "toolPermission": "request-review",
        "allowNonWorkspaceAccess": false,
        "trustedWorkspaces": [canon_work.to_string_lossy()],
        "permissions": {
            "allow": [wrapper_cmd],
            "deny": [
                "command(rm)",
                "command(git)",
                "write_file(*)",
                "read_url(*)",
                "execute_url(*)",
                "mcp(*)"
            ]
        }
    })
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Build per-client launch arguments for isolated selftest sessions without mutating user dotfiles
/// (rulings Q27 & #106 Q1/Q2). Never uses `--dangerously-skip-permissions` or `--always-approve`.
pub fn build_selftest_client_args(
    host: HostKind,
    client: SelftestClient,
    cfg: &SelftestLaunchConfig,
) -> Vec<String> {
    let _ = host;
    match client {
        SelftestClient::Codex => {
            // Use `--no-daemon` so test Codex instances never attach to a live user Codex app-server,
            // and override `[mcp_servers.patmat]` in-memory via `-c` so `~/.codex/config.toml` is
            // NEVER modified!
            let env_vars = if cfg.test_mode {
                r#"mcp_servers.patmat.env_vars=["HERDR_ENV","HERDR_PANE_ID","HERDR_SOCKET_PATH","HC_TERMINAL_ID","HC_TERMINAL_SOCKET","HC_SCOPE","PATMAT_TEST_MODE","PATMAT_STATE_DIR","PATMAT_SOCKET","MOCK_STATE","PATH"]"#
            } else {
                r#"mcp_servers.patmat.env_vars=["HERDR_ENV","HERDR_PANE_ID","HERDR_SOCKET_PATH","HC_TERMINAL_ID","HC_TERMINAL_SOCKET","HC_SCOPE","PATH"]"#
            };
            let wrapper_str = cfg
                .patmat_wrapper
                .to_string_lossy()
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            vec![
                "--no-daemon".to_string(),
                "-s".to_string(),
                "read-only".to_string(),
                "-a".to_string(),
                "never".to_string(),
                "-C".to_string(),
                cfg.work_dir.to_string_lossy().into_owned(),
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
            ]
        }
        SelftestClient::Claude => vec![
            "--mcp-config".to_string(),
            cfg.claude_mcp_config.to_string_lossy().into_owned(),
            "--strict-mcp-config".to_string(),
            "--tools".to_string(),
            String::new(),
            "--permission-mode".to_string(),
            "dontAsk".to_string(),
            "--allowedTools".to_string(),
            "mcp__patmat__who,mcp__patmat__ask,mcp__patmat__reply,mcp__patmat__get_result,mcp__patmat__doctor".to_string(),
            "--effort".to_string(),
            "low".to_string(),
        ],
        SelftestClient::Grok => vec![
            "--cwd".to_string(),
            cfg.work_dir.to_string_lossy().into_owned(),
            "--leader-socket".to_string(),
            cfg.grok_leader_socket.to_string_lossy().into_owned(),
            "--permission-mode".to_string(),
            "dontAsk".to_string(),
            "--allow".to_string(),
            "MCPTool".to_string(),
            "--deny".to_string(),
            "Bash".to_string(),
            "--deny".to_string(),
            "Edit".to_string(),
            "--deny".to_string(),
            "Write".to_string(),
            "--deny".to_string(),
            "WebFetch".to_string(),
            "--no-memory".to_string(),
            "--no-subagents".to_string(),
            "--disable-web-search".to_string(),
            "--reasoning-effort".to_string(),
            "low".to_string(),
        ],
        SelftestClient::Agy => vec![
            "--model".to_string(),
            "gemini-4-neon-low".to_string(),
            "--effort".to_string(),
            "low".to_string(),
            "--settings".to_string(),
            cfg.agy_settings_json.to_string_lossy().into_owned(),
        ],
        SelftestClient::Dsh => Vec::new(),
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
    launch_cfg: SelftestLaunchConfig,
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
            launch_cfg: ws.launch_config(paths.test_mode),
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
        let cli_args = build_selftest_client_args(HostKind::Herdr, client, &self.launch_cfg);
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

        // Ruling #82 §② & Issue #14: freshly started Codex (`herdr:codex`) and Antigravity CLI
        // (`herdr:antigravity_cli`) panes on live `herdr 0.9.5` lack `agent_session` until turn 1
        // initializes a conversation/thread. Warm up dedicated selftest panes so all 3 carry
        // stable host-verified `agent_session` incarnations before Scenario 1 starts.
        if matches!(client, SelftestClient::Codex | SelftestClient::Agy) && !self.test_mode {
            let expected_source = match client {
                SelftestClient::Codex => "herdr:codex",
                SelftestClient::Agy => "herdr:antigravity_cli",
                _ => "",
            };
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
                                                == Some(expected_source)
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
    launch_cfg: SelftestLaunchConfig,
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
            launch_cfg: ws.launch_config(paths.test_mode),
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
        let cli_args = build_selftest_client_args(HostKind::Hc, client, &self.launch_cfg);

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
            let kill_res = self.run_hc(
                &["kill", &rec.id],
                Duration::from_secs(CLEANUP_TIMEOUT_SECS),
            );
            let kill_ok = match &kill_res {
                Ok(_) => true,
                Err(e) => {
                    let msg = e.message.to_ascii_lowercase();
                    msg.contains("not_found") || msg.contains("finished")
                }
            };
            let rm_res = self.run_hc(&["rm", &rec.id], Duration::from_secs(CLEANUP_TIMEOUT_SECS));
            let rm_ok = match &rm_res {
                Ok(_) => true,
                Err(e) => e.message.to_ascii_lowercase().contains("not_found"),
            };
            if kill_ok && rm_ok {
                report.removed += 1;
            } else {
                if let Err(e) = kill_res {
                    if !kill_ok {
                        report
                            .errors
                            .push(format!("hc kill {}: {}", rec.id, e.message));
                    }
                }
                if let Err(e) = rm_res {
                    if !rm_ok {
                        report
                            .errors
                            .push(format!("hc rm {}: {}", rec.id, e.message));
                    }
                }
                report.retained.push(format!("hc:hc_terminal:{}", rec.id));
            }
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
    let repo_status_before = opts
        .workspace_root
        .as_deref()
        .and_then(capture_git_repo_status);

    let ws = match SelftestWorkspace::create(
        run_id,
        host,
        SelftestClient::Dsh,
        paths,
        opts.workspace_root.as_deref(),
    ) {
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
                transport: "acp_stdio_mcp".to_string(),
                mcp_status: "isolated_mcp_configured".to_string(),
                workspace_strategy: if opts.workspace_root.is_some() {
                    "trusted_subdirectory".to_string()
                } else {
                    "system_temp".to_string()
                },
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
            let _ = ws.remove(paths.uid);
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
                transport: "acp_stdio_mcp".to_string(),
                mcp_status: "isolated_mcp_configured".to_string(),
                workspace_strategy: ws.workspace_strategy.to_string(),
                nonce,
                duration_ms: combo_start.elapsed().as_millis() as u64,
                scenarios: Vec::new(),
                cleanup: CleanupReport::default(),
                workspace_retained: None,
            };
        }
    }

    // Codex ruling #184 §1.1 & §1.2:
    // - `DEEPSEEK_API_KEY` always takes priority (`isolation="temporary_home"`).
    // - `--allow-existing-auth` (or independent `/dev/tty` opt-in) enables the dedicated read-only
    //   in-memory Cordis `CredentialProvider` (`isolation="isolated_workdir_with_existing_auth"`).
    // - Otherwise runs the zero-credential probe (`isolation="temporary_home"`, exit 13).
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

    #[cfg(feature = "test-support")]
    let existing_auth_source_override = if paths.test_mode {
        std::env::var("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE")
            .ok()
            .filter(|s| !s.trim().is_empty())
    } else {
        None
    };
    #[cfg(not(feature = "test-support"))]
    let existing_auth_source_override: Option<String> = None;

    let use_existing_auth = deepseek_api_key.is_none() && opts.allow_existing_auth;
    let isolation_label = if use_existing_auth {
        "isolated_workdir_with_existing_auth"
    } else {
        "temporary_home"
    };
    let has_safe_auth = deepseek_api_key.is_some() || use_existing_auth || fake_auth;

    let mut manifest = ResourceManifest::new(run_id);
    let mut dsh_env = DshSelftestEnv::new(
        run_id,
        host,
        host_bin,
        &ws,
        dsh_home,
        deepseek_api_key,
        use_existing_auth,
        existing_auth_source_override.clone(),
        dsh_bin_override,
        paths,
        path_env,
    );

    let mut scenarios = Vec::new();
    let mut top_reason: Option<String> = None;
    let mut top_message: Option<String> = None;
    let mut status;

    // If the user explicitly selected the read-only existing-auth account path, pre-validate that
    // the local credentials source exists, has owner-only permissions, no symlinks, and contains a
    // valid official `deepseek-account-platform/default` grant BEFORE launching host sessions.
    let existing_auth_precheck_err = if use_existing_auth {
        let real_home = std::env::var("HOME").ok();
        match extract_readonly_account_credentials(
            real_home.as_deref(),
            existing_auth_source_override.as_deref(),
            paths.uid,
        ) {
            Ok(secret) => {
                // Drop and zeroize immediately; Daemon will re-read directly into memory per instance.
                drop(secret);
                None
            }
            Err(err) => Some(err),
        }
    } else {
        None
    };

    if let Some(auth_err) = existing_auth_precheck_err {
        status = SelftestStatus::Unverified;
        top_reason = Some("authentication_unavailable".to_string());
        top_message = Some(format!(
            "Read-only existing DeepSeek account auth unavailable: {} (no paid scenarios started; ~/.dsh/.credentials.yaml was never modified).",
            auth_err.message
        ));
    } else if !has_safe_auth {
        // Ruling #99 & #184 §1.2: run real zero-credential, zero-paid-call isolated ACP probe
        // against real `dsh --profile acp`, prove MCP mount + binding + exit/shell exclusion, and
        // honestly report `status = "unverified"`, `reason_code = "authentication_unavailable"`.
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
                            "DEEPSEEK_API_KEY is not set and --allow-existing-auth was not passed; ~/.dsh/.credentials.yaml was never read, copied, or linked."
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
                    "Zero-credential ACP initialize + session/new + ordinary patmat mcp mount + host binding + post-exit exclusion PASSED; bidirectional model Q&A is UNVERIFIED without authorized DEEPSEEK_API_KEY or --allow-existing-auth (ruling #184)."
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

                scenarios = run_four_scenarios(
                    run_id,
                    &nonce,
                    host,
                    SelftestTransport::PatmatMcp,
                    &ws.patmat_wrapper,
                    &ws.wrapper_log,
                    &dsh_env,
                    &agents,
                    paths,
                    timeout,
                );
                let sc_statuses: Vec<SelftestStatus> = scenarios.iter().map(|s| s.status).collect();
                status = aggregate_status(&sc_statuses);

                // Ruling #184 §1B: verify real daemon delivery-path audit (`pane_input_writes == 0`).
                match dsh_env.dsh_audit() {
                    Ok(audit) => {
                        if audit.pane_input_writes != 0 {
                            status = SelftestStatus::Fail;
                            top_reason = Some("forbidden_pane_input_detected".to_string());
                            top_message = Some(format!(
                                "dsh delivery audit recorded {} forbidden pane-input writes (expected 0)",
                                audit.pane_input_writes
                            ));
                        } else if status == SelftestStatus::Pass {
                            top_message = Some(format!(
                                "acp_deliveries={} pane_input_writes={} selected_models={}",
                                audit.acp_deliveries,
                                audit.pane_input_writes,
                                dsh_env.selected_models.join(","),
                            ));
                        }
                    }
                    Err(e) if status == SelftestStatus::Pass => {
                        status = SelftestStatus::Fail;
                        top_reason = Some("audit_unavailable".to_string());
                        top_message = Some(format!(
                            "failed to verify dsh delivery audit counter: {}",
                            e.message
                        ));
                    }
                    Err(_) => {}
                }
            }
            Err(err) => {
                if use_existing_auth && err.code == ErrorCode::AuthDenied {
                    status = SelftestStatus::Unverified;
                    top_reason = Some("authentication_unavailable".to_string());
                    top_message = Some(err.message);
                } else {
                    status = SelftestStatus::Fail;
                    top_reason = Some(err.code.as_str().to_string());
                    top_message = Some(err.message);
                }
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
        if let Err(e) = ws.remove(paths.uid) {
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

    if let Some((ref repo_top, ref before_lines)) = repo_status_before {
        let ignored_prefix = workspace_retained.as_ref().map(|_| ws.root.as_path());
        if let Some(diff_msg) =
            detect_unexpected_repo_changes(repo_top, before_lines, ignored_prefix)
        {
            cleanup.errors.push(diff_msg.clone());
            if status != SelftestStatus::Fail {
                status = SelftestStatus::Fail;
                top_reason = Some("repo_modified".to_string());
                top_message = Some(diff_msg);
            }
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
        isolation: isolation_label.to_string(),
        transport: "acp_stdio_mcp".to_string(),
        mcp_status: "isolated_mcp_configured".to_string(),
        workspace_strategy: ws.workspace_strategy.to_string(),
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
    home_dir: PathBuf,
    work_dir: PathBuf,
    dsh_home: PathBuf,
    patmat_exe: PathBuf,
    deepseek_api_key: Option<String>,
    use_existing_auth: bool,
    existing_auth_source_override: Option<String>,
    dsh_bin_override: Option<String>,
    paths: RuntimePaths,
    bound_panes: Vec<(String, String)>, // (endpoint, pane_id)
    selected_models: Vec<String>,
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
        use_existing_auth: bool,
        existing_auth_source_override: Option<String>,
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
            home_dir: ws.home_dir.clone(),
            work_dir: ws.work_dir.clone(),
            dsh_home,
            patmat_exe,
            deepseek_api_key,
            use_existing_auth,
            existing_auth_source_override,
            dsh_bin_override,
            paths: paths.clone(),
            bound_panes: Vec::new(),
            selected_models: Vec::new(),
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
        let dsh_isolated_home = self.home_dir.join(full_name);
        let mut db = DirBuilder::new();
        db.recursive(true).mode(0o700);
        let _ = db.create(&dsh_sub_home);
        let _ = db.create(&dsh_isolated_home);
        let (hc_session, hc_xdg_run, hc_xdg_state, hc_xdg_cfg) = match &self.hc {
            Some(hc) => (
                Some(hc.session_name.clone()),
                Some(hc.xdg_run.to_string_lossy().into_owned()),
                Some(hc.xdg_state.to_string_lossy().into_owned()),
                Some(hc.xdg_cfg.to_string_lossy().into_owned()),
            ),
            None => (None, None, None, None),
        };
        // MF-01: Only send `patmat_bin` IPC override in `test_mode`; in production the daemon
        // resolves its own `current_exe()` directly.
        let patmat_bin_override = if self.paths.test_mode {
            Some(self.patmat_exe.to_string_lossy().into_owned())
        } else {
            None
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
            isolated_home: Some(dsh_isolated_home.to_string_lossy().into_owned()),
            patmat_bin: patmat_bin_override,
            deepseek_api_key: self.deepseek_api_key.clone(),
            use_existing_auth: self.use_existing_auth,
            require_account_model: self.use_existing_auth,
            existing_auth_source_override: self.existing_auth_source_override.clone(),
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

    fn dsh_who(&self, endpoint: &str, pane_id: &str) -> Result<WhoResult, PatmatError> {
        let mut client = DaemonClient::connect_or_start(&self.paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "dsh_who",
            "host": self.host,
            "endpoint": endpoint,
            "pane_id": pane_id,
        });
        client.call_with_timeout("selftest", &params, Duration::from_secs(10))
    }

    fn dsh_audit(&self) -> Result<DshDeliveryAudit, PatmatError> {
        let mut client = DaemonClient::connect_or_start(&self.paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "dsh_audit",
        });
        client.call_with_timeout("selftest", &params, Duration::from_secs(10))
    }

    fn slot_endpoint<'a>(&self, slot: &'a AgentSlot) -> &'a str {
        match self.host {
            HostKind::Herdr => slot.claims.socket_path.as_deref().unwrap_or(""),
            HostKind::Hc => slot
                .claims
                .hc_terminal_socket
                .as_deref()
                .unwrap_or("default"),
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

        // Verify Daemon roster projection (`augment_roster`) lists this exact bound `dsh` instance!
        let who = self.dsh_who(&summary.endpoint, &summary.pane_id)?;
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
            match self.dsh_who(&summary.endpoint, &summary.pane_id) {
                Err(_) => {
                    // Expected once binding is evicted and host terminal returned to shell/finished!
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

        let audit = self.dsh_audit()?;
        if audit.pane_input_writes != 0 {
            return Err(PatmatError::new(
                ErrorCode::InternalError,
                format!(
                    "dsh delivery audit recorded {} forbidden pane-input writes during probe (expected 0)",
                    audit.pane_input_writes
                ),
            )
            .with_stage("selftest")
            .with_host(self.host.as_str()));
        }

        Ok(format!(
            "acp_session_id={} agent={}/{} pane={} wrapper_pid={} dsh_pid={} mcp_mounted={} mcp_child_verified={} model_options={} post_exit_excluded=true acp_deliveries={} pane_input_writes={}",
            summary.acp_session_id,
            summary.agent_name.as_deref().unwrap_or("unknown"),
            summary.agent_version.as_deref().unwrap_or("unknown"),
            summary.pane_id,
            summary.wrapper_pid,
            summary.dsh_pid,
            summary.mcp_mounted,
            summary.mcp_child_verified,
            summary.model_options_count,
            audit.acp_deliveries,
            audit.pane_input_writes,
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
        self.selected_models.clear();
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
            if self.use_existing_auth {
                let Some(ref model) = summary.selected_model else {
                    return Err(PatmatError::new(
                        ErrorCode::HostUnsupported,
                        format!(
                            "dsh instance {} did not verify deepseek-account model selection before paid scenarios",
                            name
                        ),
                    )
                    .with_stage("selftest")
                    .with_host(self.host.as_str()));
                };
                self.selected_models.push(model.clone());
            } else if let Some(ref model) = summary.selected_model {
                self.selected_models.push(model.clone());
            }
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
        // Wait for all 3 bound `dsh` instances to appear via read-only `dsh_who` (MF-01).
        let ready_deadline = Instant::now() + Duration::from_secs(20);
        let mut last_err = None;
        let expected = ["selftest-a", "selftest-b", "selftest-r"];
        let mut ready = false;
        while Instant::now() < ready_deadline {
            match self.dsh_who(self.slot_endpoint(&init_a), &init_a.pane_id) {
                Ok(who) => {
                    let names: HashSet<&str> = who
                        .agents
                        .iter()
                        .filter_map(|a| a.get("name").and_then(Value::as_str))
                        .collect();
                    if expected.iter().all(|n| names.contains(n)) {
                        ready = true;
                        break;
                    }
                }
                Err(e) => last_err = Some(e),
            }
            thread::sleep(Duration::from_millis(200));
        }
        if !ready {
            return Err(last_err.unwrap_or_else(|| {
                PatmatError::new(
                    ErrorCode::WaitTimeout,
                    "timed out waiting for bound dsh agents to appear in daemon roster",
                )
                .with_stage("selftest")
                .with_host(self.host.as_str())
            }));
        }

        Ok(ThreeAgents {
            session_label: format!("{}/{}", self.host.as_str(), session_name),
            init_a,
            init_b,
            resp,
        })
    }

    fn send_user_prompt(&self, slot: &AgentSlot, prompt: &str) -> Result<(), PatmatError> {
        let endpoint = self.slot_endpoint(slot);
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
        let endpoint = self.slot_endpoint(slot);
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
        // MF-17: Append verified ACP-delivered incoming prompt envelopes distinctly so real `dsh`
        // models satisfy Event 1 without needing to echo raw `[pat&mat reply <id>] from=` headers.
        for prompt in &snap.delivered_prompts {
            rendered.push('\n');
            rendered.push_str("[acp_delivered_prompt]\n");
            rendered.push_str(prompt);
            rendered.push('\n');
        }
        Ok(rendered)
    }

    fn observe_get_result(
        &self,
        paths: &RuntimePaths,
        slot: &AgentSlot,
        ask_id: &str,
        wait_seconds: u64,
    ) -> Result<GetResultResult, PatmatError> {
        let endpoint = self.slot_endpoint(slot);
        let mut client = DaemonClient::connect_or_start(paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "dsh_get_result",
            "host": self.host,
            "endpoint": endpoint,
            "pane_id": slot.pane_id,
            "ask_id": ask_id,
            "wait_seconds": wait_seconds,
        });
        let timeout = Duration::from_secs(wait_seconds.saturating_add(8));
        client.call_with_timeout("selftest", &params, timeout)
    }

    fn observe_get_result_cancellable(
        &self,
        paths: &RuntimePaths,
        slot: &AgentSlot,
        ask_id: &str,
        wait_seconds: u64,
        cancel: &CancelToken,
    ) -> CancellableCall<GetResultResult> {
        let endpoint = self.slot_endpoint(slot);
        let mut client = match DaemonClient::connect_or_start(paths, ClientKind::Selftest) {
            Ok(c) => c,
            Err(e) => return CancellableCall::Err(e),
        };
        let params = json!({
            "action": "dsh_get_result",
            "host": self.host,
            "endpoint": endpoint,
            "pane_id": slot.pane_id,
            "ask_id": ask_id,
            "wait_seconds": wait_seconds,
        });
        client.call_cancellable(
            "selftest",
            &params,
            Duration::from_secs(wait_seconds.saturating_add(5)),
            Some(cancel),
            || false,
        )
    }

    fn submit_selftest_ask(
        &self,
        paths: &RuntimePaths,
        requester: &AgentSlot,
        target: &AgentSlot,
        subject: String,
        body: String,
        deadline: Instant,
    ) -> Result<String, PatmatError> {
        // MF-01: Submit via the real `dsh` instance's mounted ordinary `patmat-rs mcp` child so
        // kernel `peer_pid` provenance is strictly enforced (zero `ClientKind::Selftest` bypass).
        let prompt = format!(
            "Patmat selftest S1 (read-only; do NOT edit files or run shell commands): \
             Use the patmat MCP tool `ask` right now with to=\"{}\", subject=\"{}\", \
             and body=\"{}\". After calling `ask`, print the exact returned ask id on its own line and wait.",
            target.name, subject, body
        );
        let id_prefix = format!("{}-", requester.name);
        let mut last_err: Option<PatmatError> = None;
        let mut failed_ids: HashSet<String> = HashSet::new();

        while Instant::now() < deadline {
            let screen_before = self.read_screen(requester).unwrap_or_default();
            match self.send_user_prompt(requester, &prompt) {
                Ok(()) => {}
                Err(e) if e.code == ErrorCode::Busy => {
                    last_err = Some(e);
                    thread::sleep(Duration::from_millis(150));
                    continue;
                }
                Err(e) => return Err(e),
            }

            // Poll requester screen until a real ask ID with matching subject and non-failed
            // delivery is verified, OR requester finishes idle with a `busy`/failed attempt so we
            // retry cleanly once the single-inflight responder becomes idle.
            let attempt_deadline = deadline.min(Instant::now() + Duration::from_secs(12));
            let mut saw_retryable_failure = false;
            while Instant::now() < attempt_deadline {
                let delta_req = screen_delta(
                    &screen_before,
                    &self.read_screen(requester).unwrap_or_default(),
                );
                for cand in extract_prefixed_ids(&delta_req, &id_prefix) {
                    if failed_ids.contains(&cand) {
                        continue;
                    }
                    if let Ok(res) = self.observe_get_result(paths, requester, &cand, 0) {
                        if res.record.to.pane_id == target.pane_id
                            && res.record.from.pane_id.as_deref()
                                == Some(requester.pane_id.as_str())
                            && res.record.subject == subject
                        {
                            if res.record.delivery == "failed" {
                                failed_ids.insert(cand);
                                saw_retryable_failure = true;
                            } else {
                                return Ok(cand);
                            }
                        }
                    }
                }
                // Check if requester finished its turn with a `busy` error so we can retry cleanly.
                let ep = self.slot_endpoint(requester);
                if let Ok(mut client) = DaemonClient::connect_or_start(paths, ClientKind::Selftest)
                {
                    let ev_params = json!({
                        "action": "dsh_events",
                        "host": self.host,
                        "endpoint": ep,
                        "pane_id": requester.pane_id,
                    });
                    if let Ok(snap) = client.call_with_timeout::<_, AcpTranscriptSnapshot>(
                        "selftest",
                        &ev_params,
                        Duration::from_secs(5),
                    ) {
                        if snap.status == "idle"
                            && (saw_retryable_failure
                                || delta_req.to_ascii_lowercase().contains("busy"))
                        {
                            saw_retryable_failure = true;
                            break;
                        }
                    }
                }
                thread::sleep(Duration::from_millis(120));
            }
            if saw_retryable_failure {
                thread::sleep(Duration::from_millis(150));
                continue;
            }
            break;
        }

        Err(last_err.unwrap_or_else(|| {
            PatmatError::new(
                ErrorCode::WaitTimeout,
                format!(
                    "timed out waiting for dsh requester {} to submit ask ({subject})",
                    requester.name
                ),
            )
            .with_stage("selftest")
            .with_host(self.host.as_str())
        }))
    }

    fn is_single_inflight(&self) -> bool {
        true
    }

    fn wait_until_slot_idle(
        &self,
        paths: &RuntimePaths,
        slot: &AgentSlot,
        deadline: Instant,
    ) -> bool {
        let ep = self.slot_endpoint(slot);
        while Instant::now() < deadline {
            if let Ok(mut client) = DaemonClient::connect_or_start(paths, ClientKind::Selftest) {
                let params = json!({
                    "action": "dsh_events",
                    "host": self.host,
                    "endpoint": ep,
                    "pane_id": slot.pane_id,
                });
                if let Ok(snap) = client.call_with_timeout::<_, AcpTranscriptSnapshot>(
                    "selftest",
                    &params,
                    Duration::from_secs(5),
                ) {
                    if snap.status == "idle" {
                        return true;
                    }
                    if snap.status == "exited" || snap.status == "blocked" {
                        return false;
                    }
                }
            }
            thread::sleep(Duration::from_millis(120));
        }
        false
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
            "--workspace-root".into(),
            "/tmp".into(),
            "--json".into(),
        ])
        .unwrap();
        assert_eq!(ok.host, HostSelector::All);
        assert_eq!(ok.client, ClientSelector::Codex);
        assert!(ok.yes && ok.keep_on_fail && ok.as_json);
        assert_eq!(ok.timeout_secs, 60);
        assert_eq!(ok.workspace_root, Some(PathBuf::from("/tmp")));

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
    fn rejects_delivery_receipt_prompt_echo_missing_requery_and_cross_wire() {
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
            require_client_requery: true,
            client_requery_observed: false,
            client_requery_location: None,
            duration_ms: 100,
        });
        assert_eq!(rep.status, SelftestStatus::Fail);
        assert_eq!(
            rep.reason_code.as_deref(),
            Some("receipt_only_not_answered")
        );

        // 2. Prompt echo + ask confirmation (`starting with "[pat&mat reply <id>]"`) WITHOUT an
        //    actual delivered `[pat&mat reply <id>] from=` header MUST FAIL (ruling #106 P0).
        let answered = sample_record(id, "w1:p1", "w1:p3", Some(&format!("Here is {tok_a}")));
        let prompt_echo_and_receipt = format!(
            "Patmat selftest S1: ask with exact token {tok_a}\n\
             Delivered ask {id} -> selftest-r. The reply will come back starting with \"[pat&mat reply {id}]\"."
        );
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
            requester_screen_delta: Some(&prompt_echo_and_receipt),
            other_screens: &[],
            require_client_requery: true,
            client_requery_observed: true,
            client_requery_location: Some("herdr/st/w1:p1"),
            duration_ms: 100,
        });
        assert_eq!(rep.status, SelftestStatus::Fail);
        assert_eq!(rep.reason_code.as_deref(), Some("missing_window_reply"));

        // 3. Cross-wire: reply leaked into other requester's screen -> MUST FAIL.
        let win_a = format!("[pat&mat reply {id}] from=selftest-r (s1): {tok_a}");
        let leaked_b = format!("[pat&mat reply {id}] from=selftest-r (s1): {tok_a}");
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
            require_client_requery: false,
            client_requery_observed: false,
            client_requery_location: None,
            duration_ms: 100,
        });
        assert_eq!(rep.status, SelftestStatus::Fail);
        assert_eq!(rep.reason_code.as_deref(), Some("cross_wire_detected"));

        // 4. Event 1 passed + daemon cross-check passed, but Event 2 independent client re-query
        //    was NOT observed -> MUST report `unverified` (`client_requery_unobserved`) with
        //    `requery_location = None` (ruling #106 P0).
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
            require_client_requery: true,
            client_requery_observed: false,
            client_requery_location: None,
            duration_ms: 100,
        });
        assert_eq!(rep.status, SelftestStatus::Unverified);
        assert_eq!(
            rep.reason_code.as_deref(),
            Some("client_requery_unobserved")
        );
        assert_eq!(rep.first_reply_location.as_deref(), Some("herdr/st/w1:p1"));
        assert_eq!(rep.requery_location, None);

        // 5. All evidence present (Event 1 delivered reply + Event 2 independent client re-query
        //    + daemon cross-check + clean peer screen) -> PASS!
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
            require_client_requery: true,
            client_requery_observed: true,
            client_requery_location: Some("herdr/st/w1:p1"),
            duration_ms: 100,
        });
        assert_eq!(rep.status, SelftestStatus::Pass);
        assert_eq!(rep.first_reply_location.as_deref(), Some("herdr/st/w1:p1"));
        assert_eq!(rep.requery_location.as_deref(), Some("herdr/st/w1:p1"));
        assert_eq!(
            rep.observation_source.as_deref(),
            Some("verified_host_screen_client_requery_and_daemon_crosscheck")
        );
    }

    #[test]
    fn requery_confirmation_excludes_prompt_template_and_matches_real_output() {
        let id = "selftest-a-0123456789abcdef0123456789abcdef";
        let tok = "PM1R-st_1234-s1-aaaa";
        let prompt_only = format!(
            "Independent re-query RQdeadbeef: call get_result... print: \
             REQUERY_OK RQdeadbeef {id} <exact PM1R-... token from reply body> <exact acceptance field value>"
        );
        assert!(!screen_contains_requery_confirmation(
            &prompt_only,
            "RQdeadbeef",
            id,
            tok,
            "unverified"
        ));

        let with_wrapped_answer = format!(
            "{prompt_only}\nREQUERY_OK RQdeadbeef    4:29 PM\n{id} {tok} unverified\n{}\n",
            "─".repeat(120)
        );
        assert!(screen_contains_requery_confirmation(
            &with_wrapped_answer,
            "RQdeadbeef",
            id,
            tok,
            "unverified"
        ));
    }

    #[test]
    fn client_args_enforce_isolation_and_forbid_unsafe_bypass_flags() {
        let cfg = SelftestLaunchConfig {
            patmat_wrapper: PathBuf::from("/tmp/ws/bin/patmat"),
            work_dir: PathBuf::from("/tmp/ws/work"),
            claude_mcp_config: PathBuf::from("/tmp/ws/claude-mcp.json"),
            agy_settings_json: PathBuf::from("/tmp/ws/agy-settings.json"),
            grok_leader_socket: PathBuf::from("/private/tmp/pmst-12345678/gl.sock"),
            test_mode: false,
        };

        for cli in [
            SelftestClient::Codex,
            SelftestClient::Claude,
            SelftestClient::Grok,
            SelftestClient::Agy,
        ] {
            let args = build_selftest_client_args(HostKind::Herdr, cli, &cfg);
            assert!(
                !args
                    .iter()
                    .any(|a| a == "--dangerously-skip-permissions" || a == "--always-approve"),
                "client {:?} must NEVER pass blanket permission-bypass flags: {args:?}",
                cli
            );
        }

        let claude_args = build_selftest_client_args(HostKind::Herdr, SelftestClient::Claude, &cfg);
        assert!(claude_args.contains(&"--strict-mcp-config".to_string()));
        assert!(claude_args.contains(&"--mcp-config".to_string()));
        assert!(claude_args.contains(&"--tools".to_string()));
        assert!(claude_args.contains(&"dontAsk".to_string()));

        let grok_args = build_selftest_client_args(HostKind::Hc, SelftestClient::Grok, &cfg);
        assert!(grok_args.contains(&"--leader-socket".to_string()));
        assert!(grok_args.contains(&"--no-memory".to_string()));
        assert!(grok_args.contains(&"--no-subagents".to_string()));
        assert!(grok_args.contains(&"MCPTool".to_string()));

        let agy_args = build_selftest_client_args(HostKind::Herdr, SelftestClient::Agy, &cfg);
        assert!(agy_args.contains(&"--settings".to_string()));
        assert!(agy_args.contains(&"/tmp/ws/agy-settings.json".to_string()));
        assert_eq!(
            SelftestTransport::for_client(SelftestClient::Agy),
            SelftestTransport::PatmatCli
        );
        assert_eq!(
            mcp_status_for_client(SelftestClient::Agy),
            "unverified_dotfile_freeze"
        );
    }

    #[test]
    fn workspace_root_and_safe_remove_reject_symlinks_and_prefix_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let uid = unsafe { libc::geteuid() };

        // Symlink workspace root MUST be rejected.
        let link = tmp.path().join("symroot");
        std::os::unix::fs::symlink(tmp.path(), &link).unwrap();
        assert_eq!(
            resolve_workspace_base(Some(&link), uid).unwrap_err().code,
            ErrorCode::InvalidArgument
        );

        // Valid owned dir returns `trusted_subdirectory`.
        let real_root = tmp.path().join("trusted");
        fs::create_dir(&real_root).unwrap();
        let (canon, strat) = resolve_workspace_base(Some(&real_root), uid).unwrap();
        assert_eq!(strat, "trusted_subdirectory");
        assert_eq!(canon, fs::canonicalize(&real_root).unwrap());

        // `safe_remove_owned_dir` refuses symlinks and wrong prefixes.
        let bad_prefix = real_root.join("not-selftest-dir");
        fs::create_dir(&bad_prefix).unwrap();
        assert!(safe_remove_owned_dir(&bad_prefix, &real_root, "patmat-selftest-", uid).is_err());
        assert!(bad_prefix.exists());

        let sym_child = real_root.join("patmat-selftest-symlink");
        std::os::unix::fs::symlink(&bad_prefix, &sym_child).unwrap();
        assert!(safe_remove_owned_dir(&sym_child, &real_root, "patmat-selftest-", uid).is_err());
        assert!(bad_prefix.exists());

        // Valid owned selftest dir is cleanly removed.
        let good_child = real_root.join("patmat-selftest-ok");
        fs::create_dir(&good_child).unwrap();
        assert!(safe_remove_owned_dir(&good_child, &real_root, "patmat-selftest-", uid).is_ok());
        assert!(!good_child.exists());
    }

    #[test]
    fn restricted_wrapper_blocks_management_and_disallowed_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_exe = tmp.path().join("fake-patmat");
        fs::write(&fake_exe, "#!/bin/sh\necho OK \"$*\"\n").unwrap();
        fs::set_permissions(&fake_exe, fs::Permissions::from_mode(0o700)).unwrap();

        let log_file = tmp.path().join("wrapper.log");
        fs::write(&log_file, "").unwrap();
        let paths = RuntimePaths {
            state_dir: tmp.path().to_path_buf(),
            runtime_dir: tmp.path().to_path_buf(),
            socket_path: tmp.path().join("d.sock"),
            daemon_lock: tmp.path().join("daemon.lock"),
            spawn_lock: tmp.path().join("spawn.lock"),
            log_dir: tmp.path().join("logs"),
            backups_dir: tmp.path().join("backups"),
            credentials_dir: tmp.path().join("creds"),
            uid: unsafe { libc::geteuid() },
            test_mode: true,
        };
        let wrapper = tmp.path().join("patmat");
        let script = build_restricted_patmat_wrapper(&fake_exe, &log_file, &paths);
        fs::write(&wrapper, script).unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();

        // Disallowed subcommands, flags, out-of-scope targets, unrelated request IDs, and extra
        // positionals MUST exit 2 (MF-21 / Codex Ruling #147 `ruling_seq146.md:40,129`).
        for bad_args in [
            vec!["manage", "who"],
            vec!["spawn", "codex"],
            vec!["dismiss", "selftest-r"],
            vec!["daemon", "stop"],
            vec!["selftest", "--host", "herdr"],
            vec!["mcp", "--manage", "--client", "claude-desktop"],
            vec!["ask", "user-prod-pane"],
            vec!["ask", "selftest-foo@prod-pane"],
            vec!["who", "--bogus"],
            vec!["doctor", "--bogus"],
            vec!["ask", "selftest-r", "--bogus"],
            vec!["reply", "--bogus", "selftest-a-abcdef123456"],
            vec!["reply", "prod-db-123456"],
            vec!["reply", "--re", "prod-db-123456"],
            vec!["reply", "selftest-x-123456"],
            vec!["reply", "selftest-a-"],
            vec!["reply", "selftest-a-nothexzzz"],
            vec!["reply", "prod-db", "--re", "selftest-a-abcdef123456"],
            vec!["reply", "selftest-a-abcdef123456", "extra-arg"],
            vec![
                "reply",
                "selftest-a",
                "--re",
                "selftest-a-abcdef123456",
                "extra-arg",
            ],
            vec![
                "reply",
                "--re",
                "selftest-a-abcdef123456",
                "--re",
                "selftest-b-abcdef123456",
            ],
            vec!["reply", "--json"],
            vec!["result", "--operation", "op_1"],
            vec!["result", "--json"],
            vec!["result", "prod-db-123456"],
            vec!["result", "--json", "prod-db-123456"],
            vec!["result", "selftest-a-abcdef123456", "extra-arg"],
        ] {
            let out = Command::new(&wrapper).args(&bad_args).output().unwrap();
            assert_eq!(
                out.status.code(),
                Some(2),
                "wrapper must reject {bad_args:?}"
            );
        }

        // Allowed subcommands pass through and log `result`/`ask`/`reply`.
        let ok_mcp = Command::new(&wrapper).args(["mcp"]).output().unwrap();
        assert_eq!(ok_mcp.status.code(), Some(0));

        let ok_ask = Command::new(&wrapper)
            .args(["ask", "selftest-r", "-s", "s1"])
            .output()
            .unwrap();
        assert_eq!(ok_ask.status.code(), Some(0));

        let ok_reply_pos = Command::new(&wrapper)
            .args(["reply", "selftest-a-0123456789abcdef0123456789abcdef"])
            .output()
            .unwrap();
        assert_eq!(ok_reply_pos.status.code(), Some(0));

        let ok_reply_re = Command::new(&wrapper)
            .args(["reply", "--re", "selftest-b-abcdef123456"])
            .output()
            .unwrap();
        assert_eq!(ok_reply_re.status.code(), Some(0));

        let ok_reply_target_re = Command::new(&wrapper)
            .args([
                "reply",
                "selftest-a@w1:p1",
                "--re",
                "selftest-a-abcdef123456",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(ok_reply_target_re.status.code(), Some(0));

        let ok_res = Command::new(&wrapper)
            .args(["result", "selftest-a-0123456789abcdef0123456789abcdef"])
            .output()
            .unwrap();
        assert_eq!(ok_res.status.code(), Some(0));

        // `result --json <id>` preserves all args to exec AND logs `result <id>` (ruling #147).
        let ok_res_json = Command::new(&wrapper)
            .args(["result", "--json", "selftest-a-abcdef123456"])
            .output()
            .unwrap();
        assert_eq!(ok_res_json.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&ok_res_json.stdout)
                .contains("OK result --json selftest-a-abcdef123456")
        );

        let log_text = fs::read_to_string(&log_file).unwrap();
        assert!(log_text.contains("ask selftest-r"));
        assert!(log_text.contains("reply selftest-a-0123456789abcdef0123456789abcdef"));
        assert!(log_text.contains("reply selftest-b-abcdef123456"));
        assert!(log_text.contains("result selftest-a-0123456789abcdef0123456789abcdef"));
        assert!(log_text.contains("result selftest-a-abcdef123456"));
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
    fn detects_client_runtime_billing_quota_and_auth_blocks() {
        assert!(
            detect_client_runtime_block(
                "Claude Code can't use your Claude subscription, usually because a payment is past due"
            )
            .is_some()
        );
        assert!(detect_client_runtime_block("Error: insufficient_quota for model").is_some());
        assert!(detect_client_runtime_block("1 (○) Upgrade to SuperGrok").is_some());
        assert!(detect_client_runtime_block("Please log in to continue").is_some());
        assert!(detect_client_runtime_block("Normal agent output READY").is_none());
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

    #[test]
    fn agy_settings_enforce_request_review_and_forbid_always_proceed() {
        let cfg = build_agy_selftest_settings(
            Path::new("/private/tmp/ws/work"),
            Path::new("/private/tmp/ws/bin/patmat"),
        );
        assert_eq!(cfg["agentMode"], "");
        assert_eq!(cfg["toolPermission"], "request-review");
        assert_ne!(cfg["toolPermission"], "always-proceed");
        assert_eq!(cfg["allowNonWorkspaceAccess"], false);
        assert_eq!(cfg["trustedWorkspaces"], json!(["/private/tmp/ws/work"]));
        assert_eq!(
            cfg["permissions"]["allow"],
            json!(["command(/private/tmp/ws/bin/patmat)"])
        );
        assert_eq!(
            cfg["permissions"]["deny"],
            json!([
                "command(rm)",
                "command(git)",
                "write_file(*)",
                "read_url(*)",
                "execute_url(*)",
                "mcp(*)"
            ])
        );
        assert!(cfg["permissions"].get("ask").is_none());
    }

    #[test]
    fn existing_auth_matrix_and_cost_notice_follow_ruling_147() {
        let opts_codex = parse_selftest_args(&[
            "--host".into(),
            "herdr".into(),
            "--client".into(),
            "codex".into(),
            "--yes".into(),
        ])
        .unwrap();
        assert!(!opts_codex.allow_existing_auth);
        assert_eq!(
            clients_requiring_existing_auth(&opts_codex, false),
            vec![SelftestClient::Codex]
        );
        assert!(clients_requiring_existing_auth(&opts_codex, true).is_empty());

        let opts_dsh = parse_selftest_args(&[
            "--host".into(),
            "herdr".into(),
            "--client".into(),
            "dsh".into(),
            "--yes".into(),
        ])
        .unwrap();
        assert!(clients_requiring_existing_auth(&opts_dsh, false).is_empty());
        let dsh_notice = format_cost_notice(&opts_dsh);
        assert!(dsh_notice.contains("temporary_home"));
        assert!(!dsh_notice.contains("existing auth reused read-only"));

        let opts_all = parse_selftest_args(&[
            "--host".into(),
            "all".into(),
            "--client".into(),
            "all".into(),
            "--yes".into(),
            "--allow-existing-auth".into(),
        ])
        .unwrap();
        assert!(opts_all.allow_existing_auth);
        assert_eq!(
            clients_requiring_existing_auth(&opts_all, false),
            vec![
                SelftestClient::Codex,
                SelftestClient::Agy,
                SelftestClient::Claude,
                SelftestClient::Grok,
            ]
        );
        let all_notice = format_cost_notice(&opts_all);
        assert!(all_notice.contains("isolated_workdir_with_existing_auth"));
        assert!(all_notice.contains("read-only in-memory account credential provider"));

        let opts_all_no_auth = parse_selftest_args(&[
            "--host".into(),
            "all".into(),
            "--client".into(),
            "all".into(),
            "--yes".into(),
        ])
        .unwrap();
        let all_no_auth_notice = format_cost_notice(&opts_all_no_auth);
        assert!(all_no_auth_notice.contains("dsh runs in temporary_home"));

        let opts_dsh_allow = parse_selftest_args(&[
            "--host".into(),
            "herdr".into(),
            "--client".into(),
            "dsh".into(),
            "--yes".into(),
            "--allow-existing-auth".into(),
        ])
        .unwrap();
        let dsh_allow_notice = format_cost_notice(&opts_dsh_allow);
        assert!(dsh_allow_notice.contains("isolated_workdir_with_existing_auth"));
        assert!(dsh_allow_notice.contains("CredentialProvider"));
    }

    #[test]
    fn reverse_reply_order_requires_b_strictly_before_a() {
        let mk = |ts: i64| ReplyInfo {
            kind: "answer".into(),
            by_instance_id: "i_1".into(),
            by_address: "selftest-r@w1:p3".into(),
            body: "ok".into(),
            saved_at: ts,
        };
        let (ord_ok, ok) = evaluate_reverse_reply_order(Some(&mk(200)), Some(&mk(100)), "a", "b");
        assert!(ok);
        assert_eq!(ord_ok, Some(vec!["b".to_string(), "a".to_string()]));

        // Forward order (A before B) MUST fail!
        let (ord_fwd, ok_fwd) =
            evaluate_reverse_reply_order(Some(&mk(100)), Some(&mk(200)), "a", "b");
        assert!(!ok_fwd);
        assert_eq!(ord_fwd, Some(vec!["a".to_string(), "b".to_string()]));

        // Tied timestamp MUST NOT pass as strictly reversed!
        let (_, ok_tie) = evaluate_reverse_reply_order(Some(&mk(100)), Some(&mk(100)), "a", "b");
        assert!(!ok_tie);
    }

    #[test]
    fn mf21_agy_inherited_config_check_blocks_widening_and_invalid_json() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let parent_repo = tmp.path().join("repo");
        let ws_root = parent_repo.join("sub/ws");
        fs::create_dir_all(home.join(".gemini/antigravity-cli")).unwrap();
        fs::create_dir_all(&ws_root).unwrap();

        // 1. Clean/restricted inherited settings pass.
        fs::write(
            home.join(".gemini/settings.json"),
            r#"{"model":"gemini-2.5-pro","security":{"auth":{"selectedType":"oauth-personal"}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            r#"{"agentMode":"","toolPermission":"request-review","allowNonWorkspaceAccess":false,"permissions":{"allow":[],"deny":["command(rm)"]}}"#,
        )
        .unwrap();
        assert!(check_agy_inherited_config(Some(&home), Some(&ws_root)).is_ok());

        // 2. `toolPermission: "always-proceed"` in `~/.gemini/antigravity-cli/settings.json` -> blocked.
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            r#"{"toolPermission":"always-proceed"}"#,
        )
        .unwrap();
        let err = check_agy_inherited_config(Some(&home), Some(&ws_root)).unwrap_err();
        assert!(err.contains("always-proceed"), "err={err}");

        // 3. `allowNonWorkspaceAccess: true` -> blocked.
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            r#"{"allowNonWorkspaceAccess":true}"#,
        )
        .unwrap();
        let err = check_agy_inherited_config(Some(&home), Some(&ws_root)).unwrap_err();
        assert!(err.contains("allowNonWorkspaceAccess"), "err={err}");

        // 4. Broad `permissions.allow` outside the selftest wrapper -> blocked.
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            r#"{"permissions":{"allow":["command(bash)"]}}"#,
        )
        .unwrap();
        let err = check_agy_inherited_config(Some(&home), Some(&ws_root)).unwrap_err();
        assert!(err.contains("permissions.allow"), "err={err}");

        // 5. `agentMode: "auto"` -> blocked.
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            r#"{"agentMode":"auto"}"#,
        )
        .unwrap();
        let err = check_agy_inherited_config(Some(&home), Some(&ws_root)).unwrap_err();
        assert!(err.contains("agentMode"), "err={err}");

        // 6. Invalid JSON -> fail closed (`blocked`).
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            "{ broken json",
        )
        .unwrap();
        let err = check_agy_inherited_config(Some(&home), Some(&ws_root)).unwrap_err();
        assert!(err.contains("invalid JSON"), "err={err}");

        // 7. Clean HOME, but ancestor workspace `.gemini/settings.json` widens permissions -> blocked.
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            r#"{"toolPermission":"request-review"}"#,
        )
        .unwrap();
        fs::create_dir_all(parent_repo.join(".gemini")).unwrap();
        fs::write(
            parent_repo.join(".gemini/settings.json"),
            r#"{"permissions":{"allow":["command(*)"]}}"#,
        )
        .unwrap();
        let err = check_agy_inherited_config(Some(&home), Some(&ws_root)).unwrap_err();
        assert!(err.contains("permissions.allow"), "err={err}");
    }

    #[test]
    fn mf21_interactive_tty_confirmations_and_live_dsh_exemption() {
        use std::io::Cursor;

        let tmp = tempfile::tempdir().unwrap();
        let make_paths = |test_mode: bool| RuntimePaths {
            state_dir: tmp.path().to_path_buf(),
            runtime_dir: tmp.path().to_path_buf(),
            socket_path: tmp.path().join("d.sock"),
            daemon_lock: tmp.path().join("daemon.lock"),
            spawn_lock: tmp.path().join("spawn.lock"),
            log_dir: tmp.path().join("logs"),
            backups_dir: tmp.path().join("backups"),
            credentials_dir: tmp.path().join("creds"),
            uid: unsafe { libc::geteuid() },
            test_mode,
        };
        let prod_paths = make_paths(false);
        let test_paths = make_paths(true);

        let opts_codex_no_flags = parse_selftest_args(&[
            "--host".into(),
            "herdr".into(),
            "--client".into(),
            "codex".into(),
        ])
        .unwrap();

        // Paid confirmation accepts `y` / `  YES \n` and rejects `n`, empty, EOF, and missing TTY.
        assert!(
            confirm_paid_execution_with_tty(&opts_codex_no_flags, || {
                Some((Cursor::new(b"  YES \n".as_slice()), Vec::<u8>::new()))
            })
            .is_ok()
        );
        for bad_input in [b"n\n".as_slice(), b"\n".as_slice(), b"".as_slice()] {
            let err = confirm_paid_execution_with_tty(&opts_codex_no_flags, || {
                Some((Cursor::new(bad_input), Vec::<u8>::new()))
            })
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::Usage);
        }
        assert_eq!(
            confirm_paid_execution_with_tty(&opts_codex_no_flags, || {
                None::<(Cursor<&[u8]>, Vec<u8>)>
            })
            .unwrap_err()
            .code,
            ErrorCode::Usage
        );

        // Two-step independence: paid confirmation `"y"` does NOT satisfy existing-auth confirmation
        // when the second prompt declines / sends empty / EOF!
        let mut prompt_out = Vec::<u8>::new();
        assert!(
            confirm_paid_execution_with_tty(&opts_codex_no_flags, || {
                Some((Cursor::new(b"y\n".as_slice()), Vec::<u8>::new()))
            })
            .is_ok()
        );
        for bad_input in [b"n\n".as_slice(), b"\n".as_slice(), b"".as_slice()] {
            let err =
                confirm_existing_auth_reuse_with_tty(&opts_codex_no_flags, &prod_paths, || {
                    Some((Cursor::new(bad_input), &mut prompt_out))
                })
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Usage);
            assert_eq!(err.stage.as_deref(), Some("selftest"));
            assert_eq!(
                err.message,
                "selftest requires separate authorization to reuse existing authenticated client profiles via /dev/tty or --allow-existing-auth."
            );
        }
        let prompt_str = String::from_utf8_lossy(&prompt_out);
        assert!(prompt_str.contains(
            "This selftest will reuse existing authenticated client profiles for codex with reduced isolation. Allow existing authentication reuse? [y/N]"
        ));

        // Explicit `"y"` on the second prompt succeeds.
        assert!(
            confirm_existing_auth_reuse_with_tty(&opts_codex_no_flags, &prod_paths, || {
                Some((Cursor::new(b"y\n".as_slice()), Vec::<u8>::new()))
            })
            .is_ok()
        );

        // Live `--client dsh` (`test_mode == false`, NO `--allow-existing-auth`) is EXEMPT and
        // NEVER opens `/dev/tty` for existing-auth confirmation!
        let opts_dsh = parse_selftest_args(&[
            "--host".into(),
            "herdr".into(),
            "--client".into(),
            "dsh".into(),
            "--yes".into(),
        ])
        .unwrap();
        assert!(!opts_dsh.allow_existing_auth);
        assert!(
            confirm_existing_auth_reuse_with_tty(
                &opts_dsh,
                &prod_paths,
                || -> Option<(Cursor<&[u8]>, Vec<u8>)> {
                    panic!("live dsh MUST be exempt from existing-auth /dev/tty confirmation")
                }
            )
            .is_ok()
        );

        // Verified `test_mode == true` is also exempt from existing-auth confirmation.
        assert!(
            confirm_existing_auth_reuse_with_tty(
                &opts_codex_no_flags,
                &test_paths,
                || -> Option<(Cursor<&[u8]>, Vec<u8>)> {
                    panic!("verified test_mode MUST be exempt from existing-auth confirmation")
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn dsh_existing_auth_opt_in_respects_yes_api_key_and_independent_tty() {
        use std::io::Cursor;

        let tmp = tempfile::tempdir().unwrap();
        let prod_paths = RuntimePaths {
            state_dir: tmp.path().join("state"),
            runtime_dir: tmp.path().join("run"),
            socket_path: tmp.path().join("run/d.sock"),
            daemon_lock: tmp.path().join("state/daemon.lock"),
            spawn_lock: tmp.path().join("state/spawn.lock"),
            log_dir: tmp.path().join("state/logs"),
            backups_dir: tmp.path().join("state/backups"),
            credentials_dir: tmp.path().join("state/credentials"),
            test_mode: false,
            uid: unsafe { libc::geteuid() },
        };

        // `--yes` alone (no `--allow-existing-auth`) NEVER implicitly opts into existing auth
        // and NEVER opens `/dev/tty` (preserves zero-cred temporary_home probe exit 13).
        let dsh_yes = parse_selftest_args(&[
            "--host".into(),
            "herdr".into(),
            "--client".into(),
            "dsh".into(),
            "--yes".into(),
        ])
        .unwrap();
        assert!(!confirm_dsh_existing_auth_opt_in_with_tty(
            &dsh_yes,
            &prod_paths,
            false,
            || -> Option<(Cursor<&[u8]>, Vec<u8>)> {
                panic!("--yes alone must not prompt /dev/tty for dsh existing auth")
            }
        ));

        // `--yes --allow-existing-auth` explicitly opts in without prompting.
        let dsh_allow = parse_selftest_args(&[
            "--host".into(),
            "herdr".into(),
            "--client".into(),
            "dsh".into(),
            "--yes".into(),
            "--allow-existing-auth".into(),
        ])
        .unwrap();
        assert!(confirm_dsh_existing_auth_opt_in_with_tty(
            &dsh_allow,
            &prod_paths,
            false,
            || -> Option<(Cursor<&[u8]>, Vec<u8>)> {
                panic!("--allow-existing-auth already authorized; must not prompt")
            }
        ));

        // Interactive run (no `--yes`, no `--allow-existing-auth`, no API key) prompts independently
        // via `/dev/tty`: `y` opts in, `n` declines cleanly to zero-cred probe.
        let dsh_interactive = parse_selftest_args(&[
            "--host".into(),
            "herdr".into(),
            "--client".into(),
            "dsh".into(),
        ])
        .unwrap();
        let mut out_buf = Vec::<u8>::new();
        assert!(confirm_dsh_existing_auth_opt_in_with_tty(
            &dsh_interactive,
            &prod_paths,
            false,
            || Some((Cursor::new(b"y\n".as_slice()), &mut out_buf))
        ));
        assert!(String::from_utf8_lossy(&out_buf).contains("isolated_workdir_with_existing_auth"));
        assert!(!confirm_dsh_existing_auth_opt_in_with_tty(
            &dsh_interactive,
            &prod_paths,
            false,
            || Some((Cursor::new(b"n\n".as_slice()), Vec::<u8>::new()))
        ));

        // If DEEPSEEK_API_KEY is present, API key takes priority and `/dev/tty` is NOT opened!
        assert!(!confirm_dsh_existing_auth_opt_in_with_tty(
            &dsh_interactive,
            &prod_paths,
            true,
            || -> Option<(Cursor<&[u8]>, Vec<u8>)> {
                panic!("DEEPSEEK_API_KEY takes priority; must not prompt for existing auth")
            }
        ));
    }

    #[test]
    fn evaluate_s3_staging_invariants_enforces_mf22_and_concurrent_window() {
        use patmat_core::envelope::SubjectSource;
        use patmat_proto::{AskFromInfo, AskToInfo, ReplyInfo};

        let make_rec = |id: &str,
                        from_pane: &str,
                        to_pane: &str,
                        to_inst: &str,
                        created_at: i64,
                        saved_at: Option<i64>|
         -> RequestRecord {
            RequestRecord {
                id: id.to_string(),
                operation_id: format!("op_{id}"),
                subject: "s3".to_string(),
                subject_source: SubjectSource::Explicit,
                from: AskFromInfo {
                    from_type: "agent".to_string(),
                    id: format!("in_{from_pane}"),
                    connection_id: None,
                    conversation_id: None,
                    address: format!("hc/s/{from_pane}"),
                    pane_id: Some(from_pane.to_string()),
                    session_id: Some("ws_1".to_string()),
                },
                to: AskToInfo {
                    host: HostKind::Hc,
                    session_id: "ws_1".to_string(),
                    pane_id: to_pane.to_string(),
                    instance_id: to_inst.to_string(),
                    address: format!("hc/s/{to_pane}"),
                },
                delivery: "delivered".to_string(),
                execution: "started".to_string(),
                answer: if saved_at.is_some() {
                    "answered".to_string()
                } else {
                    "unanswered".to_string()
                },
                acceptance: "unverified".to_string(),
                created_at,
                reply: saved_at.map(|ts| ReplyInfo {
                    kind: "reply".to_string(),
                    by_instance_id: to_inst.to_string(),
                    by_address: format!("hc/s/{to_pane}"),
                    body: format!("Ack {id}"),
                    saved_at: ts,
                }),
                notification: Some("delivered".to_string()),
                timed_out: false,
            }
        };

        // 1. Valid 2-stage HOLD + RELEASE: A.created(100) <= B.created(150) <= B.saved(200) < A.saved(250).
        let rec_a = make_rec("a-1", "t1", "t3", "inst_r", 100, Some(250));
        let rec_b = make_rec("b-1", "t2", "t3", "inst_r", 150, Some(200));
        let ok = evaluate_s3_staging_invariants(&S3StagingCheckInput {
            rec_a: Some(&rec_a),
            rec_b: Some(&rec_b),
            expected_target_pane: "t3",
            a_receipt_observed: true,
            concurrent_pending_observed: true,
            a_open_before_release: true,
            name_a: "selftest-a",
            name_b: "selftest-b",
        });
        assert!(ok.result.is_ok());
        assert_eq!(
            ok.reply_order,
            Some(vec!["selftest-b".to_string(), "selftest-a".to_string()])
        );

        // 2. Same-millisecond reply tie (`B.saved == A.saved`) MUST FAIL!
        let tie_a = make_rec("a-1", "t1", "t3", "inst_r", 100, Some(200));
        let tie = evaluate_s3_staging_invariants(&S3StagingCheckInput {
            rec_a: Some(&tie_a),
            rec_b: Some(&rec_b),
            expected_target_pane: "t3",
            a_receipt_observed: true,
            concurrent_pending_observed: true,
            a_open_before_release: true,
            name_a: "selftest-a",
            name_b: "selftest-b",
        });
        assert_eq!(tie.result.unwrap_err().0, "reply_order_not_reversed");

        // 3. Forward reply order (`A.saved < B.saved`) MUST FAIL!
        let fwd_a = make_rec("a-1", "t1", "t3", "inst_r", 100, Some(180));
        let fwd = evaluate_s3_staging_invariants(&S3StagingCheckInput {
            rec_a: Some(&fwd_a),
            rec_b: Some(&rec_b),
            expected_target_pane: "t3",
            a_receipt_observed: true,
            concurrent_pending_observed: true,
            a_open_before_release: true,
            name_a: "selftest-a",
            name_b: "selftest-b",
        });
        assert_eq!(fwd.result.unwrap_err().0, "reply_order_not_reversed");

        // 4. Historical bug where B was created and answered BEFORE A was created (`A.created > B.created`) MUST FAIL!
        let late_a = make_rec("a-1", "t1", "t3", "inst_r", 220, Some(250));
        let late = evaluate_s3_staging_invariants(&S3StagingCheckInput {
            rec_a: Some(&late_a),
            rec_b: Some(&rec_b),
            expected_target_pane: "t3",
            a_receipt_observed: true,
            concurrent_pending_observed: true,
            a_open_before_release: true,
            name_a: "selftest-a",
            name_b: "selftest-b",
        });
        assert_eq!(late.result.unwrap_err().0, "s3_creation_order_invalid");

        // 5. Missing receipt, missing concurrent window, premature release, wrong target, wrong instance ALL FAIL!
        assert_eq!(
            evaluate_s3_staging_invariants(&S3StagingCheckInput {
                rec_a: Some(&rec_a),
                rec_b: Some(&rec_b),
                expected_target_pane: "t3",
                a_receipt_observed: false,
                concurrent_pending_observed: true,
                a_open_before_release: true,
                name_a: "selftest-a",
                name_b: "selftest-b",
            })
            .result
            .unwrap_err()
            .0,
            "s3_a_receipt_missing"
        );
        assert_eq!(
            evaluate_s3_staging_invariants(&S3StagingCheckInput {
                rec_a: Some(&rec_a),
                rec_b: Some(&rec_b),
                expected_target_pane: "t3",
                a_receipt_observed: true,
                concurrent_pending_observed: false,
                a_open_before_release: true,
                name_a: "selftest-a",
                name_b: "selftest-b",
            })
            .result
            .unwrap_err()
            .0,
            "s3_concurrent_pending_missing"
        );
        assert_eq!(
            evaluate_s3_staging_invariants(&S3StagingCheckInput {
                rec_a: Some(&rec_a),
                rec_b: Some(&rec_b),
                expected_target_pane: "t3",
                a_receipt_observed: true,
                concurrent_pending_observed: true,
                a_open_before_release: false,
                name_a: "selftest-a",
                name_b: "selftest-b",
            })
            .result
            .unwrap_err()
            .0,
            "s3_a_answered_before_release"
        );
        let wrong_target = make_rec("b-1", "t2", "t9", "inst_r", 150, Some(200));
        assert_eq!(
            evaluate_s3_staging_invariants(&S3StagingCheckInput {
                rec_a: Some(&rec_a),
                rec_b: Some(&wrong_target),
                expected_target_pane: "t3",
                a_receipt_observed: true,
                concurrent_pending_observed: true,
                a_open_before_release: true,
                name_a: "selftest-a",
                name_b: "selftest-b",
            })
            .result
            .unwrap_err()
            .0,
            "target_mismatch"
        );
        let wrong_inst = make_rec("b-1", "t2", "t3", "inst_other", 150, Some(200));
        assert_eq!(
            evaluate_s3_staging_invariants(&S3StagingCheckInput {
                rec_a: Some(&rec_a),
                rec_b: Some(&wrong_inst),
                expected_target_pane: "t3",
                a_receipt_observed: true,
                concurrent_pending_observed: true,
                a_open_before_release: true,
                name_a: "selftest-a",
                name_b: "selftest-b",
            })
            .result
            .unwrap_err()
            .0,
            "target_instance_mismatch"
        );
    }
}
