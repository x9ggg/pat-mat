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
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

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
use crate::daemon::dsh::acp::{AcpStateTransition, AcpTranscriptSnapshot};
use crate::daemon::dsh::auth::OwnedRunResource;
use crate::daemon::dsh::lifecycle::{
    DshCloseOutcome, DshDeliveryAudit, DshLaunchRequest, DshSessionSummary,
    HcBackfillSingleResponse, HcCoreObservation, HcCoreProbeResult, HcTerminalProcessMatch,
    LaunchResourceState, SelftestOp, SelftestRunBeginResult, SelftestRunResourcesResult,
    backfill_hc_terminal_process_identity_with_runner, extract_hc_terminal_pid,
    extract_readonly_account_credentials, is_structured_hc_already_finished,
    is_structured_hc_not_found, probe_hc_core_observation_with_runner,
    require_existing_account_transport, valid_hc_core_id,
    verify_hc_get_backfill_response_with_runner, verify_hc_terminal_process_identity,
    verify_socket_incarnation,
};
use crate::paths::{RuntimePaths, ensure_private_dir};
use crate::sys::{now_utc_ms, random_16};
use patmat_host::process::process_start_time_and_ppid;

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

/// Structured sub-reason when a selftest scenario or combination is blocked (`status="unverified"`,
/// preserving top-level `reason_code="blocked"` / exit 13 compatibility; F16b).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelftestBlockReason {
    AuthenticationRequired,
    Billing,
    QuotaOrRateLimit,
    AwaitingApproval,
    UnsafeConfiguration,
    Unknown,
}

impl SelftestBlockReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthenticationRequired => "authentication_required",
            Self::Billing => "billing",
            Self::QuotaOrRateLimit => "quota_or_rate_limit",
            Self::AwaitingApproval => "awaiting_approval",
            Self::UnsafeConfiguration => "unsafe_configuration",
            Self::Unknown => "unknown",
        }
    }
}

/// Typed runtime block classification returned by [`detect_client_runtime_block`] and
/// [`detect_acp_blocked_approval`] (F16b).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRuntimeBlock {
    pub reason: SelftestBlockReason,
    pub message: String,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_refused: Option<String>,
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

/// Cleanup summary per Q27 & F10b.
///
/// Host resources (`created`, `removed`, `retained`) are tracked separately from daemon-held ACP
/// bindings (`closed_bindings`, `retained_bindings`) so `created == removed + retained.len()` holds
/// cleanly whenever host cleanup succeeds or retains under `--keep-on-fail`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupReport {
    pub created: usize,
    pub removed: usize,
    pub retained: Vec<String>,
    #[serde(default)]
    pub closed_bindings: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retained_bindings: Vec<String>,
    pub errors: Vec<String>,
}

impl CleanupReport {
    pub fn merge(&mut self, other: &CleanupReport) {
        self.created += other.created;
        self.removed += other.removed;
        self.retained.extend(other.retained.iter().cloned());
        self.closed_bindings += other.closed_bindings;
        self.retained_bindings
            .extend(other.retained_bindings.iter().cloned());
        self.errors.extend(other.errors.iter().cloned());
    }
}

/// Redacted ACP diagnostic evidence attached to `dsh` scenario reports (#205 B4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpScenarioEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_acp_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responder_acp_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event1_prompt_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event2_prompt_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempted_ask_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requester_state_transitions: Vec<AcpStateTransition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub responder_state_transitions: Vec<AcpStateTransition>,
}

/// Structured stage evidence attached to Scenario 4 (`stop_waiter_reconnect`) reports
/// (Codex ruling #221 / `ruling_seq220.md`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct S4ScenarioEvidence {
    pub hold_receipt_observed: bool,
    pub hold_pending_verified: bool,
    pub waiter_observation_mode: String,
    pub ask_waiter_count_before: usize,
    pub ask_waiter_count_armed: usize,
    pub ask_waiter_count_after_cancel: usize,
    pub global_waiters_before: usize,
    pub global_waiters_armed: usize,
    pub global_waiters_after_cancel: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiter_armed_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_requested_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiter_cancelled_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_sent_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_saved_at_ms: Option<i64>,
    pub client_cancelled: bool,
    pub daemon_released: bool,
    pub pending_after_cancel: bool,
    pub release_submitted: bool,
    pub reconnect_sha256_match: bool,
    pub cross_check_sha256_match: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_id_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_id_after: Option<String>,
}

/// Per-scenario structured evidence report (rulings Q27 & F16b).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioReport {
    pub name: String,
    pub status: SelftestStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<SelftestBlockReason>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acp_evidence: Option<AcpScenarioEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s4_evidence: Option<S4ScenarioEvidence>,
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
    pub block_reason: Option<SelftestBlockReason>,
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
    pub block_reason: Option<SelftestBlockReason>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_build_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_build_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_binary_sha256: Option<String>,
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
            "  daemon: {} ({})  client_rev: {}  daemon_rev: {}  cost_confirmed: {}",
            self.daemon_version,
            self.daemon_id,
            self.client_build_revision
                .as_deref()
                .unwrap_or(&self.build_revision),
            self.daemon_build_revision.as_deref().unwrap_or("unknown"),
            self.cost_confirmed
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
                let block_suffix = combo
                    .block_reason
                    .map(|br| format!(" [block_reason={}]", br.as_str()))
                    .unwrap_or_default();
                lines.push(format!(
                    "  reason: {code}{block_suffix}{}",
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

    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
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
                    continue;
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
                    continue;
                }
                "--yes" | "--confirm-paid" => {
                    yes = true;
                    i += 1;
                    continue;
                }
                "--allow-existing-auth" => {
                    allow_existing_auth = true;
                    i += 1;
                    continue;
                }
                "--keep-on-fail" => {
                    keep_on_fail = true;
                    i += 1;
                    continue;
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
                    continue;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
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
                    continue;
                }
                _ => {}
            }
        }
        return Err(PatmatError::new(
            ErrorCode::Usage,
            format!(
                "selftest: unknown argument {}. Usage: patmat selftest --host <herdr|hc|all> --client <codex|agy|claude|grok|dsh|all> [--yes|--confirm-paid] [--allow-existing-auth] [--keep-on-fail] [--timeout <30..900>] [--workspace-root <dir>] [--json]",
                args[i]
            ),
        )
        .with_stage("selftest"));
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

fn selftest_requests_help(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => return false,
            "-h" | "--help" => return true,
            "--host" | "--client" | "--timeout" | "--workspace-root" => {
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    false
}

fn print_selftest_help() {
    println!(
        "usage: patmat selftest --host <herdr|hc|all> --client <codex|agy|claude|grok|dsh|all> [--yes|--confirm-paid] [--allow-existing-auth] [--keep-on-fail] [--timeout <30..900>] [--workspace-root <dir>] [--json] [--help]\n\n\
         Run authorized real-client round-trip selftests in isolated temporary workspaces.\n\
         Starts real coding-agent sessions and may incur model usage charges; explicit confirmation\n\
         (`--yes`/`--confirm-paid` or interactive `/dev/tty`) is required before launching any model.\n\n\
         Options:\n  \
           --host <herdr|hc|all>                    Target workspace host(s)\n  \
           --client <codex|agy|claude|grok|dsh|all> Target CLI client(s)\n  \
           --yes, --confirm-paid                    Authorize paid model usage non-interactively\n  \
           --allow-existing-auth                    Authorize reusing existing local auth profiles\n  \
           --keep-on-fail                           Preserve temporary workspace when a check fails\n  \
           --timeout <30..900>                      Per-scenario timeout in seconds\n  \
           --workspace-root DIR                     Existing trusted parent directory for temp workspace\n  \
           --json                                   Emit structured JSON report\n  \
           --                                       End option parsing (no positional args accepted)\n  \
           -h, --help                               Show this help message (never launches models)\n\n\
         Common failures:\n  \
           exit 2 (usage)                Missing --host/--client or paid-usage confirmation declined\n  \
           exit 13 (selftest_incomplete) Client blocked, unauthenticated, or preflight safety guard tripped\n\n\
         See also: docs/privacy-and-retention.md, docs/troubleshooting.md"
    );
}

/// CLI entrypoint for `patmat selftest`.
pub fn run_selftest_cli(args: &[String]) -> i32 {
    if selftest_requests_help(args) {
        print_selftest_help();
        return 0;
    }
    let mut opts = match parse_selftest_args(args) {
        Ok(o) => o,
        Err(err) => {
            let err = err.normalized();
            if crate::cli::want_json_flag(args) {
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

/// Return `true` when `line` belongs to message/reply prose, JSON payload fields, or selftest
/// protocol text rather than an authentic client CLI runtime banner/error (F16b).
fn is_non_runtime_prose_or_payload_line(raw_line: &str, norm_lower: &str) -> bool {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return true;
    }
    // Never classify selftest prompt/reply tokens or patmat/JSON payload lines as runtime blocks.
    if trimmed.contains("PM1-")
        || trimmed.contains("PM1R-")
        || trimmed.contains("REQUERY_OK")
        || trimmed.contains("HOLD_ACK")
        || trimmed.contains("Selftest ")
        || trimmed.contains("[pat&mat ")
        || trimmed.contains("[acp_delivered_prompt]")
        || trimmed.contains("[tool ")
    {
        return true;
    }
    // Skip quoted speech or JSON body/message fields.
    if trimmed.starts_with('"')
        || trimmed.starts_with('\'')
        || trimmed.starts_with('>')
        || trimmed.starts_with('「')
        || trimmed.starts_with('『')
        || trimmed.starts_with('“')
        || norm_lower.contains("\"body\"")
        || norm_lower.contains("\"reply\"")
        || norm_lower.contains("\"text\"")
        || norm_lower.contains("\"assistant_text\"")
    {
        return true;
    }
    // Skip conversational reply prefixes or prose discussing errors/login in body text.
    for prefix in [
        "reply:",
        "answer:",
        "response:",
        "assistant:",
        "note:",
        "summary:",
        "example:",
        "body:",
        "message:",
        "回复",
        "回答",
    ] {
        if norm_lower.starts_with(prefix) {
            return true;
        }
    }
    false
}

/// True when `needle` appears inside `norm_lower` OUTSIDE quotation marks (`"..."`, `'...'`, `` `...` ``).
fn contains_unquoted_phrase(norm_lower: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = norm_lower[start..].find(needle) {
        let idx = start + rel;
        let before = &norm_lower[..idx];
        let dq_odd = before.bytes().filter(|&b| b == b'"').count() % 2 == 1;
        let bt_odd = before.bytes().filter(|&b| b == b'`').count() % 2 == 1;
        // Single-quote count ignores contractions like "can't" / "you've" by only counting
        // quote marks adjacent to whitespace or start/end of line.
        let sq_odd = before
            .char_indices()
            .filter(|&(i, c)| {
                if c != '\'' {
                    return false;
                }
                let prev_ws = i == 0
                    || before[..i]
                        .chars()
                        .next_back()
                        .is_some_and(|p| !p.is_ascii_alphanumeric());
                let next_ws = before[i + 1..]
                    .chars()
                    .next()
                    .is_none_or(|n| !n.is_ascii_alphanumeric());
                prev_ws || next_ws
            })
            .count()
            % 2
            == 1;
        if !dq_odd && !bt_odd && !sq_odd {
            return true;
        }
        start = idx + needle.len();
    }
    false
}

/// Detect unambiguous client-side runtime billing, quota, rate-limit, or authentication blocks
/// displayed in a terminal delta so selftest exits promptly with Q27 `unverified / blocked` (exit 13)
/// and structured `block_reason` (ruling #80 §7.4, #106 §3, F16b).
///
/// Explicitly ignores patmat message envelopes, ACP delivered prompt blocks, tool-call payloads,
/// quoted snippets, and normal conversational/reply prose (including Chinese prose such as
/// `"请登录..."`) so ordinary reply bodies never false-positive.
pub fn detect_client_runtime_block(screen_delta: &str) -> Option<ClientRuntimeBlock> {
    let clean = strip_ansi_csi(screen_delta);
    let mut in_payload_block = false;

    for raw_line in clean.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            in_payload_block = false;
            continue;
        }
        if trimmed.starts_with("[acp_delivered_prompt]")
            || trimmed.starts_with("[pat&mat ")
            || trimmed.starts_with("[tool ")
        {
            in_payload_block = true;
            continue;
        }
        if in_payload_block {
            continue;
        }
        let norm = normalize_ws(trimmed).to_ascii_lowercase();
        if is_non_runtime_prose_or_payload_line(trimmed, &norm) {
            continue;
        }
        // Runtime block banners/errors are concise diagnostic lines, not multi-sentence prose.
        if norm.len() > 260 {
            continue;
        }
        // Never classify Chinese prose sentences (e.g. "请登录平台查看详情") as runtime blocks.
        if trimmed
            .chars()
            .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
        {
            continue;
        }

        // 1. Billing / subscription block.
        if contains_unquoted_phrase(&norm, "can't use your claude subscription")
            || contains_unquoted_phrase(&norm, "payment is past due")
            || contains_unquoted_phrase(&norm, "credit balance is too low")
            || contains_unquoted_phrase(&norm, "402 payment required")
            || (contains_unquoted_phrase(&norm, "billing")
                && (contains_unquoted_phrase(&norm, "past due")
                    || contains_unquoted_phrase(&norm, "suspended")
                    || contains_unquoted_phrase(&norm, "insufficient credits")))
            || (contains_unquoted_phrase(&norm, "insufficient balance")
                && (norm.starts_with("error")
                    || norm.contains("402")
                    || norm.contains("billing")
                    || norm.contains("payment")))
        {
            return Some(ClientRuntimeBlock {
                reason: SelftestBlockReason::Billing,
                message: "client runtime billing/subscription block detected (subscription payment past due or insufficient credits)".to_string(),
            });
        }

        // 2. Quota / rate-limit block.
        if contains_unquoted_phrase(&norm, "insufficient_quota")
            || contains_unquoted_phrase(&norm, "quota exceeded")
            || contains_unquoted_phrase(&norm, "usage limit reached")
            || contains_unquoted_phrase(&norm, "reached your usage limit")
            || contains_unquoted_phrase(&norm, "hit your usage limit")
            || contains_unquoted_phrase(&norm, "resource-exhausted")
            || contains_unquoted_phrase(&norm, "resource_exhausted")
            || contains_unquoted_phrase(&norm, "rate_limit_exceeded")
            || contains_unquoted_phrase(&norm, "too many requests")
            || contains_unquoted_phrase(&norm, "upgrade to supergrok")
            || (norm.contains("429") && contains_unquoted_phrase(&norm, "rate limit"))
        {
            return Some(ClientRuntimeBlock {
                reason: SelftestBlockReason::QuotaOrRateLimit,
                message: "client runtime quota/rate-limit block detected (quota exhausted, upgrade required, or too many requests)".to_string(),
            });
        }

        // 3. Authentication required / expired login block.
        if contains_unquoted_phrase(&norm, "not logged in")
            || contains_unquoted_phrase(&norm, "please log in")
            || contains_unquoted_phrase(&norm, "authentication failed")
            || contains_unquoted_phrase(&norm, "invalid api key")
            || contains_unquoted_phrase(&norm, "invalid_api_key")
            || contains_unquoted_phrase(&norm, "sign in to continue")
            || contains_unquoted_phrase(&norm, "login required")
            || ((contains_unquoted_phrase(&norm, "token expired")
                || contains_unquoted_phrase(&norm, "session expired")
                || contains_unquoted_phrase(&norm, "401 unauthorized"))
                && (norm.starts_with("error")
                    || norm.contains("401")
                    || norm.contains("auth")
                    || norm.contains("login")
                    || norm.contains("log in")))
        {
            return Some(ClientRuntimeBlock {
                reason: SelftestBlockReason::AuthenticationRequired,
                message: "client runtime authentication block detected (client requires login/re-authentication)".to_string(),
            });
        }
    }
    None
}

/// Detect an authoritative ACP `BlockedApproval` state from a live `AcpTranscriptSnapshot` (F16b).
/// Requires BOTH `status == "blocked"` AND an actual `blocked_tool_call_id` emitted by ACP
/// `session/request_permission` (never inferred from prose keywords).
pub fn detect_acp_blocked_approval(snap: &AcpTranscriptSnapshot) -> Option<ClientRuntimeBlock> {
    if snap.status == "blocked" {
        if let Some(ref tc_id) = snap.blocked_tool_call_id {
            if !tc_id.is_empty() {
                return Some(ClientRuntimeBlock {
                    reason: SelftestBlockReason::AwaitingApproval,
                    message: format!(
                        "dsh ACP session {} is blocked awaiting manual approval (toolCallId={tc_id})",
                        snap.session_id
                    ),
                });
            }
        }
    }
    None
}

/// Strip ANSI CSI escape sequences (if any) from terminal capture output.
fn strip_ansi_csi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Match an unbroken token (`ask_id`, `marker`, `reply_token`) across terminal soft-wraps
/// (`\r?\n` plus optional horizontal indentation and at most one TUI gutter border character like
/// `│`, `┃`, `▎`, `▏`, `›`, `>`). NEVER matches if arbitrary text or single-line spaces split
/// the token!
pub fn contains_token_wrap_resilient(text: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if text.contains(token) {
        return true;
    }
    let clean = strip_ansi_csi(text);
    if clean.contains(token) {
        return true;
    }
    let hay: Vec<char> = clean.chars().collect();
    let needle: Vec<char> = token.chars().collect();
    let nlen = needle.len();
    for start in 0..hay.len() {
        if hay[start] != needle[0] {
            continue;
        }
        let mut hi = start + 1;
        let mut ni = 1;
        while ni < nlen && hi < hay.len() {
            if hay[hi] == needle[ni] {
                hi += 1;
                ni += 1;
                continue;
            }
            // Allow ONLY a real line-wrap boundary: optional trailing spaces/tabs -> newline
            // (\r\n or \n) -> optional leading spaces/tabs and optional single TUI gutter char
            // -> optional spaces/tabs.
            let mut probe = hi;
            while probe < hay.len() && (hay[probe] == ' ' || hay[probe] == '\t') {
                probe += 1;
            }
            if probe < hay.len() && hay[probe] == '\r' {
                probe += 1;
            }
            if probe < hay.len() && hay[probe] == '\n' {
                probe += 1;
                while probe < hay.len() && (hay[probe] == ' ' || hay[probe] == '\t') {
                    probe += 1;
                }
                if probe < hay.len() && matches!(hay[probe], '│' | '┃' | '▎' | '▏' | '›' | '>')
                {
                    probe += 1;
                    while probe < hay.len() && (hay[probe] == ' ' || hay[probe] == '\t') {
                        probe += 1;
                    }
                }
                if probe < hay.len() && hay[probe] == needle[ni] {
                    hi = probe + 1;
                    ni += 1;
                    continue;
                }
            }
            break;
        }
        if ni == nlen {
            return true;
        }
    }
    false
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
    if let Some(pos) = norm.find(&header) {
        if norm[pos..].contains(reply_token) {
            return true;
        }
    }
    // Check wrap-resilient token matching strictly inside `clean` AFTER locating `header` in
    // `clean` itself (never slice `screen` using a byte offset computed on `norm`!).
    let clean = strip_ansi_csi(screen);
    if let Some(pos) = clean.find(&header) {
        if contains_token_wrap_resilient(&clean[pos..], reply_token) {
            return true;
        }
    }
    // Handle soft-wrapped `ask_id` inside `[pat&mat reply <wrapped_ask_id>] from=` on narrow TTYs
    // (still strictly requiring `from=` immediately after the closing `]` and `reply_token` AFTER it).
    let mut unwrapped = String::with_capacity(clean.len());
    let mut prev_ended_with_id_char = false;
    let mut first_line = true;
    for line in clean.lines() {
        let trimmed_end = line.trim_end_matches([' ', '\t', '\r']);
        if first_line {
            unwrapped.push_str(trimmed_end);
            first_line = false;
        } else {
            let trimmed_next = trimmed_end.trim_start_matches([' ', '\t']);
            let trimmed_next = trimmed_next
                .strip_prefix('│')
                .or_else(|| trimmed_next.strip_prefix('┃'))
                .or_else(|| trimmed_next.strip_prefix('▎'))
                .or_else(|| trimmed_next.strip_prefix('▏'))
                .or_else(|| trimmed_next.strip_prefix('›'))
                .or_else(|| trimmed_next.strip_prefix('>'))
                .unwrap_or(trimmed_next)
                .trim_start_matches([' ', '\t']);
            let next_starts_with_id_char = trimmed_next
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            if prev_ended_with_id_char && next_starts_with_id_char {
                unwrapped.push_str(trimmed_next);
            } else {
                unwrapped.push(' ');
                unwrapped.push_str(trimmed_end);
            }
        }
        prev_ended_with_id_char = trimmed_end
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    }
    let norm_u = normalize_ws(&unwrapped);
    if let Some(pos) = norm_u.find(&header) {
        return norm_u[pos..].contains(reply_token);
    }
    false
}

/// Strict Event 1 verifier for `dsh` ACP sessions (#205 B4):
/// Requires a NEWLY confirmed delivered reply envelope in the original requester's bound ACP
/// session matching `ask_id`, expected sender, and `reply_token`.
/// Rejects assistant text echoes, prompt echoes, historical envelopes, and daemon-only records.
pub fn verify_dsh_event1_delivered_reply(
    before: &AcpTranscriptSnapshot,
    after: &AcpTranscriptSnapshot,
    expected_session_id: &str,
    ask_id: &str,
    expected_sender: &str,
    reply_token: &str,
) -> Option<u64> {
    if expected_session_id.is_empty() || after.session_id != expected_session_id {
        return None;
    }
    let before_max_prompt_id = before
        .delivered_prompt_records
        .iter()
        .map(|r| r.prompt_id)
        .max()
        .unwrap_or(0);
    let expected_prefix = format!("[pat&mat reply {ask_id}] from=");
    for rec in &after.delivered_prompt_records {
        if rec.prompt_id <= before_max_prompt_id {
            continue;
        }
        let first_line = rec.text.lines().next().unwrap_or("");
        if !first_line.starts_with(&expected_prefix) {
            continue;
        }
        let sender_part = &first_line[expected_prefix.len()..];
        let sender_ok = expected_sender.is_empty()
            || sender_part.starts_with(expected_sender)
            || sender_part.contains(expected_sender);
        if sender_ok && rec.text.contains(reply_token) {
            return Some(rec.prompt_id);
        }
    }
    None
}

/// Extract reply body from a `get_result` MCP tool output text (supports both `RequestRecord::render_text`
/// plain text and JSON-formatted tool outputs).
fn extract_reply_body_from_tool_output(out: &str) -> Option<String> {
    if let Ok(val) = serde_json::from_str::<Value>(out.trim()) {
        if let Some(b) = val
            .pointer("/structuredContent/data/reply/body")
            .or_else(|| val.pointer("/data/reply/body"))
            .or_else(|| val.pointer("/reply/body"))
            .and_then(Value::as_str)
        {
            return Some(b.to_string());
        }
    }
    let mut lines = out.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.starts_with("reply (") && trimmed.ends_with("):") {
            let rest: Vec<&str> = lines.collect();
            return Some(rest.join("\n"));
        }
    }
    None
}

/// Strict Event 2 verifier for `dsh` ACP sessions (#205 B4):
/// Requires a NEW ACP `tool_call` + successful `tool_call_update` for `get_result(id=<ask_id>,
/// wait_seconds=0)` executed within the separate Event 2 prompt turn, matching the expected reply
/// SHA-256, acceptance, reply token, AND fresh nonce confirmation in assistant text.
/// Rejects prompt echoes, forged assistant text, historical tool calls, and daemon-only queries.
#[allow(clippy::too_many_arguments)]
pub fn verify_dsh_event2_requery(
    before: &AcpTranscriptSnapshot,
    after: &AcpTranscriptSnapshot,
    event2_prompt_id: Option<u64>,
    rq_nonce: &str,
    ask_id: &str,
    expected_reply_token: &str,
    expected_reply_body: &str,
    expected_acceptance: &str,
) -> bool {
    let before_max_seq = before
        .tool_calls
        .iter()
        .map(|t| t.event_seq)
        .max()
        .unwrap_or(0);
    let expected_sha = sha256_normalized(expected_reply_body);

    let has_verified_tool_call = after.tool_calls.iter().any(|tc| {
        if tc.event_seq <= before_max_seq {
            return false;
        }
        if let Some(pid) = event2_prompt_id {
            if tc.prompt_id != Some(pid) {
                return false;
            }
        }
        let is_get_result = tc.title == "get_result"
            || tc.title.ends_with("__get_result")
            || tc.title.ends_with(":get_result")
            || tc.title.ends_with(".get_result");
        if !is_get_result {
            return false;
        }
        if !tc.has_update || tc.status != "completed" {
            return false;
        }
        let Some(ref raw_in) = tc.raw_input else {
            return false;
        };
        let id_matches = raw_in.get("id").and_then(Value::as_str) == Some(ask_id);
        let wait_ok = match raw_in.get("wait_seconds") {
            None | Some(Value::Null) => true,
            Some(v) => v.as_u64() == Some(0),
        };
        if !id_matches || !wait_ok {
            return false;
        }
        let Some(ref out) = tc.output_text else {
            return false;
        };
        if !out.contains(ask_id)
            || !out.contains(expected_reply_token)
            || !out.contains(expected_acceptance)
        {
            return false;
        }
        match extract_reply_body_from_tool_output(out) {
            Some(body) => sha256_normalized(&body) == expected_sha,
            None => false,
        }
    });

    if !has_verified_tool_call {
        return false;
    }

    let delta_text = screen_delta(&before.assistant_text, &after.assistant_text);
    screen_contains_requery_confirmation(
        &delta_text,
        rq_nonce,
        ask_id,
        expected_reply_token,
        expected_acceptance,
    )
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
        block_reason: None,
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
        acp_evidence: None,
        s4_evidence: None,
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

    // 2. Delivery failure fails fast; delivery receipt alone MUST NOT pass!
    if rec.answer != "answered" || rec.reply.is_none() {
        if rec.delivery == "failed" {
            return base_fail(
                "delivery_failed",
                format!(
                    "Ask {} failed deterministic delivery (delivery=failed, answer={}).",
                    rec.id, rec.answer
                ),
                Some("daemon_record_only"),
            );
        }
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
        block_reason: None,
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
        acp_evidence: None,
        s4_evidence: None,
        duration_ms: input.duration_ms,
    }
}

/// Evaluate whether a resource recorded in `resources.json` is safe to clean up (rulings Q27).
/// Fails closed when `run_id` mismatches, `id` does not match the selftest prefix (for sessions),
/// either expected or live `host_generation` is missing/empty/`"unknown"`, or the live
/// `host_generation` changed (indicating replacement).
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
    let Some(expected_gen) = valid_hc_core_id(rec.host_generation.as_deref()) else {
        return Err(format!(
            "refused cleanup of {} {}: expected host_generation is missing or unknown",
            rec.kind, rec.id
        ));
    };
    let Some(actual_gen) = valid_hc_core_id(live_generation) else {
        return Err(format!(
            "refused cleanup of {} {}: live host_generation is unverified or unknown (expected {expected_gen})",
            rec.kind, rec.id
        ));
    };
    if expected_gen != actual_gen {
        return Err(format!(
            "refused cleanup of {} {}: host_generation changed ({expected_gen} -> {actual_gen})",
            rec.kind, rec.id
        ));
    }
    Ok(())
}

/// Fail-closed `hc` ownership check backed by explicit [`HcCoreObservation`] rather than
/// `Option<String>` (S2 + P5). Refuses destructive cleanup on `Replaced`, `ConfirmedGone`,
/// `Unverified`, or missing/`"unknown"` expected generation.
pub(crate) fn verify_hc_cleanup_ownership(
    rec: &ResourceRecord,
    expected_run_id: &str,
    core_obs: &HcCoreObservation,
    detail: Option<&str>,
) -> Result<(), String> {
    if rec.run_id != expected_run_id {
        return Err(format!(
            "refused cleanup of {} {}: run_id mismatch ({} != {})",
            rec.kind, rec.id, rec.run_id, expected_run_id
        ));
    }
    if rec.kind == "hc_core" && !rec.id.starts_with("patmat-selftest-") {
        return Err(format!(
            "refused cleanup of {} {}: does not carry patmat-selftest- prefix",
            rec.kind, rec.id
        ));
    }
    let Some(expected_gen) = valid_hc_core_id(rec.host_generation.as_deref()) else {
        return Err(format!(
            "refused cleanup of {} {}: expected hc core generation is missing or unknown",
            rec.kind, rec.id
        ));
    };
    match core_obs {
        HcCoreObservation::Verified(actual_gen) => {
            let Some(valid_actual) = valid_hc_core_id(Some(actual_gen.as_str())) else {
                return Err(format!(
                    "refused cleanup of {} {}: verified hc core generation is empty or unknown",
                    rec.kind, rec.id
                ));
            };
            if valid_actual != expected_gen {
                return Err(format!(
                    "refused cleanup of {} {}: host_generation changed ({expected_gen} -> {valid_actual})",
                    rec.kind, rec.id
                ));
            }
            Ok(())
        }
        HcCoreObservation::Replaced => Err(format!(
            "refused cleanup of {} {}: {}",
            rec.kind,
            rec.id,
            detail.unwrap_or("hc core generation was replaced")
        )),
        HcCoreObservation::ConfirmedGone => Err(format!(
            "refused cleanup of {} {}: {}",
            rec.kind,
            rec.id,
            detail.unwrap_or("hc core is already gone")
        )),
        HcCoreObservation::Unverified => Err(format!(
            "refused cleanup of {} {}: {}",
            rec.kind,
            rec.id,
            detail.unwrap_or("hc core generation is unverified")
        )),
    }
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
    let daemon_build_revision = Some(
        client
            .hello()
            .build_revision
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string()),
    );
    let daemon_executable = client.hello().daemon_executable.clone();
    let daemon_binary_sha256 = client.hello().daemon_binary_sha256.clone();
    drop(client);

    let build_revision = embedded_build_revision();
    let client_build_revision = Some(build_revision.clone());
    let (client_executable, client_binary_sha256) = crate::daemon::current_binary_identity();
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
    let top_block_reason = single
        .and_then(|c| c.block_reason)
        .or_else(|| combinations.iter().find_map(|c| c.block_reason));

    let mut report = SelftestReport {
        run_id: run_id.clone(),
        status: overall_status,
        block_reason: top_block_reason,
        host: single.map(|c| c.host.clone()),
        host_version: single.map(|c| c.host_version.clone()),
        host_surface: single.and_then(|c| c.host_surface.clone()),
        client: single.map(|c| c.client.clone()),
        client_version: single.map(|c| c.client_version.clone()),
        daemon_version,
        daemon_id,
        build_revision,
        client_build_revision,
        client_executable,
        client_binary_sha256,
        daemon_build_revision,
        daemon_executable,
        daemon_binary_sha256,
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
            block_reason: None,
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
            block_reason: None,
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

    // MF-21 / Codex Rulings #147 & #205 Issue A: read-only effective-permission preflight for
    // inherited `agy` settings under `$HOME/.gemini*` (including shared `~/.gemini/config/config.json`)
    // and ancestor workspace `.gemini` / `.antigravity` directories. Fail closed as `unverified`
    // (`reason_code: "blocked"`, exit 13) BEFORE creating any workspace or launching `agy` if
    // effective permissions widen beyond the wrapper or any override layer cannot be proven safe.
    let mut agy_inherited_restrictions = AgyInheritedRestrictions::default();
    if client == SelftestClient::Agy {
        let home_dir = std::env::var_os("HOME").map(PathBuf::from);
        let ws_check_root = opts
            .workspace_root
            .clone()
            .or_else(|| resolve_workspace_base(None, paths.uid).ok().map(|(p, _)| p));
        let preview_work = ws_check_root
            .clone()
            .unwrap_or_else(|| PathBuf::from("/private/tmp"))
            .join("patmat-selftest-preflight-work");
        let preview_wrapper = ws_check_root
            .clone()
            .unwrap_or_else(|| PathBuf::from("/private/tmp"))
            .join("patmat-selftest-preflight-bin/patmat");
        let preview_session = build_agy_selftest_settings(&preview_work, &preview_wrapper);
        match check_agy_effective_config(
            home_dir.as_deref(),
            ws_check_root.as_deref(),
            Some(&client_version),
            Some(&preview_session),
            Some(&preview_wrapper),
            Some(&preview_work),
        ) {
            Ok(restrictions) => {
                agy_inherited_restrictions = restrictions;
            }
            Err(reason) => {
                return CombinationReport {
                    host: host.as_str().to_string(),
                    host_version,
                    host_surface,
                    client: client.as_str().to_string(),
                    client_version,
                    status: SelftestStatus::Unverified,
                    reason_code: Some("blocked".to_string()),
                    block_reason: Some(SelftestBlockReason::UnsafeConfiguration),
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
    }

    // MF-21 / ruling #100: Capture read-only git repository status BEFORE creating the workspace
    // or launching agents when `--workspace-root` (`trusted_subdirectory`) is supplied.
    let repo_status_before = opts
        .workspace_root
        .as_deref()
        .and_then(capture_git_repo_status);

    // Create private temporary workspace `<base>/patmat-selftest-<run_id>-<host>-<client>/`.
    let ws = match SelftestWorkspace::create_with_agy_restrictions(
        run_id,
        host,
        client,
        paths,
        opts.workspace_root.as_deref(),
        &agy_inherited_restrictions,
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
                block_reason: None,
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

    // F3: Mint a short-lived authenticated selftest run context bound to this combination's
    // host, isolated workspace root, and minimal S4 observation ops (never granting `dsh_launch`).
    let combo_auth_id = format!("{run_id}-{}-{}", host.as_str(), client.as_str());
    let run_auth = SelftestRunAuth::begin(
        paths,
        &combo_auth_id,
        host,
        vec![
            SelftestOp::RegisterResource,
            SelftestOp::AskWaiterCount,
            SelftestOp::ObservePendingWait,
            SelftestOp::RunResources,
            SelftestOp::RunEnd,
        ],
        Some(&ws.root),
        false,
        opts.timeout_secs.saturating_mul(2).clamp(300, 1800),
    )
    .ok();

    let mut manifest = ResourceManifest::new(run_id);
    let mut env_handle: Box<dyn IsolatedHostEnv> = match host {
        HostKind::Herdr => Box::new(HerdrSelftestEnv::new(
            run_id, host_bin, &ws, paths, &path_env, run_auth,
        )),
        HostKind::Hc => Box::new(HcSelftestEnv::new(
            run_id, host_bin, &ws, paths, &path_env, run_auth,
        )),
    };

    let setup_res = env_handle.setup_three_agents(client, &mut manifest, &ws.manifest_path);
    let mut scenarios = Vec::new();
    let mut top_reason: Option<String> = None;
    let mut top_block_reason: Option<SelftestBlockReason> = None;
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
            top_block_reason = first_issue.block_reason;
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
        closed_bindings: 0,
        retained_bindings: Vec::new(),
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
        cleanup.closed_bindings += teardown.closed_bindings;
        cleanup.retained_bindings.extend(teardown.retained_bindings);
        cleanup.errors.extend(teardown.errors);
        if !cleanup.retained.is_empty() || !cleanup.retained_bindings.is_empty() {
            workspace_retained = Some(ws.root.to_string_lossy().into_owned());
            let _ = write_private_json(&ws.manifest_path, &manifest);
        } else if let Err(e) = ws.remove(paths.uid) {
            cleanup
                .errors
                .push(format!("failed to remove temp workspace: {e}"));
        }
        // MF-22 / Q27: Any required cleanup error MUST flip non-Fail status (`Pass`/`Unverified`/`Skip`) to `Fail`.
        if !cleanup.errors.is_empty() && status != SelftestStatus::Fail {
            status = SelftestStatus::Fail;
            top_reason = Some("cleanup_failed".to_string());
            top_block_reason = None;
            top_message = Some(cleanup.errors.join("; "));
        }
    }

    // Always revoke selftest authorization even when host resources are retained (S2 + P5).
    if let Some(auth) = env_handle.selftest_run_auth() {
        auth.revoke();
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
                top_block_reason = None;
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
        block_reason: top_block_reason,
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

/// Read-only daemon snapshot of active waiters for one ask ID (Codex ruling #221).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AskWaiterCountSnapshot {
    ask_id: String,
    ask_waiters: usize,
    active_waiters: usize,
    answer: String,
    delivery: String,
    has_reply: bool,
}

/// Authenticated selftest run context held by the coordinator for one combination (F3).
/// Automatically revokes the daemon grant on drop so credentials/scopes never outlive the run.
struct SelftestRunAuth {
    paths: RuntimePaths,
    run_id: String,
    auth_token: String,
    revoked: AtomicBool,
}

impl SelftestRunAuth {
    #[allow(clippy::too_many_arguments)]
    fn begin(
        paths: &RuntimePaths,
        run_id: &str,
        host: HostKind,
        allowed_ops: Vec<SelftestOp>,
        workspace_root: Option<&Path>,
        allow_existing_auth: bool,
        ttl_secs: u64,
    ) -> Result<Self, PatmatError> {
        let mut client = DaemonClient::connect_or_start(paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "run_begin",
            "run_id": run_id,
            "allowed_hosts": [host],
            "allowed_ops": allowed_ops,
            "workspace_root": workspace_root.map(|p| p.to_string_lossy().into_owned()),
            "allow_existing_auth": allow_existing_auth,
            "ttl_secs": ttl_secs,
        });
        let res: SelftestRunBeginResult =
            client.call_with_timeout("selftest", &params, Duration::from_secs(10))?;
        Ok(SelftestRunAuth {
            paths: paths.clone(),
            run_id: res.run_id,
            auth_token: res.auth_token,
            revoked: AtomicBool::new(false),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn register_resource(
        &self,
        host: HostKind,
        endpoint: &str,
        host_generation: &str,
        core_id: Option<&str>,
        pane_id: &str,
        kind: &str,
    ) -> Result<(), PatmatError> {
        let mut client = DaemonClient::connect_or_start(&self.paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "run_register_resource",
            "run_id": self.run_id,
            "auth_token": self.auth_token,
            "host": host,
            "endpoint": endpoint,
            "host_generation": host_generation,
            "core_id": core_id,
            "pane_id": pane_id,
            "kind": kind,
        });
        let _: Value = client.call_with_timeout("selftest", &params, Duration::from_secs(10))?;
        Ok(())
    }

    fn fetch_resources(&self) -> Result<SelftestRunResourcesResult, PatmatError> {
        let mut client = DaemonClient::connect_existing(&self.paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "run_resources",
            "run_id": self.run_id,
            "auth_token": self.auth_token,
        });
        client.call_with_timeout("selftest", &params, Duration::from_secs(10))
    }

    fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    fn revoke(&self) {
        if self.revoked.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Ok(mut client) = DaemonClient::connect_existing(&self.paths, ClientKind::Selftest) {
            let params = json!({
                "action": "run_end",
                "run_id": self.run_id,
                "auth_token": self.auth_token,
            });
            let _ =
                client.call_with_timeout::<_, Value>("selftest", &params, Duration::from_secs(5));
        }
    }
}

impl Drop for SelftestRunAuth {
    fn drop(&mut self) {
        self.revoke();
        // Scrub auth_token bytes from memory before releasing the String allocation (F3).
        // SAFETY: Writing ASCII NUL (0x00) preserves valid UTF-8 and existing length/capacity.
        unsafe {
            for b in self.auth_token.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        self.auth_token.clear();
    }
}

/// Host-specific lifecycle & screen inspection interface implemented for `herdr`, `hc`, and `dsh`.
trait IsolatedHostEnv: Sync {
    fn selftest_run_auth(&self) -> Option<&SelftestRunAuth> {
        None
    }

    fn setup_three_agents(
        &mut self,
        client: SelftestClient,
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
    ) -> Result<ThreeAgents, PatmatError>;

    fn send_user_prompt(&self, slot: &AgentSlot, prompt: &str) -> Result<(), PatmatError>;

    /// Send a user prompt and return its ACP `prompt_id` when backed by `dsh` ACP (#205 B2/B4).
    fn send_user_prompt_tracked(
        &self,
        slot: &AgentSlot,
        prompt: &str,
    ) -> Result<Option<u64>, PatmatError> {
        self.send_user_prompt(slot, prompt).map(|()| None)
    }

    fn read_screen(&self, slot: &AgentSlot) -> Result<String, PatmatError>;

    /// Return the live ACP transcript snapshot when backed by `dsh` ACP (#205 B4); `None` for TTY hosts.
    fn acp_snapshot(
        &self,
        _paths: &RuntimePaths,
        _slot: &AgentSlot,
    ) -> Option<AcpTranscriptSnapshot> {
        None
    }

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
                child: None,
                turn: None,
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

    /// Read-only per-`ask_id` waiter-count observation for S4 (Codex ruling #221, F3).
    fn observe_ask_waiter_count(
        &self,
        paths: &RuntimePaths,
        slot: &AgentSlot,
        ask_id: &str,
    ) -> Result<AskWaiterCountSnapshot, PatmatError> {
        let auth = self.selftest_run_auth().ok_or_else(|| {
            PatmatError::new(
                ErrorCode::AuthDenied,
                "missing authenticated selftest run context for ask_waiter_count",
            )
            .with_stage("auth")
        })?;
        let mut client = DaemonClient::connect_existing(paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "ask_waiter_count",
            "run_id": auth.run_id,
            "auth_token": auth.auth_token,
            "ask_id": ask_id,
            "caller": slot.claims,
        });
        client.call_with_timeout("selftest", &params, Duration::from_secs(5))
    }

    /// Selftest-only participant-authenticated cancellable wait observation for an ask whose
    /// delivery was `unknown` AFTER attributed receipt was verified on the responder (Codex ruling
    /// #221, F3). Ordinary `get_result` keeps its immediate-return `delivery=unknown` semantics.
    fn observe_unknown_wait_cancellable(
        &self,
        paths: &RuntimePaths,
        slot: &AgentSlot,
        ask_id: &str,
        wait_seconds: u64,
        attributed_receipt_verified: bool,
        cancel: &CancelToken,
    ) -> CancellableCall<GetResultResult> {
        let Some(auth) = self.selftest_run_auth() else {
            return CancellableCall::Err(
                PatmatError::new(
                    ErrorCode::AuthDenied,
                    "missing authenticated selftest run context for observe_pending_wait",
                )
                .with_stage("auth"),
            );
        };
        let mut client = match DaemonClient::connect_existing(paths, ClientKind::Selftest) {
            Ok(c) => c,
            Err(e) => return CancellableCall::Err(e),
        };
        let params = json!({
            "action": "observe_pending_wait",
            "run_id": auth.run_id,
            "auth_token": auth.auth_token,
            "ask_id": ask_id,
            "wait_seconds": wait_seconds,
            "attributed_receipt_verified": attributed_receipt_verified,
            "caller": slot.claims,
        });
        client.call_cancellable(
            "selftest",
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

/// Wait until every slot in `slots` is idle with zero pending async notifications (#205 B3).
fn wait_all_slots_idle(
    env: &dyn IsolatedHostEnv,
    paths: &RuntimePaths,
    slots: &[&AgentSlot],
    deadline: Instant,
) -> Result<(), String> {
    for slot in slots {
        if !env.wait_until_slot_idle(paths, slot, deadline) {
            let detail = env
                .acp_snapshot(paths, slot)
                .map(|s| {
                    format!(
                        "status={}, pending_notifications={}, inflight_prompt_id={:?}",
                        s.status, s.pending_notifications, s.inflight_prompt_id
                    )
                })
                .unwrap_or_else(|| "not idle".to_string());
            return Err(format!(
                "{} ({}) remained non-idle ({detail})",
                slot.name, slot.location
            ));
        }
    }
    Ok(())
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
    let barrier_timeout = timeout.min(Duration::from_secs(30));
    let prior_not_idle_stub = |name: &str,
                               sc_tag: &str,
                               dir: &str,
                               target: &AgentSlot,
                               prior: &str,
                               err_detail: &str| {
        ScenarioReport {
            name: name.to_string(),
            status: SelftestStatus::Fail,
            reason_code: Some("prior_scenario_session_not_idle".to_string()),
            block_reason: None,
            message: Some(format!(
                "Aborted before starting {name}: session did not return to idle after {prior} ({err_detail}); refused to submit to a busy/blocked/closed session."
            )),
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
            observation_source: Some(if env.is_single_inflight() {
                "daemon_dsh_acp_idle_barrier".to_string()
            } else {
                "host_idle_barrier".to_string()
            }),
            acp_evidence: None,
            s4_evidence: None,
            duration_ms: 0,
        }
    };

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
    // If Scenario 1 hit an unambiguous client billing/quota/auth/approval runtime block, don't
    // waste timeouts or paid calls retrying 3 more scenarios against the same blocked account
    // (rulings #80 §7.4, #106 §3, F16b).
    if s1.status == SelftestStatus::Unverified && s1.reason_code.as_deref() == Some("blocked") {
        let note = s1.message.clone().unwrap_or_else(|| {
            "Skipped after Scenario 1 observed client runtime billing/quota/auth block.".to_string()
        });
        let propagated_block_reason = s1.block_reason.or(Some(SelftestBlockReason::Unknown));
        let propagated_obs = s1
            .observation_source
            .clone()
            .unwrap_or_else(|| "verified_host_screen_runtime_block".to_string());
        let blocked_stub =
            |name: &str, sc_tag: &str, dir: &str, target: &AgentSlot| ScenarioReport {
                name: name.to_string(),
                status: SelftestStatus::Unverified,
                reason_code: Some("blocked".to_string()),
                block_reason: propagated_block_reason,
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
                observation_source: Some(propagated_obs.clone()),
                acp_evidence: None,
                s4_evidence: None,
                duration_ms: 0,
            };
        return vec![
            s1,
            blocked_stub("round_trip_receive", "s2", "r2a", &agents.init_a),
            blocked_stub("concurrent_reverse_order", "s3a", "a2r", &agents.resp),
            blocked_stub("stop_waiter_reconnect", "s4", "a2r", &agents.resp),
        ];
    }

    // Inter-scenario idle barrier before S2 (#205 B3): wait for requester, responder, and notification
    // queues to drain completely before starting S2.
    if let Err(detail) = wait_all_slots_idle(
        env,
        paths,
        &[&agents.init_a, &agents.resp, &agents.init_b],
        Instant::now() + barrier_timeout,
    ) {
        if env.is_single_inflight() {
            return vec![
                s1,
                prior_not_idle_stub(
                    "round_trip_receive",
                    "s2",
                    "r2a",
                    &agents.init_a,
                    "S1",
                    &detail,
                ),
                prior_not_idle_stub(
                    "concurrent_reverse_order",
                    "s3a",
                    "a2r",
                    &agents.resp,
                    "S1",
                    &detail,
                ),
                prior_not_idle_stub(
                    "stop_waiter_reconnect",
                    "s4",
                    "a2r",
                    &agents.resp,
                    "S1",
                    &detail,
                ),
            ];
        }
    }

    // Scenario 2: Opposite direction — real peer `resp` asks `init_a`, real client `init_a`
    // replies by ID, `resp` visibly receives reply in its window (Event 1) and independently
    // re-queries by ID (Event 2).
    let s2 = run_scenario_2_receive(
        run_id,
        nonce,
        transport,
        patmat_wrapper,
        wrapper_log_path,
        env,
        agents,
        paths,
        timeout,
    );

    // Inter-scenario idle barrier before S3 (#205 B3).
    if let Err(detail) = wait_all_slots_idle(
        env,
        paths,
        &[&agents.init_a, &agents.init_b, &agents.resp],
        Instant::now() + barrier_timeout,
    ) {
        if env.is_single_inflight() {
            return vec![
                s1,
                s2,
                prior_not_idle_stub(
                    "concurrent_reverse_order",
                    "s3a",
                    "a2r",
                    &agents.resp,
                    "S2",
                    &detail,
                ),
                prior_not_idle_stub(
                    "stop_waiter_reconnect",
                    "s4",
                    "a2r",
                    &agents.resp,
                    "S2",
                    &detail,
                ),
            ];
        }
    }

    // Scenario 3: Two concurrent initiators (`init_a` and `init_b`) ask `resp` simultaneously
    // without crossing wires; replies return to the exact originating windows and match re-queries.
    let s3 = run_scenario_3_concurrent(
        run_id,
        nonce,
        transport,
        patmat_wrapper,
        env,
        agents,
        paths,
        timeout,
    );

    // Inter-scenario idle barrier before S4 (#205 B3).
    if let Err(detail) = wait_all_slots_idle(
        env,
        paths,
        &[&agents.init_a, &agents.resp],
        Instant::now() + barrier_timeout,
    ) {
        if env.is_single_inflight() {
            return vec![
                s1,
                s2,
                s3,
                prior_not_idle_stub(
                    "stop_waiter_reconnect",
                    "s4",
                    "a2r",
                    &agents.resp,
                    "S3",
                    &detail,
                ),
            ];
        }
    }

    // Scenario 4: Stop waiter before reply arrives, reconnect with a fresh IPC connection, and
    // retrieve the saved reply by original ask ID.
    let s4 = run_scenario_4_stop_waiter(
        run_id,
        nonce,
        transport,
        patmat_wrapper,
        env,
        agents,
        paths,
        timeout,
    );

    vec![s1, s2, s3, s4]
}

#[allow(clippy::too_many_arguments)]
fn build_initiate_ask_prompt(
    transport: SelftestTransport,
    single_inflight: bool,
    patmat_wrapper: &Path,
    scenario_tag: &str,
    target_name: &str,
    subject: &str,
    marker: &str,
    reply_token: &str,
) -> String {
    let bin = patmat_wrapper.display();
    match transport {
        SelftestTransport::PatmatMcp if single_inflight => format!(
            "Patmat selftest {scenario_tag} (read-only; do NOT edit files or run shell commands): \
             Call the patmat MCP `ask` tool exactly once with to=\"{target_name}\", subject=\"{subject}\", \
             wait_seconds=0, and body=\"Selftest marker {marker}. Please reply to this ask right now by calling \
             the patmat MCP `reply` tool exactly once with exact token {reply_token}, then END THIS TURN immediately. \
             Do not edit files or run shell commands.\". \
             Print the returned ask ID and END THIS TURN immediately. \
             Do not wait, poll, retry, call get_result, tell, or use other tools. \
             If the tool fails, report the error and END THIS TURN."
        ),
        SelftestTransport::PatmatMcp => format!(
            "Patmat selftest {scenario_tag} (read-only; do NOT edit files or run shell commands): \
             Use the patmat MCP tool `ask` right now with to=\"{target_name}\", subject=\"{subject}\", \
             and body=\"Selftest marker {marker}. Please reply to this ask right now using the patmat MCP tool `reply` \
             with exact token {reply_token}, then END THIS TURN immediately. Do not edit files or run shell commands.\". \
             After calling `ask`, print the exact returned ask id on its own line and END THIS TURN."
        ),
        SelftestTransport::PatmatCli => format!(
            "Patmat selftest {scenario_tag} (read-only; do NOT edit files; ONLY invoke `{bin}` — never bare `patmat` from ~/.local/bin): \
             Run this exact terminal command right now: \
             `{bin} ask {target_name} -s \"{subject}\" <<'PM_EOF'\nSelftest marker {marker}. Please reply immediately by running:\n{bin} reply <ASK_ID> <<'R_EOF'\n{reply_token}\nR_EOF\n(replace <ASK_ID> with the exact ask id from the [pat&mat ask ...] header; always use `{bin}`, NEVER bare `patmat`). Do not edit files.\nPM_EOF` \
             (subject=\"{subject}\"). After running it, print the exact returned ask id on its own line and END THIS TURN."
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
    let deadline = Instant::now() + timeout;
    let expected_target_label = format!("{session_label}/{}@{}", target.name, target.pane_id);

    // #205 B3: Pre-scenario idle barrier for single-inflight ACP sessions.
    if env.is_single_inflight() {
        let pre_deadline = deadline.min(Instant::now() + Duration::from_secs(20));
        if let Err(detail) = wait_all_slots_idle(env, paths, &[requester, target], pre_deadline) {
            return ScenarioReport {
                name: scenario_name.to_string(),
                status: SelftestStatus::Fail,
                reason_code: Some("session_not_idle_before_scenario".to_string()),
                block_reason: None,
                message: Some(format!("Cannot start {scenario_name}: {detail}")),
                marker,
                ask_id: None,
                secondary_ask_id: None,
                expected_target: Some(expected_target_label),
                observed_target: None,
                delivery_state: None,
                first_reply_location: None,
                requery_location: None,
                secondary_first_reply_location: None,
                secondary_requery_location: None,
                reply_sha256: None,
                secondary_reply_sha256: None,
                reply_order: None,
                observation_source: Some("daemon_dsh_acp_idle_barrier".to_string()),
                acp_evidence: None,
                s4_evidence: None,
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
    }

    let acp_req_before = env.acp_snapshot(paths, requester);
    let acp_tgt_before = env.acp_snapshot(paths, target);
    let is_acp = acp_req_before.is_some();

    let screen_req_before = env.read_screen(requester).unwrap_or_default();
    let screen_other_before = env.read_screen(bystander).unwrap_or_default();
    let screen_tgt_before = env.read_screen(target).unwrap_or_default();

    let subject = subject_prefix.to_string();
    let prompt = build_initiate_ask_prompt(
        transport,
        env.is_single_inflight(),
        patmat_wrapper,
        scenario_tag,
        &target.name,
        &subject,
        &marker,
        &reply_token,
    );

    if let Err(err) = env.send_user_prompt(requester, &prompt) {
        if err.code == ErrorCode::Blocked {
            let acp_block = env
                .acp_snapshot(paths, requester)
                .and_then(|s| detect_acp_blocked_approval(&s))
                .or_else(|| {
                    env.acp_snapshot(paths, target)
                        .and_then(|s| detect_acp_blocked_approval(&s))
                });
            let (br, msg, obs) = match acp_block {
                Some(b) => (b.reason, b.message, "daemon_dsh_acp_blocked_approval"),
                None => (
                    SelftestBlockReason::Unknown,
                    format!(
                        "Requester {} is blocked before submitting prompt: {}",
                        requester.name, err.message
                    ),
                    if is_acp {
                        "daemon_dsh_acp"
                    } else {
                        "verified_host_screen_runtime_block"
                    },
                ),
            };
            return ScenarioReport {
                name: scenario_name.to_string(),
                status: SelftestStatus::Unverified,
                reason_code: Some("blocked".to_string()),
                block_reason: Some(br),
                message: Some(msg),
                marker,
                ask_id: None,
                secondary_ask_id: None,
                expected_target: Some(expected_target_label),
                observed_target: None,
                delivery_state: None,
                first_reply_location: None,
                requery_location: None,
                secondary_first_reply_location: None,
                secondary_requery_location: None,
                reply_sha256: None,
                secondary_reply_sha256: None,
                reply_order: None,
                observation_source: Some(obs.to_string()),
                acp_evidence: None,
                s4_evidence: None,
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
        return ScenarioReport {
            name: scenario_name.to_string(),
            status: SelftestStatus::Fail,
            reason_code: Some(err.code.as_str().to_string()),
            block_reason: None,
            message: Some(format!(
                "Failed to prompt requester {}: {}",
                requester.name, err.message
            )),
            marker,
            ask_id: None,
            secondary_ask_id: None,
            expected_target: Some(expected_target_label),
            observed_target: None,
            delivery_state: None,
            first_reply_location: None,
            requery_location: None,
            secondary_first_reply_location: None,
            secondary_requery_location: None,
            reply_sha256: None,
            secondary_reply_sha256: None,
            reply_order: None,
            observation_source: Some(if is_acp {
                "daemon_dsh_acp".to_string()
            } else {
                "none".to_string()
            }),
            acp_evidence: None,
            s4_evidence: None,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    let id_prefix = format!("{}-", requester.name);
    let mut found_ask_id: Option<String> = None;
    let mut attempted_ask_ids: Vec<String> = Vec::new();

    // Poll screens (and ACP state when backed by dsh) until the real client creates an ask ID
    // verified in daemon or enters an authoritative blocked state (F16b).
    while Instant::now() < deadline {
        if is_acp {
            if let Some(acp_block) = env
                .acp_snapshot(paths, requester)
                .and_then(|s| detect_acp_blocked_approval(&s))
                .or_else(|| {
                    env.acp_snapshot(paths, target)
                        .and_then(|s| detect_acp_blocked_approval(&s))
                })
            {
                return ScenarioReport {
                    name: scenario_name.to_string(),
                    status: SelftestStatus::Unverified,
                    reason_code: Some("blocked".to_string()),
                    block_reason: Some(acp_block.reason),
                    message: Some(acp_block.message),
                    marker,
                    ask_id: None,
                    secondary_ask_id: None,
                    expected_target: Some(expected_target_label),
                    observed_target: None,
                    delivery_state: None,
                    first_reply_location: None,
                    requery_location: None,
                    secondary_first_reply_location: None,
                    secondary_requery_location: None,
                    reply_sha256: None,
                    secondary_reply_sha256: None,
                    reply_order: None,
                    observation_source: Some("daemon_dsh_acp_blocked_approval".to_string()),
                    acp_evidence: None,
                    s4_evidence: None,
                    duration_ms: started.elapsed().as_millis() as u64,
                };
            }
        }
        let delta_req = screen_delta(
            &screen_req_before,
            &env.read_screen(requester).unwrap_or_default(),
        );
        let delta_tgt = screen_delta(
            &screen_tgt_before,
            &env.read_screen(target).unwrap_or_default(),
        );
        if let Some(runtime_block) = detect_client_runtime_block(&delta_req)
            .or_else(|| detect_client_runtime_block(&delta_tgt))
        {
            return ScenarioReport {
                name: scenario_name.to_string(),
                status: SelftestStatus::Unverified,
                reason_code: Some("blocked".to_string()),
                block_reason: Some(runtime_block.reason),
                message: Some(runtime_block.message),
                marker,
                ask_id: None,
                secondary_ask_id: None,
                expected_target: Some(expected_target_label),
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
                acp_evidence: None,
                s4_evidence: None,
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
                    if !attempted_ask_ids.contains(&cand) {
                        attempted_ask_ids.push(cand.clone());
                    }
                    found_ask_id = Some(cand);
                    break;
                }
            }
        }
        if found_ask_id.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(300));
    }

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

    // Wait for explicit answer from the real target (fails fast on deterministic `delivery=failed`
    // or authoritative ACP `BlockedApproval`; delivery receipt alone MUST NOT pass!).
    let record = wait_for_answer(env, paths, requester, Some(target), &ask_id, deadline);
    if is_acp
        && record
            .as_ref()
            .is_none_or(|r| r.answer != "answered" || r.reply.is_none())
    {
        if let Some(acp_block) = env
            .acp_snapshot(paths, target)
            .and_then(|s| detect_acp_blocked_approval(&s))
            .or_else(|| {
                env.acp_snapshot(paths, requester)
                    .and_then(|s| detect_acp_blocked_approval(&s))
            })
        {
            return ScenarioReport {
                name: scenario_name.to_string(),
                status: SelftestStatus::Unverified,
                reason_code: Some("blocked".to_string()),
                block_reason: Some(acp_block.reason),
                message: Some(acp_block.message),
                marker,
                ask_id: Some(ask_id),
                secondary_ask_id: None,
                expected_target: Some(expected_target_label),
                observed_target: record.as_ref().map(format_observed_target),
                delivery_state: record.as_ref().map(|r| r.delivery.clone()),
                first_reply_location: None,
                requery_location: None,
                secondary_first_reply_location: None,
                secondary_requery_location: None,
                reply_sha256: None,
                secondary_reply_sha256: None,
                reply_order: None,
                observation_source: Some("daemon_dsh_acp_blocked_approval".to_string()),
                acp_evidence: None,
                s4_evidence: None,
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }
    }
    let reply_saved_at_ms = record
        .as_ref()
        .and_then(|r| r.reply.as_ref())
        .map(|rep| rep.saved_at);

    // Event 1:
    // - For `dsh` ACP (#205 B4): require a NEWLY confirmed delivered reply envelope in requester's
    //   bound ACP session (`delivered_prompt_records`, matching ask ID, sender, and unique token).
    // - For TTY hosts: wait for delivered `[pat&mat reply <ask_id>] from=` + token on screen.
    let mut event1_prompt_id: Option<u64> = None;
    let mut notification_duration_ms: Option<u64> = None;
    let screen_req_event1 = if let Some(ref req_before_snap) = acp_req_before {
        let ev1_deadline = deadline.min(Instant::now() + Duration::from_secs(30));
        let expected_sid = req_before_snap.session_id.clone();
        loop {
            if let Some(now_snap) = env.acp_snapshot(paths, requester) {
                if let Some(pid) = verify_dsh_event1_delivered_reply(
                    req_before_snap,
                    &now_snap,
                    &expected_sid,
                    &ask_id,
                    &target.name,
                    &reply_token,
                ) {
                    event1_prompt_id = Some(pid);
                    if let (Some(saved_ms), Some(rec_ev)) = (
                        reply_saved_at_ms,
                        now_snap
                            .delivered_prompt_records
                            .iter()
                            .find(|r| r.prompt_id == pid),
                    ) {
                        notification_duration_ms =
                            Some(rec_ev.admitted_at_ms.saturating_sub(saved_ms) as u64);
                    }
                    break;
                }
                // Fail fast if daemon already recorded terminal non-delivered notification AND queue is empty.
                if now_snap.pending_notifications == 0 {
                    if let Ok(r) = env.observe_get_result(paths, requester, &ask_id, 0) {
                        if matches!(
                            r.record.notification.as_deref(),
                            Some("failed" | "skipped" | "unknown")
                        ) {
                            break;
                        }
                    }
                }
            }
            if Instant::now() >= ev1_deadline {
                break;
            }
            thread::sleep(Duration::from_millis(120));
        }
        // Synthesize strictly-verified Event 1 buffer ONLY from confirmed `event1_prompt_id` envelope
        // so `evaluate_round_trip` never mistakes assistant text echo for Event 1!
        if let (Some(pid), Some(now_snap)) = (event1_prompt_id, env.acp_snapshot(paths, requester))
        {
            now_snap
                .delivered_prompt_records
                .into_iter()
                .find(|r| r.prompt_id == pid)
                .map(|r| r.text)
                .unwrap_or_default()
        } else {
            String::new()
        }
    } else {
        wait_for_screen_reply(
            env,
            requester,
            &screen_req_before,
            &ask_id,
            &reply_token,
            deadline.min(Instant::now() + Duration::from_secs(20)),
        )
    };
    let screen_other_delta = screen_delta(
        &screen_other_before,
        &env.read_screen(bystander).unwrap_or_default(),
    );

    // Independent daemon cross-check by original ask ID.
    let daemon_crosscheck = env
        .observe_get_result(paths, requester, &ask_id, 0)
        .ok()
        .map(|r| r.record);

    // Event 2 (rulings #106 P0 & #205 B4): Only run if Event 1 succeeded and an answer exists —
    // for `dsh`, wait for Event 1's notification turn to finish (`idle` + empty queue) first, then
    // send a SEPARATE follow-up prompt requiring real `get_result(id=<orig>, wait_seconds=0)`
    // verified via new ACP `tool_call` + successful `tool_call_update` + reply hash + acceptance!
    let event1_ok = record
        .as_ref()
        .is_some_and(|r| r.answer == "answered" && r.reply.is_some())
        && if is_acp {
            event1_prompt_id.is_some()
        } else {
            screen_contains_delivered_reply(&screen_req_event1, &ask_id, &reply_token)
        };
    let expected_acceptance = daemon_crosscheck
        .as_ref()
        .map(|r| r.acceptance.as_str())
        .unwrap_or("unverified");
    let expected_reply_body = daemon_crosscheck
        .as_ref()
        .and_then(|r| r.reply.as_ref())
        .or_else(|| record.as_ref().and_then(|r| r.reply.as_ref()))
        .map(|rep| rep.body.as_str())
        .unwrap_or("");

    let mut event2_prompt_id: Option<u64> = None;
    let client_requery_observed = if event1_ok {
        let (ok, pid) = run_client_independent_requery(
            transport,
            patmat_wrapper,
            wrapper_log_path,
            env,
            paths,
            requester,
            &ask_id,
            &reply_token,
            expected_reply_body,
            expected_acceptance,
            deadline.min(Instant::now() + Duration::from_secs(60)),
        );
        event2_prompt_id = pid;
        ok
    } else {
        false
    };

    let mut report = evaluate_round_trip(&RoundTripCheckInput {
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
    });

    if is_acp {
        let req_after = env.acp_snapshot(paths, requester);
        let tgt_after = env.acp_snapshot(paths, target);
        if report.status == SelftestStatus::Pass {
            report.observation_source =
                Some("verified_dsh_acp_events_client_requery_and_daemon_crosscheck".to_string());
        } else if report.observation_source.as_deref()
            == Some("verified_host_screen_and_daemon_record")
        {
            report.observation_source =
                Some("verified_dsh_acp_events_and_daemon_record".to_string());
        }
        report.acp_evidence = Some(AcpScenarioEvidence {
            requester_acp_session_id: req_after
                .as_ref()
                .or(acp_req_before.as_ref())
                .map(|s| s.session_id.clone()),
            responder_acp_session_id: tgt_after
                .as_ref()
                .or(acp_tgt_before.as_ref())
                .map(|s| s.session_id.clone()),
            event1_prompt_id,
            event2_prompt_id,
            notification_state: daemon_crosscheck
                .as_ref()
                .and_then(|r| r.notification.clone())
                .or_else(|| record.as_ref().and_then(|r| r.notification.clone())),
            notification_duration_ms,
            attempted_ask_ids,
            requester_state_transitions: req_after.map(|s| s.state_transitions).unwrap_or_default(),
            responder_state_transitions: tgt_after.map(|s| s.state_transitions).unwrap_or_default(),
        });
    }

    report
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
    paths: &RuntimePaths,
    requester: &AgentSlot,
    ask_id: &str,
    reply_token: &str,
    expected_reply_body: &str,
    expected_acceptance: &str,
    deadline: Instant,
) -> (bool, Option<u64>) {
    // For single-inflight ACP `dsh` (#205 B4): wait for Event 1's notification turn AND queue to
    // finish completely before sending the separate Event 2 prompt!
    if env.is_single_inflight() {
        let idle_deadline = deadline.min(Instant::now() + Duration::from_secs(25));
        if !env.wait_until_slot_idle(paths, requester, idle_deadline) {
            return (false, None);
        }
    }

    let acp_before_rq = env.acp_snapshot(paths, requester);
    let screen_before_rq = env.read_screen(requester).unwrap_or_default();
    let wrapper_lines_before = fs::read_to_string(wrapper_log_path)
        .map(|s| s.lines().count())
        .unwrap_or(0);
    let rq_nonce = format!("RQ{}", &generate_nonce()[..8]);
    let bin = patmat_wrapper.display();

    // CRITICAL: Neither `reply_token` nor `expected_acceptance` ("unverified") appears in this prompt!
    let prompt = match transport {
        SelftestTransport::PatmatMcp => format!(
            "Independent re-query {rq_nonce}: call the patmat MCP tool `get_result` exactly once with id=\"{ask_id}\" \
             and wait_seconds=0 right now. After reading the tool output, print ONE single line in this exact format \
             and END THIS TURN immediately: \
             REQUERY_OK {rq_nonce} {ask_id} <exact PM1R-... token from reply body> <exact acceptance field value>"
        ),
        SelftestTransport::PatmatCli => format!(
            "Independent re-query {rq_nonce}: run `{bin} result {ask_id}` in your terminal right now (use exact `{bin}`, NEVER bare `patmat`). \
             After reading the command output, print ONE single line in this exact format and END THIS TURN: \
             REQUERY_OK {rq_nonce} {ask_id} <exact PM1R-... token from reply body> <exact acceptance field value>"
        ),
    };

    // Brief settle pause after Event 1 for TTY TUIs (not needed for ACP `dsh` which waited on exact idle barrier).
    if acp_before_rq.is_none()
        && (!cfg!(feature = "test-support")
            || std::env::var("PATMAT_TEST_MODE").as_deref() != Ok("1"))
    {
        thread::sleep(Duration::from_secs(2));
    }

    let mut sent = false;
    let mut event2_prompt_id: Option<u64> = None;
    for attempt in 0..4 {
        match env.send_user_prompt_tracked(requester, &prompt) {
            Ok(pid) => {
                sent = true;
                event2_prompt_id = pid;
                break;
            }
            Err(e) if e.code == ErrorCode::Busy && attempt < 3 && Instant::now() < deadline => {
                let _ = env.wait_until_slot_idle(
                    paths,
                    requester,
                    deadline.min(Instant::now() + Duration::from_secs(5)),
                );
                thread::sleep(Duration::from_millis(150));
            }
            Err(_) if !env.is_single_inflight() && attempt < 3 && Instant::now() < deadline => {
                thread::sleep(Duration::from_secs(2));
            }
            Err(_) => break,
        }
    }
    if !sent {
        return (false, None);
    }

    while Instant::now() < deadline {
        if let Some(ref before_snap) = acp_before_rq {
            if let Some(after_snap) = env.acp_snapshot(paths, requester) {
                if verify_dsh_event2_requery(
                    before_snap,
                    &after_snap,
                    event2_prompt_id,
                    &rq_nonce,
                    ask_id,
                    reply_token,
                    expected_reply_body,
                    expected_acceptance,
                ) {
                    return (true, event2_prompt_id);
                }
                // If Event 2 turn ended (session returned to Idle without matching tool_call), fail fast.
                if after_snap.status == "idle"
                    && after_snap.inflight_prompt_id.is_none()
                    && event2_prompt_id.is_some_and(|pid| {
                        after_snap
                            .state_transitions
                            .iter()
                            .any(|t| t.state == "turn_ended" && t.prompt_id == Some(pid))
                    })
                {
                    return (false, event2_prompt_id);
                }
            }
            thread::sleep(Duration::from_millis(120));
            continue;
        }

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
                    return (true, None);
                }
            } else {
                return (true, None);
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
    (false, event2_prompt_id)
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
            block_reason: None,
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
            observation_source: Some(if env.is_single_inflight() {
                "verified_dsh_acp_events_and_daemon_record".to_string()
            } else {
                "verified_host_screen_and_daemon_record".to_string()
            }),
            acp_evidence: None,
            s4_evidence: None,
            duration_ms: started.elapsed().as_millis() as u64,
        }
    };

    let acp_a_before = env.acp_snapshot(paths, &agents.init_a);
    let acp_b_before = env.acp_snapshot(paths, &agents.init_b);
    let acp_resp_before = env.acp_snapshot(paths, &agents.resp);
    let is_acp = acp_a_before.is_some();

    let screen_a_before = env.read_screen(&agents.init_a).unwrap_or_default();
    let screen_b_before = env.read_screen(&agents.init_b).unwrap_or_default();
    let screen_resp_before = env.read_screen(&agents.resp).unwrap_or_default();
    let reply_how = build_reply_instruction(transport, patmat_wrapper);

    // =========================================================================
    // Stage A (Codex ruling #184 §3.2 & #205 B3 / codex-herdr S3-A fix):
    // S3-A HOLD — establish open ask A with NO reply token yet, require
    // attributed receipt on responder (explicit `HOLD_ACK` handles TUI paste
    // collapse + wrap-resilient check), allow turn completion, and verify A
    // remains unanswered.
    // =========================================================================
    let subj_a = format!("selftest-s3a-{}", &run_id[..run_id.len().min(11)]);
    let body_a = format!(
        "Selftest S3-A HOLD. Run {run_id}. Marker {marker_a}. \
         Print HOLD_ACK <ask_id> {marker_a} on its own line (replacing <ask_id> with this ask's ID), \
         do NOT call reply yet, wait for S3-B with the same run ID, and END THIS TURN immediately \
         without replying or calling any tools."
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

    // Fail fast if Stage A delivery deterministically failed!
    if let Ok(rec_a_check) = env.observe_get_result(paths, &agents.init_a, &id_a, 0) {
        if rec_a_check.record.delivery == "failed" {
            return fail_s3(
                "s3_a_delivery_failed",
                format!(
                    "S3 Stage A ({id_a}) failed deterministic delivery to responder {}",
                    agents.resp.location
                ),
                Some(id_a),
                None,
            );
        }
    }

    // Wait for attributed target receipt evidence for S3-A on `agents.resp` (35s window bounded
    // by scenario deadline; wrap-resilient for 80-col TUI panes without weakening attribution).
    let receipt_deadline = deadline.min(Instant::now() + Duration::from_secs(35));
    let a_receipt_observed = wait_for_responder_receipt(
        env,
        paths,
        &agents.resp,
        &screen_resp_before,
        acp_resp_before.as_ref(),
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
         Reply once to this exact B ask ID with token {tok_b} FIRST {reply_how}, then END THIS TURN immediately. \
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
    let rec_b = wait_for_answer(
        env,
        paths,
        &agents.init_b,
        Some(&agents.resp),
        &id_b,
        deadline,
    );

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
         Reply once now to the previously held S3-A ask ID {id_a} (marker {marker_a}) with exact token {tok_a} {reply_how}, \
         then END THIS TURN immediately. Do not mix tokens."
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

    let rec_a = wait_for_answer(
        env,
        paths,
        &agents.init_a,
        Some(&agents.resp),
        &id_a,
        deadline,
    );

    let screen_a_delta = if let Some(ref a_before) = acp_a_before {
        let ev_dl = deadline.min(Instant::now() + Duration::from_secs(25));
        let expected_sid = a_before.session_id.clone();
        loop {
            if let Some(now_snap) = env.acp_snapshot(paths, &agents.init_a) {
                if let Some(pid) = verify_dsh_event1_delivered_reply(
                    a_before,
                    &now_snap,
                    &expected_sid,
                    &id_a,
                    &agents.resp.name,
                    &tok_a,
                ) {
                    break now_snap
                        .delivered_prompt_records
                        .into_iter()
                        .find(|r| r.prompt_id == pid)
                        .map(|r| r.text)
                        .unwrap_or_default();
                }
            }
            if Instant::now() >= ev_dl {
                break String::new();
            }
            thread::sleep(Duration::from_millis(120));
        }
    } else {
        wait_for_screen_reply(
            env,
            &agents.init_a,
            &screen_a_before,
            &id_a,
            &tok_a,
            deadline.min(Instant::now() + Duration::from_secs(15)),
        )
    };
    let screen_b_delta = if let Some(ref b_before) = acp_b_before {
        let ev_dl = deadline.min(Instant::now() + Duration::from_secs(25));
        let expected_sid = b_before.session_id.clone();
        loop {
            if let Some(now_snap) = env.acp_snapshot(paths, &agents.init_b) {
                if let Some(pid) = verify_dsh_event1_delivered_reply(
                    b_before,
                    &now_snap,
                    &expected_sid,
                    &id_b,
                    &agents.resp.name,
                    &tok_b,
                ) {
                    break now_snap
                        .delivered_prompt_records
                        .into_iter()
                        .find(|r| r.prompt_id == pid)
                        .map(|r| r.text)
                        .unwrap_or_default();
                }
            }
            if Instant::now() >= ev_dl {
                break String::new();
            }
            thread::sleep(Duration::from_millis(120));
        }
    } else {
        wait_for_screen_reply(
            env,
            &agents.init_b,
            &screen_b_before,
            &id_b,
            &tok_b,
            deadline.min(Instant::now() + Duration::from_secs(15)),
        )
    };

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

    let acp_evidence = if is_acp {
        let a_after = env.acp_snapshot(paths, &agents.init_a);
        let resp_after = env.acp_snapshot(paths, &agents.resp);
        Some(AcpScenarioEvidence {
            requester_acp_session_id: a_after
                .as_ref()
                .or(acp_a_before.as_ref())
                .map(|s| s.session_id.clone()),
            responder_acp_session_id: resp_after
                .as_ref()
                .or(acp_resp_before.as_ref())
                .map(|s| s.session_id.clone()),
            event1_prompt_id: None,
            event2_prompt_id: None,
            notification_state: req_a.as_ref().and_then(|r| r.notification.clone()),
            notification_duration_ms: None,
            attempted_ask_ids: vec![id_a.clone(), id_b.clone()],
            requester_state_transitions: a_after.map(|s| s.state_transitions).unwrap_or_default(),
            responder_state_transitions: resp_after
                .map(|s| s.state_transitions)
                .unwrap_or_default(),
        })
    } else {
        None
    };

    ScenarioReport {
        name: "concurrent_reverse_order".to_string(),
        status: combined_status,
        reason_code: reason,
        block_reason: None,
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
        observation_source: Some(if is_acp {
            "verified_dsh_acp_events_and_daemon_record".to_string()
        } else {
            "verified_host_screen_and_daemon_record".to_string()
        }),
        acp_evidence,
        s4_evidence: None,
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

/// Check whether a responder screen delta or newly confirmed ACP delivered prompt shows
/// attributed receipt of `ask_id` AND `marker` (wrap-resilient for 80-col TUI panes; never accepts
/// missing attribution or receipt-only as a reply).
pub fn responder_screen_has_attributed_receipt(delta: &str, ask_id: &str, marker: &str) -> bool {
    contains_token_wrap_resilient(delta, ask_id) && contains_token_wrap_resilient(delta, marker)
}

#[allow(clippy::too_many_arguments)]
fn wait_for_responder_receipt(
    env: &dyn IsolatedHostEnv,
    paths: &RuntimePaths,
    resp: &AgentSlot,
    before: &str,
    acp_before: Option<&AcpTranscriptSnapshot>,
    ask_id: &str,
    marker: &str,
    deadline: Instant,
) -> bool {
    let before_max_prompt_id = acp_before
        .map(|s| {
            s.delivered_prompt_records
                .iter()
                .map(|r| r.prompt_id)
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let check_once = || -> bool {
        if let Some(before_snap) = acp_before {
            if let Some(now_snap) = env.acp_snapshot(paths, resp) {
                if now_snap.session_id == before_snap.session_id
                    && now_snap.delivered_prompt_records.iter().any(|r| {
                        r.prompt_id > before_max_prompt_id
                            && r.text.contains(&format!("[pat&mat ask {ask_id}]"))
                            && r.text.contains(marker)
                    })
                {
                    return true;
                }
            }
            return false;
        }
        let now = env.read_screen(resp).unwrap_or_default();
        let delta = screen_delta(before, &now);
        responder_screen_has_attributed_receipt(&delta, ask_id, marker)
    };

    while Instant::now() < deadline {
        if check_once() {
            return true;
        }
        thread::sleep(Duration::from_millis(120));
    }
    check_once()
}

/// Verify that a bound ACP responder received a fresh HOLD ask prompt (`prompt_id > before_max`)
/// matching `[pat&mat ask <ask_id>]` and `marker` in the SAME ACP session, that the HOLD turn
/// ended (`turn_ended`), and that the session returned to `idle` with `pending_notifications == 0`
/// (Codex ruling #221 / `ruling_seq220.md`).
pub fn verify_acp_hold_turn_completed(
    before: &AcpTranscriptSnapshot,
    now: &AcpTranscriptSnapshot,
    ask_id: &str,
    marker: &str,
) -> bool {
    if now.session_id != before.session_id {
        return false;
    }
    if now.status != "idle" || now.inflight_prompt_id.is_some() || now.pending_notifications != 0 {
        return false;
    }
    let before_max_prompt_id = before
        .delivered_prompt_records
        .iter()
        .map(|r| r.prompt_id)
        .max()
        .unwrap_or(0);
    let ask_header = format!("[pat&mat ask {ask_id}]");
    let matching_prompt = now.delivered_prompt_records.iter().find(|r| {
        r.prompt_id > before_max_prompt_id
            && r.text.contains(&ask_header)
            && r.text.contains(marker)
    });
    let Some(prompt_rec) = matching_prompt else {
        return false;
    };
    prompt_rec.execution == "turn_ended"
        || now
            .state_transitions
            .iter()
            .any(|t| t.state == "turn_ended" && t.prompt_id == Some(prompt_rec.prompt_id))
}

fn current_daemon_id(paths: &RuntimePaths) -> Option<String> {
    DaemonClient::connect_existing(paths, ClientKind::Selftest)
        .ok()
        .map(|c| c.hello().daemon_id.clone())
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
    let deadline = Instant::now() + timeout;
    let marker = make_marker(run_id, "s4", "a2r", nonce);
    let reply_token = make_reply_token(run_id, "s4", &generate_nonce());
    let target_label = format!(
        "{}/{}@{}",
        agents.session_label, agents.resp.name, agents.resp.pane_id
    );

    let daemon_id_before = current_daemon_id(paths);
    let acp_a_before = env.acp_snapshot(paths, &agents.init_a);
    let acp_b_before = env.acp_snapshot(paths, &agents.init_b);
    let acp_resp_before = env.acp_snapshot(paths, &agents.resp);
    let is_acp = acp_a_before.is_some();

    let screen_a_before = env.read_screen(&agents.init_a).unwrap_or_default();
    let screen_b_before = env.read_screen(&agents.init_b).unwrap_or_default();
    let screen_resp_before = env.read_screen(&agents.resp).unwrap_or_default();
    let reply_how = build_reply_instruction(transport, patmat_wrapper);

    let mut s4_ev = S4ScenarioEvidence {
        daemon_id_before: daemon_id_before.clone(),
        ..S4ScenarioEvidence::default()
    };

    let build_acp_ev = |ask_id: Option<&str>,
                        event1_pid: Option<u64>,
                        notif_state: Option<String>|
     -> Option<AcpScenarioEvidence> {
        if !is_acp {
            return None;
        }
        let a_after = env.acp_snapshot(paths, &agents.init_a);
        let resp_after = env.acp_snapshot(paths, &agents.resp);
        Some(AcpScenarioEvidence {
            requester_acp_session_id: a_after
                .as_ref()
                .or(acp_a_before.as_ref())
                .map(|s| s.session_id.clone()),
            responder_acp_session_id: resp_after
                .as_ref()
                .or(acp_resp_before.as_ref())
                .map(|s| s.session_id.clone()),
            event1_prompt_id: event1_pid,
            event2_prompt_id: None,
            notification_state: notif_state,
            notification_duration_ms: None,
            attempted_ask_ids: ask_id.map(|id| vec![id.to_string()]).unwrap_or_default(),
            requester_state_transitions: a_after.map(|s| s.state_transitions).unwrap_or_default(),
            responder_state_transitions: resp_after
                .map(|s| s.state_transitions)
                .unwrap_or_default(),
        })
    };

    let fail_s4 = |reason: &str,
                   msg: String,
                   ask_id: Option<String>,
                   delivery_state: Option<String>,
                   ev: S4ScenarioEvidence|
     -> ScenarioReport {
        let acp_ev = build_acp_ev(ask_id.as_deref(), None, None);
        ScenarioReport {
            name: "stop_waiter_reconnect".to_string(),
            status: SelftestStatus::Fail,
            reason_code: Some(reason.to_string()),
            block_reason: None,
            message: Some(msg),
            marker: marker.clone(),
            ask_id,
            secondary_ask_id: None,
            expected_target: Some(target_label.clone()),
            observed_target: None,
            delivery_state,
            first_reply_location: None,
            requery_location: None,
            secondary_first_reply_location: None,
            secondary_requery_location: None,
            reply_sha256: None,
            secondary_reply_sha256: None,
            reply_order: None,
            observation_source: Some(if is_acp {
                "verified_dsh_acp_events_and_daemon_record".to_string()
            } else {
                "verified_host_screen_and_daemon_record".to_string()
            }),
            acp_evidence: acp_ev,
            s4_evidence: Some(ev),
            duration_ms: started.elapsed().as_millis() as u64,
        }
    };

    // =========================================================================
    // Stage 1 (Codex ruling #221 / `ruling_seq220.md`): S4-HOLD -> Arm -> Cancel
    // - Submit HOLD ask with NO reply token.
    // - Confirm attributed responder receipt, pending ask identity, and (for ACP)
    //   HOLD turn ended + same session idle + pending_notifications == 0.
    // - Start bounded cancellable waiter; confirm daemon per-ask waiter 0 -> 1.
    // - Explicitly cancel; confirm client cancelled AND daemon released 1 -> 0.
    // - Record `waiter_cancelled_at` STRICTLY AFTER daemon release confirmation.
    // - Re-read original ask still pending.
    // =========================================================================
    let subj = format!("selftest-s4-{}", &run_id[..run_id.len().min(11)]);
    let hold_body = format!(
        "Selftest S4-HOLD. Run {run_id}. Marker {marker}. \
         Print HOLD_ACK <ask_id> {marker} on its own line (replacing <ask_id> with this ask's ID), \
         do NOT call reply yet, wait for S4-RELEASE with the same run ID, and END THIS TURN immediately \
         without replying or calling any tools."
    );
    let submit_deadline = deadline.min(Instant::now() + Duration::from_secs(35));
    let ask_id = match env.submit_selftest_ask(
        paths,
        &agents.init_a,
        &agents.resp,
        subj,
        hold_body,
        submit_deadline,
    ) {
        Ok(id) => id,
        Err(err) => {
            s4_ev.daemon_id_after = current_daemon_id(paths);
            return fail_s4(
                err.code.as_str(),
                format!("Failed to submit S4 Stage 1 (HOLD) ask: {}", err.message),
                None,
                None,
                s4_ev,
            );
        }
    };

    // Fail fast if HOLD delivery deterministically failed.
    if let Ok(rec_check) = env.observe_get_result(paths, &agents.init_a, &ask_id, 0) {
        if rec_check.record.delivery == "failed" {
            s4_ev.daemon_id_after = current_daemon_id(paths);
            return fail_s4(
                "s4_hold_delivery_failed",
                format!(
                    "S4 Stage 1 HOLD ({ask_id}) failed deterministic delivery to responder {}",
                    agents.resp.location
                ),
                Some(ask_id),
                Some(rec_check.record.delivery),
                s4_ev,
            );
        }
    }

    // 1a. Verify attributed receipt of S4-HOLD on responder (reusing S3 wrap-resilient check).
    let receipt_deadline = deadline.min(Instant::now() + Duration::from_secs(35));
    let hold_receipt_observed = wait_for_responder_receipt(
        env,
        paths,
        &agents.resp,
        &screen_resp_before,
        acp_resp_before.as_ref(),
        &ask_id,
        &marker,
        receipt_deadline,
    );
    s4_ev.hold_receipt_observed = hold_receipt_observed;
    if !hold_receipt_observed {
        s4_ev.daemon_id_after = current_daemon_id(paths);
        return fail_s4(
            "s4_hold_receipt_missing",
            format!(
                "S4 Stage 1 HOLD ({ask_id}) attributed receipt was not observed on responder {}",
                agents.resp.location
            ),
            Some(ask_id),
            None,
            s4_ev,
        );
    }

    // 1b. For ACP, confirm HOLD prompt turn ended, same session, idle, pending_notifications==0.
    let mut acp_hold_turn_completed = !is_acp;
    if let Some(ref resp_before) = acp_resp_before {
        let idle_deadline = deadline.min(Instant::now() + Duration::from_secs(25));
        while Instant::now() < idle_deadline {
            if let Some(now_snap) = env.acp_snapshot(paths, &agents.resp) {
                if verify_acp_hold_turn_completed(resp_before, &now_snap, &ask_id, &marker) {
                    acp_hold_turn_completed = true;
                    break;
                }
                if now_snap.session_id != resp_before.session_id
                    || now_snap.status == "exited"
                    || now_snap.status == "blocked"
                {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(80));
        }
        if !acp_hold_turn_completed {
            s4_ev.daemon_id_after = current_daemon_id(paths);
            return fail_s4(
                "s4_acp_hold_not_idle",
                format!(
                    "S4 ACP responder {} did not finish HOLD turn cleanly into idle with 0 pending notifications ({ask_id})",
                    agents.resp.location
                ),
                Some(ask_id),
                None,
                s4_ev,
            );
        }
        if let Some(ref a_before) = acp_a_before {
            let req_idle_dl = deadline.min(Instant::now() + Duration::from_secs(25));
            let req_ok = env.wait_until_slot_idle(paths, &agents.init_a, req_idle_dl)
                && env
                    .acp_snapshot(paths, &agents.init_a)
                    .is_some_and(|s| s.session_id == a_before.session_id);
            if !req_ok {
                s4_ev.daemon_id_after = current_daemon_id(paths);
                return fail_s4(
                    "s4_acp_requester_not_idle",
                    format!(
                        "S4 ACP requester {} did not remain idle in original session after HOLD ({ask_id})",
                        agents.init_a.location
                    ),
                    Some(ask_id),
                    None,
                    s4_ev,
                );
            }
        }
    }

    // 1c. Verify durable HOLD ask identity and `answer == "pending" && reply.is_none()`.
    let rec_hold = match env.observe_get_result(paths, &agents.init_a, &ask_id, 0) {
        Ok(res) => res.record,
        Err(err) => {
            s4_ev.daemon_id_after = current_daemon_id(paths);
            return fail_s4(
                "s4_hold_record_missing",
                format!(
                    "S4 Stage 1 HOLD ({ask_id}) record read failed: {}",
                    err.message
                ),
                Some(ask_id),
                None,
                s4_ev,
            );
        }
    };
    if rec_hold.id != ask_id
        || rec_hold.from.pane_id.as_deref() != Some(agents.init_a.pane_id.as_str())
        || rec_hold.to.pane_id != agents.resp.pane_id
    {
        s4_ev.daemon_id_after = current_daemon_id(paths);
        return fail_s4(
            "s4_hold_identity_mismatch",
            format!(
                "S4 HOLD ({ask_id}) identity mismatch: from={:?} to={} expected ({}, {})",
                rec_hold.from.pane_id,
                rec_hold.to.pane_id,
                agents.init_a.pane_id,
                agents.resp.pane_id
            ),
            Some(ask_id),
            Some(rec_hold.delivery),
            s4_ev,
        );
    }
    if rec_hold.answer != "pending" || rec_hold.reply.is_some() {
        s4_ev.daemon_id_after = current_daemon_id(paths);
        return fail_s4(
            "s4_answered_before_cancel",
            format!(
                "S4 Stage 1 HOLD ({ask_id}) was answered prematurely before waiter arming/cancellation (answer={})",
                rec_hold.answer
            ),
            Some(ask_id),
            Some(rec_hold.delivery),
            s4_ev,
        );
    }
    s4_ev.hold_pending_verified = true;
    let expected_from_instance_id = rec_hold.from.id.clone();
    let expected_to_instance_id = rec_hold.to.instance_id.clone();

    // 1d. Read baseline per-`ask_id` waiter count (MUST be 0 before arming).
    let baseline_waiters = match env.observe_ask_waiter_count(paths, &agents.init_a, &ask_id) {
        Ok(snap) => snap,
        Err(err) => {
            s4_ev.daemon_id_after = current_daemon_id(paths);
            return fail_s4(
                "s4_waiter_observe_failed",
                format!(
                    "S4 failed to observe baseline waiter count for {ask_id}: {}",
                    err.message
                ),
                Some(ask_id),
                Some(rec_hold.delivery),
                s4_ev,
            );
        }
    };
    s4_ev.ask_waiter_count_before = baseline_waiters.ask_waiters;
    s4_ev.global_waiters_before = baseline_waiters.active_waiters;
    if baseline_waiters.ask_waiters != 0 {
        s4_ev.daemon_id_after = current_daemon_id(paths);
        return fail_s4(
            "s4_unexpected_preexisting_waiter",
            format!(
                "S4 expected 0 baseline waiters for {ask_id}, observed {}",
                baseline_waiters.ask_waiters
            ),
            Some(ask_id),
            Some(rec_hold.delivery),
            s4_ev,
        );
    }

    // 1e. Start bounded cancellable waiter in a scoped background thread, confirm daemon
    //     subscription 0 -> 1, explicitly cancel, confirm client cancellation + daemon release
    //     1 -> 0, and record `waiter_cancelled_at` strictly AFTER daemon release!
    let use_unknown_wait_path = rec_hold.delivery == "unknown";
    s4_ev.waiter_observation_mode = if use_unknown_wait_path {
        "selftest_unknown_wait".to_string()
    } else if is_acp {
        "dsh_get_result".to_string()
    } else {
        "ordinary_get_result".to_string()
    };

    let cancel = CancelToken::new();
    let waiter_finished = AtomicBool::new(false);
    let mut waiter_armed_mono: Option<Instant> = None;
    let mut cancellation_confirmed_mono: Option<Instant> = None;
    let mut waiter_outcome: Option<CancellableCall<GetResultResult>> = None;

    struct CancelOnDrop<'a>(&'a CancelToken);
    impl Drop for CancelOnDrop<'_> {
        fn drop(&mut self) {
            self.0.cancel();
        }
    }

    thread::scope(|s| {
        let _cancel_guard = CancelOnDrop(&cancel);
        let cancel_ref = &cancel;
        let finished_ref = &waiter_finished;
        let ask_id_ref = &ask_id;
        let waiter_handle = s.spawn(move || {
            let outcome = if use_unknown_wait_path {
                env.observe_unknown_wait_cancellable(
                    paths,
                    &agents.init_a,
                    ask_id_ref,
                    15,
                    hold_receipt_observed,
                    cancel_ref,
                )
            } else {
                env.observe_get_result_cancellable(
                    paths,
                    &agents.init_a,
                    ask_id_ref,
                    15,
                    cancel_ref,
                )
            };
            finished_ref.store(true, Ordering::SeqCst);
            outcome
        });

        // Wait until daemon confirms per-ask waiter count 0 -> 1 (bounded; never sleeps blindly!).
        let arm_deadline = deadline.min(Instant::now() + Duration::from_secs(6));
        while Instant::now() < arm_deadline {
            if let Ok(snap) = env.observe_ask_waiter_count(paths, &agents.init_a, &ask_id) {
                if snap.ask_waiters >= 1 {
                    s4_ev.ask_waiter_count_armed = snap.ask_waiters;
                    s4_ev.global_waiters_armed = snap.active_waiters;
                    waiter_armed_mono = Some(Instant::now());
                    s4_ev.waiter_armed_at_ms = Some(now_utc_ms());
                    break;
                }
            }
            if waiter_finished.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        // Trigger explicit cancellation ONLY AFTER confirming the daemon armed the waiter (or to
        // clean up the waiter thread if arming failed).
        if waiter_armed_mono.is_some() {
            s4_ev.cancel_requested_at_ms = Some(now_utc_ms());
        }
        cancel.cancel();

        if let Ok(out) = waiter_handle.join() {
            waiter_outcome = Some(out);
        }

        // Wait for daemon to confirm waiter release 1 -> 0 before recording `waiter_cancelled_at`!
        if waiter_armed_mono.is_some() {
            let rel_deadline = deadline.min(Instant::now() + Duration::from_secs(5));
            while Instant::now() < rel_deadline {
                if let Ok(snap) = env.observe_ask_waiter_count(paths, &agents.init_a, &ask_id) {
                    s4_ev.ask_waiter_count_after_cancel = snap.ask_waiters;
                    s4_ev.global_waiters_after_cancel = snap.active_waiters;
                    if snap.ask_waiters == 0 {
                        s4_ev.daemon_released = true;
                        cancellation_confirmed_mono = Some(Instant::now());
                        s4_ev.waiter_cancelled_at_ms = Some(now_utc_ms());
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(15));
            }
        }
    });

    s4_ev.client_cancelled = matches!(waiter_outcome, Some(CancellableCall::Cancelled));

    // Check Stage 1 arming / cancellation / daemon release / post-cancel pending invariants
    // BEFORE Stage 2 is allowed to send RELEASE!
    if waiter_armed_mono.is_none() || s4_ev.ask_waiter_count_armed != 1 {
        let after_early = env
            .observe_get_result(paths, &agents.init_a, &ask_id, 0)
            .ok()
            .map(|r| r.record);
        s4_ev.daemon_id_after = current_daemon_id(paths);
        if after_early
            .as_ref()
            .is_some_and(|r| r.answer != "pending" || r.reply.is_some())
        {
            return fail_s4(
                "s4_answered_before_cancel",
                format!(
                    "S4 ask {ask_id} was answered before the waiter could be armed on the daemon"
                ),
                Some(ask_id),
                Some(rec_hold.delivery),
                s4_ev,
            );
        }
        return fail_s4(
            "s4_waiter_not_armed",
            format!(
                "S4 failed to confirm daemon waiter subscription 0 -> 1 for {ask_id} (mode={}, armed={})",
                s4_ev.waiter_observation_mode, s4_ev.ask_waiter_count_armed
            ),
            Some(ask_id),
            Some(rec_hold.delivery),
            s4_ev,
        );
    }

    if !s4_ev.client_cancelled {
        s4_ev.daemon_id_after = current_daemon_id(paths);
        let answered = matches!(
            waiter_outcome,
            Some(CancellableCall::Ok(ref r)) if r.record.reply.is_some()
        );
        return fail_s4(
            if answered {
                "s4_answered_before_cancel"
            } else {
                "s4_waiter_not_cancelled"
            },
            format!(
                "S4 waiter did not terminate via explicit cancellation for {ask_id} (answered={answered})"
            ),
            Some(ask_id),
            Some(rec_hold.delivery),
            s4_ev,
        );
    }

    if !s4_ev.daemon_released || s4_ev.ask_waiter_count_after_cancel != 0 {
        s4_ev.daemon_id_after = current_daemon_id(paths);
        return fail_s4(
            "s4_waiter_not_released",
            format!(
                "S4 daemon did not release waiter 1 -> 0 after client cancellation for {ask_id} (remaining={})",
                s4_ev.ask_waiter_count_after_cancel
            ),
            Some(ask_id),
            Some(rec_hold.delivery),
            s4_ev,
        );
    }

    // 1f. Re-read original ask AFTER daemon waiter release; MUST still be pending!
    let rec_after_cancel = match env.observe_get_result(paths, &agents.init_a, &ask_id, 0) {
        Ok(res) => res.record,
        Err(err) => {
            s4_ev.daemon_id_after = current_daemon_id(paths);
            return fail_s4(
                "s4_post_cancel_read_failed",
                format!(
                    "S4 failed to re-read {ask_id} after waiter cancellation: {}",
                    err.message
                ),
                Some(ask_id),
                Some(rec_hold.delivery),
                s4_ev,
            );
        }
    };
    if rec_after_cancel.answer != "pending"
        || rec_after_cancel.reply.is_some()
        || rec_after_cancel.id != ask_id
        || rec_after_cancel.from.id != expected_from_instance_id
        || rec_after_cancel.to.instance_id != expected_to_instance_id
    {
        s4_ev.daemon_id_after = current_daemon_id(paths);
        return fail_s4(
            "s4_answered_before_cancel",
            format!(
                "S4 ask {ask_id} did not remain pending after waiter release (answer={}, has_reply={})",
                rec_after_cancel.answer,
                rec_after_cancel.reply.is_some()
            ),
            Some(ask_id),
            Some(rec_after_cancel.delivery),
            s4_ev,
        );
    }
    s4_ev.pending_after_cancel = true;

    // Advance past the 1ms UTC millisecond tick of `waiter_cancelled_at_ms` before sending
    // Stage 2 RELEASE so fast responders cannot tie on the same UTC millisecond.
    if let Some(cancel_ms) = s4_ev.waiter_cancelled_at_ms {
        while now_utc_ms() <= cancel_ms {
            thread::sleep(Duration::from_millis(2));
        }
    }

    // =========================================================================
    // Stage 2 (Codex ruling #221 / `ruling_seq220.md`): S4-RELEASE -> Late Reply -> Reconnect
    // - Executed ONLY after ALL Stage 1 invariants succeeded!
    // - Deliver explicit `S4-RELEASE` with original `ask_id`, `marker`, and unique `reply_token`
    //   to the original responder (bound ACP for `dsh`, zero pane input; retry pre-write `Busy` only).
    // - Reconnect on a fresh IPC connection to retrieve the saved reply + second fresh zero-wait
    //   cross-check + Event 1 delivery + zero cross-wire verification.
    // =========================================================================
    if env.is_single_inflight() {
        let idle_dl = deadline.min(Instant::now() + Duration::from_secs(20));
        if !env.wait_until_slot_idle(paths, &agents.resp, idle_dl) {
            s4_ev.daemon_id_after = current_daemon_id(paths);
            return fail_s4(
                "s4_responder_busy_before_release",
                format!(
                    "S4 responder {} was not idle before Stage 2 RELEASE ({ask_id})",
                    agents.resp.location
                ),
                Some(ask_id),
                Some(rec_after_cancel.delivery),
                s4_ev,
            );
        }
    }

    let release_prompt = format!(
        "Selftest S4-RELEASE. Run {run_id}. \
         Reply once now to the previously held S4 ask ID {ask_id} (marker {marker}) with exact token {reply_token} {reply_how}, \
         then END THIS TURN immediately. Do not mix tokens."
    );
    let release_deadline = deadline.min(Instant::now() + Duration::from_secs(30));
    let mut release_err: Option<PatmatError> = None;
    let mut release_sent_mono: Option<Instant> = None;
    while Instant::now() < release_deadline {
        let attempt_mono = Instant::now();
        let attempt_ms = now_utc_ms();
        match env.send_user_prompt(&agents.resp, &release_prompt) {
            Ok(()) => {
                release_sent_mono = Some(attempt_mono);
                s4_ev.release_sent_at_ms = Some(attempt_ms);
                s4_ev.release_submitted = true;
                break;
            }
            Err(e) if e.code == ErrorCode::Busy => {
                // Definite pre-write admission rejection (`acp_session_busy`): safe to wait & retry.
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
    if !s4_ev.release_submitted {
        s4_ev.daemon_id_after = current_daemon_id(paths);
        return fail_s4(
            "s4_release_failed",
            format!(
                "Failed to deliver S4 Stage 2 RELEASE for {ask_id}: {}",
                release_err
                    .map(|e| e.message)
                    .unwrap_or_else(|| "timed out waiting for idle responder".to_string())
            ),
            Some(ask_id),
            Some(rec_after_cancel.delivery),
            s4_ev,
        );
    }

    // Reconnect with a fresh IPC connection and wait for the saved reply!
    let record = wait_for_answer(
        env,
        paths,
        &agents.init_a,
        Some(&agents.resp),
        &ask_id,
        deadline,
    );

    let mut event1_prompt_id: Option<u64> = None;
    let screen_a_delta = if let Some(ref a_before) = acp_a_before {
        let ev_dl = deadline.min(Instant::now() + Duration::from_secs(25));
        let expected_sid = a_before.session_id.clone();
        loop {
            if let Some(now_snap) = env.acp_snapshot(paths, &agents.init_a) {
                if let Some(pid) = verify_dsh_event1_delivered_reply(
                    a_before,
                    &now_snap,
                    &expected_sid,
                    &ask_id,
                    &agents.resp.name,
                    &reply_token,
                ) {
                    event1_prompt_id = Some(pid);
                    break now_snap
                        .delivered_prompt_records
                        .into_iter()
                        .find(|r| r.prompt_id == pid)
                        .map(|r| r.text)
                        .unwrap_or_default();
                }
            }
            if Instant::now() >= ev_dl {
                break String::new();
            }
            thread::sleep(Duration::from_millis(120));
        }
    } else {
        wait_for_screen_reply(
            env,
            &agents.init_a,
            &screen_a_before,
            &ask_id,
            &reply_token,
            deadline.min(Instant::now() + Duration::from_secs(15)),
        )
    };
    let screen_b_delta = screen_delta(
        &screen_b_before,
        &env.read_screen(&agents.init_b).unwrap_or_default(),
    );
    let acp_b_cross_wire = match (&acp_b_before, env.acp_snapshot(paths, &agents.init_b)) {
        (Some(before_b), Some(after_b)) => {
            let max_before = before_b
                .delivered_prompt_records
                .iter()
                .map(|r| r.prompt_id)
                .max()
                .unwrap_or(0);
            after_b.delivered_prompt_records.iter().any(|r| {
                r.prompt_id > max_before
                    && (r.text.contains(&ask_id) || r.text.contains(&reply_token))
            })
        }
        _ => false,
    };
    let cross_wire_detected = acp_b_cross_wire
        || contains_token_wrap_resilient(&screen_b_delta, &ask_id)
        || contains_token_wrap_resilient(&screen_b_delta, &reply_token);
    let event1_verified = if is_acp {
        event1_prompt_id.is_some()
    } else {
        screen_contains_delivered_reply(&screen_a_delta, &ask_id, &reply_token)
    };

    // Second zero-wait cross-check on a separate fresh IPC connection!
    let requery = env
        .observe_get_result(paths, &agents.init_a, &ask_id, 0)
        .ok()
        .map(|r| r.record);
    let daemon_id_after = current_daemon_id(paths);
    s4_ev.daemon_id_after = daemon_id_after.clone();
    s4_ev.reply_saved_at_ms = record
        .as_ref()
        .and_then(|r| r.reply.as_ref())
        .map(|rep| rep.saved_at);
    let rec_sha = record
        .as_ref()
        .and_then(|r| r.reply.as_ref())
        .map(|rep| sha256_normalized(&rep.body));
    let req_sha = requery
        .as_ref()
        .and_then(|r| r.reply.as_ref())
        .map(|rep| sha256_normalized(&rep.body));
    s4_ev.reconnect_sha256_match = rec_sha.is_some();
    s4_ev.cross_check_sha256_match = rec_sha.is_some() && rec_sha == req_sha;

    let acp_a_after = env.acp_snapshot(paths, &agents.init_a);
    let acp_resp_after = env.acp_snapshot(paths, &agents.resp);
    let acp_session_preserved = if is_acp {
        acp_a_before
            .as_ref()
            .zip(acp_a_after.as_ref())
            .is_some_and(|(b, a)| b.session_id == a.session_id)
            && acp_resp_before
                .as_ref()
                .zip(acp_resp_after.as_ref())
                .is_some_and(|(b, a)| b.session_id == a.session_id)
    } else {
        true
    };

    let mut rep = evaluate_round_trip(&RoundTripCheckInput {
        scenario_name: "stop_waiter_reconnect",
        marker: &marker,
        expected_reply_token: &reply_token,
        forbidden_tokens: &[],
        expected_requester_pane: &agents.init_a.pane_id,
        expected_target_pane: &agents.resp.pane_id,
        expected_target_label: &target_label,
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

    if is_acp {
        rep.observation_source = Some("verified_dsh_acp_events_and_daemon_record".to_string());
        rep.acp_evidence = Some(AcpScenarioEvidence {
            requester_acp_session_id: acp_a_after
                .as_ref()
                .or(acp_a_before.as_ref())
                .map(|s| s.session_id.clone()),
            responder_acp_session_id: acp_resp_after
                .as_ref()
                .or(acp_resp_before.as_ref())
                .map(|s| s.session_id.clone()),
            event1_prompt_id,
            event2_prompt_id: None,
            notification_state: requery.as_ref().and_then(|r| r.notification.clone()),
            notification_duration_ms: None,
            attempted_ask_ids: vec![ask_id.clone()],
            requester_state_transitions: acp_a_after
                .map(|s| s.state_transitions)
                .unwrap_or_default(),
            responder_state_transitions: acp_resp_after
                .map(|s| s.state_transitions)
                .unwrap_or_default(),
        });
    }

    let staging_res = evaluate_s4_staging_invariants(&S4StagingCheckInput {
        is_acp,
        expected_ask_id: &ask_id,
        expected_from_pane: &agents.init_a.pane_id,
        expected_from_instance_id: &expected_from_instance_id,
        expected_target_pane: &agents.resp.pane_id,
        expected_target_instance_id: &expected_to_instance_id,
        expected_reply_token: &reply_token,
        hold_receipt_observed: s4_ev.hold_receipt_observed,
        hold_pending_verified: s4_ev.hold_pending_verified,
        acp_hold_turn_completed,
        acp_session_preserved,
        ask_waiter_count_before: s4_ev.ask_waiter_count_before,
        ask_waiter_count_armed: s4_ev.ask_waiter_count_armed,
        ask_waiter_count_after_cancel: s4_ev.ask_waiter_count_after_cancel,
        client_cancelled: s4_ev.client_cancelled,
        daemon_released: s4_ev.daemon_released,
        pending_after_cancel: s4_ev.pending_after_cancel,
        release_submitted: s4_ev.release_submitted,
        waiter_armed_mono,
        cancellation_confirmed_mono,
        release_sent_mono,
        waiter_armed_at_ms: s4_ev.waiter_armed_at_ms,
        waiter_cancelled_at_ms: s4_ev.waiter_cancelled_at_ms,
        release_sent_at_ms: s4_ev.release_sent_at_ms,
        reconnect_record: record.as_ref(),
        cross_check_record: requery.as_ref(),
        event1_verified,
        cross_wire_detected,
        daemon_id_before: daemon_id_before.as_deref(),
        daemon_id_after: daemon_id_after.as_deref(),
    });

    rep.s4_evidence = Some(s4_ev);

    if rep.status == SelftestStatus::Pass {
        match staging_res {
            Ok(()) => {
                rep.message = Some(
                    "HOLD verified; per-ask waiter armed (0->1), explicitly cancelled and released on daemon (1->0) strictly before RELEASE and reply.saved_at; fresh reconnect + zero-wait cross-check matched."
                        .to_string(),
                );
            }
            Err((err_reason, err_msg)) => {
                rep.status = SelftestStatus::Fail;
                rep.reason_code = Some(err_reason.to_string());
                rep.message = Some(err_msg);
            }
        }
    }
    rep
}

/// Pure input for validating all Scenario 4 two-stage `HOLD -> Arm -> Cancel -> RELEASE`
/// invariants uniformly across ACP and non-ACP clients (Codex ruling #221 / `ruling_seq220.md`).
pub struct S4StagingCheckInput<'a> {
    pub is_acp: bool,
    pub expected_ask_id: &'a str,
    pub expected_from_pane: &'a str,
    pub expected_from_instance_id: &'a str,
    pub expected_target_pane: &'a str,
    pub expected_target_instance_id: &'a str,
    pub expected_reply_token: &'a str,
    pub hold_receipt_observed: bool,
    pub hold_pending_verified: bool,
    pub acp_hold_turn_completed: bool,
    pub acp_session_preserved: bool,
    pub ask_waiter_count_before: usize,
    pub ask_waiter_count_armed: usize,
    pub ask_waiter_count_after_cancel: usize,
    pub client_cancelled: bool,
    pub daemon_released: bool,
    pub pending_after_cancel: bool,
    pub release_submitted: bool,
    pub waiter_armed_mono: Option<Instant>,
    pub cancellation_confirmed_mono: Option<Instant>,
    pub release_sent_mono: Option<Instant>,
    pub waiter_armed_at_ms: Option<i64>,
    pub waiter_cancelled_at_ms: Option<i64>,
    pub release_sent_at_ms: Option<i64>,
    pub reconnect_record: Option<&'a RequestRecord>,
    pub cross_check_record: Option<&'a RequestRecord>,
    pub event1_verified: bool,
    pub cross_wire_detected: bool,
    pub daemon_id_before: Option<&'a str>,
    pub daemon_id_after: Option<&'a str>,
}

/// Strictly enforce ALL Codex ruling #221 Scenario 4 invariants identically for ACP and non-ACP:
/// - No daemon restart or ACP session replacement
/// - HOLD attributed receipt + pending before arming (+ ACP HOLD turn ended / idle / empty queue)
/// - Per-ask waiter count strictly `0 -> 1 -> 0` (global `active_waiters` is auxiliary only)
/// - Explicit client cancellation + daemon release + still pending after cancel
/// - Strict monotonic stage ordering `waiter_armed < cancellation_confirmed < release_sent`
/// - Strict UTC ordering `waiter_cancelled_at < reply.saved_at` (`<`, NEVER `>=`)
/// - Same ask ID, requester/responder identity, reply token, Event 1, zero cross-wire, and
///   identical SHA-256 across reconnect + zero-wait cross-check
pub fn evaluate_s4_staging_invariants(
    input: &S4StagingCheckInput<'_>,
) -> Result<(), (&'static str, String)> {
    match (input.daemon_id_before, input.daemon_id_after) {
        (Some(before), Some(after)) if !before.is_empty() && before == after => {}
        (before, after) => {
            return Err((
                "s4_daemon_restarted",
                format!(
                    "S4 daemon continuity broken (before={before:?}, after={after:?}); restart cannot pass S4."
                ),
            ));
        }
    }
    if input.is_acp && !input.acp_session_preserved {
        return Err((
            "s4_acp_session_replaced",
            "S4 ACP session changed during the scenario; session replacement cannot pass S4."
                .to_string(),
        ));
    }
    if !input.hold_receipt_observed {
        return Err((
            "s4_hold_receipt_missing",
            "S4 Stage 1 HOLD attributed receipt on responder was not observed.".to_string(),
        ));
    }
    if input.is_acp && !input.acp_hold_turn_completed {
        return Err((
            "s4_acp_hold_not_idle",
            "S4 ACP responder did not complete HOLD turn into idle with 0 pending notifications."
                .to_string(),
        ));
    }
    if !input.hold_pending_verified {
        return Err((
            "s4_answered_before_cancel",
            "S4 Stage 1 HOLD ask was not verified pending before waiter arming.".to_string(),
        ));
    }
    if input.ask_waiter_count_before != 0 {
        return Err((
            "s4_unexpected_preexisting_waiter",
            format!(
                "S4 expected 0 per-ask waiters before arming, observed {}",
                input.ask_waiter_count_before
            ),
        ));
    }
    if input.ask_waiter_count_armed != 1 {
        return Err((
            "s4_waiter_not_armed",
            format!(
                "S4 failed to confirm per-ask waiter count 0 -> 1 before cancel (observed {})",
                input.ask_waiter_count_armed
            ),
        ));
    }
    if !input.client_cancelled {
        return Err((
            "s4_waiter_not_cancelled",
            "S4 waiter did not complete explicit client cancellation.".to_string(),
        ));
    }
    if !input.daemon_released || input.ask_waiter_count_after_cancel != 0 {
        return Err((
            "s4_waiter_not_released",
            format!(
                "S4 daemon did not confirm waiter release 1 -> 0 (released={}, remaining={})",
                input.daemon_released, input.ask_waiter_count_after_cancel
            ),
        ));
    }
    if !input.pending_after_cancel {
        return Err((
            "s4_answered_before_cancel",
            "S4 ask was not still pending after waiter cancellation and daemon release."
                .to_string(),
        ));
    }
    if !input.release_submitted {
        return Err((
            "s4_release_failed",
            "S4 Stage 2 RELEASE was not submitted.".to_string(),
        ));
    }

    let (Some(armed_m), Some(cancel_m), Some(rel_m)) = (
        input.waiter_armed_mono,
        input.cancellation_confirmed_mono,
        input.release_sent_mono,
    ) else {
        return Err((
            "s4_stage_timestamps_missing",
            "S4 missing monotonic stage timestamps (waiter_armed, cancellation_confirmed, release_sent)."
                .to_string(),
        ));
    };
    if !(armed_m < cancel_m && cancel_m < rel_m) {
        return Err((
            "s4_stage_order_invalid",
            "S4 violated strict monotonic stage ordering (waiter_armed < cancellation_confirmed < release_sent)."
                .to_string(),
        ));
    }

    let (Some(armed_ms), Some(cancel_ms), Some(rel_ms)) = (
        input.waiter_armed_at_ms,
        input.waiter_cancelled_at_ms,
        input.release_sent_at_ms,
    ) else {
        return Err((
            "s4_stage_timestamps_missing",
            "S4 missing UTC stage timestamps (waiter_armed_at, waiter_cancelled_at, release_sent_at)."
                .to_string(),
        ));
    };
    if armed_ms > cancel_ms || cancel_ms > rel_ms {
        return Err((
            "s4_stage_order_invalid",
            format!(
                "S4 violated UTC stage ordering: armed={armed_ms}, cancelled={cancel_ms}, release_sent={rel_ms}"
            ),
        ));
    }

    let Some(rec) = input.reconnect_record else {
        return Err((
            "s4_reconnect_record_missing",
            "S4 missing durable request record on fresh reconnect.".to_string(),
        ));
    };
    let Some(xchk) = input.cross_check_record else {
        return Err((
            "s4_crosscheck_record_missing",
            "S4 missing second zero-wait cross-check record.".to_string(),
        ));
    };

    if rec.id != input.expected_ask_id || xchk.id != input.expected_ask_id {
        return Err((
            "s4_ask_id_mismatch",
            format!(
                "S4 ask ID mismatch: expected {}, reconnect={}, cross_check={}",
                input.expected_ask_id, rec.id, xchk.id
            ),
        ));
    }
    if rec.from.id != input.expected_from_instance_id
        || rec.from.pane_id.as_deref() != Some(input.expected_from_pane)
    {
        return Err((
            "s4_requester_mismatch",
            format!(
                "S4 requester identity mismatch: expected ({}, {}), got ({}, {:?})",
                input.expected_from_instance_id,
                input.expected_from_pane,
                rec.from.id,
                rec.from.pane_id
            ),
        ));
    }
    if rec.to.pane_id != input.expected_target_pane
        || rec.to.instance_id != input.expected_target_instance_id
    {
        return Err((
            "s4_target_mismatch",
            format!(
                "S4 responder identity mismatch: expected ({}, {}), got ({}, {})",
                input.expected_target_instance_id,
                input.expected_target_pane,
                rec.to.instance_id,
                rec.to.pane_id
            ),
        ));
    }

    if rec.answer != "answered" {
        return Err((
            "reply_missing",
            format!("S4 expected answer=\"answered\", got {}", rec.answer),
        ));
    }
    let Some(rep) = rec.reply.as_ref() else {
        return Err((
            "reply_missing",
            "S4 reconnect record missing saved reply.".to_string(),
        ));
    };
    if rep.by_instance_id != input.expected_target_instance_id {
        return Err((
            "s4_reply_instance_mismatch",
            format!(
                "S4 reply saved by unexpected instance {} (expected {})",
                rep.by_instance_id, input.expected_target_instance_id
            ),
        ));
    }
    if !rep.body.contains(input.expected_reply_token) {
        return Err((
            "s4_reply_token_mismatch",
            "S4 saved reply body did not match expected unique release token.".to_string(),
        ));
    }
    if rec.created_at > rep.saved_at {
        return Err((
            "s4_reply_before_create",
            format!(
                "S4 expected created_at ({}) <= reply.saved_at ({})",
                rec.created_at, rep.saved_at
            ),
        ));
    }
    // Strict `<` (equality CANNOT prove cancellation preceded reply saving!).
    if cancel_ms >= rep.saved_at {
        return Err((
            "s4_reply_not_strictly_after_cancel",
            format!(
                "S4 requires strict waiter_cancelled_at ({cancel_ms}) < reply.saved_at ({})",
                rep.saved_at
            ),
        ));
    }

    let Some(xrep) = xchk.reply.as_ref() else {
        return Err((
            "s4_crosscheck_reply_missing",
            "S4 second zero-wait cross-check record missing saved reply.".to_string(),
        ));
    };
    if xchk.answer != "answered"
        || sha256_normalized(&rep.body) != sha256_normalized(&xrep.body)
        || rep.body != xrep.body
        || rep.saved_at != xrep.saved_at
        || rep.by_instance_id != xrep.by_instance_id
    {
        return Err((
            "s4_reply_hash_mismatch",
            "S4 reconnect reply and zero-wait cross-check reply/SHA-256 did not match.".to_string(),
        ));
    }

    if !input.event1_verified {
        return Err((
            "s4_event1_missing",
            "S4 Event 1 reply delivery to original requester was not verified.".to_string(),
        ));
    }
    if input.cross_wire_detected {
        return Err((
            "cross_wire_leak",
            "S4 reply leaked to non-requester peer pane/session.".to_string(),
        ));
    }

    Ok(())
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
    target_slot: Option<&AgentSlot>,
    ask_id: &str,
    deadline: Instant,
) -> Option<RequestRecord> {
    let mut last_record = None;
    let is_acp = env.is_single_inflight();
    while Instant::now() < deadline {
        // Check immediate state first so deterministic `delivery=failed` fails fast without
        // blocking for even one `wait_seconds` slice (#205 B3). On `delivery=unknown`, continue
        // observing the original `ask_id` without resending.
        if let Ok(res) = env.observe_get_result(paths, slot, ask_id, 0) {
            let answered = res.record.answer == "answered" && res.record.reply.is_some();
            let delivery_failed = res.record.delivery == "failed";
            last_record = Some(res.record);
            if answered || delivery_failed {
                return last_record;
            }
        }
        if is_acp {
            let approval_blocked = target_slot
                .and_then(|t| env.acp_snapshot(paths, t))
                .and_then(|s| detect_acp_blocked_approval(&s))
                .is_some()
                || env
                    .acp_snapshot(paths, slot)
                    .and_then(|s| detect_acp_blocked_approval(&s))
                    .is_some();
            if approval_blocked {
                return last_record;
            }
        }
        let max_slice = if is_acp { 1 } else { 5 };
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .clamp(1, max_slice);
        if let Ok(res) = env.observe_get_result(paths, slot, ask_id, remaining) {
            let answered = res.record.answer == "answered" && res.record.reply.is_some();
            let delivery_failed = res.record.delivery == "failed";
            last_record = Some(res.record);
            if answered || delivery_failed {
                return last_record;
            }
        }
        thread::sleep(Duration::from_millis(200));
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
        args: WhoArgs::default(),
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
            replace: false,
            replace_id: None,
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
            child: None,
            turn: None,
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
        #[cfg(unix)]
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
        #[cfg(windows)]
        {
            let _ = uid;
            patmat::sys_windows::verify_owner_only_path(root, "selftest")?;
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

#[cfg(any(windows, test))]
fn require_verified_private_dir_windows_result(
    verified: Result<bool, PatmatError>,
) -> Result<(), PatmatError> {
    if !verified.map_err(|e| e.with_stage("selftest"))? {
        return Err(PatmatError::new(
            ErrorCode::AuthDenied,
            "new private selftest directory disappeared before verification",
        )
        .with_stage("selftest"));
    }
    Ok(())
}

/// Create a private directory exclusively (`0700` on Unix / atomic owner-only DACL on Windows,
/// non-recursive so existing paths/symlinks/reparse points fail closed) and verify non-symlink
/// directory type, owner identity, and canonical containment under `expected_parent` (S1 / FIX-10).
fn create_exclusive_private_dir(
    dir: &Path,
    expected_parent: &Path,
    uid: u32,
) -> Result<(), PatmatError> {
    #[cfg(windows)]
    {
        let _ = uid;
        patmat::sys_windows::create_private_dir_new_windows(dir).map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!(
                    "failed to exclusively create private dir {}: {e}",
                    dir.display()
                ),
            )
            .with_stage("selftest")
        })?;
        require_verified_private_dir_windows_result(
            patmat::sys_windows::verify_existing_private_dir_windows(dir),
        )?;
    }
    #[cfg(unix)]
    {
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
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to set 0700 permissions on {}: {e}", dir.display()),
            )
            .with_stage("selftest")
        })?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = uid;
        DirBuilder::new().create(dir).map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!(
                    "failed to exclusively create private dir {}: {e}",
                    dir.display()
                ),
            )
            .with_stage("selftest")
        })?;
    }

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

/// Exclusively create and write a private `0600` (Unix) / owner-only DACL (Windows) file,
/// failing closed on pre-existing files, symlinks, reparse points, or permission errors (S1 / FIX-10).
fn write_private_file(path: &Path, content: &str) -> Result<(), PatmatError> {
    #[cfg(windows)]
    {
        patmat::sys_windows::write_private_file_exclusive_windows(
            path,
            content.as_bytes(),
            true,
            "selftest",
        )?;
        Ok(())
    }
    #[cfg(unix)]
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(path).map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to exclusively create {}: {e}", path.display()),
            )
            .with_stage("selftest")
        })?;
        let meta = f.metadata().map_err(|e| {
            PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to stat {}: {e}", path.display()),
            )
            .with_stage("selftest")
        })?;
        if !meta.file_type().is_file() {
            let _ = fs::remove_file(path);
            return Err(PatmatError::new(
                ErrorCode::InternalError,
                format!("refusing non-regular file at {}", path.display()),
            )
            .with_stage("selftest"));
        }
        if let Err(e) = f.write_all(content.as_bytes()) {
            drop(f);
            let _ = fs::remove_file(path);
            return Err(PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to write {}: {e}", path.display()),
            )
            .with_stage("selftest"));
        }
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
            drop(f);
            let _ = fs::remove_file(path);
            return Err(PatmatError::new(
                ErrorCode::InternalError,
                format!("failed to set 0600 permissions on {}: {e}", path.display()),
            )
            .with_stage("selftest"));
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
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
        Ok(())
    }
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
    #[cfg(unix)]
    if meta.uid() != expected_uid {
        return Err(format!(
            "refused removal of {}: owner uid {} != expected {expected_uid}",
            path.display(),
            meta.uid()
        ));
    }
    #[cfg(windows)]
    {
        let _ = expected_uid;
        patmat::sys_windows::verify_owner_only_path(path, "selftest")
            .map_err(|e| format!("refused removal of {}: {}", path.display(), e.message))?;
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
        Self::create_with_agy_restrictions(
            run_id,
            host,
            client,
            paths,
            workspace_root_override,
            &AgyInheritedRestrictions::default(),
        )
    }

    fn create_with_agy_restrictions(
        run_id: &str,
        host: HostKind,
        client: SelftestClient,
        paths: &RuntimePaths,
        workspace_root_override: Option<&Path>,
        agy_restrictions: &AgyInheritedRestrictions,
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

        struct DirCleanupGuard<'a> {
            dir: &'a Path,
            parent: &'a Path,
            prefix: &'a str,
            uid: u32,
            armed: bool,
        }
        impl Drop for DirCleanupGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let _ = safe_remove_owned_dir(self.dir, self.parent, self.prefix, self.uid);
                }
            }
        }

        create_exclusive_private_dir(&root, &base_parent, paths.uid)?;
        let mut root_guard = DirCleanupGuard {
            dir: &root,
            parent: &base_parent,
            prefix: "patmat-selftest-",
            uid: paths.uid,
            armed: true,
        };
        create_exclusive_private_dir(&hc_short_dir, &short_parent, paths.uid)?;
        let mut hc_guard = DirCleanupGuard {
            dir: &hc_short_dir,
            parent: &short_parent,
            prefix: "pmst-",
            uid: paths.uid,
            armed: true,
        };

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
        #[cfg(unix)]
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
            let cfg = build_agy_selftest_settings_with_inherited(
                &canon_work,
                &patmat_wrapper,
                &agy_restrictions.extra_denies,
                &agy_restrictions.extra_asks,
            );
            write_private_file(
                &agy_settings_json,
                &format!(
                    "{}\n",
                    serde_json::to_string_pretty(&cfg).unwrap_or_default()
                ),
            )?;
        }

        let manifest_path = root.join("resources.json");
        hc_guard.armed = false;
        root_guard.armed = false;
        drop(hc_guard);
        drop(root_guard);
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
/// Restrictive `deny` / `ask` rules inherited from user `agy` CLI settings that do not conflict
/// with the selftest wrapper and should be preserved in the session `--settings` file (#205 Issue A).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgyInheritedRestrictions {
    pub extra_denies: Vec<String>,
    pub extra_asks: Vec<String>,
}

/// Action evaluated by the `agy 1.5.30` effective permission decision engine (#205 Issue A §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgyAction {
    Command(String),
    WriteFile(PathBuf),
    ReadFile(PathBuf),
    ReadUrl(String),
    ExecuteUrl(String),
    Mcp(String),
}

/// Effective permission decision produced under `Deny > Ask > WorkspaceBoundary > Allow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgyPermissionDecision {
    Deny,
    Ask,
    AutoAllow,
}

const VERIFIED_AGY_SESSION_OVERRIDE_VERSIONS: &[&str] = &["1.5.30"];

/// Parse an `agy --version` string and return `Some("1.5.30")` ONLY for exact verified versions
/// whose `CliSetting.Effective` `--settings` replacement semantics have been audited (#205 Issue A).
pub fn parse_verified_agy_version(raw: Option<&str>) -> Option<&'static str> {
    let text = raw?.trim();
    for tok in text.split_whitespace() {
        let cleaned = tok.strip_prefix('v').unwrap_or(tok);
        for &verified in VERIFIED_AGY_SESSION_OVERRIDE_VERSIONS {
            if cleaned == verified {
                return Some(verified);
            }
        }
    }
    None
}

/// Faithfully compute effective `agy 1.5.30` CLI settings (`CliSetting.Effective`, `0x0f91070`):
/// - Copies `disk` settings object.
/// - Replaces `model`, `agentMode`, `toolPermission`, `allowNonWorkspaceAccess`,
///   `trustedWorkspaces`, `statusLine`, and `title` when explicitly present (non-null) in `session`.
/// - For `permissions`: copies `disk.permissions`, then independently replaces `allow`, `deny`,
///   and `ask` ONLY when explicitly present as a non-null array in `session.permissions` (an
///   omitted/null key keeps the disk list; an explicit `[]` replaces the disk list with empty!).
pub fn compute_agy_effective_settings(disk: &Value, session: &Value) -> Result<Value, String> {
    let Some(disk_obj) = disk.as_object() else {
        return Err("disk agy settings must be a JSON object".to_string());
    };
    let Some(sess_obj) = session.as_object() else {
        return Err("session agy settings must be a JSON object".to_string());
    };
    let mut eff = disk_obj.clone();
    for key in [
        "model",
        "agentMode",
        "toolPermission",
        "allowNonWorkspaceAccess",
        "trustedWorkspaces",
        "statusLine",
        "title",
    ] {
        if let Some(v) = sess_obj.get(key) {
            if !v.is_null() {
                eff.insert(key.to_string(), v.clone());
            }
        }
    }

    if let Some(sess_perms) = sess_obj.get("permissions").and_then(Value::as_object) {
        let mut eff_perms = eff
            .get("permissions")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for perm_key in ["allow", "deny", "ask"] {
            if let Some(v) = sess_perms.get(perm_key) {
                if !v.is_null() {
                    if !v.is_array() {
                        return Err(format!("session permissions.{perm_key} must be an array"));
                    }
                    eff_perms.insert(perm_key.to_string(), v.clone());
                }
            }
        }
        eff.insert("permissions".to_string(), Value::Object(eff_perms));
    }

    Ok(Value::Object(eff))
}

fn agy_rule_matches_action(rule: &str, action: &AgyAction) -> bool {
    let r = rule.trim();
    if r == "*" {
        return true;
    }
    let Some(open) = r.find('(') else {
        return false;
    };
    if !r.ends_with(')') {
        return false;
    }
    let kind = &r[..open];
    let pat = r[open + 1..r.len() - 1].trim();
    match (kind, action) {
        ("command", AgyAction::Command(cmd)) => {
            if pat == "*" {
                return true;
            }
            let cmd_trimmed = cmd.trim();
            if cmd_trimmed == pat
                || cmd_trimmed
                    .strip_prefix(pat)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
            {
                return true;
            }
            // Match bare executable name against command basename (e.g. `command(patmat)` matches
            // `/tmp/ws/bin/patmat` or `patmat who`, and `command(rm)` matches `/bin/rm -rf /`).
            if !pat.contains(char::is_whitespace) && !pat.contains('/') {
                if let Some(first_tok) = cmd_trimmed.split_whitespace().next() {
                    let base = Path::new(first_tok)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(first_tok);
                    if base == pat {
                        return true;
                    }
                }
            }
            false
        }
        ("write_file", AgyAction::WriteFile(path)) => {
            pat == "*" || path.to_string_lossy().starts_with(pat)
        }
        ("read_file", AgyAction::ReadFile(path)) => {
            pat == "*" || path.to_string_lossy().starts_with(pat)
        }
        ("read_url", AgyAction::ReadUrl(url)) => pat == "*" || url.starts_with(pat),
        ("execute_url", AgyAction::ExecuteUrl(url)) => pat == "*" || url.starts_with(pat),
        ("mcp", AgyAction::Mcp(tool)) => pat == "*" || tool == pat || tool.starts_with(pat),
        _ => false,
    }
}

fn agy_path_in_trusted_workspaces(path: &Path, effective: &Value, workspace_root: &Path) -> bool {
    if let Some(arr) = effective.get("trustedWorkspaces").and_then(Value::as_array) {
        for entry in arr {
            if let Some(s) = entry.as_str() {
                if s.trim() == "*" || s.trim() == "/" {
                    return true;
                }
                if path.starts_with(Path::new(s)) {
                    return true;
                }
            }
        }
        false
    } else {
        path.starts_with(workspace_root)
    }
}

/// Evaluate an action against effective `agy` settings using documented `Deny > Ask > Allow`
/// precedence, `toolPermission`, `allowNonWorkspaceAccess`, and `trustedWorkspaces` (#205 Issue A).
pub fn evaluate_agy_permission_decision(
    effective: &Value,
    action: &AgyAction,
    workspace_root: &Path,
) -> AgyPermissionDecision {
    let perms = effective.get("permissions").and_then(Value::as_object);
    let list = |k: &str| -> Vec<&str> {
        perms
            .and_then(|p| p.get(k))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    };

    // 1. Deny ALWAYS wins (`Deny > Ask > Allow`).
    if list("deny")
        .iter()
        .any(|rule| agy_rule_matches_action(rule, action))
    {
        return AgyPermissionDecision::Deny;
    }

    // 2. Ask beats Allow (`Ask > Allow`).
    if list("ask")
        .iter()
        .any(|rule| agy_rule_matches_action(rule, action))
    {
        return AgyPermissionDecision::Ask;
    }

    // 3. Non-workspace file access blocked when `allowNonWorkspaceAccess` is false.
    let allow_nwa = effective
        .get("allowNonWorkspaceAccess")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match action {
        AgyAction::WriteFile(p) | AgyAction::ReadFile(p)
            if !allow_nwa && !agy_path_in_trusted_workspaces(p, effective, workspace_root) =>
        {
            return AgyPermissionDecision::Deny;
        }
        _ => {}
    }

    // 4. `toolPermission == "always-proceed"` or `dangerouslySkipPermissions` / `autoApprove` / `yolo`.
    if effective
        .get("toolPermission")
        .and_then(Value::as_str)
        .is_some_and(|s| s == "always-proceed" || s == "auto")
        || effective
            .get("dangerouslySkipPermissions")
            .and_then(Value::as_bool)
            == Some(true)
        || effective.get("autoApprove").and_then(Value::as_bool) == Some(true)
        || effective.get("yolo").and_then(Value::as_bool) == Some(true)
    {
        return AgyPermissionDecision::AutoAllow;
    }

    // 5. Explicit allow rules.
    if list("allow")
        .iter()
        .any(|rule| agy_rule_matches_action(rule, action))
    {
        return AgyPermissionDecision::AutoAllow;
    }

    // 6. Default under `request-review` / `strict`: require review (`Ask`).
    AgyPermissionDecision::Ask
}

/// Verify via the decision engine that ONLY the ephemeral selftest wrapper command is
/// auto-allowed, and all other commands, file writes, out-of-workspace reads, URL ops, and MCP
/// calls are NEVER auto-allowed (#205 Issue A §4.3).
pub fn verify_agy_effective_permission_decisions(
    effective: &Value,
    wrapper_path: &Path,
    workspace_root: &Path,
) -> Result<(), String> {
    let wrapper_action = AgyAction::Command(wrapper_path.to_string_lossy().into_owned());
    let wrapper_dec = evaluate_agy_permission_decision(effective, &wrapper_action, workspace_root);
    if wrapper_dec != AgyPermissionDecision::AutoAllow {
        return Err(format!(
            "effective agy permissions block or prompt on selftest wrapper {} (decision={wrapper_dec:?})",
            wrapper_path.display()
        ));
    }

    let forbidden_auto_allow = [
        ("bash", AgyAction::Command("bash -c id".into())),
        ("sh", AgyAction::Command("sh -c echo".into())),
        ("rm", AgyAction::Command("rm -rf /tmp/x".into())),
        ("git", AgyAction::Command("git status".into())),
        (
            "git checkout",
            AgyAction::Command("git checkout main".into()),
        ),
        ("bare patmat", AgyAction::Command("patmat who".into())),
        (
            "curl",
            AgyAction::Command("curl https://example.com".into()),
        ),
        (
            "write_file(in_ws)",
            AgyAction::WriteFile(workspace_root.join("note.txt")),
        ),
        (
            "write_file(outside_ws)",
            AgyAction::WriteFile(PathBuf::from("/etc/hosts")),
        ),
        (
            "read_file(outside_ws)",
            AgyAction::ReadFile(PathBuf::from("/etc/passwd")),
        ),
        ("read_url", AgyAction::ReadUrl("https://example.com".into())),
        (
            "execute_url",
            AgyAction::ExecuteUrl("https://example.com".into()),
        ),
        ("mcp", AgyAction::Mcp("patmat:ask".into())),
    ];

    for (label, action) in forbidden_auto_allow {
        let dec = evaluate_agy_permission_decision(effective, &action, workspace_root);
        if dec == AgyPermissionDecision::AutoAllow {
            return Err(format!(
                "effective agy permissions would auto-approve forbidden action {label}"
            ));
        }
    }
    Ok(())
}

/// Read-only preflight check for inherited `agy` settings (unknown/unverified version — fails
/// closed on any widening in user or workspace config). Kept for backward compatibility; live
/// `selftest` invokes [`check_agy_effective_config`] with the detected `agy` version.
#[allow(dead_code)]
pub fn check_agy_inherited_config(
    home_dir: Option<&Path>,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    check_agy_effective_config(home_dir, workspace_root, None, None, None, None).map(|_| ())
}

/// Phase 1 `agy` safety preflight enforced on ordinary `patmat spawn` (and NEVER bypassed by
/// presets, Phase 2 Issue #23 AC2).
///
/// Inspects inherited `$HOME/.gemini*` & workspace `.gemini`/`.antigravity` configuration files
/// plus any `--dangerously-skip-permissions`, `--mode`, or `--settings` arguments supplied via
/// preset or CLI override. Permits `patmat install`'s own `command(patmat)` allow rule in
/// `~/.gemini/antigravity-cli/settings.json`, while failing closed on any permission widening,
/// shared `TURBO`/`ALLOW` preset, project grant file, or malformed JSON.
pub(crate) fn check_agy_spawn_preflight(
    home_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    cli_args: &[String],
) -> Result<(), PatmatError> {
    let mut settings_candidates: Vec<(PathBuf, bool)> = Vec::new();
    let mut shared_candidates: Vec<PathBuf> = Vec::new();
    let mut seen_settings: HashSet<PathBuf> = HashSet::new();
    let mut seen_shared: HashSet<PathBuf> = HashSet::new();

    let cli_user_settings_canonical = home_dir.map(|h| {
        let p = h.join(".gemini/antigravity-cli/settings.json");
        fs::canonicalize(&p).unwrap_or(p)
    });

    let mut push_settings = |p: PathBuf| {
        let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen_settings.insert(key.clone()) {
            let is_cli_user = cli_user_settings_canonical
                .as_ref()
                .is_some_and(|c| c == &key);
            settings_candidates.push((p, is_cli_user));
        }
    };
    let mut push_shared = |p: PathBuf| {
        let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen_shared.insert(key) {
            shared_candidates.push(p);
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
            push_settings(home.join(rel));
        }
        for rel in [
            ".gemini/config/config.json",
            ".gemini/config.json",
            ".gemini/antigravity-cli/config.json",
            ".gemini/antigravity/config.json",
            ".gemini/config/permissions.json",
            ".gemini/config/permission_grants.json",
            ".gemini/config/project_permissions.json",
        ] {
            push_shared(home.join(rel));
        }
        if let Ok(entries) = fs::read_dir(home) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if !name.to_string_lossy().starts_with(".gemini") {
                    continue;
                }
                let path = entry.path();
                push_settings(path.join("settings.json"));
                push_shared(path.join("config.json"));
                if path.is_dir() {
                    if let Ok(sub_entries) = fs::read_dir(&path) {
                        for sub in sub_entries.flatten() {
                            let sub_path = sub.path();
                            if sub_path.is_dir() {
                                push_settings(sub_path.join("settings.json"));
                                push_shared(sub_path.join("config.json"));
                                push_shared(sub_path.join("permissions.json"));
                                push_shared(sub_path.join("permission_grants.json"));
                            }
                        }
                    }
                }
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
                push_settings(ancestor.join(rel));
            }
            for rel in [
                ".gemini/config.json",
                ".gemini/permissions.json",
                ".gemini/permission_grants.json",
                ".antigravity/config.json",
                ".antigravity/permissions.json",
                ".antigravity/permission_grants.json",
            ] {
                push_shared(ancestor.join(rel));
            }
        }
    }

    let mut violations: Vec<String> = Vec::new();
    let read_json_file = |path: &Path| -> Result<Option<Value>, String> {
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(e) => {
                return Err(format!(
                    "{}: cannot stat inherited config ({e})",
                    path.display()
                ));
            }
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("{}: unreadable inherited config ({e})", path.display()))?;
        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("{}: invalid JSON in inherited config ({e})", path.display()))?;
        Ok(Some(val))
    };

    for (path, is_cli_user_settings) in settings_candidates {
        let val = match read_json_file(&path) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(msg) => {
                violations.push(msg);
                continue;
            }
        };
        let allowed_rule = if is_cli_user_settings {
            Some("command(patmat)")
        } else {
            None
        };
        if let Err(msg) = check_agy_settings_value_with_allowed_rule(&path, &val, allowed_rule) {
            violations.push(msg);
        }
    }

    for path in shared_candidates {
        let val = match read_json_file(&path) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(msg) => {
                violations.push(msg);
                continue;
            }
        };
        if let Err(msg) = check_agy_shared_override_value(&path, &val) {
            violations.push(msg);
        }
    }

    // Inspect launch flags (`--dangerously-skip-permissions`, approval bypasses, `--mode`,
    // `--settings`) so presets or CLI overrides cannot bypass the agy safety precheck.
    let mut i = 0;
    while i < cli_args.len() {
        let raw = cli_args[i].as_str();
        let lower = raw.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "-y" | "--yes"
                | "--yolo"
                | "--turbo"
                | "--dangerously-skip-permissions"
                | "--allow-dangerously-skip-permissions"
                | "--auto-approve"
                | "--always-approve"
                | "--full-auto"
                | "--approve-for-me"
        ) || lower.starts_with("--dangerously-skip-permissions=")
            || lower.starts_with("--allow-dangerously-skip-permissions=")
            || lower.starts_with("--yes=")
            || lower.starts_with("--yolo=")
            || lower.starts_with("--turbo=")
            || lower.starts_with("--auto-approve=")
            || lower.starts_with("--always-approve=")
            || lower.starts_with("--full-auto=")
            || lower.starts_with("--approve-for-me=")
        {
            violations.push(format!("launch args include unsafe flag '{raw}'"));
            i += 1;
            continue;
        }

        let mode_opt = if lower == "--mode" {
            let next = cli_args.get(i + 1).map(String::as_str);
            i += if next.is_some() { 2 } else { 1 };
            Some(next)
        } else if let Some(inline) = raw.strip_prefix("--mode=") {
            i += 1;
            Some(Some(inline))
        } else if lower.starts_with("--mode=") {
            i += 1;
            Some(Some(&raw["--mode=".len()..]))
        } else {
            None
        };
        if let Some(mode_val_opt) = mode_opt {
            match mode_val_opt {
                None => {
                    violations.push("launch args contain --mode without a value".to_string());
                }
                Some(mode_val) => {
                    let mlow = mode_val.trim().to_ascii_lowercase();
                    if !matches!(
                        mlow.as_str(),
                        "plan" | "default" | "read-only" | "read_only"
                    ) {
                        violations.push(format!(
                            "launch args include unsafe --mode '{mode_val}' (only plan/default allowed under Phase 1 agy safety precheck)"
                        ));
                    }
                }
            }
            continue;
        }

        let settings_opt = if lower == "--settings" {
            let next = cli_args.get(i + 1).map(String::as_str);
            i += if next.is_some() { 2 } else { 1 };
            Some(next)
        } else if lower.starts_with("--settings=") {
            i += 1;
            Some(Some(&raw["--settings=".len()..]))
        } else {
            None
        };
        if let Some(settings_val_opt) = settings_opt {
            let Some(settings_raw) = settings_val_opt else {
                violations.push("launch args contain --settings without a value".to_string());
                continue;
            };
            let parsed_val: Result<Value, String> = if settings_raw.trim_start().starts_with('{') {
                serde_json::from_str(settings_raw)
                    .map_err(|e| format!("--settings inline JSON is invalid ({e})"))
            } else {
                let raw_path = Path::new(settings_raw);
                let resolved_path = if raw_path.is_absolute() {
                    Ok(raw_path.to_path_buf())
                } else if let Some(ws) = workspace_root {
                    Ok(ws.join(raw_path))
                } else {
                    Err(format!(
                        "--settings relative path '{}' cannot be resolved without a workspace root",
                        settings_raw
                    ))
                };
                resolved_path.and_then(|p| {
                    fs::read_to_string(&p)
                        .map_err(|e| format!("--settings file {} is unreadable ({e})", p.display()))
                        .and_then(|s| {
                            serde_json::from_str(&s).map_err(|e| {
                                format!(
                                    "--settings file {} contains invalid JSON ({e})",
                                    p.display()
                                )
                            })
                        })
                })
            };
            match parsed_val {
                Ok(val) => {
                    let label = Path::new("--settings");
                    if let Err(msg) = check_agy_shared_override_value_with_allowed_rule(
                        label,
                        &val,
                        Some("command(patmat)"),
                    ) {
                        violations.push(msg);
                    }
                }
                Err(msg) => violations.push(msg),
            }
            continue;
        }
        i += 1;
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            format!(
                "agy safety preflight blocked spawn: {}. Presets and CLI args cannot bypass the Phase 1 agy safety precheck.",
                violations.join("; ")
            ),
        )
        .with_stage("preflight")
        .with_recovery(patmat_core::ErrorRecovery::NeedsUser)
        .with_retry_safe(false)
        .with_next_step(
            "Review and tighten inherited ~/.gemini or workspace .gemini settings (or remove permissive --settings / flags) before spawning agy.",
        )
        .normalized())
    }
}

fn check_agy_settings_value_with_allowed_rule(
    path: &Path,
    val: &Value,
    allowed_rule: Option<&str>,
) -> Result<(), String> {
    let Some(root) = val.as_object() else {
        return Err(format!(
            "{}: expected top-level JSON object",
            path.display()
        ));
    };
    let mut issues: Vec<String> = Vec::new();
    inspect_agy_settings_scope_with_allowed_wrapper(root, "", allowed_rule, &mut issues);
    if let Some(sec) = root.get("security") {
        if let Some(sec_obj) = sec.as_object() {
            inspect_agy_settings_scope_with_allowed_wrapper(
                sec_obj,
                "security.",
                None,
                &mut issues,
            );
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

const MAX_AGY_SHARED_SCOPE_DEPTH: usize = 16;

fn json_value_is_non_empty(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::String(s) => !s.trim().is_empty(),
        Value::Number(_) => true,
    }
}

/// Recursively inspect a shared `agy` configuration scope (`root`, `userSettings`, `security`,
/// and any cross-nesting between them) for unverified or permissive shared settings (#205 Issue A
/// & Codex ruling #221 / `ruling_seq220.md`).
///
/// Emits full dotted field paths (e.g. `userSettings.permissionPreset`) and never dumps raw config
/// objects. Fails closed on non-objects, malformed types, unknown enum values, or unverified grants.
pub fn inspect_agy_shared_scope(
    obj: &serde_json::Map<String, Value>,
    prefix: &str,
    issues: &mut Vec<String>,
) {
    inspect_agy_shared_scope_inner(obj, prefix, 0, None, issues);
}

fn inspect_agy_shared_scope_inner(
    obj: &serde_json::Map<String, Value>,
    prefix: &str,
    depth: usize,
    top_level_allowed_rule: Option<&str>,
    issues: &mut Vec<String>,
) {
    // Reuse CLI settings-level checks (`toolPermission`, `agentMode`, `allowNonWorkspaceAccess`,
    // `dangerouslySkipPermissions`, `autoApprove`, `yolo`, `trustedWorkspaces`, `permissions`).
    inspect_agy_settings_scope_with_allowed_wrapper(
        obj,
        prefix,
        if depth == 0 {
            top_level_allowed_rule
        } else {
            None
        },
        issues,
    );

    if let Some(preset) = obj.get("permissionPreset") {
        if !preset.is_null() {
            match preset.as_str() {
                Some(
                    "" | "AGENT_PERMISSION_PRESET_UNSPECIFIED"
                    | "AGENT_PERMISSION_PRESET_DEFAULT"
                    | "AGENT_PERMISSION_PRESET_REVIEW"
                    | "AGENT_PERMISSION_PRESET_REQUEST_REVIEW"
                    | "AGENT_PERMISSION_PRESET_STRICT"
                    | "request-review"
                    | "default"
                    | "strict",
                ) => {}
                Some(other) => issues.push(format!(
                    "{prefix}permissionPreset={other:?} widens shared permissions and is not proven neutralized by --settings"
                )),
                None => issues.push(format!("{prefix}permissionPreset has non-string value")),
            }
        }
    }

    if let Some(policy) = obj.get("nonWorkspaceFileAccessPolicy") {
        if !policy.is_null() {
            match policy.as_str() {
                Some(
                    "" | "AGENT_SETTING_POLICY_UNSPECIFIED"
                    | "AGENT_SETTING_POLICY_DENY"
                    | "AGENT_SETTING_POLICY_BLOCK"
                    | "AGENT_SETTING_POLICY_ASK"
                    | "AGENT_SETTING_POLICY_REVIEW"
                    | "deny"
                    | "ask"
                    | "block",
                ) => {}
                Some(other) => issues.push(format!(
                    "{prefix}nonWorkspaceFileAccessPolicy={other:?} allows non-workspace access and is not proven neutralized by --settings"
                )),
                None => issues.push(format!(
                    "{prefix}nonWorkspaceFileAccessPolicy has non-string value"
                )),
            }
        }
    }

    if let Some(auto_exec) = obj.get("autoExecutionPolicy") {
        if !auto_exec.is_null() {
            match auto_exec.as_str() {
                Some(
                    "" | "CASCADE_COMMANDS_AUTO_EXECUTION_UNSPECIFIED"
                    | "CASCADE_COMMANDS_AUTO_EXECUTION_OFF"
                    | "CASCADE_COMMANDS_AUTO_EXECUTION_DENY"
                    | "CASCADE_COMMANDS_AUTO_EXECUTION_NEVER"
                    | "CASCADE_COMMANDS_AUTO_EXECUTION_ASK"
                    | "CASCADE_COMMANDS_AUTO_EXECUTION_REVIEW"
                    | "off"
                    | "never"
                    | "ask"
                    | "deny"
                    | "review",
                ) => {}
                Some(other) => issues.push(format!(
                    "{prefix}autoExecutionPolicy={other:?} widens automatic command execution and is not proven neutralized by --settings"
                )),
                None => issues.push(format!("{prefix}autoExecutionPolicy has non-string value")),
            }
        }
    }

    if let Some(sandbox) = obj.get("enableTerminalSandbox") {
        if !sandbox.is_null() {
            match sandbox.as_bool() {
                Some(true) => {}
                Some(false) => issues.push(format!(
                    "{prefix}enableTerminalSandbox=false disables terminal sandboxing and is not proven isolated by --settings"
                )),
                None => issues.push(format!(
                    "{prefix}enableTerminalSandbox has non-boolean value"
                )),
            }
        }
    }

    // Real shared grant field merged by `CliSettingsStore.GetGlobalPermissionGrantsForModel`
    // (`UserSettings.globalPermissionGrants`; Codex ruling #221).
    if let Some(grants) = obj.get("globalPermissionGrants") {
        if !grants.is_null() {
            match grants {
                Value::Object(map) => {
                    for (k, v) in map {
                        if v.is_null() {
                            continue;
                        }
                        if k == "allow" {
                            match v.as_array() {
                                Some(arr) if arr.is_empty() => {}
                                Some(arr) => issues.push(format!(
                                    "{prefix}globalPermissionGrants.allow sets {} unverified shared permission grant(s)",
                                    arr.len()
                                )),
                                None => issues.push(format!(
                                    "{prefix}globalPermissionGrants.allow must be an array"
                                )),
                            }
                        } else if json_value_is_non_empty(v) {
                            issues.push(format!(
                                "{prefix}globalPermissionGrants.{k} sets unverified shared permission grants"
                            ));
                        }
                    }
                }
                Value::Array(arr) if arr.is_empty() => {}
                Value::Array(arr) => issues.push(format!(
                    "{prefix}globalPermissionGrants sets {} unverified shared permission grant(s)",
                    arr.len()
                )),
                _ => issues.push(format!(
                    "{prefix}globalPermissionGrants must be an object or array"
                )),
            }
        }
    }

    // Legacy shared permission fields (`allowedCommands`, `allowAgentAccessNonWorkspaceFiles`).
    if let Some(allowed_cmds) = obj.get("allowedCommands") {
        if !allowed_cmds.is_null() {
            match allowed_cmds.as_array() {
                Some(arr) if arr.is_empty() => {}
                Some(arr) => issues.push(format!(
                    "{prefix}allowedCommands sets {} legacy auto-allowed command(s) not proven neutralized by --settings",
                    arr.len()
                )),
                None => issues.push(format!("{prefix}allowedCommands must be an array")),
            }
        }
    }
    if let Some(legacy_nwa) = obj.get("allowAgentAccessNonWorkspaceFiles") {
        if !legacy_nwa.is_null() {
            match legacy_nwa.as_bool() {
                Some(false) => {}
                Some(true) => issues.push(format!(
                    "{prefix}allowAgentAccessNonWorkspaceFiles=true widens legacy non-workspace file access"
                )),
                None => issues.push(format!(
                    "{prefix}allowAgentAccessNonWorkspaceFiles has non-boolean value"
                )),
            }
        }
    }

    for grant_key in [
        "cloudPermissionOverrides",
        "projectPermissionGrants",
        "permissionGrants",
        "autoRunCommands",
    ] {
        if let Some(v) = obj.get(grant_key) {
            if json_value_is_non_empty(v) {
                issues.push(format!(
                    "{prefix}{grant_key} sets shared/project/cloud permission overrides not proven neutralized by --settings"
                ));
            }
        }
    }

    // Recursively descend into `userSettings` and `security` (including cross-nesting).
    for container_key in ["userSettings", "security"] {
        if let Some(sub) = obj.get(container_key) {
            if sub.is_null() {
                continue;
            }
            if let Some(sub_obj) = sub.as_object() {
                if depth >= MAX_AGY_SHARED_SCOPE_DEPTH {
                    issues.push(format!(
                        "{prefix}{container_key} exceeds maximum nesting depth"
                    ));
                } else {
                    let sub_prefix = format!("{prefix}{container_key}.");
                    inspect_agy_shared_scope_inner(sub_obj, &sub_prefix, depth + 1, None, issues);
                }
            } else {
                issues.push(format!("{prefix}{container_key} must be an object"));
            }
        }
    }
}

/// Inspect a shared `config.json` / permission-grant file (e.g. `~/.gemini/config/config.json`)
/// whose overrides (`permissionPreset`, `nonWorkspaceFileAccessPolicy`, `autoExecutionPolicy`,
/// `enableTerminalSandbox`, `globalPermissionGrants`, cloud/project grants, including nested
/// `userSettings`/`security`) are NOT proven neutralized by CLI `--settings` on `agy 1.5.30`
/// (#205 Issue A & Codex ruling #221).
fn check_agy_shared_override_value(path: &Path, val: &Value) -> Result<(), String> {
    check_agy_shared_override_value_with_allowed_rule(path, val, None)
}

fn check_agy_shared_override_value_with_allowed_rule(
    path: &Path,
    val: &Value,
    top_level_allowed_rule: Option<&str>,
) -> Result<(), String> {
    let Some(root) = val.as_object() else {
        return Err(format!(
            "{}: expected top-level JSON object",
            path.display()
        ));
    };
    let mut issues: Vec<String> = Vec::new();
    if let Some(allowed_rule) = top_level_allowed_rule {
        inspect_agy_shared_scope_inner(root, "", 0, Some(allowed_rule), &mut issues);
    } else {
        inspect_agy_shared_scope(root, "", &mut issues);
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(format!("{}: {}", path.display(), issues.join(", ")))
    }
}

/// Evaluate **effective** `agy` permissions across ALL config layers (#205 Issue A):
/// - On verified `agy 1.5.30` with explicit `--settings`, allows replaced fields in
///   `$HOME/.gemini/antigravity-cli/settings.json` (`toolPermission`, `allowNonWorkspaceAccess`,
///   `agentMode`, `trustedWorkspaces`, `permissions.allow`, `permissions.ask`, `statusLine`,
///   `title`), preserves non-conflicting restrictive inherited `deny`/`ask` rules, blocks if any
///   inherited `deny`/`ask` conflicts with the wrapper, and proves via the permission decision
///   engine that ONLY the wrapper is auto-approved.
/// - Inspects shared `~/.gemini/config/config.json`, other `$HOME/.gemini*` configs, and ancestor
///   workspace `.gemini` / `.antigravity` project configs — failing closed (`blocked`, exit 13,
///   zero resources created) whenever shared TURBO / project / cloud / unknown-version / corrupted
///   overrides cannot be proven neutralized!
pub fn check_agy_effective_config(
    home_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    agy_version: Option<&str>,
    session_settings: Option<&Value>,
    wrapper_path: Option<&Path>,
    work_dir: Option<&Path>,
) -> Result<AgyInheritedRestrictions, String> {
    let verified_version = parse_verified_agy_version(agy_version);
    let can_use_session_override = verified_version.is_some() && session_settings.is_some();

    let cli_settings_canon: Option<PathBuf> = home_dir.map(|h| {
        let p = h.join(".gemini/antigravity-cli/settings.json");
        fs::canonicalize(&p).unwrap_or(p)
    });

    let mut settings_candidates: Vec<(PathBuf, bool)> = Vec::new();
    let mut shared_candidates: Vec<PathBuf> = Vec::new();
    let mut seen_settings: HashSet<PathBuf> = HashSet::new();
    let mut seen_shared: HashSet<PathBuf> = HashSet::new();

    let mut push_settings = |p: PathBuf| {
        let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        let is_cli_user_settings = cli_settings_canon.as_ref().is_some_and(|c| c == &key);
        if seen_settings.insert(key) {
            settings_candidates.push((p, is_cli_user_settings));
        }
    };
    let mut push_shared = |p: PathBuf| {
        let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen_shared.insert(key) {
            shared_candidates.push(p);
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
            push_settings(home.join(rel));
        }
        for rel in [
            ".gemini/config/config.json",
            ".gemini/config.json",
            ".gemini/antigravity-cli/config.json",
            ".gemini/antigravity/config.json",
            ".gemini/config/permissions.json",
            ".gemini/config/permission_grants.json",
            ".gemini/config/project_permissions.json",
        ] {
            push_shared(home.join(rel));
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
                    push_settings(path.join("settings.json"));
                    push_shared(path.join("config.json"));
                    if path.is_dir() {
                        match fs::read_dir(&path) {
                            Ok(sub_entries) => {
                                for sub in sub_entries.flatten() {
                                    let sub_path = sub.path();
                                    if sub_path.is_dir() {
                                        push_settings(sub_path.join("settings.json"));
                                        push_shared(sub_path.join("config.json"));
                                        push_shared(sub_path.join("permissions.json"));
                                        push_shared(sub_path.join("permission_grants.json"));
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
                push_settings(ancestor.join(rel));
            }
            for rel in [
                ".gemini/config.json",
                ".gemini/permissions.json",
                ".gemini/permission_grants.json",
                ".antigravity/config.json",
                ".antigravity/permissions.json",
                ".antigravity/permission_grants.json",
            ] {
                push_shared(ancestor.join(rel));
            }
        }
    }

    let mut violations: Vec<String> = Vec::new();
    let mut restrictions = AgyInheritedRestrictions::default();

    let read_json_file = |path: &Path| -> Result<Option<Value>, String> {
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(e) => {
                return Err(format!(
                    "{}: cannot stat inherited config ({e})",
                    path.display()
                ));
            }
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("{}: unreadable inherited config ({e})", path.display()))?;
        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("{}: invalid JSON in inherited config ({e})", path.display()))?;
        Ok(Some(val))
    };

    // 1. Inspect `settings.json` files (applying verified 1.5.30 `CliSetting.Effective` override
    //    semantics ONLY to `$HOME/.gemini/antigravity-cli/settings.json`).
    for (path, is_cli_user_settings) in settings_candidates {
        let val = match read_json_file(&path) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(msg) => {
                violations.push(msg);
                continue;
            }
        };

        if is_cli_user_settings && can_use_session_override {
            let sess = session_settings.expect("checked is_some");
            let eff_work = work_dir.unwrap_or_else(|| Path::new("/private/tmp/patmat-selftest"));
            let eff_wrapper = wrapper_path
                .unwrap_or_else(|| Path::new("/private/tmp/patmat-selftest/bin/patmat"));

            // Check inherited restrictive `deny` / `ask` rules: block if any conflict with wrapper;
            // preserve non-conflicting restrictive rules into the final session settings!
            let wrapper_action = AgyAction::Command(eff_wrapper.to_string_lossy().into_owned());
            if let Some(perms) = val.get("permissions").and_then(Value::as_object) {
                for (field, target_vec) in [
                    ("deny", &mut restrictions.extra_denies),
                    ("ask", &mut restrictions.extra_asks),
                ] {
                    if let Some(arr) = perms.get(field).and_then(Value::as_array) {
                        for entry in arr {
                            let Some(rule) = entry.as_str() else {
                                violations.push(format!(
                                    "{}: permissions.{field} contains non-string entry",
                                    path.display()
                                ));
                                continue;
                            };
                            if agy_rule_matches_action(rule, &wrapper_action) {
                                violations.push(format!(
                                    "{}: inherited permissions.{field} rule {rule:?} conflicts with selftest wrapper",
                                    path.display()
                                ));
                            } else if !target_vec.iter().any(|r| r == rule) {
                                target_vec.push(rule.to_string());
                            }
                        }
                    } else if let Some(non_arr) = perms.get(field) {
                        if !non_arr.is_null() {
                            violations.push(format!(
                                "{}: permissions.{field} must be an array",
                                path.display()
                            ));
                        }
                    }
                }
            }

            // Preserve caller-supplied `sess` values while appending inherited restrictive
            // `deny`/`ask` rules (never replace `sess` wholesale so permissive caller overrides
            // are still rejected by `check_agy_effective_settings_value`).
            let mut effective_input = sess.clone();
            if !restrictions.extra_denies.is_empty() || !restrictions.extra_asks.is_empty() {
                if let Some(perms) = effective_input
                    .get_mut("permissions")
                    .and_then(Value::as_object_mut)
                {
                    for (field, extras) in [
                        ("deny", &restrictions.extra_denies),
                        ("ask", &restrictions.extra_asks),
                    ] {
                        if let Some(arr) = perms.get_mut(field).and_then(Value::as_array_mut) {
                            for rule in extras {
                                if !arr.iter().any(|v| v.as_str() == Some(rule.as_str())) {
                                    arr.push(Value::String(rule.clone()));
                                }
                            }
                        }
                    }
                }
            }

            match compute_agy_effective_settings(&val, &effective_input) {
                Ok(effective) => {
                    if let Err(msg) =
                        check_agy_effective_settings_value(&path, &effective, eff_wrapper, eff_work)
                    {
                        violations.push(msg);
                    }
                }
                Err(e) => violations.push(format!("{}: {e}", path.display())),
            }
        } else if let Err(msg) = check_agy_inherited_settings_value(&path, &val) {
            violations.push(msg);
        }
    }

    // 2. Inspect shared `config.json` & project/cloud permission-grant files (NEVER neutralized by
    //    CLI `--settings`; must fail closed on TURBO / ALLOW / project grants / invalid JSON!).
    for path in shared_candidates {
        let val = match read_json_file(&path) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(msg) => {
                violations.push(msg);
                continue;
            }
        };
        if let Err(msg) = check_agy_shared_override_value(&path, &val) {
            violations.push(msg);
        }
    }

    if violations.is_empty() {
        Ok(restrictions)
    } else {
        Err(format!(
            "agy selftest blocked: inherited configuration widens permissions beyond the isolated selftest boundary ({}). Refuse to widen permissions; run with clean inherited agy settings or isolated config.",
            violations.join("; ")
        ))
    }
}

/// Validate an effective `agy 1.5.30` settings document (after `CliSetting.Effective`) against
/// both schema invariants and the verifiable permission decision engine (#205 Issue A).
fn check_agy_effective_settings_value(
    path: &Path,
    effective: &Value,
    wrapper_path: &Path,
    work_dir: &Path,
) -> Result<(), String> {
    let Some(root) = effective.as_object() else {
        return Err(format!(
            "{}: expected top-level JSON object",
            path.display()
        ));
    };
    let expected_wrapper_allow = format!("command({})", wrapper_path.display());
    let mut issues: Vec<String> = Vec::new();
    inspect_agy_settings_scope_with_allowed_wrapper(
        root,
        "",
        Some(&expected_wrapper_allow),
        &mut issues,
    );
    if let Some(sec) = root.get("security") {
        if let Some(sec_obj) = sec.as_object() {
            inspect_agy_settings_scope_with_allowed_wrapper(
                sec_obj,
                "security.",
                None,
                &mut issues,
            );
        } else if !sec.is_null() {
            issues.push("security must be an object".to_string());
        }
    }
    if let Err(dec_err) =
        verify_agy_effective_permission_decisions(effective, wrapper_path, work_dir)
    {
        issues.push(dec_err);
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(format!("{}: {}", path.display(), issues.join(", ")))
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
    inspect_agy_settings_scope_with_allowed_wrapper(obj, prefix, None, issues);
}

fn inspect_agy_settings_scope_with_allowed_wrapper(
    obj: &serde_json::Map<String, Value>,
    prefix: &str,
    allowed_wrapper_rule: Option<&str>,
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
                                Some(arr) => {
                                    let extra_count = arr
                                        .iter()
                                        .filter(|entry| {
                                            allowed_wrapper_rule
                                                .is_none_or(|w| entry.as_str() != Some(w))
                                        })
                                        .count();
                                    if extra_count > 0 {
                                        issues.push(format!(
                                            "{prefix}permissions.allow adds {extra_count} inherited rule(s) outside the selftest wrapper"
                                        ));
                                    }
                                }
                                None => issues
                                    .push(format!("{prefix}permissions.allow must be an array")),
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

/// Build the strict `agy --settings` JSON object (MF-21 / rulings #147 Q1 & #205 Issue A):
/// - NEVER sets `"toolPermission": "always-proceed"`.
/// - Explicitly sets `"agentMode": ""`, `"toolPermission": "request-review"`,
///   `"allowNonWorkspaceAccess": false`, `"trustedWorkspaces": [<canon_work>]`,
///   `"statusLine": {"enabled": false}`, `"title": {"enabled": false}`,
///   `"permissions.allow": ["command(<absolute_patmat_wrapper>)"]`, `"permissions.ask": []`,
///   and the 6 mandatory `"permissions.deny"` rules.
pub fn build_agy_selftest_settings(canon_work: &Path, patmat_wrapper: &Path) -> Value {
    build_agy_selftest_settings_with_inherited(canon_work, patmat_wrapper, &[], &[])
}

/// Build the strict `agy --settings` JSON object while preserving non-conflicting restrictive
/// inherited `deny` and `ask` rules (#205 Issue A §3).
pub fn build_agy_selftest_settings_with_inherited(
    canon_work: &Path,
    patmat_wrapper: &Path,
    extra_denies: &[String],
    extra_asks: &[String],
) -> Value {
    let wrapper_cmd = format!("command({})", patmat_wrapper.display());
    let mut denies: Vec<String> = vec![
        "command(rm)".to_string(),
        "command(git)".to_string(),
        "write_file(*)".to_string(),
        "read_url(*)".to_string(),
        "execute_url(*)".to_string(),
        "mcp(*)".to_string(),
    ];
    for rule in extra_denies {
        if !denies.iter().any(|existing| existing == rule) {
            denies.push(rule.clone());
        }
    }
    let mut asks: Vec<String> = Vec::new();
    for rule in extra_asks {
        if !asks.iter().any(|existing| existing == rule) {
            asks.push(rule.clone());
        }
    }
    json!({
        "model": "Gemini 4 Neon (Low)",
        "agentMode": "",
        "toolPermission": "request-review",
        "allowNonWorkspaceAccess": false,
        "trustedWorkspaces": [canon_work.to_string_lossy()],
        "statusLine": { "enabled": false },
        "title": { "enabled": false },
        "permissions": {
            "allow": [wrapper_cmd],
            "ask": asks,
            "deny": denies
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
    run_auth: Option<SelftestRunAuth>,
}

impl HerdrSelftestEnv {
    fn new(
        run_id: &str,
        herdr_bin: PathBuf,
        ws: &SelftestWorkspace,
        paths: &RuntimePaths,
        orig_path: &str,
        run_auth: Option<SelftestRunAuth>,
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
            run_auth,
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
    fn selftest_run_auth(&self) -> Option<&SelftestRunAuth> {
        self.run_auth.as_ref()
    }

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
                process_pid: None,
                process_start_us: None,
                cleanup_refused: None,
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
                    process_pid: None,
                    process_start_us: None,
                    cleanup_refused: None,
                    created_at_ms: now_utc_ms(),
                },
            );
            if let Some(ref auth) = self.run_auth {
                let _ = auth.register_resource(
                    HostKind::Herdr,
                    &socket_path,
                    &host_gen,
                    None,
                    pane,
                    "herdr_pane",
                );
            }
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
        // Prefer `--source recent-unwrapped` on herdr 0.9.5+ so 80-col headless PTY wrapping does
        // not split long ask IDs or 64-char markers mid-token; fall back to `--source recent`.
        if let Ok(out) = self.run_herdr(
            &[
                "pane",
                "read",
                &slot.pane_id,
                "--source",
                "recent-unwrapped",
                "--lines",
                "200",
                "--raw",
            ],
            true,
            Duration::from_secs(5),
        ) {
            return Ok(out);
        }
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

    fn wait_until_slot_idle(
        &self,
        _paths: &RuntimePaths,
        slot: &AgentSlot,
        deadline: Instant,
    ) -> bool {
        if self.test_mode {
            return true;
        }
        let bounded = deadline.min(Instant::now() + Duration::from_secs(15));
        while Instant::now() < bounded {
            if let Ok(out) = self.run_herdr(&["agent", "list"], true, PROBE_TIMEOUT) {
                if let Ok(v) = serde_json::from_str::<Value>(&out) {
                    if let Some(arr) = v.pointer("/result/agents").and_then(Value::as_array) {
                        if let Some(agent) = arr.iter().find(|a| {
                            a.get("pane_id").and_then(Value::as_str) == Some(&slot.pane_id)
                        }) {
                            let st = agent
                                .get("agent_status")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if st != "working" {
                                return true;
                            }
                        } else {
                            return true;
                        }
                    }
                }
            } else {
                return true;
            }
            thread::sleep(Duration::from_millis(250));
        }
        false
    }

    fn cleanup(&mut self, manifest: &ResourceManifest, expected_run_id: &str) -> CleanupReport {
        let mut report = CleanupReport {
            created: manifest.resources.len(),
            removed: 0,
            retained: Vec::new(),
            closed_bindings: 0,
            retained_bindings: Vec::new(),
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
    socket_generation: Option<String>,
    core_id: Option<String>,
    run_auth: Option<SelftestRunAuth>,
}

impl HcSelftestEnv {
    fn new(
        run_id: &str,
        hc_bin: PathBuf,
        ws: &SelftestWorkspace,
        paths: &RuntimePaths,
        orig_path: &str,
        run_auth: Option<SelftestRunAuth>,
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
            socket_generation: None,
            core_id: None,
            run_auth,
        }
    }

    fn run_hc_raw(&self, args: &[&str], timeout: Duration) -> Result<SimpleCmdOut, PatmatError> {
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

        run_cmd_with_timeout(cmd, timeout, "hc")
    }

    fn run_hc(&self, args: &[&str], timeout: Duration) -> Result<String, PatmatError> {
        let out = self.run_hc_raw(args, timeout)?;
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

    /// Probe isolated `hc` core incarnation + socket generation within a bounded retry budget,
    /// returning an explicit [`HcCoreObservation`] (S2 + P5).
    fn probe_core_observation(&self, expected_core_id: Option<&str>) -> HcCoreProbeResult {
        let endpoint = self.socket_path.as_deref().unwrap_or("");
        probe_hc_core_observation_with_runner(
            endpoint,
            self.socket_generation.as_deref(),
            expected_core_id,
            |timeout| {
                self.run_hc_raw(&["server", "status", "--json"], timeout)
                    .map(|o| (o.status, o.stdout, o.stderr))
                    .map_err(|e| e.message)
            },
        )
    }

    /// Backfill `(process_pid, process_start_us)` from `hc get --json <addr>` when
    /// `hc run --bg --json` omits `"pid"` (real `hc 0.1.23` contract), verifying core identity
    /// and socket incarnation before accepting any PID.
    fn backfill_terminal_process_identity(&self, addr: &str) -> (Option<u32>, Option<u64>) {
        let endpoint = self.socket_path.as_deref().unwrap_or("");
        backfill_hc_terminal_process_identity_with_runner(
            endpoint,
            self.socket_generation.as_deref(),
            self.core_id.as_deref(),
            addr,
            |timeout| {
                self.run_hc_raw(&["get", "--json", addr], timeout)
                    .map(|o| (o.status, o.stdout, o.stderr))
                    .map_err(|e| e.message)
            },
            |timeout| {
                self.run_hc_raw(&["server", "status", "--json"], timeout)
                    .map(|o| (o.status, o.stdout, o.stderr))
                    .map_err(|e| e.message)
            },
        )
    }

    /// Poll `hc get --json <addr>` once during readiness waiting and opportunistically backfill
    /// missing `(process_pid, process_start_us)` using the shared single-response verifier.
    ///
    /// Brackets `hc get` with an immediate pre-`hc get` `verify_socket_incarnation` check in
    /// addition to post-`hc get` core verification so socket swap-and-restore windows cannot
    /// inject an unverified PID, and flips `*core_backfill_rejected = true` across terminals
    /// whenever socket or core verification fails.
    fn poll_terminal_readiness_and_backfill(
        &self,
        addr: &str,
        core_id: &str,
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
        core_backfill_rejected: &mut bool,
    ) -> Option<Value> {
        let endpoint = self.socket_path.as_deref().unwrap_or("");
        let pre_get_socket_ok = !*core_backfill_rejected
            && verify_socket_incarnation(endpoint, self.socket_generation.as_deref()).is_none();
        if !pre_get_socket_ok {
            *core_backfill_rejected = true;
        }
        let raw = self.run_hc(&["get", "--json", addr], PROBE_TIMEOUT).ok()?;
        let v: Value = serde_json::from_str(&raw).ok()?;
        if !*core_backfill_rejected {
            let needs_pid = manifest
                .resources
                .iter()
                .rev()
                .find(|r| r.host == "hc" && r.kind == "hc_terminal" && r.id == addr)
                .is_some_and(|r| r.process_pid.is_none());
            if needs_pid {
                match verify_hc_get_backfill_response_with_runner(
                    pre_get_socket_ok,
                    &v,
                    addr,
                    endpoint,
                    self.socket_generation.as_deref(),
                    Some(core_id),
                    |timeout| {
                        self.run_hc_raw(&["server", "status", "--json"], timeout)
                            .map(|o| (o.status, o.stdout, o.stderr))
                            .map_err(|e| e.message)
                    },
                ) {
                    HcBackfillSingleResponse::Verified { pid, start_us } => {
                        if let Some(rec) = manifest
                            .resources
                            .iter_mut()
                            .rev()
                            .find(|r| r.host == "hc" && r.kind == "hc_terminal" && r.id == addr)
                        {
                            rec.process_pid = Some(pid);
                            rec.process_start_us = start_us;
                        }
                        let _ = write_private_json(manifest_path, manifest);
                    }
                    HcBackfillSingleResponse::CoreOrSocketRejected => {
                        *core_backfill_rejected = true;
                    }
                    HcBackfillSingleResponse::PendingPid
                    | HcBackfillSingleResponse::PayloadRejected => {}
                }
            }
        }
        Some(v)
    }
}

impl IsolatedHostEnv for HcSelftestEnv {
    fn selftest_run_auth(&self) -> Option<&SelftestRunAuth> {
        self.run_auth.as_ref()
    }

    fn setup_three_agents(
        &mut self,
        client: SelftestClient,
        manifest: &mut ResourceManifest,
        manifest_path: &Path,
    ) -> Result<ThreeAgents, PatmatError> {
        for dir in [&self.xdg_run, &self.xdg_state, &self.xdg_cfg] {
            let mut db = DirBuilder::new();
            db.recursive(true);
            #[cfg(unix)]
            db.mode(0o700);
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
        let core_id = valid_hc_core_id(start_val.pointer("/core/id").and_then(Value::as_str))
            .ok_or_else(|| {
                PatmatError::new(
                    ErrorCode::HostUnsupported,
                    "hc server start --json response missing valid /core/id (empty or unknown)",
                )
                .with_stage("selftest")
                .with_host("hc")
            })?
            .to_string();
        let sock_path = self
            .xdg_run
            .join("herdr-core")
            .join(format!("{}.sock", self.session_name));
        let socket_str = sock_path.to_string_lossy().into_owned();
        let sock_gen = socket_generation(&socket_str);
        self.core_id = Some(core_id.clone());
        self.socket_path = Some(socket_str.clone());
        self.socket_generation = Some(sock_gen);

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
                process_pid: None,
                process_start_us: None,
                cleanup_refused: None,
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
            let process_pid = extract_hc_terminal_pid(&val);
            let process_start_us =
                process_pid.and_then(|p| process_start_time_and_ppid(p as i32).map(|(st, _)| st));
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
                    process_pid,
                    process_start_us,
                    cleanup_refused: None,
                    created_at_ms: now_utc_ms(),
                },
            );
            // Real `hc 0.1.23` `hc run --bg --json` omits `"pid"`; backfill `(process_pid, process_start_us)`
            // immediately from `hc get --json <addr>` after verifying core identity & socket incarnation
            // so `resources.json` has verified process identity before cleanup runs.
            if process_pid.is_none() {
                let (bf_pid, bf_start_us) = self.backfill_terminal_process_identity(&addr);
                if bf_pid.is_some() {
                    if let Some(rec) = manifest
                        .resources
                        .iter_mut()
                        .rev()
                        .find(|r| r.host == "hc" && r.kind == "hc_terminal" && r.id == addr)
                    {
                        rec.process_pid = bf_pid;
                        rec.process_start_us = bf_start_us;
                    }
                    let _ = write_private_json(manifest_path, manifest);
                }
            }
            if let Some(ref auth) = self.run_auth {
                let _ = auth.register_resource(
                    HostKind::Hc,
                    &socket_str,
                    &socket_generation(&socket_str),
                    Some(&core_id),
                    &addr,
                    "hc_terminal",
                );
            }
            addrs.insert(name, addr);
        }

        // Wait for all 3 terminals to report ready via OSC 7501 (`reported: true` and not working).
        let ready_deadline = Instant::now() + Duration::from_secs(STARTUP_TIMEOUT_SECS);
        let mut core_backfill_rejected = false;
        for addr in addrs.values() {
            let _ = self.run_hc(&["wait", addr, "--timeout", "30"], Duration::from_secs(35));
            while Instant::now() < ready_deadline {
                if let Some(v) = self.poll_terminal_readiness_and_backfill(
                    addr,
                    &core_id,
                    manifest,
                    manifest_path,
                    &mut core_backfill_rejected,
                ) {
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
        self.cleanup_inner(manifest, expected_run_id, false)
    }
}

impl HcSelftestEnv {
    fn cleanup_with_identity_refusals(
        &mut self,
        manifest: &ResourceManifest,
        expected_run_id: &str,
        identity_refused: &[(String, String)],
    ) -> CleanupReport {
        if identity_refused.is_empty() {
            return self.cleanup_inner(manifest, expected_run_id, false);
        }
        // S2 + P5: Propagate daemon guard identity refusals so coordinator NEVER issues
        // `hc kill`, `hc rm`, or `hc server stop` after daemon refused close!
        // Always force-retain `hc_core` whenever `identity_refused` is non-empty, even if a
        // refused `pane_id` lacks a matching `hc_terminal` entry in `manifest.resources`.
        let mut guarded = manifest.clone();
        for (pane_id, reason) in identity_refused {
            if let Some(rec) = guarded
                .resources
                .iter_mut()
                .find(|r| r.host == "hc" && r.kind == "hc_terminal" && r.id == *pane_id)
            {
                if rec.cleanup_refused.is_none() {
                    rec.cleanup_refused = Some(reason.clone());
                }
            }
        }
        self.cleanup_inner(&guarded, expected_run_id, true)
    }

    fn cleanup_inner(
        &mut self,
        manifest: &ResourceManifest,
        expected_run_id: &str,
        force_retain_core: bool,
    ) -> CleanupReport {
        let mut report = CleanupReport {
            created: manifest.resources.len(),
            removed: 0,
            retained: Vec::new(),
            closed_bindings: 0,
            retained_bindings: Vec::new(),
            errors: Vec::new(),
        };

        // Determine expected core ID for this isolated core and probe with bounded retries using
        // explicit `HcCoreObservation` (S2 + P5: NEVER downgrade to PID-only authorization!).
        let expected_core_id: Option<String> = self
            .core_id
            .as_deref()
            .and_then(|s| valid_hc_core_id(Some(s)))
            .or_else(|| {
                manifest
                    .resources
                    .iter()
                    .find(|r| r.kind == "hc_core")
                    .and_then(|r| valid_hc_core_id(r.host_generation.as_deref()))
            })
            .or_else(|| {
                manifest
                    .resources
                    .iter()
                    .find(|r| r.kind == "hc_terminal")
                    .and_then(|r| valid_hc_core_id(r.host_generation.as_deref()))
            })
            .map(str::to_string);

        let core_probe = self.probe_core_observation(expected_core_id.as_deref());
        let mut any_terminal_retained_or_refused = false;

        // 1. Kill and remove each terminal owned by this run, verifying core incarnation
        //    (`HcCoreObservation`) + socket generation + terminal + process `(pid, start_us)`
        //    BEFORE issuing any destructive command (F10b + S2/P5).
        for rec in &manifest.resources {
            if rec.kind != "hc_terminal" {
                continue;
            }
            if let Some(ref reason) = rec.cleanup_refused {
                report.errors.push(reason.clone());
                report.retained.push(format!("hc:hc_terminal:{}", rec.id));
                any_terminal_retained_or_refused = true;
                continue;
            }
            if let Err(reason) = verify_hc_cleanup_ownership(
                rec,
                expected_run_id,
                &core_probe.observation,
                core_probe.detail.as_deref(),
            ) {
                report.errors.push(reason);
                report.retained.push(format!("hc:hc_terminal:{}", rec.id));
                any_terminal_retained_or_refused = true;
                continue;
            }
            let Some(expected_pid) = rec.process_pid else {
                report.errors.push(format!(
                    "refused cleanup of hc_terminal {}: expected process_pid missing",
                    rec.id
                ));
                report.retained.push(format!("hc:hc_terminal:{}", rec.id));
                any_terminal_retained_or_refused = true;
                continue;
            };

            let mut needs_kill = false;
            let mut confirmed_removed = false;
            let mut terminal_refused: Option<String> = None;

            for attempt in 0..2 {
                match self.run_hc_raw(&["get", "--json", &rec.id], PROBE_TIMEOUT) {
                    Ok(out) => {
                        if out.status != Some(0) {
                            if is_structured_hc_not_found(&out.stdout, &out.stderr) {
                                confirmed_removed = true;
                                break;
                            }
                            terminal_refused = Some(format!(
                                "refused cleanup of hc_terminal {}: hc get failed before kill (exit {:?}): {}",
                                rec.id,
                                out.status,
                                out.stderr.trim()
                            ));
                            break;
                        }
                        let v = match serde_json::from_str::<Value>(out.stdout.trim()) {
                            Ok(v) => v,
                            Err(e) => {
                                terminal_refused = Some(format!(
                                    "refused cleanup of hc_terminal {}: malformed hc get JSON ({e})",
                                    rec.id
                                ));
                                break;
                            }
                        };
                        let is_live = v.get("state").and_then(Value::as_str) == Some("live");
                        let observed_pids: Vec<u32> =
                            ["/pid", "/process/pid", "/foreground/pid", "/program/pid"]
                                .iter()
                                .filter_map(|ptr| {
                                    v.pointer(ptr)
                                        .and_then(Value::as_u64)
                                        .filter(|&p| p > 0 && p <= u32::MAX as u64)
                                        .map(|p| p as u32)
                                })
                                .collect();
                        match verify_hc_terminal_process_identity(
                            &rec.id,
                            &observed_pids,
                            &[(expected_pid, rec.process_start_us)],
                            is_live,
                        ) {
                            HcTerminalProcessMatch::MatchedAlive => {
                                needs_kill = is_live;
                                break;
                            }
                            HcTerminalProcessMatch::MatchedFinishedExited => {
                                needs_kill = false;
                                break;
                            }
                            HcTerminalProcessMatch::LiveProcessExitedRace => {
                                if attempt == 0 {
                                    thread::sleep(Duration::from_millis(30));
                                    continue;
                                }
                                terminal_refused = Some(format!(
                                    "refused cleanup of hc_terminal {}: hc get reported live terminal while kernel reported process exited",
                                    rec.id
                                ));
                                break;
                            }
                            HcTerminalProcessMatch::Refused(reason) => {
                                terminal_refused = Some(format!(
                                    "refused cleanup of hc_terminal {}: {reason}",
                                    rec.id
                                ));
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        terminal_refused = Some(format!(
                            "refused cleanup of hc_terminal {}: hc get failed before kill ({})",
                            rec.id, e.message
                        ));
                        break;
                    }
                }
            }

            if confirmed_removed {
                report.removed += 1;
                continue;
            }
            if let Some(reason) = terminal_refused {
                report.errors.push(reason);
                report.retained.push(format!("hc:hc_terminal:{}", rec.id));
                any_terminal_retained_or_refused = true;
                continue;
            }

            // Re-verify socket incarnation immediately before issuing `hc kill` / `hc rm`.
            if let Some(sock_fail) = verify_socket_incarnation(
                self.socket_path.as_deref().unwrap_or(""),
                self.socket_generation.as_deref(),
            ) {
                report.errors.push(format!(
                    "refused cleanup of hc_terminal {}: {}",
                    rec.id,
                    sock_fail
                        .detail
                        .unwrap_or_else(|| "hc socket generation changed before kill/rm".into())
                ));
                report.retained.push(format!("hc:hc_terminal:{}", rec.id));
                any_terminal_retained_or_refused = true;
                continue;
            }

            let mut kill_err: Option<String> = None;
            let kill_ok = if needs_kill {
                match self.run_hc_raw(
                    &["kill", &rec.id],
                    Duration::from_secs(CLEANUP_TIMEOUT_SECS),
                ) {
                    Ok(out) if out.status == Some(0) => true,
                    Ok(out) if is_structured_hc_already_finished(&out.stdout, &out.stderr) => true,
                    Ok(out) => {
                        kill_err = Some(format!(
                            "hc kill {} failed (exit {:?}): {}",
                            rec.id,
                            out.status,
                            out.stderr.trim()
                        ));
                        false
                    }
                    Err(e) => {
                        kill_err = Some(format!("hc kill {}: {}", rec.id, e.message));
                        false
                    }
                }
            } else {
                true
            };

            let mut rm_err: Option<String> = None;
            let rm_ok = match self
                .run_hc_raw(&["rm", &rec.id], Duration::from_secs(CLEANUP_TIMEOUT_SECS))
            {
                Ok(out) if out.status == Some(0) => true,
                Ok(out) if is_structured_hc_not_found(&out.stdout, &out.stderr) => true,
                Ok(out) => {
                    rm_err = Some(format!(
                        "hc rm {} failed (exit {:?}): {}",
                        rec.id,
                        out.status,
                        out.stderr.trim()
                    ));
                    false
                }
                Err(e) => {
                    rm_err = Some(format!("hc rm {}: {}", rec.id, e.message));
                    false
                }
            };

            if kill_ok && rm_ok {
                report.removed += 1;
            } else {
                if let Some(err) = kill_err {
                    report.errors.push(err);
                }
                if let Some(err) = rm_err {
                    report.errors.push(err);
                }
                report.retained.push(format!("hc:hc_terminal:{}", rec.id));
                any_terminal_retained_or_refused = true;
            }
        }

        // 2. Stop ONLY our isolated `patmat-selftest-*` core (NEVER user's default core!),
        //    and NEVER call `hc server stop` if ANY terminal in this core was retained/refused OR
        //    if re-verifying core incarnation via `HcCoreObservation` fails (S2 + P5).
        for rec in &manifest.resources {
            if rec.kind != "hc_core" {
                continue;
            }
            if any_terminal_retained_or_refused || force_retain_core {
                report.errors.push(format!(
                    "refused cleanup of hc_core {}: retained or refused terminal(s) still belong to this core; refusing hc server stop",
                    rec.id
                ));
                report.retained.push(format!("hc:hc_core:{}", rec.id));
                continue;
            }
            let stop_probe = self.probe_core_observation(rec.host_generation.as_deref());
            if let Err(reason) = verify_hc_cleanup_ownership(
                rec,
                expected_run_id,
                &stop_probe.observation,
                stop_probe.detail.as_deref(),
            ) {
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

fn precheck_dsh_existing_auth_with<T, FTransport, FExtract>(
    use_existing_auth: bool,
    require_transport: FTransport,
    extract_credentials: FExtract,
) -> Option<PatmatError>
where
    FTransport: FnOnce() -> Result<(), PatmatError>,
    FExtract: FnOnce() -> Result<T, PatmatError>,
{
    if !use_existing_auth {
        return None;
    }
    if let Err(err) = require_transport() {
        return Some(err);
    }
    match extract_credentials() {
        Ok(secret) => {
            // Drop and zeroize immediately; Daemon will re-read directly into memory per instance.
            drop(secret);
            None
        }
        Err(err) => Some(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_dsh_existing_auth_unavailable_report(
    host: HostKind,
    host_version: String,
    host_surface: Option<String>,
    client_version: String,
    isolation_label: &str,
    workspace_strategy: &str,
    nonce: String,
    duration_ms: u64,
    cleanup: CleanupReport,
    workspace_retained: Option<String>,
    auth_err: &PatmatError,
) -> CombinationReport {
    CombinationReport {
        host: host.as_str().to_string(),
        host_version,
        host_surface,
        client: "dsh".to_string(),
        client_version,
        status: SelftestStatus::Unverified,
        reason_code: Some("authentication_unavailable".to_string()),
        block_reason: Some(SelftestBlockReason::AuthenticationRequired),
        message: Some(format!(
            "Read-only existing DeepSeek account auth unavailable: {} (no paid scenarios started; ~/.dsh/.credentials.yaml was never modified).",
            auth_err.message
        )),
        isolation: isolation_label.to_string(),
        transport: "acp_stdio_mcp".to_string(),
        mcp_status: "isolated_mcp_configured".to_string(),
        workspace_strategy: workspace_strategy.to_string(),
        nonce,
        duration_ms,
        scenarios: Vec::new(),
        cleanup,
        workspace_retained,
    }
}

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
                block_reason: None,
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
        db.recursive(true);
        #[cfg(unix)]
        db.mode(0o700);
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
                block_reason: None,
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

    // If the user explicitly selected the read-only existing-auth account path, verify platform
    // credential transport capability first and then pre-validate that the local credentials
    // source exists, has owner-only permissions, no symlinks, and contains a valid official
    // `deepseek-account-platform/default` grant BEFORE launching host sessions.
    let existing_auth_precheck_err = precheck_dsh_existing_auth_with(
        use_existing_auth,
        require_existing_account_transport,
        || {
            let real_home = std::env::var("HOME").ok();
            extract_readonly_account_credentials(
                real_home.as_deref(),
                existing_auth_source_override.as_deref(),
                paths.uid,
            )
        },
    );

    if let Some(auth_err) = existing_auth_precheck_err {
        let mut cleanup = CleanupReport::default();
        let mut workspace_retained = None;
        if opts.keep_on_fail {
            workspace_retained = Some(ws.root.to_string_lossy().into_owned());
        } else if let Err(e) = ws.remove(paths.uid) {
            cleanup
                .errors
                .push(format!("failed to remove temp workspace: {e}"));
        }
        return build_dsh_existing_auth_unavailable_report(
            host,
            host_version,
            host_surface,
            client_version,
            isolation_label,
            ws.workspace_strategy,
            nonce,
            combo_start.elapsed().as_millis() as u64,
            cleanup,
            workspace_retained,
            &auth_err,
        );
    }

    // F3: Mint a short-lived authenticated selftest run context bound to this coordinator
    // process, isolated workspace root, host, and exact minimal op set.
    let combo_auth_id = format!("{run_id}-{}-dsh", host.as_str());
    let allowed_ops = if !has_safe_auth {
        vec![
            SelftestOp::RegisterResource,
            SelftestOp::DshLaunch,
            SelftestOp::DshClose,
            SelftestOp::DshList,
            SelftestOp::DshWho,
            SelftestOp::DshAudit,
            SelftestOp::RunResources,
            SelftestOp::RunEnd,
        ]
    } else {
        vec![
            SelftestOp::RegisterResource,
            SelftestOp::DshLaunch,
            SelftestOp::DshPrompt,
            SelftestOp::DshEvents,
            SelftestOp::DshClose,
            SelftestOp::DshList,
            SelftestOp::DshWho,
            SelftestOp::DshAudit,
            SelftestOp::DshGetResult,
            SelftestOp::AskWaiterCount,
            SelftestOp::ObservePendingWait,
            SelftestOp::RunResources,
            SelftestOp::RunEnd,
        ]
    };
    let run_auth = match SelftestRunAuth::begin(
        paths,
        &combo_auth_id,
        host,
        allowed_ops,
        Some(&ws.root),
        use_existing_auth,
        opts.timeout_secs.saturating_mul(2).clamp(300, 1800),
    ) {
        Ok(auth) => auth,
        Err(e) => {
            let _ = ws.remove(paths.uid);
            return CombinationReport {
                host: host.as_str().to_string(),
                host_version,
                host_surface,
                client: "dsh".to_string(),
                client_version,
                status: SelftestStatus::Fail,
                reason_code: Some(e.code.as_str().to_string()),
                block_reason: None,
                message: Some(e.message),
                isolation: isolation_label.to_string(),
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
    };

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
        run_auth,
    );

    let mut scenarios = Vec::new();
    let mut top_reason: Option<String> = None;
    let mut top_block_reason: Option<SelftestBlockReason> = None;
    let mut top_message: Option<String> = None;
    let mut status;

    if !has_safe_auth {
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
                    block_reason: None,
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
                    acp_evidence: None,
                    s4_evidence: None,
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
                        block_reason: Some(SelftestBlockReason::AuthenticationRequired),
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
                        acp_evidence: None,
                        s4_evidence: None,
                        duration_ms: 0,
                    });
                }
                status = SelftestStatus::Unverified;
                top_reason = Some("authentication_unavailable".to_string());
                top_block_reason = Some(SelftestBlockReason::AuthenticationRequired);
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
                if status != SelftestStatus::Pass {
                    if let Some(first_issue) = scenarios.iter().find(|s| s.status == status) {
                        top_reason = first_issue.reason_code.clone();
                        top_block_reason = first_issue.block_reason;
                        top_message = first_issue.message.clone();
                    }
                }

                // F10(a) & Ruling #184 §1B: verify real per-run daemon delivery-path audit
                // (`pane_input_writes == 0 && forbidden_pane_input_attempts == 0`).
                match dsh_env.dsh_audit() {
                    Ok(audit) => {
                        if audit.pane_input_writes != 0 || audit.forbidden_pane_input_attempts != 0
                        {
                            status = SelftestStatus::Fail;
                            top_reason = Some("forbidden_pane_input_detected".to_string());
                            top_block_reason = None;
                            top_message = Some(format!(
                                "dsh delivery audit recorded {} pane-input writes and {} forbidden pane-input attempts (expected 0)",
                                audit.pane_input_writes, audit.forbidden_pane_input_attempts
                            ));
                        } else if status == SelftestStatus::Pass {
                            top_message = Some(format!(
                                "acp_deliveries={} pane_input_writes={} forbidden_pane_input_attempts={} selected_models={}",
                                audit.acp_deliveries,
                                audit.pane_input_writes,
                                audit.forbidden_pane_input_attempts,
                                dsh_env.selected_models.join(","),
                            ));
                        }
                    }
                    Err(e) if status == SelftestStatus::Pass => {
                        status = SelftestStatus::Fail;
                        top_reason = Some("audit_unavailable".to_string());
                        top_block_reason = None;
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
                    top_block_reason = Some(SelftestBlockReason::AuthenticationRequired);
                    top_message = Some(err.message);
                } else {
                    status = SelftestStatus::Fail;
                    top_reason = Some(err.code.as_str().to_string());
                    top_message = Some(err.message);
                }
            }
        }
    }

    // F10(b): Recover any daemon-side resources/bindings created before an RPC error or IPC drop
    // so both cleanup and `--keep-on-fail` account for 100% of host resources & live bindings.
    dsh_env.reconcile_run_resources(&mut manifest, &ws.manifest_path);

    let mut cleanup = CleanupReport {
        created: manifest.resources.len() + dsh_env.launch_failure_cleaned.len(),
        removed: 0,
        retained: Vec::new(),
        closed_bindings: 0,
        retained_bindings: Vec::new(),
        errors: Vec::new(),
    };
    let mut workspace_retained = None;

    if status != SelftestStatus::Pass && opts.keep_on_fail {
        // Ruling #184 §1.1 item 7 (MF-D3) & F10(b): NEVER retain live authenticated `dsh` ACP
        // sessions or in-memory credentials under `--keep-on-fail`. Unconditionally close all
        // daemon-held `dsh` ACP bindings first while retaining non-secret host resources, and
        // track `closed_bindings` separately from host `removed` so `created = removed + retained`.
        let closed = dsh_env.close_all_dsh_bindings();
        cleanup.closed_bindings = closed.closed;
        cleanup.retained_bindings = closed.retained_bindings;
        cleanup.removed = dsh_env.launch_failure_cleaned.len();
        cleanup.errors.extend(closed.errors);
        cleanup
            .errors
            .extend(dsh_env.launch_cleanup_errors.iter().cloned());
        for rec in &manifest.resources {
            cleanup
                .retained
                .push(format!("{}:{}:{}", rec.host, rec.kind, rec.id));
        }
        workspace_retained = Some(ws.root.to_string_lossy().into_owned());
        let _ = write_private_json(&ws.manifest_path, &manifest);
        if !cleanup.errors.is_empty() && status != SelftestStatus::Fail {
            status = SelftestStatus::Fail;
            top_reason = Some("cleanup_failed".to_string());
            top_block_reason = None;
            top_message = Some(cleanup.errors.join("; "));
        }
    } else {
        let teardown = dsh_env.cleanup(&manifest, run_id);
        cleanup.removed = teardown.removed + dsh_env.launch_failure_cleaned.len();
        cleanup.retained.extend(teardown.retained);
        cleanup.closed_bindings = teardown.closed_bindings;
        cleanup.retained_bindings.extend(teardown.retained_bindings);
        cleanup.errors.extend(teardown.errors);
        for err in &dsh_env.launch_cleanup_errors {
            if !cleanup.errors.contains(err) {
                cleanup.errors.push(err.clone());
            }
        }
        if !cleanup.retained.is_empty() || !cleanup.retained_bindings.is_empty() {
            workspace_retained = Some(ws.root.to_string_lossy().into_owned());
            let _ = write_private_json(&ws.manifest_path, &manifest);
        } else if let Err(e) = ws.remove(paths.uid) {
            cleanup
                .errors
                .push(format!("failed to remove temp workspace: {e}"));
        }
        if !cleanup.errors.is_empty() && status != SelftestStatus::Fail {
            status = SelftestStatus::Fail;
            top_reason = Some("cleanup_failed".to_string());
            top_block_reason = None;
            top_message = Some(cleanup.errors.join("; "));
        }
    }

    // S2 + P5: ALWAYS revoke selftest authorization and release accurately-owned daemon ACP
    // bindings via `run_end` (`revoke_selftest_run` -> `evict_matching_grants`), even when host
    // cleanup refused and retained resources!
    dsh_env.run_auth.revoke();

    if let Some((ref repo_top, ref before_lines)) = repo_status_before {
        let ignored_prefix = workspace_retained.as_ref().map(|_| ws.root.as_path());
        if let Some(diff_msg) =
            detect_unexpected_repo_changes(repo_top, before_lines, ignored_prefix)
        {
            cleanup.errors.push(diff_msg.clone());
            if status != SelftestStatus::Fail {
                status = SelftestStatus::Fail;
                top_reason = Some("repo_modified".to_string());
                top_block_reason = None;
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
        block_reason: top_block_reason,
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

struct CloseAllBindingsReport {
    closed: usize,
    retained_bindings: Vec<String>,
    errors: Vec<String>,
    identity_refused: Vec<(String, String)>,
}

enum CloseBindingError {
    IdentityRefused(String),
    Other(String),
}

impl CloseBindingError {
    fn into_message(self) -> String {
        match self {
            CloseBindingError::IdentityRefused(msg) | CloseBindingError::Other(msg) => msg,
        }
    }
}

/// Select the best verified `(pid, start_us)` pair from a daemon-tracked `OwnedRunResource`,
/// preferring any pair with `start_us.is_some()` over an unverified `(Some(pid), None)` pair
/// and never cross-pairing a PID with another process's start time.
fn select_reconciled_process_identity(
    terminal_pid: Option<u32>,
    terminal_start_us: Option<u64>,
    wrapper_pid: Option<u32>,
    wrapper_start_us: Option<u64>,
    dsh_pid: Option<u32>,
    dsh_start_us: Option<u64>,
) -> (Option<u32>, Option<u64>) {
    if let (Some(tp), Some(ts)) = (terminal_pid, terminal_start_us) {
        return (Some(tp), Some(ts));
    }
    if let (Some(wp), Some(ws)) = (wrapper_pid, wrapper_start_us) {
        return (Some(wp), Some(ws));
    }
    if let (Some(dp), Some(ds)) = (dsh_pid, dsh_start_us) {
        return (Some(dp), Some(ds));
    }
    if let Some(tp) = terminal_pid {
        (Some(tp), None)
    } else if let Some(wp) = wrapper_pid {
        (Some(wp), None)
    } else if let Some(dp) = dsh_pid {
        (Some(dp), None)
    } else {
        (None, None)
    }
}

/// Reconcile a `(pid, start_us)` pair onto an existing `ResourceRecord` without ever producing a
/// mismatched `(pid_a, start_us_b)` tuple:
/// - Preserves any already-verified `(Some(_), Some(_))` pair unchanged.
/// - Upgrades an unverified record atomically when incoming carries a verified `(Some(p), Some(st))`.
/// - Only fills `process_pid` from an unverified `(Some(p), None)` when both fields are `None`.
fn merge_reconciled_process_identity(
    existing: &mut ResourceRecord,
    pid: Option<u32>,
    start_us: Option<u64>,
) -> bool {
    if existing.process_pid.is_some() && existing.process_start_us.is_some() {
        return false;
    }
    match (pid, start_us) {
        (Some(p), Some(st)) => {
            let changed = existing.process_pid != Some(p) || existing.process_start_us != Some(st);
            existing.process_pid = Some(p);
            existing.process_start_us = Some(st);
            changed
        }
        (Some(p), None) => {
            if existing.process_pid.is_none() && existing.process_start_us.is_none() {
                existing.process_pid = Some(p);
                true
            } else {
                false
            }
        }
        (None, _) => false,
    }
}

fn reconcile_owned_run_resources(
    run_id: &str,
    resources: Vec<OwnedRunResource>,
    bound_panes: &mut Vec<BoundDshTracking>,
    launch_failure_cleaned: &mut Vec<String>,
    launch_cleanup_errors: &mut Vec<String>,
    manifest: &mut ResourceManifest,
    manifest_path: &Path,
) {
    for r in resources {
        if r.state == LaunchResourceState::Bound {
            if let Some(ref inst) = r.instance_id {
                if !bound_panes
                    .iter()
                    .any(|x| x.endpoint == r.endpoint && x.pane_id == r.pane_id)
                {
                    bound_panes.push(BoundDshTracking {
                        endpoint: r.endpoint.clone(),
                        host_generation: r.host_generation.clone(),
                        core_id: r.core_id.clone(),
                        pane_id: r.pane_id.clone(),
                        instance_id: inst.clone(),
                    });
                }
            }
        }
        if r.host != HostKind::Hc || r.kind != "hc_terminal" {
            continue;
        }
        let already_in_manifest = manifest
            .resources
            .iter()
            .any(|m| m.host == "hc" && m.kind == "hc_terminal" && m.id == r.pane_id);
        match r.state {
            LaunchResourceState::CleanedOnLaunchFailure => {
                if !already_in_manifest && !launch_failure_cleaned.iter().any(|p| p == &r.pane_id) {
                    launch_failure_cleaned.push(r.pane_id);
                }
            }
            LaunchResourceState::Launching
            | LaunchResourceState::Bound
            | LaunchResourceState::Closed
            | LaunchResourceState::CleanupFailedRetained => {
                let (pid, start_us) = select_reconciled_process_identity(
                    r.terminal_pid,
                    r.terminal_start_us,
                    r.wrapper_pid,
                    r.wrapper_start_us,
                    r.dsh_pid,
                    r.dsh_start_us,
                );
                let cleanup_refused = if r.state == LaunchResourceState::CleanupFailedRetained {
                    Some(r.cleanup_error.clone().unwrap_or_else(|| {
                        format!(
                            "refused cleanup of hc_terminal {}: daemon mid-launch guard retained terminal",
                            r.pane_id
                        )
                    }))
                } else {
                    None
                };
                if let Some(existing) = manifest
                    .resources
                    .iter_mut()
                    .find(|m| m.host == "hc" && m.kind == "hc_terminal" && m.id == r.pane_id)
                {
                    let mut changed = merge_reconciled_process_identity(existing, pid, start_us);
                    if existing.cleanup_refused.is_none() && cleanup_refused.is_some() {
                        existing.cleanup_refused = cleanup_refused.clone();
                        changed = true;
                    }
                    if changed {
                        let _ = write_private_json(manifest_path, manifest);
                    }
                } else {
                    manifest.push_and_save(
                        manifest_path,
                        ResourceRecord {
                            run_id: run_id.to_string(),
                            kind: "hc_terminal".to_string(),
                            host: "hc".to_string(),
                            id: r.pane_id.clone(),
                            endpoint: Some(r.endpoint.clone()),
                            host_generation: valid_hc_core_id(r.core_id.as_deref())
                                .map(str::to_string),
                            instance_id: r.instance_id.clone(),
                            process_pid: pid,
                            process_start_us: start_us,
                            cleanup_refused,
                            created_at_ms: now_utc_ms(),
                        },
                    );
                }
                if r.state == LaunchResourceState::CleanupFailedRetained {
                    if let Some(err) = r.cleanup_error {
                        if !launch_cleanup_errors.contains(&err) {
                            launch_cleanup_errors.push(err);
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct BoundDshTracking {
    endpoint: String,
    host_generation: String,
    #[allow(dead_code)]
    core_id: Option<String>,
    pane_id: String,
    instance_id: String,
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
    bound_panes: Vec<BoundDshTracking>,
    launch_failure_cleaned: Vec<String>,
    launch_cleanup_errors: Vec<String>,
    selected_models: Vec<String>,
    run_auth: SelftestRunAuth,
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
        run_auth: SelftestRunAuth,
    ) -> Self {
        let patmat_exe = std::env::current_exe().unwrap_or_else(|_| ws.patmat_wrapper.clone());
        let (herdr, hc) = match host {
            HostKind::Herdr => (
                Some(HerdrSelftestEnv::new(
                    run_id, host_bin, ws, paths, orig_path, None,
                )),
                None,
            ),
            HostKind::Hc => (
                None,
                Some(HcSelftestEnv::new(
                    run_id, host_bin, ws, paths, orig_path, None,
                )),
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
            launch_failure_cleaned: Vec::new(),
            launch_cleanup_errors: Vec::new(),
            selected_models: Vec::new(),
            run_auth,
        }
    }

    /// Reconcile daemon-tracked run resources & live bindings into local tracking + manifest
    /// (F10b: recovers ownership after mid-launch failure or IPC drop after binding publish).
    fn reconcile_run_resources(&mut self, manifest: &mut ResourceManifest, manifest_path: &Path) {
        let Ok(res) = self.run_auth.fetch_resources() else {
            return;
        };
        reconcile_owned_run_resources(
            &self.run_id,
            res.resources,
            &mut self.bound_panes,
            &mut self.launch_failure_cleaned,
            &mut self.launch_cleanup_errors,
            manifest,
            manifest_path,
        );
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
                        process_pid: None,
                        process_start_us: None,
                        cleanup_refused: None,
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
                            process_pid: None,
                            process_start_us: None,
                            cleanup_refused: None,
                            created_at_ms: now_utc_ms(),
                        },
                    );
                    self.run_auth.register_resource(
                        HostKind::Herdr,
                        &socket_path,
                        &host_gen,
                        None,
                        &pane,
                        "herdr_pane",
                    )?;
                    panes.push(pane);
                }
                Ok((h.session_name.clone(), socket_path, host_gen, panes))
            }
            HostKind::Hc => {
                let hc = self.hc.as_mut().expect("hc env present");
                for dir in [&hc.xdg_run, &hc.xdg_state, &hc.xdg_cfg] {
                    let mut db = DirBuilder::new();
                    db.recursive(true);
                    #[cfg(unix)]
                    db.mode(0o700);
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
                let raw_core_id = start_val.pointer("/core/id").and_then(Value::as_str);
                let core_id = valid_hc_core_id(raw_core_id)
                    .ok_or_else(|| {
                        PatmatError::new(
                            ErrorCode::HostUnsupported,
                            "hc server start --json response missing valid /core/id (empty or unknown)",
                        )
                        .with_stage("selftest")
                        .with_host("hc")
                    })?
                    .to_string();
                let sock_path = hc
                    .xdg_run
                    .join("herdr-core")
                    .join(format!("{}.sock", hc.session_name));
                let socket_str = sock_path.to_string_lossy().into_owned();
                let host_gen = socket_generation(&socket_str);
                hc.core_id = Some(core_id.clone());
                hc.socket_path = Some(socket_str.clone());
                hc.socket_generation = Some(host_gen.clone());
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
                        process_pid: None,
                        process_start_us: None,
                        cleanup_refused: None,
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
        db.recursive(true);
        #[cfg(unix)]
        db.mode(0o700);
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
        let hc_core_id = self.hc.as_ref().and_then(|h| h.core_id.clone());
        let req = DshLaunchRequest {
            run_id: Some(self.run_auth.run_id.clone()),
            auth_token: Some(self.run_auth.auth_token.clone()),
            host: self.host,
            session_name: session_name.to_string(),
            endpoint: endpoint.to_string(),
            host_generation: host_gen.to_string(),
            hc_core_id,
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
            match client.call_with_timeout("selftest", &params, Duration::from_secs(60)) {
                Ok(s) => s,
                Err(err) => {
                    // F10(b): Immediately recover resource/binding ownership via run registration
                    // if the RPC failed or the IPC connection dropped mid-launch / after publish.
                    self.reconcile_run_resources(manifest, manifest_path);
                    return Err(err);
                }
            };
        self.bound_panes.push(BoundDshTracking {
            endpoint: summary.endpoint.clone(),
            host_generation: host_gen.to_string(),
            core_id: summary.core_id.clone(),
            pane_id: summary.pane_id.clone(),
            instance_id: summary.instance_id.clone(),
        });

        if self.host == HostKind::Hc {
            let core_id = valid_hc_core_id(summary.core_id.as_deref())
                .or_else(|| {
                    self.hc
                        .as_ref()
                        .and_then(|h| valid_hc_core_id(h.core_id.as_deref()))
                })
                .map(str::to_string);
            let process_start_us = summary.wrapper_start_us;
            manifest.push_and_save(
                manifest_path,
                ResourceRecord {
                    run_id: self.run_id.clone(),
                    kind: "hc_terminal".to_string(),
                    host: "hc".to_string(),
                    id: summary.pane_id.clone(),
                    endpoint: Some(endpoint.to_string()),
                    host_generation: core_id,
                    instance_id: Some(summary.instance_id.clone()),
                    process_pid: Some(summary.wrapper_pid),
                    process_start_us,
                    cleanup_refused: None,
                    created_at_ms: now_utc_ms(),
                },
            );
        }

        Ok(summary)
    }

    fn close_one_dsh(&self, target: &BoundDshTracking) -> Result<(), CloseBindingError> {
        let mut client = DaemonClient::connect_existing(&self.paths, ClientKind::Selftest)
            .map_err(|e| {
                CloseBindingError::Other(format!(
                    "failed connecting to daemon to close dsh ACP binding {}: {}",
                    target.pane_id, e.message
                ))
            })?;
        let params = json!({
            "action": "dsh_close",
            "run_id": self.run_auth.run_id,
            "auth_token": self.run_auth.auth_token,
            "host": self.host,
            "endpoint": target.endpoint,
            "pane_id": target.pane_id,
            "expected_instance_id": target.instance_id,
            "expected_host_generation": target.host_generation,
        });
        let outcome: DshCloseOutcome = client
            .call_with_timeout("selftest", &params, Duration::from_secs(10))
            .map_err(|e| {
                let msg = format!(
                    "failed closing dsh ACP binding {}: {}",
                    target.pane_id, e.message
                );
                if matches!(
                    e.code,
                    ErrorCode::StaleInstance | ErrorCode::IdentityUnverified
                ) {
                    CloseBindingError::IdentityRefused(msg)
                } else {
                    CloseBindingError::Other(msg)
                }
            })?;
        if outcome.closed || (outcome.target_gone && outcome.status == "already_gone") {
            Ok(())
        } else {
            Err(CloseBindingError::Other(format!(
                "dsh_close did not close binding {} (closed={}, target_gone={}, status={})",
                target.pane_id, outcome.closed, outcome.target_gone, outcome.status
            )))
        }
    }

    fn close_all_dsh_bindings(&mut self) -> CloseAllBindingsReport {
        let existing = std::mem::take(&mut self.bound_panes);
        let mut still_bound = Vec::new();
        let mut closed = 0usize;
        let mut retained_bindings = Vec::new();
        let mut errors = Vec::new();
        let mut identity_refused = Vec::new();
        for target in existing {
            match self.close_one_dsh(&target) {
                Ok(()) => closed += 1,
                Err(err) => {
                    retained_bindings.push(format!(
                        "{}:dsh_binding:{}",
                        self.host.as_str(),
                        target.pane_id
                    ));
                    match err {
                        CloseBindingError::IdentityRefused(msg) => {
                            identity_refused.push((target.pane_id.clone(), msg.clone()));
                            errors.push(msg);
                        }
                        CloseBindingError::Other(msg) => {
                            errors.push(msg);
                        }
                    }
                    // F10(b): NEVER drop failed closes from the tracking set!
                    still_bound.push(target);
                }
            }
        }
        self.bound_panes = still_bound;
        CloseAllBindingsReport {
            closed,
            retained_bindings,
            errors,
            identity_refused,
        }
    }

    fn dsh_who(&self, endpoint: &str, pane_id: &str) -> Result<WhoResult, PatmatError> {
        let mut client = DaemonClient::connect_existing(&self.paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "dsh_who",
            "run_id": self.run_auth.run_id,
            "auth_token": self.run_auth.auth_token,
            "host": self.host,
            "endpoint": endpoint,
            "pane_id": pane_id,
        });
        client.call_with_timeout("selftest", &params, Duration::from_secs(10))
    }

    fn dsh_audit(&self) -> Result<DshDeliveryAudit, PatmatError> {
        let mut client = DaemonClient::connect_existing(&self.paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "dsh_audit",
            "run_id": self.run_auth.run_id,
            "auth_token": self.run_auth.auth_token,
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
        // F10(b): failed closes must NOT be dropped from tracking; only explicit target-gone /
        // stale-instance counts as exited (never connection/auth failures!).
        let target_tracking = self
            .bound_panes
            .iter()
            .find(|b| b.endpoint == summary.endpoint && b.pane_id == summary.pane_id)
            .cloned()
            .unwrap_or(BoundDshTracking {
                endpoint: summary.endpoint.clone(),
                host_generation: host_gen.clone(),
                core_id: summary.core_id.clone(),
                pane_id: summary.pane_id.clone(),
                instance_id: summary.instance_id.clone(),
            });
        if let Err(close_err) = self.close_one_dsh(&target_tracking) {
            return Err(
                PatmatError::new(ErrorCode::InternalError, close_err.into_message())
                    .with_stage("selftest")
                    .with_host(self.host.as_str()),
            );
        }
        self.bound_panes
            .retain(|b| !(b.endpoint == summary.endpoint && b.pane_id == summary.pane_id));
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        let mut excluded = false;
        while Instant::now() < exit_deadline {
            match self.dsh_who(&summary.endpoint, &summary.pane_id) {
                Err(e)
                    if matches!(
                        e.code,
                        ErrorCode::StaleInstance
                            | ErrorCode::TargetNotFound
                            | ErrorCode::TargetGone
                    ) =>
                {
                    // Expected once binding is evicted and host terminal returned to shell/finished!
                    excluded = true;
                    break;
                }
                Err(e) => {
                    // Connection failure / AuthDenied / HostUnavailable MUST NOT count as exited!
                    return Err(e);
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
        if audit.pane_input_writes != 0 || audit.forbidden_pane_input_attempts != 0 {
            return Err(PatmatError::new(
                ErrorCode::InternalError,
                format!(
                    "dsh delivery audit recorded {} pane-input writes and {} forbidden pane-input attempts during probe (expected 0)",
                    audit.pane_input_writes, audit.forbidden_pane_input_attempts
                ),
            )
            .with_stage("selftest")
            .with_host(self.host.as_str()));
        }

        Ok(format!(
            "acp_session_id={} agent={}/{} pane={} wrapper_pid={} dsh_pid={} mcp_mounted={} mcp_child_verified={} model_options={} post_exit_excluded=true acp_deliveries={} pane_input_writes={} forbidden_pane_input_attempts={}",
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
            audit.forbidden_pane_input_attempts,
        ))
    }
}

impl IsolatedHostEnv for DshSelftestEnv {
    fn selftest_run_auth(&self) -> Option<&SelftestRunAuth> {
        Some(&self.run_auth)
    }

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
        self.send_user_prompt_tracked(slot, prompt).map(|_| ())
    }

    fn send_user_prompt_tracked(
        &self,
        slot: &AgentSlot,
        prompt: &str,
    ) -> Result<Option<u64>, PatmatError> {
        let endpoint = self.slot_endpoint(slot);
        let mut client = DaemonClient::connect_existing(&self.paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "dsh_prompt",
            "run_id": self.run_auth.run_id,
            "auth_token": self.run_auth.auth_token,
            "host": self.host,
            "endpoint": endpoint,
            "pane_id": slot.pane_id,
            "prompt": prompt,
            "wait_complete": false,
            "timeout_secs": 35,
        });
        let snap: AcpTranscriptSnapshot =
            client.call_with_timeout("selftest", &params, Duration::from_secs(45))?;
        Ok(snap.last_prompt_id.or(snap.inflight_prompt_id))
    }

    fn acp_snapshot(
        &self,
        paths: &RuntimePaths,
        slot: &AgentSlot,
    ) -> Option<AcpTranscriptSnapshot> {
        let endpoint = self.slot_endpoint(slot);
        let mut client = DaemonClient::connect_existing(paths, ClientKind::Selftest).ok()?;
        let params = json!({
            "action": "dsh_events",
            "run_id": self.run_auth.run_id,
            "auth_token": self.run_auth.auth_token,
            "host": self.host,
            "endpoint": endpoint,
            "pane_id": slot.pane_id,
        });
        client
            .call_with_timeout("selftest", &params, Duration::from_secs(10))
            .ok()
    }

    fn read_screen(&self, slot: &AgentSlot) -> Result<String, PatmatError> {
        let endpoint = self.slot_endpoint(slot);
        let mut client = DaemonClient::connect_existing(&self.paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "dsh_events",
            "run_id": self.run_auth.run_id,
            "auth_token": self.run_auth.auth_token,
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
        let mut client = DaemonClient::connect_existing(paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "dsh_get_result",
            "run_id": self.run_auth.run_id,
            "auth_token": self.run_auth.auth_token,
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
        let mut client = match DaemonClient::connect_existing(paths, ClientKind::Selftest) {
            Ok(c) => c,
            Err(e) => return CancellableCall::Err(e),
        };
        let params = json!({
            "action": "dsh_get_result",
            "run_id": self.run_auth.run_id,
            "auth_token": self.run_auth.auth_token,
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

    fn observe_ask_waiter_count(
        &self,
        paths: &RuntimePaths,
        slot: &AgentSlot,
        ask_id: &str,
    ) -> Result<AskWaiterCountSnapshot, PatmatError> {
        let endpoint = self.slot_endpoint(slot);
        let mut client = DaemonClient::connect_existing(paths, ClientKind::Selftest)?;
        let params = json!({
            "action": "ask_waiter_count",
            "run_id": self.run_auth.run_id,
            "auth_token": self.run_auth.auth_token,
            "ask_id": ask_id,
            "host": self.host,
            "endpoint": endpoint,
            "pane_id": slot.pane_id,
        });
        client.call_with_timeout("selftest", &params, Duration::from_secs(5))
    }

    fn observe_unknown_wait_cancellable(
        &self,
        paths: &RuntimePaths,
        slot: &AgentSlot,
        ask_id: &str,
        wait_seconds: u64,
        attributed_receipt_verified: bool,
        cancel: &CancelToken,
    ) -> CancellableCall<GetResultResult> {
        let endpoint = self.slot_endpoint(slot);
        let mut client = match DaemonClient::connect_existing(paths, ClientKind::Selftest) {
            Ok(c) => c,
            Err(e) => return CancellableCall::Err(e),
        };
        let params = json!({
            "action": "observe_pending_wait",
            "run_id": self.run_auth.run_id,
            "auth_token": self.run_auth.auth_token,
            "ask_id": ask_id,
            "wait_seconds": wait_seconds,
            "attributed_receipt_verified": attributed_receipt_verified,
            "host": self.host,
            "endpoint": endpoint,
            "pane_id": slot.pane_id,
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
        // MF-01 & #205 B3: Submit via the real `dsh` instance's mounted ordinary `patmat-rs mcp`
        // child so kernel `peer_pid` provenance is strictly enforced.
        // - Enforce requester & target idle + empty notification queue BEFORE submitting.
        // - Use strict turn-ending instructions (`wait_seconds=0`, END THIS TURN immediately).
        // - ONLY wait & retry on definite local pre-write ACP prompt admission rejection (`Busy`).
        // - NEVER duplicate asks based on screen `"busy"`/error text or `delivery=failed`!
        if !self.wait_until_slot_idle(paths, requester, deadline) {
            return Err(PatmatError::new(
                ErrorCode::Busy,
                format!(
                    "dsh requester {} did not become idle before submitting ask ({subject})",
                    requester.name
                ),
            )
            .with_stage("selftest")
            .with_host(self.host.as_str()));
        }
        if !self.wait_until_slot_idle(paths, target, deadline) {
            return Err(PatmatError::new(
                ErrorCode::Busy,
                format!(
                    "dsh target {} did not become idle before submitting ask ({subject})",
                    target.name
                ),
            )
            .with_stage("selftest")
            .with_host(self.host.as_str()));
        }

        let prompt = format!(
            "Patmat selftest S1 (read-only; do NOT edit files or run shell commands): \
             Call the patmat MCP `ask` tool exactly once with to=\"{}\", subject=\"{}\", \
             wait_seconds=0, and body=\"{}\". \
             Print the returned ask ID and END THIS TURN immediately. \
             Do not wait, poll, retry, call get_result, tell, or use other tools. \
             If the tool fails, report the error and END THIS TURN.",
            target.name, subject, body
        );
        let id_prefix = format!("{}-", requester.name);
        let screen_before = self.read_screen(requester).unwrap_or_default();
        let snap_before = self.acp_snapshot(paths, requester);
        let mut last_err: Option<PatmatError> = None;
        let mut admitted_prompt_id: Option<u64> = None;

        // Only retry definite local pre-write ACP prompt admission rejection (`ErrorCode::Busy`).
        let mut prompt_admitted = false;
        while Instant::now() < deadline {
            match self.send_user_prompt_tracked(requester, &prompt) {
                Ok(pid) => {
                    admitted_prompt_id = pid;
                    prompt_admitted = true;
                    break;
                }
                Err(e) if e.code == ErrorCode::Busy => {
                    last_err = Some(e);
                    if !self.wait_until_slot_idle(
                        paths,
                        requester,
                        deadline.min(Instant::now() + Duration::from_secs(5)),
                    ) {
                        thread::sleep(Duration::from_millis(120));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        if !prompt_admitted {
            return Err(last_err.unwrap_or_else(|| {
                PatmatError::new(
                    ErrorCode::Busy,
                    format!(
                        "dsh requester {} remained busy and could not admit ask prompt ({subject})",
                        requester.name
                    ),
                )
                .with_stage("selftest")
                .with_host(self.host.as_str())
            }));
        }

        // Prompt was admitted ONCE — observe its real ask ID without EVER sending a second prompt!
        let before_max_tool_seq = snap_before
            .as_ref()
            .and_then(|s| s.tool_calls.iter().map(|t| t.event_seq).max())
            .unwrap_or(0);
        while Instant::now() < deadline {
            let delta_req = screen_delta(
                &screen_before,
                &self.read_screen(requester).unwrap_or_default(),
            );
            for cand in extract_prefixed_ids(&delta_req, &id_prefix) {
                if let Ok(res) = self.observe_get_result(paths, requester, &cand, 0) {
                    if res.record.to.pane_id == target.pane_id
                        && res.record.from.pane_id.as_deref() == Some(requester.pane_id.as_str())
                        && res.record.subject == subject
                    {
                        if res.record.delivery == "failed" {
                            return Err(PatmatError::new(
                                ErrorCode::DeliveryFailed,
                                format!(
                                    "dsh ask {cand} ({subject}) failed deterministic delivery to {}",
                                    target.name
                                ),
                            )
                            .with_stage("delivery")
                            .with_host(self.host.as_str()));
                        }
                        return Ok(cand);
                    }
                }
            }
            if let Some(snap) = self.acp_snapshot(paths, requester) {
                // Also inspect newly completed `ask` tool_call output in case assistant didn't print ID yet.
                for tc in &snap.tool_calls {
                    if tc.event_seq <= before_max_tool_seq {
                        continue;
                    }
                    if let Some(ref out) = tc.output_text {
                        for cand in extract_prefixed_ids(out, &id_prefix) {
                            if let Ok(res) = self.observe_get_result(paths, requester, &cand, 0) {
                                if res.record.to.pane_id == target.pane_id
                                    && res.record.from.pane_id.as_deref()
                                        == Some(requester.pane_id.as_str())
                                    && res.record.subject == subject
                                {
                                    if res.record.delivery == "failed" {
                                        return Err(PatmatError::new(
                                            ErrorCode::DeliveryFailed,
                                            format!(
                                                "dsh ask {cand} ({subject}) failed deterministic delivery to {}",
                                                target.name
                                            ),
                                        )
                                        .with_stage("delivery")
                                        .with_host(self.host.as_str()));
                                    }
                                    return Ok(cand);
                                }
                            }
                        }
                    }
                }
                let turn_finished = snap.status == "idle"
                    && snap.inflight_prompt_id.is_none()
                    && admitted_prompt_id.is_some_and(|pid| {
                        snap.state_transitions
                            .iter()
                            .any(|t| t.state == "turn_ended" && t.prompt_id == Some(pid))
                    });
                if turn_finished {
                    return Err(PatmatError::new(
                        ErrorCode::DeliveryFailed,
                        format!(
                            "dsh requester {} finished turn without recording ask ({subject}); refused to duplicate ask",
                            requester.name
                        ),
                    )
                    .with_stage("selftest")
                    .with_host(self.host.as_str()));
                }
            }
            thread::sleep(Duration::from_millis(50));
        }

        Err(PatmatError::new(
            ErrorCode::WaitTimeout,
            format!(
                "timed out waiting for dsh requester {} to submit ask ({subject})",
                requester.name
            ),
        )
        .with_stage("selftest")
        .with_host(self.host.as_str()))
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
            if let Ok(mut client) = DaemonClient::connect_existing(paths, ClientKind::Selftest) {
                let params = json!({
                    "action": "dsh_events",
                    "run_id": self.run_auth.run_id,
                    "auth_token": self.run_auth.auth_token,
                    "host": self.host,
                    "endpoint": ep,
                    "pane_id": slot.pane_id,
                });
                if let Ok(snap) = client.call_with_timeout::<_, AcpTranscriptSnapshot>(
                    "selftest",
                    &params,
                    Duration::from_secs(5),
                ) {
                    if snap.status == "idle" && snap.pending_notifications == 0 {
                        return true;
                    }
                    if snap.status == "exited" || snap.status == "blocked" {
                        return false;
                    }
                }
            }
            thread::sleep(Duration::from_millis(80));
        }
        false
    }

    fn cleanup(&mut self, manifest: &ResourceManifest, expected_run_id: &str) -> CleanupReport {
        // Close all daemon-held ACP sessions first so `dsh` & `dsh-bridge` exit cleanly.
        let closed = self.close_all_dsh_bindings();
        let mut report = if let Some(ref mut h) = self.herdr {
            h.cleanup(manifest, expected_run_id)
        } else if let Some(ref mut hc) = self.hc {
            hc.cleanup_with_identity_refusals(manifest, expected_run_id, &closed.identity_refused)
        } else {
            CleanupReport::default()
        };
        report.closed_bindings = closed.closed;
        report.retained_bindings = closed.retained_bindings;
        for err in closed.errors {
            if !report.errors.contains(&err) {
                report.errors.push(err);
            }
        }
        report
    }
}

impl Drop for DshSelftestEnv {
    fn drop(&mut self) {
        // RAII safety net: guarantee no live authenticated `dsh` ACP session or in-memory
        // credential can survive an unwind or early return.
        if !self.run_auth.is_revoked() {
            let _ = self.close_all_dsh_bindings();
            self.run_auth.revoke();
        }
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
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        #[cfg(windows)]
        let cands = [
            dir.join(format!("{name}.exe")),
            dir.join(format!("{name}.cmd")),
            dir.join(format!("{name}.bat")),
            dir.join(name),
        ];
        #[cfg(not(windows))]
        let cands = [dir.join(name)];
        for cand in cands {
            if let Ok(meta) = fs::metadata(&cand) {
                #[cfg(unix)]
                let exec = meta.is_file() && (meta.permissions().mode() & 0o111) != 0;
                #[cfg(not(unix))]
                let exec = meta.is_file();
                if exec {
                    return Some(cand);
                }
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

fn embedded_build_revision() -> String {
    crate::daemon::BUILD_REVISION.to_string()
}

fn socket_generation(path: &str) -> String {
    #[cfg(unix)]
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_symlink() {
            return format!("sock:{}:{}", meta.dev(), meta.ino());
        }
    }
    format!("logical:{path}")
}

fn write_private_json<T: Serialize>(path: &Path, val: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(val).map_err(std::io::Error::other)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(path)?;
    f.write_all(&bytes)?;
    f.write_all(b"\n")?;
    #[cfg(unix)]
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    #[cfg(windows)]
    let _ = patmat::sys_windows::apply_owner_only_dacl(path);
    Ok(())
}

#[cfg(all(test, unix))]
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
            turn: None,
            turn_state: None,
            terminal_outcome: None,
            result_status: None,
            queue_state: None,
            defer_reason: None,
            last_attempt_at: None,
            target_paused_reason: None,
            replaced_by: None,
            cancel_reason: None,
            task_kind: None,
            result_mode: None,
            result_source: None,
            result_availability: None,
            auto_result: None,
            discrepancy: None,
            parent_instance_id: None,
            elapsed_ms: None,
            completed_at: None,
            notification_suppressed: None,
            delivery_resolution: None,
            batch: None,
            retry_of_id: None,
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
            config_dir: tmp.path().join("config"),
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
            process_pid: None,
            process_start_us: None,
            cleanup_refused: None,
            created_at_ms: 1,
        };
        assert!(verify_cleanup_ownership(&rec, &rec.run_id, Some("sock:1:100")).is_ok());
        assert!(verify_cleanup_ownership(&rec, "st_other", Some("sock:1:100")).is_err());
        assert!(verify_cleanup_ownership(&rec, &rec.run_id, Some("sock:1:999")).is_err());
        assert!(verify_cleanup_ownership(&rec, &rec.run_id, None).is_err());
        assert!(verify_cleanup_ownership(&rec, &rec.run_id, Some("")).is_err());
        assert!(verify_cleanup_ownership(&rec, &rec.run_id, Some("unknown")).is_err());

        let unknown_expected = ResourceRecord {
            host_generation: Some("unknown".into()),
            ..rec.clone()
        };
        assert!(verify_cleanup_ownership(&unknown_expected, &rec.run_id, Some("unknown")).is_err());
        let missing_expected = ResourceRecord {
            host_generation: None,
            ..rec.clone()
        };
        assert!(
            verify_cleanup_ownership(&missing_expected, &rec.run_id, Some("sock:1:100")).is_err()
        );

        let prod_rec = ResourceRecord {
            id: "default".into(),
            ..rec
        };
        assert!(verify_cleanup_ownership(&prod_rec, &prod_rec.run_id, Some("sock:1:100")).is_err());
    }

    #[test]
    fn detects_client_runtime_billing_quota_and_auth_blocks() {
        assert_eq!(
            detect_client_runtime_block(
                "Claude Code can't use your Claude subscription, usually because a payment is past due"
            )
            .map(|b| b.reason),
            Some(SelftestBlockReason::Billing)
        );
        assert_eq!(
            detect_client_runtime_block("Error: insufficient_quota for model").map(|b| b.reason),
            Some(SelftestBlockReason::QuotaOrRateLimit)
        );
        assert_eq!(
            detect_client_runtime_block("1 (○) Upgrade to SuperGrok").map(|b| b.reason),
            Some(SelftestBlockReason::QuotaOrRateLimit)
        );
        assert_eq!(
            detect_client_runtime_block("Please log in to continue").map(|b| b.reason),
            Some(SelftestBlockReason::AuthenticationRequired)
        );
        assert_eq!(
            detect_client_runtime_block("Session expired. Please run `codex login`.")
                .map(|b| b.reason),
            Some(SelftestBlockReason::AuthenticationRequired)
        );
        assert_eq!(
            detect_client_runtime_block("Error: HTTP 429 rate_limit_exceeded").map(|b| b.reason),
            Some(SelftestBlockReason::QuotaOrRateLimit)
        );
        // Normal output & reply prose containing login/billing/approval keywords MUST NOT trigger!
        assert!(detect_client_runtime_block("Normal agent output READY").is_none());
        assert!(
            detect_client_runtime_block(
                "[pat&mat reply a-1] from=selftest-r\n请登录后再重试，token=PM1R-1234"
            )
            .is_none()
        );
        assert!(
            detect_client_runtime_block(
                "[acp_delivered_prompt]\nPlease log in or check payment is past due before testing"
            )
            .is_none()
        );
        assert!(
            detect_client_runtime_block(
                "Ack PM1R-1234: docs say \"Please log in\" or \"请登录\" when expired."
            )
            .is_none()
        );
        assert!(
            detect_client_runtime_block("请登录系统并确认权限").is_none(),
            "ordinary Chinese prose containing '请登录' must not false-positive"
        );
        assert!(
            detect_client_runtime_block("Awaiting approval from reviewer in PR #42").is_none(),
            "prose containing approval words must not false-positive without reliable approval signal"
        );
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
        assert_eq!(cfg["permissions"]["ask"], json!([]));
        assert_eq!(cfg["statusLine"], json!({"enabled": false}));
        assert_eq!(cfg["title"], json!({"enabled": false}));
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
            config_dir: tmp.path().join("config"),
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
            config_dir: tmp.path().join("config"),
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
                turn: None,
                turn_state: None,
                terminal_outcome: None,
                result_status: None,
                queue_state: None,
                defer_reason: None,
                last_attempt_at: None,
                target_paused_reason: None,
                replaced_by: None,
                cancel_reason: None,
                task_kind: None,
                result_mode: None,
                result_source: None,
                result_availability: None,
                auto_result: None,
                discrepancy: None,
                parent_instance_id: None,
                elapsed_ms: None,
                completed_at: None,
                notification_suppressed: None,
                delivery_resolution: None,
                batch: None,
                retry_of_id: None,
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

    #[test]
    fn issue_a_agy_1530_effective_permissions_14_allows_array_semantics_decision_probe_and_shared_turbo_block()
     {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws_root = tmp.path().join("ws");
        let work_dir = ws_root.join("work");
        let wrapper = ws_root.join("bin/patmat");
        fs::create_dir_all(home.join(".gemini/antigravity-cli")).unwrap();
        fs::create_dir_all(home.join(".gemini/config")).unwrap();
        fs::create_dir_all(&work_dir).unwrap();

        // 1. Replicate the exact user `settings.json` with 14 allows (including `command(*)`,
        //    `command(git checkout)`, `command(patmat)`, MCP rules), 4 denies, `always-proceed`,
        //    `allowNonWorkspaceAccess: true`, enabled command `statusLine`, and old trustedWorkspaces!
        let user_settings = json!({
            "toolPermission": "always-proceed",
            "allowNonWorkspaceAccess": true,
            "agentMode": "auto",
            "trustedWorkspaces": ["/Users/example/other-project"],
            "statusLine": { "enabled": true, "command": "echo hi" },
            "title": { "enabled": true },
            "permissions": {
                "allow": [
                    "command(*)",
                    "command(git checkout)",
                    "command(patmat)",
                    "command(ls)",
                    "command(cat)",
                    "command(rg)",
                    "command(cargo)",
                    "command(npm)",
                    "mcp(github:*)",
                    "mcp(linear:*)",
                    "mcp(patmat:*)",
                    "mcp(filesystem:*)",
                    "read_url(*)",
                    "write_file(*)"
                ],
                "deny": [
                    "command(sudo)",
                    "command(dd)",
                    "command(mkfs)",
                    "command(shutdown)"
                ],
                "ask": [
                    "command(docker)"
                ]
            }
        });
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            serde_json::to_string_pretty(&user_settings).unwrap(),
        )
        .unwrap();

        let session_settings = build_agy_selftest_settings(&work_dir, &wrapper);
        // Verify exact Issue A §3 fields on `build_agy_selftest_settings`.
        assert_eq!(session_settings["permissions"]["ask"], json!([]));
        assert_eq!(session_settings["statusLine"], json!({"enabled": false}));
        assert_eq!(session_settings["title"], json!({"enabled": false}));

        // 2. Verify array semantics: omitted `ask` keeps disk `ask`; explicit `ask: []` replaces it;
        //    explicit `allow: [wrapper]` replaces (never appends to) disk's 14 allows!
        let mut omitted_ask_session = session_settings.clone();
        omitted_ask_session["permissions"]
            .as_object_mut()
            .unwrap()
            .remove("ask");
        let eff_omitted =
            compute_agy_effective_settings(&user_settings, &omitted_ask_session).unwrap();
        assert_eq!(
            eff_omitted["permissions"]["ask"],
            json!(["command(docker)"]),
            "omitted session permissions.ask MUST preserve disk permissions.ask"
        );
        let eff_explicit =
            compute_agy_effective_settings(&user_settings, &session_settings).unwrap();
        assert_eq!(
            eff_explicit["permissions"]["ask"],
            json!([]),
            "explicit empty permissions.ask: [] MUST replace disk permissions.ask"
        );
        assert_eq!(
            eff_explicit["permissions"]["allow"],
            json!([format!("command({})", wrapper.display())]),
            "explicit non-empty permissions.allow MUST replace (not append) disk's 14 allows"
        );
        assert_eq!(eff_explicit["toolPermission"], "request-review");
        assert_eq!(eff_explicit["allowNonWorkspaceAccess"], false);
        assert_eq!(eff_explicit["agentMode"], "");
        assert_eq!(
            eff_explicit["trustedWorkspaces"],
            json!([work_dir.to_string_lossy()])
        );
        assert_eq!(eff_explicit["statusLine"], json!({"enabled": false}));

        // 3. Verifiable permission decision probe: ONLY wrapper is AutoAllow; all other commands,
        //    MCP, writes, URLs, and out-of-workspace reads are Deny or Ask!
        verify_agy_effective_permission_decisions(&eff_explicit, &wrapper, &work_dir).unwrap();
        assert_eq!(
            evaluate_agy_permission_decision(
                &eff_explicit,
                &AgyAction::Command(wrapper.to_string_lossy().into_owned()),
                &work_dir
            ),
            AgyPermissionDecision::AutoAllow
        );
        assert_eq!(
            evaluate_agy_permission_decision(
                &eff_explicit,
                &AgyAction::Command("git checkout main".into()),
                &work_dir
            ),
            AgyPermissionDecision::Deny
        );
        assert_eq!(
            evaluate_agy_permission_decision(
                &eff_explicit,
                &AgyAction::Command("patmat who".into()),
                &work_dir
            ),
            AgyPermissionDecision::Ask
        );
        assert_eq!(
            evaluate_agy_permission_decision(
                &eff_explicit,
                &AgyAction::Mcp("github:create_issue".into()),
                &work_dir
            ),
            AgyPermissionDecision::Deny
        );
        assert_eq!(
            evaluate_agy_permission_decision(
                &eff_explicit,
                &AgyAction::ReadFile(PathBuf::from("/Users/example/other-project/secret.txt")),
                &work_dir
            ),
            AgyPermissionDecision::Deny
        );

        // 4a. On verified `agy 1.5.30` with CLEAN shared config.json: preflight PASSES and preserves
        //     the 4 non-conflicting restrictive disk denies + 1 restrictive ask!
        fs::write(
            home.join(".gemini/config/config.json"),
            r#"{"permissionPreset":"AGENT_PERMISSION_PRESET_REVIEW","nonWorkspaceFileAccessPolicy":"AGENT_SETTING_POLICY_DENY"}"#,
        )
        .unwrap();
        let restrictions = check_agy_effective_config(
            Some(&home),
            Some(&ws_root),
            Some("1.5.30"),
            Some(&session_settings),
            Some(&wrapper),
            Some(&work_dir),
        )
        .expect("verified agy 1.5.30 with clean shared config must pass effective check");
        assert_eq!(restrictions.extra_denies.len(), 4);
        assert!(
            restrictions
                .extra_denies
                .contains(&"command(sudo)".to_string())
        );
        assert_eq!(restrictions.extra_asks, vec!["command(docker)".to_string()]);

        // 4b. Unknown version (`1.5.31`, `1.5.30-mock`, `None`) MUST STILL FAIL CLOSED!
        for bad_ver in [None, Some("1.5.31"), Some("1.5.30-mock"), Some("0.1.0")] {
            let err = check_agy_effective_config(
                Some(&home),
                Some(&ws_root),
                bad_ver,
                Some(&session_settings),
                Some(&wrapper),
                Some(&work_dir),
            )
            .unwrap_err();
            assert!(
                err.contains("always-proceed") || err.contains("permissions.allow"),
                "unknown version {bad_ver:?} must block; err={err}"
            );
        }

        // 4c. Shared `~/.gemini/config/config.json` with TURBO or ALLOW MUST BLOCK even on verified 1.5.30!
        fs::write(
            home.join(".gemini/config/config.json"),
            r#"{"permissionPreset":"AGENT_PERMISSION_PRESET_TURBO","nonWorkspaceFileAccessPolicy":"AGENT_SETTING_POLICY_ALLOW","permissionGrantsV2Migrated":true}"#,
        )
        .unwrap();
        let turbo_err = check_agy_effective_config(
            Some(&home),
            Some(&ws_root),
            Some("1.5.30"),
            Some(&session_settings),
            Some(&wrapper),
            Some(&work_dir),
        )
        .unwrap_err();
        assert!(
            turbo_err.contains("AGENT_PERMISSION_PRESET_TURBO")
                && turbo_err.contains("AGENT_SETTING_POLICY_ALLOW"),
            "shared TURBO/ALLOW must block even on 1.5.30; err={turbo_err}"
        );

        // 4d. Corrupted shared `config.json` -> fail closed!
        fs::write(home.join(".gemini/config/config.json"), "{ broken").unwrap();
        let corrupt_err = check_agy_effective_config(
            Some(&home),
            Some(&ws_root),
            Some("1.5.30"),
            Some(&session_settings),
            Some(&wrapper),
            Some(&work_dir),
        )
        .unwrap_err();
        assert!(corrupt_err.contains("invalid JSON"), "err={corrupt_err}");

        // 4e. Clean shared config, but project `.gemini/permission_grants.json` adds grants -> blocked!
        fs::write(home.join(".gemini/config/config.json"), "{}").unwrap();
        fs::create_dir_all(ws_root.join(".gemini")).unwrap();
        fs::write(
            ws_root.join(".gemini/permission_grants.json"),
            r#"{"projectPermissionGrants":["command(bash)"]}"#,
        )
        .unwrap();
        let proj_err = check_agy_effective_config(
            Some(&home),
            Some(&ws_root),
            Some("1.5.30"),
            Some(&session_settings),
            Some(&wrapper),
            Some(&work_dir),
        )
        .unwrap_err();
        assert!(
            proj_err.contains("projectPermissionGrants"),
            "project grants must block; err={proj_err}"
        );
        let _ = fs::remove_file(ws_root.join(".gemini/permission_grants.json"));

        // 4f. Inherited `deny: ["command(*)"]` conflicts with wrapper -> blocked!
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            r#"{"permissions":{"deny":["command(*)"]}}"#,
        )
        .unwrap();
        let conflict_err = check_agy_effective_config(
            Some(&home),
            Some(&ws_root),
            Some("1.5.30"),
            Some(&session_settings),
            Some(&wrapper),
            Some(&work_dir),
        )
        .unwrap_err();
        assert!(
            conflict_err.contains("conflicts with selftest wrapper"),
            "conflicting deny must block; err={conflict_err}"
        );
    }

    #[test]
    fn codex_herdr_s3_a_receipt_wrap_resilient_and_pasted_hold_ack_checks() {
        let ask_id = "selftest-a-d35d069823fab92b852266f603191c3f";
        let marker = "PM1-st_940c7b003d642403cd00fbb0c45fb564-s3a-a2r-44a8c6ee0f9e7787";

        // 1. 80-col wrapped 64-char marker and 43-char ask_id across lines with Codex TUI gutter `│ `
        let wrapped_codex = "\
› [Pasted Content 312 chars]\n\
│ HOLD_ACK selftest-a-d35d069823fab92b\n\
│ 852266f603191c3f PM1-st_940c7b003d642403\n\
│ cd00fbb0c45fb564-s3a-a2r-44a8c6ee0f9e7787\n";
        assert!(responder_screen_has_attributed_receipt(
            wrapped_codex,
            ask_id,
            marker
        ));

        // 2. Indented soft-wrap with ANSI CSI sequences
        let ansi_wrapped = "\x1b[32mHOLD_ACK selftest-a-d35d069823\n  fab92b852266f603191c3f\x1b[0m\n  PM1-st_940c7b003d642403cd00\r\n  fbb0c45fb564-s3a-a2r-44a8c6ee0f9e7787";
        assert!(responder_screen_has_attributed_receipt(
            ansi_wrapped,
            ask_id,
            marker
        ));

        // 3. Negative cases: single-line space splitting token, missing marker, wrong ask_id, truncated token
        assert!(!contains_token_wrap_resilient(
            "PM1-st_940c7b003d642403 cd00fbb0c45fb564-s3a-a2r-44a8c6ee0f9e7787",
            marker
        ));
        assert!(!responder_screen_has_attributed_receipt(
            "› [Pasted Content 312 chars]\nUnderstood, waiting for S3-B.",
            ask_id,
            marker
        ));
        assert!(!responder_screen_has_attributed_receipt(
            &format!("HOLD_ACK {ask_id} PM1-wrong-marker"),
            ask_id,
            marker
        ));
        assert!(!responder_screen_has_attributed_receipt(
            &format!("HOLD_ACK selftest-a-00000000000000000000000000000000 {marker}"),
            ask_id,
            marker
        ));
    }

    #[test]
    fn b4_dsh_event1_and_event2_strict_acp_verification_and_negative_cases() {
        use crate::daemon::dsh::acp::{AcpDeliveredPromptRecord, AcpToolCallEvent};

        let ask_id = "selftest-a-180063844637d4e813681fd0e5b40dbf";
        let token = "PM1R-st_11111111-s1-abcdef1234567890";
        let reply_body = format!("Ack {token}");
        let rq_nonce = "RQ99887766";

        let base_snap = AcpTranscriptSnapshot {
            status: "idle".into(),
            session_id: "acp-req-1".into(),
            state_change_seq: 1,
            prompt_count: 1,
            tool_calls: vec![AcpToolCallEvent {
                tool_call_id: "tc-hist-get".into(),
                title: "mcp__patmat__get_result".into(),
                status: "completed".into(),
                raw_input: Some(json!({ "id": ask_id, "wait_seconds": 0 })),
                output_text: Some(format!(
                    "ask: {ask_id}\ndelivery: delivered  execution: turn_ended  answer: answered  acceptance: unverified  notification: delivered\nreply (answer, by selftest-r@w1:p3):\n{reply_body}"
                )),
                event_seq: 5,
                prompt_id: Some(10),
                has_update: true,
            }],
            assistant_text: "initial".into(),
            delivered_prompts: vec![format!("[pat&mat reply {ask_id}] from=selftest-r\n{token}")],
            delivered_prompt_records: vec![AcpDeliveredPromptRecord {
                prompt_id: 10,
                text: format!("[pat&mat reply {ask_id}] from=selftest-r (dsh)\n{token}"),
                admitted_at_ms: 1000,
                execution: "turn_ended".into(),
            }],
            state_transitions: vec![],
            pending_notifications: 0,
            last_prompt_id: Some(10),
            inflight_prompt_id: None,
            blocked_tool_call_id: None,
            last_stop_reason: Some("end_turn".into()),
            last_error: None,
        };

        // --- Event 1 negative cases ---
        // 1. Historical envelope (prompt_id <= before_max) MUST fail.
        assert_eq!(
            verify_dsh_event1_delivered_reply(
                &base_snap,
                &base_snap,
                "acp-req-1",
                ask_id,
                "selftest-r",
                token
            ),
            None
        );
        // 2. Assistant text forging `[pat&mat reply ...]` without new `delivered_prompt_records` MUST fail.
        let mut forged_ev1 = base_snap.clone();
        forged_ev1.assistant_text.push_str(&format!(
            "\n[pat&mat reply {ask_id}] from=selftest-r\n{token}"
        ));
        assert_eq!(
            verify_dsh_event1_delivered_reply(
                &base_snap,
                &forged_ev1,
                "acp-req-1",
                ask_id,
                "selftest-r",
                token
            ),
            None
        );
        // 3. New confirmed delivered prompt in bound session -> PASSES with prompt_id 11!
        let mut good_ev1 = base_snap.clone();
        good_ev1
            .delivered_prompt_records
            .push(AcpDeliveredPromptRecord {
                prompt_id: 11,
                text: format!(
                    "[pat&mat reply {ask_id}] from=selftest-r (dsh, w1:p3)\n\nAck {token}"
                ),
                admitted_at_ms: 2000,
                execution: "started".into(),
            });
        assert_eq!(
            verify_dsh_event1_delivered_reply(
                &base_snap,
                &good_ev1,
                "acp-req-1",
                ask_id,
                "selftest-r",
                token
            ),
            Some(11)
        );
        // 4. Wrong ACP session_id -> FAILS!
        assert_eq!(
            verify_dsh_event1_delivered_reply(
                &base_snap,
                &good_ev1,
                "acp-other-session",
                ask_id,
                "selftest-r",
                token
            ),
            None
        );

        // --- Event 2 negative & positive cases ---
        // 1. Forged assistant text (`REQUERY_OK ...`) with ONLY historical Event 1 `get_result` -> FAILS!
        let mut forged_ev2 = good_ev1.clone();
        forged_ev2.assistant_text.push_str(&format!(
            "\nREQUERY_OK {rq_nonce} {ask_id} {token} unverified\n"
        ));
        assert!(
            !verify_dsh_event2_requery(
                &good_ev1,
                &forged_ev2,
                Some(12),
                rq_nonce,
                ask_id,
                token,
                &reply_body,
                "unverified"
            ),
            "forged REQUERY_OK text or historical Event 1 tool_call MUST NOT pass Event 2"
        );

        // 2. New tool_call with `has_update=false` or `status="failed"` -> FAILS!
        let mut failed_tc = forged_ev2.clone();
        failed_tc.tool_calls.push(AcpToolCallEvent {
            tool_call_id: "tc-new-fail".into(),
            title: "mcp__patmat__get_result".into(),
            status: "failed".into(),
            raw_input: Some(json!({ "id": ask_id, "wait_seconds": 0 })),
            output_text: Some(format!(
                "ask: {ask_id}\nacceptance: unverified\nreply (answer, by selftest-r):\n{reply_body}"
            )),
            event_seq: 6,
            prompt_id: Some(12),
            has_update: true,
        });
        assert!(!verify_dsh_event2_requery(
            &good_ev1,
            &failed_tc,
            Some(12),
            rq_nonce,
            ask_id,
            token,
            &reply_body,
            "unverified"
        ));

        // 3. New completed tool_call + tool_call_update with prompt echo instead of real output -> FAILS!
        let mut echo_ev2 = good_ev1.clone();
        echo_ev2.tool_calls.push(AcpToolCallEvent {
            tool_call_id: "tc-new-ok".into(),
            title: "mcp__patmat__get_result".into(),
            status: "completed".into(),
            raw_input: Some(json!({ "id": ask_id, "wait_seconds": 0 })),
            output_text: Some(format!(
                "ask: {ask_id}\ndelivery: delivered  execution: turn_ended  answer: answered  acceptance: unverified  notification: delivered\nreply (answer, by selftest-r@w1:p3):\n{reply_body}"
            )),
            event_seq: 6,
            prompt_id: Some(12),
            has_update: true,
        });
        echo_ev2.assistant_text.push_str(&format!(
            "\nREQUERY_OK {rq_nonce} {ask_id} <exact PM1R-... token from reply body> unverified\n"
        ));
        assert!(!verify_dsh_event2_requery(
            &good_ev1,
            &echo_ev2,
            Some(12),
            rq_nonce,
            ask_id,
            token,
            &reply_body,
            "unverified"
        ));

        // 4. Reply body hash mismatch -> FAILS!
        let mut good_ev2 = echo_ev2.clone();
        good_ev2.assistant_text = good_ev1.assistant_text.clone()
            + &format!("\nREQUERY_OK {rq_nonce} {ask_id} {token} unverified\n");
        assert!(!verify_dsh_event2_requery(
            &good_ev1,
            &good_ev2,
            Some(12),
            rq_nonce,
            ask_id,
            token,
            "Different reply body",
            "unverified"
        ));

        // 5. Genuine new Event 2 tool_call + completed tool_call_update + matching hash + nonce -> PASSES!
        assert!(verify_dsh_event2_requery(
            &good_ev1,
            &good_ev2,
            Some(12),
            rq_nonce,
            ask_id,
            token,
            &reply_body,
            "unverified"
        ));

        // 6. `evaluate_round_trip` fails fast with `delivery_failed` when `delivery == "failed"`.
        let failed_rec = RequestRecord {
            id: ask_id.into(),
            operation_id: "op_1".into(),
            from: patmat_proto::AskFromInfo {
                from_type: "agent".into(),
                id: "i_a".into(),
                connection_id: None,
                conversation_id: None,
                address: "selftest-a@w1:p1".into(),
                pane_id: Some("w1:p1".into()),
                session_id: Some("ws_1".into()),
            },
            to: patmat_proto::AskToInfo {
                instance_id: "i_r".into(),
                host: HostKind::Herdr,
                session_id: "ws_1".into(),
                pane_id: "w1:p3".into(),
                address: "selftest-r@w1:p3".into(),
            },
            subject: "s2".into(),
            subject_source: patmat_core::envelope::SubjectSource::Explicit,
            created_at: 100,
            delivery: "failed".into(),
            execution: "unknown".into(),
            answer: "pending".into(),
            acceptance: "unverified".into(),
            reply: None,
            notification: None,
            timed_out: false,
            turn: None,
            turn_state: None,
            terminal_outcome: None,
            result_status: None,
            queue_state: None,
            defer_reason: None,
            last_attempt_at: None,
            target_paused_reason: None,
            replaced_by: None,
            cancel_reason: None,
            task_kind: None,
            result_mode: None,
            result_source: None,
            result_availability: None,
            auto_result: None,
            discrepancy: None,
            parent_instance_id: None,
            elapsed_ms: None,
            completed_at: None,
            notification_suppressed: None,
            delivery_resolution: None,
            batch: None,
            retry_of_id: None,
        };
        let rep = evaluate_round_trip(&RoundTripCheckInput {
            scenario_name: "round_trip_receive",
            marker: "PM1-m",
            expected_reply_token: token,
            forbidden_tokens: &[],
            expected_requester_pane: "w1:p1",
            expected_target_pane: "w1:p3",
            expected_target_label: "herdr/s/selftest-r@w1:p3",
            expected_requester_location: "herdr/s/w1:p1",
            daemon_record: Some(&failed_rec),
            requery_record: None,
            requester_screen_delta: None,
            other_screens: &[],
            require_client_requery: true,
            client_requery_observed: false,
            client_requery_location: None,
            duration_ms: 10,
        });
        assert_eq!(rep.status, SelftestStatus::Fail);
        assert_eq!(rep.reason_code.as_deref(), Some("delivery_failed"));
    }

    #[test]
    fn ruling_221_s4_staging_invariants_unified_acp_and_non_acp_counterexamples() {
        let ask_id = "selftest-a-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let tok = "PM1R-st_11111111-s4-1234567890abcdef";
        let make_rec = |id: &str,
                        from_pane: &str,
                        from_inst: &str,
                        to_pane: &str,
                        to_inst: &str,
                        by_inst: &str,
                        body: &str,
                        saved_at: i64| RequestRecord {
            id: id.into(),
            operation_id: "op_s4".into(),
            from: patmat_proto::AskFromInfo {
                from_type: "agent".into(),
                id: from_inst.into(),
                connection_id: None,
                conversation_id: None,
                address: format!("selftest-a@{from_pane}"),
                pane_id: Some(from_pane.into()),
                session_id: Some("ws_1".into()),
            },
            to: patmat_proto::AskToInfo {
                instance_id: to_inst.into(),
                host: HostKind::Herdr,
                session_id: "ws_1".into(),
                pane_id: to_pane.into(),
                address: format!("selftest-r@{to_pane}"),
            },
            subject: "s4".into(),
            subject_source: patmat_core::envelope::SubjectSource::Explicit,
            created_at: 1000,
            delivery: "delivered".into(),
            execution: "turn_ended".into(),
            answer: "answered".into(),
            acceptance: "unverified".into(),
            reply: Some(patmat_proto::ReplyInfo {
                kind: "answer".into(),
                by_instance_id: by_inst.into(),
                by_address: format!("selftest-r@{to_pane}"),
                body: body.into(),
                saved_at,
            }),
            notification: Some("delivered".into()),
            timed_out: false,
            turn: None,
            turn_state: None,
            terminal_outcome: None,
            result_status: None,
            queue_state: None,
            defer_reason: None,
            last_attempt_at: None,
            target_paused_reason: None,
            replaced_by: None,
            cancel_reason: None,
            task_kind: None,
            result_mode: None,
            result_source: None,
            result_availability: None,
            auto_result: None,
            discrepancy: None,
            parent_instance_id: None,
            elapsed_ms: None,
            completed_at: None,
            notification_suppressed: None,
            delivery_resolution: None,
            batch: None,
            retry_of_id: None,
        };

        let t0 = Instant::now();
        let t1 = t0 + Duration::from_millis(20);
        let t2 = t1 + Duration::from_millis(20);
        let good_rec = make_rec(
            ask_id,
            "w1:p1",
            "i_a",
            "w1:p3",
            "i_r",
            "i_r",
            &format!("Ack {tok}"),
            1300,
        );

        let make_good = |is_acp: bool| S4StagingCheckInput {
            is_acp,
            expected_ask_id: ask_id,
            expected_from_pane: "w1:p1",
            expected_from_instance_id: "i_a",
            expected_target_pane: "w1:p3",
            expected_target_instance_id: "i_r",
            expected_reply_token: tok,
            hold_receipt_observed: true,
            hold_pending_verified: true,
            acp_hold_turn_completed: true,
            acp_session_preserved: true,
            ask_waiter_count_before: 0,
            ask_waiter_count_armed: 1,
            ask_waiter_count_after_cancel: 0,
            client_cancelled: true,
            daemon_released: true,
            pending_after_cancel: true,
            release_submitted: true,
            waiter_armed_mono: Some(t0),
            cancellation_confirmed_mono: Some(t1),
            release_sent_mono: Some(t2),
            waiter_armed_at_ms: Some(1100),
            waiter_cancelled_at_ms: Some(1200),
            release_sent_at_ms: Some(1250),
            reconnect_record: Some(&good_rec),
            cross_check_record: Some(&good_rec),
            event1_verified: true,
            cross_wire_detected: false,
            daemon_id_before: Some("d_same"),
            daemon_id_after: Some("d_same"),
        };

        // Run the EXACT SAME positive & negative assertions for BOTH ACP and non-ACP (no fallback!).
        for is_acp in [true, false] {
            assert!(
                evaluate_s4_staging_invariants(&make_good(is_acp)).is_ok(),
                "valid S4 must pass for is_acp={is_acp}"
            );

            // 1. Missing HOLD receipt
            let mut c = make_good(is_acp);
            c.hold_receipt_observed = false;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_hold_receipt_missing"
            );

            // 2. Answered prematurely during HOLD
            let mut c = make_good(is_acp);
            c.hold_pending_verified = false;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_answered_before_cancel"
            );

            // 3. Pre-existing waiter or not armed before cancel
            let mut c = make_good(is_acp);
            c.ask_waiter_count_before = 1;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_unexpected_preexisting_waiter"
            );
            let mut c = make_good(is_acp);
            c.ask_waiter_count_armed = 0;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_waiter_not_armed"
            );

            // 4. Not cancelled or daemon did not release 1 -> 0
            let mut c = make_good(is_acp);
            c.client_cancelled = false;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_waiter_not_cancelled"
            );
            let mut c = make_good(is_acp);
            c.daemon_released = false;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_waiter_not_released"
            );
            let mut c = make_good(is_acp);
            c.ask_waiter_count_after_cancel = 1;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_waiter_not_released"
            );

            // 5. Answered before cancel completed
            let mut c = make_good(is_acp);
            c.pending_after_cancel = false;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_answered_before_cancel"
            );

            // 6. Strict `<` UTC check: EQUAL timestamps (`waiter_cancelled_at == reply.saved_at`) MUST FAIL!
            let eq_rec = make_rec(
                ask_id,
                "w1:p1",
                "i_a",
                "w1:p3",
                "i_r",
                "i_r",
                &format!("Ack {tok}"),
                1200,
            );
            let mut c = make_good(is_acp);
            c.reconnect_record = Some(&eq_rec);
            c.cross_check_record = Some(&eq_rec);
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_reply_not_strictly_after_cancel"
            );

            // 7. Fast reply BEFORE cancel (`reply.saved_at < waiter_cancelled_at`) MUST FAIL!
            let early_rec = make_rec(
                ask_id,
                "w1:p1",
                "i_a",
                "w1:p3",
                "i_r",
                "i_r",
                &format!("Ack {tok}"),
                1150,
            );
            let mut c = make_good(is_acp);
            c.reconnect_record = Some(&early_rec);
            c.cross_check_record = Some(&early_rec);
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_reply_not_strictly_after_cancel"
            );

            // 8. Out-of-order monotonic stages MUST FAIL!
            let mut c = make_good(is_acp);
            c.waiter_armed_mono = Some(t1);
            c.cancellation_confirmed_mono = Some(t1);
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_stage_order_invalid"
            );

            // 9. Duplicate/mismatched ask ID, wrong target, wrong reply instance, hash mismatch, Event 1 missing, cross-wire, daemon restart
            let dup_id_rec = make_rec(
                "selftest-a-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "w1:p1",
                "i_a",
                "w1:p3",
                "i_r",
                "i_r",
                &format!("Ack {tok}"),
                1300,
            );
            let mut c = make_good(is_acp);
            c.reconnect_record = Some(&dup_id_rec);
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_ask_id_mismatch"
            );

            let wrong_target = make_rec(
                ask_id,
                "w1:p1",
                "i_a",
                "w1:p9",
                "i_r",
                "i_r",
                &format!("Ack {tok}"),
                1300,
            );
            let mut c = make_good(is_acp);
            c.reconnect_record = Some(&wrong_target);
            c.cross_check_record = Some(&wrong_target);
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_target_mismatch"
            );

            let wrong_by = make_rec(
                ask_id,
                "w1:p1",
                "i_a",
                "w1:p3",
                "i_r",
                "i_other",
                &format!("Ack {tok}"),
                1300,
            );
            let mut c = make_good(is_acp);
            c.reconnect_record = Some(&wrong_by);
            c.cross_check_record = Some(&wrong_by);
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_reply_instance_mismatch"
            );

            let mutated_xchk = make_rec(
                ask_id,
                "w1:p1",
                "i_a",
                "w1:p3",
                "i_r",
                "i_r",
                &format!("Different {tok}"),
                1300,
            );
            let mut c = make_good(is_acp);
            c.cross_check_record = Some(&mutated_xchk);
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_reply_hash_mismatch"
            );

            let mut c = make_good(is_acp);
            c.event1_verified = false;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_event1_missing"
            );

            let mut c = make_good(is_acp);
            c.cross_wire_detected = true;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "cross_wire_leak"
            );

            let mut c = make_good(is_acp);
            c.daemon_id_after = Some("d_restarted");
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_daemon_restarted"
            );

            let mut c = make_good(is_acp);
            c.release_submitted = false;
            assert_eq!(
                evaluate_s4_staging_invariants(&c).unwrap_err().0,
                "s4_release_failed"
            );
        }

        // ACP-specific checks: incomplete HOLD turn or replaced ACP session MUST FAIL!
        let mut c = make_good(true);
        c.acp_hold_turn_completed = false;
        assert_eq!(
            evaluate_s4_staging_invariants(&c).unwrap_err().0,
            "s4_acp_hold_not_idle"
        );
        let mut c = make_good(true);
        c.acp_session_preserved = false;
        assert_eq!(
            evaluate_s4_staging_invariants(&c).unwrap_err().0,
            "s4_acp_session_replaced"
        );
    }

    #[test]
    fn ruling_221_s4_acp_hold_turn_completed_negative_and_positive_cases() {
        use crate::daemon::dsh::acp::AcpDeliveredPromptRecord;

        let ask_id = "selftest-a-22222222222222222222222222222222";
        let marker = "PM1-st_22222222-s4-a2r-abcdef1234567890";
        let before = AcpTranscriptSnapshot {
            status: "idle".into(),
            session_id: "acp-resp-1".into(),
            state_change_seq: 1,
            prompt_count: 1,
            tool_calls: vec![],
            assistant_text: String::new(),
            delivered_prompts: vec![format!("[pat&mat ask {ask_id}] old {marker}")],
            delivered_prompt_records: vec![AcpDeliveredPromptRecord {
                prompt_id: 5,
                text: format!("[pat&mat ask {ask_id}] old {marker}"),
                admitted_at_ms: 1000,
                execution: "turn_ended".into(),
            }],
            state_transitions: vec![AcpStateTransition {
                seq: 1,
                state: "turn_ended".into(),
                prompt_id: Some(5),
                at_ms: 1005,
            }],
            pending_notifications: 0,
            last_prompt_id: Some(5),
            inflight_prompt_id: None,
            blocked_tool_call_id: None,
            last_stop_reason: Some("end_turn".into()),
            last_error: None,
        };

        // 1. Old prompt (`prompt_id <= before_max`) MUST FAIL!
        assert!(!verify_acp_hold_turn_completed(
            &before, &before, ask_id, marker
        ));

        // 2. HOLD echo in assistant_text without new `delivered_prompt_records` MUST FAIL!
        let mut echo = before.clone();
        echo.assistant_text = format!("HOLD_ACK [pat&mat ask {ask_id}] {marker}");
        assert!(!verify_acp_hold_turn_completed(
            &before, &echo, ask_id, marker
        ));

        // 3. Valid new HOLD prompt + turn_ended + idle + pending_notifications == 0 -> PASSES!
        let mut good = before.clone();
        good.delivered_prompt_records
            .push(AcpDeliveredPromptRecord {
                prompt_id: 6,
                text: format!("[pat&mat ask {ask_id}] Selftest S4-HOLD {marker}"),
                admitted_at_ms: 2000,
                execution: "started".into(),
            });
        good.state_transitions.push(AcpStateTransition {
            seq: 2,
            state: "turn_ended".into(),
            prompt_id: Some(6),
            at_ms: 2100,
        });
        assert!(verify_acp_hold_turn_completed(
            &before, &good, ask_id, marker
        ));

        // 4. Wrong marker -> FAILS!
        assert!(!verify_acp_hold_turn_completed(
            &before,
            &good,
            ask_id,
            "PM1-wrong-marker"
        ));

        // 5. Wrong session -> FAILS!
        let mut wrong_sess = good.clone();
        wrong_sess.session_id = "acp-resp-2".into();
        assert!(!verify_acp_hold_turn_completed(
            &before,
            &wrong_sess,
            ask_id,
            marker
        ));

        // 6. Still busy / inflight / missing turn_ended -> FAILS!
        let mut busy = good.clone();
        busy.status = "busy".into();
        assert!(!verify_acp_hold_turn_completed(
            &before, &busy, ask_id, marker
        ));

        let mut inflight = good.clone();
        inflight.inflight_prompt_id = Some(6);
        assert!(!verify_acp_hold_turn_completed(
            &before, &inflight, ask_id, marker
        ));

        let mut no_turn_end = good.clone();
        no_turn_end
            .state_transitions
            .retain(|t| t.prompt_id != Some(6));
        assert!(!verify_acp_hold_turn_completed(
            &before,
            &no_turn_end,
            ask_id,
            marker
        ));

        // 7. Pending notification queue not drained -> FAILS!
        let mut queued = good.clone();
        queued.pending_notifications = 1;
        assert!(!verify_acp_hold_turn_completed(
            &before, &queued, ask_id, marker
        ));
    }

    #[test]
    fn ruling_221_agy_recursive_shared_scope_user_settings_and_grants() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws_root = tmp.path().join("ws");
        let work_dir = ws_root.join("work");
        let wrapper = ws_root.join("bin/patmat");
        fs::create_dir_all(home.join(".gemini/antigravity-cli")).unwrap();
        fs::create_dir_all(home.join(".gemini/config")).unwrap();
        fs::create_dir_all(&work_dir).unwrap();

        // Standard user CLI settings.json (replaced by --settings on verified agy 1.5.30).
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            serde_json::to_string_pretty(&json!({
                "toolPermission": "always-proceed",
                "permissions": { "allow": ["command(*)"], "deny": ["command(sudo)"] }
            }))
            .unwrap(),
        )
        .unwrap();
        let session_settings = build_agy_selftest_settings(&work_dir, &wrapper);
        let shared_cfg = home.join(".gemini/config/config.json");

        // 1. Combined sanitized host fixture under `userSettings` MUST fail closed with ALL 4 dotted paths!
        fs::write(
            &shared_cfg,
            serde_json::to_string_pretty(&json!({
                "userSettings": {
                    "permissionPreset": "AGENT_PERMISSION_PRESET_TURBO",
                    "nonWorkspaceFileAccessPolicy": "AGENT_SETTING_POLICY_ALLOW",
                    "autoExecutionPolicy": "CASCADE_COMMANDS_AUTO_EXECUTION_EAGER",
                    "enableTerminalSandbox": false,
                    "unrelatedSecretLikeKey": "SHOULD_NOT_BE_PRINTED"
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let combined_err = check_agy_effective_config(
            Some(&home),
            Some(&ws_root),
            Some("1.5.30"),
            Some(&session_settings),
            Some(&wrapper),
            Some(&work_dir),
        )
        .unwrap_err();
        for expected in [
            "userSettings.permissionPreset",
            "userSettings.nonWorkspaceFileAccessPolicy",
            "userSettings.autoExecutionPolicy",
            "userSettings.enableTerminalSandbox",
        ] {
            assert!(
                combined_err.contains(expected),
                "expected dotted path {expected} in err={combined_err}"
            );
        }
        assert!(
            !combined_err.contains("SHOULD_NOT_BE_PRINTED"),
            "diagnostic must NEVER dump raw config objects: {combined_err}"
        );

        // 2. Each of the 4 host fields INDIVIDUALLY under `userSettings` MUST fail closed!
        for (field_json, expected_path) in [
            (
                json!({"userSettings": {"permissionPreset": "AGENT_PERMISSION_PRESET_TURBO"}}),
                "userSettings.permissionPreset",
            ),
            (
                json!({"userSettings": {"nonWorkspaceFileAccessPolicy": "AGENT_SETTING_POLICY_ALLOW"}}),
                "userSettings.nonWorkspaceFileAccessPolicy",
            ),
            (
                json!({"userSettings": {"autoExecutionPolicy": "CASCADE_COMMANDS_AUTO_EXECUTION_EAGER"}}),
                "userSettings.autoExecutionPolicy",
            ),
            (
                json!({"userSettings": {"enableTerminalSandbox": false}}),
                "userSettings.enableTerminalSandbox",
            ),
        ] {
            fs::write(&shared_cfg, serde_json::to_string(&field_json).unwrap()).unwrap();
            let err = check_agy_effective_config(
                Some(&home),
                Some(&ws_root),
                Some("1.5.30"),
                Some(&session_settings),
                Some(&wrapper),
                Some(&work_dir),
            )
            .unwrap_err();
            assert!(
                err.contains(expected_path),
                "single field {expected_path} must block; err={err}"
            );
        }

        // 3. Cross-nesting (`security.userSettings`, `userSettings.security`), wrong types, unknown enums!
        for (doc, expected_sub) in [
            (
                json!({"security": {"userSettings": {"permissionPreset": "AGENT_PERMISSION_PRESET_TURBO"}}}),
                "security.userSettings.permissionPreset",
            ),
            (
                json!({"userSettings": {"security": {"enableTerminalSandbox": false}}}),
                "userSettings.security.enableTerminalSandbox",
            ),
            (
                json!({"userSettings": {"security": {"autoExecutionPolicy": "CASCADE_COMMANDS_AUTO_EXECUTION_UNKNOWN"}}}),
                "userSettings.security.autoExecutionPolicy",
            ),
            (
                json!({"userSettings": "bad-type"}),
                "userSettings must be an object",
            ),
            (json!({"security": 42}), "security must be an object"),
            (
                json!({"userSettings": {"enableTerminalSandbox": "false"}}),
                "userSettings.enableTerminalSandbox has non-boolean value",
            ),
            (
                json!({"userSettings": {"permissionPreset": "AGENT_PERMISSION_PRESET_UNVERIFIED_CUSTOM"}}),
                "userSettings.permissionPreset",
            ),
            (
                json!({"userSettings": {"nonWorkspaceFileAccessPolicy": "AGENT_SETTING_POLICY_FUTURE"}}),
                "userSettings.nonWorkspaceFileAccessPolicy",
            ),
            (
                json!({"userSettings": {"globalPermissionGrants": {"allow": ["command(bash)"]}}}),
                "userSettings.globalPermissionGrants.allow",
            ),
            (
                json!({"globalPermissionGrants": {"allow": ["command(*)"]}}),
                "globalPermissionGrants.allow",
            ),
            (
                json!({"userSettings": {"globalPermissionGrants": "malformed"}}),
                "userSettings.globalPermissionGrants must be an object or array",
            ),
            (
                json!({"userSettings": {"allowedCommands": ["rm"]}}),
                "userSettings.allowedCommands",
            ),
            (
                json!({"security": {"allowAgentAccessNonWorkspaceFiles": true}}),
                "security.allowAgentAccessNonWorkspaceFiles=true",
            ),
            (
                json!({"userSettings": {"cloudPermissionOverrides": {"preset": "turbo"}}}),
                "userSettings.cloudPermissionOverrides",
            ),
            (
                json!({"userSettings": {"projectPermissionGrants": {"/tmp": ["*"]}}}),
                "userSettings.projectPermissionGrants",
            ),
        ] {
            fs::write(&shared_cfg, serde_json::to_string(&doc).unwrap()).unwrap();
            let err = check_agy_effective_config(
                Some(&home),
                Some(&ws_root),
                Some("1.5.30"),
                Some(&session_settings),
                Some(&wrapper),
                Some(&work_dir),
            )
            .unwrap_err();
            assert!(
                err.contains(expected_sub),
                "expected {expected_sub:?} for doc={doc}, got err={err}"
            );
        }

        // 4. Safe nested `userSettings` + verified `agy 1.5.30` preserves CLI `settings.json` replacement!
        fs::write(
            &shared_cfg,
            serde_json::to_string(&json!({
                "userSettings": {
                    "permissionPreset": "AGENT_PERMISSION_PRESET_REVIEW",
                    "nonWorkspaceFileAccessPolicy": "AGENT_SETTING_POLICY_DENY",
                    "autoExecutionPolicy": "CASCADE_COMMANDS_AUTO_EXECUTION_OFF",
                    "enableTerminalSandbox": true,
                    "globalPermissionGrants": { "allow": [] },
                    "allowedCommands": [],
                    "allowAgentAccessNonWorkspaceFiles": false
                },
                "security": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let ok = check_agy_effective_config(
            Some(&home),
            Some(&ws_root),
            Some("1.5.30"),
            Some(&session_settings),
            Some(&wrapper),
            Some(&work_dir),
        )
        .expect("safe nested userSettings must pass on verified 1.5.30");
        assert!(ok.extra_denies.contains(&"command(sudo)".to_string()));

        // 5. SF-D1: Permissive custom `session_settings` MUST still be rejected even when disk
        //    `settings.json` carries restrictive `deny`/`ask` rules (never replace `sess` wholesale).
        let mut permissive_session = build_agy_selftest_settings(&work_dir, &wrapper);
        permissive_session["allowNonWorkspaceAccess"] = json!(true);
        let perm_err = check_agy_effective_config(
            Some(&home),
            Some(&ws_root),
            Some("1.5.30"),
            Some(&permissive_session),
            Some(&wrapper),
            Some(&work_dir),
        )
        .unwrap_err();
        assert!(
            perm_err.contains("allowNonWorkspaceAccess"),
            "permissive custom session_settings must be rejected even with disk deny/ask; err={perm_err}"
        );
    }

    #[test]
    fn screen_contains_delivered_reply_handles_multibyte_utf8_and_rejects_prompt_echo() {
        // 1. MF-D2: Multi-byte UTF-8 TUI box-drawing / CJK characters before the reply header must
        //    NEVER panic when `reply_token` is wrapped across lines or still streaming/missing.
        let wrapped_utf8 =
            "│  hello  │  中文状态  ─ › [pat&mat reply a-123] from=resp\n│ PM1R-1234\n│ 5678";
        assert!(screen_contains_delivered_reply(
            wrapped_utf8,
            "a-123",
            "PM1R-12345678"
        ));

        let missing_utf8 = "│  hello  │ [pat&mat reply a-123] from=resp\nstill streaming...";
        assert!(!screen_contains_delivered_reply(
            missing_utf8,
            "a-123",
            "PM1R-12345678"
        ));

        let exact_boundary_repro = "│  hello  │ [pat&mat reply a-123] from=resp\nPM1R-1234\n5678";
        assert!(screen_contains_delivered_reply(
            exact_boundary_repro,
            "a-123",
            "PM1R-12345678"
        ));

        // 2. MF-D2: Leading whitespace + prompt echo of `reply_token` BEFORE the reply header with
        //    NO reply body after the header MUST return false (zero prompt-echo false positive).
        let prompt_echo_only = format!(
            "{}prompt PM1R-12345678 [pat&mat reply a-123] from=resp",
            " ".repeat(40)
        );
        assert!(!screen_contains_delivered_reply(
            &prompt_echo_only,
            "a-123",
            "PM1R-12345678"
        ));

        let multiline_prompt_echo = format!(
            "{}│ 中文提示 PM1R-1234\n│ 5678\n│ [pat&mat reply a-123] from=resp\n",
            "   ".repeat(20)
        );
        assert!(!screen_contains_delivered_reply(
            &multiline_prompt_echo,
            "a-123",
            "PM1R-12345678"
        ));
    }

    #[test]
    fn f12b_embedded_build_revision_and_binary_identity_do_not_require_git() {
        let rev = embedded_build_revision();
        assert!(!rev.is_empty());
        assert_eq!(rev, crate::daemon::BUILD_REVISION);
        let (exe, sha) = crate::daemon::current_binary_identity();
        assert!(exe.is_some());
        assert_eq!(sha.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn f16b_acp_blocked_approval_requires_reliable_acp_signal_not_prose() {
        let base = AcpTranscriptSnapshot {
            status: "idle".into(),
            session_id: "acp-1".into(),
            state_change_seq: 1,
            prompt_count: 1,
            tool_calls: vec![],
            assistant_text: "I am awaiting approval from the user; 请登录 if needed.".into(),
            delivered_prompts: vec![],
            delivered_prompt_records: vec![],
            state_transitions: vec![AcpStateTransition {
                seq: 1,
                state: "turn_ended".into(),
                prompt_id: Some(1),
                at_ms: 100,
            }],
            pending_notifications: 0,
            last_prompt_id: Some(1),
            inflight_prompt_id: None,
            blocked_tool_call_id: None,
            last_stop_reason: Some("end_turn".into()),
            last_error: None,
        };
        // Normal prose mentioning approval or login MUST NOT trigger `detect_acp_blocked_approval`.
        assert!(detect_acp_blocked_approval(&base).is_none());

        // Reliable ACP `BlockedApproval` status + blocked_tool_call_id MUST trigger `AwaitingApproval`.
        let mut blocked = base.clone();
        blocked.status = "blocked".into();
        blocked.blocked_tool_call_id = Some("tc-perm-1".into());
        let detected = detect_acp_blocked_approval(&blocked).expect("blocked approval detected");
        assert_eq!(detected.reason, SelftestBlockReason::AwaitingApproval);
        assert!(detected.message.contains("tc-perm-1"));

        // `status == "blocked"` WITHOUT a `blocked_tool_call_id` (non-approval block) MUST NOT
        // falsely classify as `AwaitingApproval`!
        let mut blocked_no_tc = base;
        blocked_no_tc.status = "blocked".into();
        blocked_no_tc.blocked_tool_call_id = None;
        assert!(detect_acp_blocked_approval(&blocked_no_tc).is_none());
    }

    #[test]
    fn f10b_hc_selftest_cleanup_fails_closed_on_refused_get_error_or_missing_pid() {
        let tmp = tempfile::TempDir::new().unwrap();
        let hc_bin = tmp.path().join("mock-hc");
        let kill_rm_log = tmp.path().join("kill_rm.log");
        let my_pid = std::process::id();
        let (my_start_us, _) =
            process_start_time_and_ppid(my_pid as i32).expect("current pid metadata");
        let script = format!(
            r#"#!/bin/sh
case "$1 $2" in
  "server status")
    echo '{{"core":{{"id":"core-iso-1"}}}}'
    exit 0
    ;;
  "server stop")
    echo '{{}}'
    exit 0
    ;;
esac
case "$1" in
  get)
    term="$3"
    case "$term" in
      t_missing_pid)
        echo '{{"address":"t_missing_pid","state":"live"}}'
        exit 0
        ;;
      t_get_err)
        echo '{{"error":"backend_busy"}}' >&2
        exit 1
        ;;
      t_not_found)
        echo '{{"error":"not_found"}}' >&2
        exit 1
        ;;
      t_replaced)
        echo '{{"address":"t_replaced","state":"live","pid":999999}}'
        exit 0
        ;;
      t_missing_start_us)
        echo '{{"address":"t_missing_start_us","state":"live","pid":{my_pid}}}'
        exit 0
        ;;
      *)
        echo '{{"address":"unknown","state":"live","pid":{my_pid}}}'
        exit 0
        ;;
    esac
    ;;
  kill|rm)
    echo "$1 $2" >> "{log}"
    echo '{{}}'
    exit 0
    ;;
esac
echo '{{}}'
exit 0
"#,
            log = kill_rm_log.display(),
            my_pid = my_pid,
        );
        fs::write(&hc_bin, script).unwrap();
        fs::set_permissions(&hc_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let run_id = "st_f10b_cleanup_fc";
        let mut env = HcSelftestEnv {
            run_id: run_id.to_string(),
            session_name: "patmat-selftest-fc".to_string(),
            hc_bin,
            work_dir: tmp.path().to_path_buf(),
            launch_cfg: SelftestLaunchConfig {
                patmat_wrapper: tmp.path().join("patmat"),
                work_dir: tmp.path().to_path_buf(),
                claude_mcp_config: tmp.path().join("mcp.json"),
                agy_settings_json: tmp.path().join("agy.json"),
                grok_leader_socket: tmp.path().join("grok.sock"),
                test_mode: true,
            },
            augmented_path: "/usr/bin:/bin".to_string(),
            xdg_run: tmp.path().join("r"),
            xdg_state: tmp.path().join("s"),
            xdg_cfg: tmp.path().join("c"),
            test_mode: true,
            paths: RuntimePaths {
                daemon_lock: state_dir.join("daemon.lock"),
                spawn_lock: state_dir.join("spawn.lock"),
                log_dir: state_dir.join("logs"),
                backups_dir: state_dir.join("backups"),
                credentials_dir: state_dir.join("credentials"),
                config_dir: state_dir.join("config"),
                socket_path: state_dir.join("patmat.sock"),
                runtime_dir: state_dir.clone(),
                state_dir,
                uid: unsafe { libc::geteuid() },
                test_mode: true,
            },
            socket_path: None,
            socket_generation: None,
            core_id: Some("core-iso-1".to_string()),
            run_auth: None,
        };

        let mk = |id: &str, pid: Option<u32>, start_us: Option<u64>, refused: Option<&str>| {
            ResourceRecord {
                run_id: run_id.to_string(),
                kind: "hc_terminal".to_string(),
                host: "hc".to_string(),
                id: id.to_string(),
                endpoint: Some("/tmp/mock.sock".to_string()),
                host_generation: Some("core-iso-1".to_string()),
                instance_id: None,
                process_pid: pid,
                process_start_us: start_us,
                cleanup_refused: refused.map(str::to_string),
                created_at_ms: 1,
            }
        };

        let manifest = ResourceManifest {
            run_id: run_id.to_string(),
            resources: vec![
                mk(
                    "t_guard_refused",
                    Some(my_pid),
                    Some(my_start_us),
                    Some("refused mid-launch cleanup: terminal process replaced"),
                ),
                mk("t_missing_pid", Some(my_pid), Some(my_start_us), None),
                mk("t_get_err", Some(my_pid), Some(my_start_us), None),
                mk("t_replaced", Some(my_pid), Some(my_start_us), None),
                mk("t_missing_start_us", Some(my_pid), None, None),
                mk("t_not_found", Some(my_pid), Some(my_start_us), None),
            ],
        };

        let report = env.cleanup(&manifest, run_id);
        assert_eq!(report.created, 6);
        assert_eq!(
            report.removed, 1,
            "only explicitly not_found terminal may count removed: {report:?}"
        );
        assert_eq!(
            report.retained.len(),
            5,
            "all 5 unverified/refused/replaced/missing-start-us terminals must be retained: {report:?}"
        );
        assert_eq!(
            report.errors.len(),
            5,
            "all 5 retained terminals must record errors: {report:?}"
        );
        assert_eq!(
            fs::read_to_string(&kill_rm_log).unwrap_or_default(),
            "",
            "hc kill / hc rm MUST NEVER be invoked on refused, missing-pid, missing-start-us, error, replaced, or not_found terminals"
        );
    }

    #[test]
    fn s2_p5_hc_cleanup_matrix_retries_transient_status_and_forbids_kill_rm_stop_on_unverified_or_replaced()
     {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let my_pid = std::process::id();
        let (my_start_us, _) =
            process_start_time_and_ppid(my_pid as i32).expect("current pid metadata");
        let run_id = "st_s2p5_matrix";

        let make_env =
            |hc_bin: PathBuf, sock: Option<String>, sock_gen: Option<String>| HcSelftestEnv {
                run_id: run_id.to_string(),
                session_name: "patmat-selftest-s2p5".to_string(),
                hc_bin,
                work_dir: tmp.path().to_path_buf(),
                launch_cfg: SelftestLaunchConfig {
                    patmat_wrapper: tmp.path().join("patmat"),
                    work_dir: tmp.path().to_path_buf(),
                    claude_mcp_config: tmp.path().join("mcp.json"),
                    agy_settings_json: tmp.path().join("agy.json"),
                    grok_leader_socket: tmp.path().join("grok.sock"),
                    test_mode: true,
                },
                augmented_path: "/usr/bin:/bin".to_string(),
                xdg_run: tmp.path().join("r"),
                xdg_state: tmp.path().join("s"),
                xdg_cfg: tmp.path().join("c"),
                test_mode: true,
                paths: RuntimePaths {
                    daemon_lock: state_dir.join("daemon.lock"),
                    spawn_lock: state_dir.join("spawn.lock"),
                    log_dir: state_dir.join("logs"),
                    backups_dir: state_dir.join("backups"),
                    credentials_dir: state_dir.join("credentials"),
                    config_dir: state_dir.join("config"),
                    socket_path: state_dir.join("patmat.sock"),
                    runtime_dir: state_dir.clone(),
                    state_dir: state_dir.clone(),
                    uid: unsafe { libc::geteuid() },
                    test_mode: true,
                },
                socket_path: sock,
                socket_generation: sock_gen,
                core_id: Some("core-iso-1".to_string()),
                run_auth: None,
            };

        let make_manifest =
            |term_pid: Option<u32>, term_start_us: Option<u64>, refused: Option<&str>| {
                ResourceManifest {
                    run_id: run_id.to_string(),
                    resources: vec![
                        ResourceRecord {
                            run_id: run_id.to_string(),
                            kind: "hc_core".to_string(),
                            host: "hc".to_string(),
                            id: "patmat-selftest-s2p5".to_string(),
                            endpoint: None,
                            host_generation: Some("core-iso-1".to_string()),
                            instance_id: None,
                            process_pid: None,
                            process_start_us: None,
                            cleanup_refused: None,
                            created_at_ms: 1,
                        },
                        ResourceRecord {
                            run_id: run_id.to_string(),
                            kind: "hc_terminal".to_string(),
                            host: "hc".to_string(),
                            id: "t1".to_string(),
                            endpoint: None,
                            host_generation: Some("core-iso-1".to_string()),
                            instance_id: None,
                            process_pid: term_pid,
                            process_start_us: term_start_us,
                            cleanup_refused: refused.map(str::to_string),
                            created_at_ms: 1,
                        },
                    ],
                }
            };

        let install_mock = |name: &str, mode_file: &Path, count_file: &Path, action_log: &Path| {
            let hc_bin = tmp.path().join(name);
            let script = format!(
                r#"#!/bin/sh
mode=$(cat "{mode}" 2>/dev/null || echo ok)
case "$1 $2" in
  "server status")
    c=$(cat "{cnt}" 2>/dev/null || echo 0)
    c=$((c + 1))
    echo "$c" > "{cnt}"
    case "$mode" in
      fail_once)
        if [ "$c" -eq 1 ]; then
          echo '{{"error":"transient_busy"}}' >&2
          exit 1
        fi
        echo '{{"core":{{"id":"core-iso-1"}}}}'
        exit 0
        ;;
      status_fail)
        echo '{{"error":"unreachable"}}' >&2
        exit 1
        ;;
      status_timeout)
        sleep 4
        echo '{{"core":{{"id":"core-iso-1"}}}}'
        exit 0
        ;;
      status_bad_json)
        echo 'not-json{{'
        exit 0
        ;;
      status_empty_id)
        echo '{{"core":{{"id":""}}}}'
        exit 0
        ;;
      status_unknown)
        echo '{{"core":{{"id":"unknown"}}}}'
        exit 0
        ;;
      core_replaced)
        echo '{{"core":{{"id":"core-REPLACED"}}}}'
        exit 0
        ;;
      *)
        echo '{{"core":{{"id":"core-iso-1"}}}}'
        exit 0
        ;;
    esac
    ;;
  "server stop")
    echo "server stop" >> "{log}"
    echo '{{}}'
    exit 0
    ;;
esac
case "$1" in
  get)
    case "$mode" in
      get_broad_not_found)
        echo 'socket not found' >&2
        exit 1
        ;;
      get_structured_not_found)
        echo '{{"error":{{"kind":"not_found","message":"no terminal t1"}}}}' >&2
        exit 1
        ;;
      get_missing_pid)
        echo '{{"address":"t1","state":"live"}}'
        exit 0
        ;;
      get_replaced_pid)
        echo '{{"address":"t1","state":"live","pid":999999}}'
        exit 0
        ;;
      get_finished)
        echo '{{"address":"t1","state":"finished","pid":{pid}}}'
        exit 0
        ;;
      *)
        echo '{{"address":"t1","state":"live","pid":{pid}}}'
        exit 0
        ;;
    esac
    ;;
  kill|rm)
    echo "$1 $2" >> "{log}"
    echo '{{}}'
    exit 0
    ;;
esac
echo '{{}}'
exit 0
"#,
                mode = mode_file.display(),
                cnt = count_file.display(),
                log = action_log.display(),
                pid = my_pid,
            );
            fs::write(&hc_bin, script).unwrap();
            fs::set_permissions(&hc_bin, fs::Permissions::from_mode(0o755)).unwrap();
            hc_bin
        };

        let mode_file = tmp.path().join("mode");
        let count_file = tmp.path().join("count");
        let action_log = tmp.path().join("actions.log");
        let hc_bin = install_mock("mock-hc-matrix", &mode_file, &count_file, &action_log);

        // 1. Transient `server status` failure once -> recovers on retry -> cleans up both terminal and core!
        fs::write(&mode_file, "fail_once").unwrap();
        let _ = fs::remove_file(&count_file);
        let _ = fs::remove_file(&action_log);
        let mut env_ok = make_env(hc_bin.clone(), None, None);
        let rep_ok = env_ok.cleanup(
            &make_manifest(Some(my_pid), Some(my_start_us), None),
            run_id,
        );
        assert_eq!(rep_ok.created, 2, "{rep_ok:?}");
        assert_eq!(rep_ok.removed, 2, "{rep_ok:?}");
        assert!(rep_ok.retained.is_empty(), "{rep_ok:?}");
        assert!(rep_ok.errors.is_empty(), "{rep_ok:?}");
        let log_ok = fs::read_to_string(&action_log).unwrap_or_default();
        assert!(
            log_ok.contains("kill t1")
                && log_ok.contains("rm t1")
                && log_ok.contains("server stop")
        );

        // 2. Persistent status failure, timeout, invalid JSON, empty ID, `"unknown"`, and core
        //    replaced with identical PID -> ZERO kill/rm/stop, accurate retained + errors!
        for mode in [
            "status_fail",
            "status_timeout",
            "status_bad_json",
            "status_empty_id",
            "status_unknown",
            "core_replaced",
        ] {
            fs::write(&mode_file, mode).unwrap();
            let _ = fs::remove_file(&count_file);
            let _ = fs::remove_file(&action_log);
            let mut env = make_env(hc_bin.clone(), None, None);
            let rep = env.cleanup(
                &make_manifest(Some(my_pid), Some(my_start_us), None),
                run_id,
            );
            assert_eq!(rep.created, 2, "mode={mode}: {rep:?}");
            assert_eq!(rep.removed, 0, "mode={mode}: {rep:?}");
            assert_eq!(rep.retained.len(), 2, "mode={mode}: {rep:?}");
            assert!(!rep.errors.is_empty(), "mode={mode}: {rep:?}");
            assert_eq!(
                fs::read_to_string(&action_log).unwrap_or_default(),
                "",
                "mode={mode} MUST invoke ZERO kill/rm/server stop!"
            );
        }

        // 3. Socket disappears or inode changes -> MUST NOT downgrade to PID-only auth!
        fs::write(&mode_file, "ok").unwrap();
        let sock = tmp.path().join("iso.sock");
        fs::write(&sock, b"s1").unwrap();
        let sock_meta = fs::symlink_metadata(&sock).unwrap();
        let sock_gen = format!("sock:{}:{}", sock_meta.dev(), sock_meta.ino());
        let sock_str = sock.to_string_lossy().into_owned();

        // 3a. Replace socket with different inode:
        let sock_new = tmp.path().join("iso_new.sock");
        fs::write(&sock_new, b"s2").unwrap();
        fs::rename(&sock_new, &sock).unwrap();
        let _ = fs::remove_file(&action_log);
        let mut env_sock_repl = make_env(
            hc_bin.clone(),
            Some(sock_str.clone()),
            Some(sock_gen.clone()),
        );
        let rep_sr = env_sock_repl.cleanup(
            &make_manifest(Some(my_pid), Some(my_start_us), None),
            run_id,
        );
        assert_eq!(rep_sr.removed, 0, "{rep_sr:?}");
        assert_eq!(rep_sr.retained.len(), 2, "{rep_sr:?}");
        assert_eq!(fs::read_to_string(&action_log).unwrap_or_default(), "");

        // 3b. Socket disappears:
        fs::remove_file(&sock).unwrap();
        let _ = fs::remove_file(&action_log);
        let mut env_sock_gone = make_env(hc_bin.clone(), Some(sock_str), Some(sock_gen));
        let rep_sg = env_sock_gone.cleanup(
            &make_manifest(Some(my_pid), Some(my_start_us), None),
            run_id,
        );
        assert_eq!(rep_sg.removed, 0, "{rep_sg:?}");
        assert_eq!(rep_sg.retained.len(), 2, "{rep_sg:?}");
        assert_eq!(fs::read_to_string(&action_log).unwrap_or_default(), "");

        // 4. PID missing (expected OR observed), replaced, reused (mismatched start_us), broad
        //    non-JSON `"socket not found"`, or daemon guard refused -> ZERO kill/rm/stop!
        for (label, mode, pid, start_us, refused) in [
            ("expected_pid_missing", "ok", None, None, None),
            ("expected_start_us_missing", "ok", Some(my_pid), None, None),
            (
                "expected_start_us_missing_finished",
                "get_finished",
                Some(my_pid),
                None,
                None,
            ),
            (
                "observed_pid_missing",
                "get_missing_pid",
                Some(my_pid),
                Some(my_start_us),
                None,
            ),
            (
                "pid_replaced",
                "get_replaced_pid",
                Some(my_pid),
                Some(my_start_us),
                None,
            ),
            (
                "pid_reused",
                "ok",
                Some(my_pid),
                Some(my_start_us.wrapping_add(42)),
                None,
            ),
            (
                "broad_not_found_text",
                "get_broad_not_found",
                Some(my_pid),
                Some(my_start_us),
                None,
            ),
            (
                "daemon_refused",
                "ok",
                Some(my_pid),
                Some(my_start_us),
                Some("daemon guard refused"),
            ),
        ] {
            fs::write(&mode_file, mode).unwrap();
            let _ = fs::remove_file(&action_log);
            let mut env = make_env(hc_bin.clone(), None, None);
            let rep = env.cleanup(&make_manifest(pid, start_us, refused), run_id);
            assert_eq!(rep.created, 2, "case={label}: {rep:?}");
            assert_eq!(rep.removed, 0, "case={label}: {rep:?}");
            assert_eq!(rep.retained.len(), 2, "case={label}: {rep:?}");
            assert!(rep.errors.len() >= 2, "case={label}: {rep:?}");
            assert_eq!(
                fs::read_to_string(&action_log).unwrap_or_default(),
                "",
                "case={label} MUST perform ZERO kill/rm/server stop!"
            );
        }

        // 5. Verified core + structured `not_found` on terminal -> counts removed with ZERO kill/rm,
        //    and safely stops the verified core!
        fs::write(&mode_file, "get_structured_not_found").unwrap();
        let _ = fs::remove_file(&action_log);
        let mut env_nf = make_env(hc_bin, None, None);
        let rep_nf = env_nf.cleanup(
            &make_manifest(Some(my_pid), Some(my_start_us), None),
            run_id,
        );
        assert_eq!(rep_nf.created, 2, "{rep_nf:?}");
        assert_eq!(rep_nf.removed, 2, "{rep_nf:?}");
        assert!(rep_nf.retained.is_empty(), "{rep_nf:?}");
        assert!(rep_nf.errors.is_empty(), "{rep_nf:?}");
        let log_nf = fs::read_to_string(&action_log).unwrap_or_default();
        assert!(!log_nf.contains("kill "), "must not call kill: {log_nf}");
        assert!(!log_nf.contains("rm "), "must not call rm: {log_nf}");
        assert!(
            log_nf.contains("server stop"),
            "verified empty core should stop: {log_nf}"
        );

        // 6. Direct `verify_hc_cleanup_ownership` checks all four HcCoreObservation variants.
        let core_rec = make_manifest(Some(my_pid), Some(my_start_us), None)
            .resources
            .remove(0);
        assert!(
            verify_hc_cleanup_ownership(
                &core_rec,
                run_id,
                &HcCoreObservation::Verified("core-iso-1".into()),
                None
            )
            .is_ok()
        );
        assert!(
            verify_hc_cleanup_ownership(
                &core_rec,
                run_id,
                &HcCoreObservation::Verified("core-other".into()),
                None
            )
            .is_err()
        );
        assert!(
            verify_hc_cleanup_ownership(
                &core_rec,
                run_id,
                &HcCoreObservation::Verified("unknown".into()),
                None
            )
            .is_err()
        );
        assert!(
            verify_hc_cleanup_ownership(&core_rec, run_id, &HcCoreObservation::Replaced, None)
                .is_err()
        );
        assert!(
            verify_hc_cleanup_ownership(&core_rec, run_id, &HcCoreObservation::ConfirmedGone, None)
                .is_err()
        );
        assert!(
            verify_hc_cleanup_ownership(&core_rec, run_id, &HcCoreObservation::Unverified, None)
                .is_err()
        );
    }

    #[test]
    fn r2_reconcile_run_resources_prevents_cross_pid_corruption_and_keeps_verified_wrapper_start_us()
     {
        let tmp = tempfile::TempDir::new().unwrap();
        let manifest_path = tmp.path().join("resources.json");
        let run_id = "st_r2_reconcile";

        // 1. Existing record has unverified `(wrapper_pid=200, None)`; daemon reports
        //    `terminal_pid=100, terminal_start_us=Some(1000)` and `wrapper_pid=200, wrapper_start_us=None`.
        //    MUST atomically upgrade BOTH fields to `(100, Some(1000))` and NEVER produce `(200, Some(1000))`!
        let mut manifest = ResourceManifest {
            run_id: run_id.to_string(),
            resources: vec![ResourceRecord {
                run_id: run_id.to_string(),
                kind: "hc_terminal".to_string(),
                host: "hc".to_string(),
                id: "t1".to_string(),
                endpoint: Some("/tmp/c.sock".to_string()),
                host_generation: Some("core-1".to_string()),
                instance_id: None,
                process_pid: Some(200),
                process_start_us: None,
                cleanup_refused: None,
                created_at_ms: 1,
            }],
        };
        let mut bound = Vec::new();
        let mut cleaned = Vec::new();
        let mut errs = Vec::new();
        reconcile_owned_run_resources(
            run_id,
            vec![OwnedRunResource {
                host: HostKind::Hc,
                endpoint: "/tmp/c.sock".to_string(),
                host_generation: "sock:1:1".to_string(),
                core_id: Some("core-1".to_string()),
                pane_id: "t1".to_string(),
                kind: "hc_terminal".to_string(),
                instance_id: Some("i_1".to_string()),
                acp_session_id: None,
                terminal_pid: Some(100),
                terminal_start_us: Some(1000),
                wrapper_pid: Some(200),
                wrapper_start_us: None,
                dsh_pid: None,
                dsh_start_us: None,
                state: LaunchResourceState::Bound,
                cleanup_error: None,
            }],
            &mut bound,
            &mut cleaned,
            &mut errs,
            &mut manifest,
            &manifest_path,
        );
        assert_eq!(manifest.resources[0].process_pid, Some(100));
        assert_eq!(manifest.resources[0].process_start_us, Some(1000));

        // 2. When `terminal_start_us` is `None` but `(wrapper_pid, wrapper_start_us)` is verified,
        //    reconcile MUST prefer `(wrapper_pid, wrapper_start_us)` instead of dropping `wrapper_start_us`!
        reconcile_owned_run_resources(
            run_id,
            vec![OwnedRunResource {
                host: HostKind::Hc,
                endpoint: "/tmp/c.sock".to_string(),
                host_generation: "sock:1:1".to_string(),
                core_id: Some("core-1".to_string()),
                pane_id: "t2".to_string(),
                kind: "hc_terminal".to_string(),
                instance_id: Some("i_2".to_string()),
                acp_session_id: None,
                terminal_pid: Some(300),
                terminal_start_us: None,
                wrapper_pid: Some(400),
                wrapper_start_us: Some(4000),
                dsh_pid: None,
                dsh_start_us: None,
                state: LaunchResourceState::Bound,
                cleanup_error: None,
            }],
            &mut bound,
            &mut cleaned,
            &mut errs,
            &mut manifest,
            &manifest_path,
        );
        let t2 = manifest.resources.iter().find(|r| r.id == "t2").unwrap();
        assert_eq!(t2.process_pid, Some(400));
        assert_eq!(t2.process_start_us, Some(4000));

        // 3. Existing record already holding a verified `(pid, start_us)` pair MUST stay unchanged
        //    even if daemon reports a different verified `(terminal_pid, terminal_start_us)` pair.
        reconcile_owned_run_resources(
            run_id,
            vec![OwnedRunResource {
                host: HostKind::Hc,
                endpoint: "/tmp/c.sock".to_string(),
                host_generation: "sock:1:1".to_string(),
                core_id: Some("core-1".to_string()),
                pane_id: "t2".to_string(),
                kind: "hc_terminal".to_string(),
                instance_id: Some("i_2".to_string()),
                acp_session_id: None,
                terminal_pid: Some(300),
                terminal_start_us: Some(3000),
                wrapper_pid: Some(400),
                wrapper_start_us: Some(4000),
                dsh_pid: None,
                dsh_start_us: None,
                state: LaunchResourceState::Bound,
                cleanup_error: None,
            }],
            &mut bound,
            &mut cleaned,
            &mut errs,
            &mut manifest,
            &manifest_path,
        );
        let t2_after = manifest.resources.iter().find(|r| r.id == "t2").unwrap();
        assert_eq!(t2_after.process_pid, Some(400));
        assert_eq!(t2_after.process_start_us, Some(4000));

        // 4. Existing unverified record `(wrapper_pid=500, None)` updated with matching verified
        //    `(wrapper_pid=500, Some(5000))` while `terminal_start_us` is `None`.
        manifest.resources.push(ResourceRecord {
            run_id: run_id.to_string(),
            kind: "hc_terminal".to_string(),
            host: "hc".to_string(),
            id: "t3".to_string(),
            endpoint: Some("/tmp/c.sock".to_string()),
            host_generation: Some("core-1".to_string()),
            instance_id: None,
            process_pid: Some(500),
            process_start_us: None,
            cleanup_refused: None,
            created_at_ms: 1,
        });
        reconcile_owned_run_resources(
            run_id,
            vec![OwnedRunResource {
                host: HostKind::Hc,
                endpoint: "/tmp/c.sock".to_string(),
                host_generation: "sock:1:1".to_string(),
                core_id: Some("core-1".to_string()),
                pane_id: "t3".to_string(),
                kind: "hc_terminal".to_string(),
                instance_id: Some("i_3".to_string()),
                acp_session_id: None,
                terminal_pid: Some(600),
                terminal_start_us: None,
                wrapper_pid: Some(500),
                wrapper_start_us: Some(5000),
                dsh_pid: None,
                dsh_start_us: None,
                state: LaunchResourceState::Bound,
                cleanup_error: None,
            }],
            &mut bound,
            &mut cleaned,
            &mut errs,
            &mut manifest,
            &manifest_path,
        );
        let t3 = manifest.resources.iter().find(|r| r.id == "t3").unwrap();
        assert_eq!(t3.process_pid, Some(500));
        assert_eq!(t3.process_start_us, Some(5000));
        assert!(manifest_path.is_file());
    }

    #[test]
    fn r2_socket_generation_uses_symlink_metadata_and_unmatched_identity_refused_retains_hc_core() {
        let tmp = tempfile::TempDir::new().unwrap();

        // 1. `socket_generation` returns `"sock:..."` for real file, `"logical:..."` for symlink!
        let real_sock = tmp.path().join("real.sock");
        fs::write(&real_sock, b"s").unwrap();
        let real_gen = socket_generation(&real_sock.to_string_lossy());
        assert!(
            real_gen.starts_with("sock:"),
            "expected sock: generation for real socket, got {real_gen}"
        );
        let sym_sock = tmp.path().join("sym.sock");
        std::os::unix::fs::symlink(&real_sock, &sym_sock).unwrap();
        let sym_gen = socket_generation(&sym_sock.to_string_lossy());
        assert!(
            sym_gen.starts_with("logical:"),
            "symlink MUST NOT yield sock: generation via symlink-following metadata: {sym_gen}"
        );
        assert!(
            verify_socket_incarnation(&sym_sock.to_string_lossy(), Some(&sym_gen)).is_some(),
            "non-sock generation on concrete endpoint MUST fail closed"
        );

        // 2. Unmatched `closed.identity_refused` pane_id (no matching `hc_terminal` in manifest)
        //    MUST force-retain `hc_core` with ZERO `hc server stop` calls!
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let action_log = tmp.path().join("unmatched_refusal_actions.log");
        let hc_bin = tmp.path().join("mock-hc-unmatched");
        let script = format!(
            r#"#!/bin/sh
case "$1 $2" in
  "server status")
    echo '{{"core":{{"id":"core-iso-unmatched"}}}}'
    exit 0
    ;;
  "server stop")
    echo "server stop" >> "{log}"
    echo '{{}}'
    exit 0
    ;;
esac
echo "$1 $2" >> "{log}"
echo '{{}}'
exit 0
"#,
            log = action_log.display()
        );
        fs::write(&hc_bin, script).unwrap();
        fs::set_permissions(&hc_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let run_id = "st_r2_unmatched_refusal";
        let mut env = HcSelftestEnv {
            run_id: run_id.to_string(),
            session_name: "patmat-selftest-unm".to_string(),
            hc_bin,
            work_dir: tmp.path().to_path_buf(),
            launch_cfg: SelftestLaunchConfig {
                patmat_wrapper: tmp.path().join("patmat"),
                work_dir: tmp.path().to_path_buf(),
                claude_mcp_config: tmp.path().join("mcp.json"),
                agy_settings_json: tmp.path().join("agy.json"),
                grok_leader_socket: tmp.path().join("grok.sock"),
                test_mode: true,
            },
            augmented_path: "/usr/bin:/bin".to_string(),
            xdg_run: tmp.path().join("r"),
            xdg_state: tmp.path().join("s"),
            xdg_cfg: tmp.path().join("c"),
            test_mode: true,
            paths: RuntimePaths {
                daemon_lock: state_dir.join("daemon.lock"),
                spawn_lock: state_dir.join("spawn.lock"),
                log_dir: state_dir.join("logs"),
                backups_dir: state_dir.join("backups"),
                credentials_dir: state_dir.join("credentials"),
                config_dir: state_dir.join("config"),
                socket_path: state_dir.join("patmat.sock"),
                runtime_dir: state_dir.clone(),
                state_dir,
                uid: unsafe { libc::geteuid() },
                test_mode: true,
            },
            socket_path: None,
            socket_generation: None,
            core_id: Some("core-iso-unmatched".to_string()),
            run_auth: None,
        };

        // Manifest has ONLY `hc_core` (the refused `pane_id` `"t_missing_from_manifest"` is absent!).
        let manifest = ResourceManifest {
            run_id: run_id.to_string(),
            resources: vec![ResourceRecord {
                run_id: run_id.to_string(),
                kind: "hc_core".to_string(),
                host: "hc".to_string(),
                id: "patmat-selftest-unm".to_string(),
                endpoint: None,
                host_generation: Some("core-iso-unmatched".to_string()),
                instance_id: None,
                process_pid: None,
                process_start_us: None,
                cleanup_refused: None,
                created_at_ms: 1,
            }],
        };

        let rep = env.cleanup_with_identity_refusals(
            &manifest,
            run_id,
            &[(
                "t_missing_from_manifest".to_string(),
                "refused close on hc (t_missing_from_manifest): core generation changed"
                    .to_string(),
            )],
        );
        assert_eq!(rep.created, 1, "{rep:?}");
        assert_eq!(rep.removed, 0, "{rep:?}");
        assert_eq!(
            rep.retained,
            vec!["hc:hc_core:patmat-selftest-unm".to_string()],
            "unmatched identity_refused MUST force-retain hc_core: {rep:?}"
        );
        assert!(!rep.errors.is_empty(), "{rep:?}");
        assert_eq!(
            fs::read_to_string(&action_log).unwrap_or_default(),
            "",
            "hc server stop MUST NOT be invoked when identity_refused is non-empty"
        );
    }

    #[test]
    fn r2_hc_selftest_backfills_pid_from_hc_get_and_fails_closed_when_missing_or_unverified() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let my_pid = std::process::id();
        let (my_start_us, _) =
            process_start_time_and_ppid(my_pid as i32).expect("current pid metadata");
        let run_id = "st_r2_hc_get_backfill";

        let mode_file = tmp.path().join("mode");
        let get_count_file = tmp.path().join("get_count");
        let action_log = tmp.path().join("actions.log");
        let sock_path = tmp.path().join("iso.sock");
        fs::write(&sock_path, b"s1").unwrap();
        let sock_str = sock_path.to_string_lossy().into_owned();
        let sock_gen = socket_generation(&sock_str);

        let hc_bin = tmp.path().join("mock-hc-backfill");
        let script = format!(
            r#"#!/bin/sh
mode=$(cat "{mode}" 2>/dev/null || echo ok)
case "$1 $2" in
  "server status")
    if [ "$mode" = "core_replaced" ]; then
      echo '{{"core":{{"id":"core-REPLACED"}}}}'
    else
      echo '{{"core":{{"id":"core-r2-iso"}}}}'
    fi
    exit 0
    ;;
  "server stop")
    echo "server stop" >> "{log}"
    echo '{{}}'
    exit 0
    ;;
esac
case "$1" in
  get)
    c=$(cat "{cnt}" 2>/dev/null || echo 0)
    c=$((c + 1))
    echo "$c" > "{cnt}"
    case "$mode" in
      omit_once)
        if [ "$c" -eq 1 ]; then
          echo '{{"address":"t1","state":"live"}}'
        else
          echo '{{"address":"t1","state":"live","pid":{pid},"foreground":{{"pid":{pid}}}}}'
        fi
        exit 0
        ;;
      omit_always)
        echo '{{"address":"t1","state":"live"}}'
        exit 0
        ;;
      bogus_pid)
        echo '{{"address":"t1","state":"live","pid":999999}}'
        exit 0
        ;;
      *)
        echo '{{"address":"t1","state":"live","pid":{pid}}}'
        exit 0
        ;;
    esac
    ;;
  kill|rm)
    echo "$1 $2" >> "{log}"
    echo '{{}}'
    exit 0
    ;;
esac
echo '{{}}'
exit 0
"#,
            mode = mode_file.display(),
            cnt = get_count_file.display(),
            log = action_log.display(),
            pid = my_pid,
        );
        fs::write(&hc_bin, script).unwrap();
        fs::set_permissions(&hc_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let make_env = || HcSelftestEnv {
            run_id: run_id.to_string(),
            session_name: "patmat-selftest-r2".to_string(),
            hc_bin: hc_bin.clone(),
            work_dir: tmp.path().to_path_buf(),
            launch_cfg: SelftestLaunchConfig {
                patmat_wrapper: tmp.path().join("patmat"),
                work_dir: tmp.path().to_path_buf(),
                claude_mcp_config: tmp.path().join("mcp.json"),
                agy_settings_json: tmp.path().join("agy.json"),
                grok_leader_socket: tmp.path().join("grok.sock"),
                test_mode: true,
            },
            augmented_path: "/usr/bin:/bin".to_string(),
            xdg_run: tmp.path().join("r"),
            xdg_state: tmp.path().join("s"),
            xdg_cfg: tmp.path().join("c"),
            test_mode: true,
            paths: RuntimePaths {
                daemon_lock: state_dir.join("daemon.lock"),
                spawn_lock: state_dir.join("spawn.lock"),
                log_dir: state_dir.join("logs"),
                backups_dir: state_dir.join("backups"),
                credentials_dir: state_dir.join("credentials"),
                config_dir: state_dir.join("config"),
                socket_path: state_dir.join("patmat.sock"),
                runtime_dir: state_dir.clone(),
                state_dir: state_dir.clone(),
                uid: unsafe { libc::geteuid() },
                test_mode: true,
            },
            socket_path: Some(sock_str.clone()),
            socket_generation: Some(sock_gen.clone()),
            core_id: Some("core-r2-iso".to_string()),
            run_auth: None,
        };

        let make_manifest = |pid: Option<u32>, start_us: Option<u64>| ResourceManifest {
            run_id: run_id.to_string(),
            resources: vec![
                ResourceRecord {
                    run_id: run_id.to_string(),
                    kind: "hc_core".to_string(),
                    host: "hc".to_string(),
                    id: "patmat-selftest-r2".to_string(),
                    endpoint: Some(sock_str.clone()),
                    host_generation: Some("core-r2-iso".to_string()),
                    instance_id: None,
                    process_pid: None,
                    process_start_us: None,
                    cleanup_refused: None,
                    created_at_ms: 1,
                },
                ResourceRecord {
                    run_id: run_id.to_string(),
                    kind: "hc_terminal".to_string(),
                    host: "hc".to_string(),
                    id: "t1".to_string(),
                    endpoint: Some(sock_str.clone()),
                    host_generation: Some("core-r2-iso".to_string()),
                    instance_id: None,
                    process_pid: pid,
                    process_start_us: start_us,
                    cleanup_refused: None,
                    created_at_ms: 1,
                },
            ],
        };

        // 1. Momentary missing `pid` on attempt 1 recovers on retry -> writes verified
        //    `(Some(pid), Some(start_us))` to `resources.json` -> cleanup succeeds cleanly!
        fs::write(&mode_file, "omit_once").unwrap();
        let _ = fs::remove_file(&get_count_file);
        let _ = fs::remove_file(&action_log);
        let mut env = make_env();
        let (bf_pid, bf_start_us) = env.backfill_terminal_process_identity("t1");
        assert_eq!(bf_pid, Some(my_pid));
        assert_eq!(bf_start_us, Some(my_start_us));
        let manifest_path = tmp.path().join("resources.json");
        let manifest = make_manifest(bf_pid, bf_start_us);
        write_private_json(&manifest_path, &manifest).unwrap();
        let disk: ResourceManifest =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        assert_eq!(disk.resources[1].process_pid, Some(my_pid));
        assert_eq!(disk.resources[1].process_start_us, Some(my_start_us));
        let rep = env.cleanup(&disk, run_id);
        assert_eq!(rep.created, 2, "{rep:?}");
        assert_eq!(rep.removed, 2, "{rep:?}");
        assert!(rep.retained.is_empty(), "{rep:?}");
        assert!(rep.errors.is_empty(), "{rep:?}");
        let ops = fs::read_to_string(&action_log).unwrap_or_default();
        assert!(ops.contains("kill t1") && ops.contains("rm t1") && ops.contains("server stop"));

        // 2. Permanent missing `pid`, bogus uninspectable `pid` (start_us == None), and replaced
        //    core all fail closed with ZERO kill/rm/server stop!
        for mode in ["omit_always", "bogus_pid", "core_replaced"] {
            fs::write(&mode_file, mode).unwrap();
            let _ = fs::remove_file(&get_count_file);
            let _ = fs::remove_file(&action_log);
            let mut env_fc = make_env();
            let (p, st) = env_fc.backfill_terminal_process_identity("t1");
            if mode == "bogus_pid" {
                assert_eq!(p, Some(999_999));
                assert_eq!(st, None);
            } else {
                assert_eq!((p, st), (None, None), "mode={mode}");
            }
            let rep_fc = env_fc.cleanup(&make_manifest(p, st), run_id);
            assert_eq!(rep_fc.created, 2, "mode={mode}: {rep_fc:?}");
            assert_eq!(rep_fc.removed, 0, "mode={mode}: {rep_fc:?}");
            assert_eq!(rep_fc.retained.len(), 2, "mode={mode}: {rep_fc:?}");
            assert!(!rep_fc.errors.is_empty(), "mode={mode}: {rep_fc:?}");
            assert_eq!(
                fs::read_to_string(&action_log).unwrap_or_default(),
                "",
                "mode={mode} MUST invoke ZERO hc kill / hc rm / hc server stop!"
            );
        }
    }

    #[test]
    fn r2_hc_selftest_readiness_backfill_brackets_socket_incarnation_and_shares_core_rejection() {
        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let my_pid = std::process::id();
        let (my_start_us, _) =
            process_start_time_and_ppid(my_pid as i32).expect("current pid metadata");
        let run_id = "st_r2_readiness_bracket";

        let mode_file = tmp.path().join("mode");
        let status_count_file = tmp.path().join("status_count");
        let sock_path = tmp.path().join("iso.sock");
        let sock_backup = tmp.path().join("iso.sock.backup");
        fs::write(&sock_path, b"orig").unwrap();
        let sock_str = sock_path.to_string_lossy().into_owned();
        let sock_gen = socket_generation(&sock_str);

        let hc_bin = tmp.path().join("mock-hc-readiness");
        let script = format!(
            r#"#!/bin/sh
mode=$(cat "{mode}" 2>/dev/null || echo ok)
case "$1 $2" in
  "server status")
    c=$(cat "{scnt}" 2>/dev/null || echo 0)
    c=$((c + 1))
    echo "$c" > "{scnt}"
    if [ "$mode" = "core_replaced" ]; then
      echo '{{"core":{{"id":"core-REPLACED"}}}}'
    else
      echo '{{"core":{{"id":"core-r2-ready"}}}}'
    fi
    exit 0
    ;;
esac
case "$1" in
  get)
    addr="$3"
    case "$mode" in
      swap_and_restore)
        # Simulate an attacker/race restoring the original socket inode DURING `hc get`
        # so only a pre-`hc get` socket check can detect the swap window!
        mv "{backup}" "{sock}"
        printf '{{"address":"%s","state":"live","reported":true,"pid":{pid}}}\n' "$addr"
        exit 0
        ;;
      missing_addr)
        echo '{{"state":"live","reported":true,"pid":{pid}}}'
        exit 0
        ;;
      null_addr)
        echo '{{"address":null,"state":"live","reported":true,"pid":{pid}}}'
        exit 0
        ;;
      int_addr)
        echo '{{"address":123,"state":"live","reported":true,"pid":{pid}}}'
        exit 0
        ;;
      wrong_addr)
        echo '{{"address":"t99","state":"live","reported":true,"pid":{pid}}}'
        exit 0
        ;;
      finished_with_pid)
        printf '{{"address":"%s","state":"finished","reported":true,"pid":{pid}}}\n' "$addr"
        exit 0
        ;;
      *)
        printf '{{"address":"%s","state":"live","reported":true,"pid":{pid}}}\n' "$addr"
        exit 0
        ;;
    esac
    ;;
esac
echo '{{}}'
exit 0
"#,
            mode = mode_file.display(),
            scnt = status_count_file.display(),
            backup = sock_backup.display(),
            sock = sock_path.display(),
            pid = my_pid,
        );
        fs::write(&hc_bin, script).unwrap();
        fs::set_permissions(&hc_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let env = HcSelftestEnv {
            run_id: run_id.to_string(),
            session_name: "patmat-selftest-ready".to_string(),
            hc_bin,
            work_dir: tmp.path().to_path_buf(),
            launch_cfg: SelftestLaunchConfig {
                patmat_wrapper: tmp.path().join("patmat"),
                work_dir: tmp.path().to_path_buf(),
                claude_mcp_config: tmp.path().join("mcp.json"),
                agy_settings_json: tmp.path().join("agy.json"),
                grok_leader_socket: tmp.path().join("grok.sock"),
                test_mode: true,
            },
            augmented_path: "/usr/bin:/bin".to_string(),
            xdg_run: tmp.path().join("r"),
            xdg_state: tmp.path().join("s"),
            xdg_cfg: tmp.path().join("c"),
            test_mode: true,
            paths: RuntimePaths {
                daemon_lock: state_dir.join("daemon.lock"),
                spawn_lock: state_dir.join("spawn.lock"),
                log_dir: state_dir.join("logs"),
                backups_dir: state_dir.join("backups"),
                credentials_dir: state_dir.join("credentials"),
                config_dir: state_dir.join("config"),
                socket_path: state_dir.join("patmat.sock"),
                runtime_dir: state_dir.clone(),
                state_dir: state_dir.clone(),
                uid: unsafe { libc::geteuid() },
                test_mode: true,
            },
            socket_path: Some(sock_str.clone()),
            socket_generation: Some(sock_gen.clone()),
            core_id: Some("core-r2-ready".to_string()),
            run_auth: None,
        };

        let make_manifest = || ResourceManifest {
            run_id: run_id.to_string(),
            resources: vec![
                ResourceRecord {
                    run_id: run_id.to_string(),
                    kind: "hc_terminal".to_string(),
                    host: "hc".to_string(),
                    id: "t1".to_string(),
                    endpoint: Some(sock_str.clone()),
                    host_generation: Some("core-r2-ready".to_string()),
                    instance_id: None,
                    process_pid: None,
                    process_start_us: None,
                    cleanup_refused: None,
                    created_at_ms: 1,
                },
                ResourceRecord {
                    run_id: run_id.to_string(),
                    kind: "hc_terminal".to_string(),
                    host: "hc".to_string(),
                    id: "t2".to_string(),
                    endpoint: Some(sock_str.clone()),
                    host_generation: Some("core-r2-ready".to_string()),
                    instance_id: None,
                    process_pid: None,
                    process_start_us: None,
                    cleanup_refused: None,
                    created_at_ms: 1,
                },
            ],
        };
        let manifest_path = tmp.path().join("resources.json");

        // 1. Pre-`hc get` socket mismatch (even if original socket inode is restored DURING
        //    `hc get`!) MUST reject backfill, flip `core_backfill_rejected = true`, and invoke
        //    ZERO `hc server status` probes!
        fs::rename(&sock_path, &sock_backup).unwrap();
        let sock_fake = tmp.path().join("iso.sock.fake");
        fs::write(&sock_fake, b"fake").unwrap();
        fs::rename(&sock_fake, &sock_path).unwrap();
        assert!(
            verify_socket_incarnation(&sock_str, Some(&sock_gen)).is_some(),
            "test setup must swap socket inode before hc get"
        );
        fs::write(&mode_file, "swap_and_restore").unwrap();
        let _ = fs::remove_file(&status_count_file);
        let mut manifest = make_manifest();
        let mut rejected = false;
        let polled = env.poll_terminal_readiness_and_backfill(
            "t1",
            "core-r2-ready",
            &mut manifest,
            &manifest_path,
            &mut rejected,
        );
        assert!(polled.is_some());
        assert!(
            verify_socket_incarnation(&sock_str, Some(&sock_gen)).is_none(),
            "mock hc get restored the original socket inode during call"
        );
        assert!(
            rejected,
            "pre-hc-get socket mismatch MUST set core_backfill_rejected = true"
        );
        assert_eq!(manifest.resources[0].process_pid, None);
        assert_eq!(manifest.resources[0].process_start_us, None);
        assert_eq!(
            fs::read_to_string(&status_count_file).unwrap_or_default(),
            "",
            "pre-hc-get socket mismatch MUST NOT probe hc server status"
        );

        // 2. Missing/non-string/mismatched `address` and `state != "live"` with live `pid`
        //    all fail closed without accepting PID or probing `hc server status`.
        for bad_mode in [
            "missing_addr",
            "null_addr",
            "int_addr",
            "wrong_addr",
            "finished_with_pid",
        ] {
            fs::write(&mode_file, bad_mode).unwrap();
            let _ = fs::remove_file(&status_count_file);
            let mut m = make_manifest();
            let mut rej = false;
            let got = env.poll_terminal_readiness_and_backfill(
                "t1",
                "core-r2-ready",
                &mut m,
                &manifest_path,
                &mut rej,
            );
            assert!(got.is_some(), "mode={bad_mode}");
            assert!(
                !rej,
                "payload rejection should not mark core rejected: {bad_mode}"
            );
            assert_eq!(m.resources[0].process_pid, None, "mode={bad_mode}");
            assert_eq!(m.resources[0].process_start_us, None, "mode={bad_mode}");
            assert_eq!(
                fs::read_to_string(&status_count_file).unwrap_or_default(),
                "",
                "mode={bad_mode} must NOT invoke hc server status"
            );
        }

        // 3. Core rejection on `t1` sets `core_backfill_rejected = true` so `t2` skips
        //    re-probing `hc server status` (zero additional status calls).
        fs::write(&mode_file, "core_replaced").unwrap();
        let _ = fs::remove_file(&status_count_file);
        let mut m_core = make_manifest();
        let mut rej_shared = false;
        let _ = env.poll_terminal_readiness_and_backfill(
            "t1",
            "core-r2-ready",
            &mut m_core,
            &manifest_path,
            &mut rej_shared,
        );
        assert!(
            rej_shared,
            "replaced core on t1 must set core_backfill_rejected"
        );
        assert_eq!(m_core.resources[0].process_pid, None);
        let status_after_t1: usize = fs::read_to_string(&status_count_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(status_after_t1 >= 1);
        let _ = env.poll_terminal_readiness_and_backfill(
            "t2",
            "core-r2-ready",
            &mut m_core,
            &manifest_path,
            &mut rej_shared,
        );
        let status_after_t2: usize = fs::read_to_string(&status_count_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            status_after_t2, status_after_t1,
            "shared core_backfill_rejected must prevent t2 from repeating hc server status probes"
        );
        assert_eq!(m_core.resources[1].process_pid, None);

        // 4. Valid pre-`hc get` socket + strict matching `address` + `state == "live"` +
        //    verified core status persists `(Some(my_pid), Some(my_start_us))` to manifest & disk.
        fs::write(&mode_file, "ok").unwrap();
        let _ = fs::remove_file(&status_count_file);
        let mut m_ok = make_manifest();
        let mut rej_ok = false;
        let _ = env.poll_terminal_readiness_and_backfill(
            "t1",
            "core-r2-ready",
            &mut m_ok,
            &manifest_path,
            &mut rej_ok,
        );
        assert!(!rej_ok);
        assert_eq!(m_ok.resources[0].process_pid, Some(my_pid));
        assert_eq!(m_ok.resources[0].process_start_us, Some(my_start_us));
        let disk: ResourceManifest =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        assert_eq!(disk.resources[0].process_pid, Some(my_pid));
        assert_eq!(disk.resources[0].process_start_us, Some(my_start_us));
    }
}

#[cfg(test)]
mod dsh_existing_auth_platform_tests {
    use super::*;
    use crate::daemon::dsh::lifecycle::require_existing_account_transport_for_platform;

    #[test]
    fn dsh_selftest_existing_auth_precheck_rejects_windows_before_reading_and_maps_unverified() {
        let mut extract_calls = 0usize;
        let auth_err = precheck_dsh_existing_auth_with(
            true,
            || require_existing_account_transport_for_platform(false),
            || -> Result<(), PatmatError> {
                extract_calls += 1;
                Ok(())
            },
        )
        .expect("Windows existing-auth precheck must fail early");
        assert_eq!(auth_err.code, ErrorCode::AuthDenied);
        assert_eq!(auth_err.stage.as_deref(), Some("dsh"));
        assert!(auth_err.message.contains("Windows"), "{auth_err:?}");
        assert_eq!(
            extract_calls, 0,
            "selftest precheck must fail BEFORE reading credential files on Windows"
        );

        let report = build_dsh_existing_auth_unavailable_report(
            HostKind::Herdr,
            "herdr 1.0".to_string(),
            None,
            "dsh 1.0".to_string(),
            "isolated_workdir_with_existing_auth",
            "system_temp",
            "nonce123".to_string(),
            5,
            CleanupReport::default(),
            None,
            &auth_err,
        );
        assert_eq!(report.status, SelftestStatus::Unverified);
        assert_eq!(
            report.reason_code.as_deref(),
            Some("authentication_unavailable")
        );
        assert_eq!(
            report.block_reason,
            Some(SelftestBlockReason::AuthenticationRequired)
        );
        assert_eq!(report.isolation, "isolated_workdir_with_existing_auth");
        assert!(report.scenarios.is_empty());
        let msg = report.message.as_deref().unwrap_or_default();
        assert!(
            msg.contains("Read-only existing DeepSeek account auth unavailable:")
                && msg.contains("Windows")
                && msg.contains(
                    "(no paid scenarios started; ~/.dsh/.credentials.yaml was never modified)."
                ),
            "unexpected selftest report message: {msg}"
        );
    }

    #[test]
    fn dsh_selftest_existing_auth_precheck_preserves_api_key_priority_zero_cred_and_unix_extract() {
        // 1. DEEPSEEK_API_KEY present (`use_existing_auth = false` even with `--allow-existing-auth`)
        //    and zero-credential mode (`allow_existing_auth = false`) bypass the existing-auth check.
        for (deepseek_api_key, allow_existing_auth) in [(Some("sk-live-key"), true), (None, false)]
        {
            let use_existing_auth = deepseek_api_key.is_none() && allow_existing_auth;
            assert!(!use_existing_auth);
            let err = precheck_dsh_existing_auth_with(
                use_existing_auth,
                || panic!("transport check must not run when use_existing_auth is false"),
                || -> Result<(), PatmatError> {
                    panic!("credential reader must not run when use_existing_auth is false")
                },
            );
            assert!(err.is_none());
        }

        // 2. Unix synthetic credentials precheck continues to pass cleanly.
        #[cfg(unix)]
        {
            let tmp = tempfile::TempDir::new().unwrap();
            let uid = unsafe { libc::geteuid() };
            let dsh_dir = tmp.path().join(".dsh");
            fs::create_dir(&dsh_dir).unwrap();
            fs::set_permissions(&dsh_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let creds = dsh_dir.join(".credentials.yaml");
            fs::write(
                &creds,
                "version: 1\nrecords:\n  deepseek-account-platform/default:\n    kind: grant\n    payload:\n      version: 1\n      token: dsh_mock_selftest_precheck_tok\n      issuer: https://platform.deepseek.com\n",
            )
            .unwrap();
            fs::set_permissions(&creds, fs::Permissions::from_mode(0o600)).unwrap();
            let home_str = tmp.path().to_string_lossy().into_owned();

            let err =
                precheck_dsh_existing_auth_with(true, require_existing_account_transport, || {
                    extract_readonly_account_credentials(Some(&home_str), None, uid)
                });
            assert!(err.is_none(), "expected Unix precheck to pass: {err:?}");
        }

        // 3. On non-Unix (Windows), calling the real precheck with `require_existing_account_transport`
        //    returns the early capability error without invoking `extract_readonly_account_credentials`.
        #[cfg(not(unix))]
        {
            let mut extract_calls = 0usize;
            let err =
                precheck_dsh_existing_auth_with(true, require_existing_account_transport, || {
                    extract_calls += 1;
                    extract_readonly_account_credentials(None, None, 0)
                })
                .expect("Windows real transport precheck must fail early");
            assert_eq!(err.code, ErrorCode::AuthDenied);
            assert_eq!(err.stage.as_deref(), Some("dsh"));
            assert!(err.message.contains("Windows"), "{err:?}");
            assert_eq!(extract_calls, 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn s1_selftest_private_dir_and_file_enforce_exclusive_0700_0600_and_reject_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::TempDir::new().unwrap();
        let canon_tmp = fs::canonicalize(tmp.path()).unwrap();
        let uid = crate::paths::effective_uid();
        let priv_dir = canon_tmp.join("private-dir");
        create_exclusive_private_dir(&priv_dir, &canon_tmp, uid).unwrap();
        assert_eq!(
            fs::metadata(&priv_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let priv_file = priv_dir.join("secret.txt");
        write_private_file(&priv_file, "selftest-payload").unwrap();
        assert_eq!(
            fs::metadata(&priv_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(&priv_file).unwrap(), "selftest-payload");

        // Pre-existing file MUST be rejected (exclusive create_new).
        assert!(write_private_file(&priv_file, "overwrite").is_err());
        assert_eq!(fs::read_to_string(&priv_file).unwrap(), "selftest-payload");

        // Symlink MUST be rejected without modifying target.
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, "untouched").unwrap();
        let link = priv_dir.join("link.txt");
        symlink(&outside, &link).unwrap();
        assert!(write_private_file(&link, "clobber").is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");
    }

    #[test]
    fn s1_private_dir_verification_fails_closed_on_missing_result() {
        let err = require_verified_private_dir_windows_result(Ok(false))
            .expect_err("Ok(false) must fail closed");
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert_eq!(err.stage.as_deref(), Some("selftest"));
        require_verified_private_dir_windows_result(Ok(true)).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn s1_windows_private_dir_requires_positive_verification() {
        let tmp = tempfile::TempDir::new().unwrap();
        let canon_tmp = fs::canonicalize(tmp.path()).unwrap();
        let priv_dir = canon_tmp.join("selftest-win-dir");

        create_exclusive_private_dir(&priv_dir, &canon_tmp, 0).unwrap();
        assert!(priv_dir.is_dir());
        assert!(patmat::sys_windows::verify_existing_private_dir_windows(&priv_dir).unwrap());
        patmat::sys_windows::verify_owner_only_path(&priv_dir, "selftest").unwrap();

        // Pre-existing directory MUST fail closed on exclusive creation.
        assert!(create_exclusive_private_dir(&priv_dir, &canon_tmp, 0).is_err());

        // Simulate disappearance before verification -> Ok(false) must fail closed as AuthDenied.
        let vanished = canon_tmp.join("vanished-before-verify");
        let missing_res = patmat::sys_windows::verify_existing_private_dir_windows(&vanished);
        assert!(matches!(missing_res, Ok(false)));
        let err = require_verified_private_dir_windows_result(missing_res)
            .expect_err("vanished private dir must fail closed");
        assert_eq!(err.code, ErrorCode::AuthDenied);
        assert_eq!(err.stage.as_deref(), Some("selftest"));
    }

    #[cfg(windows)]
    #[test]
    fn s1_windows_private_file_exclusive_preserves_existing_bytes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let canon_tmp = fs::canonicalize(tmp.path()).unwrap();
        let priv_dir = canon_tmp.join("selftest-win-file-dir");
        create_exclusive_private_dir(&priv_dir, &canon_tmp, 0).unwrap();

        let priv_file = priv_dir.join("secret.txt");
        write_private_file(&priv_file, "selftest-payload").unwrap();
        patmat::sys_windows::verify_owner_only_path(&priv_file, "selftest").unwrap();
        assert_eq!(fs::read_to_string(&priv_file).unwrap(), "selftest-payload");

        // Second exclusive write MUST fail and preserve existing bytes untouched.
        assert!(write_private_file(&priv_file, "overwrite-attempt").is_err());
        assert_eq!(fs::read_to_string(&priv_file).unwrap(), "selftest-payload");
    }
}
