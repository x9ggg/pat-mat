//! Shared `HostAdapter` trait and data types (rulings Q1, Q11, Q12, Q13, sequencing).
//!
//! #6 implements `discover_sessions`, `roster`, `inspect`, and `identify_caller` for both `herdr`
//! and `hc`. Downstream tickets (#7 `update_card`/`deliver`, #10 `spawn`/`dismiss`) extend the
//! adapters without touching the core daemon or store plumbing.

pub mod hc;
pub mod herdr;
pub mod process;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::evidence::{DeliveryClassification, SteerStatus};
use patmat_core::host::HostCapabilities;
use patmat_core::identity::{CallerClaims, HostKind, Incarnation};
use patmat_core::readiness::{StartupIdentityStage, StartupReadinessKind};
use patmat_core::screen::{
    InputState, ScreenAssessment, ScreenPromptKind, assess_screen, assess_screen_for_host,
};
use patmat_core::transport::HostRelayPolicy;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub type HostResult<T> = Result<T, PatmatError>;

/// How much terminal history was requested/returned by [`HostAdapter::read_screen`] (SPEC-W8).
///
/// Intentionally non-serialized internal metadata so callers like `peek` can emit truthful
/// observability warnings without mutating screen fingerprints or persisting terminal details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenReadCoverage {
    /// Host read only the visible viewport without requesting scrollback history
    /// (e.g. `hc` `<= 60` fast path omitting `--lines`).
    VisibleOnly,
    /// Host was asked to include scrollback history (`--lines N`).
    ScrollbackRequested,
    /// Scrollback read timed out or failed, so the adapter fell back to a visible-screen read.
    VisibleFallback,
}

/// Controlled internal reason why a screen read degraded or returned incomplete history (SPEC-W8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenReadDegradation {
    /// Scrollback read exceeded `INSPECT_TIMEOUT` or host reported structured `timeout`.
    ScrollbackTimeout,
    /// Scrollback read failed with a retryable host `read_failed` / untyped read failure.
    ScrollbackReadFailed,
    /// Host output explicitly reported incomplete history (e.g. `[hc] incomplete:`).
    HostReportedIncomplete,
}

/// Ephemeral in-memory terminal screen snapshot returned by [`HostAdapter::read_screen`].
///
/// Intentionally does NOT implement `Serialize` so raw terminal output can never be persisted to
/// SQLite, WAL, logs, or structured error envelopes (Phase 2 zero-persistence boundary).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScreenSnapshot {
    pub host: HostKind,
    pub pane_id: String,
    pub raw_ansi: String,
    pub coverage: ScreenReadCoverage,
    pub degradation: Option<ScreenReadDegradation>,
    pub host_reported_incomplete: bool,
}

/// Accept ONLY a short ASCII identifier-like host error code (`[a-zA-Z0-9_.:-]`, <= 64 bytes) so
/// arbitrary terminal/screen text stuffed into `error.kind` or `error.code` can NEVER leak into
/// persisted `host_code` or error messages (X4 zero-persistence boundary).
pub(crate) fn sanitize_host_error_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Build a strictly controlled, screen-text-free host error summary derived ONLY from the host
/// name, validated short error code, and known OS socket-permission signal
/// (`Operation not permitted`) — NEVER echoing arbitrary untrusted host `stderr` or
/// `error.message` prose into persistable errors or `SteerEvidence` (X4).
pub(crate) fn controlled_host_error_summary(
    host: HostKind,
    host_code: Option<&str>,
    raw_stderr_or_msg: &str,
) -> String {
    let host_str = host.as_str();
    if host_code.is_none() && raw_stderr_or_msg.contains("Operation not permitted") {
        return format!("cannot reach the {host_str} socket (Operation not permitted)");
    }
    if let Some(code) = host_code.and_then(sanitize_host_error_code) {
        format!("{host_str} reported error ({code})")
    } else {
        format!("{host_str} command failed without a structured error code")
    }
}

impl ScreenSnapshot {
    /// Classify input readiness and blocking dialogs strictly in memory assuming ANSI SGR.
    pub fn assess(&self) -> ScreenAssessment {
        assess_screen(&self.raw_ansi)
    }

    /// Classify input readiness and blocking dialogs strictly in memory using this host's
    /// `supports_screen_ansi` capability (`herdr` = `true`, `hc` = `false`).
    pub fn assess_for_host(&self) -> ScreenAssessment {
        let caps = HostCapabilities::for_host(self.host);
        assess_screen_for_host(&self.raw_ansi, caps.supports_screen_ansi)
    }

    /// Return at most the last `max_lines` lines for ephemeral read-only display.
    pub fn tail_lines(&self, max_lines: usize) -> Vec<&str> {
        let lines: Vec<&str> = self.raw_ansi.lines().collect();
        let start = lines.len().saturating_sub(max_lines);
        lines[start..].to_vec()
    }
}

/// A live workspace session discovered on a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSession {
    pub host: HostKind,
    pub session_name: String,
    pub endpoint: String,
    pub host_generation: String,
}

/// An agent entry in the ordinary roster alongside daemon-internal verification metadata.
/// `raw` preserves the exact baseline host-normalized JSON object so `who --json` stays compatible.
#[derive(Clone, Debug, PartialEq)]
pub struct HostAgent {
    pub pane_id: String,
    pub name: Option<String>,
    pub kind: String,
    pub status: String,
    pub incarnation: Option<Incarnation>,
    pub listed: bool,
    pub identity_verified: bool,
    pub delivery_eligible: bool,
    pub raw: Value,
}

/// Live host terminal/pane whose agent is currently unlisted only because it is transiently
/// running a foreground command (e.g. a shell command on `hc`), preserving reliable original
/// process identity so roster refreshes distinguish transient invisibility from confirmed exit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransientLiveAgent {
    pub pane_id: String,
    /// Verified canonical agent kind when directly observable on the live terminal program.
    pub kind: Option<String>,
    /// Verified original agent process incarnation when directly observable on the live terminal.
    pub incarnation: Option<Incarnation>,
    /// Live foreground PID on the terminal, when present, so daemon reconciliation can verify
    /// kernel ancestry for shell-launched agents temporarily executing a foreground command.
    pub foreground_pid: Option<u32>,
}

/// Combined roster snapshot distinguishing visible roster agents from transiently invisible live
/// terminals in a single host query.
#[derive(Clone, Debug, Default)]
pub struct RosterSnapshot {
    pub agents: Vec<HostAgent>,
    pub transient_live: Vec<TransientLiveAgent>,
}

/// Target address inside a verified session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostAddress {
    pub session: WorkspaceSession,
    pub pane_id: String,
}

/// Verified caller evidence returned by `HostAdapter::identify_caller`.
#[derive(Clone, Debug, PartialEq)]
pub struct CallerEvidence {
    pub session: WorkspaceSession,
    /// Caller's verified pane/terminal address (`None` only when `allow_unidentified` and caller
    /// cannot be matched to an agent pane).
    pub pane_id: Option<String>,
    /// Live agent entry for the caller when one runs in `pane_id`.
    pub agent: Option<HostAgent>,
}

/// Verified instance handle passed into #7/#8/#10 mutating adapter methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedInstance {
    pub instance_id: String,
    pub session: WorkspaceSession,
    pub pane_id: String,
    pub kind: String,
    pub incarnation: Incarnation,
}

/// Card update specification passed to `HostAdapter::update_card` (Issue #7; rulings Q13).
#[derive(Clone, Debug, Default)]
pub struct CardPatch {
    pub full_name: Option<String>,
    /// Current live full name on the host before this update, if known.
    pub current_name: Option<String>,
    /// `None` = unchanged, `Some(None)` = clear, `Some(Some(v))` = set.
    pub short: Option<Option<String>>,
    /// `None` = unchanged, `Some(None)` = clear, `Some(Some(v))` = set.
    pub role: Option<Option<String>>,
    /// `None` = unchanged, `Some(None)` = clear, `Some(Some(v))` = set.
    pub doing: Option<Option<String>>,
    /// Auto-name candidates (`base`, `base-2`..`base-9`) used only when unnamed and `full_name` is `None`.
    pub auto_name_candidates: Vec<String>,
    /// Verified Codex thread ID to project onto the pane on `herdr` (rulings Q12).
    pub codex_thread_id: Option<String>,
    /// Current UTC timestamp in ms (used for `patmat.doing_at` on `hc`).
    pub now_ms: i64,
}

/// Daemon-owned one-way compact progress projection written to `herdr` tokens or `hc` labels
/// (Phase 2 Issue #28). Compact metadata ONLY; raw/redacted screen text is strictly forbidden.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgressProjectionPatch {
    pub instance_id: String,
    /// Monotonic managed turn number (`0` clears `turn` / `turn_state` / `turn_started_at`).
    pub turn: i64,
    /// Monotonic per-instance projection revision (`>= 1` when projecting, `0` when clearing).
    pub revision: i64,
    /// Compact allowlisted progress label (`None` clears `progress`).
    pub label: Option<String>,
    /// Managed turn state (`active` / `awaiting_reply` / `stopping` / `closed`).
    pub turn_state: Option<String>,
    /// Who/what the sub-agent is waiting on (`none` / `child` / `parent` / `user`).
    pub waiting_on: Option<String>,
    /// Turn start timestamp in UTC ms (enables live elapsed rendering in `mods/patmat/main.js`).
    pub turn_started_at: Option<i64>,
    /// Monotonic projection update timestamp in UTC ms.
    pub updated_at: i64,
    /// When true, clears all `patmat.*` progress tokens/labels (used to scrub stale residue on
    /// terminal reuse).
    pub clear_only: bool,
}

impl ProgressProjectionPatch {
    /// Build a patch that clears all progress projection tokens/labels from a reused pane/terminal.
    pub fn clear(now_ms: i64) -> Self {
        ProgressProjectionPatch {
            instance_id: String::new(),
            turn: 0,
            revision: 0,
            label: None,
            turn_state: None,
            waiting_on: None,
            turn_started_at: None,
            updated_at: now_ms,
            clear_only: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Envelope {
    pub marker: String,
    pub text: String,
    /// Target's pre-dispatch sequence/turn number for Q17 follow-up evidence recording.
    pub seq_before: Option<i64>,
    /// Human-readable target label for diagnostics.
    pub target_label: String,
}

#[derive(Clone, Debug)]
pub struct DeliveryEvidence {
    pub classification: DeliveryClassification,
}

/// Observed readiness after spawning a child agent on a host (rulings Q24 & Phase 2 #24).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostSpawnReadiness {
    Ready,
    IdentityPending,
    Blocked,
    Working,
    InputBusy,
    Unknown,
}

impl From<StartupReadinessKind> for HostSpawnReadiness {
    fn from(kind: StartupReadinessKind) -> Self {
        match kind {
            StartupReadinessKind::Ready => HostSpawnReadiness::Ready,
            StartupReadinessKind::IdentityPending => HostSpawnReadiness::IdentityPending,
            StartupReadinessKind::Blocked => HostSpawnReadiness::Blocked,
            StartupReadinessKind::Working => HostSpawnReadiness::Working,
            StartupReadinessKind::InputBusy => HostSpawnReadiness::InputBusy,
            StartupReadinessKind::Unknown => HostSpawnReadiness::Unknown,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SpawnSpec {
    pub kind: String,
    pub explicit_name: Option<String>,
    pub base_name: String,
    pub short: Option<String>,
    pub cwd: String,
    pub role: Option<String>,
    pub args: Vec<String>,
    /// Native non-intrusive context injection CLI args appended after preset/host/override args (#24).
    pub context_injection_args: Vec<String>,
    /// Optional positional prompt passed at startup for Q14 Stage 3a first-session initialization.
    pub initial_prompt: Option<String>,
    /// Optional probed CLI version string (used strictly for verified Codex update-dialog skip).
    pub cli_version: Option<String>,
    pub hc_scope: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SpawnEvidence {
    pub pane_id: String,
    pub tab_id: Option<String>,
    pub name: String,
    pub readiness: HostSpawnReadiness,
    pub identity_stage: StartupIdentityStage,
    pub input_state: InputState,
    pub blocking_prompt: Option<ScreenPromptKind>,
    pub background_working: bool,
    pub brief_idle_confirmed: bool,
    pub update_dialog_skipped: bool,
    pub reported: bool,
    pub safe_for_post_start_once: bool,
    pub child_agent: Option<HostAgent>,
    pub native_parent: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DismissSpec {
    pub force: bool,
    pub created_tab_id: Option<String>,
    pub current_tab_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CloseEvidence {
    pub closed_tab: bool,
    pub closed_tab_id: Option<String>,
}

/// Structured outcome of sending a daemon-synthesized dialog key sequence to a verified host
/// target (`herdr agent send-keys` / `hc keys`, Phase 2 Issue #30).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialogKeySendOutcome {
    /// Host confirmed the structured key sequence was accepted (`status == 0` with valid receipt).
    Sent,
    /// Host explicitly rejected key delivery before applying it (e.g. `target_gone`, `busy`).
    Rejected(PatmatError),
    /// Key dispatch started but receipt was lost or timed out; caller MUST return `unknown` with
    /// `retry_safe = false`.
    Unknown(PatmatError),
}

/// Structured host observation returned by [`HostAdapter::interrupt_turn`] (#29).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostInterruptOutcome {
    /// Host confirmed the agent left `working` (e.g. `hc interrupt` returned `"stopped"`).
    Stopped,
    /// Host reported the agent exited (e.g. `hc interrupt` returned `"exited"`).
    Exited,
    /// Host reported the agent was still working after its wait window (`"still_working"`).
    StillWorking,
    /// Interrupt key/signal was transmitted; caller must poll `inspect` to confirm stop.
    SignalSent,
    /// Host could not confirm whether the interrupt took effect (`"unknown"`).
    Unknown,
}

/// Evidence returned by [`HostAdapter::interrupt_turn`] (#29).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterruptEvidence {
    pub outcome: HostInterruptOutcome,
    pub key: Option<String>,
}

/// Truthful four-state evidence returned by [`HostAdapter::steer`] (#29).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SteerEvidence {
    pub status: SteerStatus,
    pub host_code: Option<String>,
    pub detail: String,
    pub observed_working: bool,
}

/// Foundational host adapter interface (rulings sequencing section).
pub trait HostAdapter: Send + Sync {
    fn host_kind(&self) -> HostKind;

    /// Static capability profile for this host (shared between daemon, CLI, MCP, and cards).
    fn capabilities(&self) -> HostCapabilities {
        HostCapabilities::for_host(self.host_kind())
    }

    fn discover_sessions(&self) -> HostResult<Vec<WorkspaceSession>>;

    fn roster(&self, session: &WorkspaceSession, now_ms: i64) -> HostResult<Vec<HostAgent>>;

    /// Fetch both the visible roster and transiently invisible live terminals in one host query.
    fn roster_snapshot(
        &self,
        session: &WorkspaceSession,
        now_ms: i64,
    ) -> HostResult<RosterSnapshot> {
        Ok(RosterSnapshot {
            agents: self.roster(session, now_ms)?,
            transient_live: Vec::new(),
        })
    }

    fn inspect(&self, target: &HostAddress, now_ms: i64) -> HostResult<HostAgent>;

    /// Query live OS PIDs running inside a host pane/terminal (`shell_pid`, foreground PIDs,
    /// program PID, etc.) for tamper-resistant sub-agent ancestry verification (P2 / P-C3).
    ///
    /// Contract:
    /// - `Ok(Some(pids))` MUST contain at least one valid OS PID (`> 1`).
    /// - `Ok(None)` means no reliable live PID evidence is available (unsupported or empty).
    /// - `Err(_)` means probing failed.
    /// - Callers MUST still defend against third-party implementations returning `Ok(Some(vec![]))`.
    fn pane_live_pids(&self, _target: &HostAddress) -> HostResult<Option<Vec<i32>>> {
        Ok(None)
    }

    /// Verify caller claims against live host state on every call (rulings Q12).
    /// `peer_pid` is the kernel-reported IPC peer PID when available.
    fn identify_caller(
        &self,
        claims: &CallerClaims,
        peer_pid: Option<u32>,
        now_ms: i64,
    ) -> HostResult<CallerEvidence>;

    /// Query the live host's explicit private file-relay policy for `claims`, if advertised
    /// (Issue #48, Q8). Defaults to [`HostRelayPolicy::Unspecified`].
    fn private_relay_policy(&self, _claims: &CallerClaims) -> HostRelayPolicy {
        HostRelayPolicy::Unspecified
    }

    fn update_card(&self, _target: &VerifiedInstance, _card: &CardPatch) -> HostResult<HostAgent> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "card migration not yet enabled on this adapter",
        ))
    }

    /// Unidirectionally project compact daemon-owned progress metadata (`instance_id`, `turn`,
    /// `progress_rev`, `progress_at`, `progress`, `turn_state`, `waiting_on`, `turn_started_at`)
    /// onto a live pane/terminal (`herdr` tokens / `hc` labels), or clear stale residue on
    /// terminal reuse (Phase 2 Issue #28).
    fn project_progress(
        &self,
        _target: &HostAddress,
        _patch: &ProgressProjectionPatch,
    ) -> HostResult<()> {
        Ok(())
    }

    fn deliver(
        &self,
        _target: &VerifiedInstance,
        _envelope: &Envelope,
    ) -> HostResult<DeliveryEvidence> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "delivery migration not yet enabled on this adapter",
        ))
    }

    /// Project a verified Codex thread claim (`sid` + `name`) onto a host pane when required (herdr).
    fn claim_codex_thread(
        &self,
        _target: &VerifiedInstance,
        _thread_id: &str,
        _full_name: &str,
    ) -> HostResult<()> {
        Ok(())
    }

    fn spawn(&self, _parent: &VerifiedInstance, _spec: &SpawnSpec) -> HostResult<SpawnEvidence> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "spawn migration not yet enabled on this adapter",
        ))
    }

    /// Launch an independent Main Agent (NO parent relationship, NO `parent` metadata token, NO
    /// `HC_TERMINAL_ID` inheritance) in the specified workspace session (Phase 3 Issue #36).
    fn start_main_agent(
        &self,
        _session: &WorkspaceSession,
        _spec: &SpawnSpec,
    ) -> HostResult<SpawnEvidence> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "independent Main Agent launch not enabled on this adapter",
        )
        .with_stage("start_agent")
        .with_host(self.host_kind().as_str()))
    }

    fn dismiss(&self, _child: &VerifiedInstance, _spec: &DismissSpec) -> HostResult<CloseEvidence> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "dismiss migration not yet enabled on this adapter",
        ))
    }

    /// Read a bounded terminal screen snapshot in memory ONLY (never persisted to SQLite/logs).
    fn read_screen(&self, _target: &HostAddress, _max_lines: usize) -> HostResult<ScreenSnapshot> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "screen reading not enabled on this adapter",
        )
        .with_stage("host")
        .with_host(self.host_kind().as_str()))
    }

    /// Send a host-native interrupt signal/key to a verified target instance.
    fn interrupt(&self, _target: &VerifiedInstance) -> HostResult<()> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "interrupt not enabled on this adapter",
        )
        .with_stage("host")
        .with_host(self.host_kind().as_str()))
    }

    /// Send a daemon-synthesized allowlisted structured key sequence (`herdr agent send-keys` /
    /// `hc keys`) to a verified target instance for parent-only dialog answering (Phase 2 #30).
    fn send_dialog_keys(
        &self,
        _target: &VerifiedInstance,
        _keys: &[String],
    ) -> HostResult<DialogKeySendOutcome> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "structured dialog key delivery not enabled on this adapter",
        )
        .with_stage("host")
        .with_host(self.host_kind().as_str()))
    }

    /// Send prompt-bounded single-line text followed by Enter to a verified target instance
    /// ONLY when the daemon verified and consumed an active `RestrictedText` prompt_id
    /// (Phase 3 Spec #78). Default fails closed with `ClientUnsupported`. NEVER echoes text.
    fn send_dialog_text(
        &self,
        _target: &VerifiedInstance,
        _text: &str,
        _max_bytes: usize,
    ) -> HostResult<DialogKeySendOutcome> {
        Err(PatmatError::new(
            ErrorCode::ClientUnsupported,
            "prompt-bounded dialog text delivery is not supported on this host adapter",
        )
        .with_stage("answer_dialog")
        .with_host(self.host_kind().as_str()))
    }

    /// Send a host-native interrupt signal/key and return structured stop evidence (#29).
    fn interrupt_turn(&self, target: &VerifiedInstance) -> HostResult<InterruptEvidence> {
        self.interrupt(target)?;
        Ok(InterruptEvidence {
            outcome: HostInterruptOutcome::SignalSent,
            key: None,
        })
    }

    /// Deliver a supplementary `steer` envelope to a verified sub-agent on an open managed turn
    /// (`live_status`: `"idle"`, `"done"`, `"working"`, `"blocked"`, or `"unknown"`).
    /// Returns truthful four-state evidence (`injected` / `queued` / `unsupported` / `unknown`)
    /// or a definitive pre-dispatch error. NEVER auto-retries after dispatch begins (#29).
    fn steer(
        &self,
        _target: &VerifiedInstance,
        _envelope: &Envelope,
        _live_status: &str,
    ) -> HostResult<SteerEvidence> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "steer not enabled on this adapter",
        )
        .with_stage("host")
        .with_host(self.host_kind().as_str()))
    }

    /// Dispatch a single `after_start` (`post_start_once`) startup action to a freshly spawned
    /// child after input safety has been verified (Phase 2 #24; never sends blind Enter and never
    /// relaxes ordinary `deliver` / `ask` verification).
    fn send_post_start_once(
        &self,
        _target: &HostAddress,
        _target_label: &str,
        _seq_before: Option<i64>,
        _text: &str,
    ) -> HostResult<DeliveryEvidence> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "post_start_once dispatch not enabled on this adapter",
        )
        .with_stage("spawn")
        .with_host(self.host_kind().as_str()))
    }

    /// Poll briefly for a freshly spawned `herdr` `codex` child to emit its verified
    /// `herdr:codex` `agent_session` on the exact same `terminal_id` during Q14 first-session
    /// initialization (Stage 3a / Stage 3b).
    fn await_herdr_codex_first_session(
        &self,
        _target: &HostAddress,
        _expected_terminal_id: &str,
    ) -> HostResult<Option<HostAgent>> {
        Ok(None)
    }
}
