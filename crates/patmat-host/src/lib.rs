//! Shared `HostAdapter` trait and data types (rulings Q1, Q11, Q12, Q13, sequencing).
//!
//! #6 implements `discover_sessions`, `roster`, `inspect`, and `identify_caller` for both `herdr`
//! and `hc`. Downstream tickets (#7 `update_card`/`deliver`, #10 `spawn`/`dismiss`) extend the
//! adapters without touching the core daemon or store plumbing.

pub mod hc;
pub mod herdr;
pub mod process;

use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::{CallerClaims, HostKind, Incarnation};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub type HostResult<T> = Result<T, PatmatError>;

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

/// Placeholder input/output types for #7 and #10 methods on `HostAdapter`.
#[derive(Clone, Debug, Default)]
pub struct CardPatch {
    pub full_name: Option<String>,
    pub short: Option<Option<String>>,
    pub role: Option<Option<String>>,
    pub doing: Option<Option<String>>,
}

#[derive(Clone, Debug)]
pub struct Envelope {
    pub marker: String,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct DeliveryEvidence {
    pub accepted: Option<bool>,
    pub host_code: Option<String>,
}

/// Observed readiness after spawning a child agent on a host (rulings Q24).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostSpawnReadiness {
    Ready,
    Blocked,
    Unknown,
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
    pub hc_scope: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SpawnEvidence {
    pub pane_id: String,
    pub tab_id: Option<String>,
    pub name: String,
    pub readiness: HostSpawnReadiness,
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

/// Foundational host adapter interface (rulings sequencing section).
pub trait HostAdapter: Send + Sync {
    fn host_kind(&self) -> HostKind;

    fn discover_sessions(&self) -> HostResult<Vec<WorkspaceSession>>;

    fn roster(&self, session: &WorkspaceSession, now_ms: i64) -> HostResult<Vec<HostAgent>>;

    fn inspect(&self, target: &HostAddress, now_ms: i64) -> HostResult<HostAgent>;

    /// Verify caller claims against live host state on every call (rulings Q12).
    /// `peer_pid` is the kernel-reported IPC peer PID when available.
    fn identify_caller(
        &self,
        claims: &CallerClaims,
        peer_pid: Option<u32>,
        now_ms: i64,
    ) -> HostResult<CallerEvidence>;

    fn update_card(&self, _target: &VerifiedInstance, _card: &CardPatch) -> HostResult<HostAgent> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "card migration not yet enabled on this adapter",
        ))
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

    fn spawn(&self, _parent: &VerifiedInstance, _spec: &SpawnSpec) -> HostResult<SpawnEvidence> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "spawn migration not yet enabled on this adapter",
        ))
    }

    fn dismiss(&self, _child: &VerifiedInstance, _spec: &DismissSpec) -> HostResult<CloseEvidence> {
        Err(PatmatError::new(
            ErrorCode::CapabilityUnverified,
            "dismiss migration not yet enabled on this adapter",
        ))
    }
}
