//! Deterministic pat-mat domain logic.
//!
//! This crate performs no filesystem, socket, process, database or environment access: callers pass
//! in clocks, generated random bytes, environment snapshots and host roster data.

pub mod address;
pub mod agy_transcript;
pub mod answer;
pub mod bundle;
pub mod claude_transcript;
pub mod close;
pub mod codex_transcript;
pub mod config;
pub mod doctor;
pub mod dsh_transcript;
pub mod envelope;
pub mod error;
pub mod evidence;
pub mod grok_transcript;
pub mod host;
pub mod identity;
pub mod ids;
pub mod presets;
pub mod projection;
pub mod queue;
pub mod readiness;
pub mod reattach;
pub mod results;
pub mod roster;
pub mod screen;
pub mod service;
pub mod spawn;
pub mod transport;
pub mod windows_file_identity;
pub mod worktree;

pub use answer::{
    ALLOWED_DIALOG_KEY_NAMES, AnswerStatus, DialogAnalysis, ParsedAnswerableDialog, PromptAction,
    PromptTextConstraint, RESTRICTED_TEXT_MAX_BYTES_DEFAULT, analyze_blocking_dialog,
    normalize_restricted_prompt_text, normalize_structured_choice, validate_dialog_keys,
};
pub use close::{
    AffectedTaskOutcomeKind, CloseImpactReason, CloseItemOutcomeKind, CloseStatus,
    SingleAgentCloseCheckInput, SingleAgentCloseEvaluation, evaluate_single_agent_close_safety,
};
pub use config::{
    CardConfig, CardRequirementMode, ConcurrencyConfig, DefaultFullNameRule, NamingConfig,
    PatmatConfig,
};
pub use error::{DeliveryCertainty, ErrorCode, ErrorRecovery, PatmatError};
pub use evidence::{ManagedTurnOutcome, ManagedTurnState, SteerStatus, StopStatus};
pub use host::HostCapabilities;
pub use projection::{
    MAX_PROJECTION_LABEL_BYTES, PEEK_DEFAULT_LINES, PEEK_MAX_BYTES, PEEK_MAX_LINES, PEEK_MIN_LINES,
    WaitingOn,
};
pub use queue::{
    AutoVerificationInput, AutoVerificationReport, AutoVerificationVerdict,
    BatchSelectionCandidate, CancelRejectionContext, DeliveryDeferReason, InputProtectionDecision,
    PlannedDeliveryBatch, QueueItemState, QueueMessageKind, QueueOriginClass, ResolutionSource,
    ResolutionState, ResolveDeliveryAction, SendClaimState, SubagentBusyReason,
    auth_scope_belongs_to_management_client, classify_deferrable_host_rejection,
    classify_non_cancellable_state, evaluate_auto_verification, evaluate_target_input_protection,
    format_management_client_auth_scope, is_confirmed_target_gone_code,
    is_ordinary_shared_slot_item, is_peer_batch_merge_eligible, parse_management_client_auth_scope,
    plan_compatible_delivery_batch, validate_human_resolve_decision,
};
pub use readiness::{
    ContextInjectionStrategy, ContextInjectionSummary, StartupIdentityStage, StartupReadinessKind,
};
pub use results::{
    AutoAfterExplicitDecision, AutoResultKind, ExplicitAfterAutoDecision, ResultAvailability,
    ResultMode, ResultSource, SUPPRESSED_BY_INITIATOR_PULL, SuppressionCheck, TaskKind,
    classify_auto_output_kind, derive_task_summary_status, extract_transcript_session_id,
    extract_transcript_session_id_from_stored, is_in_flight_task_status, is_plausible_session_id,
    normalize_cwd_for_match, normalize_for_discrepancy, parse_rfc3339_utc_ms,
    reconcile_auto_after_explicit, reconcile_explicit_after_auto,
    should_suppress_success_notification, supports_auto_result_kind,
};
pub use screen::{
    InputState, ScreenAssessment, ScreenMarkerInspection, ScreenPromptKind,
    inspect_screen_for_input_marker,
};
pub use transport::{HostRelayPolicy, NetworkConfig, RelayConfig, TransportChannel};

/// Product version shared by the shim, the Rust executable, the daemon and MCP `serverInfo`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A card's `doing` field expires after six hours (mirrors `mods/patmat/main.js`).
pub const DOING_TTL_MS: i64 = 21_600_000;
