//! The shared error model (rulings Q20). Every issue registers its application codes here so the
//! CLI exit status, the IPC error data and MCP `structuredContent` agree.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Structured recovery classification exposed in CLI `--json`, IPC errors, and MCP
/// `structuredContent.error.recovery` (Phase 2 Issue #26).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorRecovery {
    /// Transient condition or open request: caller can wait or retry after a pause.
    Waitable,
    /// Requires user or caller intervention (unblocking a prompt, auth, disambiguation, restart).
    NeedsUser,
    /// Final/permanent failure for this request or input; waiting or retrying unchanged will fail.
    Terminal,
}

impl ErrorRecovery {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorRecovery::Waitable => "waitable",
            ErrorRecovery::NeedsUser => "needs_user",
            ErrorRecovery::Terminal => "terminal",
        }
    }
}

impl std::fmt::Display for ErrorRecovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

macro_rules! error_codes {
    ($($variant:ident => ($text:literal, $exit:literal)),+ $(,)?) => {
        /// Canonical application error codes and their CLI exit categories.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ErrorCode {
            $($variant),+
        }

        impl ErrorCode {
            /// Every registered code, for registry checks.
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$variant),+];

            /// The stable snake_case code used on the wire and in CLI output.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(ErrorCode::$variant => $text),+
                }
            }

            /// The CLI exit category for this code.
            pub fn exit_code(self) -> i32 {
                match self {
                    $(ErrorCode::$variant => $exit),+
                }
            }

            /// Parse a wire code; unknown codes are `None`.
            pub fn parse(text: &str) -> Option<ErrorCode> {
                match text {
                    $($text => Some(ErrorCode::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

error_codes! {
    InstallFailed => ("install_failed", 1),
    DoctorFailed => ("doctor_failed", 1),
    InternalError => ("internal_error", 1),
    Usage => ("usage", 2),
    InvalidArgument => ("invalid_argument", 2),
    InvalidId => ("invalid_id", 2),
    InvalidBody => ("invalid_body", 2),
    MessageTooLarge => ("message_too_large", 2),
    UnsupportedKind => ("unsupported_kind", 2),
    SelfTarget => ("self_target", 2),
    NotInHost => ("not_in_host", 3),
    MissingPane => ("missing_pane", 3),
    BinaryMissing => ("binary_missing", 4),
    DaemonUnavailable => ("daemon_unavailable", 4),
    DaemonStopping => ("daemon_stopping", 4),
    ProtocolMismatch => ("protocol_mismatch", 4),
    IpcError => ("ipc_error", 4),
    Busy => ("busy", 4),
    HostUnavailable => ("host_unavailable", 4),
    TargetNotFound => ("target_not_found", 5),
    AmbiguousTarget => ("ambiguous_target", 5),
    UnknownId => ("unknown_id", 5),
    LegacyUnlinked => ("legacy_unlinked", 5),
    RequestExpired => ("request_expired", 5),
    Blocked => ("blocked", 6),
    DeliveryFailed => ("delivery_failed", 6),
    TargetGone => ("target_gone", 6),
    DeliveryUnknown => ("delivery_unknown", 7),
    OperationUnknown => ("operation_unknown", 7),
    WaitTimeout => ("wait_timeout", 8),
    AuthDenied => ("auth_denied", 9),
    NotAuthorized => ("not_authorized", 9),
    NotRecipient => ("not_recipient", 9),
    StaleInstance => ("stale_instance", 9),
    IdentityAmbiguous => ("identity_ambiguous", 9),
    IdentityUnverified => ("identity_unverified", 9),
    TargetMismatch => ("target_mismatch", 9),
    NotParent => ("not_parent", 9),
    CredentialRevoked => ("credential_revoked", 9),
    StoreFailure => ("store_failure", 10),
    StoreCorrupt => ("store_corrupt", 10),
    SchemaTooNew => ("schema_too_new", 10),
    SchemaMigrationFailed => ("schema_migration_failed", 10),
    SchemaBackupFailed => ("schema_backup_failed", 10),
    IdGenerationFailed => ("id_generation_failed", 10),
    AlreadyAnswered => ("already_answered", 11),
    OperationConflict => ("operation_conflict", 11),
    ChildWorking => ("child_working", 11),
    CardIncomplete => ("card_incomplete", 11),
    HostUnsupported => ("host_unsupported", 12),
    ClientUnsupported => ("client_unsupported", 12),
    CapabilityUnverified => ("capability_unverified", 12),
    DaemonCapabilityUnsupported => ("daemon_capability_unsupported", 12),
    SelftestIncomplete => ("selftest_incomplete", 13),
    NoReply => ("no_reply", 14),
    EmptyReply => ("empty_reply", 14),
    Interrupted => ("interrupted", 14),
    Cancelled => ("cancelled", 14),
    Replaced => ("replaced", 14),
    PendingSlotOccupied => ("pending_slot_occupied", 11),
    CannotCancel => ("cannot_cancel", 11),
    ReadFailed => ("read_failed", 6),
    InputNotEmpty => ("input_not_empty", 6),
    InputStateUnknown => ("input_state_unknown", 6),
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        // An unknown code from a newer daemon still fails, just without a precise category.
        Ok(ErrorCode::parse(&text).unwrap_or(ErrorCode::InternalError))
    }
}

/// Delivery certainty dimension (rulings Q17, Q20). Kept independent from execution, answer,
/// and acceptance so uncertain delivery never triggers blind retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryCertainty {
    Queued,
    Sending,
    Delivered,
    Failed,
    Unknown,
}

impl DeliveryCertainty {
    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryCertainty::Queued => "queued",
            DeliveryCertainty::Sending => "sending",
            DeliveryCertainty::Delivered => "delivered",
            DeliveryCertainty::Failed => "failed",
            DeliveryCertainty::Unknown => "unknown",
        }
    }

    /// Canonical user-facing guidance for this delivery certainty (rulings Q17).
    pub fn guidance(self) -> &'static str {
        match self {
            DeliveryCertainty::Failed => {
                "The host rejected delivery. Resolve the reported cause before submitting again."
            }
            DeliveryCertainty::Unknown => {
                "Delivery could not be confirmed. Check the original target and request ID before deciding whether to resend."
            }
            DeliveryCertainty::Delivered => {
                "Delivered means the host acknowledged delivery. Execution and reply remain independently tracked."
            }
            DeliveryCertainty::Queued => "The request was durably queued and awaits host dispatch.",
            DeliveryCertainty::Sending => {
                "Host dispatch started; check the original target and request ID before retrying."
            }
        }
    }
}

impl std::fmt::Display for DeliveryCertainty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ErrorCode {
    /// Canonical diagnostic stage for this error code (rulings Q20, Q26).
    pub fn default_stage(self) -> &'static str {
        match self {
            ErrorCode::InstallFailed | ErrorCode::BinaryMissing => "install",
            ErrorCode::DoctorFailed => "doctor",
            ErrorCode::InternalError => "internal",
            ErrorCode::Usage
            | ErrorCode::InvalidArgument
            | ErrorCode::InvalidId
            | ErrorCode::InvalidBody
            | ErrorCode::MessageTooLarge
            | ErrorCode::UnsupportedKind
            | ErrorCode::SelfTarget => "input",
            ErrorCode::NotInHost | ErrorCode::MissingPane => "identity",
            ErrorCode::DaemonUnavailable | ErrorCode::DaemonStopping | ErrorCode::Busy => "daemon",
            ErrorCode::ProtocolMismatch | ErrorCode::IpcError => "ipc",
            ErrorCode::HostUnavailable | ErrorCode::HostUnsupported => "host",
            ErrorCode::TargetNotFound | ErrorCode::AmbiguousTarget => "routing",
            ErrorCode::UnknownId | ErrorCode::LegacyUnlinked | ErrorCode::RequestExpired => {
                "request"
            }
            ErrorCode::Blocked
            | ErrorCode::DeliveryFailed
            | ErrorCode::TargetGone
            | ErrorCode::DeliveryUnknown
            | ErrorCode::OperationUnknown
            | ErrorCode::InputNotEmpty
            | ErrorCode::InputStateUnknown => "delivery",
            ErrorCode::ReadFailed => "host",
            ErrorCode::NoReply
            | ErrorCode::EmptyReply
            | ErrorCode::Interrupted
            | ErrorCode::Cancelled
            | ErrorCode::Replaced => "result",
            ErrorCode::PendingSlotOccupied | ErrorCode::CannotCancel => "queue",
            ErrorCode::WaitTimeout => "wait",
            ErrorCode::AuthDenied | ErrorCode::NotAuthorized | ErrorCode::CredentialRevoked => {
                "auth"
            }
            ErrorCode::NotRecipient
            | ErrorCode::StaleInstance
            | ErrorCode::IdentityAmbiguous
            | ErrorCode::IdentityUnverified
            | ErrorCode::TargetMismatch
            | ErrorCode::NotParent => "identity",
            ErrorCode::StoreFailure
            | ErrorCode::StoreCorrupt
            | ErrorCode::SchemaTooNew
            | ErrorCode::SchemaMigrationFailed
            | ErrorCode::SchemaBackupFailed
            | ErrorCode::IdGenerationFailed => "store",
            ErrorCode::AlreadyAnswered | ErrorCode::OperationConflict | ErrorCode::ChildWorking => {
                "state"
            }
            ErrorCode::CardIncomplete => "card",
            ErrorCode::ClientUnsupported | ErrorCode::CapabilityUnverified => "capability",
            ErrorCode::DaemonCapabilityUnsupported => "ipc",
            ErrorCode::SelftestIncomplete => "selftest",
        }
    }

    /// Canonical recovery classification for this error code (Phase 2 Issue #26).
    pub fn default_recovery(self) -> ErrorRecovery {
        match self {
            ErrorCode::WaitTimeout
            | ErrorCode::DeliveryUnknown
            | ErrorCode::Busy
            | ErrorCode::DaemonStopping
            | ErrorCode::ChildWorking
            | ErrorCode::NoReply
            | ErrorCode::InputNotEmpty
            | ErrorCode::ReadFailed => ErrorRecovery::Waitable,
            ErrorCode::Blocked
            | ErrorCode::DeliveryFailed
            | ErrorCode::OperationUnknown
            | ErrorCode::NotInHost
            | ErrorCode::MissingPane
            | ErrorCode::BinaryMissing
            | ErrorCode::InstallFailed
            | ErrorCode::DoctorFailed
            | ErrorCode::DaemonUnavailable
            | ErrorCode::HostUnavailable
            | ErrorCode::ProtocolMismatch
            | ErrorCode::IpcError
            | ErrorCode::AmbiguousTarget
            | ErrorCode::AuthDenied
            | ErrorCode::NotAuthorized
            | ErrorCode::CredentialRevoked
            | ErrorCode::IdentityAmbiguous
            | ErrorCode::IdentityUnverified
            | ErrorCode::SchemaTooNew
            | ErrorCode::DaemonCapabilityUnsupported
            | ErrorCode::InputStateUnknown
            | ErrorCode::CardIncomplete
            | ErrorCode::PendingSlotOccupied
            | ErrorCode::SelftestIncomplete => ErrorRecovery::NeedsUser,
            ErrorCode::Usage
            | ErrorCode::InvalidArgument
            | ErrorCode::InvalidId
            | ErrorCode::InvalidBody
            | ErrorCode::MessageTooLarge
            | ErrorCode::UnsupportedKind
            | ErrorCode::SelfTarget
            | ErrorCode::TargetNotFound
            | ErrorCode::TargetGone
            | ErrorCode::UnknownId
            | ErrorCode::LegacyUnlinked
            | ErrorCode::RequestExpired
            | ErrorCode::NotRecipient
            | ErrorCode::StaleInstance
            | ErrorCode::TargetMismatch
            | ErrorCode::NotParent
            | ErrorCode::AlreadyAnswered
            | ErrorCode::OperationConflict
            | ErrorCode::EmptyReply
            | ErrorCode::Interrupted
            | ErrorCode::Cancelled
            | ErrorCode::Replaced
            | ErrorCode::CannotCancel
            | ErrorCode::HostUnsupported
            | ErrorCode::ClientUnsupported
            | ErrorCode::CapabilityUnverified
            | ErrorCode::StoreFailure
            | ErrorCode::StoreCorrupt
            | ErrorCode::SchemaMigrationFailed
            | ErrorCode::SchemaBackupFailed
            | ErrorCode::IdGenerationFailed
            | ErrorCode::InternalError => ErrorRecovery::Terminal,
        }
    }

    /// Whether retrying the same logical intent is guaranteed not to cause duplicate delivery or
    /// duplicate side effects (Phase 2 Issue #26 & #27).
    ///
    /// Uncertain outcomes (`delivery_unknown`, `operation_unknown`, `wait_timeout`, `ipc_error`,
    /// `store_failure`) are ALWAYS `false`.
    pub fn default_retry_safe(self) -> bool {
        matches!(
            self,
            ErrorCode::Busy
                | ErrorCode::DaemonStopping
                | ErrorCode::Blocked
                | ErrorCode::DeliveryFailed
                | ErrorCode::ChildWorking
                | ErrorCode::NoReply
                | ErrorCode::InputNotEmpty
                | ErrorCode::ReadFailed
                | ErrorCode::CardIncomplete
                | ErrorCode::PendingSlotOccupied
        )
    }

    /// Canonical delivery certainty implied by this error code, when applicable (rulings Q17, Q20).
    pub fn default_delivery(self) -> Option<DeliveryCertainty> {
        match self {
            ErrorCode::Blocked
            | ErrorCode::DeliveryFailed
            | ErrorCode::TargetGone
            | ErrorCode::InputNotEmpty
            | ErrorCode::InputStateUnknown
            | ErrorCode::LegacyUnlinked
            | ErrorCode::UnknownId
            | ErrorCode::RequestExpired
            | ErrorCode::Cancelled
            | ErrorCode::Replaced => Some(DeliveryCertainty::Failed),
            ErrorCode::DeliveryUnknown | ErrorCode::OperationUnknown => {
                Some(DeliveryCertainty::Unknown)
            }
            _ => None,
        }
    }

    /// Canonical recovery next step for this error code, when no more specific guidance was given.
    pub fn default_next_step(self) -> Option<&'static str> {
        match self {
            ErrorCode::InstallFailed | ErrorCode::BinaryMissing => Some("Run patmat install."),
            ErrorCode::DoctorFailed => {
                Some("Fix each item marked !! above, then rerun patmat doctor.")
            }
            ErrorCode::NotInHost | ErrorCode::MissingPane => {
                Some("Start this agent inside herdr or the Herdr app, then retry.")
            }
            ErrorCode::DaemonUnavailable | ErrorCode::DaemonStopping | ErrorCode::IpcError => {
                Some("Run patmat doctor --no-start, then patmat daemon run to diagnose.")
            }
            ErrorCode::ProtocolMismatch => {
                Some("Restart the daemon with the matching installation (patmat daemon restart).")
            }
            ErrorCode::Busy => Some("Wait briefly and retry the command."),
            ErrorCode::HostUnavailable | ErrorCode::HostUnsupported => {
                Some("Run patmat doctor --no-start to check host availability and versions.")
            }
            ErrorCode::TargetNotFound | ErrorCode::AmbiguousTarget => {
                Some("Run patmat who to inspect live targets and retry with a unique name or pane.")
            }
            ErrorCode::LegacyUnlinked | ErrorCode::UnknownId | ErrorCode::RequestExpired => Some(
                "No reply was delivered. Ask the original sender to verify the request or send a new recorded ask.",
            ),
            ErrorCode::Blocked | ErrorCode::DeliveryFailed | ErrorCode::TargetGone => {
                Some(DeliveryCertainty::Failed.guidance())
            }
            ErrorCode::DeliveryUnknown | ErrorCode::OperationUnknown => {
                Some(DeliveryCertainty::Unknown.guidance())
            }
            ErrorCode::WaitTimeout => Some(
                "The request remains open; run patmat result <id> later to retrieve the reply.",
            ),
            ErrorCode::IdentityAmbiguous | ErrorCode::IdentityUnverified => {
                Some("Run patmat doctor to inspect current host and pane identity.")
            }
            ErrorCode::StaleInstance => Some(
                "Run patmat who to find the current target instance before sending a new request.",
            ),
            ErrorCode::SchemaTooNew => {
                Some("Upgrade patmat to a version supporting this database schema.")
            }
            ErrorCode::Usage => Some("Run patmat help to inspect valid commands and flags."),
            ErrorCode::OperationConflict => Some(
                "Inspect current state (patmat who) or choose a different name/operation ID before retrying.",
            ),
            ErrorCode::NotParent => {
                Some("Only the parent agent that spawned this sub-agent can dismiss it.")
            }
            ErrorCode::NotAuthorized | ErrorCode::AuthDenied => {
                Some("Verify caller permissions or re-authenticate before retrying.")
            }
            ErrorCode::ClientUnsupported => {
                Some("Choose a supported agent kind or check patmat help for supported clients.")
            }
            ErrorCode::ChildWorking => {
                Some("Wait for the sub-agent to finish, or pass --force to abort it.")
            }
            ErrorCode::DaemonCapabilityUnsupported => Some(
                "Restart or upgrade the patmat daemon (patmat daemon restart) to support this feature.",
            ),
            ErrorCode::NoReply => {
                Some("The request has no reply yet; run patmat result <id> --wait <seconds> later.")
            }
            ErrorCode::EmptyReply => {
                Some("The reply body is empty; ask the recipient to send a non-empty reply.")
            }
            ErrorCode::Interrupted => Some(
                "The managed turn was interrupted before replying; send a new ask to start the next turn.",
            ),
            ErrorCode::Cancelled => {
                Some("The task was cancelled before host delivery began (confirmed not delivered).")
            }
            ErrorCode::Replaced => Some(
                "The original task was replaced before host delivery began; track the replacement ID instead.",
            ),
            ErrorCode::PendingSlotOccupied => Some(
                "Pass --replace (or MCP replace=true) to replace your queued message, or cancel it first with `patmat cancel <id>`.",
            ),
            ErrorCode::CannotCancel => Some(
                "Delivery has already started or finished; inspect current status with `patmat result <id>` and interrupt if running.",
            ),
            ErrorCode::ReadFailed => {
                Some("Inspect the target terminal directly or retry reading its state shortly.")
            }
            ErrorCode::InputNotEmpty => {
                Some("Wait for the user to finish or clear their draft input, then retry.")
            }
            ErrorCode::InputStateUnknown => Some(
                "Inspect the target terminal before retrying; input readiness could not be confirmed.",
            ),
            ErrorCode::CardIncomplete => Some(
                "Post your card with `patmat card --name \"<topic, <=12 cols>\" --role \"<what you own>\"`, then retry.",
            ),
            _ => None,
        }
    }
}

/// Optional correlation IDs kept behind an `Option<Box<_>>` so `PatmatError` stays compact
/// (< 128 bytes) while serializing flat Q20 `request_id` and `operation_id` fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ErrorCorrelation {
    request_id: Option<Box<str>>,
    operation_id: Option<Box<str>>,
}

#[derive(Serialize, Deserialize)]
struct PatmatErrorWire {
    code: ErrorCode,
    exit_code: i32,
    #[serde(default)]
    recovery: Option<ErrorRecovery>,
    #[serde(default)]
    retry_safe: Option<bool>,
    #[serde(default)]
    stage: Option<Box<str>>,
    #[serde(default)]
    host: Option<Box<str>>,
    #[serde(default)]
    target: Option<Box<str>>,
    #[serde(default)]
    request_id: Option<Box<str>>,
    #[serde(default)]
    operation_id: Option<Box<str>>,
    #[serde(default)]
    delivery: Option<DeliveryCertainty>,
    message: String,
    #[serde(default)]
    next_step: Option<Box<str>>,
}

/// A structured application error (the Q20 `error` object, extended in Phase 2 #26 with
/// `recovery` and `retry_safe`). Unavailable optional fields are `None` and serialize as `null`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct PatmatError {
    pub code: ErrorCode,
    pub exit_code: i32,
    pub recovery: ErrorRecovery,
    pub retry_safe: bool,
    pub stage: Option<Box<str>>,
    pub host: Option<Box<str>>,
    pub target: Option<Box<str>>,
    pub delivery: Option<DeliveryCertainty>,
    pub message: String,
    pub next_step: Option<Box<str>>,
    correlation: Option<Box<ErrorCorrelation>>,
}

impl Serialize for PatmatError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = PatmatErrorWire {
            code: self.code,
            exit_code: self.exit_code,
            recovery: Some(self.recovery),
            retry_safe: Some(self.retry_safe),
            stage: self.stage.clone(),
            host: self.host.clone(),
            target: self.target.clone(),
            request_id: self.correlation.as_ref().and_then(|c| c.request_id.clone()),
            operation_id: self
                .correlation
                .as_ref()
                .and_then(|c| c.operation_id.clone()),
            delivery: self.delivery,
            message: self.message.clone(),
            next_step: self.next_step.clone(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PatmatError {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = PatmatErrorWire::deserialize(deserializer)?;
        let correlation = if wire.request_id.is_some() || wire.operation_id.is_some() {
            Some(Box::new(ErrorCorrelation {
                request_id: wire.request_id,
                operation_id: wire.operation_id,
            }))
        } else {
            None
        };
        let recovery = wire
            .recovery
            .unwrap_or_else(|| wire.code.default_recovery());
        let mut retry_safe = wire
            .retry_safe
            .unwrap_or_else(|| wire.code.default_retry_safe());
        if wire.delivery == Some(DeliveryCertainty::Unknown)
            || matches!(
                wire.code,
                ErrorCode::DeliveryUnknown | ErrorCode::OperationUnknown
            )
        {
            retry_safe = false;
        }
        Ok(PatmatError {
            code: wire.code,
            exit_code: wire.exit_code,
            recovery,
            retry_safe,
            stage: wire.stage,
            host: wire.host,
            target: wire.target,
            delivery: wire.delivery,
            message: wire.message,
            next_step: wire.next_step,
            correlation,
        })
    }
}

impl PatmatError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        PatmatError {
            code,
            exit_code: code.exit_code(),
            recovery: code.default_recovery(),
            retry_safe: code.default_retry_safe(),
            stage: None,
            host: None,
            target: None,
            delivery: None,
            message: message.into(),
            next_step: None,
            correlation: None,
        }
    }

    pub fn with_recovery(mut self, recovery: ErrorRecovery) -> Self {
        self.recovery = recovery;
        self
    }

    pub fn with_retry_safe(mut self, retry_safe: bool) -> Self {
        self.retry_safe = retry_safe;
        self
    }

    pub fn with_stage(mut self, stage: impl Into<String>) -> Self {
        self.stage = Some(stage.into().into_boxed_str());
        self
    }

    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into().into_boxed_str());
        self
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into().into_boxed_str());
        self
    }

    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        let corr = self
            .correlation
            .get_or_insert_with(|| Box::new(ErrorCorrelation::default()));
        corr.request_id = Some(request_id.into().into_boxed_str());
        self
    }

    pub fn with_operation_id(mut self, operation_id: impl Into<String>) -> Self {
        let corr = self
            .correlation
            .get_or_insert_with(|| Box::new(ErrorCorrelation::default()));
        corr.operation_id = Some(operation_id.into().into_boxed_str());
        self
    }

    pub fn request_id(&self) -> Option<&str> {
        self.correlation
            .as_ref()
            .and_then(|c| c.request_id.as_deref())
    }

    pub fn operation_id(&self) -> Option<&str> {
        self.correlation
            .as_ref()
            .and_then(|c| c.operation_id.as_deref())
    }

    pub fn with_delivery(mut self, delivery: DeliveryCertainty) -> Self {
        self.delivery = Some(delivery);
        if delivery == DeliveryCertainty::Unknown {
            self.retry_safe = false;
        }
        self
    }
    pub fn with_next_step(mut self, next: impl Into<String>) -> Self {
        self.next_step = Some(next.into().into_boxed_str());
        self
    }

    /// Fill in missing canonical `stage`, `delivery`, and `next_step` defaults from `self.code`
    /// without overwriting values already set by the caller (rulings Q20 & Issue #12 AC2), and
    /// enforce the safety invariant that uncertain delivery/operation outcomes NEVER advertise
    /// `retry_safe = true`.
    pub fn normalized(mut self) -> Self {
        if self.stage.is_none() {
            self.stage = Some(self.code.default_stage().into());
        }
        if self.delivery.is_none() {
            self.delivery = self.code.default_delivery();
        }
        if self.next_step.is_none() {
            if let Some(next) = self.code.default_next_step() {
                self.next_step = Some(next.into());
            }
        }
        if self.delivery == Some(DeliveryCertainty::Unknown)
            || matches!(
                self.code,
                ErrorCode::DeliveryUnknown | ErrorCode::OperationUnknown | ErrorCode::WaitTimeout
            )
        {
            self.retry_safe = false;
        }
        self
    }

    /// Project this error onto the strict persistence allowlist before storing in SQLite
    /// `operations.outcome_json`, clamping/sanitizing `message` to a single bounded line so
    /// multi-line terminal dumps can never be persisted (Phase 2 zero-persistence boundary).
    pub fn to_persisted_json(&self) -> Value {
        let mut clean = self.clone().normalized();
        clean.message = sanitize_persisted_error_message(&clean.message);
        serde_json::to_value(&clean).unwrap_or_else(|_| {
            serde_json::json!({
                "code": clean.code.as_str(),
                "exit_code": clean.exit_code,
                "recovery": clean.recovery.as_str(),
                "retry_safe": clean.retry_safe,
                "message": clean.message,
            })
        })
    }

    /// The text a CLI prints to stderr (and MCP places in `content[0].text`):
    /// `patmat: <code>: <message>`, optional diagnostic context line when `stage`/`target`/
    /// `delivery`/`request_id`/`operation_id` are set (including `recovery` and `retry_safe`),
    /// and an optional recovery `next_step`.
    pub fn cli_text(&self) -> String {
        let mut out = format!("patmat: {}: {}", self.code, self.message);
        let mut details = Vec::new();
        if let Some(stage) = &self.stage {
            details.push(format!("stage={stage}"));
        }
        if let Some(host) = &self.host {
            details.push(format!("host={host}"));
        }
        if let Some(target) = &self.target {
            details.push(format!("target={target}"));
        }
        if let Some(delivery) = self.delivery {
            details.push(format!("delivery={delivery}"));
        }
        if let Some(req) = self.request_id() {
            details.push(format!("request_id={req}"));
        }
        if let Some(op) = self.operation_id() {
            details.push(format!("operation_id={op}"));
        }
        if !details.is_empty() {
            details.push(format!("recovery={}", self.recovery));
            details.push(format!("retry_safe={}", self.retry_safe));
            out.push_str(&format!("\n  [{}]", details.join(" ")));
        }
        if let Some(next) = &self.next_step {
            out.push('\n');
            out.push_str(next);
        }
        out
    }
}

/// Strict allowlist of JSON keys permitted in `deliveries.evidence_json` and
/// `asks.execution_evidence_json` (Phase 2 zero-persistence boundary).
pub const PERSISTED_EVIDENCE_ALLOWED_KEYS: &[&str] = &[
    "host",
    "receipt",
    "observed_working",
    "host_code",
    "seq_before",
    "seq_after",
    "seq_advanced",
    "observed_status",
    "marker_on_screen",
    "transport_lost",
    "started",
    "live",
    "exited_to_shell",
    "turn_before",
    "turn_after",
    "turn_advanced",
    "error_code",
    "delivery",
    "pre_dispatch",
    "pre_dispatch_error",
    "uncertain_error",
    "channel",
    "transport_channel",
    "run_id",
    "pane_id",
    "instance_id",
    "acp_session_id",
    "acp_prompt_id",
    "dsh_pid",
    "stop_reason",
    "blocked_tool_call_id",
    "pane_input_used",
    "pane_input_writes",
    "forbidden_pane_input_attempts",
    "acp_deliveries",
    "defer_reason",
    "queue_state",
    "claim_state",
    "paused_reason",
    "target_gone_reason",
    "replaced_by",
    "cancel_reason",
    "cancelled_by",
    "revoked_client_id",
    "batch_size",
    "batch_index",
    "batch_id",
    "batch_marker",
    // Persistent queue recovery & unknown delivery resolution metadata (Phase 3 #42; scalar only).
    "retry_of_message_id",
    "redispatched_message_id",
    "resolution_state",
    "resolution_source",
    "auto_check_verdict",
    "auto_check_basis",
    "verdict",
    "basis",
    "original_instance_verified",
    "input_marker_matched",
    "input_submitted",
    "marker_only_in_draft",
    "turn_or_seq_advanced",
    "codex_session_matched",
    "codex_turn_id",
    "reply_committed",
    "auto_result_committed",
    // Codex CLI rollout transcript structural match evidence (Phase 3 #43; scalar metadata only).
    "source",
    "session_id",
    "turn_id",
    "baseline_offset",
    "matched_user_offset",
    "end_offset",
    "duration_ms",
    "match_kind",
    "outcome",
    // Global close & parent-exit cleanup metadata (Phase 3 #38; scalar metadata only).
    "close_reason",
    "closed_by",
];

/// Strict allowlist of JSON keys permitted in persisted `PatmatError` objects.
pub const PERSISTED_ERROR_ALLOWED_KEYS: &[&str] = &[
    "code",
    "exit_code",
    "recovery",
    "retry_safe",
    "stage",
    "host",
    "target",
    "request_id",
    "operation_id",
    "delivery",
    "message",
    "next_step",
];

/// Keys explicitly forbidden anywhere in persisted SQLite JSON columns (`operations.outcome_json`,
/// `deliveries.evidence_json`, `asks.execution_evidence_json`) to prevent raw/redacted screen
/// excerpts, interactive dialogs, drafts, or `answer` inputs from ever touching disk.
pub const FORBIDDEN_PERSISTED_KEYS: &[&str] = &[
    "screen",
    "raw_screen",
    "redacted_screen",
    "screen_content",
    "screen_excerpt",
    "screen_lines",
    "screen_tail",
    "screen_text",
    "screen_snapshot",
    "terminal_output",
    "raw_output",
    "last_output",
    "preview",
    "preview_lines",
    "redacted_preview",
    "peek_lines",
    "raw_ansi",
    "excerpt",
    "lines",
    "raw_lines",
    "redacted_lines",
    "redacted_text",
    "answer_input",
    "answer_text",
    "dialog_input",
    "dialog_text",
    "prompt_text",
    "prompt_body",
    "user_input",
    "choice_text",
    "draft",
    "draft_text",
    "raw_keys",
    "keys",
];

const MAX_PERSISTED_EVIDENCE_STR_BYTES: usize = 256;
const MAX_PERSISTED_ERROR_MSG_BYTES: usize = 512;

/// Strip ANSI escape sequences (CSI, OSC, DCS/APC/PM/SOS, and 2-byte ESC) so terminal styling
/// fragments like `[31m` / `[0m` never remain in persisted error messages.
fn strip_ansi_sequences(raw: &str) -> String {
    let mut stripped = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    // CSI: parameter/intermediate bytes 0x20..=0x3F until final byte 0x40..=0x7E.
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    // OSC: terminated by BEL (\x07) or ST (\x1b\\).
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some('P' | '_' | '^' | 'X') => {
                    chars.next();
                    // DCS / APC / PM / SOS: terminated by ST (\x1b\\).
                    while let Some(c) = chars.next() {
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(c) if (' '..='~').contains(&c) => {
                    // 2-byte ESC sequence (e.g. ESC c, ESC ( B).
                    chars.next();
                    if (' '..='/').contains(&c) {
                        for next_c in chars.by_ref() {
                            if ('0'..='~').contains(&next_c) {
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
        } else if ch == '\u{009b}' {
            // 8-bit CSI.
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else if ch == '\u{009d}' {
            // 8-bit OSC.
            for c in chars.by_ref() {
                if c == '\x07' || c == '\u{009c}' {
                    break;
                }
            }
        } else {
            stripped.push(ch);
        }
    }
    stripped
}

/// Strip ANSI escape sequences, collapse newlines/controls, and clamp a diagnostic error message
/// to a bounded single line suitable for structured persistence and CLI/MCP presentation.
pub fn sanitize_persisted_error_message(raw: &str) -> String {
    let clean = strip_ansi_sequences(raw);
    let mut out = String::with_capacity(clean.len().min(MAX_PERSISTED_ERROR_MSG_BYTES));
    let mut in_space = true;
    for ch in clean.chars() {
        let is_sep = ch.is_whitespace()
            || ch.is_control()
            || matches!(ch, '\u{0085}' | '\u{2028}' | '\u{2029}');
        if is_sep {
            if !in_space && out.len() < MAX_PERSISTED_ERROR_MSG_BYTES {
                out.push(' ');
                in_space = true;
            }
        } else {
            let next_len = out.len() + ch.len_utf8();
            if next_len > MAX_PERSISTED_ERROR_MSG_BYTES.saturating_sub(3) {
                while out.ends_with(' ') {
                    out.pop();
                }
                out.push_str("...");
                return out;
            }
            out.push(ch);
            in_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Validate that a JSON string bound for `deliveries.evidence_json` or
/// `asks.execution_evidence_json` contains ONLY allowlisted scalar structural fields (zero screen
/// excerpts, zero raw outputs, zero nested blobs).
pub fn validate_persisted_evidence_json(raw: &str) -> Result<(), PatmatError> {
    let val: Value = serde_json::from_str(raw).map_err(|e| {
        PatmatError::new(
            ErrorCode::StoreFailure,
            format!("invalid evidence_json payload: {e}"),
        )
        .with_stage("store")
    })?;
    let Some(obj) = val.as_object() else {
        return Err(PatmatError::new(
            ErrorCode::StoreFailure,
            "evidence_json must be a JSON object",
        )
        .with_stage("store"));
    };
    for (k, v) in obj {
        if !PERSISTED_EVIDENCE_ALLOWED_KEYS.contains(&k.as_str()) {
            return Err(PatmatError::new(
                ErrorCode::StoreFailure,
                format!("refusing to persist non-allowlisted evidence key: {k}"),
            )
            .with_stage("store"));
        }
        match v {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(s) => {
                if s.len() > MAX_PERSISTED_EVIDENCE_STR_BYTES
                    || s.contains('\n')
                    || s.contains('\r')
                    || s.contains('\x1b')
                {
                    return Err(PatmatError::new(
                        ErrorCode::StoreFailure,
                        format!("refusing to persist unsafe evidence value for key: {k}"),
                    )
                    .with_stage("store"));
                }
            }
            Value::Array(_) | Value::Object(_) => {
                return Err(PatmatError::new(
                    ErrorCode::StoreFailure,
                    format!("refusing to persist non-scalar evidence value for key: {k}"),
                )
                .with_stage("store"));
            }
        }
    }
    Ok(())
}

/// Recursively validate that a JSON string bound for `operations.outcome_json` does not contain
/// any forbidden screen/dialog/draft/answer-input keys.
pub fn validate_persisted_outcome_json(raw: &str) -> Result<(), PatmatError> {
    let val: Value = serde_json::from_str(raw).map_err(|e| {
        PatmatError::new(
            ErrorCode::StoreFailure,
            format!("invalid outcome_json payload: {e}"),
        )
        .with_stage("store")
    })?;
    scan_forbidden_persisted_keys(&val)
}

fn scan_forbidden_persisted_keys(val: &Value) -> Result<(), PatmatError> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_PERSISTED_KEYS.contains(&lower.as_str()) {
                    return Err(PatmatError::new(
                        ErrorCode::StoreFailure,
                        format!("refusing to persist forbidden screen/input key: {k}"),
                    )
                    .with_stage("store"));
                }
                scan_forbidden_persisted_keys(v)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                scan_forbidden_persisted_keys(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for code in ErrorCode::ALL {
            assert!(
                seen.insert(code.as_str()),
                "duplicate code {}",
                code.as_str()
            );
            assert_eq!(ErrorCode::parse(code.as_str()), Some(*code));
        }
    }

    #[test]
    fn exit_categories_follow_the_rulings() {
        assert_eq!(ErrorCode::Usage.exit_code(), 2);
        assert_eq!(ErrorCode::NotInHost.exit_code(), 3);
        assert_eq!(ErrorCode::DaemonUnavailable.exit_code(), 4);
        assert_eq!(ErrorCode::HostUnavailable.exit_code(), 4);
        assert_eq!(ErrorCode::IdentityAmbiguous.exit_code(), 9);
        assert_eq!(ErrorCode::SchemaTooNew.exit_code(), 10);
        assert_eq!(ErrorCode::OperationConflict.exit_code(), 11);
        assert_eq!(ErrorCode::CapabilityUnverified.exit_code(), 12);
    }

    #[test]
    fn error_serializes_with_nulls_and_cli_text_names_the_code() {
        let err = PatmatError::new(ErrorCode::DaemonUnavailable, "cannot reach the daemon")
            .with_next_step("Run patmat daemon run to diagnose.");
        let json = serde_json::to_value(&err).unwrap();
        assert_eq!(json["code"], "daemon_unavailable");
        assert_eq!(json["exit_code"], 4);
        assert!(json["stage"].is_null());
        assert_eq!(
            err.cli_text(),
            "patmat: daemon_unavailable: cannot reach the daemon\nRun patmat daemon run to diagnose."
        );
    }

    #[test]
    fn normalized_error_populates_q20_stage_delivery_and_next_step() {
        let err = PatmatError::new(ErrorCode::DeliveryUnknown, "The host receipt was lost.")
            .with_target("db@w1:p2")
            .with_host("herdr")
            .with_request_id("web-0123456789abcdef0123456789abcdef")
            .with_operation_id("op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .normalized();
        let json = serde_json::to_value(&err).unwrap();
        assert_eq!(json["code"], "delivery_unknown");
        assert_eq!(json["exit_code"], 7);
        assert_eq!(json["recovery"], "waitable");
        assert_eq!(json["retry_safe"], false);
        assert_eq!(json["stage"], "delivery");
        assert_eq!(json["target"], "db@w1:p2");
        assert_eq!(json["host"], "herdr");
        assert_eq!(json["delivery"], "unknown");
        assert_eq!(json["request_id"], "web-0123456789abcdef0123456789abcdef");
        assert_eq!(json["operation_id"], "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert!(
            json["next_step"]
                .as_str()
                .unwrap()
                .contains("Check the original target and request ID")
        );
        let text = err.cli_text();
        assert!(text.contains("stage=delivery"));
        assert!(text.contains("target=db@w1:p2"));
        assert!(text.contains("delivery=unknown"));
        assert!(text.contains("recovery=waitable"));
        assert!(text.contains("retry_safe=false"));
        assert!(text.contains("Check the original target and request ID"));
    }

    #[test]
    fn patmat_error_stays_compact_and_deserializes_legacy_phase1_wire_format() {
        assert!(
            std::mem::size_of::<PatmatError>() <= 128,
            "PatmatError grew to {} bytes (> 128)",
            std::mem::size_of::<PatmatError>()
        );
        // Legacy Phase 1 error JSON without `recovery` or `retry_safe` derives canonical values.
        let legacy = r#"{
            "code": "blocked",
            "exit_code": 6,
            "stage": "delivery",
            "host": "hc",
            "target": "api",
            "request_id": null,
            "operation_id": null,
            "delivery": "failed",
            "message": "target is blocked",
            "next_step": "Unblock it."
        }"#;
        let parsed: PatmatError = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.recovery, ErrorRecovery::NeedsUser);
        assert!(parsed.retry_safe);

        // Uncertain delivery ALWAYS forces retry_safe=false even if caller or wire sets true.
        let coerced = PatmatError::new(ErrorCode::DeliveryFailed, "uncertain")
            .with_retry_safe(true)
            .with_delivery(DeliveryCertainty::Unknown)
            .normalized();
        assert!(!coerced.retry_safe);
        let wire_coerced: PatmatError = serde_json::from_str(
            r#"{
                "code": "delivery_unknown",
                "exit_code": 7,
                "recovery": "waitable",
                "retry_safe": true,
                "delivery": "unknown",
                "message": "stalled"
            }"#,
        )
        .unwrap();
        assert!(!wire_coerced.retry_safe);
    }

    #[test]
    fn recovery_and_retry_safe_semantics_cover_key_codes() {
        assert_eq!(
            ErrorCode::WaitTimeout.default_recovery(),
            ErrorRecovery::Waitable
        );
        assert!(!ErrorCode::WaitTimeout.default_retry_safe());
        assert_eq!(
            ErrorCode::DeliveryUnknown.default_recovery(),
            ErrorRecovery::Waitable
        );
        assert!(!ErrorCode::DeliveryUnknown.default_retry_safe());
        assert_eq!(
            ErrorCode::OperationUnknown.default_recovery(),
            ErrorRecovery::NeedsUser
        );
        assert!(!ErrorCode::OperationUnknown.default_retry_safe());
        assert_eq!(
            ErrorCode::Blocked.default_recovery(),
            ErrorRecovery::NeedsUser
        );
        assert!(ErrorCode::Blocked.default_retry_safe());
        assert_eq!(
            ErrorCode::DeliveryFailed.default_recovery(),
            ErrorRecovery::NeedsUser
        );
        assert!(ErrorCode::DeliveryFailed.default_retry_safe());
        assert_eq!(
            ErrorCode::TargetGone.default_recovery(),
            ErrorRecovery::Terminal
        );
        assert!(!ErrorCode::TargetGone.default_retry_safe());
        assert_eq!(ErrorCode::Busy.default_recovery(), ErrorRecovery::Waitable);
        assert!(ErrorCode::Busy.default_retry_safe());
        assert_eq!(ErrorCode::DaemonCapabilityUnsupported.exit_code(), 12);
        assert_eq!(
            ErrorCode::DaemonCapabilityUnsupported.default_recovery(),
            ErrorRecovery::NeedsUser
        );
        assert!(!ErrorCode::DaemonCapabilityUnsupported.default_retry_safe());
        assert_eq!(ErrorCode::NoReply.exit_code(), 14);
        assert_eq!(
            ErrorCode::NoReply.default_recovery(),
            ErrorRecovery::Waitable
        );
        assert!(ErrorCode::NoReply.default_retry_safe());
        assert_eq!(ErrorCode::EmptyReply.exit_code(), 14);
        assert_eq!(
            ErrorCode::EmptyReply.default_recovery(),
            ErrorRecovery::Terminal
        );
        assert!(!ErrorCode::EmptyReply.default_retry_safe());
        assert_eq!(ErrorCode::Interrupted.exit_code(), 14);
        assert_eq!(ErrorCode::Interrupted.as_str(), "interrupted");
        assert_eq!(
            ErrorCode::Interrupted.default_recovery(),
            ErrorRecovery::Terminal
        );
        assert!(!ErrorCode::Interrupted.default_retry_safe());
    }

    #[test]
    fn persistence_allowlist_blocks_screen_and_dialog_keys() {
        assert!(
            validate_persisted_evidence_json(
                r#"{"host":"herdr","receipt":false,"host_code":"agent_prompt_stalled","marker_on_screen":true}"#
            )
            .is_ok()
        );
        assert!(
            validate_persisted_evidence_json(r#"{"host":"hc","screen_tail":"SECRET_CANARY"}"#)
                .is_err()
        );
        assert!(
            validate_persisted_evidence_json(r#"{"host":"hc","host_code":"line1\nline2"}"#)
                .is_err()
        );
        assert!(
            validate_persisted_outcome_json(
                r#"{"code":"target_gone","exit_code":6,"message":"exited"}"#
            )
            .is_ok()
        );
        for bad in [
            r#"{"screen":"secret"}"#,
            r#"{"nested":{"redacted_screen":"secret"}}"#,
            r#"{"items":[{"answer_input":"y"}]}"#,
            r#"{"dialog_input":"allow"}"#,
            r#"{"last_output":"fatal: token=xyz"}"#,
            r#"{"draft":"中文草稿"}"#,
            r#"{"lines":["secret screen line"]}"#,
            r#"{"raw_ansi":"\u001b[31msecret\u001b[0m"}"#,
            r#"{"redacted_preview":"[redacted]"}"#,
            r#"{"peek_lines":["line1"]}"#,
        ] {
            assert!(
                validate_persisted_outcome_json(bad).is_err(),
                "must reject forbidden persisted JSON: {bad}"
            );
        }

        let err = PatmatError::new(
            ErrorCode::TargetGone,
            "line1\nline2\t\x1b[31mred\x1b[0m \x1b]0;hidden-title\x07ok",
        )
        .with_host("hc");
        let persisted = err.to_persisted_json();
        let obj = persisted.as_object().unwrap();
        for key in obj.keys() {
            assert!(
                PERSISTED_ERROR_ALLOWED_KEYS.contains(&key.as_str()),
                "unexpected persisted error key {key}"
            );
        }
        let msg = obj["message"].as_str().unwrap();
        assert!(!msg.contains('\n'));
        assert!(!msg.contains("[31m"));
        assert!(!msg.contains("[0m"));
        assert!(!msg.contains("hidden-title"));
        assert_eq!(msg, "line1 line2 red ok");
    }
}
