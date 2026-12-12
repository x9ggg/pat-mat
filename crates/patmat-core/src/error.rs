//! The shared error model (rulings Q20). Every issue registers its application codes here so the
//! CLI exit status, the IPC error data and MCP `structuredContent` agree.

use serde::{Deserialize, Serialize};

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
    HostUnsupported => ("host_unsupported", 12),
    ClientUnsupported => ("client_unsupported", 12),
    CapabilityUnverified => ("capability_unverified", 12),
    SelftestIncomplete => ("selftest_incomplete", 13),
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
            | ErrorCode::OperationUnknown => "delivery",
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
            ErrorCode::ClientUnsupported | ErrorCode::CapabilityUnverified => "capability",
            ErrorCode::SelftestIncomplete => "selftest",
        }
    }

    /// Canonical delivery certainty implied by this error code, when applicable (rulings Q17, Q20).
    pub fn default_delivery(self) -> Option<DeliveryCertainty> {
        match self {
            ErrorCode::Blocked
            | ErrorCode::DeliveryFailed
            | ErrorCode::TargetGone
            | ErrorCode::LegacyUnlinked
            | ErrorCode::UnknownId
            | ErrorCode::RequestExpired => Some(DeliveryCertainty::Failed),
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
            ErrorCode::ChildWorking => {
                Some("Wait for the sub-agent to finish, or pass --force to abort it.")
            }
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

/// A structured application error (the Q20 `error` object). Unavailable fields are `None` and
/// serialize as `null`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct PatmatError {
    pub code: ErrorCode,
    pub exit_code: i32,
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
        Ok(PatmatError {
            code: wire.code,
            exit_code: wire.exit_code,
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
            stage: None,
            host: None,
            target: None,
            delivery: None,
            message: message.into(),
            next_step: None,
            correlation: None,
        }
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
        self
    }

    pub fn with_next_step(mut self, next: impl Into<String>) -> Self {
        self.next_step = Some(next.into().into_boxed_str());
        self
    }

    /// Fill in missing canonical `stage`, `delivery`, and `next_step` defaults from `self.code`
    /// without overwriting values already set by the caller (rulings Q20 & Issue #12 AC2).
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
        self
    }

    /// The text a CLI prints to stderr (and MCP places in `content[0].text`):
    /// `patmat: <code>: <message>`, optional diagnostic context line when `stage`/`target`/
    /// `delivery`/`request_id`/`operation_id` are set, and an optional recovery `next_step`.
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
            out.push_str(&format!("\n  [{}]", details.join(" ")));
        }
        if let Some(next) = &self.next_step {
            out.push('\n');
            out.push_str(next);
        }
        out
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
        assert!(text.contains("Check the original target and request ID"));
    }
}
