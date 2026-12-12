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

/// A structured application error (the Q20 `error` object). Unavailable fields are `None` and
/// serialize as `null`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code}: {message}")]
pub struct PatmatError {
    pub code: ErrorCode,
    pub exit_code: i32,
    pub stage: Option<Box<str>>,
    pub host: Option<Box<str>>,
    pub target: Option<Box<str>>,
    #[serde(default)]
    pub request_id: Option<Box<str>>,
    #[serde(default)]
    pub operation_id: Option<Box<str>>,
    #[serde(default)]
    pub delivery: Option<Box<str>>,
    pub message: String,
    pub next_step: Option<Box<str>>,
}

impl PatmatError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        PatmatError {
            code,
            exit_code: code.exit_code(),
            stage: None,
            host: None,
            target: None,
            request_id: None,
            operation_id: None,
            delivery: None,
            message: message.into(),
            next_step: None,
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
        self.request_id = Some(request_id.into().into_boxed_str());
        self
    }

    pub fn with_operation_id(mut self, operation_id: impl Into<String>) -> Self {
        self.operation_id = Some(operation_id.into().into_boxed_str());
        self
    }

    pub fn with_delivery(mut self, delivery: impl Into<String>) -> Self {
        self.delivery = Some(delivery.into().into_boxed_str());
        self
    }

    pub fn with_next_step(mut self, next: impl Into<String>) -> Self {
        self.next_step = Some(next.into().into_boxed_str());
        self
    }

    /// The text a CLI prints to stderr: `patmat: <code>: <message>` and an optional next step.
    pub fn cli_text(&self) -> String {
        match &self.next_step {
            Some(next) => format!("patmat: {}: {}\n{}", self.code, self.message, next),
            None => format!("patmat: {}: {}", self.code, self.message),
        }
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
}
