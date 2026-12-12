//! Layered diagnostic data model and deterministic report rendering (rulings Q20, Q26, Issue #12).
//!
//! Pure domain types: no filesystem, process, socket, database, or environment access.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{DeliveryCertainty, ErrorCode, PatmatError};

/// Ordered diagnostic layers (rulings Q26).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorLayer {
    Install,
    Version,
    Daemon,
    Host,
    Identity,
    Login,
    Management,
}

impl DoctorLayer {
    pub const ALL: &'static [DoctorLayer] = &[
        DoctorLayer::Install,
        DoctorLayer::Version,
        DoctorLayer::Daemon,
        DoctorLayer::Host,
        DoctorLayer::Identity,
        DoctorLayer::Login,
        DoctorLayer::Management,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DoctorLayer::Install => "install",
            DoctorLayer::Version => "version",
            DoctorLayer::Daemon => "daemon",
            DoctorLayer::Host => "host",
            DoctorLayer::Identity => "identity",
            DoctorLayer::Login => "login",
            DoctorLayer::Management => "management",
        }
    }
}

/// Outcome of one diagnostic check (rulings Q26).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Unknown,
    NotApplicable,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
            CheckStatus::Unknown => "unknown",
            CheckStatus::NotApplicable => "not_applicable",
        }
    }
}

/// Compatibility classification for component versions (rulings Q26).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatStatus {
    Verified,
    Unverified,
    Unsupported,
    Unknown,
}

impl CompatStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CompatStatus::Verified => "verified",
            CompatStatus::Unverified => "unverified",
            CompatStatus::Unsupported => "unsupported",
            CompatStatus::Unknown => "unknown",
        }
    }
}

/// Non-billable client login state (rulings Q26).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginStatus {
    Authenticated,
    Unauthenticated,
    Unknown,
    NotInstalled,
}

impl LoginStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            LoginStatus::Authenticated => "authenticated",
            LoginStatus::Unauthenticated => "unauthenticated",
            LoginStatus::Unknown => "unknown",
            LoginStatus::NotInstalled => "not_installed",
        }
    }
}

/// One structured check entry in a layered `doctor` report (rulings Q26).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub layer: DoctorLayer,
    pub component: String,
    pub status: CheckStatus,
    pub code: Option<String>,
    pub version: Option<String>,
    pub path: Option<String>,
    pub target: Option<String>,
    pub message: String,
    pub next_step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility: Option<CompatStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_status: Option<LoginStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<DeliveryCertainty>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wakes_service: Option<bool>,
}

impl DoctorCheck {
    pub fn new(
        layer: DoctorLayer,
        component: impl Into<String>,
        status: CheckStatus,
        message: impl Into<String>,
    ) -> Self {
        DoctorCheck {
            layer,
            component: component.into(),
            status,
            code: None,
            version: None,
            path: None,
            target: None,
            message: message.into(),
            next_step: None,
            reason: None,
            compatibility: None,
            login_status: None,
            delivery: None,
            wakes_service: None,
        }
    }

    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = Some(version.into());
        self
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    pub fn with_next_step(mut self, next_step: impl Into<String>) -> Self {
        self.next_step = Some(next_step.into());
        self
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn with_compatibility(mut self, compat: CompatStatus) -> Self {
        self.compatibility = Some(compat);
        self
    }

    pub fn with_login_status(mut self, login: LoginStatus) -> Self {
        self.login_status = Some(login);
        self
    }

    pub fn with_delivery(mut self, delivery: DeliveryCertainty) -> Self {
        self.delivery = Some(delivery);
        self
    }

    pub fn with_wakes_service(mut self, wakes: bool) -> Self {
        self.wakes_service = Some(wakes);
        self
    }
}

/// Complete layered `doctor` diagnostic report (rulings Q26).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub may_start_daemon: bool,
    pub may_start_host: bool,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    /// Exit `0` when no `fail` checks exist and exit `1` for aggregate diagnostic failures
    /// (rulings Q26). Unknown login and unverified versions alone produce warnings (exit `0`).
    pub fn exit_code(&self) -> i32 {
        if self.has_failures() { 1 } else { 0 }
    }

    /// Concise warning summaries from `Warn` and `Unknown` checks.
    pub fn warnings(&self) -> Vec<String> {
        self.checks
            .iter()
            .filter(|c| matches!(c.status, CheckStatus::Warn | CheckStatus::Unknown))
            .map(|c| format!("{}/{}: {}", c.layer.as_str(), c.component, c.message))
            .collect()
    }

    /// Build a Q20 structured error summarizing the first failing check when `has_failures()` is true.
    pub fn aggregate_error(&self) -> Option<PatmatError> {
        let first = self.checks.iter().find(|c| c.status == CheckStatus::Fail)?;
        let fail_count = self
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count();
        let mut err = PatmatError::new(
            ErrorCode::DoctorFailed,
            format!(
                "{fail_count} diagnostic check(s) failed; first failure at {}/{}: {}",
                first.layer.as_str(),
                first.component,
                first.message
            ),
        )
        .with_stage(first.layer.as_str());
        if let Some(target) = &first.target {
            err = err.with_target(target.clone());
        } else {
            err = err.with_target(first.component.clone());
        }
        if first.component == "herdr" || first.component == "hc" {
            err = err.with_host(first.component.clone());
        }
        if let Some(delivery) = first.delivery {
            err = err.with_delivery(delivery);
        }
        if let Some(next) = &first.next_step {
            err = err.with_next_step(next.clone());
        }
        Some(err.normalized())
    }

    /// Standard Q20/Q26 JSON envelope shared identically by CLI `--json` and MCP `structuredContent`.
    pub fn to_json_envelope(&self) -> Value {
        let warnings = self.warnings();
        if let Some(err) = self.aggregate_error() {
            json!({
                "ok": false,
                "error": err,
                "data": self,
                "warnings": warnings,
            })
        } else {
            json!({
                "ok": true,
                "data": self,
                "warnings": warnings,
            })
        }
    }

    /// Render the layered human-readable report shared by CLI and MCP `content[0].text`.
    pub fn render_text(&self) -> String {
        let mut lines = Vec::new();
        if self.may_start_daemon || self.may_start_host {
            lines.push(
                "Mode: active check (may start the patmat daemon and wake host services; use --no-start for passive inspection).".to_string(),
            );
        } else {
            lines.push(
                "Mode: passive check (--no-start; will not start the patmat daemon or wake host services).".to_string(),
            );
        }

        for &layer in DoctorLayer::ALL {
            let layer_checks: Vec<&DoctorCheck> =
                self.checks.iter().filter(|c| c.layer == layer).collect();
            if layer_checks.is_empty() {
                continue;
            }
            lines.push(format!("[{}]", layer.as_str()));
            for c in layer_checks {
                let badge = match c.status {
                    CheckStatus::Pass => "  ok  ",
                    CheckStatus::Fail => "  !!  ",
                    CheckStatus::Warn => "  !   ",
                    CheckStatus::Unknown => "  ??  ",
                    CheckStatus::NotApplicable => "  --  ",
                };
                lines.push(format!("{badge}{}", c.message));
                if matches!(
                    c.status,
                    CheckStatus::Fail | CheckStatus::Warn | CheckStatus::Unknown
                ) {
                    if let Some(next) = &c.next_step {
                        lines.push(format!("      next: {next}"));
                    }
                }
            }
        }

        if self.has_failures() {
            lines.push(
                "Some items failed; fix each item marked !! above, then rerun patmat doctor."
                    .to_string(),
            );
        } else {
            let warn_count = self
                .checks
                .iter()
                .filter(|c| matches!(c.status, CheckStatus::Warn | CheckStatus::Unknown))
                .count();
            if warn_count > 0 {
                lines.push(format!(
                    "All set. ({warn_count} warning/unknown item(s); review ! / ?? above.)"
                ));
            } else {
                lines.push("All set.".to_string());
            }
        }

        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_and_unknowns_alone_exit_zero_and_report_ok_true() {
        let report = DoctorReport {
            may_start_daemon: false,
            may_start_host: false,
            checks: vec![
                DoctorCheck::new(
                    DoctorLayer::Version,
                    "patmat",
                    CheckStatus::Pass,
                    "patmat 0.1.0",
                )
                .with_version("0.1.0")
                .with_compatibility(CompatStatus::Verified),
                DoctorCheck::new(
                    DoctorLayer::Version,
                    "herdr",
                    CheckStatus::Warn,
                    "herdr 0.9.5 (unverified)",
                )
                .with_version("0.9.5")
                .with_compatibility(CompatStatus::Unverified),
                DoctorCheck::new(
                    DoctorLayer::Login,
                    "codex",
                    CheckStatus::Unknown,
                    "codex login status is unknown",
                )
                .with_login_status(LoginStatus::Unknown)
                .with_next_step("Verify codex login interactively."),
                DoctorCheck::new(
                    DoctorLayer::Identity,
                    "host_context",
                    CheckStatus::NotApplicable,
                    "Running outside a host.",
                ),
            ],
        };
        assert!(!report.has_failures());
        assert_eq!(report.exit_code(), 0);
        let env = report.to_json_envelope();
        assert_eq!(env["ok"], true);
        assert_eq!(env["warnings"].as_array().unwrap().len(), 2);
        let txt = report.render_text();
        assert!(txt.contains("passive check (--no-start"));
        assert!(txt.contains("ok  patmat 0.1.0"));
        assert!(txt.contains("All set."));
    }

    #[test]
    fn failures_exit_one_with_q20_error_fields() {
        let report = DoctorReport {
            may_start_daemon: true,
            may_start_host: true,
            checks: vec![
                DoctorCheck::new(
                    DoctorLayer::Identity,
                    "herdr",
                    CheckStatus::Fail,
                    "HERDR_ENV=1 is set, but HERDR_PANE_ID is empty.",
                )
                .with_code("missing_pane")
                .with_next_step("Start inside a herdr pane."),
            ],
        };
        assert!(report.has_failures());
        assert_eq!(report.exit_code(), 1);
        let env = report.to_json_envelope();
        assert_eq!(env["ok"], false);
        assert_eq!(env["error"]["code"], "doctor_failed");
        assert_eq!(env["error"]["exit_code"], 1);
        assert_eq!(env["error"]["stage"], "identity");
        assert_eq!(env["error"]["host"], "herdr");
        assert_eq!(env["error"]["target"], "herdr");
        assert_eq!(env["error"]["next_step"], "Start inside a herdr pane.");
        assert!(report.render_text().contains("may start the patmat daemon"));
    }
}
