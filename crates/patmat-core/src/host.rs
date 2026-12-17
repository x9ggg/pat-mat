//! Shared dual-host (`herdr` / `hc`) capability matrix, agent status normalization, and unified
//! host error mapping (Phase 2 Issue #26, parent checklist #49 & #51).
//!
//! Keeps both host adapters (`patmat-host::herdr` and `patmat-host::hc`) aligned on the same
//! canonical error codes, exit categories, recovery classifications, `retry_safe` flags, and
//! card/roster status semantics so CLI, MCP, and cards report the exact same cause and next step.

use serde::{Deserialize, Serialize};

use crate::DOING_TTL_MS;
use crate::error::{ErrorCode, PatmatError, sanitize_persisted_error_message};
use crate::identity::HostKind;

/// Static capability profile describing what each terminal host natively supports vs what the
/// daemon normalizes or emulates (Issue #26 / parent checklist #51).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub host: HostKind,
    /// Whether the host supports multiple named workspace sessions (`herdr` = true, `hc` = false).
    pub named_sessions: bool,
    /// Canonical human-facing terminal/pane noun used in unified diagnostics (`"pane"` / `"terminal"`).
    pub address_kind: &'static str,
    /// Whether the host natively creates/closes tabs separate from panes (`herdr` = true).
    pub supports_tabs: bool,
    /// Whether the host exposes read-only terminal screen reading (`herdr agent read` / `hc read`).
    pub supports_read_screen: bool,
    /// Whether screen reads preserve ANSI SGR styling (`herdr agent read --ansi` = true;
    /// `hc 0.1.23` `hc read` strips ANSI SGR to plain text = false).
    pub supports_screen_ansi: bool,
    /// Whether the host supports sending an interrupt signal/key (`herdr agent send-keys` / `hc interrupt`).
    pub supports_interrupt: bool,
    /// Whether the host reports a native `parent` field on spawned terminals (`hc` = true).
    pub supports_native_parent: bool,
    /// Whether the host supports read-only discovery of non-reporting known agents (`hc` = true).
    pub supports_unreported_listing: bool,
    /// Whether the host accepts `pane report-metadata` Codex `sid` thread projection (`herdr` = true).
    pub supports_codex_thread_projection: bool,
    /// TTL for the ephemeral `doing` card field (aligned with `mods/patmat/main.js`).
    pub doing_ttl_ms: i64,
    /// Where daemon-owned card projections are rendered.
    pub card_projection_sink: &'static str,
}

pub const HERDR_CAPABILITIES: HostCapabilities = HostCapabilities {
    host: HostKind::Herdr,
    named_sessions: true,
    address_kind: "pane",
    supports_tabs: true,
    supports_read_screen: true,
    supports_screen_ansi: true,
    supports_interrupt: true,
    supports_native_parent: false,
    supports_unreported_listing: false,
    supports_codex_thread_projection: true,
    doing_ttl_ms: DOING_TTL_MS,
    card_projection_sink: "herdr_sidebar_tokens",
};

pub const HC_CAPABILITIES: HostCapabilities = HostCapabilities {
    host: HostKind::Hc,
    named_sessions: false,
    address_kind: "terminal",
    supports_tabs: false,
    supports_read_screen: true,
    supports_screen_ansi: false,
    supports_interrupt: true,
    supports_native_parent: true,
    supports_unreported_listing: true,
    supports_codex_thread_projection: false,
    doing_ttl_ms: DOING_TTL_MS,
    card_projection_sink: "hc_labels_and_cards_mod",
};

impl HostCapabilities {
    /// Look up the canonical static capability row for a host.
    pub const fn for_host(host: HostKind) -> Self {
        match host {
            HostKind::Herdr => HERDR_CAPABILITIES,
            HostKind::Hc => HC_CAPABILITIES,
        }
    }
}

/// Whether this CLI kind is verified to accept and queue mid-turn follow-up input while actively
/// `working` (`claude`, `codex`, `agy`). Other kinds require the child to be idle
/// (`awaiting_reply`) or explicitly stopped before starting a new turn (#29).
pub fn cli_supports_working_steer(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_lowercase().as_str(),
        "claude" | "codex" | "agy"
    )
}

/// Normalize a raw host-reported agent status into the canonical patmat status shared across
/// `herdr`, `hc`, CLI, MCP, and `mods/patmat/main.js`.
///
/// Crucially, host `"error"` maps to `"blocked"` (matching `mods/patmat/main.js` line 42 and
/// `spawn` blocked readiness checks) so CLI, MCP, and floating cards never disagree on blocked
/// agents.
pub fn normalize_host_agent_status(raw: Option<&str>) -> &'static str {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "unknown";
    };
    if s.eq_ignore_ascii_case("idle") || s.eq_ignore_ascii_case("ready") {
        "idle"
    } else if s.eq_ignore_ascii_case("done") {
        "done"
    } else if s.eq_ignore_ascii_case("working")
        || s.eq_ignore_ascii_case("running")
        || s.eq_ignore_ascii_case("busy")
    {
        "working"
    } else if s.eq_ignore_ascii_case("blocked")
        || s.eq_ignore_ascii_case("error")
        || s.eq_ignore_ascii_case("waiting")
        || s.eq_ignore_ascii_case("approval")
    {
        "blocked"
    } else {
        "unknown"
    }
}

/// Unified dual-host error classifier translating host-specific error codes (`herdr` `error.code`
/// and `hc` `error.kind`) and transport/permission stderr messages into a single canonical
/// [`PatmatError`] with consistent `code`, `exit_code`, `recovery`, `retry_safe`, `stage`, and
/// `next_step`.
///
/// Raw stderr text is sanitized to a bounded single line so terminal dumps or multiline screen
/// excerpts can never leak into errors or persisted SQLite operation outcomes.
pub fn classify_host_error(
    host: HostKind,
    host_code: Option<&str>,
    raw_message: &str,
) -> PatmatError {
    let host_str = host.as_str();
    let code_norm = host_code
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let clean_msg = sanitize_persisted_error_message(raw_message);

    if code_norm.is_none() && clean_msg.contains("Operation not permitted") {
        return PatmatError::new(
            ErrorCode::HostUnavailable,
            format!("cannot reach the {host_str} socket (Operation not permitted)"),
        )
        .with_stage("host")
        .with_host(host_str)
        .normalized();
    }

    let (mapped, stage) = match code_norm.as_deref() {
        Some("not_found" | "pane_not_found" | "terminal_not_found" | "agent_not_found") => {
            (ErrorCode::TargetNotFound, "host")
        }
        Some("blocked" | "agent_blocked" | "agent_not_ready") => (ErrorCode::Blocked, "host"),
        Some("ambiguous" | "ambiguous_target") => (ErrorCode::AmbiguousTarget, "routing"),
        Some("agent_name_taken" | "name_taken" | "already_exists" | "conflict") => {
            (ErrorCode::OperationConflict, "state")
        }
        Some("busy" | "agent_pane_busy" | "pane_busy" | "rate_limited") => {
            (ErrorCode::Busy, "host")
        }
        Some(
            "pane_closed" | "agent_exited" | "exited" | "finished" | "not_live" | "gone"
            | "target_gone",
        ) => (ErrorCode::TargetGone, "host"),
        Some("invalid_argument" | "invalid_params" | "bad_request" | "usage" | "needs_target") => {
            (ErrorCode::InvalidArgument, "input")
        }
        Some("permission_denied" | "unauthorized" | "forbidden") => {
            (ErrorCode::NotAuthorized, "auth")
        }
        Some("unsupported" | "unimplemented" | "unknown_command" | "method_not_found") => {
            (ErrorCode::HostUnsupported, "host")
        }
        Some("read_failed") => (ErrorCode::ReadFailed, "host"),
        Some("unavailable" | "host_unavailable" | "timeout") => {
            (ErrorCode::HostUnavailable, "host")
        }
        _ => (ErrorCode::HostUnavailable, "host"),
    };

    let message = if clean_msg.is_empty() {
        format!("{host_str} command failed")
    } else {
        clean_msg
    };

    PatmatError::new(mapped, message)
        .with_stage(stage)
        .with_host(host_str)
        .normalized()
}

/// Construct a canonical zero-screen-leak error when a freshly spawned child exits right after
/// startup on either `herdr` or `hc` (fixes legacy `hc.rs:914-932` screen-tail persistence leak).
pub fn spawn_exited_immediately_error(host: HostKind, kind: &str, address: &str) -> PatmatError {
    let caps = HostCapabilities::for_host(host);
    let inspect_hint = match host {
        HostKind::Herdr => format!("herdr agent read {address}"),
        HostKind::Hc => format!("hc read {address}"),
    };
    PatmatError::new(
        ErrorCode::TargetGone,
        format!(
            "{kind} exited right after starting ({} {address}).",
            caps.address_kind
        ),
    )
    .with_stage("spawn")
    .with_host(host.as_str())
    .with_target(address)
    .with_next_step(format!(
        "Inspect {} {address} live (e.g. `{inspect_hint}`) to see why {kind} exited; terminal output is not recorded.",
        caps.address_kind
    ))
    .normalized()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorRecovery;

    #[test]
    fn capability_table_covers_both_hosts_consistently() {
        let h = HostCapabilities::for_host(HostKind::Herdr);
        let c = HostCapabilities::for_host(HostKind::Hc);
        assert!(h.named_sessions);
        assert!(!c.named_sessions);
        assert_eq!(h.address_kind, "pane");
        assert_eq!(c.address_kind, "terminal");
        assert!(h.supports_read_screen && c.supports_read_screen);
        assert!(h.supports_screen_ansi);
        assert!(!c.supports_screen_ansi);
        assert!(h.supports_interrupt && c.supports_interrupt);
        assert_eq!(h.doing_ttl_ms, DOING_TTL_MS);
        assert_eq!(c.doing_ttl_ms, DOING_TTL_MS);
    }

    #[test]
    fn status_normalization_aligns_error_with_blocked_card_semantics() {
        assert_eq!(normalize_host_agent_status(Some("idle")), "idle");
        assert_eq!(normalize_host_agent_status(Some("done")), "done");
        assert_eq!(normalize_host_agent_status(Some("DONE")), "done");
        assert_eq!(normalize_host_agent_status(Some("working")), "working");
        assert_eq!(normalize_host_agent_status(Some("blocked")), "blocked");
        assert_eq!(normalize_host_agent_status(Some("error")), "blocked");
        assert_eq!(normalize_host_agent_status(Some("ERROR")), "blocked");
        assert_eq!(normalize_host_agent_status(Some("")), "unknown");
        assert_eq!(normalize_host_agent_status(None), "unknown");
        assert_eq!(normalize_host_agent_status(Some("mystery")), "unknown");
    }

    #[test]
    fn dual_host_error_mapping_produces_identical_semantics_for_paired_codes() {
        let pairs: &[(&str, &str, ErrorCode, i32, ErrorRecovery, bool)] = &[
            (
                "not_found",
                "not_found",
                ErrorCode::TargetNotFound,
                5,
                ErrorRecovery::Terminal,
                false,
            ),
            (
                "agent_blocked",
                "blocked",
                ErrorCode::Blocked,
                6,
                ErrorRecovery::NeedsUser,
                true,
            ),
            (
                "ambiguous",
                "ambiguous",
                ErrorCode::AmbiguousTarget,
                5,
                ErrorRecovery::NeedsUser,
                false,
            ),
            (
                "agent_name_taken",
                "name_taken",
                ErrorCode::OperationConflict,
                11,
                ErrorRecovery::Terminal,
                false,
            ),
            (
                "agent_pane_busy",
                "busy",
                ErrorCode::Busy,
                4,
                ErrorRecovery::Waitable,
                true,
            ),
            (
                "pane_closed",
                "not_live",
                ErrorCode::TargetGone,
                6,
                ErrorRecovery::Terminal,
                false,
            ),
            (
                "invalid_params",
                "invalid_argument",
                ErrorCode::InvalidArgument,
                2,
                ErrorRecovery::Terminal,
                false,
            ),
            (
                "permission_denied",
                "unauthorized",
                ErrorCode::NotAuthorized,
                9,
                ErrorRecovery::NeedsUser,
                false,
            ),
            (
                "unknown_command",
                "unsupported",
                ErrorCode::HostUnsupported,
                12,
                ErrorRecovery::Terminal,
                false,
            ),
            (
                "agent_name_taken",
                "conflict",
                ErrorCode::OperationConflict,
                11,
                ErrorRecovery::Terminal,
                false,
            ),
            (
                "pane_closed",
                "finished",
                ErrorCode::TargetGone,
                6,
                ErrorRecovery::Terminal,
                false,
            ),
            (
                "invalid_params",
                "usage",
                ErrorCode::InvalidArgument,
                2,
                ErrorRecovery::Terminal,
                false,
            ),
            (
                "invalid_params",
                "needs_target",
                ErrorCode::InvalidArgument,
                2,
                ErrorRecovery::Terminal,
                false,
            ),
            (
                "unavailable",
                "unavailable",
                ErrorCode::HostUnavailable,
                4,
                ErrorRecovery::NeedsUser,
                false,
            ),
        ];

        for &(herdr_code, hc_code, expected_code, expected_exit, expected_rec, expected_retry) in
            pairs
        {
            let eh = classify_host_error(HostKind::Herdr, Some(herdr_code), "host fault");
            let ec = classify_host_error(HostKind::Hc, Some(hc_code), "host fault");
            assert_eq!(eh.code, expected_code, "herdr code {herdr_code}");
            assert_eq!(ec.code, expected_code, "hc code {hc_code}");
            assert_eq!(eh.exit_code, expected_exit);
            assert_eq!(ec.exit_code, expected_exit);
            assert_eq!(eh.recovery, expected_rec);
            assert_eq!(ec.recovery, expected_rec);
            assert_eq!(eh.retry_safe, expected_retry);
            assert_eq!(ec.retry_safe, expected_retry);
            assert_eq!(eh.stage, ec.stage);
        }

        // Multiline/control-laden/ANSI stderr is sanitized to a single clean line (no `[31m` residue).
        let sanitized = classify_host_error(
            HostKind::Hc,
            None,
            "line1\n\x1b[31msecret screen dump\x1b[0m\nline3",
        );
        assert!(!sanitized.message.contains('\n'));
        assert!(!sanitized.message.contains("[31m"));
        assert!(!sanitized.message.contains("[0m"));
        assert_eq!(sanitized.message, "line1 secret screen dump line3");
    }

    #[test]
    fn spawn_exited_error_is_consistent_and_carries_no_screen_excerpt() {
        let eh = spawn_exited_immediately_error(HostKind::Herdr, "claude", "w1:p9");
        let ec = spawn_exited_immediately_error(HostKind::Hc, "claude", "t9");
        assert_eq!(eh.code, ErrorCode::TargetGone);
        assert_eq!(ec.code, ErrorCode::TargetGone);
        assert_eq!(eh.exit_code, 6);
        assert_eq!(ec.exit_code, 6);
        assert_eq!(eh.recovery, ErrorRecovery::Terminal);
        assert_eq!(ec.recovery, ErrorRecovery::Terminal);
        assert!(!eh.retry_safe && !ec.retry_safe);
        assert!(eh.message.contains("exited right after starting"));
        assert!(ec.message.contains("exited right after starting"));
        assert!(
            eh.next_step
                .as_deref()
                .unwrap()
                .contains("herdr agent read w1:p9")
        );
        assert!(ec.next_step.as_deref().unwrap().contains("hc read t9"));
    }

    #[test]
    fn working_steer_capability_is_truthful_per_cli_kind() {
        assert!(cli_supports_working_steer("claude"));
        assert!(cli_supports_working_steer("codex"));
        assert!(cli_supports_working_steer("agy"));
        assert!(cli_supports_working_steer("Codex"));
        assert!(!cli_supports_working_steer("kimi"));
        assert!(!cli_supports_working_steer("pi"));
        assert!(!cli_supports_working_steer("dsh"));
    }
}
