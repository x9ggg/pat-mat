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

/// Result of comparing a local component version against the static Phase 1 tested-version
/// baseline table (Issue #1 item 12, F14, rulings Q26).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionStatus {
    /// Observed version exactly matches the recorded tested baseline version.
    /// Per Q26, version match alone does not prove live round-trip compatibility on this machine.
    Matched,
    /// Observed version differs from the recorded tested baseline (newer, older, or prerelease
    /// difference). Always non-blocking so the user may continue.
    Changed,
    /// No passed historical version baseline exists (including blocked/deferred or untested CLIs).
    Unverified,
    /// Local version could not be read or parsed.
    Unknown,
    /// Capability is explicitly forbidden/disabled regardless of version.
    Unsupported,
}

impl VersionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            VersionStatus::Matched => "matched",
            VersionStatus::Changed => "changed",
            VersionStatus::Unverified => "unverified",
            VersionStatus::Unknown => "unknown",
            VersionStatus::Unsupported => "unsupported",
        }
    }
}

/// Direction/kind of version drift when [`VersionStatus::Changed`] is reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionChangeKind {
    Newer,
    Older,
    PrereleaseDiff,
}

impl VersionChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            VersionChangeKind::Newer => "newer",
            VersionChangeKind::Older => "older",
            VersionChangeKind::PrereleaseDiff => "prerelease_diff",
        }
    }
}

/// Recorded capability evidence level backing a static version baseline row (F14, rulings Q26).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineEvidence {
    /// Recorded version passed live isolated selftest or live GUI acceptance in Phase 1;
    /// local version match alone still does not prove live round-trip on this machine (Q26).
    HistoricalLivePass,
    /// Version was observed during verification, but live acceptance was blocked (fail-closed)
    /// or deferred by user — NEVER counted as functionally passed.
    ObservedNotPassed,
    /// No Phase 1 functional verification record exists.
    Untested,
    /// Capability is permanently forbidden or disabled in Phase 1.
    Forbidden,
}

impl BaselineEvidence {
    pub fn as_str(self) -> &'static str {
        match self {
            BaselineEvidence::HistoricalLivePass => "historical_live_pass",
            BaselineEvidence::ObservedNotPassed => "observed_not_passed",
            BaselineEvidence::Untested => "untested",
            BaselineEvidence::Forbidden => "forbidden",
        }
    }
}

/// One reviewable row in the static tested-version baseline table (Issue #1 item 12, F14).
///
/// Sourced strictly from verified repository records (`docs/verification/issue-13..20` and
/// `README.md`). Blocked or deferred items NEVER populate `tested_version`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestedVersionEntry {
    pub component: &'static str,
    pub display_name: &'static str,
    pub capability: &'static str,
    /// Exact version that passed functional verification (`None` unless `HistoricalLivePass`).
    pub tested_version: Option<&'static str>,
    /// Version observed in verification records without a functional pass (kept strictly separate
    /// from `tested_version`).
    pub observed_version: Option<&'static str>,
    pub evidence: BaselineEvidence,
    pub evidence_ref: &'static str,
    pub evidence_note: &'static str,
}

/// Static, reviewable Phase 1 tested-version baseline table.
///
/// - Separates `Herdr.app` GUI (`herdr_app`) from `hc` backend (`hc`).
/// - Separates `dsh` ordinary spawn / pane-input (`dsh`, `Forbidden`) from `dsh` ACP selftest
///   adapter (`dsh_acp`, `0.2.2-rc.5`).
/// - Keeps blocked/deferred clients (`agy`, `claude`, `grok`) strictly `ObservedNotPassed` with
///   `tested_version: None` so they are never misreported as functionally verified.
pub const TESTED_VERSION_BASELINES: &[TestedVersionEntry] = &[
    TestedVersionEntry {
        component: "herdr",
        display_name: "herdr",
        capability: "terminal_host",
        tested_version: Some("0.9.5"),
        observed_version: None,
        evidence: BaselineEvidence::HistoricalLivePass,
        evidence_ref: "docs/verification/issue-13-codex-selftest.md, issue-15-dsh-cli.md, issue-20-phase1-acceptance.md",
        evidence_note: "verified in isolated selftest (codex, dsh) and live desktop runs",
    },
    TestedVersionEntry {
        component: "hc",
        display_name: "hc (Herdr app backend)",
        capability: "terminal_host_backend",
        tested_version: Some("0.1.23"),
        observed_version: None,
        evidence: BaselineEvidence::HistoricalLivePass,
        evidence_ref: "docs/verification/issue-13-codex-selftest.md, issue-15-dsh-cli.md, issue-20-phase1-acceptance.md",
        evidence_note: "verified in isolated herdr-core selftest (codex, dsh) and live desktop runs",
    },
    TestedVersionEntry {
        component: "herdr_app",
        display_name: "Herdr.app GUI",
        capability: "desktop_host_gui",
        tested_version: Some("0.1.21"),
        observed_version: None,
        evidence: BaselineEvidence::HistoricalLivePass,
        evidence_ref: "docs/verification/issue-13-codex-selftest.md, issue-20-phase1-acceptance.md",
        evidence_note: "verified in live Herdr.app GUI acceptance (8/8 checks)",
    },
    TestedVersionEntry {
        component: "codex",
        display_name: "codex",
        capability: "ordinary_cli",
        tested_version: Some("0.177.3"),
        observed_version: None,
        evidence: BaselineEvidence::HistoricalLivePass,
        evidence_ref: "docs/verification/issue-13-codex-selftest.md, issue-20-phase1-acceptance.md",
        evidence_note: "verified in live isolated selftest (S1-S4 on herdr 0.9.5 and hc 0.1.23)",
    },
    TestedVersionEntry {
        component: "dsh",
        display_name: "dsh (pane-input delivery)",
        capability: "pane_input_delivery",
        tested_version: None,
        observed_version: Some("0.2.2-rc.5"),
        evidence: BaselineEvidence::Forbidden,
        evidence_ref: "docs/verification/issue-15-dsh-cli.md, issue-53-phase3-acceptance.md",
        evidence_note: "direct pane-input delivery permanently forbidden; formal Main/Sub dsh uses daemon-managed ACP transport (see dsh_acp)",
    },
    TestedVersionEntry {
        component: "dsh_acp",
        display_name: "dsh (managed ACP transport)",
        capability: "acp_managed_transport",
        tested_version: Some("0.2.2-rc.5"),
        observed_version: None,
        evidence: BaselineEvidence::HistoricalLivePass,
        evidence_ref: "docs/verification/issue-15-dsh-cli.md, issue-53-phase3-acceptance.md",
        evidence_note: "formal Main/Sub dsh and isolated ACP selftest run strictly over daemon-managed ACP (zero pane-input)",
    },
    TestedVersionEntry {
        component: "agy",
        display_name: "agy",
        capability: "ordinary_cli",
        tested_version: None,
        observed_version: Some("1.5.30"),
        evidence: BaselineEvidence::ObservedNotPassed,
        evidence_ref: "docs/verification/issue-14-other-clis.md, issue-20-phase1-acceptance.md",
        evidence_note: "observed 1.5.30 was blocked/unverified (fail-closed preflight guard); not functionally passed",
    },
    TestedVersionEntry {
        component: "claude",
        display_name: "claude",
        capability: "ordinary_cli",
        tested_version: None,
        observed_version: Some("2.1.346"),
        evidence: BaselineEvidence::ObservedNotPassed,
        evidence_ref: "docs/verification/issue-14-other-clis.md, issue-20-phase1-acceptance.md",
        evidence_note: "observed 2.1.346 was deferred by user (billing past-due in historical probe); not functionally passed",
    },
    TestedVersionEntry {
        component: "grok",
        display_name: "grok",
        capability: "ordinary_cli",
        tested_version: None,
        observed_version: Some("1.0.112"),
        evidence: BaselineEvidence::ObservedNotPassed,
        evidence_ref: "docs/verification/issue-14-other-clis.md, issue-20-phase1-acceptance.md",
        evidence_note: "observed 1.0.112 was deferred by user (quota/TUI limits in historical probes); not functionally passed",
    },
    TestedVersionEntry {
        component: "kimi",
        display_name: "kimi",
        capability: "ordinary_cli",
        tested_version: None,
        observed_version: None,
        evidence: BaselineEvidence::Untested,
        evidence_ref: "README.md",
        evidence_note: "Phase 2 extension; no live round-trip verification record (does not count toward the initial 9 clients)",
    },
    TestedVersionEntry {
        component: "gemini",
        display_name: "gemini",
        capability: "ordinary_cli",
        tested_version: None,
        observed_version: None,
        evidence: BaselineEvidence::Untested,
        evidence_ref: "README.md",
        evidence_note: "no Phase 1 functional verification record",
    },
];

/// Look up a component in [`TESTED_VERSION_BASELINES`].
pub fn lookup_tested_version_baseline(component: &str) -> Option<&'static TestedVersionEntry> {
    TESTED_VERSION_BASELINES
        .iter()
        .find(|entry| entry.component == component)
}

/// SemVer 2.0.0 prerelease identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrereleaseId {
    Numeric(u64),
    AlphaNum(String),
}

impl Ord for PrereleaseId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (PrereleaseId::Numeric(a), PrereleaseId::Numeric(b)) => a.cmp(b),
            (PrereleaseId::Numeric(_), PrereleaseId::AlphaNum(_)) => std::cmp::Ordering::Less,
            (PrereleaseId::AlphaNum(_), PrereleaseId::Numeric(_)) => std::cmp::Ordering::Greater,
            (PrereleaseId::AlphaNum(a), PrereleaseId::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Parsed `major.minor.patch[-prerelease][+build]` version with SemVer 2.0.0 ordering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PrereleaseId>,
    pub build: Option<String>,
    pub canonical: String,
}

impl Ord for ParsedVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => std::cmp::Ordering::Equal,
                    // A release version has higher precedence than a prerelease on the same core version.
                    (true, false) => std::cmp::Ordering::Greater,
                    (false, true) => std::cmp::Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for ParsedVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_strict_semver_token(token: &str) -> Option<ParsedVersion> {
    let trimmed = token.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';'));
    if trimmed.is_empty() {
        return None;
    }
    let without_v = match trimmed.as_bytes().first() {
        Some(b'v' | b'V') if trimmed.as_bytes().get(1).is_some_and(u8::is_ascii_digit) => {
            &trimmed[1..]
        }
        _ => trimmed,
    };

    let (before_build, build) = match without_v.split_once('+') {
        Some((lhs, rhs)) => {
            if rhs.is_empty()
                || !rhs.split('.').all(|id| {
                    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return None;
            }
            (lhs, Some(rhs.to_string()))
        }
        None => (without_v, None),
    };

    let (core_str, pre_str) = match before_build.split_once('-') {
        Some((lhs, rhs)) => (lhs, Some(rhs)),
        None => (before_build, None),
    };

    let mut core_parts = core_str.split('.');
    let major_s = core_parts.next()?;
    let minor_s = core_parts.next()?;
    let patch_s = core_parts.next()?;
    if core_parts.next().is_some() {
        return None;
    }
    if [major_s, minor_s, patch_s]
        .iter()
        .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let major = major_s.parse::<u64>().ok()?;
    let minor = minor_s.parse::<u64>().ok()?;
    let patch = patch_s.parse::<u64>().ok()?;

    let mut prerelease = Vec::new();
    if let Some(pre) = pre_str {
        if pre.is_empty() {
            return None;
        }
        for id in pre.split('.') {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            if id.bytes().all(|b| b.is_ascii_digit()) {
                let n = id.parse::<u64>().ok()?;
                prerelease.push(PrereleaseId::Numeric(n));
            } else {
                prerelease.push(PrereleaseId::AlphaNum(id.to_string()));
            }
        }
    }

    Some(ParsedVersion {
        major,
        minor,
        patch,
        prerelease,
        build,
        canonical: without_v.to_string(),
    })
}

/// Extract the first strict `major.minor.patch[-prerelease][+build]` token from a CLI `--version`
/// line or bundle version string (e.g. `"herdr 0.9.5"`, `"codex-cli 0.177.3"`,
/// `"2.1.346 (Claude Code)"`, `"grok 1.0.112 (87734434fd21)"`, `"0.2.2-rc.5"`).
pub fn parse_version(raw: &str) -> Option<ParsedVersion> {
    let line = raw.lines().map(str::trim).find(|l| !l.is_empty())?;
    for token in line.split_whitespace() {
        if let Some(parsed) = parse_strict_semver_token(token) {
            return Some(parsed);
        }
    }
    None
}

/// Compare an observed version against a recorded tested version.
/// Returns `None` on an exact match (`major.minor.patch`, prerelease, and build metadata identical),
/// or `Some(VersionChangeKind)` when the version differs.
pub fn compare_versions(
    current: &ParsedVersion,
    tested: &ParsedVersion,
) -> Option<VersionChangeKind> {
    match (current.major, current.minor, current.patch).cmp(&(
        tested.major,
        tested.minor,
        tested.patch,
    )) {
        std::cmp::Ordering::Greater => Some(VersionChangeKind::Newer),
        std::cmp::Ordering::Less => Some(VersionChangeKind::Older),
        std::cmp::Ordering::Equal => {
            if current.prerelease == tested.prerelease && current.build == tested.build {
                None
            } else {
                Some(VersionChangeKind::PrereleaseDiff)
            }
        }
    }
}

fn describe_version_change(
    current: &ParsedVersion,
    tested: &ParsedVersion,
    change: VersionChangeKind,
) -> &'static str {
    match change {
        VersionChangeKind::Newer => "newer",
        VersionChangeKind::Older => "older",
        VersionChangeKind::PrereleaseDiff => match current.cmp(tested) {
            std::cmp::Ordering::Greater => "prerelease differs, newer",
            std::cmp::Ordering::Less => "prerelease differs, older",
            std::cmp::Ordering::Equal => "build metadata differs",
        },
    }
}

fn selftest_hint_for_component(component: &str) -> String {
    match component {
        "herdr" => "Run patmat selftest --host herdr --client <client> when authorized.".to_string(),
        "hc" => "Run patmat selftest --host hc --client <client> when authorized.".to_string(),
        "herdr_app" => {
            "Review Herdr.app GUI cards/sidebar parity or run patmat selftest --host hc --client <client> when authorized."
                .to_string()
        }
        "dsh_acp" => {
            "Run patmat selftest --host <herdr|hc> --client dsh when authorized (never uses pane-input)."
                .to_string()
        }
        "kimi" => {
            "kimi is a Phase 2 extension with no live verification record (UNVERIFIED); verify discovery, spawn, and reply manually with a real kimi CLI before relying on it."
                .to_string()
        }
        "gemini" => {
            "gemini has no Phase 1 verification record; verify behavior manually before relying on it."
                .to_string()
        }
        other => format!("Run patmat selftest --host <herdr|hc> --client {other} when authorized."),
    }
}

/// Evaluate one installed local component version against [`TESTED_VERSION_BASELINES`], clearly
/// distinguishing all 5 F14 states (`matched`, `changed`, `unverified`, `unknown`, `unsupported`)
/// while preserving Q26 non-blocking and honesty invariants.
pub fn evaluate_component_version(
    component: &str,
    raw_version_output: Option<&str>,
    path: Option<String>,
) -> DoctorCheck {
    let entry = lookup_tested_version_baseline(component);
    let display = entry.map(|e| e.display_name).unwrap_or(component);
    let evidence = entry
        .map(|e| e.evidence)
        .unwrap_or(BaselineEvidence::Untested);
    let parsed = raw_version_output.and_then(parse_version);

    let attach_path = |mut chk: DoctorCheck| -> DoctorCheck {
        if let Some(ref p) = path {
            chk = chk.with_path(p.clone());
        }
        chk
    };

    // Case 5: Explicitly forbidden capability regardless of version (e.g. ordinary `spawn dsh`).
    if evidence == BaselineEvidence::Forbidden {
        let ver_label = parsed
            .as_ref()
            .map(|p| p.canonical.as_str())
            .unwrap_or("unknown");
        let note = entry
            .map(|e| e.evidence_note)
            .unwrap_or("capability is explicitly unsupported");
        let next = if component == "dsh" {
            "Direct pane-input delivery to `dsh` is permanently disabled (exit 12); formal Main/Sub `dsh` runs over the daemon-managed ACP transport (see `dsh_acp`)."
        } else {
            "This capability is unsupported."
        };
        return attach_path(
            DoctorCheck::new(
                DoctorLayer::Version,
                component,
                CheckStatus::Warn,
                format!("{display}: {ver_label} (unsupported: {note})"),
            )
            .with_code("client_unsupported")
            .with_version(ver_label)
            .with_compatibility(CompatStatus::Unsupported)
            .with_version_status(VersionStatus::Unsupported)
            .with_evidence(BaselineEvidence::Forbidden)
            .with_next_step(next),
        );
    }

    // Case 4: Version read or parse failure -> `unknown` (non-blocking).
    let Some(current) = parsed else {
        let (reason, detail) = match raw_version_output.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let first = raw.lines().next().unwrap_or(raw).trim();
                let snippet: String = first.chars().take(60).collect();
                (
                    "version_parse_failed",
                    format!("could not parse version from \"{snippet}\""),
                )
            }
            None => (
                "version_read_failed",
                "could not read version output".to_string(),
            ),
        };
        let tested_suffix = match entry.and_then(|e| e.tested_version) {
            Some(tv) => format!("; tested baseline {tv}"),
            None => String::new(),
        };
        let mut chk = DoctorCheck::new(
            DoctorLayer::Version,
            component,
            CheckStatus::Unknown,
            format!("{display}: version unknown ({detail}{tested_suffix})"),
        )
        .with_code("version_unknown")
        .with_reason(reason)
        .with_compatibility(CompatStatus::Unknown)
        .with_version_status(VersionStatus::Unknown)
        .with_evidence(evidence)
        .with_next_step(format!(
            "Check the installed {display} version manually; you may still continue."
        ));
        if let Some(tv) = entry.and_then(|e| e.tested_version) {
            chk = chk.with_tested_version(tv);
        }
        return attach_path(chk);
    };

    // Cases 1 & 2: Component has a recorded functionally-passed `tested_version`.
    if let Some(tested_str) = entry.and_then(|e| e.tested_version) {
        if let Some(tested_parsed) = parse_version(tested_str) {
            match compare_versions(&current, &tested_parsed) {
                // Case 1: Exact match with recorded tested version.
                // Preserves Q26 honesty: compatibility remains `unverified` until live round-trip
                // is verified on this machine, while clearly reporting `version_status = matched`
                // and `evidence = historical_live_pass`.
                None => {
                    let note = entry
                        .map(|e| e.evidence_note)
                        .unwrap_or("historical live pass");
                    return attach_path(
                        DoctorCheck::new(
                            DoctorLayer::Version,
                            component,
                            CheckStatus::Pass,
                            format!(
                                "{display}: {} (matches tested baseline {tested_str}; {note}; version match alone does not prove live round-trip)",
                                current.canonical
                            ),
                        )
                        .with_code("version_matched")
                        .with_version(current.canonical)
                        .with_tested_version(tested_str)
                        .with_compatibility(CompatStatus::Unverified)
                        .with_version_status(VersionStatus::Matched)
                        .with_evidence(evidence),
                    );
                }
                // Case 2: Version changed (newer, older, or prerelease diff) -> NON-BLOCKING Warn.
                Some(change) => {
                    let dir = describe_version_change(&current, &tested_parsed, change);
                    let base_hint = selftest_hint_for_component(component);
                    return attach_path(
                        DoctorCheck::new(
                            DoctorLayer::Version,
                            component,
                            CheckStatus::Warn,
                            format!(
                                "{display}: version changed (current {}, tested {tested_str}; {dir}); non-blocking, you may continue",
                                current.canonical
                            ),
                        )
                        .with_code("version_changed")
                        .with_version(current.canonical.clone())
                        .with_tested_version(tested_str)
                        .with_compatibility(CompatStatus::Unverified)
                        .with_version_status(VersionStatus::Changed)
                        .with_version_change(change)
                        .with_evidence(evidence)
                        .with_next_step(format!(
                            "You may continue using {display} {}, or verify this version: {base_hint}",
                            current.canonical
                        )),
                    );
                }
            }
        }
    }

    // Case 3: No functionally-passed historical version record (blocked, deferred, or untested).
    let note = entry
        .map(|e| e.evidence_note)
        .unwrap_or("no Phase 1 tested version record");
    attach_path(
        DoctorCheck::new(
            DoctorLayer::Version,
            component,
            CheckStatus::Warn,
            format!("{display}: {} (unverified; {note})", current.canonical),
        )
        .with_code("version_unverified")
        .with_version(current.canonical)
        .with_compatibility(CompatStatus::Unverified)
        .with_version_status(VersionStatus::Unverified)
        .with_evidence(evidence)
        .with_next_step(selftest_hint_for_component(component)),
    )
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tested_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_status: Option<VersionStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_change: Option<VersionChangeKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<BaselineEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pane_located: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation_verified: Option<bool>,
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
            tested_version: None,
            version_status: None,
            version_change: None,
            evidence: None,
            pane_located: None,
            incarnation_verified: None,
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

    pub fn with_tested_version(mut self, tested: impl Into<String>) -> Self {
        self.tested_version = Some(tested.into());
        self
    }

    pub fn with_version_status(mut self, status: VersionStatus) -> Self {
        self.version_status = Some(status);
        self
    }

    pub fn with_version_change(mut self, change: VersionChangeKind) -> Self {
        self.version_change = Some(change);
        self
    }

    pub fn with_evidence(mut self, evidence: BaselineEvidence) -> Self {
        self.evidence = Some(evidence);
        self
    }

    pub fn with_pane_located(mut self, located: bool) -> Self {
        self.pane_located = Some(located);
        self
    }

    pub fn with_incarnation_verified(mut self, verified: bool) -> Self {
        self.incarnation_verified = Some(verified);
        self
    }
}

/// Relative repository path to the on-demand troubleshooting reference document (Issue #33).
pub const TROUBLESHOOTING_DOC_REL: &str = "docs/troubleshooting.md";

/// Complete layered `doctor` diagnostic report (rulings Q26, Issue #47 AC2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub may_start_daemon: bool,
    pub may_start_host: bool,
    pub checks: Vec<DoctorCheck>,
    /// On-demand reference path to the troubleshooting guide, populated ONLY when one or more
    /// checks failed, warned, or reported unknown (Issue #33).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub troubleshooting_doc: Option<String>,
    /// Operations that will wake/start the per-user daemon (Issue #47 AC2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wake_operations: Vec<String>,
    /// Passive zero-wake diagnostic operations (Issue #47 AC2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passive_operations: Vec<String>,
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
        if !self.wake_operations.is_empty() || !self.passive_operations.is_empty() {
            lines.push(format!(
                "Wake operations: {} | Zero-wake: {}",
                self.wake_operations.join(", "),
                self.passive_operations.join(", ")
            ));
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

        if let Some(doc) = &self.troubleshooting_doc {
            lines.push(format!("Troubleshooting reference: {doc}"));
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
            troubleshooting_doc: Some(TROUBLESHOOTING_DOC_REL.to_string()),
            wake_operations: Vec::new(),
            passive_operations: Vec::new(),
        };
        assert!(!report.has_failures());
        assert_eq!(report.exit_code(), 0);
        let env = report.to_json_envelope();
        assert_eq!(env["ok"], true);
        assert_eq!(env["warnings"].as_array().unwrap().len(), 2);
        assert_eq!(env["data"]["troubleshooting_doc"], TROUBLESHOOTING_DOC_REL);
        let txt = report.render_text();
        assert!(txt.contains("passive check (--no-start"));
        assert!(txt.contains("ok  patmat 0.1.0"));
        assert!(txt.contains("All set."));
        assert!(txt.contains("Troubleshooting reference: docs/troubleshooting.md"));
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
            troubleshooting_doc: Some(TROUBLESHOOTING_DOC_REL.to_string()),
            wake_operations: Vec::new(),
            passive_operations: Vec::new(),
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
        assert_eq!(env["data"]["troubleshooting_doc"], TROUBLESHOOTING_DOC_REL);
        let txt = report.render_text();
        assert!(txt.contains("may start the patmat daemon"));
        assert!(txt.contains("Troubleshooting reference: docs/troubleshooting.md"));
    }

    #[test]
    fn clean_report_omits_troubleshooting_reference() {
        let report = DoctorReport {
            may_start_daemon: false,
            may_start_host: false,
            checks: vec![DoctorCheck::new(
                DoctorLayer::Version,
                "patmat",
                CheckStatus::Pass,
                "patmat 0.1.0",
            )],
            troubleshooting_doc: None,
            wake_operations: Vec::new(),
            passive_operations: Vec::new(),
        };
        let env = report.to_json_envelope();
        assert!(env["data"].get("troubleshooting_doc").is_none());
        let txt = report.render_text();
        assert!(!txt.contains("Troubleshooting reference:"));
    }

    #[test]
    fn baseline_table_invariants_honest_about_blocked_deferred_and_splits() {
        // Every HistoricalLivePass row has a valid parseable tested_version.
        // Blocked/deferred/untested/forbidden rows MUST NEVER populate tested_version.
        for row in TESTED_VERSION_BASELINES {
            match row.evidence {
                BaselineEvidence::HistoricalLivePass => {
                    let tv = row
                        .tested_version
                        .expect("HistoricalLivePass row must have tested_version");
                    assert!(
                        parse_version(tv).is_some(),
                        "tested_version for {} must parse: {tv}",
                        row.component
                    );
                }
                BaselineEvidence::ObservedNotPassed
                | BaselineEvidence::Untested
                | BaselineEvidence::Forbidden => {
                    assert!(
                        row.tested_version.is_none(),
                        "non-passed row {} must NEVER populate tested_version",
                        row.component
                    );
                }
            }
        }

        // Blocked/deferred clients must NOT be treated as functionally passed.
        for blocked_or_deferred in ["agy", "claude", "grok"] {
            let row = lookup_tested_version_baseline(blocked_or_deferred).unwrap();
            assert_eq!(row.evidence, BaselineEvidence::ObservedNotPassed);
            assert_eq!(row.tested_version, None);
        }

        // Herdr.app GUI (`0.1.21`) and hc backend (`0.1.23`) are distinct rows.
        let hc = lookup_tested_version_baseline("hc").unwrap();
        let app = lookup_tested_version_baseline("herdr_app").unwrap();
        assert_eq!(hc.tested_version, Some("0.1.23"));
        assert_eq!(app.tested_version, Some("0.1.21"));

        // dsh ordinary spawn (`Forbidden`) and dsh ACP selftest (`0.2.2-rc.5`) are distinct rows.
        let dsh_spawn = lookup_tested_version_baseline("dsh").unwrap();
        let dsh_acp = lookup_tested_version_baseline("dsh_acp").unwrap();
        assert_eq!(dsh_spawn.evidence, BaselineEvidence::Forbidden);
        assert_eq!(dsh_spawn.tested_version, None);
        assert_eq!(dsh_acp.evidence, BaselineEvidence::HistoricalLivePass);
        assert_eq!(dsh_acp.tested_version, Some("0.2.2-rc.5"));
    }

    #[test]
    fn semver_parsing_and_comparison_covers_real_outputs_and_prereleases() {
        assert_eq!(parse_version("herdr 0.9.5").unwrap().canonical, "0.9.5");
        assert_eq!(
            parse_version("codex-cli 0.177.3").unwrap().canonical,
            "0.177.3"
        );
        assert_eq!(
            parse_version("2.1.346 (Claude Code)").unwrap().canonical,
            "2.1.346"
        );
        assert_eq!(
            parse_version("grok 1.0.112 (87734434fd21)")
                .unwrap()
                .canonical,
            "1.0.112"
        );
        assert_eq!(
            parse_version("dsh 0.2.2-rc.5").unwrap().canonical,
            "0.2.2-rc.5"
        );
        assert_eq!(parse_version("v0.1.21").unwrap().canonical, "0.1.21");
        assert!(parse_version("").is_none());
        assert!(parse_version("dev-build").is_none());
        assert!(parse_version("127.0.0.1").is_none());
        assert!(parse_version("1.2").is_none());

        let base = parse_version("0.2.2-rc.5").unwrap();
        assert_eq!(
            compare_versions(&parse_version("0.2.2-rc.5").unwrap(), &base),
            None
        );
        assert_eq!(
            compare_versions(&parse_version("0.2.2-rc.6").unwrap(), &base),
            Some(VersionChangeKind::PrereleaseDiff)
        );
        assert_eq!(
            compare_versions(&parse_version("0.2.2-rc.10").unwrap(), &base),
            Some(VersionChangeKind::PrereleaseDiff)
        );
        assert!(parse_version("0.2.2-rc.10").unwrap() > base);
        assert!(parse_version("0.2.2-rc.4").unwrap() < base);
        assert!(parse_version("0.2.2").unwrap() > base);
        assert_eq!(
            compare_versions(&parse_version("0.2.3").unwrap(), &base),
            Some(VersionChangeKind::Newer)
        );
        assert_eq!(
            compare_versions(&parse_version("0.2.1").unwrap(), &base),
            Some(VersionChangeKind::Older)
        );
    }

    #[test]
    fn evaluate_component_version_distinguishes_all_five_f14_cases() {
        // 1. Exact match preserves Q26 compatibility = unverified while reporting matched.
        let m = evaluate_component_version("herdr", Some("herdr 0.9.5"), None);
        assert_eq!(m.status, CheckStatus::Pass);
        assert_eq!(m.code.as_deref(), Some("version_matched"));
        assert_eq!(m.version_status, Some(VersionStatus::Matched));
        assert_eq!(m.compatibility, Some(CompatStatus::Unverified));
        assert_eq!(m.tested_version.as_deref(), Some("0.9.5"));
        assert_eq!(m.version.as_deref(), Some("0.9.5"));
        assert_eq!(m.evidence, Some(BaselineEvidence::HistoricalLivePass));

        // 2. Version changed (newer, older, prerelease diff) -> non-blocking Warn.
        let newer = evaluate_component_version("codex", Some("codex-cli 0.178.0"), None);
        assert_eq!(newer.status, CheckStatus::Warn);
        assert_eq!(newer.code.as_deref(), Some("version_changed"));
        assert_eq!(newer.version_status, Some(VersionStatus::Changed));
        assert_eq!(newer.version_change, Some(VersionChangeKind::Newer));
        assert_eq!(newer.tested_version.as_deref(), Some("0.177.3"));
        assert_eq!(newer.version.as_deref(), Some("0.178.0"));
        assert!(newer.message.contains("codex"));
        assert!(newer.message.contains("0.177.3"));
        assert!(newer.message.contains("0.178.0"));

        let older = evaluate_component_version("hc", Some("hc 0.1.22"), None);
        assert_eq!(older.status, CheckStatus::Warn);
        assert_eq!(older.version_status, Some(VersionStatus::Changed));
        assert_eq!(older.version_change, Some(VersionChangeKind::Older));

        let pre = evaluate_component_version("dsh_acp", Some("0.2.2-rc.6"), None);
        assert_eq!(pre.status, CheckStatus::Warn);
        assert_eq!(pre.version_status, Some(VersionStatus::Changed));
        assert_eq!(pre.version_change, Some(VersionChangeKind::PrereleaseDiff));
        assert_eq!(pre.tested_version.as_deref(), Some("0.2.2-rc.5"));
        assert_eq!(pre.version.as_deref(), Some("0.2.2-rc.6"));

        let dsh_acp_exact = evaluate_component_version("dsh_acp", Some("0.2.2-rc.5"), None);
        assert_eq!(dsh_acp_exact.status, CheckStatus::Pass);
        assert_eq!(dsh_acp_exact.version_status, Some(VersionStatus::Matched));
        assert_eq!(dsh_acp_exact.compatibility, Some(CompatStatus::Unverified));

        // 3. No passed historical version record (blocked/deferred & untested) -> unverified.
        let agy = evaluate_component_version("agy", Some("1.5.30"), None);
        assert_eq!(agy.status, CheckStatus::Warn);
        assert_eq!(agy.version_status, Some(VersionStatus::Unverified));
        assert_eq!(agy.compatibility, Some(CompatStatus::Unverified));
        assert_eq!(agy.tested_version, None);
        assert_eq!(agy.evidence, Some(BaselineEvidence::ObservedNotPassed));

        let kimi = evaluate_component_version("kimi", Some("kimi 0.4.0"), None);
        assert_eq!(kimi.status, CheckStatus::Warn);
        assert_eq!(kimi.version_status, Some(VersionStatus::Unverified));
        assert_eq!(kimi.compatibility, Some(CompatStatus::Unverified));
        assert_eq!(kimi.evidence, Some(BaselineEvidence::Untested));
        assert_eq!(kimi.tested_version, None);

        for (raw, expected) in [
            ("kimi-code 1.16.2", "1.16.2"),
            ("kimi-cli, version 0.58.0", "0.58.0"),
            ("Kimi Code v1.15.0", "1.15.0"),
            ("kimi 1.15.0-beta.1", "1.15.0-beta.1"),
        ] {
            let chk = evaluate_component_version(
                "kimi",
                Some(raw),
                Some("/Users/demo/.kimi-code/bin/kimi".into()),
            );
            assert_eq!(chk.status, CheckStatus::Warn, "raw={raw}");
            assert_eq!(chk.version.as_deref(), Some(expected), "raw={raw}");
            assert_eq!(chk.version_status, Some(VersionStatus::Unverified));
            assert_eq!(chk.compatibility, Some(CompatStatus::Unverified));
            assert_eq!(chk.evidence, Some(BaselineEvidence::Untested));
            assert_eq!(chk.tested_version, None);
            assert_eq!(chk.path.as_deref(), Some("/Users/demo/.kimi-code/bin/kimi"));
        }
        let kimi_unparseable = evaluate_component_version("kimi", Some("kimi dev-build"), None);
        assert_eq!(kimi_unparseable.status, CheckStatus::Unknown);
        assert_eq!(
            kimi_unparseable.version_status,
            Some(VersionStatus::Unknown)
        );
        assert_eq!(kimi_unparseable.evidence, Some(BaselineEvidence::Untested));

        // 4. Version read/parse failure -> unknown (non-blocking).
        let unreadable = evaluate_component_version("herdr", None, None);
        assert_eq!(unreadable.status, CheckStatus::Unknown);
        assert_eq!(unreadable.version_status, Some(VersionStatus::Unknown));
        assert_eq!(unreadable.compatibility, Some(CompatStatus::Unknown));
        assert_eq!(unreadable.reason.as_deref(), Some("version_read_failed"));
        assert_eq!(unreadable.tested_version.as_deref(), Some("0.9.5"));

        let unparseable = evaluate_component_version("codex", Some("codex dev-build"), None);
        assert_eq!(unparseable.status, CheckStatus::Unknown);
        assert_eq!(unparseable.version_status, Some(VersionStatus::Unknown));
        assert_eq!(unparseable.compatibility, Some(CompatStatus::Unknown));
        assert_eq!(unparseable.reason.as_deref(), Some("version_parse_failed"));

        // 5. Explicitly forbidden capability -> unsupported.
        let dsh_ordinary = evaluate_component_version("dsh", Some("0.2.2-rc.5"), None);
        assert_eq!(dsh_ordinary.status, CheckStatus::Warn);
        assert_eq!(dsh_ordinary.code.as_deref(), Some("client_unsupported"));
        assert_eq!(
            dsh_ordinary.version_status,
            Some(VersionStatus::Unsupported)
        );
        assert_eq!(dsh_ordinary.compatibility, Some(CompatStatus::Unsupported));
        assert_eq!(dsh_ordinary.evidence, Some(BaselineEvidence::Forbidden));

        // Verify drift/unverified/unknown/unsupported checks are ALL non-blocking (exit 0).
        let report = DoctorReport {
            may_start_daemon: false,
            may_start_host: false,
            checks: vec![
                m,
                newer,
                older,
                pre,
                agy,
                kimi,
                unreadable,
                unparseable,
                dsh_ordinary,
            ],
            troubleshooting_doc: None,
            wake_operations: Vec::new(),
            passive_operations: Vec::new(),
        };
        assert!(!report.has_failures());
        assert_eq!(report.exit_code(), 0);
    }
}
