//! Layered diagnostic runner for `patmat doctor [--no-start] [--json]` and MCP `doctor`
//! (Issue #12; rulings Q2, Q7, Q17, Q20, Q25, Q26, Q29).
//!
//! Layers (in order):
//! 1. `install`    - shim, Rust binary, PATH duplicates, jq, hosts, sidebar, cards mod, Skill, pointer, MCP config
//! 2. `version`    - shim/binary/daemon parity, host & client versions with honest `unverified`/`unsupported` status
//! 3. `daemon`     - socket/dir permissions, passive vs active reachability, protocol/schema, delivery-unknown records
//! 4. `host`       - herdr and hc connectivity (respecting `--no-start` passive mode)
//! 5. `identity`   - ONLY checked in host context (`not_applicable` in ordinary terminal; `fail` on malformed `HERDR_ENV=1`)
//! 6. `login`      - non-billable local login status (`unknown` whenever no reliable local signal; NEVER calls paid models)
//! 7. `management` - paired/revoked desktop clients & shared-config hygiene without granting authority

use std::collections::HashSet;
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::doctor::{
    CheckStatus, CompatStatus, DoctorCheck, DoctorLayer, DoctorReport, LoginStatus,
    TROUBLESHOOTING_DOC_REL, evaluate_component_version,
};
use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::identity::{CallerClaims, select_entry};
use patmat_core::service::{
    LoginItemState, PASSIVE_OPERATIONS, ServiceLifecycleRecord, ServiceRunState, WAKE_OPERATIONS,
    format_uptime_compact,
};
use patmat_host::process::HostExecEnv;
use patmat_proto::{ClientKind, DoctorDaemonResult, DoctorParams, PROTO_VERSION};

use crate::cli::{QueueGateDiskState, queue_gate_load_failed_remediation};
use crate::client::DaemonClient;
use crate::daemon::handlers::doctor::DoctorDaemonPayload;
use crate::daemon::reattach::ExecutionReattachRegistry;
use crate::install::config::{
    inspect_agy_allows_patmat, inspect_codex_mcp, inspect_herdr_sidebar, inspect_pointer,
    sha256_hex,
};
use crate::install::manifest::{EntryKind, InstallManifest};
use crate::install::plan::{
    find_repo_binary_for_platform, is_executable_file, read_git_state_readonly,
    read_shim_version_from_file, read_version_for_source_path, resolve_git_ref_readonly,
    resolve_home_dir_from_env, resolve_install_state_dir_from_process, resolve_shim_and_repo_root,
};
use crate::paths::RuntimePaths;
use crate::service::{
    QueueResumeGateStore, ServiceStateStore, probe_login_autostart_readonly,
    read_last_daemon_error_readonly,
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

struct KnownCli {
    bin: &'static str,
    skills_rel: &'static str,
    instructions_rel: &'static str,
}

const KNOWN_CLIS: &[KnownCli] = &[
    KnownCli {
        bin: "claude",
        skills_rel: ".claude/skills",
        instructions_rel: ".claude/CLAUDE.md",
    },
    KnownCli {
        bin: "codex",
        skills_rel: ".agents/skills",
        instructions_rel: ".codex/AGENTS.md",
    },
    KnownCli {
        bin: "grok",
        skills_rel: ".grok/skills",
        instructions_rel: ".grok/AGENTS.md",
    },
    KnownCli {
        bin: "agy",
        skills_rel: ".agents/skills",
        instructions_rel: ".gemini/config/AGENTS.md",
    },
];

/// Options for running layered diagnostics.
#[derive(Clone, Debug, Default)]
pub struct DoctorOptions {
    pub no_start: bool,
    pub thread_override: Option<String>,
    pub client_kind: Option<ClientKind>,
}

/// Execute all 7 diagnostic layers and return a complete [`DoctorReport`].
/// Never invokes paid models, modifies cards, claims Codex threads, or grants management authority.
pub fn run_doctor(opts: &DoctorOptions) -> DoctorReport {
    let mut checks = Vec::new();

    let path_env = std::env::var("PATH").unwrap_or_default();
    let home_path =
        resolve_home_dir_from_env(cfg!(windows), |k| std::env::var(k).ok()).unwrap_or_default();
    let home = home_path.to_string_lossy().into_owned();
    let paths_res = RuntimePaths::resolve();
    let test_mode = paths_res.as_ref().is_ok_and(|p| p.test_mode);
    let test_mode_requested = std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1");
    let prod_runtime_isolated = opts.no_start && test_mode_requested && !test_mode;
    let mock_state = if test_mode {
        std::env::var("MOCK_STATE").ok()
    } else {
        None
    };
    let allow_prod_cli_dirs = !test_mode && !test_mode_requested;
    let cli_exec_env = HostExecEnv::resolve(
        &path_env,
        (!home.is_empty()).then_some(home.as_str()),
        mock_state.clone(),
        allow_prod_cli_dirs,
    );

    let (shim_path, repo_root) = resolve_shim_and_root();
    let rust_bin = std::env::current_exe().ok();

    let herdr_bin = find_on_path(&path_env, "herdr");
    let hc_bin = find_on_path(&path_env, "hc");

    // Determine caller host context passively (without mutating anything).
    let entry_res = select_entry(|k| std::env::var(k).ok(), opts.thread_override.clone());
    let caller_claims: Option<CallerClaims> = match &entry_res {
        Ok(c) => {
            let mut claims = c.clone();
            claims.pid = Some(std::process::id());
            Some(claims)
        }
        Err(_) => None,
    };

    // -------------------------------------------------------------------------
    // Layer 1: install
    // -------------------------------------------------------------------------
    check_install_layer(
        &mut checks,
        &path_env,
        &cli_exec_env,
        &home_path,
        shim_path.as_deref(),
        repo_root.as_deref(),
        rust_bin.as_deref(),
        herdr_bin.as_deref(),
        hc_bin.as_deref(),
        opts.no_start,
        mock_state.as_deref(),
    );

    // -------------------------------------------------------------------------
    // Layer 2 (part A): local versions (patmat shim/binary, hosts, Herdr.app GUI, CLIs)
    // -------------------------------------------------------------------------
    check_local_versions(
        &mut checks,
        &path_env,
        &cli_exec_env,
        &home_path,
        shim_path.as_deref(),
        herdr_bin.as_deref(),
        hc_bin.as_deref(),
        mock_state.as_deref(),
        test_mode,
        prod_runtime_isolated,
    );

    // -------------------------------------------------------------------------
    // Layer 3: daemon (+ IPC doctor call for host, identity, delivery, management)
    // -------------------------------------------------------------------------
    let daemon_res = check_daemon_layer(
        &mut checks,
        &paths_res,
        caller_claims.as_ref(),
        opts.no_start,
        opts.client_kind.unwrap_or(ClientKind::Doctor),
        prod_runtime_isolated,
    );

    // Add daemon version check into Layer 2 when daemon responded.
    if let Some(ref payload) = daemon_res {
        check_daemon_version(&mut checks, &payload.base);
    }

    // -------------------------------------------------------------------------
    // Layer 4: host connectivity
    // -------------------------------------------------------------------------
    if let Some(ref payload) = daemon_res {
        checks.extend(payload.base.host_checks.iter().cloned());
    } else {
        check_host_fallback(
            &mut checks,
            herdr_bin.as_deref(),
            hc_bin.as_deref(),
            opts.no_start,
        );
    }

    // -------------------------------------------------------------------------
    // Layer 5: identity (ONLY in host context; `not_applicable` in ordinary terminal)
    // -------------------------------------------------------------------------
    check_identity_layer(
        &mut checks,
        &entry_res,
        daemon_res.as_ref().map(|p| &p.base),
        opts.no_start,
    );

    // -------------------------------------------------------------------------
    // Layer 6: login (honest non-billable status; NEVER invokes paid models)
    // -------------------------------------------------------------------------
    check_login_layer(&mut checks, &path_env, &cli_exec_env);

    // -------------------------------------------------------------------------
    // Layer 7: management (paired/revoked state + shared config hygiene)
    // -------------------------------------------------------------------------
    let mgmt_paths = if prod_runtime_isolated {
        None
    } else {
        paths_res.as_ref().ok()
    };
    check_management_layer(&mut checks, &home_path, mgmt_paths, daemon_res.as_ref());

    // MF-20 / Q26: Enforce strict 7-layer ordering (`install`, `version`, `daemon`, `host`,
    // `identity`, `login`, `management`). Stable sort keeps intra-layer order intact while placing
    // `check_daemon_version` inside the `version` layer block before `daemon` checks.
    checks.sort_by_key(|c| c.layer);

    let needs_troubleshooting = checks.iter().any(|c| {
        matches!(
            c.status,
            CheckStatus::Fail | CheckStatus::Warn | CheckStatus::Unknown
        )
    });
    let troubleshooting_doc = if needs_troubleshooting {
        Some(resolve_troubleshooting_doc_path(repo_root.as_deref()))
    } else {
        None
    };

    DoctorReport {
        may_start_daemon: !opts.no_start,
        may_start_host: !opts.no_start,
        checks,
        troubleshooting_doc,
        wake_operations: WAKE_OPERATIONS.iter().map(|s| (*s).to_string()).collect(),
        passive_operations: PASSIVE_OPERATIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    }
}

fn resolve_troubleshooting_doc_path(repo_root: Option<&Path>) -> String {
    if let Some(root) = repo_root {
        let candidate = root.join(TROUBLESHOOTING_DOC_REL);
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    TROUBLESHOOTING_DOC_REL.to_string()
}

#[allow(clippy::too_many_arguments)]
fn check_install_layer(
    checks: &mut Vec<DoctorCheck>,
    path_env: &str,
    cli_exec_env: &HostExecEnv,
    home: &Path,
    shim_path: Option<&Path>,
    repo_root: Option<&Path>,
    rust_bin: Option<&Path>,
    herdr_bin: Option<&Path>,
    hc_bin: Option<&Path>,
    no_start: bool,
    mock_state: Option<&str>,
) {
    // Rust runtime binary
    if let Some(bin) = rust_bin {
        #[cfg(unix)]
        let exec_ok = fs::metadata(bin)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false);
        #[cfg(not(unix))]
        let exec_ok = fs::metadata(bin).map(|m| m.is_file()).unwrap_or(false);
        if exec_ok {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "patmat_binary",
                    CheckStatus::Pass,
                    format!("patmat-rs runtime binary: {}", bin.display()),
                )
                .with_path(bin.to_string_lossy().into_owned()),
            );
        } else {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "patmat_binary",
                    CheckStatus::Fail,
                    format!("patmat-rs binary is not executable: {}", bin.display()),
                )
                .with_code("binary_missing")
                .with_path(bin.to_string_lossy().into_owned())
                .with_next_step("Run patmat install to rebuild patmat-rs."),
            );
        }
    }

    let install_state_dir_res = resolve_install_state_dir_from_process(home);
    let manifest_res = match &install_state_dir_res {
        Ok(dir) => InstallManifest::load_readonly(dir),
        Err(_) => Ok(None),
    };
    let manifest = manifest_res.as_ref().ok().and_then(|opt| opt.as_ref());
    let expected_shim_canon =
        shim_path.map(|s| fs::canonicalize(s).unwrap_or_else(|_| s.to_path_buf()));
    let expected_root_canon =
        repo_root.map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf()));

    // patmat on PATH + source/version/duplicate/degradation detection (Q29, Issue #32 AC3)
    let patmat_hits = find_all_on_path(path_env, "patmat");
    if patmat_hits.is_empty() {
        let next = if cfg!(windows) {
            match shim_path {
                Some(s) => format!(
                    "Run \"{}\" install and add its bin directory to user PATH (or rerun install.ps1).",
                    s.display()
                ),
                None => "Run install.ps1 or add the patmat bin directory to user PATH.".to_string(),
            }
        } else {
            match shim_path {
                Some(s) => format!(
                    "Run \"{}\" install and add ~/.local/bin to PATH.",
                    s.display()
                ),
                None => "Run patmat install and add ~/.local/bin to PATH.".to_string(),
            }
        };
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Install,
                "path",
                CheckStatus::Fail,
                "patmat is not on PATH.",
            )
            .with_code("not_on_path")
            .with_next_step(next),
        );
    } else {
        let mut distinct: Vec<(PathBuf, PathBuf, Option<String>)> = Vec::new();
        let mut seen = HashSet::new();
        for hit in &patmat_hits {
            let canon = fs::canonicalize(hit).unwrap_or_else(|_| hit.clone());
            if seen.insert(canon.clone()) {
                let ver = read_version_for_source_path(&canon);
                distinct.push((hit.clone(), canon, ver));
            }
        }
        let (first_hit, first_canon, first_ver) = &distinct[0];
        if distinct.len() > 1 {
            let list: Vec<String> = distinct
                .iter()
                .map(|(h, c, v)| {
                    format!(
                        "{} -> {} ({})",
                        h.display(),
                        c.display(),
                        v.as_deref().unwrap_or("unknown")
                    )
                })
                .collect();
            let mut chk = DoctorCheck::new(
                DoctorLayer::Install,
                "path",
                CheckStatus::Warn,
                format!(
                    "Multiple distinct patmat installations found on PATH: {}",
                    list.join("; ")
                ),
            )
            .with_code("duplicate_install")
            .with_reason("multiple_path_entries")
            .with_path(first_hit.to_string_lossy().into_owned())
            .with_target(first_canon.to_string_lossy().into_owned())
            .with_next_step(
                "Remove older patmat copies from PATH so only one installation is active.",
            );
            if let Some(v) = first_ver {
                chk = chk.with_version(v.clone());
            }
            checks.push(chk);
        } else {
            let is_launcher_parent = |p: &Path| p.ends_with("scripts") || p.ends_with("bin");
            let source_conflict = expected_shim_canon.as_ref().is_some_and(|exp| {
                exp != first_canon && first_canon.parent().is_some_and(is_launcher_parent)
            });
            let local_bin_not_symlink = !cfg!(windows)
                && *first_hit == home.join(".local/bin/patmat")
                && fs::symlink_metadata(first_hit)
                    .map(|m| !m.file_type().is_symlink())
                    .unwrap_or(false);
            let companion_bin_missing = std::env::var("PATMAT_BIN")
                .ok()
                .filter(|s| !s.is_empty())
                .is_none()
                && first_canon
                    .parent()
                    .filter(|p| is_launcher_parent(p))
                    .and_then(Path::parent)
                    .is_some_and(|r| find_repo_binary_for_platform(r, cfg!(windows)).is_none());

            let mut chk = if source_conflict {
                let exp = expected_shim_canon.as_ref().unwrap();
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "path",
                    CheckStatus::Warn,
                    format!(
                        "patmat on PATH ({}) resolves to {} ({}), conflicting with active checkout {}",
                        first_hit.display(),
                        first_canon.display(),
                        first_ver.as_deref().unwrap_or("unknown"),
                        exp.display()
                    ),
                )
                .with_code("source_conflict")
                .with_reason("points_to_other_checkout")
                .with_next_step("Check PATH precedence or reinstall from the intended pat-mat checkout.")
            } else if local_bin_not_symlink {
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "path",
                    CheckStatus::Warn,
                    format!(
                        "patmat on PATH ({}) is a standalone file rather than a symlink to scripts/patmat (version {}).",
                        first_hit.display(),
                        first_ver.as_deref().unwrap_or("unknown")
                    ),
                )
                .with_code("non_symlink_override")
                .with_reason("not_a_symlink")
                .with_next_step("Remove the standalone copy and rerun patmat install.")
            } else if companion_bin_missing {
                let expected_bin_label = if cfg!(windows) {
                    "bin\\patmat-rs.exe or target\\release\\patmat-rs.exe"
                } else {
                    "bin/patmat-rs or target/release/patmat-rs"
                };
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "path",
                    CheckStatus::Warn,
                    format!(
                        "patmat on PATH ({} -> {}) is missing its runtime binary ({expected_bin_label}).",
                        first_hit.display(),
                        first_canon.display()
                    ),
                )
                .with_code("binary_degraded")
                .with_reason("companion_binary_missing")
                .with_next_step(format!(
                    "Run patmat install (or reinstall the release bundle) to provide {expected_bin_label}."
                ))
            } else {
                let ver_suffix = first_ver
                    .as_deref()
                    .map(|v| format!(" [version {v}]"))
                    .unwrap_or_default();
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "path",
                    CheckStatus::Pass,
                    format!(
                        "patmat is on PATH: {} -> {}{ver_suffix}",
                        first_hit.display(),
                        first_canon.display()
                    ),
                )
            }
            .with_path(first_hit.to_string_lossy().into_owned())
            .with_target(first_canon.to_string_lossy().into_owned());
            if let Some(v) = first_ver {
                chk = chk.with_version(v.clone());
            }
            checks.push(chk);
        }
    }

    // jq dependency
    if let Some(jq) = find_on_path(path_env, "jq") {
        checks.push(
            DoctorCheck::new(DoctorLayer::Install, "jq", CheckStatus::Pass, "jq")
                .with_path(jq.to_string_lossy().into_owned()),
        );
    } else {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Install,
                "jq",
                CheckStatus::Fail,
                "jq is not installed.",
            )
            .with_code("missing_dependency")
            .with_next_step(jq_install_hint_for_os(std::env::consts::OS)),
        );
    }

    // Host binaries presence
    if herdr_bin.is_none() && hc_bin.is_none() {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Install,
                "hosts",
                CheckStatus::Fail,
                "neither herdr nor the Herdr app (hc) is installed (https://herdr.dev).",
            )
            .with_code("host_unavailable")
            .with_next_step("Install herdr or the Herdr app from https://herdr.dev"),
        );
    }

    // herdr sidebar config (strict TOML parse + partial-token degradation + Phase 2 legacy migration detection #28)
    if herdr_bin.is_some() {
        let cfg = std::env::var("HERDR_CONFIG_PATH")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config/herdr/config.toml"));
        let resolved_cfg = fs::canonicalize(&cfg).unwrap_or_else(|_| cfg.clone());
        match fs::read_to_string(&cfg) {
            Ok(content) => match inspect_herdr_sidebar(&content) {
                Ok(info) if info.has_phase2_progress() => {
                    let style = if info.is_default { "default" } else { "custom" };
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            "herdr_sidebar",
                            CheckStatus::Pass,
                            format!(
                                "sidebar is configured ({style}) to show $short / $role / $doing / $progress ({})",
                                cfg.display()
                            ),
                        )
                        .with_path(cfg.to_string_lossy().into_owned())
                        .with_target(resolved_cfg.to_string_lossy().into_owned()),
                    );
                }
                Ok(info) if info.has_all_tokens() => {
                    let (code, reason, msg, next) = if info.has_legacy_sidebar_table
                        || !info.legacy_tokens.is_empty()
                    {
                        let mut details = Vec::new();
                        if info.has_legacy_sidebar_table {
                            details.push(
                                "legacy [sidebar.agents] / [ui.sidebar].rows table".to_string(),
                            );
                        }
                        if !info.legacy_tokens.is_empty() {
                            details.push(format!(
                                "legacy $patmat.* tokens ({})",
                                info.legacy_tokens.join(", ")
                            ));
                        }
                        if !info.has_progress {
                            details.push("missing $progress".to_string());
                        }
                        (
                            "sidebar_legacy_remnant",
                            "legacy_sidebar_config",
                            format!(
                                "herdr sidebar contains legacy remnants: {} ({})",
                                details.join("; "),
                                cfg.display()
                            ),
                            format!(
                                "Remove legacy [sidebar.agents]/[ui.sidebar].rows and $patmat.* tokens in {}, ensure [ui.sidebar.agents] includes $short, $role, $doing, $progress, then run herdr server reload-config.",
                                cfg.display()
                            ),
                        )
                    } else {
                        let style = if info.is_legacy_default {
                            "legacy Phase 1 default"
                        } else {
                            "custom"
                        };
                        let next_step = if info.is_legacy_default {
                            format!(
                                "Run patmat install to migrate [ui.sidebar.agents] in {} to include $progress, then run herdr server reload-config.",
                                cfg.display()
                            )
                        } else {
                            format!(
                                "Add $progress to [ui.sidebar.agents] rows in {} to show sub-agent turn progress, then run herdr server reload-config.",
                                cfg.display()
                            )
                        };
                        (
                            "sidebar_legacy",
                            "missing_progress_token",
                            format!(
                                "sidebar ({style}) shows $short / $role / $doing but lacks $progress for sub-agent progress ({})",
                                cfg.display()
                            ),
                            next_step,
                        )
                    };
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            "herdr_sidebar",
                            CheckStatus::Warn,
                            msg,
                        )
                        .with_code(code)
                        .with_reason(reason)
                        .with_path(cfg.to_string_lossy().into_owned())
                        .with_target(resolved_cfg.to_string_lossy().into_owned())
                        .with_next_step(next),
                    );
                }
                Ok(info) if !info.has_section && info.has_legacy_sidebar_table => {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            "herdr_sidebar",
                            CheckStatus::Fail,
                            format!(
                                "legacy herdr sidebar table ([sidebar.agents] or [ui.sidebar].rows) found without [ui.sidebar.agents] ({})",
                                cfg.display()
                            ),
                        )
                        .with_code("sidebar_legacy_section")
                        .with_reason("legacy_sidebar_table")
                        .with_path(cfg.to_string_lossy().into_owned())
                        .with_target(resolved_cfg.to_string_lossy().into_owned())
                        .with_next_step(format!(
                            "Migrate legacy sidebar rows to [ui.sidebar.agents] with $short, $role, $doing, $progress in {} (or run patmat install), then run herdr server reload-config.",
                            cfg.display()
                        )),
                    );
                }
                Ok(info) if info.has_section => {
                    let missing = info.missing_tokens();
                    let code = if missing.len() < 3 {
                        "sidebar_degraded"
                    } else {
                        "sidebar_unconfigured"
                    };
                    let reason = if missing.len() < 3 {
                        "missing_card_tokens"
                    } else {
                        "custom_sidebar_without_cards"
                    };
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            "herdr_sidebar",
                            CheckStatus::Fail,
                            format!(
                                "sidebar [ui.sidebar.agents] is missing {} ({})",
                                missing.join(", "),
                                cfg.display()
                            ),
                        )
                        .with_code(code)
                        .with_reason(reason)
                        .with_path(cfg.to_string_lossy().into_owned())
                        .with_target(resolved_cfg.to_string_lossy().into_owned())
                        .with_next_step(format!(
                            "Add {} to [ui.sidebar.agents] rows in {}, then run herdr server reload-config.",
                            missing.join(", "),
                            cfg.display()
                        )),
                    );
                }
                Ok(_) => {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            "herdr_sidebar",
                            CheckStatus::Fail,
                            format!("sidebar does not show cards yet ({})", cfg.display()),
                        )
                        .with_code("sidebar_unconfigured")
                        .with_path(cfg.to_string_lossy().into_owned())
                        .with_target(resolved_cfg.to_string_lossy().into_owned())
                        .with_next_step(format!(
                            "Add $short (after state_icon), $role, $doing, $progress to [ui.sidebar.agents] rows in {}, or run patmat install, then run herdr server reload-config.",
                            cfg.display()
                        )),
                    );
                }
                Err(pe) => {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            "herdr_sidebar",
                            CheckStatus::Fail,
                            format!("herdr config {} failed TOML parse: {pe}", cfg.display()),
                        )
                        .with_code("config_parse_error")
                        .with_reason("invalid_toml")
                        .with_path(cfg.to_string_lossy().into_owned())
                        .with_target(resolved_cfg.to_string_lossy().into_owned())
                        .with_next_step(format!(
                            "Fix TOML syntax in {} before running patmat install.",
                            cfg.display()
                        )),
                    );
                }
            },
            Err(_) => {
                checks.push(
                    DoctorCheck::new(
                        DoctorLayer::Install,
                        "herdr_sidebar",
                        CheckStatus::Fail,
                        format!("sidebar does not show cards yet ({})", cfg.display()),
                    )
                    .with_code("sidebar_unconfigured")
                    .with_path(cfg.to_string_lossy().into_owned())
                    .with_next_step(format!(
                        "Add $short (after state_icon), $role, $doing, $progress to [ui.sidebar.agents] rows in {}, or run patmat install, then run herdr server reload-config.",
                        cfg.display()
                    )),
                );
            }
        }
    }

    // Herdr app cards mod parity, JSON validation, source & drift detection
    let app_dir = std::env::var("HERDR_APP_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config/herdr-app"));
    if !app_dir.is_dir() {
        if hc_bin.is_some() {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "cards_mod",
                    CheckStatus::Warn,
                    format!(
                        "Herdr app config directory ({}) does not exist yet.",
                        app_dir.display()
                    ),
                )
                .with_path(app_dir.to_string_lossy().into_owned())
                .with_next_step("Open the Herdr app once, then run patmat install."),
            );
        }
    } else if let Some(root) = repo_root {
        let mod_dir = app_dir.join("mods/patmat");
        let repo_mod_dir = root.join("mods/patmat");
        let main_path = mod_dir.join("main.js");
        let json_path = mod_dir.join("mod.json");
        let main_ok = files_identical(&repo_mod_dir.join("main.js"), &main_path);
        let json_ok = files_identical(&repo_mod_dir.join("mod.json"), &json_path);
        let mod_json_parse_err = fs::read_to_string(&json_path).ok().and_then(|raw| {
            serde_json::from_str::<serde_json::Value>(&raw)
                .err()
                .map(|e| e.to_string())
        });
        let manifest_ver = manifest.map(|m| m.patmat_version.as_str());
        let matches_manifest_digests = manifest.is_some_and(|m| {
            ["main.js", "mod.json"].iter().all(|f| {
                let id = format!("cards_mod:{f}");
                let rec_sha = m.find_entry(&id).and_then(|e| e.content_sha256.as_deref());
                let cur_sha = fs::read(mod_dir.join(f)).ok().map(|b| sha256_hex(&b));
                matches!((rec_sha, cur_sha.as_deref()), (Some(r), Some(c)) if r == c)
            })
        });

        if main_ok && json_ok {
            let ver_detail = match manifest_ver {
                Some(mv) if mv != VERSION => {
                    format!("content matches checkout v{VERSION}; manifest records v{mv}")
                }
                _ => format!("version {VERSION}"),
            };
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "cards_mod",
                    CheckStatus::Pass,
                    format!(
                        "the Herdr app has the cards mod ({} <- {}, {ver_detail})",
                        mod_dir.display(),
                        repo_mod_dir.display(),
                    ),
                )
                .with_path(mod_dir.to_string_lossy().into_owned())
                .with_target(repo_mod_dir.to_string_lossy().into_owned())
                .with_version(VERSION),
            );
        } else if let Some(json_err) = mod_json_parse_err {
            let manifest_note = manifest_ver
                .map(|mv| format!("; manifest records v{mv}"))
                .unwrap_or_default();
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "cards_mod",
                    CheckStatus::Fail,
                    format!(
                        "the Herdr app's cards mod is missing or outdated (mod.json invalid JSON: {json_err}; source {}{manifest_note}).",
                        repo_mod_dir.display()
                    ),
                )
                .with_code("cards_mod_degraded")
                .with_reason("invalid_mod_json")
                .with_path(mod_dir.to_string_lossy().into_owned())
                .with_next_step("Run patmat install."),
            );
        } else {
            let mut diff_files = Vec::new();
            if !main_ok {
                diff_files.push("main.js");
            }
            if !json_ok {
                diff_files.push("mod.json");
            }
            let local_modified = manifest.is_some_and(|m| {
                ["main.js", "mod.json"].iter().any(|f| {
                    let id = format!("cards_mod:{f}");
                    let rec_sha = m.find_entry(&id).and_then(|e| e.content_sha256.as_deref());
                    let cur_sha = fs::read(mod_dir.join(f)).ok().map(|b| sha256_hex(&b));
                    matches!((rec_sha, cur_sha.as_deref()), (Some(r), Some(c)) if r != c)
                })
            });
            let reason = if !main_path.exists() || !json_path.exists() {
                "missing_files"
            } else if local_modified {
                "modified_locally_since_install"
            } else {
                "outdated_vs_checkout"
            };
            let manifest_note = manifest_ver
                .map(|mv| format!("; manifest records v{mv}"))
                .unwrap_or_default();
            let mut chk = DoctorCheck::new(
                DoctorLayer::Install,
                "cards_mod",
                CheckStatus::Fail,
                format!(
                    "the Herdr app's cards mod is missing or outdated ({}: {} differs from {}{manifest_note}).",
                    reason,
                    diff_files.join(", "),
                    repo_mod_dir.display()
                ),
            )
            .with_code("cards_mod_outdated")
            .with_reason(reason)
            .with_path(mod_dir.to_string_lossy().into_owned())
            .with_next_step("Run patmat install.");
            if matches_manifest_digests {
                if let Some(mv) = manifest_ver {
                    chk = chk.with_version(mv);
                }
            }
            checks.push(chk);
        }
    }

    // herdr integrations (active mode only; skip in --no-start unless proven non-waking)
    if let Some(herdr) = herdr_bin {
        if no_start {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "herdr_integrations",
                    CheckStatus::Unknown,
                    "herdr integration status check skipped under --no-start.",
                )
                .with_reason("would_start_service")
                .with_wakes_service(false)
                .with_next_step(
                    "Run patmat doctor (without --no-start) to verify herdr integrations.",
                ),
            );
        } else {
            let status_out = run_probe_cmd(
                herdr,
                &["integration", "status"],
                path_env,
                home,
                mock_state,
            )
            .unwrap_or_default();
            for &(cli_bin, id) in &[
                ("claude", "claude"),
                ("codex", "codex"),
                ("kimi", "kimi"),
                ("grok", "grok"),
                ("agy", "antigravity-cli"),
            ] {
                if find_cli_binary(cli_exec_env, path_env, cli_bin).is_none() {
                    continue;
                }
                let matched = status_out.lines().find(|line| {
                    line.starts_with(id)
                        && line
                            .as_bytes()
                            .get(id.len())
                            .is_some_and(|&b| b == b' ' || b == b':' || b == b'(')
                });
                if matched.is_some_and(|l| l.contains(": current")) {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            format!("herdr_integration_{cli_bin}"),
                            CheckStatus::Pass,
                            format!("herdr integration {id}"),
                        )
                        .with_wakes_service(true),
                    );
                } else {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            format!("herdr_integration_{cli_bin}"),
                            CheckStatus::Fail,
                            format!("herdr integration {id} is not ready."),
                        )
                        .with_code("integration_missing")
                        .with_wakes_service(true)
                        .with_next_step(format!("Run herdr integration install {id}.")),
                    );
                }
            }
        }
    }

    // Per-CLI Skill, card pointer, sandbox allow rule, and MCP registration (pure local reads)
    for cli in KNOWN_CLIS {
        if find_on_path(path_env, cli.bin).is_none() {
            continue;
        }
        let skill_dir = home.join(cli.skills_rel).join("pat-mat");
        let skill_file = skill_dir.join("SKILL.md");
        let link_meta = fs::symlink_metadata(&skill_dir).ok();
        let is_symlink = link_meta
            .as_ref()
            .is_some_and(|m| m.file_type().is_symlink());
        if is_symlink && !skill_dir.exists() {
            let raw_target = fs::read_link(&skill_dir)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "<unreadable>".to_string());
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    format!("skill_{}", cli.bin),
                    CheckStatus::Fail,
                    format!(
                        "{}'s skill symlink {} is broken (dangling target {}).",
                        cli.bin,
                        skill_dir.display(),
                        raw_target
                    ),
                )
                .with_code("skill_broken_link")
                .with_reason("dangling_symlink")
                .with_path(skill_dir.to_string_lossy().into_owned())
                .with_target(raw_target)
                .with_next_step(format!(
                    "Remove broken symlink {} and rerun patmat install.",
                    skill_dir.display()
                )),
            );
        } else if skill_file.is_file() && fs::File::open(&skill_file).is_ok() {
            let canon_dir = fs::canonicalize(&skill_dir).unwrap_or_else(|_| skill_dir.clone());
            let skill_ver = read_version_for_source_path(&canon_dir);
            let skill_empty = fs::metadata(&skill_file)
                .map(|m| m.len() == 0)
                .unwrap_or(false);
            if skill_empty {
                checks.push(
                    DoctorCheck::new(
                        DoctorLayer::Install,
                        format!("skill_{}", cli.bin),
                        CheckStatus::Fail,
                        format!(
                            "{}'s SKILL.md is empty ({}).",
                            cli.bin,
                            skill_file.display()
                        ),
                    )
                    .with_code("skill_degraded")
                    .with_reason("empty_skill_file")
                    .with_path(skill_file.to_string_lossy().into_owned())
                    .with_target(canon_dir.to_string_lossy().into_owned())
                    .with_next_step("Restore SKILL.md and rerun patmat install."),
                );
            } else if let Some(ref exp_root) = expected_root_canon {
                if &canon_dir != exp_root {
                    let managed_copied_skill = !is_symlink
                        && (cfg!(windows)
                            || manifest.is_some_and(|m| {
                                let skill_ids: &[&str] =
                                    if skill_dir == home.join(".agents/skills/pat-mat") {
                                        &["skill:codex", "skill:agy"]
                                    } else {
                                        &[]
                                    };
                                let own_id = format!("skill:{}", cli.bin);
                                let check_entry = |id: &str| {
                                    m.find_entry(id).is_some_and(|e| {
                                        e.kind == EntryKind::CopiedFile
                                            && crate::install::manifest::logical_paths_match(
                                                Path::new(&e.path),
                                                &skill_file,
                                            )
                                    })
                                };
                                check_entry(&own_id) || skill_ids.iter().any(|id| check_entry(id))
                            }));
                    if managed_copied_skill {
                        let expected_skill = exp_root.join("SKILL.md");
                        if files_identical(&expected_skill, &skill_file) {
                            checks.push(
                                DoctorCheck::new(
                                    DoctorLayer::Install,
                                    format!("skill_{}", cli.bin),
                                    CheckStatus::Pass,
                                    format!(
                                        "{} can read the skill (managed copy {})",
                                        cli.bin,
                                        skill_file.display()
                                    ),
                                )
                                .with_path(skill_file.to_string_lossy().into_owned())
                                .with_target(expected_skill.to_string_lossy().into_owned())
                                .with_version(VERSION),
                            );
                        } else {
                            checks.push(
                                DoctorCheck::new(
                                    DoctorLayer::Install,
                                    format!("skill_{}", cli.bin),
                                    CheckStatus::Warn,
                                    format!(
                                        "{}'s managed skill copy ({}) differs from {}",
                                        cli.bin,
                                        skill_file.display(),
                                        expected_skill.display()
                                    ),
                                )
                                .with_code("skill_outdated")
                                .with_reason("copied_skill_differs")
                                .with_path(skill_file.to_string_lossy().into_owned())
                                .with_target(expected_skill.to_string_lossy().into_owned())
                                .with_next_step(
                                    "Review local edits or rerun patmat install to refresh the managed SKILL.md copy.",
                                ),
                            );
                        }
                    } else {
                        let points_to_other_repo = canon_dir.join("scripts/patmat").is_file()
                            || canon_dir.join("bin/patmat.cmd").is_file();
                        let (code, reason, msg) = if points_to_other_repo {
                            (
                                "skill_source_conflict",
                                "points_to_other_checkout",
                                format!(
                                    "{}'s skill ({}) points to another pat-mat checkout {} ({}), expected {}",
                                    cli.bin,
                                    skill_dir.display(),
                                    canon_dir.display(),
                                    skill_ver.as_deref().unwrap_or("unknown"),
                                    exp_root.display()
                                ),
                            )
                        } else if !is_symlink {
                            (
                                "skill_degraded",
                                "copied_non_symlink",
                                format!(
                                    "{}'s skill ({}) is a standalone directory copy instead of a symlink to {}",
                                    cli.bin,
                                    skill_dir.display(),
                                    exp_root.display()
                                ),
                            )
                        } else {
                            (
                                "skill_source_conflict",
                                "points_to_other_directory",
                                format!(
                                    "{}'s skill ({}) points to {}, expected {}",
                                    cli.bin,
                                    skill_dir.display(),
                                    canon_dir.display(),
                                    exp_root.display()
                                ),
                            )
                        };
                        let mut chk = DoctorCheck::new(
                            DoctorLayer::Install,
                            format!("skill_{}", cli.bin),
                            CheckStatus::Warn,
                            msg,
                        )
                        .with_code(code)
                        .with_reason(reason)
                        .with_path(skill_dir.to_string_lossy().into_owned())
                        .with_target(canon_dir.to_string_lossy().into_owned())
                        .with_next_step(format!(
                            "Repoint {} to {} (or rerun patmat install after removing the old link).",
                            skill_dir.display(),
                            exp_root.display()
                        ));
                        if let Some(v) = skill_ver {
                            chk = chk.with_version(v);
                        }
                        checks.push(chk);
                    }
                } else {
                    let ver_suffix = skill_ver
                        .as_deref()
                        .map(|v| format!(" [version {v}]"))
                        .unwrap_or_default();
                    let mut chk = DoctorCheck::new(
                        DoctorLayer::Install,
                        format!("skill_{}", cli.bin),
                        CheckStatus::Pass,
                        format!(
                            "{} can read the skill ({} -> {}{ver_suffix})",
                            cli.bin,
                            skill_dir.display(),
                            canon_dir.display()
                        ),
                    )
                    .with_path(skill_file.to_string_lossy().into_owned())
                    .with_target(canon_dir.to_string_lossy().into_owned());
                    if let Some(v) = skill_ver {
                        chk = chk.with_version(v);
                    }
                    checks.push(chk);
                }
            } else {
                let mut chk = DoctorCheck::new(
                    DoctorLayer::Install,
                    format!("skill_{}", cli.bin),
                    CheckStatus::Pass,
                    format!(
                        "{} can read the skill ({} -> {})",
                        cli.bin,
                        skill_dir.display(),
                        canon_dir.display()
                    ),
                )
                .with_path(skill_file.to_string_lossy().into_owned())
                .with_target(canon_dir.to_string_lossy().into_owned());
                if let Some(v) = skill_ver {
                    chk = chk.with_version(v);
                }
                checks.push(chk);
            }
        } else {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    format!("skill_{}", cli.bin),
                    CheckStatus::Fail,
                    format!("{} cannot read the skill.", cli.bin),
                )
                .with_code("skill_missing")
                .with_path(skill_file.to_string_lossy().into_owned())
                .with_next_step("Run patmat install."),
            );
        }

        let instr = home.join(cli.instructions_rel);
        let instr_is_dangling = fs::symlink_metadata(&instr)
            .map(|m| m.file_type().is_symlink() && !instr.exists())
            .unwrap_or(false);
        let resolved_instr = fs::canonicalize(&instr).unwrap_or_else(|_| instr.clone());
        if instr_is_dangling {
            let raw_t = fs::read_link(&instr)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "<unreadable>".to_string());
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    format!("pointer_{}", cli.bin),
                    CheckStatus::Fail,
                    format!(
                        "{}'s global instructions {} is a broken symlink -> {}.",
                        cli.bin,
                        instr.display(),
                        raw_t
                    ),
                )
                .with_code("pointer_broken_link")
                .with_reason("dangling_symlink")
                .with_path(instr.to_string_lossy().into_owned())
                .with_target(raw_t)
                .with_next_step(format!(
                    "Fix broken symlink {} before running patmat install.",
                    instr.display()
                )),
            );
        } else {
            match fs::read(&instr) {
                Ok(raw_bytes) => match std::str::from_utf8(&raw_bytes) {
                    Err(e) => {
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                format!("pointer_{}", cli.bin),
                                CheckStatus::Fail,
                                format!(
                                    "{}'s global instructions {} is not valid UTF-8: {e}",
                                    cli.bin,
                                    instr.display()
                                ),
                            )
                            .with_code("config_parse_error")
                            .with_reason("invalid_utf8")
                            .with_path(instr.to_string_lossy().into_owned())
                            .with_target(resolved_instr.to_string_lossy().into_owned())
                            .with_next_step(format!("Fix non-UTF-8 bytes in {}.", instr.display())),
                        );
                    }
                    Ok(content) => {
                        let pinfo = inspect_pointer(content);
                        if pinfo.has_card_cmd && pinfo.is_current {
                            let mut chk = DoctorCheck::new(
                                DoctorLayer::Install,
                                format!("pointer_{}", cli.bin),
                                CheckStatus::Pass,
                                format!(
                                    "{}'s global instructions have the card pointer ({})",
                                    cli.bin,
                                    instr.display()
                                ),
                            )
                            .with_path(instr.to_string_lossy().into_owned())
                            .with_target(resolved_instr.to_string_lossy().into_owned());
                            if pinfo.has_heading {
                                chk = chk.with_version(VERSION);
                            }
                            checks.push(chk);
                        } else if pinfo.has_heading && !pinfo.has_card_cmd {
                            checks.push(
                                DoctorCheck::new(
                                    DoctorLayer::Install,
                                    format!("pointer_{}", cli.bin),
                                    CheckStatus::Fail,
                                    format!(
                                        "{}'s ## pat&mat section is degraded (missing `patmat card` instruction in {}).",
                                        cli.bin,
                                        instr.display()
                                    ),
                                )
                                .with_code("pointer_degraded")
                                .with_reason("missing_card_command")
                                .with_path(instr.to_string_lossy().into_owned())
                                .with_target(resolved_instr.to_string_lossy().into_owned())
                                .with_next_step("Run `patmat pointer` and restore the ## pat&mat section."),
                            );
                        } else if pinfo.has_card_cmd {
                            let ptr_id = format!("pointer:{}", cli.bin);
                            let user_modified = manifest
                                .and_then(|m| m.find_entry(&ptr_id))
                                .and_then(|e| e.section_sha256.as_deref())
                                .is_some_and(|rec| Some(rec) != pinfo.section_sha256.as_deref());
                            if user_modified {
                                checks.push(
                                    DoctorCheck::new(
                                        DoctorLayer::Install,
                                        format!("pointer_{}", cli.bin),
                                        CheckStatus::Warn,
                                        format!(
                                            "{}'s ## pat&mat card pointer was customized by user since install ({}).",
                                            cli.bin,
                                            instr.display()
                                        ),
                                    )
                                    .with_code("pointer_user_modified")
                                    .with_reason("modified_by_user_since_install")
                                    .with_path(instr.to_string_lossy().into_owned())
                                    .with_target(resolved_instr.to_string_lossy().into_owned())
                                    .with_next_step("Compare with `patmat pointer` if you want the latest canonical pointer."),
                                );
                            } else {
                                checks.push(
                                    DoctorCheck::new(
                                        DoctorLayer::Install,
                                        format!("pointer_{}", cli.bin),
                                        CheckStatus::Fail,
                                        format!(
                                            "{}'s card pointer is outdated ({}).",
                                            cli.bin,
                                            instr.display()
                                        ),
                                    )
                                    .with_code("pointer_outdated")
                                    .with_path(instr.to_string_lossy().into_owned())
                                    .with_target(resolved_instr.to_string_lossy().into_owned())
                                    .with_next_step("Run patmat install."),
                                );
                            }
                        } else {
                            checks.push(
                                DoctorCheck::new(
                                    DoctorLayer::Install,
                                    format!("pointer_{}", cli.bin),
                                    CheckStatus::Fail,
                                    format!(
                                        "{}'s global instructions lack the card pointer ({}).",
                                        cli.bin,
                                        instr.display()
                                    ),
                                )
                                .with_code("pointer_missing")
                                .with_path(instr.to_string_lossy().into_owned())
                                .with_target(resolved_instr.to_string_lossy().into_owned())
                                .with_next_step("Run patmat install."),
                            );
                        }
                    }
                },
                Err(_) => {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            format!("pointer_{}", cli.bin),
                            CheckStatus::Fail,
                            format!(
                                "{}'s global instructions lack the card pointer ({}).",
                                cli.bin,
                                instr.display()
                            ),
                        )
                        .with_code("pointer_missing")
                        .with_path(instr.to_string_lossy().into_owned())
                        .with_next_step("Run patmat install."),
                    );
                }
            }
        }

        if cli.bin == "agy" {
            let agy_set = home.join(".gemini/antigravity-cli/settings.json");
            let resolved_agy = fs::canonicalize(&agy_set).unwrap_or_else(|_| agy_set.clone());
            match fs::read_to_string(&agy_set) {
                Ok(content) => match inspect_agy_allows_patmat(&content) {
                    Ok(true) => {
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "agy_sandbox_allow",
                                CheckStatus::Pass,
                                "agy allows patmat outside its sandbox",
                            )
                            .with_path(agy_set.to_string_lossy().into_owned())
                            .with_target(resolved_agy.to_string_lossy().into_owned()),
                        );
                    }
                    Ok(false) => {
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "agy_sandbox_allow",
                                CheckStatus::Fail,
                                "agy lacks the command(patmat) allow rule.",
                            )
                            .with_code("agy_allow_missing")
                            .with_path(agy_set.to_string_lossy().into_owned())
                            .with_target(resolved_agy.to_string_lossy().into_owned())
                            .with_next_step("Run patmat install."),
                        );
                    }
                    Err(pe) => {
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "agy_sandbox_allow",
                                CheckStatus::Fail,
                                format!(
                                    "agy settings {} failed JSON parse: {pe}",
                                    agy_set.display()
                                ),
                            )
                            .with_code("config_parse_error")
                            .with_reason("invalid_json")
                            .with_path(agy_set.to_string_lossy().into_owned())
                            .with_target(resolved_agy.to_string_lossy().into_owned())
                            .with_next_step(format!(
                                "Fix JSON syntax in {} before running patmat install.",
                                agy_set.display()
                            )),
                        );
                    }
                },
                Err(_) => {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            "agy_sandbox_allow",
                            CheckStatus::Fail,
                            "agy lacks the command(patmat) allow rule.",
                        )
                        .with_code("agy_allow_missing")
                        .with_path(agy_set.to_string_lossy().into_owned())
                        .with_next_step("Run patmat install."),
                    );
                }
            }
        }

        if cli.bin == "codex" {
            let cxcfg = home.join(".codex/config.toml");
            match fs::read_to_string(&cxcfg) {
                Ok(content) => match inspect_codex_mcp(&content) {
                    Err(pe) => {
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "mcp_codex",
                                CheckStatus::Fail,
                                format!("codex config {} failed TOML parse: {pe}", cxcfg.display()),
                            )
                            .with_code("config_parse_error")
                            .with_reason("invalid_toml")
                            .with_path(cxcfg.to_string_lossy().into_owned())
                            .with_next_step(format!(
                                "Fix TOML syntax in {} before running patmat install.",
                                cxcfg.display()
                            )),
                        );
                    }
                    Ok(info) if !info.present => {
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "mcp_codex",
                                CheckStatus::Fail,
                                "codex lacks the patmat MCP server.",
                            )
                            .with_code("codex_mcp_missing")
                            .with_path(cxcfg.to_string_lossy().into_owned())
                            .with_next_step("Run patmat install."),
                        );
                    }
                    Ok(info) => {
                        let cmd_raw = info.command.clone().unwrap_or_default();
                        let resolved_cmd = if cmd_raw.is_empty() {
                            None
                        } else if Path::new(&cmd_raw).is_absolute() {
                            Some(PathBuf::from(&cmd_raw))
                        } else {
                            find_on_path(path_env, &cmd_raw)
                        };
                        let cmd_exec = resolved_cmd.as_deref().is_some_and(is_executable_file);
                        let cmd_canon = resolved_cmd
                            .as_deref()
                            .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
                        let cmd_ver = cmd_canon.as_deref().and_then(read_version_for_source_path);
                        let target_str = cmd_canon
                            .as_ref()
                            .map(|p| p.to_string_lossy().into_owned())
                            .or_else(|| (!cmd_raw.is_empty()).then_some(cmd_raw.clone()));

                        let missing_hc = info.missing_env_vars.iter().any(|v| v.starts_with("HC_"));
                        let missing_herdr = info
                            .missing_env_vars
                            .iter()
                            .any(|v| v.starts_with("HERDR_"));
                        let bad_args = !info
                            .args
                            .as_ref()
                            .is_some_and(|a| a.iter().any(|s| s == "mcp"));

                        if missing_hc {
                            let mut chk = DoctorCheck::new(
                                DoctorLayer::Install,
                                "mcp_codex",
                                CheckStatus::Fail,
                                format!(
                                    "codex's [mcp_servers.patmat] lacks HC_TERMINAL_ID / HC_TERMINAL_SOCKET / HC_SCOPE in env_vars (missing: {}; {}).",
                                    info.missing_env_vars.join(", "),
                                    cxcfg.display()
                                ),
                            )
                            .with_code("codex_mcp_outdated")
                            .with_reason("missing_hc_env_vars")
                            .with_path(cxcfg.to_string_lossy().into_owned())
                            .with_next_step("Run patmat install to update [mcp_servers.patmat].");
                            if let Some(t) = target_str {
                                chk = chk.with_target(t);
                            }
                            if let Some(v) = cmd_ver {
                                chk = chk.with_version(v);
                            }
                            checks.push(chk);
                        } else if missing_herdr {
                            let mut chk = DoctorCheck::new(
                                DoctorLayer::Install,
                                "mcp_codex",
                                CheckStatus::Fail,
                                format!(
                                    "codex's [mcp_servers.patmat] is degraded: missing {} in env_vars ({}).",
                                    info.missing_env_vars.join(", "),
                                    cxcfg.display()
                                ),
                            )
                            .with_code("codex_mcp_degraded")
                            .with_reason("missing_herdr_env_vars")
                            .with_path(cxcfg.to_string_lossy().into_owned())
                            .with_next_step("Run patmat install to restore required env_vars.");
                            if let Some(t) = target_str {
                                chk = chk.with_target(t);
                            }
                            if let Some(v) = cmd_ver {
                                chk = chk.with_version(v);
                            }
                            checks.push(chk);
                        } else if bad_args {
                            let mut chk = DoctorCheck::new(
                                DoctorLayer::Install,
                                "mcp_codex",
                                CheckStatus::Fail,
                                format!(
                                    "codex's [mcp_servers.patmat] is degraded: args does not include \"mcp\" ({}).",
                                    cxcfg.display()
                                ),
                            )
                            .with_code("codex_mcp_degraded")
                            .with_reason("invalid_mcp_args")
                            .with_path(cxcfg.to_string_lossy().into_owned())
                            .with_next_step("Set args = [\"mcp\"] under [mcp_servers.patmat].");
                            if let Some(t) = target_str {
                                chk = chk.with_target(t);
                            }
                            checks.push(chk);
                        } else if !cmd_exec {
                            let mut chk = DoctorCheck::new(
                                DoctorLayer::Install,
                                "mcp_codex",
                                CheckStatus::Warn,
                                format!(
                                    "codex has [mcp_servers.patmat], but command '{}' is missing or not executable ({}).",
                                    cmd_raw,
                                    cxcfg.display()
                                ),
                            )
                            .with_code("mcp_command_missing")
                            .with_reason("command_not_found")
                            .with_path(cxcfg.to_string_lossy().into_owned())
                            .with_next_step("Update command under [mcp_servers.patmat] or rerun patmat install.");
                            if let Some(t) = target_str {
                                chk = chk.with_target(t);
                            }
                            checks.push(chk);
                        } else if let Some(exp) = expected_shim_canon
                            .as_ref()
                            .filter(|e| cmd_canon.as_ref() != Some(*e))
                        {
                            let actual_s = target_str.clone().unwrap_or_default();
                            let mut chk = DoctorCheck::new(
                                DoctorLayer::Install,
                                "mcp_codex",
                                CheckStatus::Warn,
                                format!(
                                    "codex's [mcp_servers.patmat] points to {} ({}), conflicting with active checkout {}.",
                                    actual_s,
                                    cmd_ver.as_deref().unwrap_or("unknown"),
                                    exp.display()
                                ),
                            )
                            .with_code("mcp_source_conflict")
                            .with_reason("points_to_other_checkout")
                            .with_path(cxcfg.to_string_lossy().into_owned())
                            .with_target(actual_s)
                            .with_next_step("Update [mcp_servers.patmat].command to point to the active patmat installation.");
                            if let Some(v) = cmd_ver {
                                chk = chk.with_version(v);
                            }
                            checks.push(chk);
                        } else {
                            let ver_suffix = cmd_ver
                                .as_deref()
                                .map(|v| format!(" [version {v}]"))
                                .unwrap_or_default();
                            let src_suffix = target_str
                                .as_deref()
                                .map(|t| format!(" -> {t}"))
                                .unwrap_or_default();
                            let mut chk = DoctorCheck::new(
                                DoctorLayer::Install,
                                "mcp_codex",
                                CheckStatus::Pass,
                                format!("codex has the patmat MCP server{src_suffix}{ver_suffix}"),
                            )
                            .with_path(cxcfg.to_string_lossy().into_owned());
                            if let Some(t) = target_str {
                                chk = chk.with_target(t);
                            }
                            if let Some(v) = cmd_ver {
                                chk = chk.with_version(v);
                            }
                            checks.push(chk);
                        }
                    }
                },
                Err(_) => {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            "mcp_codex",
                            CheckStatus::Fail,
                            "codex lacks the patmat MCP server.",
                        )
                        .with_code("codex_mcp_missing")
                        .with_path(cxcfg.to_string_lossy().into_owned())
                        .with_next_step("Run patmat install."),
                    );
                }
            }
        }
    }

    // Ownership manifest & PATMAT_REF diagnostics (only emitted when manifest exists, is corrupt, or PATMAT_REF is set)
    let env_ref = std::env::var("PATMAT_REF").ok().filter(|s| !s.is_empty());
    match &install_state_dir_res {
        Err(err) => {
            let mut chk = DoctorCheck::new(
                DoctorLayer::Install,
                "install_manifest",
                CheckStatus::Fail,
                err.message.clone(),
            )
            .with_code("invalid_argument")
            .with_reason("invalid_install_state_dir");
            if let Some(ref ns) = err.next_step {
                chk = chk.with_next_step(ns.clone());
            }
            checks.push(chk);
        }
        Ok(install_state_dir) => {
            let manifest_path = InstallManifest::manifest_path(install_state_dir);
            match &manifest_res {
                Err(err_msg) => {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            "install_manifest",
                            CheckStatus::Warn,
                            format!("ownership manifest is invalid: {err_msg}"),
                        )
                        .with_code("manifest_corrupt")
                        .with_reason("invalid_manifest")
                        .with_path(manifest_path.to_string_lossy().into_owned())
                        .with_next_step("Inspect or remove the corrupted install-manifest.json and rerun patmat install."),
                    );
                }
                Ok(Some(m)) => {
                    let m_root_canon = fs::canonicalize(&m.repo_root)
                        .unwrap_or_else(|_| PathBuf::from(&m.repo_root));
                    let checkout_mismatch = expected_root_canon
                        .as_ref()
                        .is_some_and(|exp| exp != &m_root_canon);
                    let version_mismatch = m.patmat_version != VERSION;
                    let active_ref = env_ref.as_deref().or(m.pinned_ref.as_deref());
                    let ref_mismatch = match (active_ref, repo_root) {
                        (Some(pref), Some(root)) => {
                            let head = read_git_state_readonly(root).commit;
                            let resolved = resolve_git_ref_readonly(root, pref);
                            matches!((head.as_deref(), resolved.as_deref()), (Some(h), Some(r)) if h != r)
                        }
                        _ => false,
                    };
                    if checkout_mismatch {
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "install_manifest",
                                CheckStatus::Warn,
                                format!(
                                    "ownership manifest records checkout {} (v{}), differing from current checkout {}.",
                                    m.repo_root,
                                    m.patmat_version,
                                    repo_root.map(|r| r.display().to_string()).unwrap_or_else(|| "unknown".to_string())
                                ),
                            )
                            .with_code("source_conflict")
                            .with_reason("manifest_checkout_mismatch")
                            .with_path(manifest_path.to_string_lossy().into_owned())
                            .with_target(m.repo_root.clone())
                            .with_version(m.patmat_version.clone())
                            .with_next_step("Run patmat install from the intended checkout to realign ownership."),
                        );
                    } else if ref_mismatch {
                        let pref = active_ref.unwrap_or("");
                        let ver_note = if version_mismatch {
                            format!("; running v{VERSION}")
                        } else {
                            String::new()
                        };
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "install_manifest",
                                CheckStatus::Warn,
                                format!(
                                    "checkout HEAD does not match pinned PATMAT_REF={pref} (manifest v{}{ver_note}, {} tracked entries).",
                                    m.patmat_version,
                                    m.entries.len()
                                ),
                            )
                            .with_code("ref_mismatch")
                            .with_reason("pinned_ref_drift")
                            .with_path(manifest_path.to_string_lossy().into_owned())
                            .with_target(m.repo_root.clone())
                            .with_version(m.patmat_version.clone())
                            .with_next_step(format!("Switch checkout to {pref} or unset PATMAT_REF.")),
                        );
                    } else if version_mismatch {
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "install_manifest",
                                CheckStatus::Warn,
                                format!(
                                    "ownership manifest records version v{} for checkout {}, differing from running patmat v{} ({} tracked entries).",
                                    m.patmat_version,
                                    m.repo_root,
                                    VERSION,
                                    m.entries.len()
                                ),
                            )
                            .with_code("source_conflict")
                            .with_reason("manifest_version_mismatch")
                            .with_path(manifest_path.to_string_lossy().into_owned())
                            .with_target(m.repo_root.clone())
                            .with_version(m.patmat_version.clone())
                            .with_next_step(
                                "Run patmat install to realign installed files and ownership manifest with the current version.",
                            ),
                        );
                    } else {
                        let ref_note = active_ref.map(|r| format!(", ref={r}")).unwrap_or_default();
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "install_manifest",
                                CheckStatus::Pass,
                                format!(
                                    "ownership manifest tracks {} object(s) from {} (v{}{ref_note})",
                                    m.entries.len(),
                                    m.repo_root,
                                    m.patmat_version
                                ),
                            )
                            .with_path(manifest_path.to_string_lossy().into_owned())
                            .with_target(m.repo_root.clone())
                            .with_version(m.patmat_version.clone()),
                        );
                    }
                }
                Ok(None) => {
                    if let (Some(pref), Some(root)) = (env_ref.as_deref(), repo_root) {
                        let head = read_git_state_readonly(root).commit;
                        let resolved = resolve_git_ref_readonly(root, pref);
                        if let (Some(h), Some(r)) = (head.as_deref(), resolved.as_deref()) {
                            if h != r {
                                checks.push(
                                    DoctorCheck::new(
                                        DoctorLayer::Install,
                                        "patmat_ref",
                                        CheckStatus::Warn,
                                        format!(
                                            "PATMAT_REF={pref} resolves to {r}, while checkout HEAD is {h}."
                                        ),
                                    )
                                    .with_code("ref_mismatch")
                                    .with_reason("pinned_ref_drift")
                                    .with_path(root.to_string_lossy().into_owned())
                                    .with_version(h.to_string())
                                    .with_next_step(format!(
                                        "Check out {pref} or run install.sh with PATMAT_REF={pref}."
                                    )),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // Optional manual-setup CLI notes (preserving baseline hints; Kimi probes common install dirs & aliases)
    for extra in ["kimi", "gemini"] {
        if let Some(bin) = find_cli_binary(cli_exec_env, path_env, extra) {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    format!("cli_{extra}"),
                    CheckStatus::NotApplicable,
                    format!(
                        "{extra}: symlink this skill into its global skill dir and append 'patmat pointer' to its global instruction file"
                    ),
                )
                .with_path(bin.to_string_lossy().into_owned()),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_local_versions(
    checks: &mut Vec<DoctorCheck>,
    path_env: &str,
    cli_exec_env: &HostExecEnv,
    home: &Path,
    shim_path: Option<&Path>,
    herdr_bin: Option<&Path>,
    hc_bin: Option<&Path>,
    mock_state: Option<&str>,
    test_mode: bool,
    prod_runtime_isolated: bool,
) {
    // Shim vs Rust binary version check
    let shim_ver = shim_path.and_then(read_shim_version);
    match shim_ver {
        Some(ref sv) if sv != VERSION => {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Version,
                    "patmat",
                    CheckStatus::Fail,
                    format!(
                        "patmat version mismatch: shim is {sv}, patmat-rs binary is {VERSION}."
                    ),
                )
                .with_code("version_mismatch")
                .with_version(VERSION)
                .with_compatibility(CompatStatus::Unsupported)
                .with_next_step("Run patmat install to rebuild patmat-rs matching scripts/patmat."),
            );
        }
        _ => {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Version,
                    "patmat",
                    CheckStatus::Pass,
                    format!("patmat {VERSION}"),
                )
                .with_version(VERSION)
                .with_compatibility(CompatStatus::Verified),
            );
        }
    }

    // Host versions compared against static Phase 1 tested-version baselines (F14, Q26).
    if let Some(herdr) = herdr_bin {
        let ver = run_probe_cmd(herdr, &["--version"], path_env, home, mock_state)
            .map(|s| first_non_empty_line(&s))
            .filter(|s| !s.is_empty());
        checks.push(evaluate_component_version(
            "herdr",
            ver.as_deref(),
            Some(herdr.to_string_lossy().into_owned()),
        ));
    } else {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Version,
                "herdr",
                CheckStatus::NotApplicable,
                "herdr is not installed.",
            )
            .with_compatibility(CompatStatus::Unknown),
        );
    }

    if let Some(hc) = hc_bin {
        let ver = run_probe_cmd(hc, &["--version"], path_env, home, mock_state)
            .map(|s| first_non_empty_line(&s))
            .filter(|s| !s.is_empty());
        checks.push(evaluate_component_version(
            "hc",
            ver.as_deref(),
            Some(hc.to_string_lossy().into_owned()),
        ));
    } else {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Version,
                "hc",
                CheckStatus::NotApplicable,
                "hc (Herdr app backend) is not installed.",
            )
            .with_compatibility(CompatStatus::Unknown),
        );
    }

    // Herdr.app GUI version is tracked separately from the `hc` backend (F14).
    if let Some(app_path) = resolve_herdr_app_bundle(home, test_mode, prod_runtime_isolated) {
        let ver = read_bundle_plist_version(&app_path, path_env, home, mock_state);
        checks.push(evaluate_component_version(
            "herdr_app",
            ver.as_deref(),
            Some(app_path.to_string_lossy().into_owned()),
        ));
    } else {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Version,
                "herdr_app",
                CheckStatus::NotApplicable,
                "Herdr.app GUI is not installed.",
            )
            .with_compatibility(CompatStatus::Unknown),
        );
    }

    // Installed CLI client versions (ONLY local `--version` metadata; NEVER invokes paid models).
    for cli in ["claude", "codex", "grok", "agy", "dsh", "kimi", "gemini"] {
        let Some(bin) = find_cli_binary(cli_exec_env, path_env, cli) else {
            continue;
        };
        let bin_str = bin.to_string_lossy().into_owned();
        let probe_path = if cli == "kimi" {
            cli_exec_env.path.as_str()
        } else {
            path_env
        };
        let ver = run_probe_cmd(&bin, &["--version"], probe_path, home, mock_state)
            .map(|s| first_non_empty_line(&s))
            .filter(|s| !s.is_empty());
        if cli == "dsh" {
            // Separate ordinary `spawn dsh` / pane-input (`unsupported`) from the daemon-held
            // ACP selftest adapter (`dsh_acp`, compared against tested `0.2.2-rc.5`).
            checks.push(evaluate_component_version(
                "dsh",
                ver.as_deref(),
                Some(bin_str.clone()),
            ));
            checks.push(evaluate_component_version(
                "dsh_acp",
                ver.as_deref(),
                Some(bin_str),
            ));
        } else {
            checks.push(evaluate_component_version(
                cli,
                ver.as_deref(),
                Some(bin_str),
            ));
        }
    }
}

fn check_daemon_version(checks: &mut Vec<DoctorCheck>, dr: &DoctorDaemonResult) {
    if dr.proto != PROTO_VERSION {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Version,
                "daemon",
                CheckStatus::Fail,
                format!(
                    "daemon protocol mismatch: client protocol {PROTO_VERSION}, daemon protocol {}.",
                    dr.proto
                ),
            )
            .with_code("protocol_mismatch")
            .with_version(dr.daemon_version.clone())
            .with_compatibility(CompatStatus::Unsupported)
            .with_next_step("Run patmat daemon restart with the matching installation."),
        );
    } else if dr.daemon_version != VERSION {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Version,
                "daemon",
                CheckStatus::Warn,
                format!(
                    "running daemon version {} differs from client version {VERSION} (protocol v{} compatible).",
                    dr.daemon_version, dr.proto
                ),
            )
            .with_code("version_mismatch")
            .with_version(dr.daemon_version.clone())
            .with_compatibility(CompatStatus::Unverified)
            .with_next_step("Run patmat daemon restart to align the daemon binary with the CLI."),
        );
    } else {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Version,
                "daemon",
                CheckStatus::Pass,
                format!(
                    "daemon {} (proto v{}, schema v{})",
                    dr.daemon_version, dr.proto, dr.schema_version
                ),
            )
            .with_version(dr.daemon_version.clone())
            .with_compatibility(CompatStatus::Verified),
        );
    }
}

fn check_daemon_layer(
    checks: &mut Vec<DoctorCheck>,
    paths_res: &Result<RuntimePaths, PatmatError>,
    caller_claims: Option<&CallerClaims>,
    no_start: bool,
    client_kind: ClientKind,
    prod_runtime_isolated: bool,
) -> Option<DoctorDaemonPayload> {
    if prod_runtime_isolated {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Daemon,
                "daemon",
                CheckStatus::Unknown,
                "Production daemon inspection skipped under --no-start because PATMAT_TEST_MODE=1 was requested on a binary built without test-support.",
            )
            .with_code("test_mode_isolated")
            .with_reason("production_daemon_isolated")
            .with_wakes_service(false),
        );
        return None;
    }

    let paths = match paths_res {
        Ok(p) => p,
        Err(err) => {
            let norm = err.clone().normalized();
            let mut c = DoctorCheck::new(
                DoctorLayer::Daemon,
                "paths",
                CheckStatus::Fail,
                norm.message,
            )
            .with_code(norm.code.as_str());
            if let Some(next) = norm.next_step {
                c = c.with_next_step(next);
            }
            checks.push(c);
            return None;
        }
    };

    // Passive read-only ownership/permission/symlink validation before touching any socket.
    if let Err(err) = inspect_runtime_paths_readonly(paths) {
        let norm = err.normalized();
        let mut c = DoctorCheck::new(
            DoctorLayer::Daemon,
            "socket",
            CheckStatus::Fail,
            norm.message,
        )
        .with_code(norm.code.as_str())
        .with_path(paths.socket_path.to_string_lossy().into_owned())
        .with_wakes_service(false);
        if let Some(next) = norm.next_step {
            c = c.with_next_step(next);
        }
        checks.push(c);
        return None;
    }

    let state_rec = ServiceStateStore::load_readonly(paths).ok().flatten();
    let preserved_handles = ExecutionReattachRegistry::count_surviving_readonly(paths);

    let client_res = if no_start {
        if !paths.socket_path.exists() {
            let (msg, next) =
                describe_stopped_daemon(paths, state_rec.as_ref(), preserved_handles, false);
            checks.push(
                DoctorCheck::new(DoctorLayer::Daemon, "daemon", CheckStatus::Warn, msg)
                    .with_code("daemon_stopped")
                    .with_path(paths.socket_path.to_string_lossy().into_owned())
                    .with_wakes_service(false)
                    .with_next_step(next),
            );
            append_passive_service_checks(checks, paths, None, state_rec.as_ref());
            return None;
        }
        // Socket exists: try connecting without auto-starting.
        match crate::sys::LocalIpcStream::connect(&paths.socket_path) {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                let (msg, next) =
                    describe_stopped_daemon(paths, state_rec.as_ref(), preserved_handles, true);
                checks.push(
                    DoctorCheck::new(DoctorLayer::Daemon, "daemon", CheckStatus::Warn, msg)
                        .with_code("daemon_stopped")
                        .with_path(paths.socket_path.to_string_lossy().into_owned())
                        .with_wakes_service(false)
                        .with_next_step(next),
                );
                append_passive_service_checks(checks, paths, None, state_rec.as_ref());
                return None;
            }
            _ => DaemonClient::connect_existing(paths, client_kind),
        }
    } else {
        DaemonClient::connect_or_start(paths, client_kind)
    };

    let mut client = match client_res {
        Ok(c) => c,
        Err(err) => {
            let norm = err.normalized();
            let mut c = DoctorCheck::new(
                DoctorLayer::Daemon,
                "daemon",
                CheckStatus::Fail,
                norm.message,
            )
            .with_code(norm.code.as_str())
            .with_path(paths.socket_path.to_string_lossy().into_owned())
            .with_wakes_service(!no_start);
            if let Some(next) = norm.next_step {
                c = c.with_next_step(next);
            }
            checks.push(c);
            append_passive_service_checks(checks, paths, None, state_rec.as_ref());
            return None;
        }
    };

    let params = DoctorParams {
        caller: caller_claims.cloned(),
        no_start,
    };
    let payload: DoctorDaemonPayload = match client.call("doctor", &params) {
        Ok(r) => r,
        Err(err) => {
            let norm = err.normalized();
            let mut c = DoctorCheck::new(
                DoctorLayer::Daemon,
                "daemon",
                CheckStatus::Fail,
                format!("daemon doctor RPC failed: {}", norm.message),
            )
            .with_code(norm.code.as_str())
            .with_path(paths.socket_path.to_string_lossy().into_owned())
            .with_wakes_service(!no_start);
            if let Some(next) = norm.next_step {
                c = c.with_next_step(next);
            }
            checks.push(c);
            append_passive_service_checks(checks, paths, None, state_rec.as_ref());
            return None;
        }
    };
    let dr = &payload.base;

    let uptime_part = dr
        .uptime_ms
        .map(|ms| format!(" uptime={}", format_uptime_compact(ms)))
        .unwrap_or_default();
    let mode_part = dr
        .start_mode
        .map(|m| format!(" mode={}", m.as_str()))
        .unwrap_or_default();
    let gen_part = dr
        .generation
        .map(|g| format!(" gen={g}"))
        .unwrap_or_default();
    checks.push(
        DoctorCheck::new(
            DoctorLayer::Daemon,
            "daemon",
            CheckStatus::Pass,
            format!(
                "patmat daemon running: id={} pid={} proto={} schema={}{uptime_part}{gen_part}{mode_part} socket={}",
                dr.daemon_id, dr.pid, dr.proto, dr.schema_version, dr.socket
            ),
        )
        .with_version(dr.daemon_version.clone())
        .with_path(dr.socket.clone())
        .with_wakes_service(!no_start),
    );
    append_passive_service_checks(checks, paths, Some(dr), state_rec.as_ref());

    // Distinct presentation of SQL query failures vs `delivery_unknown` records vs clean 0 rows
    // (Issue #12 AC1, Q17, P2 risk #2).
    if let Some(ref sql_err) = payload.delivery_query_error {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Daemon,
                "delivery_state",
                CheckStatus::Fail,
                format!(
                    "Failed to query delivery/notification state from daemon SQLite store: {sql_err}"
                ),
            )
            .with_code("store_query_failed")
            .with_reason("sqlite_query_error")
            .with_delivery(DeliveryCertainty::Unknown)
            .with_next_step(
                "Inspect daemon SQLite store integrity and daemon logs; delivery status cannot be confirmed.",
            ),
        );
    } else if dr.delivery_summary.unknown_deliveries > 0
        || dr.delivery_summary.unknown_notifications > 0
    {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Daemon,
                "delivery_state",
                CheckStatus::Warn,
                format!(
                    "Unconfirmed delivery outcomes in store: {} unknown delivery(s), {} unknown notification(s).",
                    dr.delivery_summary.unknown_deliveries,
                    dr.delivery_summary.unknown_notifications
                ),
            )
            .with_code("delivery_unknown")
            .with_delivery(DeliveryCertainty::Unknown)
            .with_next_step(DeliveryCertainty::Unknown.guidance()),
        );
    } else {
        checks.push(DoctorCheck::new(
            DoctorLayer::Daemon,
            "delivery_state",
            CheckStatus::Pass,
            "no unconfirmed (delivery_unknown) records in daemon store",
        ));
    }

    Some(payload)
}

fn describe_stopped_daemon(
    paths: &RuntimePaths,
    state_rec: Option<&ServiceLifecycleRecord>,
    preserved_handles: usize,
    stale_socket: bool,
) -> (String, String) {
    let handles_note = if preserved_handles > 0 {
        format!("; {preserved_handles} independent execution handle(s) preserved")
    } else {
        String::new()
    };
    let ver_note = state_rec
        .and_then(|r| r.version.as_deref())
        .map(|v| format!("; last version {v}"))
        .unwrap_or_default();

    if state_rec.is_some_and(|r| r.paused_by_manual_stop) {
        (
            format!(
                "patmat daemon is stopped (paused by manual `daemon stop`; service manager will not auto-relaunch{ver_note}{handles_note}; not started because --no-start was set; socket {}).",
                paths.socket_path.display()
            ),
            "Run `patmat daemon start`, any active `patmat` command, or re-login to resume scheduling; passive checks never wake the service.".to_string(),
        )
    } else if stale_socket || state_rec.is_some_and(|r| r.state == ServiceRunState::Running) {
        (
            format!(
                "patmat daemon is not running (unclean exit / stale socket at {}{ver_note}{handles_note}; not started because --no-start was set).",
                paths.socket_path.display()
            ),
            "Run `patmat daemon start` or `patmat doctor` (without --no-start) to recover the stale socket.".to_string(),
        )
    } else {
        (
            format!(
                "patmat daemon is not running (not started because --no-start was set{ver_note}{handles_note}; socket {}).",
                paths.socket_path.display()
            ),
            "Run `patmat daemon start` or `patmat doctor` (without --no-start) to start the daemon."
                .to_string(),
        )
    }
}

fn append_passive_service_checks(
    checks: &mut Vec<DoctorCheck>,
    paths: &RuntimePaths,
    live_daemon: Option<&DoctorDaemonResult>,
    state_rec: Option<&ServiceLifecycleRecord>,
) {
    let login = probe_login_autostart_readonly(paths);
    let (login_status, login_code) = match login.state {
        LoginItemState::Enabled => (CheckStatus::Pass, None),
        LoginItemState::NotInstalled | LoginItemState::Unmanaged => (
            CheckStatus::NotApplicable,
            Some("login_autostart_not_installed"),
        ),
        LoginItemState::Disabled => (CheckStatus::Warn, Some("login_autostart_disabled")),
        LoginItemState::Degraded => (CheckStatus::Warn, Some("login_autostart_degraded")),
    };
    let mut login_chk = DoctorCheck::new(
        DoctorLayer::Daemon,
        "login_autostart",
        login_status,
        login.summary,
    )
    .with_wakes_service(false);
    if let Some(code) = login_code {
        login_chk = login_chk.with_code(code);
    }
    if let Some(unit) = login.unit_path {
        login_chk = login_chk.with_path(unit);
    }
    if let Some(next) = login.next_step {
        login_chk = login_chk.with_next_step(next);
    }
    checks.push(login_chk);

    let last_error = live_daemon
        .and_then(|d| d.last_error.clone())
        .or_else(|| read_last_daemon_error_readonly(paths, state_rec));
    if let Some(le) = last_error {
        let mut err_chk = DoctorCheck::new(
            DoctorLayer::Daemon,
            "last_error",
            CheckStatus::Warn,
            format!("Last daemon error ({}): {}", le.code, le.summary),
        )
        .with_code(le.code)
        .with_wakes_service(false);
        if let Some(next) = le.next_step {
            err_chk = err_chk.with_next_step(next);
        }
        checks.push(err_chk);
    } else {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Daemon,
                "last_error",
                CheckStatus::Pass,
                "no recent daemon errors recorded",
            )
            .with_wakes_service(false),
        );
    }

    // Three-state (`Missing` / `Loaded` / `LoadFailed`) read-only gate diagnosis shared with
    // `patmat daemon status` / `resume-queue` (FIX-29): never swallow load errors.
    let gate_state = QueueGateDiskState::load_readonly(&paths.state_dir, paths.uid);
    if let Some(reason) = gate_state.load_error() {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Daemon,
                "queue_resume_gate",
                CheckStatus::Fail,
                format!(
                    "queue-resume-gate.json failed to load; old queued work and pending notifications stay paused (fail-closed): {reason}"
                ),
            )
            .with_code("queue_resume_gate_load_failed")
            .with_path(
                QueueResumeGateStore::path_in(&paths.state_dir)
                    .to_string_lossy()
                    .into_owned(),
            )
            .with_wakes_service(false)
            .with_next_step(queue_gate_load_failed_remediation(&paths.state_dir, reason)),
        );
        return;
    }
    let queue_gate = gate_state.record();
    let paused = live_daemon
        .and_then(|d| d.queue_paused_pending_confirm)
        .unwrap_or_else(|| gate_state.is_paused());
    if paused {
        let pending = queue_gate
            .map(|g| {
                format!(
                    " (queued={}, delivery_unknown={}, pending_notifications={})",
                    g.pending_snapshot.queued_count,
                    g.pending_snapshot.delivery_unknown_count,
                    g.pending_notification_count
                        .map_or_else(|| "unknown".to_string(), |n| n.to_string())
                )
            })
            .unwrap_or_default();
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Daemon,
                "queue_resume_gate",
                CheckStatus::Warn,
                format!(
                    "Old queued work is paused after uninstall/reinstall{pending}; confirmed-unsent items await explicit user confirmation and delivery_unknown items stay isolated."
                ),
            )
            .with_code("queue_paused_pending_confirm")
            .with_wakes_service(false)
            .with_next_step(
                "Inspect pending items with `patmat daemon resume-queue --dry-run`, then confirm with `patmat daemon resume-queue --confirm`; delivery_unknown items still require `patmat manage resolve-delivery`.",
            ),
        );
    }
}

fn inspect_runtime_paths_readonly(paths: &RuntimePaths) -> Result<(), PatmatError> {
    for dir in [&paths.state_dir, &paths.runtime_dir] {
        if let Ok(meta) = fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() {
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("refusing symlinked directory {}", dir.display()),
                )
                .with_stage("daemon")
                .with_next_step(format!(
                    "Remove symlink {} and rerun patmat doctor.",
                    dir.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(PatmatError::new(
                    ErrorCode::DaemonUnavailable,
                    format!("path {} exists and is not a directory", dir.display()),
                )
                .with_stage("daemon"));
            }
            #[cfg(unix)]
            {
                if meta.uid() != paths.uid {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "directory {} is owned by uid {}, expected {}",
                            dir.display(),
                            meta.uid(),
                            paths.uid
                        ),
                    )
                    .with_stage("daemon"));
                }
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o077) != 0 {
                    return Err(PatmatError::new(
                        ErrorCode::AuthDenied,
                        format!(
                            "directory {} has unsafe permissions {:04o}; expected 0700",
                            dir.display(),
                            mode
                        ),
                    )
                    .with_stage("daemon")
                    .with_next_step(format!("Run chmod 0700 \"{}\".", dir.display())));
                }
            }
            #[cfg(windows)]
            patmat::sys_windows::verify_owner_only_path(dir, "daemon")?;
        }
    }

    if let Ok(meta) = fs::symlink_metadata(&paths.socket_path) {
        if meta.file_type().is_symlink() {
            return Err(PatmatError::new(
                ErrorCode::DaemonUnavailable,
                format!(
                    "refusing symlinked socket path {}",
                    paths.socket_path.display()
                ),
            )
            .with_stage("daemon"));
        }
        #[cfg(unix)]
        if meta.uid() != paths.uid {
            return Err(PatmatError::new(
                ErrorCode::AuthDenied,
                format!(
                    "socket {} is owned by uid {}, expected {}",
                    paths.socket_path.display(),
                    meta.uid(),
                    paths.uid
                ),
            )
            .with_stage("daemon"));
        }
        #[cfg(windows)]
        patmat::sys_windows::verify_owner_only_path(&paths.socket_path, "daemon")?;
    }

    Ok(())
}

fn check_host_fallback(
    checks: &mut Vec<DoctorCheck>,
    herdr_bin: Option<&Path>,
    hc_bin: Option<&Path>,
    no_start: bool,
) {
    for (name, bin_opt) in [("herdr", herdr_bin), ("hc", hc_bin)] {
        let Some(bin) = bin_opt else {
            checks.push(DoctorCheck::new(
                DoctorLayer::Host,
                name,
                CheckStatus::NotApplicable,
                format!("{name} is not installed."),
            ));
            continue;
        };
        if no_start {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Host,
                    name,
                    CheckStatus::Unknown,
                    format!(
                        "{name} is installed; live connectivity skipped under --no-start to avoid waking host services."
                    ),
                )
                .with_path(bin.to_string_lossy().into_owned())
                .with_reason("would_start_service")
                .with_wakes_service(false)
                .with_next_step(format!(
                    "Run patmat doctor (without --no-start) to check live {name} connectivity."
                )),
            );
        } else {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Host,
                    name,
                    CheckStatus::Unknown,
                    format!(
                        "{name} live connectivity could not be checked because the patmat daemon is unreachable."
                    ),
                )
                .with_code("daemon_unavailable")
                .with_path(bin.to_string_lossy().into_owned())
                .with_next_step(
                    "Fix daemon connectivity first (patmat daemon run), then rerun patmat doctor.",
                ),
            );
        }
    }
}

fn check_identity_layer(
    checks: &mut Vec<DoctorCheck>,
    entry_res: &Result<CallerClaims, PatmatError>,
    daemon_res: Option<&DoctorDaemonResult>,
    no_start: bool,
) {
    match entry_res {
        Err(err) if err.code == ErrorCode::NotInHost => {
            // Ordinary terminal outside a host: cleanly not_applicable (Q26).
            checks.push(DoctorCheck::new(
                DoctorLayer::Identity,
                "host_context",
                CheckStatus::NotApplicable,
                "Running outside a host (ordinary terminal); current pane identity check skipped.",
            ));
        }
        Err(err) => {
            // Malformed claimed host identity (e.g. HERDR_ENV=1 with empty HERDR_PANE_ID) -> fail (Q26).
            let norm = err.clone().normalized();
            let mut c = DoctorCheck::new(
                DoctorLayer::Identity,
                "herdr",
                CheckStatus::Fail,
                norm.message,
            )
            .with_code(norm.code.as_str());
            if let Some(next) = norm.next_step {
                c = c.with_next_step(next);
            }
            checks.push(c);
        }
        Ok(claims) => {
            if let Some(dr) = daemon_res {
                if !dr.identity_checks.is_empty() {
                    checks.extend(dr.identity_checks.iter().cloned());
                    return;
                }
            }
            let host = claims.host.map(|h| h.as_str()).unwrap_or("host");
            if no_start {
                let mut c = DoctorCheck::new(
                    DoctorLayer::Identity,
                    host,
                    CheckStatus::Unknown,
                    format!(
                        "Inside {host}, but pane identity check requires a running daemon (skipped under --no-start)."
                    ),
                )
                .with_code("daemon_stopped")
                .with_reason("would_start_service")
                .with_wakes_service(false)
                .with_next_step(
                    "Run patmat doctor (without --no-start) to verify current pane identity.",
                );
                if let Some(pane) = &claims.pane_id {
                    c = c.with_target(pane.clone());
                }
                checks.push(c);
            } else {
                let mut c = DoctorCheck::new(
                    DoctorLayer::Identity,
                    host,
                    CheckStatus::Fail,
                    format!(
                        "Cannot verify current {host} pane identity because the patmat daemon is unreachable."
                    ),
                )
                .with_code("daemon_unavailable")
                .with_next_step("Run patmat daemon run to diagnose daemon startup.");
                if let Some(pane) = &claims.pane_id {
                    c = c.with_target(pane.clone());
                }
                checks.push(c);
            }
        }
    }
}

fn check_login_layer(checks: &mut Vec<DoctorCheck>, path_env: &str, cli_exec_env: &HostExecEnv) {
    // Q26: Require a tested non-billable authentication signal for `authenticated` or
    // `unauthenticated`. Credential-file existence alone yields `unknown`. NEVER call paid models!
    for cli in ["claude", "codex", "grok", "agy", "dsh", "kimi"] {
        let Some(bin) = find_cli_binary(cli_exec_env, path_env, cli) else {
            let msg = if cli == "kimi" {
                "kimi is not installed (Phase 2 extension; unverified on this machine).".to_string()
            } else {
                format!("{cli} is not installed.")
            };
            checks.push(
                DoctorCheck::new(DoctorLayer::Login, cli, CheckStatus::NotApplicable, msg)
                    .with_login_status(LoginStatus::NotInstalled),
            );
            continue;
        };
        let (msg, next_step) = if cli == "kimi" {
            (
                "kimi login status is unknown (Phase 2 extension, unverified; no reliable non-billable local login signal; credential-file presence alone is not verified)."
                    .to_string(),
                "Verify kimi authentication interactively before live use (never invokes paid models)."
                    .to_string(),
            )
        } else {
            (
                format!(
                    "{cli} login status is unknown (no reliable non-billable local login signal; credential-file presence alone is not verified)."
                ),
                format!(
                    "Verify {cli} authentication interactively before running patmat selftest."
                ),
            )
        };
        checks.push(
            DoctorCheck::new(DoctorLayer::Login, cli, CheckStatus::Unknown, msg)
                .with_code("login_unknown")
                .with_path(bin.to_string_lossy().into_owned())
                .with_reason("no_reliable_local_signal")
                .with_login_status(LoginStatus::Unknown)
                .with_wakes_service(false)
                .with_next_step(next_step),
        );
    }
}

fn check_management_layer(
    checks: &mut Vec<DoctorCheck>,
    home: &Path,
    paths: Option<&RuntimePaths>,
    daemon_res: Option<&DoctorDaemonPayload>,
) {
    if let Some(payload) = daemon_res {
        let dr = &payload.base;
        if let Some(ref sql_err) = payload.management_query_error {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Management,
                    "desktop_clients",
                    CheckStatus::Fail,
                    format!(
                        "Failed to query paired management clients from daemon SQLite store: {sql_err}"
                    ),
                )
                .with_code("store_query_failed")
                .with_reason("sqlite_query_error")
                .with_next_step(
                    "Inspect daemon SQLite store integrity and daemon logs before trusting management client state.",
                ),
            );
        } else if dr.management_clients.is_empty() {
            checks.push(DoctorCheck::new(
                DoctorLayer::Management,
                "desktop_clients",
                CheckStatus::NotApplicable,
                "no paired desktop management clients registered",
            ));
        } else {
            for client in &dr.management_clients {
                if client.revoked_at.is_some() {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Management,
                            client.client_id.clone(),
                            CheckStatus::Warn,
                            format!(
                                "management client {} ({}) is revoked.",
                                client.client_id, client.display_name
                            ),
                        )
                        .with_code("credential_revoked")
                        .with_next_step(format!(
                            "Re-pair with patmat manage pair {} --app <App.app> if needed.",
                            client.client_id
                        )),
                    );
                } else {
                    checks.push(DoctorCheck::new(
                        DoctorLayer::Management,
                        client.client_id.clone(),
                        CheckStatus::Pass,
                        format!(
                            "management client {} ({}) paired; {} active connection(s).",
                            client.client_id, client.display_name, client.active_connections
                        ),
                    ));
                }
            }
        }
    } else {
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Management,
                "desktop_clients",
                CheckStatus::Unknown,
                "management client registry was not read because the daemon is not running.",
            )
            .with_code("daemon_stopped")
            .with_next_step(
                "Run patmat doctor (without --no-start) to inspect paired management clients.",
            ),
        );
    }

    // Passive credentials directory permission check if present (never reads token contents!).
    if let Some(p) = paths {
        let cred_dir = p.state_dir.join("credentials");
        if let Ok(meta) = fs::symlink_metadata(&cred_dir) {
            #[cfg(unix)]
            let cred_unsafe =
                meta.file_type().is_symlink() || (meta.permissions().mode() & 0o077) != 0;
            #[cfg(windows)]
            let cred_unsafe = meta.file_type().is_symlink()
                || patmat::sys_windows::verify_owner_only_path(&cred_dir, "auth").is_err();
            #[cfg(not(any(unix, windows)))]
            let cred_unsafe = meta.file_type().is_symlink();
            if cred_unsafe {
                checks.push(
                    DoctorCheck::new(
                        DoctorLayer::Management,
                        "credentials_dir",
                        CheckStatus::Fail,
                        format!(
                            "management credentials directory {} has unsafe type or permissions.",
                            cred_dir.display()
                        ),
                    )
                    .with_code("auth_denied")
                    .with_path(cred_dir.to_string_lossy().into_owned())
                    .with_next_step(format!("Run chmod 0700 \"{}\".", cred_dir.display())),
                );
            }
        }
    }

    // Passive shared-config hygiene check (rulings Q22): warn if shared CLI/desktop configs hold
    // an unexpected management server entry.
    let codex_cfg = home.join(".codex/config.toml");
    if let Ok(content) = fs::read_to_string(&codex_cfg) {
        if has_toml_section(&content, "[mcp_servers.patmat-manage]") {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Management,
                    "codex_shared_config",
                    CheckStatus::Warn,
                    format!(
                        "{} contains [mcp_servers.patmat-manage] in a CLI-shared config; provenance verification is required (Q22).",
                        codex_cfg.display()
                    ),
                )
                .with_path(codex_cfg.to_string_lossy().into_owned())
                .with_next_step("Ensure no management token is placed in shared CLI config."),
            );
        }
    }
}

fn jq_install_hint_for_os(os: &str) -> &'static str {
    match os {
        "macos" => "Install jq (e.g. brew install jq).",
        "windows" => "Install jq (e.g. winget install jqlang.jq or choco install jq).",
        _ => {
            "Install jq via your package manager (e.g. sudo apt install jq or sudo dnf install jq)."
        }
    }
}

fn resolve_shim_and_root() -> (Option<PathBuf>, Option<PathBuf>) {
    match resolve_shim_and_repo_root() {
        Some((shim, root)) => (Some(shim), Some(root)),
        None => (None, None),
    }
}

fn read_shim_version(shim: &Path) -> Option<String> {
    read_shim_version_from_file(shim)
}

fn find_cli_binary(exec_env: &HostExecEnv, path_env: &str, cli: &str) -> Option<PathBuf> {
    if cli == "kimi" {
        exec_env.find_cli_binary("kimi")
    } else {
        find_on_path(path_env, cli)
    }
}

fn find_on_path(path_env: &str, name: &str) -> Option<PathBuf> {
    find_all_on_path(path_env, name).into_iter().next()
}

fn find_all_on_path(path_env: &str, name: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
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
                let is_exec = meta.is_file() && (meta.permissions().mode() & 0o111) != 0;
                #[cfg(not(unix))]
                let is_exec = meta.is_file();
                if is_exec {
                    out.push(cand);
                    #[cfg(windows)]
                    break;
                }
            }
        }
    }
    out
}

fn files_identical(a: &Path, b: &Path) -> bool {
    match (fs::read(a), fs::read(b)) {
        (Ok(ba), Ok(bb)) => ba == bb,
        _ => false,
    }
}

fn has_toml_section(content: &str, header: &str) -> bool {
    content.lines().any(|line| {
        line == header
            || line
                .strip_prefix(header)
                .is_some_and(|rest| rest.starts_with(' ') || rest.starts_with('\t'))
    })
}

fn first_non_empty_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

/// Run a bounded, non-interactive read-only probe (`--version` or `herdr integration status`).
/// Uses explicit argv with null stdin and a hard timeout; never invokes a shell or paid model.
fn run_probe_cmd(
    bin: &Path,
    args: &[&str],
    path_env: &str,
    home: &Path,
    mock_state: Option<&str>,
) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    cmd.env_clear();
    cmd.env("PATH", path_env);
    cmd.env("HOME", home);
    if let Some(ms) = mock_state {
        cmd.env("MOCK_STATE", ms);
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());

    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take();
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + PROBE_TIMEOUT;
    let ok = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                return None;
            }
        }
    };
    let bytes = reader.join().unwrap_or_default();
    if !ok {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn resolve_herdr_app_bundle(
    home: &Path,
    test_mode: bool,
    prod_runtime_isolated: bool,
) -> Option<PathBuf> {
    if test_mode {
        if let Ok(raw) = std::env::var("PATMAT_HERDR_APP_PATH") {
            if !raw.is_empty() {
                let p = PathBuf::from(raw);
                if p.is_dir() {
                    return Some(p);
                }
                return None;
            }
        }
        let user_app = home.join("Applications/Herdr.app");
        return user_app.is_dir().then_some(user_app);
    }
    if prod_runtime_isolated {
        let user_app = home.join("Applications/Herdr.app");
        return user_app.is_dir().then_some(user_app);
    }
    [
        PathBuf::from("/Applications/Herdr.app"),
        home.join("Applications/Herdr.app"),
    ]
    .into_iter()
    .find(|cand| cand.is_dir())
}

/// Read `CFBundleShortVersionString` (falling back to `CFBundleVersion`) from `<App.app>/Contents/Info.plist`
/// purely read-only without launching the application. Supports XML plists directly and macOS
/// binary plists via read-only `/usr/bin/plutil -convert xml1 -o -`.
fn read_bundle_plist_version(
    app_path: &Path,
    path_env: &str,
    home: &Path,
    mock_state: Option<&str>,
) -> Option<String> {
    let plist_path = app_path.join("Contents/Info.plist");
    let raw_bytes = fs::read(&plist_path).ok()?;
    let xml = if raw_bytes.starts_with(b"bplist") {
        let plutil = Path::new("/usr/bin/plutil");
        let plist_str = plist_path.to_str()?;
        run_probe_cmd(
            plutil,
            &["-convert", "xml1", "-o", "-", plist_str],
            path_env,
            home,
            mock_state,
        )?
    } else {
        String::from_utf8(raw_bytes).ok()?
    };

    extract_plist_string_value(&xml, "CFBundleShortVersionString")
        .or_else(|| extract_plist_string_value(&xml, "CFBundleVersion"))
}

fn extract_plist_string_value(xml: &str, key: &str) -> Option<String> {
    let key_tag = format!("<key>{key}</key>");
    let start = xml.find(&key_tag)? + key_tag.len();
    let after_key = xml[start..].trim_start();
    let rest = after_key.strip_prefix("<string>")?;
    let end = rest.find("</string>")?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn pointer_check_handles_current_outdated_and_custom_heading() {
        let current = format!(
            "# Intro\n\n{}\n\n# Footer\n",
            crate::install::config::POINTER_TEXT
        );
        assert!(inspect_pointer(&current).is_current);

        let outdated = "# Intro\n\n## pat&mat\n\nOld patmat card text.\n\n# Footer\n";
        assert!(!inspect_pointer(outdated).is_current);

        let custom = "# Intro\n\nCustom note mentioning patmat card.\n";
        assert!(inspect_pointer(custom).is_current);
    }

    #[test]
    fn toml_section_extraction_stops_at_next_table() {
        let cfg = "[mcp_servers.patmat]\ncommand = \"/bin/patmat\"\nenv_vars = [\"HERDR_ENV\"]\n\n[other]\nHC_TERMINAL_ID = true\n";
        assert!(has_toml_section(cfg, "[mcp_servers.patmat]"));
        let info = inspect_codex_mcp(cfg).unwrap();
        assert!(info.present);
        assert!(info.missing_env_vars.iter().any(|v| v == "HC_TERMINAL_ID"));
    }

    #[test]
    fn plist_version_extraction_handles_inline_and_multiline_xml() {
        let inline = "<plist><dict><key>CFBundleShortVersionString</key><string>0.1.21</string></dict></plist>";
        assert_eq!(
            extract_plist_string_value(inline, "CFBundleShortVersionString").as_deref(),
            Some("0.1.21")
        );

        let multiline = "<plist>\n<dict>\n  <key>CFBundleShortVersionString</key>\n  <string>0.1.22-rc.1</string>\n</dict>\n</plist>";
        assert_eq!(
            extract_plist_string_value(multiline, "CFBundleShortVersionString").as_deref(),
            Some("0.1.22-rc.1")
        );

        let wrong_type =
            "<plist><dict><key>CFBundleShortVersionString</key><integer>1</integer></dict></plist>";
        assert_eq!(
            extract_plist_string_value(wrong_type, "CFBundleShortVersionString"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn doctor_kimi_binary_lookup_respects_prod_dirs_aliases_and_test_isolation() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_home = tmp.path().join("home");
        let path_dir = tmp.path().join("bin");
        let kimi_dir = fake_home.join(".kimi-code/bin");
        fs::create_dir_all(&path_dir).unwrap();
        fs::create_dir_all(&kimi_dir).unwrap();

        let kimi_alias = kimi_dir.join("kimi-code");
        fs::write(&kimi_alias, "#!/bin/sh\necho 'kimi-code 1.15.0'\n").unwrap();
        fs::set_permissions(&kimi_alias, fs::Permissions::from_mode(0o755)).unwrap();

        let path_env = path_dir.to_string_lossy().into_owned();
        let prod_env =
            HostExecEnv::resolve(&path_env, Some(fake_home.to_str().unwrap()), None, true);
        assert_eq!(
            find_cli_binary(&prod_env, &path_env, "kimi"),
            Some(kimi_alias.clone())
        );

        let isolated_env =
            HostExecEnv::resolve(&path_env, Some(fake_home.to_str().unwrap()), None, false);
        assert_eq!(find_cli_binary(&isolated_env, &path_env, "kimi"), None);
    }

    #[test]
    fn jq_install_hint_is_platform_appropriate() {
        assert!(jq_install_hint_for_os("macos").contains("brew install jq"));
        assert!(jq_install_hint_for_os("windows").contains("winget install jqlang.jq"));
        assert!(!jq_install_hint_for_os("windows").contains("brew"));
        assert!(jq_install_hint_for_os("linux").contains("apt install jq"));
        assert!(!jq_install_hint_for_os("linux").contains("brew"));
    }
}
