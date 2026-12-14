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
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::doctor::{
    CheckStatus, CompatStatus, DoctorCheck, DoctorLayer, DoctorReport, LoginStatus,
    evaluate_component_version,
};
use patmat_core::error::{DeliveryCertainty, ErrorCode, PatmatError};
use patmat_core::identity::{CallerClaims, select_entry};
use patmat_proto::{ClientKind, DoctorDaemonResult, DoctorParams, PROTO_VERSION};

use crate::client::DaemonClient;
use crate::daemon::handlers::doctor::DoctorDaemonPayload;
use crate::paths::RuntimePaths;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Canonical card pointer section written by `patmat install` (`scripts/patmat:pointer_text`).
const POINTER_TEXT: &str = "## pat&mat\n\nInside herdr or the Herdr app (`HERDR_ENV=1` or `HC_TERMINAL_ID` set), post your card on receiving a task: `patmat card --name \"<topic, <=12 cols>\" --role \"<what you own>\" --doing \"<current task>\"` (update `--doing` on task switch; use the user's language, key point in first ~20 cols). For multi-agent work, `patmat`/`pat&mat` requests, or `[pat&mat` messages, use the `pat-mat` skill (or `patmat help`).";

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
    let home = std::env::var("HOME").unwrap_or_default();
    let home_path = PathBuf::from(&home);
    let paths_res = RuntimePaths::resolve();
    let test_mode = paths_res.as_ref().is_ok_and(|p| p.test_mode);
    let test_mode_requested = std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1");
    let prod_runtime_isolated = opts.no_start && test_mode_requested && !test_mode;
    let mock_state = if test_mode {
        std::env::var("MOCK_STATE").ok()
    } else {
        None
    };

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
    check_login_layer(&mut checks, &path_env);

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

    DoctorReport {
        may_start_daemon: !opts.no_start,
        may_start_host: !opts.no_start,
        checks,
    }
}

#[allow(clippy::too_many_arguments)]
fn check_install_layer(
    checks: &mut Vec<DoctorCheck>,
    path_env: &str,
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
        let exec_ok = fs::metadata(bin)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false);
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

    // patmat on PATH + duplicate installation detection (Q29)
    let patmat_hits = find_all_on_path(path_env, "patmat");
    if patmat_hits.is_empty() {
        let next = match shim_path {
            Some(s) => format!(
                "Run \"{}\" install and add ~/.local/bin to PATH.",
                s.display()
            ),
            None => "Run patmat install and add ~/.local/bin to PATH.".to_string(),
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
        let mut distinct: Vec<PathBuf> = Vec::new();
        let mut seen = HashSet::new();
        for hit in &patmat_hits {
            let canon = fs::canonicalize(hit).unwrap_or_else(|_| hit.clone());
            if seen.insert(canon.clone()) {
                distinct.push(canon);
            }
        }
        if distinct.len() > 1 {
            let list: Vec<String> = distinct
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "path",
                    CheckStatus::Warn,
                    format!(
                        "Multiple distinct patmat installations found on PATH: {}",
                        list.join(", ")
                    ),
                )
                .with_code("duplicate_install")
                .with_path(patmat_hits[0].to_string_lossy().into_owned())
                .with_next_step(
                    "Remove older patmat copies from PATH so only one installation is active.",
                ),
            );
        } else {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "path",
                    CheckStatus::Pass,
                    format!("patmat is on PATH: {}", patmat_hits[0].display()),
                )
                .with_path(patmat_hits[0].to_string_lossy().into_owned()),
            );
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
            .with_next_step("Install jq (e.g. brew install jq)."),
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

    // herdr sidebar config
    if herdr_bin.is_some() {
        let cfg = std::env::var("HERDR_CONFIG_PATH")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config/herdr/config.toml"));
        let sidebar_ok = fs::read_to_string(&cfg)
            .map(|c| c.contains("$short") && c.contains("$role") && c.contains("$doing"))
            .unwrap_or(false);
        if sidebar_ok {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "herdr_sidebar",
                    CheckStatus::Pass,
                    format!(
                        "sidebar is configured to show $short / $role / $doing ({})",
                        cfg.display()
                    ),
                )
                .with_path(cfg.to_string_lossy().into_owned()),
            );
        } else {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "herdr_sidebar",
                    CheckStatus::Fail,
                    format!(
                        "sidebar does not show cards yet ({})",
                        cfg.display()
                    ),
                )
                .with_code("sidebar_unconfigured")
                .with_path(cfg.to_string_lossy().into_owned())
                .with_next_step(format!(
                    "Add $short (after state_icon), $role, $doing to [ui.sidebar.agents] rows in {}, or run patmat install, then run herdr server reload-config.",
                    cfg.display()
                )),
            );
        }
    }

    // Herdr app cards mod parity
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
        let main_ok = files_identical(&root.join("mods/patmat/main.js"), &mod_dir.join("main.js"));
        let json_ok = files_identical(
            &root.join("mods/patmat/mod.json"),
            &mod_dir.join("mod.json"),
        );
        if main_ok && json_ok {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "cards_mod",
                    CheckStatus::Pass,
                    format!("the Herdr app has the cards mod ({})", mod_dir.display()),
                )
                .with_path(mod_dir.to_string_lossy().into_owned()),
            );
        } else {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    "cards_mod",
                    CheckStatus::Fail,
                    "the Herdr app's cards mod is missing or outdated.",
                )
                .with_code("cards_mod_outdated")
                .with_path(mod_dir.to_string_lossy().into_owned())
                .with_next_step("Run patmat install."),
            );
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
                if find_on_path(path_env, cli_bin).is_none() {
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
        let skill_file = home.join(cli.skills_rel).join("pat-mat/SKILL.md");
        if skill_file.is_file() && fs::File::open(&skill_file).is_ok() {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Install,
                    format!("skill_{}", cli.bin),
                    CheckStatus::Pass,
                    format!(
                        "{} can read the skill ({})",
                        cli.bin,
                        home.join(cli.skills_rel).join("pat-mat").display()
                    ),
                )
                .with_path(skill_file.to_string_lossy().into_owned()),
            );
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
        match fs::read_to_string(&instr) {
            Ok(content) if content.contains("patmat card") => {
                if pointer_is_current(&content) {
                    checks.push(
                        DoctorCheck::new(
                            DoctorLayer::Install,
                            format!("pointer_{}", cli.bin),
                            CheckStatus::Pass,
                            format!(
                                "{}'s global instructions have the card pointer ({})",
                                cli.bin,
                                instr.display()
                            ),
                        )
                        .with_path(instr.to_string_lossy().into_owned()),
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
                        .with_next_step("Run patmat install."),
                    );
                }
            }
            _ => {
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

        if cli.bin == "agy" {
            let agy_set = home.join(".gemini/antigravity-cli/settings.json");
            if agy_allows_patmat(&agy_set) {
                checks.push(
                    DoctorCheck::new(
                        DoctorLayer::Install,
                        "agy_sandbox_allow",
                        CheckStatus::Pass,
                        "agy allows patmat outside its sandbox",
                    )
                    .with_path(agy_set.to_string_lossy().into_owned()),
                );
            } else {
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

        if cli.bin == "codex" {
            let cxcfg = home.join(".codex/config.toml");
            match fs::read_to_string(&cxcfg) {
                Ok(content) if has_toml_section(&content, "[mcp_servers.patmat]") => {
                    let sec = extract_toml_section(&content, "[mcp_servers.patmat]");
                    if sec.contains("HC_TERMINAL_ID") {
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "mcp_codex",
                                CheckStatus::Pass,
                                "codex has the patmat MCP server",
                            )
                            .with_path(cxcfg.to_string_lossy().into_owned()),
                        );
                    } else {
                        checks.push(
                            DoctorCheck::new(
                                DoctorLayer::Install,
                                "mcp_codex",
                                CheckStatus::Fail,
                                format!(
                                    "codex's [mcp_servers.patmat] lacks HC_TERMINAL_ID / HC_TERMINAL_SOCKET / HC_SCOPE in env_vars ({}).",
                                    cxcfg.display()
                                ),
                            )
                            .with_code("codex_mcp_outdated")
                            .with_path(cxcfg.to_string_lossy().into_owned())
                            .with_next_step("Run patmat install to update [mcp_servers.patmat]."),
                        );
                    }
                }
                _ => {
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

    // Optional manual-setup CLI notes (preserving baseline hints)
    for extra in ["kimi", "gemini"] {
        if find_on_path(path_env, extra).is_some() {
            checks.push(DoctorCheck::new(
                DoctorLayer::Install,
                format!("cli_{extra}"),
                CheckStatus::NotApplicable,
                format!(
                    "{extra}: symlink this skill into its global skill dir and append 'patmat pointer' to its global instruction file"
                ),
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_local_versions(
    checks: &mut Vec<DoctorCheck>,
    path_env: &str,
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
        let Some(bin) = find_on_path(path_env, cli) else {
            continue;
        };
        let bin_str = bin.to_string_lossy().into_owned();
        let ver = run_probe_cmd(&bin, &["--version"], path_env, home, mock_state)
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

    let client_res = if no_start {
        if !paths.socket_path.exists() {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Daemon,
                    "daemon",
                    CheckStatus::Warn,
                    format!(
                        "patmat daemon is not running (not started because --no-start was set; socket {}).",
                        paths.socket_path.display()
                    ),
                )
                .with_code("daemon_stopped")
                .with_path(paths.socket_path.to_string_lossy().into_owned())
                .with_wakes_service(false)
                .with_next_step(
                    "Run patmat doctor (without --no-start) or patmat daemon run to start the daemon.",
                ),
            );
            return None;
        }
        // Socket exists: try connecting without auto-starting.
        match std::os::unix::net::UnixStream::connect(&paths.socket_path) {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                checks.push(
                    DoctorCheck::new(
                        DoctorLayer::Daemon,
                        "daemon",
                        CheckStatus::Warn,
                        format!(
                            "patmat daemon is not running (stale socket at {}; not started because --no-start was set).",
                            paths.socket_path.display()
                        ),
                    )
                    .with_code("daemon_stopped")
                    .with_path(paths.socket_path.to_string_lossy().into_owned())
                    .with_wakes_service(false)
                    .with_next_step(
                        "Run patmat doctor (without --no-start) or patmat daemon run to recover the stale socket.",
                    ),
                );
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
            return None;
        }
    };
    let dr = &payload.base;

    checks.push(
        DoctorCheck::new(
            DoctorLayer::Daemon,
            "daemon",
            CheckStatus::Pass,
            format!(
                "patmat daemon running: id={} pid={} proto={} schema={} socket={}",
                dr.daemon_id, dr.pid, dr.proto, dr.schema_version, dr.socket
            ),
        )
        .with_version(dr.daemon_version.clone())
        .with_path(dr.socket.clone())
        .with_wakes_service(!no_start),
    );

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

fn check_login_layer(checks: &mut Vec<DoctorCheck>, path_env: &str) {
    // Q26: Require a tested non-billable authentication signal for `authenticated` or
    // `unauthenticated`. Credential-file existence alone yields `unknown`. NEVER call paid models!
    for cli in ["claude", "codex", "grok", "agy", "dsh"] {
        let Some(bin) = find_on_path(path_env, cli) else {
            checks.push(
                DoctorCheck::new(
                    DoctorLayer::Login,
                    cli,
                    CheckStatus::NotApplicable,
                    format!("{cli} is not installed."),
                )
                .with_login_status(LoginStatus::NotInstalled),
            );
            continue;
        };
        checks.push(
            DoctorCheck::new(
                DoctorLayer::Login,
                cli,
                CheckStatus::Unknown,
                format!(
                    "{cli} login status is unknown (no reliable non-billable local login signal; credential-file presence alone is not verified)."
                ),
            )
            .with_code("login_unknown")
            .with_path(bin.to_string_lossy().into_owned())
            .with_reason("no_reliable_local_signal")
            .with_login_status(LoginStatus::Unknown)
            .with_wakes_service(false)
            .with_next_step(format!(
                "Verify {cli} authentication interactively before running patmat selftest."
            )),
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
            if meta.file_type().is_symlink() || (meta.permissions().mode() & 0o077) != 0 {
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

fn resolve_shim_and_root() -> (Option<PathBuf>, Option<PathBuf>) {
    if let Ok(shim) = std::env::var("PATMAT_SHIM_PATH") {
        if !shim.is_empty() {
            let p = PathBuf::from(shim);
            let root = p.parent().and_then(Path::parent).map(Path::to_path_buf);
            return (Some(p), root);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        while let Some(dir) = cur {
            if dir.join("SKILL.md").is_file() && dir.join("scripts/patmat").is_file() {
                return (Some(dir.join("scripts/patmat")), Some(dir.to_path_buf()));
            }
            cur = dir.parent();
        }
    }
    (None, None)
}

fn read_shim_version(shim: &Path) -> Option<String> {
    let content = fs::read_to_string(shim).ok()?;
    for line in content.lines().take(30) {
        if let Some(rest) = line.strip_prefix("VERSION=") {
            let v = rest
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn find_on_path(path_env: &str, name: &str) -> Option<PathBuf> {
    find_all_on_path(path_env, name).into_iter().next()
}

fn find_all_on_path(path_env: &str, name: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in path_env.split(':').filter(|s| !s.is_empty()) {
        let cand = Path::new(dir).join(name);
        if let Ok(meta) = fs::metadata(&cand) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                out.push(cand);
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

fn pointer_is_current(content: &str) -> bool {
    let mut in_sec = false;
    let mut actual = Vec::new();
    for line in content.lines() {
        if line == "## pat&mat" {
            in_sec = true;
            actual.push(line);
            continue;
        }
        if in_sec {
            if line.starts_with("# ") || line.starts_with("## ") {
                break;
            }
            if !line.trim().is_empty() {
                actual.push(line);
            }
        }
    }
    if !in_sec {
        // Hand-added pointer without `## pat&mat` heading is left alone (matches baseline `pointer_current`).
        return true;
    }
    let expected: Vec<&str> = POINTER_TEXT
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    actual == expected
}

fn agy_allows_patmat(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    val.get("permissions")
        .and_then(|p| p.get("allow"))
        .and_then(|a| a.as_array())
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("command(patmat)")))
}

fn has_toml_section(content: &str, header: &str) -> bool {
    content.lines().any(|line| {
        line == header
            || line
                .strip_prefix(header)
                .is_some_and(|rest| rest.starts_with(' ') || rest.starts_with('\t'))
    })
}

fn extract_toml_section(content: &str, header: &str) -> String {
    let mut in_sec = false;
    let mut out = Vec::new();
    for line in content.lines() {
        if line == header
            || line
                .strip_prefix(header)
                .is_some_and(|rest| rest.starts_with(' ') || rest.starts_with('\t'))
        {
            in_sec = true;
            continue;
        }
        if in_sec {
            if line.starts_with('[') {
                break;
            }
            out.push(line);
        }
    }
    out.join("\n")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_check_handles_current_outdated_and_custom_heading() {
        let current = format!("# Intro\n\n{POINTER_TEXT}\n\n# Footer\n");
        assert!(pointer_is_current(&current));

        let outdated = "# Intro\n\n## pat&mat\n\nOld patmat card text.\n\n# Footer\n";
        assert!(!pointer_is_current(outdated));

        let custom = "# Intro\n\nCustom note mentioning patmat card.\n";
        assert!(pointer_is_current(custom));
    }

    #[test]
    fn toml_section_extraction_stops_at_next_table() {
        let cfg = "[mcp_servers.patmat]\ncommand = \"/bin/patmat\"\nenv_vars = [\"HERDR_ENV\"]\n\n[other]\nHC_TERMINAL_ID = true\n";
        assert!(has_toml_section(cfg, "[mcp_servers.patmat]"));
        let sec = extract_toml_section(cfg, "[mcp_servers.patmat]");
        assert!(sec.contains("HERDR_ENV"));
        assert!(!sec.contains("HC_TERMINAL_ID"));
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
}
