//! Safe, previewable, recoverable installer and uninstaller for pat&mat (Issue #32).
//!
//! Architecture:
//! - `config`: strict TOML/JSON/UTF-8 parsers and surgical patchers (re-validating all output).
//! - `fs_safe`: read-only snapshots, symlink preservation, immutable `O_CREAT|O_EXCL` backups,
//!   pre-write concurrency checks, atomic rename, and read-back verification.
//! - `manifest`: ownership manifest (`install-manifest.json`) & multi-step `RecoveryManifest`.
//! - `plan`: zero-write planner for `install --dry-run` and `uninstall --dry-run`.
//! - `mod`: CLI entrypoints and transactional/recoverable execution engine.

pub mod bundle;
pub mod config;
pub mod desktop_setup;
pub mod fs_safe;
pub mod manifest;
pub mod plan;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::service::{QueuePauseReason, TargetPlatform, UninstallWorkSummary};
use serde_json::json;

use crate::client::DaemonClient;
use crate::install::bundle::verify_staged_bundle;
use crate::install::config::{inspect_agy_allows_patmat, parse_toml};
use crate::install::fs_safe::{
    BackupSession, atomic_write_verified, ensure_private_install_dir, now_utc_timestamps,
    verify_no_concurrent_change,
};
use crate::install::manifest::{
    AppliedStep, EntryKind, EntryOwnership, InstallManifest, ManifestEntry, RecoveryManifest,
    logical_paths_match,
};
#[cfg(all(test, unix))]
use crate::install::plan::plan_install;
use crate::install::plan::{
    ConflictItem, DefaultUninstallWorkImpactProvider, ExecutionPlan, IncompleteCheck, InstallEnv,
    InstallPlanOptions, LeftInPlaceEntry, PlannedOp, QueueInventory, UninstallPlanOptions,
    ValidationKind, WindowsLoginItemInstallOp, blocked_unsafe_state_dir_uninstall_plan,
    inspect_personal_data_for_uninstall, inspect_queue_inventory, plan_install_with_options,
    plan_uninstall_with_provider, render_left_in_place_lines, resolve_matching_live_daemon_paths,
    windows_login_item_left_in_place,
};
use crate::paths::effective_uid;
use crate::service::QueueResumeGateStore;
use crate::service_macos::{
    MacosLaunchdServiceManager, select_launchctl_runner, validate_launchd_plist,
};
use crate::sys::now_utc_ms;
use patmat::desktop::profile_for_client;

#[derive(Clone, Debug, PartialEq, Eq)]
struct InstallCliArgs {
    dry_run: bool,
    as_json: bool,
    purge_data: bool,
    help: bool,
    include_login_autostart: bool,
    selected_desktops: Vec<String>,
    desktop_app_overrides: HashMap<String, PathBuf>,
    desktop_scope: Option<patmat_proto::ManagementScope>,
    pause_old_queue: bool,
    continue_with_active_work: bool,
    check_active_work: bool,
    wait_for_active_work: bool,
    wait_timeout_secs: u64,
    verify_bundle: Option<PathBuf>,
    target: Option<TargetPlatform>,
    expected_version: Option<String>,
    archive: Option<PathBuf>,
    checksums: Option<PathBuf>,
}

impl Default for InstallCliArgs {
    fn default() -> Self {
        Self {
            dry_run: false,
            as_json: false,
            purge_data: false,
            help: false,
            include_login_autostart: true,
            selected_desktops: Vec::new(),
            desktop_app_overrides: HashMap::new(),
            desktop_scope: None,
            pause_old_queue: false,
            continue_with_active_work: false,
            check_active_work: false,
            wait_for_active_work: false,
            wait_timeout_secs: 60,
            verify_bundle: None,
            target: None,
            expected_version: None,
            archive: None,
            checksums: None,
        }
    }
}

fn parse_install_cli_args(cmd: &str, args: &[String]) -> Result<InstallCliArgs, PatmatError> {
    let mut parsed = InstallCliArgs::default();
    let mut after_sep = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if !after_sep {
            match arg.as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "--dry-run" => {
                    parsed.dry_run = true;
                    i += 1;
                    continue;
                }
                "--json" => {
                    parsed.as_json = true;
                    i += 1;
                    continue;
                }
                "--no-login-autostart" if cmd == "install" => {
                    parsed.include_login_autostart = false;
                    i += 1;
                    continue;
                }
                "--pause-old-queue" if cmd == "install" => {
                    parsed.pause_old_queue = true;
                    i += 1;
                    continue;
                }
                "--desktop" if cmd == "install" => {
                    let Some(val) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "install: --desktop requires a desktop client ID",
                        )
                        .with_next_step(
                            "Supported desktop IDs: claude-desktop, antigravity-desktop, codex-desktop, deepseek-desktop",
                        ));
                    };
                    if profile_for_client(val).is_none() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            format!("install: unsupported desktop client '{val}'"),
                        )
                        .with_next_step(
                            "Supported desktop IDs: claude-desktop, antigravity-desktop, codex-desktop, deepseek-desktop",
                        ));
                    }
                    if !parsed.selected_desktops.iter().any(|s| s == val) {
                        parsed.selected_desktops.push(val.clone());
                    }
                    i += 2;
                    continue;
                }
                "--desktop-app" if cmd == "install" => {
                    let Some(val) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "install: --desktop-app requires <client-id>=<absolute-app-path>",
                        ));
                    };
                    let Some((cid, app_path)) = val.split_once('=') else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            format!(
                                "install: invalid --desktop-app '{val}' (expected <client-id>=<absolute-app-path>)"
                            ),
                        ));
                    };
                    if profile_for_client(cid).is_none() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            format!("install: unsupported desktop client '{cid}' in --desktop-app"),
                        ));
                    }
                    let path = PathBuf::from(app_path);
                    if !path.is_absolute() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            format!(
                                "install: --desktop-app path for '{cid}' must be absolute: {app_path}"
                            ),
                        ));
                    }
                    parsed.desktop_app_overrides.insert(cid.to_string(), path);
                    i += 2;
                    continue;
                }
                "--desktop-scope" if cmd == "install" => {
                    let Some(val) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "install: --desktop-scope requires `legacy_basic` or `full`",
                        ));
                    };
                    let scope = match val.as_str() {
                        "legacy_basic" | "legacy" => patmat_proto::ManagementScope::LegacyBasic,
                        "full" => patmat_proto::ManagementScope::Full,
                        other => {
                            return Err(PatmatError::new(
                                ErrorCode::Usage,
                                format!(
                                    "install: invalid --desktop-scope '{other}' (expected legacy_basic or full)"
                                ),
                            ));
                        }
                    };
                    parsed.desktop_scope = Some(scope);
                    i += 2;
                    continue;
                }
                "--verify-bundle" if cmd == "install" => {
                    let Some(val) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "install: --verify-bundle requires a staged bundle directory path",
                        ));
                    };
                    parsed.verify_bundle = Some(PathBuf::from(val));
                    i += 2;
                    continue;
                }
                "--target" if cmd == "install" => {
                    let Some(val) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "install: --target requires a target platform (macos-arm64, linux-x64, linux-arm64, windows-x64)",
                        ));
                    };
                    let Some(tp) = TargetPlatform::parse(val) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            format!("install: unsupported target platform '{val}'"),
                        )
                        .with_next_step(
                            "Supported targets: macos-arm64, linux-x64, linux-arm64, windows-x64",
                        ));
                    };
                    parsed.target = Some(tp);
                    i += 2;
                    continue;
                }
                "--expected-version" if cmd == "install" => {
                    let Some(val) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "install: --expected-version requires a version string",
                        ));
                    };
                    parsed.expected_version = Some(val.clone());
                    i += 2;
                    continue;
                }
                "--archive" if cmd == "install" => {
                    let Some(val) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "install: --archive requires an archive file path",
                        ));
                    };
                    parsed.archive = Some(PathBuf::from(val));
                    i += 2;
                    continue;
                }
                "--checksums" if cmd == "install" => {
                    let Some(val) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "install: --checksums requires a SHA256SUMS file path",
                        ));
                    };
                    parsed.checksums = Some(PathBuf::from(val));
                    i += 2;
                    continue;
                }
                "--purge-data" if cmd == "uninstall" => {
                    parsed.purge_data = true;
                    i += 1;
                    continue;
                }
                "--continue-with-active-work" if cmd == "uninstall" => {
                    parsed.continue_with_active_work = true;
                    i += 1;
                    continue;
                }
                "--check-active-work" if cmd == "uninstall" => {
                    parsed.check_active_work = true;
                    i += 1;
                    continue;
                }
                "--wait" if cmd == "uninstall" => {
                    parsed.wait_for_active_work = true;
                    i += 1;
                    continue;
                }
                "--wait-timeout" if cmd == "uninstall" => {
                    let Some(val) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "uninstall: --wait-timeout requires a positive integer number of seconds (1..=600)",
                        ));
                    };
                    let Ok(secs) = val.parse::<u64>() else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            format!("uninstall: invalid --wait-timeout '{val}' (expected 1..=600)"),
                        ));
                    };
                    if secs == 0 || secs > 600 {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            format!(
                                "uninstall: --wait-timeout {secs} out of range (expected 1..=600)"
                            ),
                        ));
                    }
                    parsed.wait_for_active_work = true;
                    parsed.wait_timeout_secs = secs;
                    i += 2;
                    continue;
                }
                other if cmd == "uninstall" && other.starts_with("--wait=") => {
                    let raw = &other["--wait=".len()..];
                    let Ok(secs) = raw.parse::<u64>() else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            format!("uninstall: invalid --wait='{raw}' (expected 1..=600)"),
                        ));
                    };
                    if secs == 0 || secs > 600 {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            format!("uninstall: --wait={secs} out of range (expected 1..=600)"),
                        ));
                    }
                    parsed.wait_for_active_work = true;
                    parsed.wait_timeout_secs = secs;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    parsed.help = true;
                    i += 1;
                    continue;
                }
                _ => {}
            }
        }
        return Err(
            PatmatError::new(ErrorCode::Usage, format!("{cmd}: unknown argument {arg}"))
                .with_next_step(format!("Run `patmat {cmd} --help` for supported options.")),
        );
    }
    if parsed.archive.is_some() != parsed.checksums.is_some() {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "install: --archive and --checksums must be passed together",
        ));
    }
    if parsed.wait_for_active_work && parsed.dry_run {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "uninstall: --wait cannot be combined with --dry-run (preview is instant and zero-write)",
        ));
    }
    if parsed.wait_for_active_work && parsed.continue_with_active_work {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "uninstall: --wait and --continue-with-active-work are mutually exclusive",
        ));
    }
    Ok(parsed)
}

fn print_install_help(cmd: &str) {
    if cmd == "install" {
        println!(
            "usage: patmat install [--dry-run] [--no-login-autostart] [--desktop ID ...] [--pause-old-queue] [--json] [--help]\n\
             \x20      patmat install --verify-bundle DIR [--target TARGET] [--expected-version VER] [--archive FILE --checksums FILE] [--json]\n\n\
             Install or upgrade pat&mat symlinks, per-user service plan (with login auto-start by\n\
             default), desktop management plan, card pointers, Codex MCP entry, Antigravity allow\n\
             rule, herdr sidebar rows, and Herdr app cards mod.\n\
             Upgrades preserve ~/.config/patmat/config.toml (custom presets & retention), long-term\n\
             cards, and unexpired history.\n\n\
             Options:\n  \
               --dry-run              Zero-write preview of files, service plan, 4-desktop plan, permissions, and conflicts\n  \
               --no-login-autostart   Keep on-demand service only (disable login auto-start in service plan)\n  \
               --desktop ID           Select desktop client(s) for selective auth & config setup (repeatable)\n  \
               --desktop-app ID=PATH  Optional absolute .app bundle path override for a desktop client\n  \
               --desktop-scope SCOPE  Optional desktop pairing scope (`legacy_basic` or `full`)\n  \
               --pause-old-queue      Arm pre-reinstall old-queue pause gate (awaits explicit user confirmation)\n  \
               --verify-bundle DIR    Strictly read-only 6-point verification of a staged prebuilt release bundle\n  \
               --json                 Emit structured JSON output\n  \
               --                     End option parsing (no positional arguments accepted)\n  \
               -h, --help             Show this help message\n\n\
             Environment:\n  \
               PATMAT_REF  Optional git tag, branch, or commit pin recorded in the ownership manifest\n\n\
             Common failures:\n  \
               exit 1 (install_failed)  Malformed TOML/JSON/UTF-8 target config or failed bundle verification (original untouched)\n  \
               exit 2 (usage)           Unknown flag or unexpected positional argument\n\n\
             See also: docs/privacy-and-retention.md, docs/troubleshooting.md"
        );
    } else {
        println!(
            "usage: patmat uninstall [--dry-run] [--purge-data] [--wait | --wait-timeout SECS | --continue-with-active-work] [--check-active-work] [--json] [--help]\n\n\
             Remove symlinks, card pointers, MCP entry, allow rule, default sidebar rows, and cards\n\
             mod still owned by patmat install while preserving user edits and backups.\n\n\
             By default, uninstall inspects running, queued, and delivery_unknown tasks and pauses\n\
             if any exist, deletes ZERO personal data, prints an uninstall impact preview and\n\
             `Left in place:` summary, and arms `queue-resume-gate.json` when preserved state exists.\n\n\
             Options:\n  \
               --dry-run                   Zero-write preview of planned removals, impact preview, and `Left in place:`\n  \
               --wait                      Wait until active running/queued/unknown work finishes before uninstalling (default 60s)\n  \
               --wait-timeout SECS         Wait up to SECS (1..=600) for active work to finish before pausing\n  \
               --continue-with-active-work Explicitly override the active-work pause guard (old queue stays paused across reinstall)\n  \
               --check-active-work         Explicitly enable active-work pause guard (enabled by default)\n  \
               --purge-data                Explicitly remove patmat personal data (~/.config/patmat/ and\n                              \
                                           ~/.local/state/patmat/, including long-term cards, history, logs, backups,\n                              \
                                           and management pairing credentials). Stop the daemon first (`patmat daemon stop`).\n                              \
                                           Combine with `--dry-run` to preview before deleting.\n  \
               --json                      Emit structured JSON output\n  \
               --                          End option parsing (no positional arguments accepted)\n  \
               -h, --help                  Show this help message\n\n\
             Examples:\n  \
               patmat uninstall --dry-run\n  \
               patmat uninstall\n  \
               patmat uninstall --wait --wait-timeout 30\n  \
               patmat uninstall --continue-with-active-work\n  \
               patmat uninstall --purge-data --dry-run\n  \
               patmat daemon stop && patmat uninstall --purge-data\n\n\
             Common failures:\n  \
               exit 1 (install_failed)  Corrupt target config, active work pause guard, or running daemon on --purge-data\n  \
               exit 2 (usage)           Unknown flag or unexpected positional argument\n\n\
             See also: docs/privacy-and-retention.md, docs/troubleshooting.md"
        );
    }
}

fn want_json_flag(args: &[String]) -> bool {
    args.iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--json")
}

fn print_cli_error(err: &PatmatError, as_json: bool) {
    let err = err.clone().normalized();
    if as_json {
        let doc = json!({ "ok": false, "error": err });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
    }
    eprintln!("{}", err.cli_text());
}

/// Entrypoint for `patmat-rs install [--dry-run] [--json]`.
pub fn run_install_cli(args: &[String]) -> i32 {
    run_install_or_uninstall("install", args)
}

/// Entrypoint for `patmat-rs uninstall [--dry-run] [--json]`.
pub fn run_uninstall_cli(args: &[String]) -> i32 {
    run_install_or_uninstall("uninstall", args)
}

fn run_install_or_uninstall(mode: &str, args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let parsed = match parse_install_cli_args(mode, args) {
        Ok(p) => p,
        Err(err) => {
            print_cli_error(&err, want_json);
            return err.exit_code;
        }
    };
    if parsed.help {
        print_install_help(mode);
        return 0;
    }

    if let Some(ref staged_dir) = parsed.verify_bundle {
        let target = match parsed.target.or_else(TargetPlatform::current) {
            Some(t) => t,
            None => {
                let err = PatmatError::new(
                    ErrorCode::InstallFailed,
                    "current OS/architecture is not one of the 4 official release targets; pass --target explicitly or install from source.",
                )
                .with_stage("install");
                print_cli_error(&err, parsed.as_json);
                return err.exit_code;
            }
        };
        let archive_pair = match (&parsed.archive, &parsed.checksums) {
            (Some(a), Some(c)) => Some((a.as_path(), c.as_path())),
            _ => None,
        };
        let report = verify_staged_bundle(
            staged_dir,
            target,
            parsed.expected_version.as_deref(),
            archive_pair,
        );
        if parsed.as_json {
            let doc = if report.ok {
                json!({ "ok": true, "data": report, "warnings": [] })
            } else {
                let msg = report
                    .errors
                    .first()
                    .map(|e| format!("{}: {}", e.check.as_str(), e.message))
                    .unwrap_or_else(|| "release bundle verification failed".to_string());
                let err = PatmatError::new(ErrorCode::InstallFailed, msg)
                    .with_stage("install")
                    .normalized();
                json!({ "ok": false, "error": err, "data": report, "warnings": [] })
            };
            println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
        } else if report.ok {
            println!(
                "Verified release bundle ({}, version={}): all 6 checks passed (version, architecture, launcher, manifest, permissions, integrity).",
                target.as_str(),
                report.patmat_version.as_deref().unwrap_or("unknown")
            );
        } else {
            eprintln!("patmat: install_failed: release bundle verification failed:");
            for e in &report.errors {
                eprintln!(
                    "  [{}] {}: {}",
                    e.check.as_str(),
                    e.path.as_deref().unwrap_or("<bundle>"),
                    e.message
                );
            }
        }
        return if report.ok {
            0
        } else {
            ErrorCode::InstallFailed.exit_code()
        };
    }

    let env = match InstallEnv::from_process() {
        Ok(e) => e,
        Err(err) => {
            print_cli_error(&err, parsed.as_json);
            return err.exit_code;
        }
    };

    let mut preflight_unsafe_state_dir: Option<PurgePreconditionError> = None;
    if mode == "uninstall" && parsed.wait_for_active_work {
        let poll_interval = Duration::from_millis(
            if cfg!(feature = "test-support")
                && std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1")
            {
                50
            } else {
                250
            },
        );
        if let Err(err) = wait_for_uninstall_active_work_with(
            &env,
            parsed.purge_data,
            parsed.wait_timeout_secs,
            poll_interval,
            verify_windows_purge_state_dir_for_platform,
            inspect_queue_inventory,
            thread::sleep,
        ) {
            preflight_unsafe_state_dir = Some(err);
        }
    }

    let mut exec_plan = if mode == "install" {
        plan_install_with_options(
            &env,
            parsed.dry_run,
            &InstallPlanOptions {
                include_login_autostart: parsed.include_login_autostart,
                selected_desktop_clients: parsed.selected_desktops.clone(),
                desktop_app_overrides: parsed.desktop_app_overrides.clone(),
                desktop_scope: parsed.desktop_scope,
                pause_old_queue: parsed.pause_old_queue,
            },
        )
    } else if let Some(err) = preflight_unsafe_state_dir {
        blocked_unsafe_state_dir_uninstall_plan(&env, parsed.dry_run, err)
    } else {
        let _ = parsed.check_active_work;
        plan_uninstall_with_provider(
            &env,
            parsed.dry_run,
            &UninstallPlanOptions {
                purge_data: parsed.purge_data,
                continue_with_active_work: parsed.continue_with_active_work,
                enforce_active_work_pause: true,
            },
            &DefaultUninstallWorkImpactProvider,
        )
    };

    if parsed.dry_run {
        if parsed.as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&exec_plan.plan.to_json_envelope())
                    .unwrap_or_default()
            );
        } else {
            println!("{}", exec_plan.plan.render_preview_text());
        }
        return exec_plan.plan.exit_code();
    }

    // Pre-apply concurrency synchronization for real `uninstall` (#46 AC4):
    // Re-verify live active work atomically against the running daemon (or read-only store) right
    // BEFORE removing any files/symlinks so a concurrent enqueue arriving after planning or
    // `--wait` is NEVER missed and either pauses uninstall cleanly or is captured into
    // `queue-resume-gate.json` under `--continue-with-active-work`.
    if mode == "uninstall" && !exec_plan.plan.has_blocking_errors() {
        #[cfg(feature = "test-support")]
        if std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1") {
            let pause_flag = env
                .patmat_state_dir
                .join("test_pause_before_uninstall_apply.flag");
            if pause_flag.exists() {
                let _ = fs::remove_file(&pause_flag);
                let _ = fs::write(
                    env.patmat_state_dir
                        .join("test_paused_before_uninstall_apply.marker"),
                    "paused",
                );
                let release_flag = env
                    .patmat_state_dir
                    .join("test_pause_before_uninstall_apply.release");
                let wait_deadline = Instant::now() + Duration::from_secs(5);
                while !release_flag.exists() && Instant::now() < wait_deadline {
                    thread::sleep(Duration::from_millis(15));
                }
            }
        }

        let mut synced_via_daemon = false;
        if let Some(rt_paths) = resolve_matching_live_daemon_paths(&env) {
            if rt_paths.socket_path.exists() {
                if let Ok(mut client) =
                    DaemonClient::connect_existing(&rt_paths, patmat_proto::ClientKind::Cli)
                {
                    match client.daemon_prepare_uninstall(
                        parsed.continue_with_active_work,
                        parsed.purge_data,
                    ) {
                        Ok(prep) => {
                            synced_via_daemon = true;
                            if let Some(ref mut ui) = exec_plan.plan.uninstall_impact {
                                ui.work = prep.work.clone();
                                ui.pause_by_default = prep.work.has_blocking_work()
                                    && !parsed.continue_with_active_work;
                                ui.pause_enforced = ui.pause_by_default;
                            }
                            if prep.queue_resume_gate.is_some() {
                                exec_plan.plan.queue_resume_gate = prep.queue_resume_gate;
                            }
                            if !prep.allowed {
                                exec_plan.plan.conflicts.push(ConflictItem {
                                    component: "uninstall_work_guard".to_string(),
                                    kind: "active_work_pause_guard".to_string(),
                                    severity: "error".to_string(),
                                    path: Some(env.patmat_state_dir.to_string_lossy().into_owned()),
                                    actual_source: None,
                                    actual_version: None,
                                    expected_source: None,
                                    expected_version: None,
                                    message: format!(
                                        "uninstall paused by default: detected active/pending work concurrently before apply (running={}, queued={}, delivery_unknown={}); wait with `patmat uninstall --wait` or rerun with --continue-with-active-work.",
                                        prep.work.running_count,
                                        prep.work.queued_count,
                                        prep.work.delivery_unknown_count
                                    ),
                                    next_step: Some(
                                        "Wait for tasks to complete (`patmat uninstall --wait`), resolve any `delivery_unknown` items via `patmat manage resolve-delivery`, or pass `patmat uninstall --continue-with-active-work` to proceed while keeping old queued items paused for reinstall."
                                            .to_string(),
                                    ),
                                });
                            }
                        }
                        Err(err) => {
                            if !parsed.purge_data && rt_paths.socket_path.exists() {
                                synced_via_daemon = true;
                                exec_plan.plan.conflicts.push(ConflictItem {
                                    component: "queue_resume_gate".to_string(),
                                    kind: "prepare_uninstall_failed".to_string(),
                                    severity: "error".to_string(),
                                    path: Some(
                                        QueueResumeGateStore::path_in(&env.patmat_state_dir)
                                            .to_string_lossy()
                                            .into_owned(),
                                    ),
                                    actual_source: None,
                                    actual_version: None,
                                    expected_source: None,
                                    expected_version: None,
                                    message: format!(
                                        "failed to prepare uninstall and arm queue resume gate via live daemon: {}",
                                        err.message
                                    ),
                                    next_step: Some(
                                        "Inspect state directory permissions and queue-resume-gate.json, then retry `patmat uninstall`."
                                            .to_string(),
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }

        if !synced_via_daemon && !parsed.continue_with_active_work {
            match inspect_queue_inventory(&env) {
                QueueInventory::Incomplete { work, reason } => {
                    if let Some(ref mut ui) = exec_plan.plan.uninstall_impact {
                        ui.work = work.clone();
                        ui.pause_by_default = true;
                        ui.pause_enforced = true;
                    }
                    if !exec_plan
                        .plan
                        .incomplete_checks
                        .iter()
                        .any(|ic| ic.check == "active_work_inventory")
                    {
                        exec_plan.plan.incomplete_checks.push(IncompleteCheck {
                            check: "active_work_inventory".to_string(),
                            reason: reason.clone(),
                        });
                    }
                    exec_plan.plan.conflicts.push(ConflictItem {
                        component: "uninstall_work_guard".to_string(),
                        kind: "incomplete_active_work_inventory".to_string(),
                        severity: "error".to_string(),
                        path: Some(env.patmat_state_dir.to_string_lossy().into_owned()),
                        actual_source: None,
                        actual_version: None,
                        expected_source: None,
                        expected_version: None,
                        message: format!(
                            "uninstall paused by default: active-work inventory became incomplete before apply ({reason}); cannot verify whether queued or running tasks exist in state.sqlite3/WAL."
                        ),
                        next_step: Some(
                            "Start the daemon cleanly or inspect state.sqlite3/state.sqlite3-wal before uninstalling, or pass `patmat uninstall --continue-with-active-work` to proceed with a conservative full-pause gate (cutoff=null)."
                                .to_string(),
                        ),
                    });
                    if work.has_blocking_work() {
                        exec_plan.plan.conflicts.push(ConflictItem {
                            component: "uninstall_work_guard".to_string(),
                            kind: "active_work_pause_guard".to_string(),
                            severity: "error".to_string(),
                            path: Some(env.patmat_state_dir.to_string_lossy().into_owned()),
                            actual_source: None,
                            actual_version: None,
                            expected_source: None,
                            expected_version: None,
                            message: format!(
                                "uninstall paused by default: detected active/pending work concurrently before apply (running={}, queued={}, delivery_unknown={}); wait with `patmat uninstall --wait` or rerun with --continue-with-active-work.",
                                work.running_count, work.queued_count, work.delivery_unknown_count
                            ),
                            next_step: Some(
                                "Wait for tasks to complete (`patmat uninstall --wait`), resolve any `delivery_unknown` items via `patmat manage resolve-delivery`, or pass `patmat uninstall --continue-with-active-work` to proceed while keeping old queued items paused for reinstall."
                                    .to_string(),
                            ),
                        });
                    }
                }
                QueueInventory::Complete {
                    work: fresh_work, ..
                }
                | QueueInventory::Absent { work: fresh_work } => {
                    if fresh_work.has_blocking_work() {
                        if let Some(ref mut ui) = exec_plan.plan.uninstall_impact {
                            ui.work = fresh_work.clone();
                            ui.pause_by_default = true;
                            ui.pause_enforced = true;
                        }
                        exec_plan.plan.conflicts.push(ConflictItem {
                            component: "uninstall_work_guard".to_string(),
                            kind: "active_work_pause_guard".to_string(),
                            severity: "error".to_string(),
                            path: Some(env.patmat_state_dir.to_string_lossy().into_owned()),
                            actual_source: None,
                            actual_version: None,
                            expected_source: None,
                            expected_version: None,
                            message: format!(
                                "uninstall paused by default: detected active/pending work concurrently before apply (running={}, queued={}, delivery_unknown={}); wait with `patmat uninstall --wait` or rerun with --continue-with-active-work.",
                                fresh_work.running_count,
                                fresh_work.queued_count,
                                fresh_work.delivery_unknown_count
                            ),
                            next_step: Some(
                                "Wait for tasks to complete (`patmat uninstall --wait`), resolve any `delivery_unknown` items via `patmat manage resolve-delivery`, or pass `patmat uninstall --continue-with-active-work` to proceed while keeping old queued items paused for reinstall."
                                    .to_string(),
                            ),
                        });
                    }
                }
            }
        }
    }

    // Pre-parse / pre-flight blocking gate: ZERO files or links are modified if ANY target
    // config failed to parse or a fatal prerequisite failed.
    if exec_plan.plan.has_blocking_errors() {
        if parsed.as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&exec_plan.plan.to_json_envelope())
                    .unwrap_or_default()
            );
        }
        for pe in &exec_plan.plan.parse_errors {
            eprintln!(
                "patmat: install_failed: {} ({}): {} (original preserved unchanged)\n  {}",
                pe.path, pe.format, pe.reason, pe.next_step
            );
        }
        for c in exec_plan
            .plan
            .conflicts
            .iter()
            .filter(|c| c.severity == "error")
        {
            eprintln!("patmat: install_failed: {}", c.message);
            if let Some(ref ns) = c.next_step {
                eprintln!("  {ns}");
            }
        }
        return ErrorCode::InstallFailed.exit_code();
    }

    match apply_execution_plan(&env, exec_plan, None) {
        Ok(mut res) => {
            if mode == "install" && parsed.pause_old_queue {
                let arm_err: Option<PatmatError> = match fs::symlink_metadata(&env.patmat_state_dir) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => Some(
                        PatmatError::new(
                            ErrorCode::InstallFailed,
                            format!(
                                "failed to inspect state dir {} for --pause-old-queue: {e}",
                                env.patmat_state_dir.display()
                            ),
                        )
                        .with_stage("install"),
                    ),
                    Ok(m)
                        if m.file_type().is_symlink()
                            || !m.file_type().is_dir()
                            || is_windows_reparse_point_meta(&m) =>
                    {
                        Some(
                            PatmatError::new(
                                ErrorCode::InstallFailed,
                                format!(
                                    "refusing symlinked, reparse-point, or non-directory state dir {} for --pause-old-queue",
                                    env.patmat_state_dir.display()
                                ),
                            )
                            .with_stage("install"),
                        )
                    }
                    Ok(_) => {
                        let (
                            fresh_summary,
                            fresh_cutoff,
                            fresh_notif_cutoff,
                            fresh_pending_notifications,
                        ) = match inspect_queue_inventory(&env) {
                            QueueInventory::Complete {
                                work,
                                cutoff,
                                max_notification_seq,
                                pending_notification_count,
                            } => (
                                work,
                                Some(cutoff),
                                max_notification_seq,
                                Some(pending_notification_count),
                            ),
                            QueueInventory::Absent { work } => {
                                (work, Some(0), Some(0), Some(0))
                            }
                            QueueInventory::Incomplete { work, reason } => {
                                res.warnings
                                    .push(format!("incomplete/active_work_inventory: {reason}"));
                                res.plan.incomplete_checks.push(IncompleteCheck {
                                    check: "active_work_inventory".to_string(),
                                    reason,
                                });
                                // Incomplete snapshot -> conservative full-pause gate
                                // (`max_paused_queue_seq=None`, `max_paused_notification_seq=None`).
                                (work, None, None, None)
                            }
                        };
                        let existing_summary = if fresh_summary.total_active() > 0 {
                            fresh_summary
                        } else {
                            res.plan
                                .queue_resume_gate
                                .as_ref()
                                .map(|g| g.pending_snapshot.clone())
                                .unwrap_or_else(|| UninstallWorkSummary {
                                    source: "pre_reinstall_hook".to_string(),
                                    ..UninstallWorkSummary::default()
                                })
                        };
                        match QueueResumeGateStore::arm_with_cutoffs(
                            &env.patmat_state_dir,
                            effective_uid(),
                            QueuePauseReason::PreReinstallHook,
                            now_utc_ms(),
                            Some(VERSION.to_string()),
                            existing_summary,
                            fresh_cutoff,
                            fresh_notif_cutoff,
                            fresh_pending_notifications,
                        ) {
                            Ok(gate) => {
                                res.plan.queue_resume_gate = Some(gate);
                                None
                            }
                            Err(err) => Some(
                                PatmatError::new(
                                    ErrorCode::InstallFailed,
                                    format!(
                                        "install --pause-old-queue failed to persist queue-resume-gate.json: {}",
                                        err.message
                                    ),
                                )
                                .with_stage("install")
                                .with_target(
                                    QueueResumeGateStore::path_in(&env.patmat_state_dir)
                                        .to_string_lossy()
                                        .into_owned(),
                                ),
                            ),
                        }
                    }
                };
                if let Some(err) = arm_err {
                    let err = err
                        .with_next_step(
                            "Inspect state directory permissions and queue-resume-gate.json, then retry `patmat install --pause-old-queue`.",
                        )
                        .normalized();
                    if parsed.as_json {
                        let doc = json!({
                            "ok": false,
                            "error": err,
                            "data": {
                                "mode": mode,
                                "dry_run": false,
                                "plan": res.plan,
                            },
                            "warnings": res.warnings,
                        });
                        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                    } else {
                        eprintln!("patmat: install_failed: {}", err.message);
                    }
                    return ErrorCode::InstallFailed.exit_code();
                }
            }
            if parsed.as_json {
                let doc = if mode == "uninstall" {
                    json!({
                        "ok": true,
                        "data": {
                            "mode": mode,
                            "dry_run": false,
                            "purge_data": parsed.purge_data,
                            "purged_paths": res.purged_paths,
                            "left_in_place": res.left_in_place,
                            "backup_dir": res.backup_dir,
                            "backups": res.backups,
                            "manifest_path": res.manifest_path,
                            "applied_steps": res.applied_steps,
                            "plan": res.plan,
                        },
                        "warnings": res.warnings,
                    })
                } else {
                    let mut data = json!({
                        "mode": mode,
                        "dry_run": false,
                        "backup_dir": res.backup_dir,
                        "backups": res.backups,
                        "manifest_path": res.manifest_path,
                        "applied_steps": res.applied_steps,
                        "plan": res.plan,
                    });
                    if !res.left_in_place.is_empty() {
                        data["left_in_place"] = json!(res.left_in_place);
                    }
                    json!({
                        "ok": true,
                        "data": data,
                        "warnings": res.warnings,
                    })
                };
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                for line in &res.output_lines {
                    println!("{line}");
                }
            }
            0
        }
        Err(failure) => {
            if parsed.as_json {
                let err = PatmatError::new(
                    ErrorCode::InstallFailed,
                    format!(
                        "{} failed during {}: {}",
                        failure.recovery.mode, failure.recovery.failed_step, failure.recovery.error
                    ),
                )
                .with_stage("install")
                .with_next_step(
                    "Inspect the recovery_manifest entries and backups to restore or retry.",
                )
                .normalized();
                let doc = json!({
                    "ok": false,
                    "error": err,
                    "data": {
                        "recovery_manifest": failure.recovery,
                    },
                    "warnings": [],
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                for line in &failure.output_lines {
                    println!("{line}");
                }
                eprintln!("\npatmat: install_failed: {}", failure.recovery.error);
                eprintln!("{}", failure.recovery.render_text());
            }
            ErrorCode::InstallFailed.exit_code()
        }
    }
}

/// Successful apply outcome returned by [`apply_execution_plan`].
#[derive(Clone, Debug)]
pub struct ApplySuccess {
    pub output_lines: Vec<String>,
    pub backup_dir: Option<String>,
    pub backups: Vec<crate::install::fs_safe::BackupRecord>,
    pub manifest_path: Option<String>,
    pub applied_steps: Vec<AppliedStep>,
    pub purged_paths: Vec<String>,
    pub left_in_place: Vec<LeftInPlaceEntry>,
    pub plan: crate::install::plan::OperationPlan,
    pub warnings: Vec<String>,
}

/// Failed apply outcome carrying the complete [`RecoveryManifest`].
#[derive(Clone, Debug)]
pub struct ApplyFailure {
    pub output_lines: Vec<String>,
    pub recovery: RecoveryManifest,
}

type BeforeWriteHook<'a> = Option<&'a mut dyn FnMut(&Path)>;

fn manifest_entry_matches(
    entry: &ManifestEntry,
    expected_kind: EntryKind,
    logical_path: &Path,
) -> bool {
    entry.kind == expected_kind && logical_paths_match(Path::new(&entry.path), logical_path)
}

/// Execute a pre-validated [`ExecutionPlan`] with immutable timestamped backups, pre-write
/// concurrency checks, atomic writes, read-back validation, ownership manifest persistence, and
/// structured [`RecoveryManifest`] generation on mid-flight failure.
pub fn apply_execution_plan(
    env: &InstallEnv,
    mut exec_plan: ExecutionPlan,
    mut before_write_hook: BeforeWriteHook<'_>,
) -> Result<ApplySuccess, Box<ApplyFailure>> {
    let mode = exec_plan.plan.mode.clone();
    let is_install = mode == "install";
    let purge_data = exec_plan.plan.purge_data;
    let mut backups = BackupSession::new(env.install_state_dir.clone());
    let mut applied_steps: Vec<AppliedStep> = Vec::new();
    let mut output_lines: Vec<String> = Vec::new();
    let mut purged_paths: Vec<String> = Vec::new();
    let mut preserved_left_in_place: Vec<LeftInPlaceEntry> = Vec::new();

    let mut manifest = match exec_plan.existing_manifest {
        Some(mut m) => {
            m.patmat_version = VERSION.to_string();
            m.repo_root = env.repo_root.to_string_lossy().into_owned();
            m.shim_path = env.shim_path.to_string_lossy().into_owned();
            m.binary_path = env
                .binary_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned());
            m.git_commit = exec_plan.plan.git_commit.clone();
            if is_install {
                m.pinned_ref = exec_plan.plan.pinned_ref.clone();
            }
            m
        }
        None => InstallManifest::new(
            VERSION,
            env.repo_root.to_string_lossy(),
            env.shim_path.to_string_lossy(),
            env.binary_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            exec_plan.plan.git_commit.clone(),
            exec_plan.plan.pinned_ref.clone(),
        ),
    };
    let manifest_existed_before = InstallManifest::manifest_path(&env.install_state_dir).is_file();

    // Pre-flight guard for `--purge-data`: fail closed BEFORE touching any file or link if the
    // daemon is currently running or if a test-mode purge targets real user directories.
    if purge_data {
        if let Err((failed_step, failed_path, reason)) = verify_purge_preconditions(env) {
            let pending_all: Vec<String> = exec_plan.ops.iter().map(describe_op).collect();
            return Err(build_failure(
                env,
                &mode,
                failed_step,
                failed_path.as_deref(),
                reason,
                &backups,
                &applied_steps,
                pending_all,
                &mut manifest,
                is_install,
                output_lines,
            ));
        }
    }

    let mut herdr_integration_status_cache: Option<String> = None;
    let mut current_header: Option<String> = None;
    // Always show `patmat command:` header first for compatibility with Phase 1 output.
    output_lines.push("patmat command:".to_string());
    let mut printed_patmat_command_header = true;

    let ensure_header = |hdr: &Option<String>,
                         cur: &mut Option<String>,
                         printed_cmd: &mut bool,
                         out: &mut Vec<String>| {
        match hdr {
            None => {
                if !*printed_cmd {
                    out.push("patmat command:".to_string());
                    *printed_cmd = true;
                    *cur = None;
                }
            }
            Some(h) => {
                if cur.as_deref() != Some(h.as_str()) {
                    out.push(format!("{h}:"));
                    *cur = Some(h.clone());
                }
            }
        }
    };

    let total_ops = exec_plan.ops.len();
    for (idx, op) in exec_plan.ops.iter().enumerate() {
        let pending_after =
            || -> Vec<String> { exec_plan.ops[idx + 1..].iter().map(describe_op).collect() };

        let (_, now_rfc) = now_utc_timestamps();

        match op {
            PlannedOp::PrintNote {
                cli_header,
                message,
            } => {
                ensure_header(
                    cli_header,
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                output_lines.push(message.clone());
            }

            PlannedOp::RecordNoop {
                id,
                entry_kind,
                component,
                cli_header,
                path,
                target,
                managed_section,
                content_sha256,
                section_sha256,
                status_message,
                preserve_existing_ownership,
                adopt_legacy_ownership,
            } => {
                ensure_header(
                    cli_header,
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                output_lines.push(status_message.clone());
                if is_install {
                    match manifest.find_entry(id).cloned() {
                        Some(p) if !manifest_entry_matches(&p, *entry_kind, path) => {
                            // Never inherit ownership from a historical manifest entry whose kind
                            // or logical path differs, and never overwrite that entry during a
                            // no-op install.
                        }
                        prev => {
                            let (
                                ownership,
                                preexisting,
                                backup_path,
                                keep_target,
                                keep_managed_section,
                                keep_content_sha,
                                keep_section_sha,
                            ) = match prev {
                                Some(p) if *preserve_existing_ownership => (
                                    p.ownership,
                                    p.preexisting,
                                    p.backup_path,
                                    // Preserve original installer-recorded target, managed_section,
                                    // and digests verbatim so missing deletion credentials are
                                    // never backfilled and mismatched/post-install values are
                                    // never silently overwritten during a no-op install.
                                    p.target,
                                    p.managed_section,
                                    p.content_sha256,
                                    p.section_sha256,
                                ),
                                _ => {
                                    // Only adopt untracked artifacts when migrating from a
                                    // manifest-less Phase 1 install explicitly verified by the
                                    // planner; all other already-present entries stay Preexisting.
                                    let (own, pre) = if *adopt_legacy_ownership {
                                        if *entry_kind == EntryKind::Symlink {
                                            (EntryOwnership::Created, false)
                                        } else {
                                            (EntryOwnership::Modified, true)
                                        }
                                    } else {
                                        (EntryOwnership::Preexisting, true)
                                    };
                                    (
                                        own,
                                        pre,
                                        None,
                                        target.as_ref().map(|p| p.to_string_lossy().into_owned()),
                                        managed_section.clone(),
                                        content_sha256.clone(),
                                        if *adopt_legacy_ownership {
                                            section_sha256.clone()
                                        } else {
                                            None
                                        },
                                    )
                                }
                            };
                            manifest.upsert_entry(ManifestEntry {
                                id: id.clone(),
                                kind: *entry_kind,
                                component: component.clone(),
                                path: path.to_string_lossy().into_owned(),
                                target: keep_target,
                                ownership,
                                managed_section: keep_managed_section,
                                content_sha256: keep_content_sha,
                                section_sha256: keep_section_sha,
                                preexisting,
                                backup_path,
                                updated_at: now_rfc,
                            });
                        }
                    }
                }
            }

            PlannedOp::EnsureSymlink {
                id,
                component,
                cli_header,
                link_path,
                target,
            } => {
                ensure_header(
                    cli_header,
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                // Re-check idempotently (handles shared ~/.agents/skills/pat-mat across codex & agy).
                if let Ok(meta) = fs::symlink_metadata(link_path) {
                    if meta.file_type().is_symlink()
                        && fs::read_link(link_path).ok().as_deref() == Some(target.as_path())
                    {
                        output_lines.push(format!("  ready      {}", link_path.display()));
                        manifest.upsert_entry(ManifestEntry {
                            id: id.clone(),
                            kind: EntryKind::Symlink,
                            component: component.clone(),
                            path: link_path.to_string_lossy().into_owned(),
                            target: Some(target.to_string_lossy().into_owned()),
                            ownership: EntryOwnership::Created,
                            managed_section: None,
                            content_sha256: None,
                            section_sha256: None,
                            preexisting: false,
                            backup_path: None,
                            updated_at: now_rfc,
                        });
                        continue;
                    }
                    let err_msg = format!(
                        "{} appeared concurrently before symlink creation",
                        link_path.display()
                    );
                    return Err(build_failure(
                        env,
                        &mode,
                        id,
                        Some(link_path),
                        err_msg,
                        &backups,
                        &applied_steps,
                        pending_after(),
                        &mut manifest,
                        is_install,
                        output_lines,
                    ));
                }

                if let Some(parent) = link_path.parent() {
                    if let Err(e) = fs::create_dir_all(parent) {
                        return Err(build_failure(
                            env,
                            &mode,
                            id,
                            Some(link_path),
                            format!("failed to create directory {}: {e}", parent.display()),
                            &backups,
                            &applied_steps,
                            pending_after(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                }
                if let Err(e) = create_install_symlink(target, link_path) {
                    return Err(build_failure(
                        env,
                        &mode,
                        id,
                        Some(link_path),
                        format!(
                            "failed to symlink {} -> {}: {e}",
                            link_path.display(),
                            target.display()
                        ),
                        &backups,
                        &applied_steps,
                        pending_after(),
                        &mut manifest,
                        is_install,
                        output_lines,
                    ));
                }
                output_lines.push(format!(
                    "  linked     {} -> {}",
                    link_path.display(),
                    target.display()
                ));
                applied_steps.push(AppliedStep {
                    step: id.clone(),
                    action: "create_symlink".to_string(),
                    path: link_path.to_string_lossy().into_owned(),
                    real_target: Some(target.to_string_lossy().into_owned()),
                    backup_path: None,
                    restore_hint: format!("rm -f \"{}\"", link_path.display()),
                });
                manifest.upsert_entry(ManifestEntry {
                    id: id.clone(),
                    kind: EntryKind::Symlink,
                    component: component.clone(),
                    path: link_path.to_string_lossy().into_owned(),
                    target: Some(target.to_string_lossy().into_owned()),
                    ownership: EntryOwnership::Created,
                    managed_section: None,
                    content_sha256: None,
                    section_sha256: None,
                    preexisting: false,
                    backup_path: None,
                    updated_at: now_rfc,
                });
            }

            PlannedOp::RemoveSymlink {
                id,
                cli_header,
                link_path,
                expected_target,
            } => {
                ensure_header(
                    cli_header,
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                let cur = fs::read_link(link_path).ok();
                if cur.as_deref() != Some(expected_target.as_path()) {
                    return Err(build_failure(
                        env,
                        &mode,
                        id,
                        Some(link_path),
                        format!(
                            "symlink {} changed concurrently before removal",
                            link_path.display()
                        ),
                        &backups,
                        &applied_steps,
                        pending_after(),
                        &mut manifest,
                        is_install,
                        output_lines,
                    ));
                }
                if let Err(e) = remove_symlink_path(link_path) {
                    return Err(build_failure(
                        env,
                        &mode,
                        id,
                        Some(link_path),
                        format!("failed to remove symlink {}: {e}", link_path.display()),
                        &backups,
                        &applied_steps,
                        pending_after(),
                        &mut manifest,
                        is_install,
                        output_lines,
                    ));
                }
                output_lines.push(format!("  removed    {}", link_path.display()));
                applied_steps.push(AppliedStep {
                    step: id.clone(),
                    action: "remove_symlink".to_string(),
                    path: link_path.to_string_lossy().into_owned(),
                    real_target: Some(expected_target.to_string_lossy().into_owned()),
                    backup_path: None,
                    restore_hint: format!(
                        "ln -s \"{}\" \"{}\"",
                        expected_target.display(),
                        link_path.display()
                    ),
                });
                manifest.remove_entry(id);
                // Also clean codex/agy shared skill entry id if present
                if link_path.ends_with(".agents/skills/pat-mat") {
                    manifest.remove_entry("skill:codex");
                    manifest.remove_entry("skill:agy");
                }
            }

            PlannedOp::WriteConfigFile {
                id,
                entry_kind,
                component,
                cli_header,
                managed_section,
                backup_label,
                snapshot,
                new_bytes,
                create_mode,
                validation_kind,
                section_sha256,
                section_preexisting,
                status_message,
                is_uninstall_removal,
            } => {
                ensure_header(
                    cli_header,
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );

                let backup_rec = if snapshot.existed {
                    match backups.backup_snapshot(snapshot, backup_label) {
                        Ok(rec) => Some(rec),
                        Err(e) => {
                            return Err(build_failure(
                                env,
                                &mode,
                                id,
                                Some(&snapshot.logical_path),
                                format!("backup failed before write: {e}"),
                                &backups,
                                &applied_steps,
                                pending_after(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                    }
                } else {
                    None
                };

                if let Some(ref mut hook) = before_write_hook {
                    hook(&snapshot.logical_path);
                }

                let vk = *validation_kind;
                let verified =
                    match atomic_write_verified(snapshot, new_bytes, *create_mode, |readback| {
                        validate_written_bytes(readback, vk)
                    }) {
                        Ok(v) => v,
                        Err(e) => {
                            return Err(build_failure(
                                env,
                                &mode,
                                id,
                                Some(&snapshot.logical_path),
                                e.to_string(),
                                &backups,
                                &applied_steps,
                                pending_after(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                    };

                output_lines.push(status_message.clone());

                let (restore_hint, bak_path_opt) = if let Some(ref bak) = backup_rec {
                    (
                        format!(
                            "cp \"{}\" \"{}\" && chmod {:04o} \"{}\"",
                            bak.backup_path,
                            verified.real_target.display(),
                            bak.original_mode & 0o777,
                            verified.real_target.display()
                        ),
                        Some(bak.backup_path.clone()),
                    )
                } else {
                    (
                        format!("rm -f \"{}\"", verified.real_target.display()),
                        None,
                    )
                };

                applied_steps.push(AppliedStep {
                    step: id.clone(),
                    action: if *is_uninstall_removal {
                        "clean_config".to_string()
                    } else if snapshot.existed {
                        "update_config".to_string()
                    } else {
                        "create_config".to_string()
                    },
                    path: snapshot.logical_path.to_string_lossy().into_owned(),
                    real_target: Some(verified.real_target.to_string_lossy().into_owned()),
                    backup_path: bak_path_opt.clone(),
                    restore_hint,
                });

                if *is_uninstall_removal {
                    manifest.remove_entry(id);
                } else {
                    let prev_own = manifest
                        .find_entry(id)
                        .filter(|e| manifest_entry_matches(e, *entry_kind, &snapshot.logical_path))
                        .map(|e| e.ownership);
                    let ownership = if *section_preexisting
                        && !matches!(
                            prev_own,
                            Some(EntryOwnership::Created | EntryOwnership::Modified)
                        ) {
                        EntryOwnership::Preexisting
                    } else {
                        match prev_own {
                            Some(EntryOwnership::Created) => EntryOwnership::Created,
                            _ if !snapshot.existed => EntryOwnership::Created,
                            _ => EntryOwnership::Modified,
                        }
                    };
                    manifest.upsert_entry(ManifestEntry {
                        id: id.clone(),
                        kind: *entry_kind,
                        component: component.clone(),
                        path: snapshot.logical_path.to_string_lossy().into_owned(),
                        target: Some(verified.real_target.to_string_lossy().into_owned()),
                        ownership,
                        managed_section: managed_section.clone(),
                        content_sha256: Some(verified.new_sha256),
                        section_sha256: section_sha256.clone(),
                        preexisting: snapshot.existed || *section_preexisting,
                        backup_path: bak_path_opt,
                        updated_at: now_rfc,
                    });
                }
            }

            PlannedOp::HerdrIntegrationInstall {
                id,
                cli_bin,
                herdr_id,
            } => {
                ensure_header(
                    &Some(cli_bin.clone()),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                let status = herdr_integration_status_cache.get_or_insert_with(|| {
                    run_herdr_cmd(env, &["integration", "status"]).unwrap_or_default()
                });
                let is_current = status.lines().any(|line| {
                    line.starts_with(herdr_id.as_str())
                        && line
                            .as_bytes()
                            .get(herdr_id.len())
                            .is_some_and(|&b| b == b' ' || b == b':' || b == b'(')
                        && line.contains(": current")
                });
                if is_current {
                    output_lines.push(format!("  ready      herdr integration {herdr_id}"));
                    let expected_path = format!("herdr integration {herdr_id}");
                    match manifest.find_entry(id).cloned() {
                        Some(e)
                            if e.kind != EntryKind::HerdrIntegration || e.path != expected_path =>
                        {
                            // Leave mismatched-kind/path historical entries untouched during a
                            // no-op install.
                        }
                        prev => {
                            let (ownership, preexisting) = match prev {
                                Some(e) => (e.ownership, e.preexisting),
                                None => (EntryOwnership::Preexisting, true),
                            };
                            manifest.upsert_entry(ManifestEntry {
                                id: id.clone(),
                                kind: EntryKind::HerdrIntegration,
                                component: "herdr_integration".to_string(),
                                path: expected_path,
                                target: None,
                                ownership,
                                managed_section: None,
                                content_sha256: None,
                                section_sha256: None,
                                preexisting,
                                backup_path: None,
                                updated_at: now_rfc,
                            });
                        }
                    }
                } else if run_herdr_cmd(env, &["integration", "install", herdr_id]).is_some() {
                    output_lines.push(format!("  installed  herdr integration {herdr_id}"));
                    manifest.upsert_entry(ManifestEntry {
                        id: id.clone(),
                        kind: EntryKind::HerdrIntegration,
                        component: "herdr_integration".to_string(),
                        path: format!("herdr integration {herdr_id}"),
                        target: None,
                        ownership: EntryOwnership::Created,
                        managed_section: None,
                        content_sha256: None,
                        section_sha256: None,
                        preexisting: false,
                        backup_path: None,
                        updated_at: now_rfc,
                    });
                } else {
                    output_lines.push(format!(
                        "  todo       herdr integration {herdr_id}; run herdr integration install {herdr_id} by hand"
                    ));
                }
            }

            PlannedOp::CopyCardsMod {
                mod_dir,
                fresh_dir,
                files,
            } => {
                ensure_header(
                    &Some("Herdr app".to_string()),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                if files.iter().any(|f| f.changed) || !mod_dir.is_dir() {
                    if let Err(e) = fs::create_dir_all(mod_dir) {
                        return Err(build_failure(
                            env,
                            &mode,
                            "cards_mod:dir",
                            Some(mod_dir),
                            format!("failed to create {}: {e}", mod_dir.display()),
                            &backups,
                            &applied_steps,
                            pending_after(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                }

                let mut any_changed = false;
                let mut any_skipped_user = false;
                for file in files {
                    if file.preserve_user_modified {
                        any_skipped_user = true;
                        if let Some(ref reason) = file.preserve_reason {
                            output_lines.push(format!("  skipped    {reason}"));
                        } else {
                            output_lines.push(format!(
                                "  skipped    {} was modified by user since install; left unchanged",
                                file.snapshot.logical_path.display()
                            ));
                        }
                        // Leave existing manifest entry and its original digest untouched so
                        // subsequent installs/uninstalls continue to detect and preserve local edits.
                        continue;
                    }
                    if !file.changed {
                        if !file.track_in_manifest {
                            continue;
                        }
                        match manifest.find_entry(&file.id).cloned() {
                            Some(p)
                                if !manifest_entry_matches(
                                    &p,
                                    EntryKind::CopiedFile,
                                    &file.snapshot.logical_path,
                                ) =>
                            {
                                continue;
                            }
                            prev => {
                                let (existing_own, prev_sha, prev_preexisting, prev_bak) =
                                    match prev {
                                        Some(p) => (
                                            p.ownership,
                                            p.content_sha256,
                                            p.preexisting,
                                            p.backup_path,
                                        ),
                                        None => (
                                            if file.adopt_legacy_ownership {
                                                EntryOwnership::Modified
                                            } else {
                                                EntryOwnership::Preexisting
                                            },
                                            if file.adopt_legacy_ownership {
                                                file.snapshot.orig_sha256.clone()
                                            } else {
                                                None
                                            },
                                            true,
                                            None,
                                        ),
                                    };
                                manifest.upsert_entry(ManifestEntry {
                                    id: file.id.clone(),
                                    kind: EntryKind::CopiedFile,
                                    component: "cards".to_string(),
                                    path: file.snapshot.logical_path.to_string_lossy().into_owned(),
                                    target: Some(
                                        env.repo_root
                                            .join("mods/patmat")
                                            .join(&file.filename)
                                            .to_string_lossy()
                                            .into_owned(),
                                    ),
                                    ownership: existing_own,
                                    managed_section: None,
                                    content_sha256: prev_sha,
                                    section_sha256: None,
                                    preexisting: prev_preexisting,
                                    backup_path: prev_bak,
                                    updated_at: now_rfc.clone(),
                                });
                            }
                        }
                        continue;
                    }
                    any_changed = true;
                    let bak_rec = if file.snapshot.existed {
                        match backups.backup_snapshot(
                            &file.snapshot,
                            &format!("cards-mod-{}", file.filename),
                        ) {
                            Ok(r) => Some(r),
                            Err(e) => {
                                return Err(build_failure(
                                    env,
                                    &mode,
                                    &file.id,
                                    Some(&file.snapshot.logical_path),
                                    format!("backup failed before mod copy: {e}"),
                                    &backups,
                                    &applied_steps,
                                    pending_after(),
                                    &mut manifest,
                                    is_install,
                                    output_lines,
                                ));
                            }
                        }
                    } else {
                        None
                    };

                    if let Some(ref mut hook) = before_write_hook {
                        hook(&file.snapshot.logical_path);
                    }

                    let vkind = if file.filename == "mod.json" {
                        ValidationKind::RawBytes
                    } else {
                        ValidationKind::Utf8Markdown
                    };
                    let verified = match atomic_write_verified(
                        &file.snapshot,
                        &file.new_bytes,
                        0o644,
                        |readback| {
                            if file.filename == "mod.json" {
                                serde_json::from_slice::<serde_json::Value>(readback)
                                    .map(|_| ())
                                    .map_err(|e| e.to_string())
                            } else {
                                validate_written_bytes(readback, vkind)
                            }
                        },
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            return Err(build_failure(
                                env,
                                &mode,
                                &file.id,
                                Some(&file.snapshot.logical_path),
                                e.to_string(),
                                &backups,
                                &applied_steps,
                                pending_after(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                    };

                    let (restore_hint, bak_path) = if let Some(ref b) = bak_rec {
                        (
                            format!(
                                "cp \"{}\" \"{}\" && chmod {:04o} \"{}\"",
                                b.backup_path,
                                verified.real_target.display(),
                                b.original_mode & 0o777,
                                verified.real_target.display()
                            ),
                            Some(b.backup_path.clone()),
                        )
                    } else {
                        (
                            format!("rm -f \"{}\"", verified.real_target.display()),
                            None,
                        )
                    };

                    applied_steps.push(AppliedStep {
                        step: file.id.clone(),
                        action: if file.snapshot.existed {
                            "update_mod_file".to_string()
                        } else {
                            "copy_mod_file".to_string()
                        },
                        path: file.snapshot.logical_path.to_string_lossy().into_owned(),
                        real_target: Some(verified.real_target.to_string_lossy().into_owned()),
                        backup_path: bak_path.clone(),
                        restore_hint,
                    });

                    let prev_own = manifest
                        .find_entry(&file.id)
                        .filter(|e| {
                            manifest_entry_matches(
                                e,
                                EntryKind::CopiedFile,
                                &file.snapshot.logical_path,
                            )
                        })
                        .map(|e| e.ownership);
                    let ownership = match prev_own {
                        Some(EntryOwnership::Created) => EntryOwnership::Created,
                        _ if !file.snapshot.existed => EntryOwnership::Created,
                        _ => EntryOwnership::Modified,
                    };
                    manifest.upsert_entry(ManifestEntry {
                        id: file.id.clone(),
                        kind: EntryKind::CopiedFile,
                        component: "cards".to_string(),
                        path: file.snapshot.logical_path.to_string_lossy().into_owned(),
                        target: Some(
                            env.repo_root
                                .join("mods/patmat")
                                .join(&file.filename)
                                .to_string_lossy()
                                .into_owned(),
                        ),
                        ownership,
                        managed_section: None,
                        content_sha256: Some(verified.new_sha256),
                        section_sha256: None,
                        preexisting: file.snapshot.existed,
                        backup_path: bak_path,
                        updated_at: now_rfc.clone(),
                    });
                }

                if any_changed {
                    output_lines.push(format!("  wrote      cards mod -> {}", mod_dir.display()));
                } else if !any_skipped_user {
                    output_lines.push(format!("  ready      {}", mod_dir.display()));
                }

                if *fresh_dir {
                    let mut opened = false;
                    if env.herdr_app_cli && run_path_cmd(env, "herdr-app", &["status"]).is_some() {
                        for _ in 0..5 {
                            thread::sleep(Duration::from_secs(1));
                            if run_path_cmd(
                                env,
                                "herdr-app",
                                &["do", "mod.open", "--name", "patmat"],
                            )
                            .is_some()
                            {
                                opened = true;
                                break;
                            }
                        }
                    }
                    if opened {
                        output_lines.push(
                            "  opened     the pat&mat cards window (reopen it from the command palette: pat&mat cards)"
                                .to_string(),
                        );
                    } else {
                        output_lines.push(
                            "  note       open the cards window from the command palette: pat&mat cards"
                                .to_string(),
                        );
                    }
                }
            }

            PlannedOp::RemoveCardsModDir { mod_dir, files } => {
                ensure_header(
                    &Some("Herdr app".to_string()),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                let mut removed_any = false;
                let mut skipped_any = false;
                for (fidx, f) in files.iter().enumerate() {
                    if !f.owned_and_unmodified {
                        skipped_any = true;
                        let reason = f
                            .preserve_reason
                            .as_deref()
                            .unwrap_or("was modified by user since install; left unchanged");
                        output_lines.push(format!(
                            "  skipped    {} {reason}",
                            f.snapshot.logical_path.display()
                        ));
                        continue;
                    }
                    let pending_with_rest = || -> Vec<String> {
                        let mut p: Vec<String> = files[fidx + 1..]
                            .iter()
                            .filter(|nf| nf.owned_and_unmodified)
                            .map(|nf| format!("remove {}", nf.snapshot.logical_path.display()))
                            .collect();
                        p.extend(pending_after());
                        p
                    };
                    if let Err(e) = verify_no_concurrent_change(&f.snapshot) {
                        return Err(build_failure(
                            env,
                            &mode,
                            &f.id,
                            Some(&f.snapshot.logical_path),
                            e.to_string(),
                            &backups,
                            &applied_steps,
                            pending_with_rest(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                    let bak_rec = match backups
                        .backup_snapshot(&f.snapshot, &format!("cards-mod-{}", f.filename))
                    {
                        Ok(rec) => rec,
                        Err(e) => {
                            return Err(build_failure(
                                env,
                                &mode,
                                &f.id,
                                Some(&f.snapshot.logical_path),
                                format!("backup failed before mod removal: {e}"),
                                &backups,
                                &applied_steps,
                                pending_with_rest(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                    };
                    if let Some(ref mut hook) = before_write_hook {
                        hook(&f.snapshot.logical_path);
                    }
                    if let Err(e) = verify_no_concurrent_change(&f.snapshot) {
                        return Err(build_failure(
                            env,
                            &mode,
                            &f.id,
                            Some(&f.snapshot.logical_path),
                            e.to_string(),
                            &backups,
                            &applied_steps,
                            pending_with_rest(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                    if let Err(e) = fs::remove_file(&f.snapshot.logical_path) {
                        return Err(build_failure(
                            env,
                            &mode,
                            &f.id,
                            Some(&f.snapshot.logical_path),
                            format!(
                                "failed to remove {}: {e}",
                                f.snapshot.logical_path.display()
                            ),
                            &backups,
                            &applied_steps,
                            pending_with_rest(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                    removed_any = true;
                    let restore_hint = format!(
                        "mkdir -p \"{}\" && cp \"{}\" \"{}\" && chmod {:04o} \"{}\"",
                        mod_dir.display(),
                        bak_rec.backup_path,
                        f.snapshot.logical_path.display(),
                        bak_rec.original_mode & 0o777,
                        f.snapshot.logical_path.display()
                    );
                    applied_steps.push(AppliedStep {
                        step: f.id.clone(),
                        action: "remove_mod_file".to_string(),
                        path: f.snapshot.logical_path.to_string_lossy().into_owned(),
                        real_target: Some(f.snapshot.real_target.to_string_lossy().into_owned()),
                        backup_path: Some(bak_rec.backup_path),
                        restore_hint,
                    });
                    manifest.remove_entry(&f.id);
                }

                // Remove the cards mod directory ONLY when strictly empty so unrelated user files
                // or Herdr app helper files inside mods/patmat/ are never deleted.
                if removed_any && mod_dir.is_dir() {
                    let is_empty = match fs::read_dir(mod_dir) {
                        Ok(mut entries) => entries.next().is_none(),
                        Err(e) => {
                            return Err(build_failure(
                                env,
                                &mode,
                                "cards_mod:dir",
                                Some(mod_dir),
                                format!("failed to inspect {}: {e}", mod_dir.display()),
                                &backups,
                                &applied_steps,
                                pending_after(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                    };
                    if is_empty {
                        if let Err(e) = fs::remove_dir(mod_dir) {
                            return Err(build_failure(
                                env,
                                &mode,
                                "cards_mod:dir",
                                Some(mod_dir),
                                format!("failed to remove empty dir {}: {e}", mod_dir.display()),
                                &backups,
                                &applied_steps,
                                pending_after(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                        output_lines.push(format!("  removed    {}", mod_dir.display()));
                        applied_steps.push(AppliedStep {
                            step: "cards_mod:dir".to_string(),
                            action: "remove_empty_dir".to_string(),
                            path: mod_dir.to_string_lossy().into_owned(),
                            real_target: None,
                            backup_path: None,
                            restore_hint: format!("mkdir -p \"{}\"", mod_dir.display()),
                        });
                    } else if skipped_any {
                        output_lines.push(format!(
                            "  cleaned    removed unmodified cards mod files from {} (kept remaining files)",
                            mod_dir.display()
                        ));
                    } else {
                        output_lines.push(format!(
                            "  cleaned    removed owned cards mod files from {} (kept non-empty directory)",
                            mod_dir.display()
                        ));
                    }
                }
            }
            PlannedOp::InstallMacosLaunchdService {
                id,
                unit_path,
                enable_login_autostart,
                snapshot,
                new_bytes,
                changed,
                preserve_user_modified,
                preserve_reason,
                adopt_legacy_ownership,
            } => {
                ensure_header(
                    &Some("macOS launchd service".to_string()),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                if *preserve_user_modified {
                    output_lines.push(format!(
                        "  preserved  {}",
                        preserve_reason.as_deref().unwrap_or("user-modified plist")
                    ));
                } else {
                    let mut bak_path_opt =
                        manifest.find_entry(id).and_then(|e| e.backup_path.clone());
                    let new_sha = if *changed {
                        let bak_rec = if snapshot.existed {
                            match backups.backup_snapshot(snapshot, "com.patmat.daemon.plist") {
                                Ok(rec) => Some(rec),
                                Err(e) => {
                                    return Err(build_failure(
                                        env,
                                        &mode,
                                        id,
                                        Some(unit_path),
                                        format!("backup failed before writing launchd plist: {e}"),
                                        &backups,
                                        &applied_steps,
                                        pending_after(),
                                        &mut manifest,
                                        is_install,
                                        output_lines,
                                    ));
                                }
                            }
                        } else {
                            None
                        };
                        if let Some(ref mut hook) = before_write_hook {
                            hook(unit_path);
                        }
                        let verified = match atomic_write_verified(
                            snapshot,
                            new_bytes,
                            0o644,
                            validate_launchd_plist,
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                return Err(build_failure(
                                    env,
                                    &mode,
                                    id,
                                    Some(unit_path),
                                    format!("failed to write launchd plist: {e}"),
                                    &backups,
                                    &applied_steps,
                                    pending_after(),
                                    &mut manifest,
                                    is_install,
                                    output_lines,
                                ));
                            }
                        };
                        let (restore_hint, bak_str) = if let Some(ref bak) = bak_rec {
                            (
                                format!(
                                    "cp \"{}\" \"{}\" && chmod {:04o} \"{}\"",
                                    bak.backup_path,
                                    verified.real_target.display(),
                                    bak.original_mode & 0o777,
                                    verified.real_target.display()
                                ),
                                Some(bak.backup_path.clone()),
                            )
                        } else {
                            (
                                format!("rm -f \"{}\"", verified.real_target.display()),
                                None,
                            )
                        };
                        bak_path_opt = bak_str.clone();
                        applied_steps.push(AppliedStep {
                            step: id.clone(),
                            action: if snapshot.existed {
                                "update_launchd_plist".to_string()
                            } else {
                                "create_launchd_plist".to_string()
                            },
                            path: unit_path.to_string_lossy().into_owned(),
                            real_target: Some(verified.real_target.to_string_lossy().into_owned()),
                            backup_path: bak_str,
                            restore_hint,
                        });
                        output_lines.push(format!(
                            "  {}  {} (RunAtLoad={}, KeepAlive.SuccessfulExit=false)",
                            if snapshot.existed {
                                "updated  "
                            } else {
                                "installed"
                            },
                            unit_path.display(),
                            enable_login_autostart
                        ));
                        verified.new_sha256
                    } else {
                        output_lines.push(format!(
                            "  unchanged  {} (RunAtLoad={})",
                            unit_path.display(),
                            enable_login_autostart
                        ));
                        snapshot
                            .orig_sha256
                            .clone()
                            .unwrap_or_else(|| crate::install::config::sha256_hex(new_bytes))
                    };

                    let prev_own = manifest
                        .find_entry(id)
                        .filter(|e| manifest_entry_matches(e, EntryKind::ServiceUnit, unit_path))
                        .map(|e| e.ownership);
                    let ownership = match prev_own {
                        Some(EntryOwnership::Created) => EntryOwnership::Created,
                        _ if !snapshot.existed || *adopt_legacy_ownership => {
                            EntryOwnership::Created
                        }
                        _ => EntryOwnership::Modified,
                    };
                    manifest.upsert_entry(ManifestEntry {
                        id: id.clone(),
                        kind: EntryKind::ServiceUnit,
                        component: "service".to_string(),
                        path: unit_path.to_string_lossy().into_owned(),
                        target: None,
                        ownership,
                        managed_section: Some(crate::service_macos::LAUNCHD_LABEL.to_string()),
                        content_sha256: Some(new_sha),
                        section_sha256: None,
                        preexisting: snapshot.existed && !*adopt_legacy_ownership,
                        backup_path: bak_path_opt,
                        updated_at: now_rfc.clone(),
                    });

                    let uid = effective_uid();
                    let runner = select_launchctl_runner(unit_path, uid);
                    let mgr = MacosLaunchdServiceManager::new(runner);
                    let report =
                        mgr.register_installed_unit(uid, unit_path, *enable_login_autostart);
                    if let Some(ref w) = report.warning {
                        if report.runner_kind != "noop_sandbox" {
                            output_lines.push(format!("  note       {w}"));
                        }
                    } else {
                        output_lines.push(format!(
                            "  registered {} in {} via {}",
                            report.service_target, report.domain, report.runner_kind
                        ));
                    }
                }
            }

            PlannedOp::UninstallMacosLaunchdService {
                id,
                unit_path,
                snapshot,
                remove_file,
                preserve_reason,
            } => {
                ensure_header(
                    &Some("macOS launchd service".to_string()),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                let uid = effective_uid();
                let runner = select_launchctl_runner(unit_path, uid);
                let mgr = MacosLaunchdServiceManager::new(runner);
                let report = mgr.unregister_unit(uid, unit_path);
                if report.runner_kind != "noop_sandbox" {
                    output_lines.push(format!(
                        "  unloaded   {} from {} via {}",
                        report.service_target, report.domain, report.runner_kind
                    ));
                }
                if *remove_file {
                    if let Some(snap) = snapshot {
                        let bak_rec = match backups.backup_snapshot(snap, "com.patmat.daemon.plist")
                        {
                            Ok(r) => Some(r),
                            Err(e) => {
                                return Err(build_failure(
                                    env,
                                    &mode,
                                    id,
                                    Some(unit_path),
                                    format!("backup failed before removing launchd plist: {e}"),
                                    &backups,
                                    &applied_steps,
                                    pending_after(),
                                    &mut manifest,
                                    is_install,
                                    output_lines,
                                ));
                            }
                        };
                        if let Err(e) = verify_no_concurrent_change(snap) {
                            return Err(build_failure(
                                env,
                                &mode,
                                id,
                                Some(unit_path),
                                e.to_string(),
                                &backups,
                                &applied_steps,
                                pending_after(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                        if let Err(e) = fs::remove_file(unit_path) {
                            if e.kind() != std::io::ErrorKind::NotFound {
                                return Err(build_failure(
                                    env,
                                    &mode,
                                    id,
                                    Some(unit_path),
                                    format!("failed to remove {}: {e}", unit_path.display()),
                                    &backups,
                                    &applied_steps,
                                    pending_after(),
                                    &mut manifest,
                                    is_install,
                                    output_lines,
                                ));
                            }
                        }
                        let (restore_hint, bak_str) = if let Some(ref bak) = bak_rec {
                            (
                                format!(
                                    "cp \"{}\" \"{}\" && chmod {:04o} \"{}\"",
                                    bak.backup_path,
                                    unit_path.display(),
                                    bak.original_mode & 0o777,
                                    unit_path.display()
                                ),
                                Some(bak.backup_path.clone()),
                            )
                        } else {
                            (
                                format!(
                                    "reinstall via `patmat install` to recreate {}",
                                    unit_path.display()
                                ),
                                None,
                            )
                        };
                        applied_steps.push(AppliedStep {
                            step: id.clone(),
                            action: "remove_launchd_plist".to_string(),
                            path: unit_path.to_string_lossy().into_owned(),
                            real_target: None,
                            backup_path: bak_str,
                            restore_hint,
                        });
                        manifest.remove_entry(id);
                        output_lines.push(format!("  removed    {}", unit_path.display()));
                    }
                } else if let Some(reason) = preserve_reason {
                    output_lines.push(format!("  preserved  {reason}"));
                }
            }

            PlannedOp::CopySkillFile {
                id,
                cli_header,
                skill_dir,
                src_path,
                snapshot,
                new_bytes,
                changed,
                preserve_user_modified,
                preserve_reason,
                track_in_manifest,
                shared_skill_dir,
            } => {
                ensure_header(
                    cli_header,
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                if *preserve_user_modified {
                    let msg = preserve_reason
                        .as_deref()
                        .unwrap_or("existing user skill file/directory preserved untouched");
                    output_lines.push(format!("  skipped    {msg}"));
                    continue;
                }
                if !*changed {
                    output_lines.push(format!("  ready      {}", snapshot.logical_path.display()));
                    if *track_in_manifest {
                        match manifest.find_entry(id).cloned() {
                            Some(p)
                                if !manifest_entry_matches(
                                    &p,
                                    EntryKind::CopiedFile,
                                    &snapshot.logical_path,
                                ) => {}
                            prev => {
                                let (own, sha, pre, bak) = match prev {
                                    Some(p) => (
                                        p.ownership,
                                        p.content_sha256,
                                        p.preexisting,
                                        p.backup_path,
                                    ),
                                    None => (EntryOwnership::Preexisting, None, true, None),
                                };
                                manifest.upsert_entry(ManifestEntry {
                                    id: id.clone(),
                                    kind: EntryKind::CopiedFile,
                                    component: "skill".to_string(),
                                    path: snapshot.logical_path.to_string_lossy().into_owned(),
                                    target: Some(src_path.to_string_lossy().into_owned()),
                                    ownership: own,
                                    managed_section: None,
                                    content_sha256: sha,
                                    section_sha256: None,
                                    preexisting: pre,
                                    backup_path: bak,
                                    updated_at: now_rfc.clone(),
                                });
                            }
                        }
                    }
                    continue;
                }

                // Shared `.agents/skills/pat-mat/SKILL.md` (codex + agy): if an earlier sibling op
                // in this same install run already wrote the exact target bytes, record ownership
                // idempotently without tripping concurrent-change detection.
                if *shared_skill_dir
                    && !snapshot.existed
                    && fs::read(&snapshot.logical_path).ok().as_deref()
                        == Some(new_bytes.as_slice())
                {
                    let new_sha = crate::install::config::sha256_hex(new_bytes);
                    output_lines.push(format!("  ready      {}", snapshot.logical_path.display()));
                    manifest.upsert_entry(ManifestEntry {
                        id: id.clone(),
                        kind: EntryKind::CopiedFile,
                        component: "skill".to_string(),
                        path: snapshot.logical_path.to_string_lossy().into_owned(),
                        target: Some(src_path.to_string_lossy().into_owned()),
                        ownership: EntryOwnership::Created,
                        managed_section: None,
                        content_sha256: Some(new_sha),
                        section_sha256: None,
                        preexisting: false,
                        backup_path: None,
                        updated_at: now_rfc.clone(),
                    });
                    continue;
                }

                if let Ok(dmeta) = fs::symlink_metadata(skill_dir) {
                    let unsafe_dir = dmeta.file_type().is_symlink()
                        || !dmeta.file_type().is_dir()
                        || is_windows_reparse_point_meta(&dmeta);
                    if unsafe_dir {
                        return Err(build_failure(
                            env,
                            &mode,
                            id,
                            Some(skill_dir),
                            format!(
                                "refusing to write skill into symlink, reparse point, or non-directory {}",
                                skill_dir.display()
                            ),
                            &backups,
                            &applied_steps,
                            pending_after(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                } else if let Err(e) = fs::create_dir_all(skill_dir) {
                    return Err(build_failure(
                        env,
                        &mode,
                        id,
                        Some(skill_dir),
                        format!("failed to create skill dir {}: {e}", skill_dir.display()),
                        &backups,
                        &applied_steps,
                        pending_after(),
                        &mut manifest,
                        is_install,
                        output_lines,
                    ));
                }

                let bak_rec = if snapshot.existed {
                    match backups.backup_snapshot(snapshot, &format!("skill-{id}")) {
                        Ok(r) => Some(r),
                        Err(e) => {
                            return Err(build_failure(
                                env,
                                &mode,
                                id,
                                Some(&snapshot.logical_path),
                                format!("backup failed before skill copy: {e}"),
                                &backups,
                                &applied_steps,
                                pending_after(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                    }
                } else {
                    None
                };

                if let Some(ref mut hook) = before_write_hook {
                    hook(&snapshot.logical_path);
                }

                let verified = match atomic_write_verified(snapshot, new_bytes, 0o644, |readback| {
                    validate_written_bytes(readback, ValidationKind::Utf8Markdown)
                }) {
                    Ok(v) => v,
                    Err(e) => {
                        return Err(build_failure(
                            env,
                            &mode,
                            id,
                            Some(&snapshot.logical_path),
                            e.to_string(),
                            &backups,
                            &applied_steps,
                            pending_after(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                };

                let (restore_hint, bak_path) = if let Some(ref b) = bak_rec {
                    (
                        format!(
                            "cp \"{}\" \"{}\"",
                            b.backup_path,
                            verified.real_target.display()
                        ),
                        Some(b.backup_path.clone()),
                    )
                } else {
                    (
                        format!("rm -f \"{}\"", verified.real_target.display()),
                        None,
                    )
                };

                output_lines.push(format!(
                    "  copied     {} -> {}",
                    src_path.display(),
                    snapshot.logical_path.display()
                ));
                applied_steps.push(AppliedStep {
                    step: id.clone(),
                    action: if snapshot.existed {
                        "update_skill_file".to_string()
                    } else {
                        "copy_skill_file".to_string()
                    },
                    path: snapshot.logical_path.to_string_lossy().into_owned(),
                    real_target: Some(verified.real_target.to_string_lossy().into_owned()),
                    backup_path: bak_path.clone(),
                    restore_hint,
                });

                let prev_own = manifest
                    .find_entry(id)
                    .filter(|e| {
                        manifest_entry_matches(e, EntryKind::CopiedFile, &snapshot.logical_path)
                    })
                    .map(|e| e.ownership);
                let ownership = match prev_own {
                    Some(EntryOwnership::Created) => EntryOwnership::Created,
                    _ if !snapshot.existed => EntryOwnership::Created,
                    _ => EntryOwnership::Modified,
                };
                manifest.upsert_entry(ManifestEntry {
                    id: id.clone(),
                    kind: EntryKind::CopiedFile,
                    component: "skill".to_string(),
                    path: snapshot.logical_path.to_string_lossy().into_owned(),
                    target: Some(src_path.to_string_lossy().into_owned()),
                    ownership,
                    managed_section: None,
                    content_sha256: Some(verified.new_sha256),
                    section_sha256: None,
                    preexisting: snapshot.existed,
                    backup_path: bak_path,
                    updated_at: now_rfc.clone(),
                });
            }

            PlannedOp::RemoveSkillFile {
                id,
                cli_header,
                skill_dir,
                snapshot,
                owned_and_unmodified,
                preserve_reason,
            } => {
                ensure_header(
                    cli_header,
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                if !*owned_and_unmodified {
                    let reason = preserve_reason
                        .as_deref()
                        .unwrap_or("was modified by user since install; left unchanged");
                    output_lines.push(format!(
                        "  skipped    {} {reason}",
                        snapshot.logical_path.display()
                    ));
                    continue;
                }
                if let Err(e) = verify_no_concurrent_change(snapshot) {
                    return Err(build_failure(
                        env,
                        &mode,
                        id,
                        Some(&snapshot.logical_path),
                        e.to_string(),
                        &backups,
                        &applied_steps,
                        pending_after(),
                        &mut manifest,
                        is_install,
                        output_lines,
                    ));
                }
                let bak_rec = match backups.backup_snapshot(snapshot, &format!("skill-{id}")) {
                    Ok(r) => r,
                    Err(e) => {
                        return Err(build_failure(
                            env,
                            &mode,
                            id,
                            Some(&snapshot.logical_path),
                            format!("backup failed before skill removal: {e}"),
                            &backups,
                            &applied_steps,
                            pending_after(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                };
                if let Some(ref mut hook) = before_write_hook {
                    hook(&snapshot.logical_path);
                }
                if let Err(e) = verify_no_concurrent_change(snapshot) {
                    return Err(build_failure(
                        env,
                        &mode,
                        id,
                        Some(&snapshot.logical_path),
                        e.to_string(),
                        &backups,
                        &applied_steps,
                        pending_after(),
                        &mut manifest,
                        is_install,
                        output_lines,
                    ));
                }
                if let Err(e) = fs::remove_file(&snapshot.logical_path) {
                    return Err(build_failure(
                        env,
                        &mode,
                        id,
                        Some(&snapshot.logical_path),
                        format!("failed to remove {}: {e}", snapshot.logical_path.display()),
                        &backups,
                        &applied_steps,
                        pending_after(),
                        &mut manifest,
                        is_install,
                        output_lines,
                    ));
                }
                output_lines.push(format!("  removed    {}", snapshot.logical_path.display()));
                applied_steps.push(AppliedStep {
                    step: id.clone(),
                    action: "remove_skill_file".to_string(),
                    path: snapshot.logical_path.to_string_lossy().into_owned(),
                    real_target: Some(snapshot.real_target.to_string_lossy().into_owned()),
                    backup_path: Some(bak_rec.backup_path.clone()),
                    restore_hint: format!(
                        "cp \"{}\" \"{}\"",
                        bak_rec.backup_path,
                        snapshot.logical_path.display()
                    ),
                });
                manifest.remove_entry(id);
                if skill_dir.ends_with(".agents/skills/pat-mat") {
                    manifest.remove_entry("skill:codex");
                    manifest.remove_entry("skill:agy");
                }
                if skill_dir.is_dir()
                    && fs::read_dir(skill_dir)
                        .map(|mut rd| rd.next().is_none())
                        .unwrap_or(false)
                {
                    let _ = fs::remove_dir(skill_dir);
                }
            }

            PlannedOp::InstallWindowsLoginItem {
                id,
                unit_path,
                install_root,
                executable_path,
                action,
            } => {
                ensure_header(
                    &Some("Windows login startup item".to_string()),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                match action {
                    WindowsLoginItemInstallOp::WriteEnabled {
                        expected_prev_sha256,
                        adopted_legacy,
                    } => {
                        if let Some(exp_sha) = expected_prev_sha256 {
                            let cur_sha = fs::read(unit_path)
                                .ok()
                                .map(|b| crate::install::config::sha256_hex(&b));
                            if cur_sha.as_deref() != Some(exp_sha.as_str()) {
                                let reason = format!(
                                    "{} changed concurrently before Windows login item update; preserved unchanged",
                                    unit_path.display()
                                );
                                output_lines.push(format!("  preserved  {reason}"));
                                preserved_left_in_place.push(windows_login_item_left_in_place(
                                    unit_path,
                                    reason.clone(),
                                ));
                                exec_plan.plan.conflicts.push(ConflictItem {
                                    component: "service".to_string(),
                                    kind: "user_modified_login_item".to_string(),
                                    severity: "warn".to_string(),
                                    path: Some(unit_path.to_string_lossy().into_owned()),
                                    actual_source: Some(unit_path.to_string_lossy().into_owned()),
                                    actual_version: None,
                                    expected_source: Some(executable_path.clone()),
                                    expected_version: Some(VERSION.to_string()),
                                    message: reason,
                                    next_step: Some(format!(
                                        "Inspect {} or remove it and rerun `patmat install`.",
                                        unit_path.display()
                                    )),
                                });
                                continue;
                            }
                        }
                        if let Some(ref mut hook) = before_write_hook {
                            hook(unit_path);
                        }
                        match patmat::service_windows::install_windows_login_item(
                            unit_path,
                            install_root,
                            executable_path,
                            true,
                        ) {
                            Ok(install_res) => {
                                output_lines.push(format!(
                                    "  autostart  registered Windows per-user login item {} (install_id={})",
                                    install_res.unit_path.display(),
                                    install_res.install_id
                                ));
                                applied_steps.push(AppliedStep {
                                    step: id.clone(),
                                    action: if install_res.created_new {
                                        "create_windows_login_item".to_string()
                                    } else {
                                        "update_windows_login_item".to_string()
                                    },
                                    path: install_res.unit_path.to_string_lossy().into_owned(),
                                    real_target: Some(executable_path.clone()),
                                    backup_path: None,
                                    restore_hint: format!(
                                        "del /f /q \"{}\"",
                                        install_res.unit_path.display()
                                    ),
                                });
                                let prev_own = manifest
                                    .find_entry(id)
                                    .filter(|e| {
                                        manifest_entry_matches(e, EntryKind::ServiceUnit, unit_path)
                                    })
                                    .map(|e| e.ownership);
                                let ownership = match prev_own {
                                    Some(EntryOwnership::Created) => EntryOwnership::Created,
                                    _ if install_res.created_new || *adopted_legacy => {
                                        EntryOwnership::Created
                                    }
                                    _ => EntryOwnership::Modified,
                                };
                                manifest.upsert_entry(ManifestEntry {
                                    id: id.clone(),
                                    kind: EntryKind::ServiceUnit,
                                    component: "service".to_string(),
                                    path: install_res.unit_path.to_string_lossy().into_owned(),
                                    target: Some(executable_path.clone()),
                                    ownership,
                                    managed_section: None,
                                    content_sha256: Some(install_res.content_sha256),
                                    section_sha256: None,
                                    preexisting: false,
                                    backup_path: None,
                                    updated_at: now_rfc.clone(),
                                });
                            }
                            Err(err) => {
                                return Err(build_failure(
                                    env,
                                    &mode,
                                    id,
                                    Some(unit_path),
                                    format!(
                                        "failed to register Windows login startup item: {}",
                                        err.message
                                    ),
                                    &backups,
                                    &applied_steps,
                                    pending_after(),
                                    &mut manifest,
                                    is_install,
                                    output_lines,
                                ));
                            }
                        }
                    }
                    WindowsLoginItemInstallOp::RemoveOwnedDisabled {
                        recorded_sha256,
                        expected_executable,
                    } => {
                        match patmat::service_windows::uninstall_windows_login_item_selective(
                            unit_path,
                            install_root,
                            expected_executable,
                            recorded_sha256.as_deref(),
                        ) {
                            Ok(
                                patmat::service_windows::WindowsLoginItemRemovalDecision::RemoveOwned {
                                    ..
                                },
                            ) => {
                                output_lines.push(format!(
                                    "  disabled   removed owned Windows per-user login item {} (--no-login-autostart)",
                                    unit_path.display()
                                ));
                                applied_steps.push(AppliedStep {
                                    step: id.clone(),
                                    action: "remove_windows_login_item".to_string(),
                                    path: unit_path.to_string_lossy().into_owned(),
                                    real_target: None,
                                    backup_path: None,
                                    restore_hint:
                                        "Re-run `patmat install` without `--no-login-autostart` to recreate the login item."
                                            .to_string(),
                                });
                                manifest.remove_entry(id);
                                maybe_cleanup_windows_hkcu_run_value(
                                    install_root,
                                    expected_executable,
                                    &mut exec_plan.plan.conflicts,
                                    &mut output_lines,
                                );
                            }
                            Ok(
                                patmat::service_windows::WindowsLoginItemRemovalDecision::NotPresent,
                            ) => {
                                manifest.remove_entry(id);
                                output_lines.push(
                                    "  ready      Windows login auto-start disabled (--no-login-autostart)"
                                        .to_string(),
                                );
                            }
                            Ok(
                                patmat::service_windows::WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
                                    reason,
                                },
                            ) => {
                                output_lines.push(format!("  preserved  {reason}"));
                                preserved_left_in_place.push(windows_login_item_left_in_place(
                                    unit_path,
                                    reason.clone(),
                                ));
                                exec_plan.plan.conflicts.push(ConflictItem {
                                    component: "service".to_string(),
                                    kind: "user_modified_login_item".to_string(),
                                    severity: "warn".to_string(),
                                    path: Some(unit_path.to_string_lossy().into_owned()),
                                    actual_source: Some(unit_path.to_string_lossy().into_owned()),
                                    actual_version: None,
                                    expected_source: Some(
                                        expected_executable.to_string_lossy().into_owned(),
                                    ),
                                    expected_version: Some(VERSION.to_string()),
                                    message: reason,
                                    next_step: Some(format!(
                                        "Inspect {} or remove it manually to disable login auto-start.",
                                        unit_path.display()
                                    )),
                                });
                            }
                            Err(err) => {
                                return Err(build_failure(
                                    env,
                                    &mode,
                                    id,
                                    Some(unit_path),
                                    format!(
                                        "failed to remove Windows login startup item under --no-login-autostart: {}",
                                        err.message
                                    ),
                                    &backups,
                                    &applied_steps,
                                    pending_after(),
                                    &mut manifest,
                                    is_install,
                                    output_lines,
                                ));
                            }
                        }
                    }
                    WindowsLoginItemInstallOp::Preserve { reason } => {
                        output_lines.push(format!("  preserved  {reason}"));
                        preserved_left_in_place
                            .push(windows_login_item_left_in_place(unit_path, reason.clone()));
                    }
                    WindowsLoginItemInstallOp::NoopDisabled => {
                        manifest.remove_entry(id);
                        output_lines.push(
                            "  ready      Windows login auto-start disabled (--no-login-autostart)"
                                .to_string(),
                        );
                    }
                }
            }

            PlannedOp::UninstallWindowsLoginItem {
                id,
                unit_path,
                install_root,
                expected_executable,
                recorded_sha256,
                remove_file,
                preserve_reason,
            } => {
                ensure_header(
                    &Some("Windows login startup item".to_string()),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                if *remove_file {
                    match patmat::service_windows::uninstall_windows_login_item_selective(
                        unit_path,
                        install_root,
                        expected_executable,
                        recorded_sha256.as_deref(),
                    ) {
                        Ok(
                            patmat::service_windows::WindowsLoginItemRemovalDecision::RemoveOwned {
                                ..
                            },
                        ) => {
                            output_lines.push(format!(
                                "  removed    Windows per-user login startup item {}",
                                unit_path.display()
                            ));
                            applied_steps.push(AppliedStep {
                                step: id.clone(),
                                action: "remove_windows_login_item".to_string(),
                                path: unit_path.to_string_lossy().into_owned(),
                                real_target: None,
                                backup_path: None,
                                restore_hint: "Re-run `patmat install` to recreate the login item."
                                    .to_string(),
                            });
                            manifest.remove_entry(id);
                        }
                        Ok(patmat::service_windows::WindowsLoginItemRemovalDecision::NotPresent) => {
                            manifest.remove_entry(id);
                        }
                        Ok(
                            patmat::service_windows::WindowsLoginItemRemovalDecision::PreserveForeignOrModified {
                                reason,
                            },
                        ) => {
                            output_lines.push(format!("  preserved  {reason}"));
                            preserved_left_in_place
                                .push(windows_login_item_left_in_place(unit_path, reason));
                        }
                        Err(err) => {
                            return Err(build_failure(
                                env,
                                &mode,
                                id,
                                Some(unit_path),
                                format!(
                                    "failed to remove Windows login startup item: {}",
                                    err.message
                                ),
                                &backups,
                                &applied_steps,
                                pending_after(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                    }
                } else if let Some(reason) = preserve_reason {
                    output_lines.push(format!("  preserved  {reason}"));
                    preserved_left_in_place
                        .push(windows_login_item_left_in_place(unit_path, reason.clone()));
                }
                maybe_cleanup_windows_hkcu_run_value(
                    install_root,
                    expected_executable,
                    &mut exec_plan.plan.conflicts,
                    &mut output_lines,
                );
            }

            #[cfg(target_os = "linux")]
            PlannedOp::InstallLinuxSystemdUnit {
                unit_path,
                executable_path,
                enable_login_autostart,
                preserve_user_modified,
            } => {
                ensure_header(
                    &Some("systemd user service".to_string()),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                if *preserve_user_modified {
                    output_lines.push(format!(
                        "  skipped    {} was modified by user; left unchanged",
                        unit_path.display()
                    ));
                } else {
                    struct TestIsolatedSystemdRunner;
                    impl crate::service_linux::SystemdCtlRunner for TestIsolatedSystemdRunner {
                        fn run_user_systemctl(
                            &self,
                            _args: &[&str],
                        ) -> crate::service_linux::SystemdCmdResult {
                            crate::service_linux::SystemdCmdResult {
                                ok: false,
                                status_code: None,
                                stdout: String::new(),
                                stderr: "isolated PATMAT_TEST_MODE=1 skipped live systemctl --user"
                                    .to_string(),
                                bus_unavailable: true,
                            }
                        }
                    }

                    let test_isolated = cfg!(feature = "test-support")
                        && std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1");
                    let os_runner = crate::service_linux::OsSystemdCtlRunner;
                    let test_runner = TestIsolatedSystemdRunner;
                    let runner: &dyn crate::service_linux::SystemdCtlRunner = if test_isolated {
                        &test_runner
                    } else {
                        &os_runner
                    };
                    let mgr = crate::service_linux::SystemdUserServiceManager::current();
                    match mgr.install_or_update_unit(
                        unit_path,
                        executable_path,
                        *enable_login_autostart,
                        runner,
                    ) {
                        Ok(out) => {
                            output_lines.push(format!(
                                "  installed  {} (login_autostart={}, systemctl_applied={})",
                                out.unit_path.display(),
                                out.login_autostart_enabled,
                                out.systemctl_applied
                            ));
                            for w in &out.warnings {
                                output_lines.push(format!("  note       {w}"));
                            }
                            applied_steps.push(AppliedStep {
                                step: "service:systemd_user".to_string(),
                                action: "install_systemd_user_unit".to_string(),
                                path: out.unit_path.to_string_lossy().into_owned(),
                                real_target: Some(executable_path.clone()),
                                backup_path: None,
                                restore_hint: format!("rm -f \"{}\"", out.unit_path.display()),
                            });
                            manifest.upsert_entry(ManifestEntry {
                                id: "service:systemd_user".to_string(),
                                kind: EntryKind::CopiedFile,
                                component: "service".to_string(),
                                path: out.unit_path.to_string_lossy().into_owned(),
                                target: Some(executable_path.clone()),
                                ownership: EntryOwnership::Created,
                                managed_section: None,
                                content_sha256: Some(out.unit_sha256),
                                section_sha256: None,
                                preexisting: false,
                                backup_path: None,
                                updated_at: now_rfc.clone(),
                            });
                        }
                        Err(err) => {
                            return Err(build_failure(
                                env,
                                &mode,
                                "service:systemd_user",
                                Some(unit_path),
                                err.message,
                                &backups,
                                &applied_steps,
                                pending_after(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                    }
                }
            }

            #[cfg(target_os = "linux")]
            PlannedOp::RemoveLinuxSystemdUnit {
                unit_path,
                owned_and_unmodified,
            } => {
                ensure_header(
                    &Some("systemd user service".to_string()),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                struct TestIsolatedSystemdRunner;
                impl crate::service_linux::SystemdCtlRunner for TestIsolatedSystemdRunner {
                    fn run_user_systemctl(
                        &self,
                        _args: &[&str],
                    ) -> crate::service_linux::SystemdCmdResult {
                        crate::service_linux::SystemdCmdResult {
                            ok: false,
                            status_code: None,
                            stdout: String::new(),
                            stderr: "isolated PATMAT_TEST_MODE=1 skipped live systemctl --user"
                                .to_string(),
                            bus_unavailable: true,
                        }
                    }
                }
                let test_isolated = cfg!(feature = "test-support")
                    && std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1");
                let os_runner = crate::service_linux::OsSystemdCtlRunner;
                let test_runner = TestIsolatedSystemdRunner;
                let runner: &dyn crate::service_linux::SystemdCtlRunner = if test_isolated {
                    &test_runner
                } else {
                    &os_runner
                };
                let mgr = crate::service_linux::SystemdUserServiceManager::current();
                match mgr.uninstall_unit(unit_path, *owned_and_unmodified, runner) {
                    Ok(out) => {
                        if out.removed_unit {
                            output_lines.push(format!(
                                "  removed    {} (wants_symlink_removed={}, systemctl_applied={})",
                                out.unit_path.display(),
                                out.removed_wants_symlink,
                                out.systemctl_applied
                            ));
                            applied_steps.push(AppliedStep {
                                step: "service:systemd_user".to_string(),
                                action: "remove_systemd_user_unit".to_string(),
                                path: out.unit_path.to_string_lossy().into_owned(),
                                real_target: None,
                                backup_path: None,
                                restore_hint: "patmat install".to_string(),
                            });
                            manifest.remove_entry("service:systemd_user");
                        } else if out.preserved_user_modified {
                            output_lines.push(format!(
                                "  skipped    {} was modified by user; left unchanged",
                                out.unit_path.display()
                            ));
                        }
                        for w in &out.warnings {
                            output_lines.push(format!("  note       {w}"));
                        }
                    }
                    Err(err) => {
                        return Err(build_failure(
                            env,
                            &mode,
                            "service:systemd_user",
                            Some(unit_path),
                            err.message,
                            &backups,
                            &applied_steps,
                            pending_after(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                }
            }

            PlannedOp::SetupDesktopClient {
                client_id,
                display_name,
                detected_app_path,
                requested_scope,
                executable_path,
                strategy,
            } => {
                ensure_header(
                    &Some(format!("desktop ({client_id})")),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                match crate::install::desktop_setup::apply_selected_desktop_setup(
                    env,
                    client_id,
                    display_name,
                    detected_app_path.as_deref(),
                    *requested_scope,
                    executable_path,
                    *strategy,
                    &mut backups,
                    &mut manifest,
                    &now_rfc,
                ) {
                    Ok(outcome) => {
                        output_lines.extend(outcome.output_lines);
                        if let Some(step) = outcome.applied_step {
                            applied_steps.push(step);
                        }
                        if let Some(dc) = exec_plan
                            .plan
                            .desktop_clients
                            .iter_mut()
                            .find(|d| d.client_id == *client_id)
                        {
                            dc.status = outcome.updated_status;
                            dc.pairing_state = outcome.updated_pairing;
                            if let Some(iso) = outcome.isolation_proven {
                                dc.shared_cli_isolation_proven = Some(iso);
                            }
                            dc.credentials_written_to_config = false;
                        }
                        if let Some(warn) = outcome.warning {
                            exec_plan.plan.conflicts.push(ConflictItem {
                                component: format!("desktop:{client_id}"),
                                kind: "desktop_setup_pending".to_string(),
                                severity: "warn".to_string(),
                                path: detected_app_path
                                    .as_ref()
                                    .map(|p| p.to_string_lossy().into_owned()),
                                actual_source: None,
                                actual_version: None,
                                expected_source: None,
                                expected_version: None,
                                message: warn,
                                next_step: Some(format!(
                                    "Inspect `patmat manage desktop-plan` and retry `patmat install --desktop {client_id}` once ready."
                                )),
                            });
                        }
                    }
                    Err(e) => {
                        return Err(build_failure(
                            env,
                            &mode,
                            &format!("desktop:{client_id}"),
                            detected_app_path.as_deref(),
                            e,
                            &backups,
                            &applied_steps,
                            pending_after(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                }
            }

            PlannedOp::RemoveDesktopConfig {
                client_id,
                expected_section_sha,
            } => {
                ensure_header(
                    &Some(format!("desktop ({client_id})")),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                match crate::install::desktop_setup::remove_managed_desktop_config_entry(
                    env,
                    client_id,
                    expected_section_sha.as_deref(),
                    &mut backups,
                    &mut manifest,
                ) {
                    Ok((step_opt, lines)) => {
                        output_lines.extend(lines);
                        if let Some(step) = step_opt {
                            applied_steps.push(step);
                        }
                    }
                    Err(e) => {
                        return Err(build_failure(
                            env,
                            &mode,
                            &format!("desktop:{client_id}"),
                            None,
                            e,
                            &backups,
                            &applied_steps,
                            pending_after(),
                            &mut manifest,
                            is_install,
                            output_lines,
                        ));
                    }
                }
            }

            PlannedOp::PurgePersonalData {
                config_dir,
                state_dir,
                install_state_dir,
            } => {
                ensure_header(
                    &Some("personal data".to_string()),
                    &mut current_header,
                    &mut printed_patmat_command_header,
                    &mut output_lines,
                );
                // Re-verify live daemon lock right before removing state_dir to minimize TOCTOU.
                if let Err((failed_step, failed_path, reason)) = verify_purge_preconditions(env) {
                    return Err(build_failure(
                        env,
                        &mode,
                        failed_step,
                        failed_path.as_deref(),
                        reason,
                        &backups,
                        &applied_steps,
                        pending_after(),
                        &mut manifest,
                        is_install,
                        output_lines,
                    ));
                }

                let mut targets: Vec<(&str, &Path)> = vec![
                    ("personal:config", config_dir.as_path()),
                    ("personal:state", state_dir.as_path()),
                ];
                if install_state_dir != state_dir {
                    targets.push(("personal:install_state", install_state_dir.as_path()));
                }

                for (step_id, target_path) in targets {
                    match remove_personal_path_safely(target_path) {
                        Ok(PersonalPathRemovalOutcome::UnlinkedSymlink) => {
                            let path_str = target_path.to_string_lossy().into_owned();
                            purged_paths.push(path_str.clone());
                            output_lines.push(format!(
                                "  unlinked   {path_str} (symlink removed; dotfiles target preserved)"
                            ));
                            applied_steps.push(AppliedStep {
                                step: step_id.to_string(),
                                action: "unlink_personal_symlink".to_string(),
                                path: path_str,
                                real_target: None,
                                backup_path: None,
                                restore_hint:
                                    "personal data was explicitly purged via --purge-data"
                                        .to_string(),
                            });
                        }
                        Ok(PersonalPathRemovalOutcome::Purged) => {
                            let path_str = target_path.to_string_lossy().into_owned();
                            purged_paths.push(path_str.clone());
                            output_lines.push(format!("  purged     {path_str}"));
                            applied_steps.push(AppliedStep {
                                step: step_id.to_string(),
                                action: "purge_personal_data".to_string(),
                                path: path_str,
                                real_target: None,
                                backup_path: None,
                                restore_hint:
                                    "personal data was explicitly purged via --purge-data"
                                        .to_string(),
                            });
                        }
                        Ok(PersonalPathRemovalOutcome::PreservedUnknownReparsePoint { reason }) => {
                            let path_str = target_path.to_string_lossy().into_owned();
                            output_lines.push(format!("  preserved  {path_str} ({reason})"));
                            exec_plan.plan.conflicts.push(ConflictItem {
                                component: "personal_data".to_string(),
                                kind: "unknown_reparse_point_preserved".to_string(),
                                severity: "warn".to_string(),
                                path: Some(path_str.clone()),
                                actual_source: Some(path_str.clone()),
                                actual_version: None,
                                expected_source: None,
                                expected_version: None,
                                message: reason.clone(),
                                next_step: Some(format!(
                                    "Inspect the Windows reparse point at {path_str} and remove it manually if intended."
                                )),
                            });
                            preserved_left_in_place.push(LeftInPlaceEntry {
                                category: "unknown_reparse_point".to_string(),
                                label: "Unknown Windows reparse point (preserved)".to_string(),
                                path: path_str.clone(),
                                present: true,
                                completeness: None,
                                count: Some(1),
                                summary: reason,
                                items: vec![path_str],
                                next_step: Some(
                                    "Inspect the reparse point manually; patmat never follows or recursively deletes unknown reparse points."
                                        .to_string(),
                                ),
                            });
                        }
                        Ok(PersonalPathRemovalOutcome::Absent) => {
                            output_lines.push(format!(
                                "  absent     {} (nothing to purge)",
                                target_path.display()
                            ));
                        }
                        Err(e) => {
                            return Err(build_failure(
                                env,
                                &mode,
                                step_id,
                                Some(target_path),
                                format!("failed to purge {}: {e}", target_path.display()),
                                &backups,
                                &applied_steps,
                                pending_after(),
                                &mut manifest,
                                is_install,
                                output_lines,
                            ));
                        }
                    }
                }
            }
        }
        let _ = total_ops;
    }

    // Post-apply notifications matching Phase 1
    if is_install && !exec_plan.found_any_cli {
        output_lines.push(
            "No supported CLI found (claude, codex, grok, agy). Install one of them, then rerun patmat install."
                .to_string(),
        );
    }

    if exec_plan.sidebar_changed
        && env.has_herdr
        && run_herdr_cmd(env, &["server", "reload-config"]).is_none()
        && is_install
    {
        output_lines.push(
            "  note       herdr is not running; the sidebar config takes effect on its next start"
                .to_string(),
        );
    }

    // Persist ownership manifest cleanly (skip if `--purge-data` intentionally removed state_dir).
    let manifest_path = if is_install {
        match manifest.save_atomic(&env.install_state_dir) {
            Ok(p) => Some(p.to_string_lossy().into_owned()),
            Err(e) => {
                return Err(build_failure(
                    env,
                    &mode,
                    "manifest:install",
                    Some(&InstallManifest::manifest_path(&env.install_state_dir)),
                    format!("failed to save ownership manifest: {e}"),
                    &backups,
                    &applied_steps,
                    Vec::new(),
                    &mut manifest,
                    is_install,
                    output_lines,
                ));
            }
        }
    } else if purge_data {
        None
    } else if !applied_steps.is_empty() {
        // SPEC-W1: Retain `install-manifest.json` even when `entries` becomes empty after default
        // uninstall so a subsequent `patmat uninstall` never re-enters legacy Phase 1 mode.
        let mpath = InstallManifest::manifest_path(&env.install_state_dir);
        match manifest.save_atomic(&env.install_state_dir) {
            Ok(p) => Some(p.to_string_lossy().into_owned()),
            Err(e) => {
                return Err(build_failure(
                    env,
                    &mode,
                    "manifest:uninstall",
                    Some(&mpath),
                    format!("failed to persist ownership manifest after uninstall: {e}"),
                    &backups,
                    &applied_steps,
                    Vec::new(),
                    &mut manifest,
                    is_install,
                    output_lines,
                ));
            }
        }
    } else if manifest_existed_before {
        Some(
            InstallManifest::manifest_path(&env.install_state_dir)
                .to_string_lossy()
                .into_owned(),
        )
    } else {
        None
    };

    let final_backup_dir = if purge_data {
        None
    } else {
        backups.run_dir().map(|p| p.to_string_lossy().into_owned())
    };
    if let Some(ref bdir) = final_backup_dir {
        output_lines.push(format!(
            "backups:\n  saved      {bdir} (non-overwritable timestamped backups)"
        ));
    }

    if !is_install && !purge_data {
        // Pre-reinstall queue pause hook (Issue #47 AC4; ADR 0009, Q31; FIX-05.4): when uninstall
        // preserves a real non-symlink state directory containing state.sqlite3 (even if WAL/DB
        // snapshot is incomplete), arm `queue-resume-gate.json` so reinstalling + login auto-start
        // never silently dispatches old queued work before explicit user confirmation.
        // Any gate persistence failure MUST fail uninstall cleanly (never silently report success).
        let state_dir_regular = fs::symlink_metadata(&env.patmat_state_dir)
            .map(|m| {
                !m.file_type().is_symlink()
                    && m.file_type().is_dir()
                    && !is_windows_reparse_point_meta(&m)
            })
            .unwrap_or(false);
        let db_present = state_dir_regular
            && match fs::symlink_metadata(env.patmat_state_dir.join("state.sqlite3")) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => true,
            };
        if db_present {
            // Re-sync live daemon or zero-mutation read-only snapshot right at uninstall
            // completion so any task enqueued concurrently during uninstall is captured under
            // `max_paused_queue_seq` and NEVER auto-delivered after reinstall (#46 AC3/AC4).
            let mut armed_via_daemon = false;
            if let Some(rt_paths) = resolve_matching_live_daemon_paths(env) {
                if rt_paths.socket_path.exists() {
                    if let Ok(mut client) =
                        DaemonClient::connect_existing(&rt_paths, patmat_proto::ClientKind::Cli)
                    {
                        match client.daemon_prepare_uninstall(true, false) {
                            Ok(prep) => {
                                if let Some(ref mut ui) = exec_plan.plan.uninstall_impact {
                                    ui.work = prep.work;
                                }
                                if let Some(gate) = prep.queue_resume_gate {
                                    exec_plan.plan.queue_resume_gate = Some(gate);
                                    armed_via_daemon = true;
                                }
                            }
                            Err(err)
                                if rt_paths.socket_path.exists()
                                    && err.code != ErrorCode::DaemonUnavailable =>
                            {
                                let gate_path =
                                    QueueResumeGateStore::path_in(&env.patmat_state_dir);
                                return Err(build_failure(
                                    env,
                                    &mode,
                                    "queue_resume_gate:arm",
                                    Some(&gate_path),
                                    format!(
                                        "failed to persist queue resume gate via live daemon: {}",
                                        err.message
                                    ),
                                    &backups,
                                    &applied_steps,
                                    Vec::new(),
                                    &mut manifest,
                                    is_install,
                                    output_lines,
                                ));
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
            if !armed_via_daemon {
                let (fresh_summary, fresh_cutoff, fresh_notif_cutoff, fresh_pending_notifications) =
                    match inspect_queue_inventory(env) {
                        QueueInventory::Complete {
                            work,
                            cutoff,
                            max_notification_seq,
                            pending_notification_count,
                        } => (
                            work,
                            Some(cutoff),
                            max_notification_seq,
                            Some(pending_notification_count),
                        ),
                        QueueInventory::Incomplete { work, reason } => {
                            if !exec_plan
                                .plan
                                .incomplete_checks
                                .iter()
                                .any(|ic| ic.check == "active_work_inventory")
                            {
                                exec_plan.plan.incomplete_checks.push(IncompleteCheck {
                                    check: "active_work_inventory".to_string(),
                                    reason,
                                });
                            }
                            // Incomplete snapshot: ONLY conservative full-pause gate
                            // (`max_paused_queue_seq=None`, `max_paused_notification_seq=None`)
                            // is safe — NEVER write an inferred/stale cutoff!
                            (work, None, None, None)
                        }
                        QueueInventory::Absent { work } => (work, None, None, None),
                    };
                let work_snapshot = if fresh_summary.total_active() > 0 {
                    fresh_summary
                } else {
                    exec_plan
                        .plan
                        .uninstall_impact
                        .as_ref()
                        .map(|ui| ui.work.clone())
                        .unwrap_or_else(|| UninstallWorkSummary {
                            source: "uninstall_preserved_data".to_string(),
                            ..UninstallWorkSummary::default()
                        })
                };
                let gate = QueueResumeGateStore::arm_with_cutoffs(
                    &env.patmat_state_dir,
                    effective_uid(),
                    QueuePauseReason::UninstallPreservedData,
                    now_utc_ms(),
                    Some(VERSION.to_string()),
                    work_snapshot,
                    fresh_cutoff,
                    fresh_notif_cutoff,
                    fresh_pending_notifications,
                )
                .map_err(|err| {
                    let gate_path = QueueResumeGateStore::path_in(&env.patmat_state_dir);
                    build_failure(
                        env,
                        &mode,
                        "queue_resume_gate:arm",
                        Some(&gate_path),
                        format!("failed to persist queue resume gate: {}", err.message),
                        &backups,
                        &applied_steps,
                        Vec::new(),
                        &mut manifest,
                        is_install,
                        output_lines.clone(),
                    )
                })?;
                exec_plan.plan.queue_resume_gate = Some(gate);
            }
        }
    }

    let mut left_in_place = if is_install {
        Vec::new()
    } else if purge_data {
        // Reuse the pre-deletion planned report so symlinked state dirs and pre-purge
        // completeness/candidates match `--purge-data --dry-run` verbatim.
        exec_plan.plan.left_in_place.clone()
    } else {
        // Re-read strictly read-only after apply so newly created install backups are reflected.
        inspect_personal_data_for_uninstall(env).entries
    };
    for extra in preserved_left_in_place {
        if !left_in_place
            .iter()
            .any(|e| e.category == extra.category && e.path == extra.path)
        {
            left_in_place.push(extra);
        }
    }
    exec_plan.plan.left_in_place = left_in_place.clone();

    if is_install {
        output_lines.push(String::new());
        let is_desktop_status_pending =
            |status: patmat_core::service::DesktopSetupStatus| match status {
                patmat_core::service::DesktopSetupStatus::PendingSelection
                | patmat_core::service::DesktopSetupStatus::PendingAuth
                | patmat_core::service::DesktopSetupStatus::PendingVerification
                | patmat_core::service::DesktopSetupStatus::GuidedInApp
                | patmat_core::service::DesktopSetupStatus::BlockedNeedsIsolationProof
                | patmat_core::service::DesktopSetupStatus::SkippedNotDetected => true,
            };
        let mut pending_desktop_clients: Vec<String> = Vec::new();
        for d in &exec_plan.plan.desktop_clients {
            if d.selected
                && is_desktop_status_pending(d.status)
                && !pending_desktop_clients.contains(&d.client_id)
            {
                pending_desktop_clients.push(d.client_id.clone());
            }
        }
        for c in &exec_plan.plan.conflicts {
            if c.kind == "desktop_setup_pending" {
                let id = c
                    .component
                    .strip_prefix("desktop:")
                    .unwrap_or(&c.component)
                    .to_string();
                if !pending_desktop_clients.contains(&id) {
                    pending_desktop_clients.push(id);
                }
            }
        }
        let host_missing = !env.has_herdr && !env.has_hc;
        if !pending_desktop_clients.is_empty() {
            let clients_list = pending_desktop_clients.join(", ");
            output_lines.push(format!(
                "Base installation completed. Desktop setup pending: {clients_list}. Connectivity is not verified yet; follow the next steps above (or run `patmat manage desktop-plan`) before treating desktop management as ready."
            ));
            if host_missing {
                output_lines.push(
                    "Note: Neither herdr nor the Herdr app (hc) was found on PATH, so agent collaboration is not ready yet; install a host from https://herdr.dev, then rerun patmat install and patmat doctor."
                        .to_string(),
                );
            }
        } else if host_missing {
            output_lines.push(
                "Done (base installation only). Neither herdr nor the Herdr app (hc) was found on PATH, so agent collaboration is not ready yet; install a host from https://herdr.dev, then rerun patmat install and patmat doctor."
                    .to_string(),
            );
        } else {
            output_lines.push(
                "Done. Start or restart an agent inside herdr or the Herdr app and it will post its card on its own; run patmat doctor inside an agent at any time for a checkup."
                    .to_string(),
            );
        }
    } else {
        output_lines.push(String::new());
        output_lines.extend(render_left_in_place_lines(&left_in_place, purge_data));
        output_lines.push(String::new());
        if purge_data {
            output_lines.push(format!(
                "Done. Personal patmat data was purged; the repository at {} was left intact.",
                env.repo_root.display()
            ));
        } else {
            output_lines.push(format!(
                "Done. Personal data above was left untouched; the repository at {} was left intact.",
                env.repo_root.display()
            ));
        }
    }

    let warnings = exec_plan.plan.warnings();
    Ok(ApplySuccess {
        output_lines,
        backup_dir: final_backup_dir,
        backups: backups.records().to_vec(),
        manifest_path,
        applied_steps,
        purged_paths,
        left_in_place,
        plan: exec_plan.plan,
        warnings,
    })
}

pub(crate) type PurgePreconditionError = (&'static str, Option<PathBuf>, String);

fn wait_for_uninstall_active_work_with<CheckStateDir, InspectInventory, SleepFn>(
    env: &InstallEnv,
    purge_data: bool,
    wait_timeout_secs: u64,
    poll_interval: Duration,
    check_windows_purge_state_dir: CheckStateDir,
    mut inspect_inventory: InspectInventory,
    mut sleep_fn: SleepFn,
) -> Result<(), PurgePreconditionError>
where
    CheckStateDir: FnOnce(&Path) -> Result<(), PurgePreconditionError>,
    InspectInventory: FnMut(&InstallEnv) -> QueueInventory,
    SleepFn: FnMut(Duration),
{
    if purge_data {
        check_windows_purge_state_dir(&env.patmat_state_dir)?;
    }
    let deadline = Instant::now() + Duration::from_secs(wait_timeout_secs);
    loop {
        match inspect_inventory(env) {
            QueueInventory::Incomplete { .. } => break,
            QueueInventory::Complete { work, .. } | QueueInventory::Absent { work } => {
                if !work.has_blocking_work() || Instant::now() >= deadline {
                    break;
                }
            }
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        sleep_fn(rem.min(poll_interval));
    }
    Ok(())
}

#[derive(Debug)]
enum DaemonLockProbeError {
    NotFound,
    UnsafeObject(String),
    ProbeFailed(String),
    OpenFailed(String),
}

trait DaemonLockFsOps {
    type DirToken;
    type FileId: Copy + Eq + std::fmt::Debug;
    type Handle;

    fn verify_state_dir(
        &self,
        state_dir: &Path,
    ) -> Result<Option<Self::DirToken>, PurgePreconditionError>;
    fn inspect_existing_lock_file(
        &self,
        lock_path: &Path,
    ) -> Result<Self::FileId, DaemonLockProbeError>;
    fn open_existing_lock_rw_no_reparse(
        &self,
        lock_path: &Path,
    ) -> Result<Self::Handle, DaemonLockProbeError>;
    fn inspect_opened_lock_handle(
        &self,
        handle: &Self::Handle,
    ) -> Result<Self::FileId, DaemonLockProbeError>;
    fn reverify_state_dir(
        &self,
        state_dir: &Path,
        token: &Self::DirToken,
    ) -> Result<(), PurgePreconditionError>;
}

struct RealDaemonLockFsOps;

#[cfg(unix)]
impl DaemonLockFsOps for RealDaemonLockFsOps {
    type DirToken = Option<(u64, u64)>;
    type FileId = (u64, u64);
    type Handle = fs::File;

    fn verify_state_dir(
        &self,
        state_dir: &Path,
    ) -> Result<Option<Self::DirToken>, PurgePreconditionError> {
        match fs::symlink_metadata(state_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err((
                "personal:daemon_lock",
                Some(state_dir.to_path_buf()),
                format!(
                    "cannot inspect patmat state directory ({e}); refusing `patmat uninstall --purge-data` fail-closed"
                ),
            )),
            Ok(meta) if meta.file_type().is_symlink() => {
                // Preserve Unix dotfiles symlink-unlink contract (`remove_personal_path_safely`
                // unlinks only the symlink itself and never deletes the external target).
                Ok(Some(None))
            }
            Ok(meta) if !meta.file_type().is_dir() => Err((
                "personal:daemon_lock",
                Some(state_dir.to_path_buf()),
                "patmat state directory is not a directory; refusing `patmat uninstall --purge-data` fail-closed"
                    .to_string(),
            )),
            Ok(meta) => Ok(Some(Some((meta.dev(), meta.ino())))),
        }
    }

    fn inspect_existing_lock_file(
        &self,
        lock_path: &Path,
    ) -> Result<Self::FileId, DaemonLockProbeError> {
        let meta = fs::symlink_metadata(lock_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                DaemonLockProbeError::NotFound
            } else {
                DaemonLockProbeError::ProbeFailed(e.to_string())
            }
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(DaemonLockProbeError::UnsafeObject(
                "daemon.lock is a symlink or non-regular file".to_string(),
            ));
        }
        Ok((meta.dev(), meta.ino()))
    }

    fn open_existing_lock_rw_no_reparse(
        &self,
        lock_path: &Path,
    ) -> Result<Self::Handle, DaemonLockProbeError> {
        let mut lock_opts = OpenOptions::new();
        lock_opts
            .read(true)
            .write(true)
            .create(false)
            .create_new(false)
            .custom_flags(libc::O_NOFOLLOW);
        lock_opts.open(lock_path).map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                DaemonLockProbeError::UnsafeObject(
                    "daemon.lock became a symlink before open".to_string(),
                )
            } else if e.kind() == std::io::ErrorKind::NotFound {
                DaemonLockProbeError::NotFound
            } else {
                DaemonLockProbeError::OpenFailed(e.to_string())
            }
        })
    }

    fn inspect_opened_lock_handle(
        &self,
        handle: &Self::Handle,
    ) -> Result<Self::FileId, DaemonLockProbeError> {
        let meta = handle
            .metadata()
            .map_err(|e| DaemonLockProbeError::ProbeFailed(e.to_string()))?;
        if !meta.file_type().is_file() {
            return Err(DaemonLockProbeError::UnsafeObject(
                "opened daemon.lock handle is not a regular file".to_string(),
            ));
        }
        Ok((meta.dev(), meta.ino()))
    }

    fn reverify_state_dir(
        &self,
        state_dir: &Path,
        token: &Self::DirToken,
    ) -> Result<(), PurgePreconditionError> {
        let Some((expected_dev, expected_ino)) = token else {
            return Ok(());
        };
        let meta = fs::symlink_metadata(state_dir).map_err(|e| {
            (
                "personal:daemon_lock",
                Some(state_dir.to_path_buf()),
                format!(
                    "cannot re-verify patmat state directory ({e}); refusing `patmat uninstall --purge-data` fail-closed"
                ),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err((
                "personal:daemon_lock",
                Some(state_dir.to_path_buf()),
                "patmat state directory became a symlink or non-directory during daemon.lock verification; refusing `patmat uninstall --purge-data` fail-closed"
                    .to_string(),
            ));
        }
        if (meta.dev(), meta.ino()) != (*expected_dev, *expected_ino) {
            return Err((
                "personal:daemon_lock",
                Some(state_dir.to_path_buf()),
                "patmat state directory identity changed during daemon.lock verification; refusing `patmat uninstall --purge-data` fail-closed"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
impl DaemonLockFsOps for RealDaemonLockFsOps {
    type DirToken = Vec<(
        PathBuf,
        patmat_core::windows_file_identity::WindowsFileIdentity,
    )>;
    type FileId = patmat_core::windows_file_identity::WindowsFileIdentity;
    type Handle = fs::File;

    fn verify_state_dir(
        &self,
        state_dir: &Path,
    ) -> Result<Option<Self::DirToken>, PurgePreconditionError> {
        use patmat_core::windows_file_identity::{WindowsIdentityError, inspect_dir_identity};
        use std::path::Component;

        let abs = if state_dir.is_absolute() {
            state_dir.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| {
                    (
                        "personal:daemon_lock",
                        Some(state_dir.to_path_buf()),
                        format!(
                            "cannot resolve current directory while inspecting patmat state directory ({e}); refusing `patmat uninstall --purge-data` fail-closed"
                        ),
                    )
                })?
                .join(state_dir)
        };

        let mut cur = PathBuf::new();
        let mut verified = Vec::new();
        let mut saw_normal = false;

        for comp in abs.components() {
            match comp {
                Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
                Component::RootDir => cur.push(comp.as_os_str()),
                Component::CurDir => continue,
                Component::ParentDir => {
                    if !cur.pop() {
                        return Err((
                            "personal:daemon_lock",
                            Some(state_dir.to_path_buf()),
                            "patmat state directory path escapes filesystem root; refusing `patmat uninstall --purge-data` fail-closed"
                                .to_string(),
                        ));
                    }
                    verified.pop();
                }
                Component::Normal(seg) => {
                    saw_normal = true;
                    cur.push(seg);
                    match inspect_dir_identity(&cur) {
                        Ok(inspected) => verified.push((cur.clone(), inspected.identity)),
                        Err(WindowsIdentityError::NotFound) => return Ok(None),
                        Err(WindowsIdentityError::ReparsePoint) => {
                            return Err((
                                "personal:daemon_lock",
                                Some(cur),
                                "patmat state directory or ancestor is a symlink, junction, or reparse point; refusing `patmat uninstall --purge-data` fail-closed"
                                    .to_string(),
                            ));
                        }
                        Err(WindowsIdentityError::WrongObjectKind { .. }) => {
                            return Err((
                                "personal:daemon_lock",
                                Some(cur),
                                "patmat state directory or ancestor is not a regular directory; refusing `patmat uninstall --purge-data` fail-closed"
                                    .to_string(),
                            ));
                        }
                        Err(err) => {
                            return Err((
                                "personal:daemon_lock",
                                Some(cur),
                                format!(
                                    "cannot inspect patmat state directory ({err}); refusing `patmat uninstall --purge-data` fail-closed"
                                ),
                            ));
                        }
                    }
                }
            }
        }

        if !saw_normal {
            match inspect_dir_identity(&cur) {
                Ok(inspected) => verified.push((cur, inspected.identity)),
                Err(WindowsIdentityError::NotFound) => return Ok(None),
                Err(WindowsIdentityError::ReparsePoint) => {
                    return Err((
                        "personal:daemon_lock",
                        Some(state_dir.to_path_buf()),
                        "patmat state directory is a symlink, junction, or reparse point; refusing `patmat uninstall --purge-data` fail-closed"
                            .to_string(),
                    ));
                }
                Err(err) => {
                    return Err((
                        "personal:daemon_lock",
                        Some(state_dir.to_path_buf()),
                        format!(
                            "cannot inspect patmat state directory ({err}); refusing `patmat uninstall --purge-data` fail-closed"
                        ),
                    ));
                }
            }
        }

        Ok(Some(verified))
    }

    fn inspect_existing_lock_file(
        &self,
        lock_path: &Path,
    ) -> Result<Self::FileId, DaemonLockProbeError> {
        use patmat_core::windows_file_identity::{
            WindowsIdentityError, inspect_regular_file_identity,
        };
        match inspect_regular_file_identity(lock_path) {
            Ok(inspected) => Ok(inspected.identity),
            Err(WindowsIdentityError::NotFound) => Err(DaemonLockProbeError::NotFound),
            Err(WindowsIdentityError::ReparsePoint) => Err(DaemonLockProbeError::UnsafeObject(
                "daemon.lock is a symlink, junction, or reparse point".to_string(),
            )),
            Err(WindowsIdentityError::WrongObjectKind { .. }) => {
                Err(DaemonLockProbeError::UnsafeObject(
                    "daemon.lock is not a regular disk file".to_string(),
                ))
            }
            Err(err) => Err(DaemonLockProbeError::ProbeFailed(err.to_string())),
        }
    }

    fn open_existing_lock_rw_no_reparse(
        &self,
        lock_path: &Path,
    ) -> Result<Self::Handle, DaemonLockProbeError> {
        use std::os::windows::fs::OpenOptionsExt;
        const WIN32_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let mut lock_opts = OpenOptions::new();
        lock_opts
            .read(true)
            .write(true)
            .create(false)
            .create_new(false)
            .share_mode(patmat_core::windows_file_identity::WIN32_FULL_SHARE_MODE)
            .custom_flags(WIN32_FILE_FLAG_OPEN_REPARSE_POINT);
        lock_opts.open(lock_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                DaemonLockProbeError::NotFound
            } else {
                DaemonLockProbeError::OpenFailed(e.to_string())
            }
        })
    }

    fn inspect_opened_lock_handle(
        &self,
        handle: &Self::Handle,
    ) -> Result<Self::FileId, DaemonLockProbeError> {
        use patmat_core::windows_file_identity::{
            WindowsIdentityError, inspect_file_handle_identity,
        };
        match inspect_file_handle_identity(handle) {
            Ok(inspected) => Ok(inspected.identity),
            Err(WindowsIdentityError::ReparsePoint) => Err(DaemonLockProbeError::UnsafeObject(
                "daemon.lock became a symlink, junction, or reparse point before open".to_string(),
            )),
            Err(WindowsIdentityError::WrongObjectKind { .. }) => {
                Err(DaemonLockProbeError::UnsafeObject(
                    "opened daemon.lock handle is not a regular disk file".to_string(),
                ))
            }
            Err(WindowsIdentityError::NotFound) => Err(DaemonLockProbeError::NotFound),
            Err(err) => Err(DaemonLockProbeError::ProbeFailed(err.to_string())),
        }
    }

    fn reverify_state_dir(
        &self,
        _state_dir: &Path,
        token: &Self::DirToken,
    ) -> Result<(), PurgePreconditionError> {
        use patmat_core::windows_file_identity::verify_dir_identity;
        for (dir, expected_id) in token {
            if let Err(err) = verify_dir_identity(dir, *expected_id) {
                return Err((
                    "personal:daemon_lock",
                    Some(dir.clone()),
                    format!(
                        "patmat state directory or ancestor changed before/during daemon.lock verification ({err}); refusing `patmat uninstall --purge-data` fail-closed"
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Strictly read-only, zero-write Windows `state_dir` safety probe for `--purge-data` planning
/// and `--wait` pre-flight checks.
///
/// Reuses `RealDaemonLockFsOps::verify_state_dir` so planning and execution enforce identical
/// component-by-component directory chain validation: rejects `state_dir` or any ancestor that is
/// a symlink (including dangling symlinks), NTFS junction, mount point, other reparse point, or
/// non-directory, while allowing a non-existent `state_dir`. Never opens, creates, or locks
/// `daemon.lock` and never deletes files.
#[cfg(windows)]
pub(crate) fn verify_windows_purge_state_dir_readonly(
    state_dir: &Path,
) -> Result<(), PurgePreconditionError> {
    RealDaemonLockFsOps.verify_state_dir(state_dir).map(|_| ())
}

pub(crate) fn verify_windows_purge_state_dir_for_platform(
    state_dir: &Path,
) -> Result<(), PurgePreconditionError> {
    #[cfg(windows)]
    {
        verify_windows_purge_state_dir_readonly(state_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = state_dir;
        Ok(())
    }
}

fn open_existing_daemon_lock_with_ops<O: DaemonLockFsOps>(
    state_dir: &Path,
    lock_path: &Path,
    ops: &O,
) -> Result<Option<O::Handle>, PurgePreconditionError> {
    let Some(dir_token) = ops.verify_state_dir(state_dir)? else {
        return Ok(None);
    };

    let expected_id = match ops.inspect_existing_lock_file(lock_path) {
        Ok(id) => id,
        Err(DaemonLockProbeError::NotFound) => {
            ops.reverify_state_dir(state_dir, &dir_token)?;
            return Ok(None);
        }
        Err(DaemonLockProbeError::UnsafeObject(msg)) => {
            return Err((
                "personal:daemon_lock",
                Some(lock_path.to_path_buf()),
                format!("{msg}; refusing `patmat uninstall --purge-data` fail-closed"),
            ));
        }
        Err(DaemonLockProbeError::ProbeFailed(msg)) => {
            return Err((
                "personal:daemon_lock",
                Some(lock_path.to_path_buf()),
                format!(
                    "cannot inspect daemon.lock ({msg}); refusing `patmat uninstall --purge-data` fail-closed"
                ),
            ));
        }
        Err(DaemonLockProbeError::OpenFailed(msg)) => {
            return Err((
                "personal:daemon_lock",
                Some(lock_path.to_path_buf()),
                format!(
                    "cannot open daemon.lock to verify daemon is stopped ({msg}); fix permissions or stop the daemon before running `patmat uninstall --purge-data`"
                ),
            ));
        }
    };

    let handle = ops
        .open_existing_lock_rw_no_reparse(lock_path)
        .map_err(|err| match err {
            DaemonLockProbeError::UnsafeObject(msg) => (
                "personal:daemon_lock",
                Some(lock_path.to_path_buf()),
                format!("{msg}; refusing `patmat uninstall --purge-data` fail-closed"),
            ),
            DaemonLockProbeError::ProbeFailed(msg) => (
                "personal:daemon_lock",
                Some(lock_path.to_path_buf()),
                format!(
                    "cannot inspect daemon.lock ({msg}); refusing `patmat uninstall --purge-data` fail-closed"
                ),
            ),
            DaemonLockProbeError::NotFound => (
                "personal:daemon_lock",
                Some(lock_path.to_path_buf()),
                "daemon.lock disappeared concurrently before open; refusing `patmat uninstall --purge-data` fail-closed"
                    .to_string(),
            ),
            DaemonLockProbeError::OpenFailed(msg) => (
                "personal:daemon_lock",
                Some(lock_path.to_path_buf()),
                format!(
                    "cannot open daemon.lock to verify daemon is stopped ({msg}); fix permissions or stop the daemon before running `patmat uninstall --purge-data`"
                ),
            ),
        })?;

    let opened_id = ops
        .inspect_opened_lock_handle(&handle)
        .map_err(|err| match err {
            DaemonLockProbeError::UnsafeObject(msg) => (
                "personal:daemon_lock",
                Some(lock_path.to_path_buf()),
                format!("{msg}; refusing `patmat uninstall --purge-data` fail-closed"),
            ),
            DaemonLockProbeError::ProbeFailed(msg) | DaemonLockProbeError::OpenFailed(msg) => (
                "personal:daemon_lock",
                Some(lock_path.to_path_buf()),
                format!(
                    "cannot verify opened daemon.lock handle ({msg}); refusing `patmat uninstall --purge-data` fail-closed"
                ),
            ),
            DaemonLockProbeError::NotFound => (
                "personal:daemon_lock",
                Some(lock_path.to_path_buf()),
                "opened daemon.lock handle is invalid; refusing `patmat uninstall --purge-data` fail-closed"
                    .to_string(),
            ),
        })?;

    if opened_id != expected_id {
        return Err((
            "personal:daemon_lock",
            Some(lock_path.to_path_buf()),
            format!(
                "daemon.lock file identity changed before open (expected {expected_id:?}, opened {opened_id:?}); refusing `patmat uninstall --purge-data` fail-closed"
            ),
        ));
    }

    ops.reverify_state_dir(state_dir, &dir_token)?;
    Ok(Some(handle))
}

/// Fail-closed pre-flight guard before purging personal data via `--purge-data`.
fn verify_purge_preconditions(env: &InstallEnv) -> Result<(), PurgePreconditionError> {
    if let Some(ref raw) = env.ignored_install_state_dir_env {
        return Err((
            "personal:unsupported_env_override",
            Some(env.install_state_dir.clone()),
            format!(
                "PATMAT_INSTALL_STATE_DIR={raw:?} is unsupported in this build/mode; refusing `patmat uninstall --purge-data` so neither the default state directory nor the override path is deleted"
            ),
        ));
    }

    #[cfg(feature = "test-support")]
    if std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1") {
        for (step, path) in [
            ("personal:config", env.patmat_config_dir.as_path()),
            ("personal:state", env.patmat_state_dir.as_path()),
            ("personal:install_state", env.install_state_dir.as_path()),
        ] {
            if crate::paths::is_real_user_patmat_path(path) {
                return Err((
                    step,
                    Some(path.to_path_buf()),
                    format!(
                        "PATMAT_TEST_MODE=1 refuses to purge real user patmat directory {}",
                        path.display()
                    ),
                ));
            }
        }
    }

    let lock_path = env.patmat_state_dir.join("daemon.lock");
    if let Some(file) =
        open_existing_daemon_lock_with_ops(&env.patmat_state_dir, &lock_path, &RealDaemonLockFsOps)?
    {
        match crate::sys::FlockGuard::try_lock_exclusive(file) {
            Ok(Some(_guard)) => {
                // Acquired exclusively -> daemon is not running; drop guard immediately.
            }
            Ok(None) => {
                return Err((
                    "personal:daemon_running",
                    Some(lock_path),
                    "patmat daemon is currently running; stop it with `patmat daemon stop` before running `patmat uninstall --purge-data`"
                        .to_string(),
                ));
            }
            Err(err) => {
                return Err((
                    "personal:daemon_lock",
                    Some(lock_path),
                    format!(
                        "cannot lock daemon.lock to verify daemon is stopped ({}); refusing `patmat uninstall --purge-data` fail-closed",
                        err.message
                    ),
                ));
            }
        }
    }

    Ok(())
}

fn is_windows_reparse_point_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Remove a symlink safely across Unix and Windows (where directory symlinks require `remove_dir`
/// while file symlinks require `remove_file`). Never follows or deletes unknown reparse points.
fn remove_symlink_path(link_path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        fs::remove_file(link_path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{FileTypeExt, MetadataExt};
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        let meta = fs::symlink_metadata(link_path)?;
        let ft = meta.file_type();
        if ft.is_symlink_dir() {
            fs::remove_dir(link_path)
        } else if ft.is_symlink_file() {
            fs::remove_file(link_path)
        } else if ft.is_symlink() {
            if (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                fs::remove_dir(link_path)
            } else {
                fs::remove_file(link_path)
            }
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "refusing to unlink non-symlink or unknown reparse point {}",
                    link_path.display()
                ),
            ))
        }
    }
}

fn maybe_cleanup_windows_hkcu_run_value(
    install_root: &Path,
    expected_executable: &Path,
    conflicts: &mut Vec<ConflictItem>,
    output_lines: &mut Vec<String>,
) {
    #[cfg(windows)]
    {
        let in_isolated_test = {
            #[cfg(feature = "test-support")]
            {
                std::env::var("PATMAT_TEST_MODE").as_deref() == Ok("1")
            }
            #[cfg(not(feature = "test-support"))]
            {
                false
            }
        };
        if in_isolated_test {
            return;
        }
        let value_name = patmat::service_windows::windows_hkcu_run_value_name(install_root);
        match patmat::service_windows::cleanup_owned_hkcu_run_value(
            install_root,
            expected_executable,
        ) {
            Ok(patmat::service_windows::WindowsHkcuRunDecision::RemoveOwned) => {
                output_lines.push(format!("  removed    HKCU Run value {value_name}"));
            }
            Ok(patmat::service_windows::WindowsHkcuRunDecision::Preserve { .. }) => {}
            Err(err) => {
                let reg_path = format!(
                    "HKCU\\{}\\{value_name}",
                    patmat::service_windows::WINDOWS_HKCU_RUN_SUBKEY
                );
                conflicts.push(ConflictItem {
                    component: "service:windows_login_item".to_string(),
                    kind: "hkcu_run_cleanup_failed".to_string(),
                    severity: "warn".to_string(),
                    path: Some(reg_path.clone()),
                    actual_source: Some(reg_path.clone()),
                    actual_version: None,
                    expected_source: Some(expected_executable.to_string_lossy().into_owned()),
                    expected_version: None,
                    message: format!(
                        "failed to clean up owned HKCU Run registry value '{value_name}': {}",
                        err.message
                    ),
                    next_step: Some(format!(
                        "Inspect {reg_path} in Registry Editor and remove it manually if it still references this installation."
                    )),
                });
                output_lines.push(format!(
                    "  warning    HKCU Run cleanup failed for {value_name}: {}",
                    err.message
                ));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (install_root, expected_executable, conflicts, output_lines);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PersonalPathRemovalOutcome {
    Absent,
    UnlinkedSymlink,
    Purged,
    #[cfg_attr(not(windows), allow(dead_code))]
    PreservedUnknownReparsePoint {
        reason: String,
    },
}

#[cfg(windows)]
fn remove_dir_tree_preserving_unknown_reparse_windows(dir: &Path) -> std::io::Result<bool> {
    use std::os::windows::fs::{FileTypeExt, MetadataExt};
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;

    let mut preserved_unknown = false;
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let child = entry.path();
        let meta = match fs::symlink_metadata(&child) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let ft = meta.file_type();
        let attrs = meta.file_attributes();
        let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

        if ft.is_symlink_dir() {
            fs::remove_dir(&child)?;
        } else if ft.is_symlink_file() {
            fs::remove_file(&child)?;
        } else if ft.is_symlink() {
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                fs::remove_dir(&child)?;
            } else {
                fs::remove_file(&child)?;
            }
        } else if is_reparse {
            // Unknown reparse point (junction, mount point, cloud filter, etc.): preserve and
            // NEVER follow into an external directory!
            preserved_unknown = true;
        } else if ft.is_dir() {
            if remove_dir_tree_preserving_unknown_reparse_windows(&child)? {
                preserved_unknown = true;
            }
        } else {
            fs::remove_file(&child)?;
        }
    }

    if !preserved_unknown {
        fs::remove_dir(dir)?;
    }
    Ok(preserved_unknown)
}

/// Remove a personal data path safely without ever following symlinks or unknown reparse points to
/// external targets.
fn remove_personal_path_safely(path: &Path) -> Result<PersonalPathRemovalOutcome, std::io::Error> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PersonalPathRemovalOutcome::Absent);
        }
        Err(e) => return Err(e),
    };

    #[cfg(unix)]
    {
        if meta.file_type().is_symlink() {
            fs::remove_file(path)?;
            return Ok(PersonalPathRemovalOutcome::UnlinkedSymlink);
        }
        if meta.file_type().is_dir() {
            fs::remove_dir_all(path)?;
            return Ok(PersonalPathRemovalOutcome::Purged);
        }
        fs::remove_file(path)?;
        Ok(PersonalPathRemovalOutcome::Purged)
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::{FileTypeExt, MetadataExt};
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;

        let ft = meta.file_type();
        let attrs = meta.file_attributes();
        let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

        if ft.is_symlink_dir() {
            fs::remove_dir(path)?;
            return Ok(PersonalPathRemovalOutcome::UnlinkedSymlink);
        }
        if ft.is_symlink_file() {
            fs::remove_file(path)?;
            return Ok(PersonalPathRemovalOutcome::UnlinkedSymlink);
        }
        if ft.is_symlink() {
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                fs::remove_dir(path)?;
            } else {
                fs::remove_file(path)?;
            }
            return Ok(PersonalPathRemovalOutcome::UnlinkedSymlink);
        }
        if is_reparse {
            return Ok(PersonalPathRemovalOutcome::PreservedUnknownReparsePoint {
                reason: format!(
                    "{} is an unknown Windows reparse point (junction/mount point); preserved without following external target",
                    path.display()
                ),
            });
        }
        if ft.is_dir() {
            if remove_dir_tree_preserving_unknown_reparse_windows(path)? {
                return Ok(PersonalPathRemovalOutcome::PreservedUnknownReparsePoint {
                    reason: format!(
                        "{} contains an unknown Windows reparse point; preserved without following external target",
                        path.display()
                    ),
                });
            }
            return Ok(PersonalPathRemovalOutcome::Purged);
        }
        fs::remove_file(path)?;
        Ok(PersonalPathRemovalOutcome::Purged)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_failure(
    env: &InstallEnv,
    mode: &str,
    failed_step: &str,
    failed_path: Option<&Path>,
    error: String,
    backups: &BackupSession,
    applied_steps: &[AppliedStep],
    pending_steps: Vec<String>,
    manifest: &mut InstallManifest,
    is_install: bool,
    output_lines: Vec<String>,
) -> Box<ApplyFailure> {
    // Best-effort persist partial ownership manifest so already-applied entries remain tracked.
    // Skip when the failure itself was persisting the ownership manifest to avoid double-saving.
    if !applied_steps.is_empty()
        && !matches!(failed_step, "manifest:install" | "manifest:uninstall")
        && (is_install || InstallManifest::manifest_path(&env.install_state_dir).is_file())
    {
        let _ = manifest.save_atomic(&env.install_state_dir);
    }

    let (_, now_rfc) = now_utc_timestamps();
    let mut recovery = RecoveryManifest {
        mode: mode.to_string(),
        failed_at: now_rfc,
        failed_step: failed_step.to_string(),
        failed_path: failed_path.map(|p| p.to_string_lossy().into_owned()),
        error,
        backup_dir: backups.run_dir().map(|p| p.to_string_lossy().into_owned()),
        saved_manifest_path: None,
        applied_steps: applied_steps.to_vec(),
        pending_steps,
    };

    // Only persist `recovery-manifest.json` when disk side effects actually occurred (a backup
    // directory exists or at least one step was applied). Pre-flight rejections before any write
    // MUST remain strictly zero-write and never create `install_state_dir` or recovery files.
    // Clear `saved_manifest_path` if persisting fails so we never fabricate a saved path.
    if let Some(dir) = backups.run_dir() {
        if recovery.save_to_dir(dir).is_err() {
            recovery.saved_manifest_path = None;
        }
    } else if !applied_steps.is_empty()
        && ensure_private_install_dir(&env.install_state_dir).is_ok()
        && recovery.save_to_dir(&env.install_state_dir).is_err()
    {
        recovery.saved_manifest_path = None;
    }

    Box::new(ApplyFailure {
        output_lines,
        recovery,
    })
}

fn validate_written_bytes(bytes: &[u8], kind: ValidationKind) -> Result<(), String> {
    match kind {
        ValidationKind::Toml => {
            let text = std::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8: {e}"))?;
            parse_toml(text).map(|_| ()).map_err(|e| e.to_string())
        }
        ValidationKind::JsonAgy => {
            let text = std::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8: {e}"))?;
            inspect_agy_allows_patmat(text)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        ValidationKind::Utf8Markdown => std::str::from_utf8(bytes)
            .map(|_| ())
            .map_err(|e| format!("invalid UTF-8: {e}")),
        ValidationKind::RawBytes => Ok(()),
    }
}

fn describe_op(op: &PlannedOp) -> String {
    match op {
        PlannedOp::EnsureSymlink { id, link_path, .. } => {
            format!("{id} (link {})", link_path.display())
        }
        PlannedOp::RemoveSymlink { id, link_path, .. } => {
            format!("{id} (unlink {})", link_path.display())
        }
        PlannedOp::WriteConfigFile { id, snapshot, .. } => {
            format!("{id} (write {})", snapshot.logical_path.display())
        }
        PlannedOp::HerdrIntegrationInstall { id, herdr_id, .. } => {
            format!("{id} (herdr integration {herdr_id})")
        }
        PlannedOp::CopyCardsMod { mod_dir, .. } => {
            format!("cards_mod (copy {})", mod_dir.display())
        }
        PlannedOp::RemoveCardsModDir { mod_dir, .. } => {
            format!("cards_mod (remove {})", mod_dir.display())
        }
        PlannedOp::RecordNoop { id, path, .. } => format!("{id} (noop {})", path.display()),
        PlannedOp::PrintNote { message, .. } => format!("note ({})", message.trim()),
        PlannedOp::InstallMacosLaunchdService { id, unit_path, .. } => {
            format!("{id} (install launchd plist {})", unit_path.display())
        }
        PlannedOp::UninstallMacosLaunchdService { id, unit_path, .. } => {
            format!("{id} (uninstall launchd plist {})", unit_path.display())
        }
        PlannedOp::CopySkillFile { id, snapshot, .. } => {
            format!("{id} (copy skill {})", snapshot.logical_path.display())
        }
        PlannedOp::RemoveSkillFile { id, snapshot, .. } => {
            format!("{id} (remove skill {})", snapshot.logical_path.display())
        }
        PlannedOp::InstallWindowsLoginItem { id, unit_path, .. } => {
            format!("{id} (install Windows login item {})", unit_path.display())
        }
        PlannedOp::UninstallWindowsLoginItem { id, unit_path, .. } => {
            format!(
                "{id} (uninstall Windows login item {})",
                unit_path.display()
            )
        }
        #[cfg(target_os = "linux")]
        PlannedOp::InstallLinuxSystemdUnit { unit_path, .. } => {
            format!("service:systemd_user (install {})", unit_path.display())
        }
        #[cfg(target_os = "linux")]
        PlannedOp::RemoveLinuxSystemdUnit { unit_path, .. } => {
            format!("service:systemd_user (remove {})", unit_path.display())
        }
        PlannedOp::SetupDesktopClient { client_id, .. } => {
            format!("desktop:{client_id} (selective desktop setup)")
        }
        PlannedOp::RemoveDesktopConfig { client_id, .. } => {
            format!("desktop:{client_id} (remove managed patmat-manage entry)")
        }
        PlannedOp::PurgePersonalData {
            config_dir,
            state_dir,
            ..
        } => format!(
            "personal_data (purge {}, {})",
            config_dir.display(),
            state_dir.display()
        ),
    }
}

fn run_herdr_cmd(env: &InstallEnv, args: &[&str]) -> Option<String> {
    run_path_cmd(env, "herdr", args)
}

fn run_path_cmd(env: &InstallEnv, prog: &str, args: &[&str]) -> Option<String> {
    let bin = crate::install::plan::find_on_path(&env.path_env, prog)?;
    let mut cmd = Command::new(bin);
    cmd.args(args);
    cmd.env("PATH", &env.path_env);
    cmd.env("HOME", &env.home);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn create_install_symlink(target: &Path, link_path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link_path)
    }
    #[cfg(windows)]
    {
        if target.is_dir() {
            std::os::windows::fs::symlink_dir(target, link_path)
        } else {
            std::os::windows::fs::symlink_file(target, link_path)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::plan::plan_uninstall;
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn make_test_env(dir: &Path) -> (InstallEnv, PathBuf) {
        let repo = dir.join("repo");
        let home = dir.join("home");
        let bin = dir.join("bin");
        fs::create_dir_all(repo.join("scripts")).unwrap();
        fs::create_dir_all(repo.join("mods/patmat")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(home.join(".config/herdr-app")).unwrap();

        fs::write(
            repo.join("SKILL.md"),
            "---\nname: pat-mat\ndescription: test\n---\n",
        )
        .unwrap();
        fs::write(
            repo.join("scripts/patmat"),
            "#!/usr/bin/env bash\nVERSION=0.1.0\n",
        )
        .unwrap();
        fs::set_permissions(
            repo.join("scripts/patmat"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(repo.join("mods/patmat/main.js"), "// cards mod\n").unwrap();
        fs::write(
            repo.join("mods/patmat/mod.json"),
            "{\"title\":\"pat&mat\",\"overlay\":{\"key\":\"patmat\"}}\n",
        )
        .unwrap();

        for tool in ["herdr", "claude", "codex", "agy"] {
            let p = bin.join(tool);
            let script = if tool == "herdr" {
                "#!/usr/bin/env bash\nif [ \"${1:-}\" = integration ] && [ \"${2:-}\" = status ]; then\n  printf 'claude: current\\ncodex: current\\nantigravity-cli: current\\n'\nfi\nexit 0\n"
            } else {
                "#!/usr/bin/env bash\nexit 0\n"
            };
            fs::write(&p, script).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let env = InstallEnv {
            home: home.clone(),
            path_env: format!("{}:/usr/bin:/bin", bin.display()),
            shim_path: repo.join("scripts/patmat"),
            repo_root: repo.clone(),
            binary_path: Some(PathBuf::from("/mock/patmat-rs")),
            binary_override: Some(bin.join("herdr")),
            herdr_config_path: home.join(".config/herdr/config.toml"),
            herdr_app_home: home.join(".config/herdr-app"),
            install_state_dir: home.join(".local/state/patmat"),
            patmat_config_dir: home.join(".config/patmat"),
            patmat_state_dir: home.join(".local/state/patmat"),
            ignored_install_state_dir_env: None,
            pinned_ref: Some("v0.1.0".to_string()),
            has_herdr: true,
            has_hc: false,
            herdr_app_cli: false,
        };
        (env, home)
    }

    #[test]
    fn concurrent_modification_mid_install_aborts_and_emits_recovery_manifest() {
        let dir = TempDir::new().unwrap();
        let (env, home) = make_test_env(dir.path());

        // Pre-populate CLAUDE.md and Codex config.toml with valid user content.
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(home.join(".claude/CLAUDE.md"), "# User Claude\n").unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        let codex_cfg = home.join(".codex/config.toml");
        fs::write(&codex_cfg, "model = \"o3\"\n").unwrap();

        let exec_plan = plan_install(&env, false);
        assert!(!exec_plan.plan.has_blocking_errors());

        // Inject a deterministic concurrent edit right before writing ~/.codex/config.toml!
        let codex_target = codex_cfg.clone();
        let mut hook = |path: &Path| {
            if path == codex_target {
                fs::write(
                    &codex_target,
                    "model = \"o4-mini\"\n# concurrent user edit\n",
                )
                .unwrap();
            }
        };

        let failure = apply_execution_plan(&env, exec_plan, Some(&mut hook))
            .expect_err("must abort on concurrent modification");
        assert_eq!(failure.recovery.failed_step, "mcp:codex");
        assert!(failure.recovery.error.contains("concurrent modification"));
        assert!(
            !failure.recovery.applied_steps.is_empty(),
            "prior steps (bin link, claude pointer) should be listed in recovery manifest"
        );
        assert!(failure.recovery.backup_dir.is_some());
        assert!(failure.recovery.saved_manifest_path.is_some());
        assert!(Path::new(failure.recovery.saved_manifest_path.as_ref().unwrap()).is_file());

        // Concurrent user edit in codex config.toml MUST be preserved intact!
        assert_eq!(
            fs::read_to_string(&codex_cfg).unwrap(),
            "model = \"o4-mini\"\n# concurrent user edit\n"
        );
        // Recovery text lists applied steps and backup paths.
        let txt = failure.recovery.render_text();
        assert!(txt.contains("Recovery manifest"));
        assert!(txt.contains("mcp:codex"));
        assert!(txt.contains("backup :"));
    }

    #[test]
    fn ownership_manifest_protects_user_edits_on_upgrade_and_uninstall() {
        let dir = TempDir::new().unwrap();
        let (env, home) = make_test_env(dir.path());

        // Pre-populate user configs before first install (with symlinked agy settings + mode 0600).
        let dotfiles = dir.path().join("dotfiles");
        fs::create_dir_all(&dotfiles).unwrap();
        let real_agy = dotfiles.join("agy.json");
        fs::write(
            &real_agy,
            "{\"permissions\":{\"allow\":[\"command(git)\"]}}\n",
        )
        .unwrap();
        fs::set_permissions(&real_agy, fs::Permissions::from_mode(0o600)).unwrap();
        fs::create_dir_all(home.join(".gemini/antigravity-cli")).unwrap();
        symlink(
            &real_agy,
            home.join(".gemini/antigravity-cli/settings.json"),
        )
        .unwrap();

        // 1. Fresh install succeeds and creates ownership manifest + backups.
        let p1 = plan_install(&env, false);
        assert!(!p1.plan.has_blocking_errors());
        let r1 = apply_execution_plan(&env, p1, None).unwrap();
        assert!(r1.manifest_path.is_some());
        assert!(r1.backup_dir.is_some());
        // Symlink and 0600 permissions preserved!
        assert!(
            fs::symlink_metadata(home.join(".gemini/antigravity-cli/settings.json"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::metadata(&real_agy).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // 2. User edits ## pat&mat in CLAUDE.md and adds a custom timeout to [mcp_servers.patmat].
        let claude_md = home.join(".claude/CLAUDE.md");
        let modified_claude = fs::read_to_string(&claude_md)
            .unwrap()
            .replace("post your card", "post your CUSTOM card");
        fs::write(&claude_md, &modified_claude).unwrap();

        let codex_toml = home.join(".codex/config.toml");
        let modified_codex = format!(
            "{}startup_timeout_sec = 99\n",
            fs::read_to_string(&codex_toml).unwrap()
        );
        fs::write(&codex_toml, &modified_codex).unwrap();

        // 3. Re-running install preserves user's custom ## pat&mat!
        let p2 = plan_install(&env, false);
        let r2 = apply_execution_plan(&env, p2, None).unwrap();
        assert!(
            r2.output_lines
                .iter()
                .any(|l| l.contains("user-modified ## pat&mat"))
        );
        assert_eq!(fs::read_to_string(&claude_md).unwrap(), modified_claude);

        // 4. Uninstall preserves BOTH user-modified CLAUDE.md ## pat&mat AND user-modified [mcp_servers.patmat],
        //    while cleanly removing unmodified agy allow rule, herdr sidebar, and symlinks!
        let pu = plan_uninstall(&env, false);
        assert!(!pu.plan.has_blocking_errors());
        let ru = apply_execution_plan(&env, pu, None).unwrap();
        assert!(
            ru.output_lines
                .iter()
                .any(|l| l.contains("modified by user since install"))
        );
        assert_eq!(fs::read_to_string(&claude_md).unwrap(), modified_claude);
        assert_eq!(fs::read_to_string(&codex_toml).unwrap(), modified_codex);
        // Unmodified agy rule was cleanly removed, preserving symlink and 0600 and command(git)!
        assert!(
            fs::symlink_metadata(home.join(".gemini/antigravity-cli/settings.json"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::metadata(&real_agy).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let agy_after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&real_agy).unwrap()).unwrap();
        assert_eq!(agy_after["permissions"]["allow"], json!(["command(git)"]));
    }

    #[test]
    fn p_c6_pinned_ref_updates_clears_preserves_dry_run_uninstall_and_rolls_back_on_failure() {
        let dir = TempDir::new().unwrap();
        let (mut env, home) = make_test_env(dir.path());
        let manifest_path = InstallManifest::manifest_path(&env.install_state_dir);

        // 1. Initial install pins v0.1.0.
        env.pinned_ref = Some("v0.1.0".to_string());
        let p1 = plan_install(&env, false);
        assert_eq!(p1.plan.pinned_ref.as_deref(), Some("v0.1.0"));
        apply_execution_plan(&env, p1, None).unwrap();
        let m1 = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        assert_eq!(m1.pinned_ref.as_deref(), Some("v0.1.0"));

        // 2. Dry-run with different/cleared ref leaves manifest bytes completely untouched.
        let bytes_before_dry_run = fs::read(&manifest_path).unwrap();
        env.pinned_ref = None;
        let p_dry = plan_install(&env, true);
        assert_eq!(p_dry.plan.pinned_ref, None);
        assert_eq!(
            fs::read(&manifest_path).unwrap(),
            bytes_before_dry_run,
            "dry-run must not mutate install-manifest.json"
        );

        // 3. Re-install pinned to v0.2.0 updates manifest pinned_ref to v0.2.0.
        env.pinned_ref = Some("v0.2.0".to_string());
        let p2 = plan_install(&env, false);
        assert_eq!(p2.plan.pinned_ref.as_deref(), Some("v0.2.0"));
        apply_execution_plan(&env, p2, None).unwrap();
        let m2 = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        assert_eq!(m2.pinned_ref.as_deref(), Some("v0.2.0"));

        // 4. Uninstall with residual ownership and pinned_ref = None MUST preserve existing pinned_ref!
        let claude_md = home.join(".claude/CLAUDE.md");
        fs::write(
            &claude_md,
            format!("{}# user edit\n", fs::read_to_string(&claude_md).unwrap()),
        )
        .unwrap();
        env.pinned_ref = None;
        let pu = plan_uninstall(&env, false);
        apply_execution_plan(&env, pu, None).unwrap();
        let m_after_un = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        assert_eq!(
            m_after_un.pinned_ref.as_deref(),
            Some("v0.2.0"),
            "uninstall preserving residual ownership must not wipe historical pinned_ref"
        );

        // 5. Re-install with pinned_ref = None (missing PATMAT_REF) MUST clear sticky pinned_ref!
        env.pinned_ref = None;
        let p_clear = plan_install(&env, false);
        assert_eq!(p_clear.plan.pinned_ref, None);
        apply_execution_plan(&env, p_clear, None).unwrap();
        let m_cleared = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        assert_eq!(
            m_cleared.pinned_ref, None,
            "unpinned install must clear stale pinned_ref even when PATMAT_REF env var is absent"
        );
        let raw_cleared = fs::read_to_string(&manifest_path).unwrap();
        assert!(
            !raw_cleared.contains("v0.2.0"),
            "cleared manifest must not retain stale ref: {raw_cleared}"
        );

        // 6. Pin again, then clear via empty string and whitespace-only string.
        env.pinned_ref = Some("v0.1.0".to_string());
        apply_execution_plan(&env, plan_install(&env, false), None).unwrap();
        assert_eq!(
            InstallManifest::load_readonly(&env.install_state_dir)
                .unwrap()
                .unwrap()
                .pinned_ref
                .as_deref(),
            Some("v0.1.0")
        );

        for blank in ["", "   \t\n "] {
            env.pinned_ref = Some(blank.to_string());
            let p_blank = plan_install(&env, false);
            assert_eq!(
                p_blank.plan.pinned_ref, None,
                "blank pinned_ref {blank:?} must normalize to None in plan"
            );
            apply_execution_plan(&env, p_blank, None).unwrap();
            assert_eq!(
                InstallManifest::load_readonly(&env.install_state_dir)
                    .unwrap()
                    .unwrap()
                    .pinned_ref,
                None,
                "blank pinned_ref {blank:?} must clear manifest pinned_ref"
            );
            // Re-pin before next iteration.
            env.pinned_ref = Some("v0.1.0".to_string());
            apply_execution_plan(&env, plan_install(&env, false), None).unwrap();
        }

        // 7. Apply failure mid-flight must leave existing manifest pinned_ref intact (not overwritten).
        env.pinned_ref = Some("v0.1.0".to_string());
        apply_execution_plan(&env, plan_install(&env, false), None).unwrap();

        let codex_cfg = home.join(".codex/config.toml");
        fs::create_dir_all(codex_cfg.parent().unwrap()).unwrap();
        fs::write(&codex_cfg, "model = \"o3\"\n").unwrap();
        env.pinned_ref = None;
        let p_fail = plan_install(&env, false);
        let codex_target = codex_cfg.clone();
        let mut hook = |path: &Path| {
            if path == codex_target {
                fs::write(&codex_target, "model = \"o4\"\n# concurrent\n").unwrap();
            }
        };
        assert!(apply_execution_plan(&env, p_fail, Some(&mut hook)).is_err());
        let m_after_fail = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        assert_eq!(
            m_after_fail.pinned_ref.as_deref(),
            Some("v0.1.0"),
            "failed apply must not overwrite prior manifest pinned_ref"
        );
    }

    #[test]
    fn remove_cards_mod_detects_toctou_and_records_per_file_recovery_backups() {
        let dir = TempDir::new().unwrap();
        let (env, home) = make_test_env(dir.path());

        let p1 = plan_install(&env, false);
        assert!(!p1.plan.has_blocking_errors());
        apply_execution_plan(&env, p1, None).unwrap();

        let mod_dir = home.join(".config/herdr-app/mods/patmat");
        let main_js = mod_dir.join("main.js");
        let mod_json = mod_dir.join("mod.json");
        assert!(main_js.is_file() && mod_json.is_file());

        // Inject a deterministic concurrent modification to mod.json AFTER main.js has been
        // backed up and removed -> must abort before deleting mod.json and preserve both the
        // concurrent edit AND per-file backup/restore info for main.js!
        let pu = plan_uninstall(&env, false);
        assert!(!pu.plan.has_blocking_errors());
        let mod_json_target = mod_json.clone();
        let mut hook = |path: &Path| {
            if path == mod_json_target {
                fs::write(&mod_json_target, "{\"title\":\"concurrent-edit\"}\n").unwrap();
            }
        };

        let failure = apply_execution_plan(&env, pu, Some(&mut hook))
            .expect_err("must abort RemoveCardsModDir on concurrent modification");
        assert_eq!(failure.recovery.failed_step, "cards_mod:mod.json");
        assert!(failure.recovery.error.contains("concurrent modification"));
        // Concurrent user edit to mod.json was NOT deleted!
        assert_eq!(
            fs::read_to_string(&mod_json).unwrap(),
            "{\"title\":\"concurrent-edit\"}\n"
        );
        // main.js removal step has its own backup_path and restore_hint!
        let main_step = failure
            .recovery
            .applied_steps
            .iter()
            .find(|s| s.step == "cards_mod:main.js")
            .expect("cards_mod:main.js must have its own AppliedStep");
        let main_bak = main_step.backup_path.as_deref().unwrap();
        assert!(Path::new(main_bak).is_file());
        assert!(main_step.restore_hint.contains(main_bak));
        assert!(main_step.restore_hint.contains("main.js"));
    }

    #[test]
    fn remove_cards_mod_fails_closed_when_backup_fails() {
        let dir = TempDir::new().unwrap();
        let (env, home) = make_test_env(dir.path());

        let p1 = plan_install(&env, false);
        assert!(!p1.plan.has_blocking_errors());
        apply_execution_plan(&env, p1, None).unwrap();

        let mod_dir = home.join(".config/herdr-app/mods/patmat");
        let main_js = mod_dir.join("main.js");
        let mod_json = mod_dir.join("mod.json");
        let main_before = fs::read_to_string(&main_js).unwrap();
        let mod_before = fs::read_to_string(&mod_json).unwrap();

        // Make install-backups a regular file (or read-only non-dir) right before uninstall apply
        // so BackupSession::backup_snapshot fails -> RemoveCardsModDir must NOT swallow the error
        // and must NOT delete main.js or mod.json!
        let pu = plan_uninstall(&env, false);
        assert!(!pu.plan.has_blocking_errors());

        let backups_root = env.install_state_dir.join("backups/install");
        if backups_root.exists() {
            fs::remove_dir_all(&backups_root).unwrap();
        }
        fs::create_dir_all(backups_root.parent().unwrap()).unwrap();
        fs::write(&backups_root, "blocker file").unwrap();

        // Restrict execution to only the RemoveCardsModDir op so we test its backup error path directly.
        let mut mod_only_plan = pu;
        mod_only_plan
            .ops
            .retain(|op| matches!(op, PlannedOp::RemoveCardsModDir { .. }));
        assert_eq!(mod_only_plan.ops.len(), 1);

        let failure = apply_execution_plan(&env, mod_only_plan, None)
            .expect_err("backup failure must abort RemoveCardsModDir");
        assert_eq!(failure.recovery.failed_step, "cards_mod:main.js");
        assert!(failure.recovery.error.contains("backup failed"));
        assert_eq!(fs::read_to_string(&main_js).unwrap(), main_before);
        assert_eq!(fs::read_to_string(&mod_json).unwrap(), mod_before);
    }

    #[test]
    fn windows_login_item_manifest_ownership_upgrade_disable_and_uninstall_preservation() {
        use crate::install::manifest::{InstallManifest, LoadedManifest};
        use crate::install::plan::{
            OperationPlan, plan_windows_login_item_install, plan_windows_login_item_uninstall,
        };

        let dir = TempDir::new().unwrap();
        let (env, home) = make_test_env(dir.path());
        let startup_dir = home.join("Startup");
        let unit_path = startup_dir.join("patmat-daemon.cmd");
        let exe_path = env.repo_root.join("bin/patmat-rs.exe");

        let make_exec_plan = |mode: &str, existing_manifest: Option<InstallManifest>| {
            let plan = OperationPlan {
                mode: mode.to_string(),
                dry_run: false,
                purge_data: false,
                preview_level: "full".to_string(),
                patmat_version: VERSION.to_string(),
                repo_root: env.repo_root.to_string_lossy().into_owned(),
                shim_path: env.shim_path.to_string_lossy().into_owned(),
                git_commit: None,
                git_ref: None,
                pinned_ref: None,
                manifest_path: InstallManifest::manifest_path(&env.install_state_dir)
                    .to_string_lossy()
                    .into_owned(),
                backup_root: env
                    .install_state_dir
                    .join("backups/install")
                    .to_string_lossy()
                    .into_owned(),
                items: Vec::new(),
                restarts: Vec::new(),
                conflicts: Vec::new(),
                parse_errors: Vec::new(),
                incomplete_checks: Vec::new(),
                left_in_place: Vec::new(),
                service_plan: None,
                desktop_clients: Vec::new(),
                uninstall_impact: None,
                queue_resume_gate: None,
            };
            ExecutionPlan {
                plan,
                existing_manifest,
                ops: Vec::new(),
                found_any_cli: true,
                sidebar_changed: false,
            }
        };

        // 1. Fresh install creates `patmat-daemon.cmd` and records `service:windows_login_item`
        //    with `EntryKind::ServiceUnit` and `content_sha256` BEFORE saving manifest.
        let mut p1 = make_exec_plan("install", None);
        plan_windows_login_item_install(
            &unit_path,
            &env.repo_root,
            &exe_path,
            true,
            LoadedManifest::Absent,
            &mut p1.plan,
            &mut p1.ops,
        );
        assert!(!p1.plan.has_blocking_errors());
        let r1 = apply_execution_plan(&env, p1, None).unwrap();
        assert!(r1.manifest_path.is_some());
        assert!(unit_path.is_file());
        let m1 = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        let entry1 = m1
            .find_entry("service:windows_login_item")
            .expect("manifest must record service:windows_login_item before save");
        assert_eq!(entry1.kind, EntryKind::ServiceUnit);
        assert_eq!(entry1.ownership, EntryOwnership::Created);
        assert_eq!(
            entry1.target.as_deref(),
            Some(exe_path.to_string_lossy().as_ref())
        );
        let sha1 = entry1
            .content_sha256
            .clone()
            .expect("manifest entry must record content_sha256");

        // 2. User edits `patmat-daemon.cmd`: upgrade MUST preserve edits and report `left_in_place`!
        let modified_body = format!(
            "{}REM user edit\r\n",
            fs::read_to_string(&unit_path).unwrap()
        );
        fs::write(&unit_path, &modified_body).unwrap();
        let mut p_upg = make_exec_plan("install", Some(m1.clone()));
        plan_windows_login_item_install(
            &unit_path,
            &env.repo_root,
            &exe_path,
            true,
            LoadedManifest::Present(&m1),
            &mut p_upg.plan,
            &mut p_upg.ops,
        );
        assert!(
            p_upg
                .plan
                .left_in_place
                .iter()
                .any(|e| e.category == "service_login_item")
        );
        let r_upg = apply_execution_plan(&env, p_upg, None).unwrap();
        assert_eq!(fs::read_to_string(&unit_path).unwrap(), modified_body);
        assert!(
            r_upg
                .left_in_place
                .iter()
                .any(|e| e.category == "service_login_item")
        );
        let m_after_upg = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        assert_eq!(
            m_after_upg
                .find_entry("service:windows_login_item")
                .and_then(|e| e.content_sha256.as_deref()),
            Some(sha1.as_str()),
            "upgrade preserving user edits must keep original manifest digest"
        );

        // 3. Uninstall while user-edited MUST preserve `.cmd` and surface `left_in_place`!
        let mut p_un_mod = make_exec_plan("uninstall", Some(m_after_upg.clone()));
        plan_windows_login_item_uninstall(
            &unit_path,
            &env.repo_root,
            &exe_path,
            LoadedManifest::Present(&m_after_upg),
            &mut p_un_mod.plan,
            &mut p_un_mod.ops,
        );
        let r_un_mod = apply_execution_plan(&env, p_un_mod, None).unwrap();
        assert_eq!(fs::read_to_string(&unit_path).unwrap(), modified_body);
        assert!(
            r_un_mod
                .left_in_place
                .iter()
                .any(|e| e.category == "service_login_item")
        );

        // 4. Restore unmodified managed `.cmd` -> `--no-login-autostart` actively removes it and
        //    clears `service:windows_login_item` from manifest!
        let canonical = patmat::service_windows::render_windows_login_item_cmd(
            &env.repo_root,
            &exe_path.to_string_lossy(),
            true,
        )
        .unwrap();
        fs::write(&unit_path, &canonical).unwrap();
        let mut p_dis = make_exec_plan("install", Some(m_after_upg.clone()));
        plan_windows_login_item_install(
            &unit_path,
            &env.repo_root,
            &exe_path,
            false,
            LoadedManifest::Present(&m_after_upg),
            &mut p_dis.plan,
            &mut p_dis.ops,
        );
        let r_dis = apply_execution_plan(&env, p_dis, None).unwrap();
        assert!(
            !unit_path.exists(),
            "--no-login-autostart must remove unmodified owned item"
        );
        assert!(r_dis.left_in_place.is_empty());
        let m_after_dis = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        assert!(
            m_after_dis
                .find_entry("service:windows_login_item")
                .is_none()
        );

        // 5. Re-enable -> clean uninstall removes `.cmd` and removes manifest entry.
        let mut p_re = make_exec_plan("install", Some(m_after_dis.clone()));
        plan_windows_login_item_install(
            &unit_path,
            &env.repo_root,
            &exe_path,
            true,
            LoadedManifest::Present(&m_after_dis),
            &mut p_re.plan,
            &mut p_re.ops,
        );
        apply_execution_plan(&env, p_re, None).unwrap();
        assert!(unit_path.is_file());
        let m_re = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        let mut p_un = make_exec_plan("uninstall", Some(m_re.clone()));
        plan_windows_login_item_uninstall(
            &unit_path,
            &env.repo_root,
            &exe_path,
            LoadedManifest::Present(&m_re),
            &mut p_un.plan,
            &mut p_un.ops,
        );
        apply_execution_plan(&env, p_un, None).unwrap();
        assert!(!unit_path.exists());
        let m_un = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        assert!(m_un.find_entry("service:windows_login_item").is_none());

        // 6. Symlinked target MUST be refused fail-closed on install.
        let outside = dir.path().join("outside.cmd");
        fs::write(&outside, "echo outside\n").unwrap();
        symlink(&outside, &unit_path).unwrap();
        let mut p_sym = make_exec_plan("install", Some(m_un.clone()));
        plan_windows_login_item_install(
            &unit_path,
            &env.repo_root,
            &exe_path,
            true,
            LoadedManifest::Present(&m_un),
            &mut p_sym.plan,
            &mut p_sym.ops,
        );
        assert!(
            p_sym.plan.has_blocking_errors(),
            "symlinked Windows startup item must be refused fail-closed"
        );
    }

    #[test]
    fn windows_symlink_free_skill_copy_install_preserves_user_files_and_uninstalls_cleanly() {
        use crate::install::manifest::{InstallManifest, LoadedManifest};
        use crate::install::plan::{
            OperationPlan, plan_skill_copy_install, plan_skill_copy_uninstall,
        };

        let dir = TempDir::new().unwrap();
        let (env, home) = make_test_env(dir.path());
        // Add an extra unrelated file inside repo_root to prove whole repo is NEVER copied.
        fs::write(
            env.repo_root.join("README_SHOULD_NOT_COPY.md"),
            "repo only\n",
        )
        .unwrap();

        let claude_skill_dir = home.join(".claude/skills/pat-mat");
        let shared_skill_dir = home.join(".agents/skills/pat-mat");
        let existing_user_dir = home.join(".grok/skills/pat-mat");
        fs::create_dir_all(&existing_user_dir).unwrap();
        fs::write(existing_user_dir.join("SKILL.md"), "# user custom skill\n").unwrap();

        let make_exec_plan = |mode: &str, existing_manifest: Option<InstallManifest>| {
            let plan = OperationPlan {
                mode: mode.to_string(),
                dry_run: false,
                purge_data: false,
                preview_level: "full".to_string(),
                patmat_version: VERSION.to_string(),
                repo_root: env.repo_root.to_string_lossy().into_owned(),
                shim_path: env.shim_path.to_string_lossy().into_owned(),
                git_commit: None,
                git_ref: None,
                pinned_ref: None,
                manifest_path: InstallManifest::manifest_path(&env.install_state_dir)
                    .to_string_lossy()
                    .into_owned(),
                backup_root: env
                    .install_state_dir
                    .join("backups/install")
                    .to_string_lossy()
                    .into_owned(),
                items: Vec::new(),
                restarts: Vec::new(),
                conflicts: Vec::new(),
                parse_errors: Vec::new(),
                incomplete_checks: Vec::new(),
                left_in_place: Vec::new(),
                service_plan: None,
                desktop_clients: Vec::new(),
                uninstall_impact: None,
                queue_resume_gate: None,
            };
            ExecutionPlan {
                plan,
                existing_manifest,
                ops: Vec::new(),
                found_any_cli: true,
                sidebar_changed: false,
            }
        };

        // 1. Install copies ONLY SKILL.md (no symlinks, no repo copy), shares `.agents/skills/pat-mat`
        //    idempotently across codex & agy, and preserves pre-existing grok user skill!
        let mut p1 = make_exec_plan("install", None);
        plan_skill_copy_install(
            "skill:claude",
            Some("claude".into()),
            &claude_skill_dir,
            &env.repo_root,
            false,
            LoadedManifest::Absent,
            &mut p1.plan,
            &mut p1.ops,
        );
        plan_skill_copy_install(
            "skill:codex",
            Some("codex".into()),
            &shared_skill_dir,
            &env.repo_root,
            true,
            LoadedManifest::Absent,
            &mut p1.plan,
            &mut p1.ops,
        );
        plan_skill_copy_install(
            "skill:agy",
            Some("agy".into()),
            &shared_skill_dir,
            &env.repo_root,
            true,
            LoadedManifest::Absent,
            &mut p1.plan,
            &mut p1.ops,
        );
        plan_skill_copy_install(
            "skill:grok",
            Some("grok".into()),
            &existing_user_dir,
            &env.repo_root,
            false,
            LoadedManifest::Absent,
            &mut p1.plan,
            &mut p1.ops,
        );
        assert!(!p1.plan.has_blocking_errors());
        apply_execution_plan(&env, p1, None).unwrap();

        assert!(claude_skill_dir.join("SKILL.md").is_file());
        assert!(
            !fs::symlink_metadata(&claude_skill_dir)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!claude_skill_dir.join("README_SHOULD_NOT_COPY.md").exists());
        assert!(shared_skill_dir.join("SKILL.md").is_file());
        assert_eq!(
            fs::read_to_string(existing_user_dir.join("SKILL.md")).unwrap(),
            "# user custom skill\n",
            "existing user SKILL.md must never be overwritten"
        );

        let m1 = InstallManifest::load_readonly(&env.install_state_dir)
            .unwrap()
            .unwrap();
        for id in ["skill:claude", "skill:codex", "skill:agy"] {
            let e = m1.find_entry(id).unwrap();
            assert_eq!(e.kind, EntryKind::CopiedFile);
            assert!(e.content_sha256.is_some());
        }

        // 2. Edit claude's copied SKILL.md -> uninstall preserves claude's edited copy & grok's
        //    user file while removing unmodified shared `.agents/skills/pat-mat` cleanly!
        fs::write(claude_skill_dir.join("SKILL.md"), "# edited by user\n").unwrap();
        let mut pu = make_exec_plan("uninstall", Some(m1.clone()));
        plan_skill_copy_uninstall(
            "skill:claude",
            Some("claude".into()),
            &claude_skill_dir,
            false,
            LoadedManifest::Present(&m1),
            &mut pu.plan,
            &mut pu.ops,
        );
        plan_skill_copy_uninstall(
            "skill:codex",
            Some("codex".into()),
            &shared_skill_dir,
            true,
            LoadedManifest::Present(&m1),
            &mut pu.plan,
            &mut pu.ops,
        );
        plan_skill_copy_uninstall(
            "skill:grok",
            Some("grok".into()),
            &existing_user_dir,
            false,
            LoadedManifest::Present(&m1),
            &mut pu.plan,
            &mut pu.ops,
        );
        apply_execution_plan(&env, pu, None).unwrap();

        assert_eq!(
            fs::read_to_string(claude_skill_dir.join("SKILL.md")).unwrap(),
            "# edited by user\n"
        );
        assert_eq!(
            fs::read_to_string(existing_user_dir.join("SKILL.md")).unwrap(),
            "# user custom skill\n"
        );
        assert!(
            !shared_skill_dir.exists(),
            "unmodified managed SKILL.md and empty skill dir must be cleanly removed"
        );
    }

    #[test]
    fn offline_uninstall_arms_independent_notification_cutoff_and_fails_closed_on_incomplete() {
        use crate::install::plan::OperationPlan;
        use patmat_core::identity::{HostKind, Incarnation};
        use patmat_store::{
            EnqueueNotificationJobParams, NotificationKind, NotificationTaskKind, Store,
        };

        let dir = TempDir::new().unwrap();
        let (env, _home) = make_test_env(dir.path());
        fs::create_dir_all(&env.patmat_state_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&env.patmat_state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let make_uninstall_plan = || ExecutionPlan {
            plan: OperationPlan {
                mode: "uninstall".to_string(),
                dry_run: false,
                purge_data: false,
                preview_level: "full".to_string(),
                patmat_version: VERSION.to_string(),
                repo_root: env.repo_root.to_string_lossy().into_owned(),
                shim_path: env.shim_path.to_string_lossy().into_owned(),
                git_commit: None,
                git_ref: None,
                pinned_ref: None,
                manifest_path: InstallManifest::manifest_path(&env.install_state_dir)
                    .to_string_lossy()
                    .into_owned(),
                backup_root: env
                    .install_state_dir
                    .join("backups/install")
                    .to_string_lossy()
                    .into_owned(),
                items: Vec::new(),
                restarts: Vec::new(),
                conflicts: Vec::new(),
                parse_errors: Vec::new(),
                incomplete_checks: Vec::new(),
                left_in_place: Vec::new(),
                service_plan: None,
                desktop_clients: Vec::new(),
                uninstall_impact: None,
                queue_resume_gate: None,
            },
            existing_manifest: None,
            ops: Vec::new(),
            found_any_cli: false,
            sidebar_changed: false,
        };

        let now = 1_700_000_000_000i64;
        // 1. Clean empty v6 DB -> arms `(Some(0), Some(0), Some(0))` requiring zero confirmation.
        {
            let store = Store::open(&env.patmat_state_dir, now).unwrap();
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let res_empty = apply_execution_plan(&env, make_uninstall_plan(), None).unwrap();
        let gate_empty = res_empty
            .plan
            .queue_resume_gate
            .expect("empty DB uninstall must persist gate");
        assert!(gate_empty.paused);
        assert_eq!(gate_empty.max_paused_queue_seq, Some(0));
        assert_eq!(gate_empty.max_paused_notification_seq, Some(0));
        assert_eq!(gate_empty.pending_notification_count, Some(0));
        assert!(gate_empty.is_confirmed_empty_all());
        assert!(!gate_empty.has_pending_old_work_to_confirm());

        // 2. Populated `notification_jobs` with empty `delivery_queue` -> arms
        //    `max_paused_queue_seq=Some(0)` and `max_paused_notification_seq=Some(1)`.
        {
            let mut store = Store::open(&env.patmat_state_dir, now).unwrap();
            let sess = store
                .upsert_workspace_session(
                    HostKind::Herdr,
                    "mod-ws",
                    "/tmp/mod.sock",
                    "g-mod",
                    now,
                    || [0x41; 16],
                )
                .unwrap();
            let inst = store
                .reconcile_instance(
                    &sess.session_id,
                    "w1:p1",
                    "claude",
                    &Incarnation {
                        kind: "host_session".into(),
                        value: "sess-install-mod".into(),
                        source: "herdr".into(),
                    },
                    Some("worker"),
                    now,
                    || [0x42; 16],
                )
                .unwrap();
            store
                .enqueue_notification_job(&EnqueueNotificationJobParams {
                    task_id: "ask_mod_1",
                    task_kind: NotificationTaskKind::Ask,
                    notification_kind: NotificationKind::Success,
                    revision_seq: 1,
                    target_instance_id: &inst.instance_id,
                    close_reason: None,
                    payload_json: None,
                    now_ms: now + 1,
                })
                .unwrap();
            store
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let res_notif = apply_execution_plan(&env, make_uninstall_plan(), None).unwrap();
        let gate_notif = res_notif
            .plan
            .queue_resume_gate
            .expect("notification DB uninstall must persist gate");
        assert_eq!(gate_notif.max_paused_queue_seq, Some(0));
        assert_eq!(gate_notif.max_paused_notification_seq, Some(1));
        assert_eq!(gate_notif.pending_notification_count, Some(1));
        assert!(gate_notif.is_confirmed_empty_queue());
        assert!(!gate_notif.is_confirmed_empty_notifications());
        assert!(gate_notif.has_pending_old_work_to_confirm());

        // 3. Truncated WAL (incomplete snapshot) -> arms fail-closed `(None, None, None)`!
        fs::write(env.patmat_state_dir.join("state.sqlite3-wal"), b"badwal").unwrap();
        let res_inc = apply_execution_plan(&env, make_uninstall_plan(), None).unwrap();
        let gate_inc = res_inc
            .plan
            .queue_resume_gate
            .expect("incomplete DB forced uninstall must persist fail-closed gate");
        assert_eq!(gate_inc.max_paused_queue_seq, None);
        assert_eq!(gate_inc.max_paused_notification_seq, None);
        assert_eq!(gate_inc.pending_notification_count, None);
        assert_eq!(gate_inc.paused_queue_cutoff(), Some(None));
        assert_eq!(gate_inc.paused_notification_cutoff(), Some(None));
        assert!(gate_inc.has_pending_old_work_to_confirm());
        assert!(
            res_inc
                .plan
                .incomplete_checks
                .iter()
                .any(|ic| ic.check == "active_work_inventory")
        );
    }

    #[test]
    fn fix25_purge_daemon_lock_seam_enforces_fail_closed_probe_reparse_swap_and_no_create() {
        use patmat_core::windows_file_identity::WindowsFileIdentity;
        use std::cell::Cell;

        struct MockDaemonLockOps {
            dir_res: Result<Option<WindowsFileIdentity>, PurgePreconditionError>,
            pre_res: Result<WindowsFileIdentity, DaemonLockProbeError>,
            open_res: Result<(), DaemonLockProbeError>,
            post_res: Result<WindowsFileIdentity, DaemonLockProbeError>,
            reverify_dir_ok: bool,
            open_calls: Cell<usize>,
        }

        impl MockDaemonLockOps {
            fn clone_probe_err(err: &DaemonLockProbeError) -> DaemonLockProbeError {
                match err {
                    DaemonLockProbeError::NotFound => DaemonLockProbeError::NotFound,
                    DaemonLockProbeError::UnsafeObject(m) => {
                        DaemonLockProbeError::UnsafeObject(m.clone())
                    }
                    DaemonLockProbeError::ProbeFailed(m) => {
                        DaemonLockProbeError::ProbeFailed(m.clone())
                    }
                    DaemonLockProbeError::OpenFailed(m) => {
                        DaemonLockProbeError::OpenFailed(m.clone())
                    }
                }
            }
        }

        impl DaemonLockFsOps for MockDaemonLockOps {
            type DirToken = WindowsFileIdentity;
            type FileId = WindowsFileIdentity;
            type Handle = ();

            fn verify_state_dir(
                &self,
                _state_dir: &Path,
            ) -> Result<Option<Self::DirToken>, PurgePreconditionError> {
                self.dir_res.clone()
            }

            fn inspect_existing_lock_file(
                &self,
                _lock_path: &Path,
            ) -> Result<Self::FileId, DaemonLockProbeError> {
                match &self.pre_res {
                    Ok(id) => Ok(*id),
                    Err(e) => Err(Self::clone_probe_err(e)),
                }
            }

            fn open_existing_lock_rw_no_reparse(
                &self,
                _lock_path: &Path,
            ) -> Result<Self::Handle, DaemonLockProbeError> {
                self.open_calls.set(self.open_calls.get() + 1);
                match &self.open_res {
                    Ok(()) => Ok(()),
                    Err(e) => Err(Self::clone_probe_err(e)),
                }
            }

            fn inspect_opened_lock_handle(
                &self,
                _handle: &Self::Handle,
            ) -> Result<Self::FileId, DaemonLockProbeError> {
                match &self.post_res {
                    Ok(id) => Ok(*id),
                    Err(e) => Err(Self::clone_probe_err(e)),
                }
            }

            fn reverify_state_dir(
                &self,
                state_dir: &Path,
                _token: &Self::DirToken,
            ) -> Result<(), PurgePreconditionError> {
                if self.reverify_dir_ok {
                    Ok(())
                } else {
                    Err((
                        "personal:daemon_lock",
                        Some(state_dir.to_path_buf()),
                        "state dir swapped to junction during open".to_string(),
                    ))
                }
            }
        }

        let state_dir = Path::new("/sandbox/state");
        let lock_path = state_dir.join("daemon.lock");
        let dir_id = WindowsFileIdentity::from_file_id_128(
            0xABCD,
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        )
        .unwrap();
        let lock_id_a = WindowsFileIdentity::from_file_id_128(
            0xABCD,
            [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        )
        .unwrap();
        let lock_id_hi_diff = WindowsFileIdentity::from_file_id_128(
            0xABCD,
            [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
        )
        .unwrap();

        // 1. Missing daemon.lock -> Ok(None) and NEVER calls open (no create).
        let ops_missing = MockDaemonLockOps {
            dir_res: Ok(Some(dir_id)),
            pre_res: Err(DaemonLockProbeError::NotFound),
            open_res: Ok(()),
            post_res: Ok(lock_id_a),
            reverify_dir_ok: true,
            open_calls: Cell::new(0),
        };
        assert_eq!(
            open_existing_daemon_lock_with_ops(state_dir, &lock_path, &ops_missing).unwrap(),
            None
        );
        assert_eq!(ops_missing.open_calls.get(), 0);

        // 2. Probe error on pre-probe -> fail-closed, NEVER calls open.
        let ops_probe_err = MockDaemonLockOps {
            dir_res: Ok(Some(dir_id)),
            pre_res: Err(DaemonLockProbeError::ProbeFailed(
                "ERROR_ACCESS_DENIED".to_string(),
            )),
            open_res: Ok(()),
            post_res: Ok(lock_id_a),
            reverify_dir_ok: true,
            open_calls: Cell::new(0),
        };
        let err =
            open_existing_daemon_lock_with_ops(state_dir, &lock_path, &ops_probe_err).unwrap_err();
        assert_eq!(err.0, "personal:daemon_lock");
        assert_eq!(ops_probe_err.open_calls.get(), 0);

        // 3. Junction / reparse point / symlink on pre-probe -> rejected, NEVER calls open.
        let ops_reparse = MockDaemonLockOps {
            dir_res: Ok(Some(dir_id)),
            pre_res: Err(DaemonLockProbeError::UnsafeObject(
                "daemon.lock is a symlink, junction, or reparse point".to_string(),
            )),
            open_res: Ok(()),
            post_res: Ok(lock_id_a),
            reverify_dir_ok: true,
            open_calls: Cell::new(0),
        };
        let err =
            open_existing_daemon_lock_with_ops(state_dir, &lock_path, &ops_reparse).unwrap_err();
        assert_eq!(err.0, "personal:daemon_lock");
        assert_eq!(ops_reparse.open_calls.get(), 0);

        // 4. Junction / probe error on state_dir -> rejected, NEVER calls open.
        let ops_dir_reparse = MockDaemonLockOps {
            dir_res: Err((
                "personal:daemon_lock",
                Some(state_dir.to_path_buf()),
                "state dir is a junction".to_string(),
            )),
            pre_res: Ok(lock_id_a),
            open_res: Ok(()),
            post_res: Ok(lock_id_a),
            reverify_dir_ok: true,
            open_calls: Cell::new(0),
        };
        assert!(
            open_existing_daemon_lock_with_ops(state_dir, &lock_path, &ops_dir_reparse).is_err()
        );
        assert_eq!(ops_dir_reparse.open_calls.get(), 0);

        // 5. Swap before open (128-bit high-word mismatch) -> rejected fail-closed.
        let ops_swap = MockDaemonLockOps {
            dir_res: Ok(Some(dir_id)),
            pre_res: Ok(lock_id_a),
            open_res: Ok(()),
            post_res: Ok(lock_id_hi_diff),
            reverify_dir_ok: true,
            open_calls: Cell::new(0),
        };
        let err = open_existing_daemon_lock_with_ops(state_dir, &lock_path, &ops_swap).unwrap_err();
        assert_eq!(err.0, "personal:daemon_lock");
        assert!(err.2.contains("identity changed"));

        // 6. Reparse point / probe error on opened handle -> rejected fail-closed.
        let ops_post_reparse = MockDaemonLockOps {
            dir_res: Ok(Some(dir_id)),
            pre_res: Ok(lock_id_a),
            open_res: Ok(()),
            post_res: Err(DaemonLockProbeError::UnsafeObject(
                "daemon.lock became a reparse point before open".to_string(),
            )),
            reverify_dir_ok: true,
            open_calls: Cell::new(0),
        };
        assert!(
            open_existing_daemon_lock_with_ops(state_dir, &lock_path, &ops_post_reparse).is_err()
        );

        // 7. Disappeared concurrently before open (open returns NotFound) -> rejected fail-closed.
        let ops_vanished = MockDaemonLockOps {
            dir_res: Ok(Some(dir_id)),
            pre_res: Ok(lock_id_a),
            open_res: Err(DaemonLockProbeError::NotFound),
            post_res: Ok(lock_id_a),
            reverify_dir_ok: true,
            open_calls: Cell::new(0),
        };
        assert!(open_existing_daemon_lock_with_ops(state_dir, &lock_path, &ops_vanished).is_err());

        // 8. State dir swapped during open -> rejected fail-closed.
        let ops_dir_swap = MockDaemonLockOps {
            dir_res: Ok(Some(dir_id)),
            pre_res: Ok(lock_id_a),
            open_res: Ok(()),
            post_res: Ok(lock_id_a),
            reverify_dir_ok: false,
            open_calls: Cell::new(0),
        };
        assert!(open_existing_daemon_lock_with_ops(state_dir, &lock_path, &ops_dir_swap).is_err());

        // 9. Exact matching identity -> succeeds and returns handle.
        let ops_ok = MockDaemonLockOps {
            dir_res: Ok(Some(dir_id)),
            pre_res: Ok(lock_id_a),
            open_res: Ok(()),
            post_res: Ok(lock_id_a),
            reverify_dir_ok: true,
            open_calls: Cell::new(0),
        };
        assert_eq!(
            open_existing_daemon_lock_with_ops(state_dir, &lock_path, &ops_ok).unwrap(),
            Some(())
        );
        assert_eq!(ops_ok.open_calls.get(), 1);
    }

    #[test]
    fn fix25_purge_data_rejects_unsafe_daemon_lock_and_preserves_external_sentinel_and_install() {
        use crate::install::plan::OperationPlan;

        let dir = TempDir::new().unwrap();
        let (env, _home) = make_test_env(dir.path());
        fs::create_dir_all(&env.patmat_config_dir).unwrap();
        fs::create_dir_all(&env.patmat_state_dir).unwrap();
        fs::write(env.patmat_config_dir.join("config.toml"), "keep = true\n").unwrap();
        fs::write(env.patmat_state_dir.join("state.sqlite3"), b"keep-db").unwrap();

        let external_dir = dir.path().join("external");
        fs::create_dir_all(&external_dir).unwrap();
        let external_sentinel = external_dir.join("sentinel.lock");
        fs::write(&external_sentinel, "external-sentinel-intact").unwrap();

        let make_purge_plan = || ExecutionPlan {
            plan: OperationPlan {
                mode: "uninstall".to_string(),
                dry_run: false,
                purge_data: true,
                preview_level: "full".to_string(),
                patmat_version: VERSION.to_string(),
                repo_root: env.repo_root.to_string_lossy().into_owned(),
                shim_path: env.shim_path.to_string_lossy().into_owned(),
                git_commit: None,
                git_ref: None,
                pinned_ref: None,
                manifest_path: InstallManifest::manifest_path(&env.install_state_dir)
                    .to_string_lossy()
                    .into_owned(),
                backup_root: env
                    .install_state_dir
                    .join("backups/install")
                    .to_string_lossy()
                    .into_owned(),
                items: Vec::new(),
                restarts: Vec::new(),
                conflicts: Vec::new(),
                parse_errors: Vec::new(),
                incomplete_checks: Vec::new(),
                left_in_place: Vec::new(),
                service_plan: None,
                desktop_clients: Vec::new(),
                uninstall_impact: None,
                queue_resume_gate: None,
            },
            existing_manifest: None,
            ops: vec![PlannedOp::PurgePersonalData {
                config_dir: env.patmat_config_dir.clone(),
                state_dir: env.patmat_state_dir.clone(),
                install_state_dir: env.install_state_dir.clone(),
            }],
            found_any_cli: false,
            sidebar_changed: false,
        };

        let lock_path = env.patmat_state_dir.join("daemon.lock");

        // 1. Missing daemon.lock: verify_purge_preconditions passes AND never creates daemon.lock.
        verify_purge_preconditions(&env).unwrap();
        assert!(
            !lock_path.exists(),
            "verify_purge_preconditions must NEVER create a missing daemon.lock"
        );

        // 2. Non-regular directory at daemon.lock -> fails closed and leaves config/state/sentinel intact.
        fs::create_dir(&lock_path).unwrap();
        let fail_dir = apply_execution_plan(&env, make_purge_plan(), None).unwrap_err();
        assert_eq!(fail_dir.recovery.failed_step, "personal:daemon_lock");
        assert_eq!(
            fs::read_to_string(env.patmat_config_dir.join("config.toml")).unwrap(),
            "keep = true\n"
        );
        assert_eq!(
            fs::read(env.patmat_state_dir.join("state.sqlite3")).unwrap(),
            b"keep-db"
        );
        assert_eq!(
            fs::read_to_string(&external_sentinel).unwrap(),
            "external-sentinel-intact"
        );
        fs::remove_dir(&lock_path).unwrap();

        // 3. Real Unix symlink + real swap-before-open tests.
        #[cfg(unix)]
        {
            // 3a. Symlinked daemon.lock -> external sentinel -> fails closed, preserves everything.
            symlink(&external_sentinel, &lock_path).unwrap();
            let fail_sym = apply_execution_plan(&env, make_purge_plan(), None).unwrap_err();
            assert_eq!(fail_sym.recovery.failed_step, "personal:daemon_lock");
            assert_eq!(
                fs::read_to_string(&external_sentinel).unwrap(),
                "external-sentinel-intact"
            );
            assert_eq!(
                fs::read_to_string(env.patmat_config_dir.join("config.toml")).unwrap(),
                "keep = true\n"
            );
            assert_eq!(
                fs::read(env.patmat_state_dir.join("state.sqlite3")).unwrap(),
                b"keep-db"
            );
            fs::remove_file(&lock_path).unwrap();

            // 3b. Real file swap before open (regular file -> different regular file).
            fs::write(&lock_path, "v1").unwrap();
            struct SwapBeforeOpenOps {
                replace_with_symlink: Option<PathBuf>,
            }
            impl DaemonLockFsOps for SwapBeforeOpenOps {
                type DirToken = <RealDaemonLockFsOps as DaemonLockFsOps>::DirToken;
                type FileId = <RealDaemonLockFsOps as DaemonLockFsOps>::FileId;
                type Handle = <RealDaemonLockFsOps as DaemonLockFsOps>::Handle;

                fn verify_state_dir(
                    &self,
                    state_dir: &Path,
                ) -> Result<Option<Self::DirToken>, PurgePreconditionError> {
                    RealDaemonLockFsOps.verify_state_dir(state_dir)
                }

                fn inspect_existing_lock_file(
                    &self,
                    lock_path: &Path,
                ) -> Result<Self::FileId, DaemonLockProbeError> {
                    RealDaemonLockFsOps.inspect_existing_lock_file(lock_path)
                }

                fn open_existing_lock_rw_no_reparse(
                    &self,
                    lock_path: &Path,
                ) -> Result<Self::Handle, DaemonLockProbeError> {
                    let backup = lock_path.with_extension("old");
                    fs::rename(lock_path, &backup).unwrap();
                    if let Some(ref target) = self.replace_with_symlink {
                        symlink(target, lock_path).unwrap();
                    } else {
                        fs::write(lock_path, "v2-swapped").unwrap();
                    }
                    RealDaemonLockFsOps.open_existing_lock_rw_no_reparse(lock_path)
                }

                fn inspect_opened_lock_handle(
                    &self,
                    handle: &Self::Handle,
                ) -> Result<Self::FileId, DaemonLockProbeError> {
                    RealDaemonLockFsOps.inspect_opened_lock_handle(handle)
                }

                fn reverify_state_dir(
                    &self,
                    state_dir: &Path,
                    token: &Self::DirToken,
                ) -> Result<(), PurgePreconditionError> {
                    RealDaemonLockFsOps.reverify_state_dir(state_dir, token)
                }
            }

            let err_file_swap = open_existing_daemon_lock_with_ops(
                &env.patmat_state_dir,
                &lock_path,
                &SwapBeforeOpenOps {
                    replace_with_symlink: None,
                },
            )
            .unwrap_err();
            assert_eq!(err_file_swap.0, "personal:daemon_lock");
            assert!(err_file_swap.2.contains("identity changed"));
            let _ = fs::remove_file(lock_path.with_extension("old"));

            // 3c. Real symlink swap right before open -> O_NOFOLLOW catches ELOOP fail-closed.
            let err_sym_swap = open_existing_daemon_lock_with_ops(
                &env.patmat_state_dir,
                &lock_path,
                &SwapBeforeOpenOps {
                    replace_with_symlink: Some(external_sentinel.clone()),
                },
            )
            .unwrap_err();
            assert_eq!(err_sym_swap.0, "personal:daemon_lock");
            assert!(err_sym_swap.2.contains("symlink"));
            assert_eq!(
                fs::read_to_string(&external_sentinel).unwrap(),
                "external-sentinel-intact"
            );
            let _ = fs::remove_file(lock_path.with_extension("old"));
            let _ = fs::remove_file(&lock_path);
        }
    }

    #[test]
    fn batch5_p_w5_desktop_pending_and_hostless_never_emit_done_or_swallow_host_notice() {
        use crate::install::manifest::InstallManifest;
        use crate::install::plan::OperationPlan;
        use patmat_core::service::{
            DesktopClientInstallPlan, DesktopConfigStrategy, DesktopPairingState,
            DesktopSetupStatus,
        };

        let make_plan = |env: &InstallEnv, clients: Vec<DesktopClientInstallPlan>| {
            let plan = OperationPlan {
                mode: "install".to_string(),
                dry_run: false,
                purge_data: false,
                preview_level: "full".to_string(),
                patmat_version: VERSION.to_string(),
                repo_root: env.repo_root.to_string_lossy().into_owned(),
                shim_path: env.shim_path.to_string_lossy().into_owned(),
                git_commit: None,
                git_ref: None,
                pinned_ref: None,
                manifest_path: InstallManifest::manifest_path(&env.install_state_dir)
                    .to_string_lossy()
                    .into_owned(),
                backup_root: env
                    .install_state_dir
                    .join("backups/install")
                    .to_string_lossy()
                    .into_owned(),
                items: Vec::new(),
                restarts: Vec::new(),
                conflicts: Vec::new(),
                parse_errors: Vec::new(),
                incomplete_checks: Vec::new(),
                left_in_place: Vec::new(),
                service_plan: None,
                desktop_clients: clients,
                uninstall_impact: None,
                queue_resume_gate: None,
            };
            ExecutionPlan {
                plan,
                existing_manifest: None,
                ops: Vec::new(),
                found_any_cli: true,
                sidebar_changed: false,
            }
        };

        let make_client =
            |id: &str, strategy: DesktopConfigStrategy, status: DesktopSetupStatus| {
                DesktopClientInstallPlan {
                    client_id: id.to_string(),
                    display_name: id.to_string(),
                    detected: true,
                    detected_app_path: None,
                    selected: true,
                    config_strategy: strategy,
                    config_path: None,
                    shared_cli_isolation_proven: None,
                    credentials_written_to_config: false,
                    pairing_state: DesktopPairingState::Paired,
                    status,
                    steps: Vec::new(),
                }
            };

        // 1. `--desktop claude-desktop` (PendingVerification) with host present -> MUST NOT say "Done."
        //    and MUST NOT inject synthetic warnings into `plan.conflicts`!
        {
            let dir = TempDir::new().unwrap();
            let (mut env, _) = make_test_env(dir.path());
            env.has_herdr = true;
            env.has_hc = false;
            let ep = make_plan(
                &env,
                vec![make_client(
                    "claude-desktop",
                    DesktopConfigStrategy::BackupAndMergeIndependent,
                    DesktopSetupStatus::PendingVerification,
                )],
            );
            let res = apply_execution_plan(&env, ep, None).unwrap();
            let joined = res.output_lines.join("\n");
            assert!(
                !joined.contains("Done."),
                "PendingVerification desktop install must never print Done.: {joined}"
            );
            assert!(
                joined.contains("Desktop setup pending: claude-desktop"),
                "expected pending desktop summary for claude-desktop: {joined}"
            );
            assert!(
                res.plan.conflicts.is_empty(),
                "must not inject synthetic warnings into plan.conflicts"
            );
        }

        // 2. `--desktop deepseek-desktop` (GuidedInApp) WITHOUT any host (`!has_herdr && !has_hc`) ->
        //    MUST NOT say "Done.", MUST surface `deepseek-desktop`, AND MUST ALSO append the missing-host note!
        {
            let dir = TempDir::new().unwrap();
            let (mut env, _) = make_test_env(dir.path());
            env.has_herdr = false;
            env.has_hc = false;
            let ep = make_plan(
                &env,
                vec![make_client(
                    "deepseek-desktop",
                    DesktopConfigStrategy::InAppSettingsGuidanceOnly,
                    DesktopSetupStatus::GuidedInApp,
                )],
            );
            let res = apply_execution_plan(&env, ep, None).unwrap();
            let joined = res.output_lines.join("\n");
            assert!(
                !joined.contains("Done."),
                "GuidedInApp desktop install must never print Done.: {joined}"
            );
            assert!(
                joined.contains("Desktop setup pending: deepseek-desktop"),
                "expected pending desktop summary for deepseek-desktop: {joined}"
            );
            assert!(
                joined.contains("Neither herdr nor the Herdr app (hc) was found on PATH"),
                "missing-host guidance must not be swallowed when desktop setup is pending: {joined}"
            );
            assert!(
                res.plan.conflicts.is_empty(),
                "must not inject synthetic warnings into plan.conflicts"
            );
        }
    }
}

#[cfg(test)]
mod fix25_windows_purge_tests {
    use super::*;
    use tempfile::TempDir;

    fn make_isolated_install_env(dir: &Path) -> InstallEnv {
        let home = dir.join("home");
        let repo = dir.join("repo");
        let state_dir = home.join(".local").join("state").join("patmat");
        fs::create_dir_all(repo.join("scripts")).unwrap();
        InstallEnv {
            home: home.clone(),
            path_env: String::new(),
            shim_path: repo.join("scripts").join("patmat"),
            repo_root: repo,
            binary_path: None,
            binary_override: None,
            herdr_config_path: home.join(".config").join("herdr").join("config.toml"),
            herdr_app_home: home.join(".config").join("herdr-app"),
            install_state_dir: state_dir.clone(),
            patmat_config_dir: home.join(".config").join("patmat"),
            patmat_state_dir: state_dir,
            ignored_install_state_dir_env: None,
            pinned_ref: None,
            has_herdr: false,
            has_hc: false,
            herdr_app_cli: false,
        }
    }

    #[cfg(windows)]
    #[test]
    fn fix25_windows_native_purge_rejects_junction_daemon_lock_and_preserves_sentinel() {
        let dir = TempDir::new().unwrap();
        let env = make_isolated_install_env(dir.path());
        fs::create_dir_all(&env.patmat_config_dir).unwrap();
        fs::create_dir_all(&env.patmat_state_dir).unwrap();
        fs::write(env.patmat_config_dir.join("config.toml"), "keep = true\n").unwrap();

        let victim_dir = dir.path().join("victim");
        fs::create_dir_all(&victim_dir).unwrap();
        let sentinel = victim_dir.join("sentinel.txt");
        fs::write(&sentinel, "win-sentinel-intact").unwrap();

        let lock_junction = env.patmat_state_dir.join("daemon.lock");
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                lock_junction.to_str().unwrap(),
                victim_dir.to_str().unwrap(),
            ])
            .status()
            .expect("invoke mklink /J");
        assert!(status.success(), "mklink /J failed");

        let err = verify_purge_preconditions(&env).unwrap_err();
        assert_eq!(err.0, "personal:daemon_lock");
        assert_eq!(
            fs::read_to_string(&sentinel).unwrap(),
            "win-sentinel-intact"
        );
        assert_eq!(
            fs::read_to_string(env.patmat_config_dir.join("config.toml")).unwrap(),
            "keep = true\n"
        );
        let _ = fs::remove_dir(&lock_junction);
    }

    #[test]
    fn fix25_wait_for_uninstall_skips_inventory_polling_when_windows_purge_state_dir_unsafe() {
        let dir = TempDir::new().unwrap();
        let env = make_isolated_install_env(dir.path());
        let expected_path = env.patmat_state_dir.clone();

        // 1. Unsafe state_dir with purge_data=true MUST fail before calling inspect_inventory or sleep.
        let err = wait_for_uninstall_active_work_with(
            &env,
            true,
            5,
            Duration::from_millis(10),
            |state_dir| {
                assert_eq!(state_dir, expected_path.as_path());
                Err((
                    "personal:daemon_lock",
                    Some(state_dir.to_path_buf()),
                    "patmat state directory or ancestor is a symlink, junction, or reparse point; refusing `patmat uninstall --purge-data` fail-closed"
                        .to_string(),
                ))
            },
            |_| panic!("inspect_queue_inventory must NOT be called when state_dir is unsafe"),
            |_| panic!("sleep must NOT be called when state_dir is unsafe"),
        )
        .expect_err("unsafe state_dir must short-circuit --wait polling");
        assert_eq!(err.0, "personal:daemon_lock");
        assert_eq!(err.1.as_deref(), Some(expected_path.as_path()));

        // Passing that error into the blocked plan builder produces the exact blocked empty plan.
        let blocked = blocked_unsafe_state_dir_uninstall_plan(&env, false, err);
        assert!(blocked.plan.has_blocking_errors());
        assert_eq!(blocked.plan.mode, "uninstall");
        assert!(blocked.plan.purge_data);
        assert!(blocked.plan.items.is_empty());
        assert!(blocked.ops.is_empty());
        assert!(blocked.existing_manifest.is_none());
        assert!(blocked.plan.queue_resume_gate.is_none());
        assert!(blocked.plan.uninstall_impact.is_none());
        assert!(blocked.plan.left_in_place.is_empty());
        assert_eq!(blocked.plan.conflicts.len(), 1);
        assert_eq!(blocked.plan.conflicts[0].severity, "error");
        assert_eq!(blocked.plan.conflicts[0].component, "personal:daemon_lock");
        assert_eq!(blocked.plan.conflicts[0].kind, "unsafe_state_directory");

        // 2. Non-purge uninstall (--wait without --purge-data) MUST NOT invoke the purge state_dir check.
        let mut polled_non_purge = 0usize;
        wait_for_uninstall_active_work_with(
            &env,
            false,
            1,
            Duration::from_millis(10),
            |_| panic!("purge state_dir check must not run when purge_data is false"),
            |_| {
                polled_non_purge += 1;
                QueueInventory::Absent {
                    work: UninstallWorkSummary::default(),
                }
            },
            |_| panic!("sleep should not run when work has no blocking items"),
        )
        .unwrap();
        assert_eq!(polled_non_purge, 1);

        // 3. Safe state_dir with purge_data=true proceeds normally to inspect_inventory.
        let mut polled_safe = 0usize;
        wait_for_uninstall_active_work_with(
            &env,
            true,
            1,
            Duration::from_millis(10),
            |_| Ok(()),
            |_| {
                polled_safe += 1;
                QueueInventory::Absent {
                    work: UninstallWorkSummary::default(),
                }
            },
            |_| panic!("sleep should not run when work has no blocking items"),
        )
        .unwrap();
        assert_eq!(polled_safe, 1);
    }

    #[cfg(windows)]
    #[test]
    fn fix25_windows_native_verify_purge_state_dir_readonly_matrix() {
        let dir = TempDir::new().unwrap();

        // 1. Non-existent state_dir is allowed and never creates directories or daemon.lock.
        let missing_state = dir.path().join("absent").join("patmat").join("state");
        verify_windows_purge_state_dir_readonly(&missing_state).unwrap();
        assert!(!missing_state.exists());
        assert!(!missing_state.join("daemon.lock").exists());

        // 2. Normal state_dir (even with daemon.lock as an NTFS junction) passes the read-only
        //    state_dir check without opening/creating/locking daemon.lock, while execution-side
        //    `verify_purge_preconditions` still catches the unsafe daemon.lock.
        let normal_state = dir.path().join("normal-state");
        fs::create_dir_all(&normal_state).unwrap();
        verify_windows_purge_state_dir_readonly(&normal_state).unwrap();
        assert!(!normal_state.join("daemon.lock").exists());

        let lock_victim = dir.path().join("lock-victim");
        fs::create_dir_all(&lock_victim).unwrap();
        let lock_sentinel = lock_victim.join("KEEP.txt");
        fs::write(&lock_sentinel, "lock-victim-keep").unwrap();
        let lock_junc = normal_state.join("daemon.lock");
        let mk_lock = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                lock_junc.to_str().unwrap(),
                lock_victim.to_str().unwrap(),
            ])
            .status()
            .expect("invoke mklink /J for daemon.lock");
        assert!(mk_lock.success(), "mklink /J for daemon.lock failed");
        verify_windows_purge_state_dir_readonly(&normal_state).unwrap();
        assert_eq!(
            fs::read_to_string(&lock_sentinel).unwrap(),
            "lock-victim-keep"
        );
        let _ = fs::remove_dir(&lock_junc);

        // 3. NTFS junction as state_dir -> rejected fail-closed.
        let junc_target = dir.path().join("junc-target");
        fs::create_dir_all(&junc_target).unwrap();
        let junc_state = dir.path().join("junc-state");
        let mk_junc = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junc_state.to_str().unwrap(),
                junc_target.to_str().unwrap(),
            ])
            .status()
            .expect("invoke mklink /J for state_dir");
        assert!(mk_junc.success(), "mklink /J for state_dir failed");
        let err_junc = verify_windows_purge_state_dir_readonly(&junc_state).unwrap_err();
        assert_eq!(err_junc.0, "personal:daemon_lock");
        assert!(err_junc.2.contains("reparse point"));

        // 4. Dangling NTFS junction (target removed) -> still rejected fail-closed.
        fs::remove_dir(&junc_target).unwrap();
        let err_dangling_junc = verify_windows_purge_state_dir_readonly(&junc_state).unwrap_err();
        assert_eq!(err_dangling_junc.0, "personal:daemon_lock");
        assert!(err_dangling_junc.2.contains("reparse point"));
        let _ = fs::remove_dir(&junc_state);

        // 5. Ancestor NTFS junction -> rejected fail-closed before reaching child state_dir.
        let anc_target = dir.path().join("anc-target");
        fs::create_dir_all(anc_target.join("state")).unwrap();
        let anc_junc = dir.path().join("anc-patmat");
        let mk_anc = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                anc_junc.to_str().unwrap(),
                anc_target.to_str().unwrap(),
            ])
            .status()
            .expect("invoke mklink /J for ancestor");
        assert!(mk_anc.success(), "mklink /J for ancestor failed");
        let err_anc = verify_windows_purge_state_dir_readonly(&anc_junc.join("state")).unwrap_err();
        assert_eq!(err_anc.0, "personal:daemon_lock");
        assert_eq!(err_anc.1.as_deref(), Some(anc_junc.as_path()));
        let _ = fs::remove_dir(&anc_junc);

        // 6. Directory symlink (mklink /D) & dangling directory symlink (skip ONLY when lacking privilege).
        let sym_target = dir.path().join("sym-target");
        fs::create_dir_all(&sym_target).unwrap();
        let sym_state = dir.path().join("sym-state");
        match std::os::windows::fs::symlink_dir(&sym_target, &sym_state) {
            Ok(()) => {
                let err_sym = verify_windows_purge_state_dir_readonly(&sym_state).unwrap_err();
                assert_eq!(err_sym.0, "personal:daemon_lock");
                assert!(err_sym.2.contains("reparse point"));

                // Dangling directory symlink.
                fs::remove_dir(&sym_target).unwrap();
                let err_dangling_sym =
                    verify_windows_purge_state_dir_readonly(&sym_state).unwrap_err();
                assert_eq!(err_dangling_sym.0, "personal:daemon_lock");
                assert!(err_dangling_sym.2.contains("reparse point"));
                let _ = fs::remove_dir(&sym_state);
            }
            Err(e)
                if e.raw_os_error() == Some(1314)
                    || e.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                eprintln!(
                    "skipping Windows directory symlink assertions in verify_windows_purge_state_dir_readonly_matrix: lacking symlink privilege ({e})"
                );
            }
            Err(e) => panic!("unexpected error creating directory symlink: {e}"),
        }
    }
}
