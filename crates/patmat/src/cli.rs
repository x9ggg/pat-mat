//! CLI subcommand dispatch for `patmat-rs`:
//! - `who [--json]` (daemon-backed, zero direct-host fallback)
//! - `card | ask | reply | result | tell | spawn | dismiss | manage | doctor | selftest`
//! - `daemon run | status [--json] | stop | restart`
//! - `mcp [--manage --client <client-id>]` (formal stdio JSON-RPC 2.0 MCP server)
//! - `version`

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use patmat_core::VERSION;
use patmat_core::answer::normalize_structured_choice;
use patmat_core::error::{DeliveryCertainty, ErrorCode, ErrorRecovery, PatmatError};
use patmat_core::identity::select_entry;
use patmat_core::ids::{IdKind, format_id, is_id, validate_opaque_id};
use patmat_core::presets::{PresetScopeFilter, render_presets_text};
use patmat_core::projection::{PEEK_MAX_LINES, PEEK_MIN_LINES, validate_peek_lines};
use patmat_core::roster::{
    RosterNoMatchReport, RosterScope, RosterSearchCandidateSummary, RosterSearchEntry,
    render_who_filtered_text, render_who_lines_with_session,
};
use patmat_core::service::{
    DaemonStartMode, DaemonStopReason, LoginItemState, PASSIVE_OPERATIONS, ServiceRunState,
    WAKE_OPERATIONS, format_uptime_compact,
};
use patmat_proto::{
    AnswerArgs, AnswerResult, AskArgs, AskResult, CancelTaskArgs, CancelTaskResult, CardArgs,
    CardResult, ClientKind, DEFAULT_STOP_TIMEOUT_SECONDS, DismissArgs, DismissResult,
    GetResultArgs, GetResultResult, MAX_STOP_TIMEOUT_SECONDS, MAX_WAIT_SECONDS, MeArgs, MeResult,
    OrdinaryParams, PeekArgs, PeekResult, PendingSlotInfo, PresetsParams, PresetsResult,
    ProgressProjectionInfo, ReleaseReservationArgs, ReleaseReservationResult, ReplyArgs,
    ReplyResult, RequestRecord, SpawnArgs, SpawnResult, SteerArgs, SteerResult, StopArgs,
    StopResult, TellArgs, TellResult, WhoArgs, WhoResult, capability,
};
use serde_json::{Value, json};

use crate::client::{CancelToken, CancellableCall, DaemonClient, wait_for_daemon_lock_release};
use crate::daemon::{self, DaemonRunOptions, reattach::ExecutionReattachRegistry};
use crate::doctor::{DoctorOptions, run_doctor};
use crate::mcp::{McpMode, run_stdio as run_mcp_stdio};
use crate::paths::RuntimePaths;
use crate::service::{
    QueueResumeGateStore, ServiceStateStore, probe_available_hosts_readonly,
    probe_login_autostart_readonly, read_last_daemon_error_readonly,
};
use crate::sys::random_16;

const CARD_IPC_TIMEOUT: Duration = Duration::from_secs(15);
const ASK_IPC_TIMEOUT: Duration = Duration::from_secs(45);
const REPLY_IPC_TIMEOUT: Duration = Duration::from_secs(45);
const TELL_IPC_TIMEOUT: Duration = Duration::from_secs(45);
const SPAWN_IPC_TIMEOUT: Duration = Duration::from_secs(65);
const STEER_IPC_TIMEOUT: Duration = Duration::from_secs(45);
const STOP_IPC_HEADROOM_SECS: u64 = 15;
const DISMISS_IPC_TIMEOUT: Duration = Duration::from_secs(20);
const PEEK_IPC_TIMEOUT: Duration = Duration::from_secs(15);
const ANSWER_IPC_TIMEOUT: Duration = Duration::from_secs(20);
const CANCEL_IPC_TIMEOUT: Duration = Duration::from_secs(20);
const RESULT_IPC_HEADROOM_SECS: u64 = 5;
/// Q7 / MF-16: Allow the full 60s daemon graceful shutdown drain window plus teardown margin.
const DAEMON_STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(65);

pub(crate) fn want_json_flag(args: &[String]) -> bool {
    let mut has_json = false;
    let mut has_body_only = false;
    for arg in args.iter().take_while(|a| a.as_str() != "--") {
        if arg == "--json" {
            has_json = true;
        } else if arg == "--body-only" {
            has_body_only = true;
        }
    }
    has_json && !has_body_only
}

/// Output mode for `result` and `--wait`-bearing `ask`/`spawn` commands (Phase 2 #26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResultOutputMode {
    Text,
    Json,
    BodyOnly,
}

impl ResultOutputMode {
    pub(crate) fn from_flags(as_json: bool, body_only: bool) -> Result<Self, PatmatError> {
        if as_json && body_only {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                "--body-only cannot be combined with --json",
            )
            .with_stage("input"));
        }
        Ok(if as_json {
            Self::Json
        } else if body_only {
            Self::BodyOnly
        } else {
            Self::Text
        })
    }

    pub(crate) fn is_json(self) -> bool {
        self == Self::Json
    }

    pub(crate) fn is_body_only(self) -> bool {
        self == Self::BodyOnly
    }
}

static CLI_INTERRUPTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_cli_sigint(_sig: libc::c_int) {
    CLI_INTERRUPTED.store(true, Ordering::SeqCst);
}

/// Install a `SIGINT` / Ctrl-C handler so blocking IPC reads wake immediately on
/// Ctrl-C and exit with code 130 (rulings Q16, Q20).
fn install_cli_wait_sigint() {
    CLI_INTERRUPTED.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_cli_sigint as *const () as usize;
        libc::sigemptyset(&raw mut sa.sa_mask);
        sa.sa_flags = 0; // Explicitly omit SA_RESTART so read() returns EINTR immediately.
        libc::sigaction(libc::SIGINT, &raw const sa, std::ptr::null_mut());
    }
    #[cfg(windows)]
    patmat::sys_windows::install_ctrl_c_handler(&CLI_INTERRUPTED);
}

fn cli_interrupted() -> bool {
    CLI_INTERRUPTED.load(Ordering::SeqCst)
}

pub fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "patmat-rs requires a subcommand (me, who, find, card, ask, reply, result, tell, cancel, spawn, steer, stop, dismiss, peek, answer, presets, manage, daemon, doctor, selftest, install, uninstall, mcp, version)",
        )
        .normalized();
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    match args[0].as_str() {
        "me" => run_me(&args[1..]),
        "who" => run_who("who", &args[1..]),
        "find" => run_who("find", &args[1..]),
        "card" => run_card(&args[1..]),
        "ask" => run_ask(&args[1..]),
        "reply" => run_reply(&args[1..]),
        "result" => run_result(&args[1..]),
        "tell" => run_tell(&args[1..]),
        "cancel" => run_cancel(&args[1..]),
        "spawn" => run_spawn(&args[1..]),
        "steer" => run_steer(&args[1..]),
        "stop" => run_stop(&args[1..]),
        "dismiss" => run_dismiss(&args[1..]),
        "peek" => run_peek(&args[1..]),
        "answer" => run_answer(&args[1..]),
        "presets" => run_presets(&args[1..]),
        "manage" => crate::manage::run_manage(&args[1..]),
        "daemon" => run_daemon(&args[1..]),
        "doctor" => run_doctor_cli(&args[1..]),
        "selftest" => crate::selftest::run_selftest_cli(&args[1..]),
        "install" => crate::install::run_install_cli(&args[1..]),
        "uninstall" => crate::install::run_uninstall_cli(&args[1..]),
        "dsh-bridge" => crate::daemon::dsh::run_dsh_bridge_cli(&args[1..]),
        #[cfg(windows)]
        patmat::windows_auth::INTERNAL_WIN_CREDUI_SUBCOMMAND => {
            patmat::windows_auth::run_native_credui_helper_cli()
        }
        "mcp" => run_mcp(&args[1..]),
        "version" | "-v" | "-V" | "--version" => {
            if args.len() > 1 {
                let mut after_sep = false;
                for arg in &args[1..] {
                    if !after_sep {
                        match arg.as_str() {
                            "--" => {
                                after_sep = true;
                                continue;
                            }
                            "-h" | "--help" => {
                                print_subcommand_help("version");
                                return 0;
                            }
                            _ => {}
                        }
                    }
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("version: unknown argument {arg}"),
                    )
                    .normalized();
                    eprintln!("{}", err.cli_text());
                    return err.exit_code;
                }
            }
            println!("patmat {VERSION}");
            0
        }
        "help" | "-h" | "--help" => {
            print_subcommand_help("patmat");
            0
        }
        other => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                format!("unknown patmat-rs subcommand: {other}"),
            )
            .normalized();
            eprintln!("{}", err.cli_text());
            err.exit_code
        }
    }
}

pub(crate) fn collect_caller_claims(
    thread_override: Option<String>,
) -> Result<patmat_core::identity::CallerClaims, PatmatError> {
    let mut claims = select_entry(|k| std::env::var(k).ok(), thread_override)?;
    if let Ok(cur) = std::env::current_dir() {
        claims.cwd = Some(cur.to_string_lossy().into_owned());
    }
    claims.pid = Some(std::process::id());
    Ok(claims)
}

pub(crate) fn fetch_me(
    client_kind: ClientKind,
    thread_override: Option<String>,
) -> Result<MeResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    client.require_capability(capability::ME_READONLY, "me")?;
    let params = OrdinaryParams {
        operation_id: None,
        caller: claims,
        args: MeArgs {},
    };
    client.call("me", &params)
}

fn run_me(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut after_sep = false;
    for arg in args {
        if !after_sep {
            match arg.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("me");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(ErrorCode::Usage, format!("me: unknown argument {arg}"))
            .with_next_step("Run `patmat me --help` for usage.");
        print_daemon_err(&err, want_json);
        return err.exit_code;
    }

    match fetch_me(ClientKind::Cli, None) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                let home = std::env::var("HOME").unwrap_or_default();
                println!("{}", res.render_text(&home));
                for w in &res.warnings {
                    eprintln!("patmat: warning: {w}");
                }
            }
            0
        }
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

pub(crate) fn fetch_who(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: WhoArgs,
) -> Result<WhoResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    if args.has_filters() {
        client.require_capability(capability::WHO_QUERY_V1, "who query/scope filters")?;
    }
    if args.requires_reservations_cap() {
        client.require_capability(capability::SPAWN_RESERVATIONS_V1, "who --orphans")?;
    }
    let params = OrdinaryParams {
        operation_id: None,
        caller: claims,
        args,
    };
    client.call("who", &params)
}

pub(crate) fn format_who_output(res: &WhoResult, as_json: bool) -> String {
    let filtered = res.scope != RosterScope::All || !res.query.is_empty();
    let rich = filtered || res.orphans_only;
    if as_json {
        if !rich {
            // Preserve exact Phase 1 bare-array JSON output for unfiltered `patmat who --json`.
            serde_json::to_string_pretty(&res.agents).unwrap_or_else(|_| "[]".into())
        } else {
            let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
        }
    } else if res.orphans_only {
        let mut lines = Vec::new();
        if let Some(ref cap) = res.capacity {
            lines.push(cap.summary_line());
        }
        if res.orphan_reservations.is_empty() {
            lines.push("No unreleased orphan spawn reservations.".to_string());
        } else {
            lines.push(format!(
                "Unreleased orphan spawn reservations ({}):",
                res.orphan_reservations.len()
            ));
            for r in &res.orphan_reservations {
                let pane = r.pane_id.as_deref().unwrap_or("(none)");
                let wt = r.worktree_root.as_deref().unwrap_or("(unknown)");
                let owner = if r.owned_by_caller {
                    "yours".to_string()
                } else if r.parent_ended {
                    format!("other ({}, parent ended)", r.parent_instance_id)
                } else {
                    format!("other ({}, parent live)", r.parent_instance_id)
                };
                let live = match r.live_on_host {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "unknown",
                };
                let task_mode = if r.is_write_task {
                    "write"
                } else {
                    "read_only"
                };
                lines.push(format!(
                    "  {}  |  state: {}  |  {} ({})  |  pane: {} (live: {})  |  worktree: {}  |  owner: {}",
                    r.reservation_id, r.state, r.kind, task_mode, pane, live, wt, owner
                ));
            }
            lines.push(
                "Manual cleanup (never auto-kills terminals): inspect the host pane first, then run `patmat dismiss --reservation <reservation_id>` (add `--force` only to release quota while leaving an unverified/orphan pane untouched)."
                    .to_string(),
            );
        }
        lines.join("\n")
    } else if !filtered {
        let home = std::env::var("HOME").unwrap_or_default();
        let session_label = match res.session.host {
            patmat_core::identity::HostKind::Herdr => {
                format!("herdr/{}", res.session.name.as_deref().unwrap_or("default"))
            }
            patmat_core::identity::HostKind::Hc => "hc/app".to_string(),
        };
        render_who_lines_with_session(&res.agents, res.me.as_deref(), &home, Some(&session_label))
            .join("\n")
    } else {
        let home = std::env::var("HOME").unwrap_or_default();
        let entries: Vec<RosterSearchEntry> = res
            .matches
            .iter()
            .enumerate()
            .map(|(index, m)| RosterSearchEntry {
                index,
                pane_id: m.pane_id.clone(),
                full_name: m.full_name.clone(),
                short: m.short.clone(),
                qualified_address: m.qualified_address.clone(),
                session_address: m.session_address.clone(),
                kind: m.agent.clone(),
                status: m.status.clone(),
                cwd: m.cwd.clone(),
                role: m.role.clone(),
                doing: m.doing.clone(),
                is_sub_agent: m.agent_role == "sub_agent",
                parent_pane_id: m.parent_pane_id.clone(),
                is_me: m.is_me,
                duplicate_name: m.duplicate_name,
                match_kind: m.match_kind,
                matched_fields: m.matched_fields.clone(),
                progress_text: m
                    .progress
                    .as_ref()
                    .map(ProgressProjectionInfo::render_compact)
                    .filter(|s| !s.is_empty()),
            })
            .collect();
        let no_match = res.no_match.as_ref().map(|nm| RosterNoMatchReport {
            reason: nm.reason.clone(),
            missing_info: nm.missing_info.clone(),
            candidates: nm
                .candidates
                .iter()
                .map(|c| RosterSearchCandidateSummary {
                    pane_id: c.pane_id.clone(),
                    qualified_address: c.qualified_address.clone(),
                    short: c.short.clone(),
                    kind: c.agent.clone(),
                    cwd: c.cwd.clone(),
                    role: c.role.clone(),
                    doing: c.doing.clone(),
                    missing_card_fields: c.missing_card_fields.clone(),
                })
                .collect(),
            auto_dispatched: nm.auto_dispatched,
        });
        let session_name = res.session.name.as_deref().unwrap_or("default");
        let base = render_who_filtered_text(
            &entries,
            no_match.as_ref(),
            res.session.host,
            session_name,
            &home,
            !res.query.is_empty(),
        );
        if res.scope == RosterScope::Mine {
            if let Some(ref cap) = res.capacity {
                if base.is_empty() {
                    return cap.summary_line();
                }
                return format!("{base}\n{}", cap.summary_line());
            }
        }
        base
    }
}

fn parse_cli_who(cmd_name: &str, args: &[String]) -> Result<Option<(WhoArgs, bool)>, PatmatError> {
    let mut as_json = false;
    let mut peers = false;
    let mut mine = false;
    let mut orphans = false;
    let mut query: Vec<String> = Vec::new();
    let mut after_sep = false;

    for arg in args {
        if !after_sep {
            match arg.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    return Ok(None);
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                "--peers" => {
                    peers = true;
                    continue;
                }
                "--mine" => {
                    mine = true;
                    continue;
                }
                "--orphans" => {
                    orphans = true;
                    continue;
                }
                other if other.starts_with('-') => {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        format!("{cmd_name}: unknown argument {other}"),
                    )
                    .with_next_step(format!(
                        "Run `patmat {cmd_name} --help` for usage, or pass `--` before query terms starting with `-`."
                    )));
                }
                _ => {}
            }
        }
        if arg.trim().is_empty() {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                format!("{cmd_name}: query terms must be non-empty"),
            ));
        }
        for token in arg.split_whitespace() {
            query.push(token.to_string());
        }
    }

    if peers && mine {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            format!("{cmd_name}: --peers and --mine cannot be combined"),
        ));
    }
    let scope = if peers {
        RosterScope::Peers
    } else if mine {
        RosterScope::Mine
    } else {
        RosterScope::All
    };
    Ok(Some((
        WhoArgs {
            query,
            scope,
            orphans,
        },
        as_json,
    )))
}

fn run_who(cmd_name: &str, args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let (who_args, as_json) = match parse_cli_who(cmd_name, args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_subcommand_help(cmd_name);
            return 0;
        }
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };

    match fetch_who(ClientKind::Cli, None, who_args) {
        Ok(res) => {
            let text = format_who_output(&res, as_json);
            if !text.is_empty() || as_json {
                println!("{text}");
            }
            if !as_json {
                for w in &res.warnings {
                    eprintln!("patmat: warning: {w}");
                }
            }
            0
        }
        Err(err) => {
            let err = err.normalized();
            if as_json {
                let doc = json!({ "ok": false, "error": err });
                println!("{}", serde_json::to_string(&doc).unwrap_or_default());
            }
            eprintln!("{}", err.cli_text());
            err.exit_code
        }
    }
}

fn run_doctor_cli(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut no_start = false;
    let mut after_sep = false;
    for arg in args {
        if !after_sep {
            match arg.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("doctor");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                "--no-start" => {
                    no_start = true;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(ErrorCode::Usage, format!("doctor: unknown argument {arg}"))
            .with_next_step("Run `patmat doctor --help` for usage.");
        print_daemon_err(&err, want_json);
        return err.exit_code;
    }

    // MF-20 / Q26: In non-JSON active mode, print the service-startup notice BEFORE starting
    // the daemon or invoking active host connection checks.
    if !as_json && !no_start {
        println!(
            "patmat doctor: active check may start the patmat daemon and perform active host connection checks (use --no-start for passive inspection)."
        );
        let _ = std::io::stdout().flush();
    }

    let report = run_doctor(&DoctorOptions {
        no_start,
        thread_override: None,
        client_kind: Some(ClientKind::Doctor),
    });
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report.to_json_envelope()).unwrap_or_default()
        );
    } else {
        println!("{}", report.render_text());
    }
    report.exit_code()
}

pub(crate) fn call_presets(
    client_kind: ClientKind,
    thread_override: Option<String>,
    scope: PresetScopeFilter,
    validate: bool,
) -> Result<PresetsResult, PatmatError> {
    let caller = collect_caller_claims(thread_override).ok();
    let paths = RuntimePaths::resolve()?;
    let caller_host = caller.as_ref().and_then(|c| c.host);
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, caller_host)?;
    client.require_capability(capability::PRESETS_V1, "presets")?;
    let params = PresetsParams {
        caller,
        scope,
        validate,
    };
    client.call("presets", &params)
}

fn parse_cli_presets(
    args: &[String],
) -> Result<Option<(PresetScopeFilter, bool, bool)>, PatmatError> {
    let mut scope: Option<PresetScopeFilter> = None;
    let mut validate = false;
    let mut as_json = false;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        let cur = args[i].as_str();
        if !after_sep {
            if cur == "--" {
                after_sep = true;
                i += 1;
                continue;
            } else if cur == "-h" || cur == "--help" {
                return Ok(None);
            } else if cur == "--json" {
                as_json = true;
                i += 1;
                continue;
            } else if cur == "--validate" {
                validate = true;
                i += 1;
                continue;
            } else if cur == "--scope" {
                let val = need_nonempty_val("--scope", args.get(i + 1))?;
                if scope.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "presets: duplicate --scope option",
                    ));
                }
                let Some(parsed) = PresetScopeFilter::parse(&val) else {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("presets: invalid --scope '{val}' (expected main, sub, or all)"),
                    )
                    .with_stage("input"));
                };
                scope = Some(parsed);
                i += 2;
                continue;
            } else if let Some(val) = cur.strip_prefix("--scope=") {
                if val.is_empty() {
                    return Err(PatmatError::new(ErrorCode::Usage, "--scope needs a value"));
                }
                if scope.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "presets: duplicate --scope option",
                    ));
                }
                let Some(parsed) = PresetScopeFilter::parse(val) else {
                    return Err(PatmatError::new(
                        ErrorCode::InvalidArgument,
                        format!("presets: invalid --scope '{val}' (expected main, sub, or all)"),
                    )
                    .with_stage("input"));
                };
                scope = Some(parsed);
                i += 1;
                continue;
            }
        }
        return Err(PatmatError::new(
            ErrorCode::Usage,
            format!(
                "presets: unknown argument {cur} (usage: patmat presets [--scope main|sub|all] [--validate] [--json])"
            ),
        ));
    }
    Ok(Some((scope.unwrap_or_default(), validate, as_json)))
}

fn run_presets(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let (scope, validate, as_json) = match parse_cli_presets(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_subcommand_help("presets");
            return 0;
        }
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };

    match call_presets(ClientKind::Cli, None, scope, validate) {
        Ok(res) => {
            if res.valid {
                if as_json {
                    let doc = json!({
                        "ok": true,
                        "data": res,
                        "warnings": res.warnings,
                    });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!(
                        "{}",
                        render_presets_text(
                            &res.config_path,
                            res.config_exists,
                            res.valid,
                            res.scope,
                            res.active_host,
                            &res.presets,
                            &res.clients,
                            &res.issues,
                            validate,
                        )
                    );
                }
                0
            } else {
                let err = res
                    .error
                    .clone()
                    .unwrap_or_else(|| {
                        PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("Invalid config {}", res.config_path),
                        )
                        .with_stage("config")
                        .with_recovery(ErrorRecovery::NeedsUser)
                        .with_retry_safe(false)
                    })
                    .normalized();
                if as_json {
                    let doc = json!({
                        "ok": false,
                        "data": res,
                        "error": err,
                    });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!(
                        "{}",
                        render_presets_text(
                            &res.config_path,
                            res.config_exists,
                            res.valid,
                            res.scope,
                            res.active_host,
                            &res.presets,
                            &res.clients,
                            &res.issues,
                            validate,
                        )
                    );
                }
                eprintln!("{}", err.cli_text());
                err.exit_code
            }
        }
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

pub(crate) fn call_spawn(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: SpawnArgs,
) -> Result<SpawnResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    if args.preset.is_some() {
        client.require_capability(capability::PRESETS_V1, "spawn --preset")?;
    }
    if args.requires_initial_prompt_cap() {
        client.require_capability(capability::SPAWN_INITIAL_PROMPT, "spawn initial prompt")?;
    }
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout("spawn", &params, SPAWN_IPC_TIMEOUT)
        .map_err(|err| {
            if err.code == ErrorCode::IpcError {
                PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!(
                        "Lost connection to patmat daemon during spawn (operation_id={op_id}): {}",
                        err.message
                    ),
                )
                .with_stage("ipc")
                .with_operation_id(&op_id)
                .with_next_step(
                    "Run patmat who to check whether the sub-agent was started before retrying.",
                )
            } else {
                err
            }
        })
}

pub(crate) fn call_steer(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: SteerArgs,
) -> Result<SteerResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    client.require_capability(capability::STEER_V1, "steer")?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout("steer", &params, STEER_IPC_TIMEOUT)
        .map_err(|e| attach_uncertain_op_id(e, &op_id))
}

pub(crate) fn call_stop(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: StopArgs,
) -> Result<StopResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    client.require_capability(capability::STOP_V1, "stop")?;
    let op_id = format_id(IdKind::Operation, random_16());
    let timeout_secs = args
        .timeout_seconds
        .unwrap_or(DEFAULT_STOP_TIMEOUT_SECONDS)
        .min(MAX_STOP_TIMEOUT_SECONDS);
    let ipc_timeout = Duration::from_secs(timeout_secs.saturating_add(STOP_IPC_HEADROOM_SECS));
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout("stop", &params, ipc_timeout)
        .map_err(|e| attach_uncertain_op_id(e, &op_id))
}

pub(crate) fn call_release_reservation(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: ReleaseReservationArgs,
) -> Result<ReleaseReservationResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    client.require_capability(
        capability::SPAWN_RESERVATIONS_V1,
        "dismiss --reservation (manual orphan cleanup)",
    )?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout("release_reservation", &params, DISMISS_IPC_TIMEOUT)
        .map_err(|err| {
            if err.code == ErrorCode::IpcError {
                PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!(
                        "Lost connection to patmat daemon during release_reservation (operation_id={op_id}): {}",
                        err.message
                    ),
                )
                .with_stage("ipc")
                .with_operation_id(&op_id)
                .with_next_step(
                    "Run patmat who --orphans to check whether the reservation was released before retrying.",
                )
            } else {
                err
            }
        })
}

pub(crate) fn call_dismiss(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: DismissArgs,
) -> Result<DismissResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout("dismiss", &params, DISMISS_IPC_TIMEOUT)
        .map_err(|err| {
            if err.code == ErrorCode::IpcError {
                PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!(
                        "Lost connection to patmat daemon during dismiss (operation_id={op_id}): {}",
                        err.message
                    ),
                )
                .with_stage("ipc")
                .with_operation_id(&op_id)
                .with_next_step(
                    "Run patmat who to check whether the sub-agent was closed before retrying.",
                )
            } else {
                err
            }
        })
}

fn parse_cli_spawn(
    args: &[String],
) -> Result<Option<(SpawnArgs, u64, ResultOutputMode)>, PatmatError> {
    const SPAWN_USAGE: &str = "usage: patmat spawn [<kind>] [--preset NAME] [--name NAME] [--full-name N] [--cwd DIR] [--role TEXT] [--prompt TEXT [-s SUBJECT] | --no-prompt] [--wait SECONDS] [--body-only | --json] [-- CLI args...]";
    if args.is_empty() {
        return Err(PatmatError::new(ErrorCode::Usage, SPAWN_USAGE));
    }
    let mut spec = SpawnArgs::default();
    let mut kind_seen = false;
    let mut as_json = false;
    let mut body_only = false;
    let mut wait_seconds: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        let cur = args[i].as_str();
        match cur {
            "-h" | "--help" => {
                return Ok(None);
            }
            "--preset" => {
                let val = need_nonempty_val("--preset", args.get(i + 1))?;
                if spec.preset.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "spawn: duplicate --preset option",
                    ));
                }
                spec.preset = Some(val);
                i += 2;
            }
            _ if cur.starts_with("--preset=") => {
                let val = &cur["--preset=".len()..];
                if val.is_empty() {
                    return Err(PatmatError::new(ErrorCode::Usage, "--preset needs a value"));
                }
                if spec.preset.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "spawn: duplicate --preset option",
                    ));
                }
                spec.preset = Some(val.to_string());
                i += 1;
            }
            "--prompt" => {
                let val = need_nonempty_val("--prompt", args.get(i + 1))?;
                if spec.prompt.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "spawn: duplicate --prompt option",
                    ));
                }
                spec.prompt = Some(val);
                i += 2;
            }
            _ if cur.starts_with("--prompt=") => {
                let val = &cur["--prompt=".len()..];
                if val.is_empty() {
                    return Err(PatmatError::new(ErrorCode::Usage, "--prompt needs a value"));
                }
                if spec.prompt.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "spawn: duplicate --prompt option",
                    ));
                }
                spec.prompt = Some(val.to_string());
                i += 1;
            }
            "-s" | "--subject" => {
                let flag = args[i].as_str();
                let val = need_nonempty_val(flag, args.get(i + 1))?;
                if spec.subject.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "spawn: duplicate --subject option",
                    ));
                }
                spec.subject = Some(val);
                i += 2;
            }
            _ if cur.starts_with("--subject=") => {
                let val = &cur["--subject=".len()..];
                if val.is_empty() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "--subject needs a value",
                    ));
                }
                if spec.subject.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "spawn: duplicate --subject option",
                    ));
                }
                spec.subject = Some(val.to_string());
                i += 1;
            }
            "--no-prompt" => {
                spec.no_prompt = true;
                i += 1;
            }
            "--full-name" => {
                let val = need_nonempty_val("--full-name", args.get(i + 1))?;
                spec.full_name = Some(val);
                i += 2;
            }
            "--cwd" => {
                let val = need_nonempty_val("--cwd", args.get(i + 1))?;
                spec.cwd = Some(val);
                i += 2;
            }
            "--name" | "--short" => {
                let flag = args[i].as_str();
                let val = need_nonempty_val(flag, args.get(i + 1))?;
                spec.name = Some(val);
                i += 2;
            }
            "--role" => {
                let val = need_nonempty_val("--role", args.get(i + 1))?;
                spec.role = Some(val);
                i += 2;
            }
            "--wait" | "--timeout" => {
                let flag = args[i].as_str();
                let val = need_nonempty_val(flag, args.get(i + 1))?;
                if wait_seconds.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "spawn: duplicate --wait/--timeout option",
                    ));
                }
                wait_seconds = Some(parse_wait_seconds_str(flag, &val)?);
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--body-only" => {
                body_only = true;
                i += 1;
            }
            "--" => {
                spec.args = args[i + 1..].to_vec();
                break;
            }
            other if other.starts_with('-') => {
                return Err(PatmatError::new(
                    ErrorCode::Usage,
                    format!("spawn: unknown argument {other}"),
                ));
            }
            pos => {
                if pos.is_empty() || kind_seen {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        format!("spawn: unexpected positional argument {pos}"),
                    ));
                }
                spec.kind = pos.to_string();
                kind_seen = true;
                i += 1;
            }
        }
    }
    if spec.kind.is_empty() && spec.preset.is_none() {
        return Err(PatmatError::new(ErrorCode::Usage, SPAWN_USAGE));
    }
    if spec.no_prompt && spec.prompt.is_some() {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "spawn: cannot combine --no-prompt with --prompt",
        )
        .with_stage("input"));
    }
    if spec.no_prompt && spec.subject.is_some() {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "spawn: cannot combine --no-prompt with --subject",
        )
        .with_stage("input"));
    }
    let mode = ResultOutputMode::from_flags(as_json, body_only)?;
    let wait_secs = wait_seconds.unwrap_or(0);
    if spec.no_prompt && wait_secs > 0 {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "spawn: --wait requires an initial prompt (cannot combine with --no-prompt)",
        )
        .with_stage("input"));
    }
    if mode.is_body_only() && wait_secs == 0 {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "spawn: --body-only requires --wait SECONDS (with SECONDS > 0)",
        )
        .with_stage("input"));
    }
    Ok(Some((spec, wait_secs, mode)))
}

fn read_optional_spawn_stdin() -> Result<Option<String>, PatmatError> {
    // TTY defaults to start-only: never block waiting on interactive terminal stdin (#27 AC2).
    #[cfg(unix)]
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) == 1 };
    #[cfg(windows)]
    let is_tty = patmat::sys_windows::stdin_is_console_tty();
    if is_tty {
        return Ok(None);
    }
    let mut raw_bytes = Vec::new();
    std::io::stdin().read_to_end(&mut raw_bytes).map_err(|e| {
        PatmatError::new(ErrorCode::InvalidBody, format!("failed to read stdin: {e}"))
    })?;
    let text = String::from_utf8(raw_bytes).map_err(|_| {
        PatmatError::new(ErrorCode::InvalidBody, "message body must be valid UTF-8")
    })?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(text))
}

fn need_nonempty_val(flag: &str, val: Option<&String>) -> Result<String, PatmatError> {
    match val {
        Some(v) if !v.is_empty() => Ok(v.clone()),
        _ => Err(PatmatError::new(
            ErrorCode::Usage,
            format!("{flag} needs a value"),
        )),
    }
}

fn run_spawn(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let (mut spec, wait_secs, mode) = match parse_cli_spawn(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_subcommand_help("spawn");
            return 0;
        }
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };
    if spec.prompt.is_none() && !spec.no_prompt {
        match read_optional_spawn_stdin() {
            Ok(Some(body)) => spec.prompt = Some(body),
            Ok(None) => {}
            Err(err) => {
                print_daemon_err(&err, mode.is_json());
                return err.exit_code;
            }
        }
    }
    if spec.subject.is_some() && spec.prompt.is_none() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "spawn: --subject requires an initial prompt (--prompt or non-empty stdin)",
        )
        .with_stage("input");
        print_daemon_err(&err, mode.is_json());
        return err.exit_code;
    }
    if wait_secs > 0 && spec.prompt.is_none() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "spawn: --wait requires an initial prompt (--prompt or non-empty stdin)",
        )
        .with_stage("input");
        print_daemon_err(&err, mode.is_json());
        return err.exit_code;
    }

    if wait_secs == 0 {
        return match call_spawn(ClientKind::Cli, None, spec) {
            Ok(res) => {
                if let Some(ref stage_err) = res.initial_prompt_error {
                    let stage_err = stage_err.clone().normalized();
                    if mode.is_json() {
                        let doc = json!({
                            "ok": false,
                            "data": res,
                            "error": stage_err,
                            "warnings": res.warnings,
                        });
                        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                        eprintln!("{}", stage_err.cli_text());
                    } else {
                        println!("{}", res.message);
                        for w in &res.warnings {
                            eprintln!("patmat: warning: {w}");
                        }
                        eprintln!("{}", stage_err.cli_text());
                    }
                    stage_err.exit_code
                } else {
                    if mode.is_json() {
                        let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                    } else {
                        println!("{}", res.message);
                        for w in &res.warnings {
                            eprintln!("patmat: warning: {w}");
                        }
                    }
                    0
                }
            }
            Err(err) => {
                print_daemon_err(&err, mode.is_json());
                err.exit_code
            }
        };
    }

    // `spawn --wait` depends on daemon capability `spawn.initial_prompt.v1` (#27).
    // Fail closed BEFORE issuing `spawn` so older daemons never silently drop `--wait` /
    // `--body-only` or create an orphaned sub-agent.
    let claims = match collect_caller_claims(None) {
        Ok(c) => c,
        Err(err) => {
            print_daemon_err(&err, mode.is_json());
            return err.exit_code;
        }
    };
    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_daemon_err(&err, mode.is_json());
            return err.exit_code;
        }
    };
    let mut client =
        match DaemonClient::connect_or_start_ordinary(&paths, ClientKind::Cli, claims.host) {
            Ok(c) => c,
            Err(err) => {
                print_daemon_err(&err, mode.is_json());
                return err.exit_code;
            }
        };
    if spec.preset.is_some() {
        if let Err(err) = client.require_capability(capability::PRESETS_V1, "spawn --preset") {
            print_daemon_err(&err, mode.is_json());
            return err.exit_code;
        }
    }
    if let Err(err) = client.require_capability(capability::SPAWN_INITIAL_PROMPT, "spawn --wait") {
        print_daemon_err(&err, mode.is_json());
        return err.exit_code;
    }

    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims.clone(),
        args: spec,
    };
    let res: SpawnResult = match client
        .call_with_timeout("spawn", &params, SPAWN_IPC_TIMEOUT)
        .map_err(|err| {
            if err.code == ErrorCode::IpcError {
                PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!(
                        "Lost connection to patmat daemon during spawn (operation_id={op_id}): {}",
                        err.message
                    ),
                )
                .with_stage("ipc")
                .with_operation_id(&op_id)
                .with_next_step(
                    "Run patmat who to check whether the sub-agent was started before retrying.",
                )
            } else {
                err
            }
        }) {
        Ok(r) => r,
        Err(err) => {
            print_daemon_err(&err, mode.is_json());
            return err.exit_code;
        }
    };

    // If Stage 3 initial prompt definitely failed (not `DeliveryUnknown`), preserve the created
    // child address and fail immediately without waiting (keeping stdout empty for `--body-only`).
    if let Some(ref stage_err) = res.initial_prompt_error {
        if stage_err.code != ErrorCode::DeliveryUnknown {
            let stage_err = stage_err.clone().normalized();
            if mode.is_body_only() {
                eprintln!("{}", stage_err.cli_text());
            } else if mode.is_json() {
                let doc = json!({
                    "ok": false,
                    "data": res,
                    "error": stage_err,
                    "warnings": res.warnings,
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                eprintln!("{}", stage_err.cli_text());
            } else {
                println!("{}", res.message);
                for w in &res.warnings {
                    eprintln!("patmat: warning: {w}");
                }
                eprintln!("{}", stage_err.cli_text());
            }
            return stage_err.exit_code;
        }
    }

    let Some(ask_id) = res.initial_ask_id.clone().filter(|s| !s.is_empty()) else {
        let err = PatmatError::new(
            ErrorCode::NoReply,
            format!(
                "Spawned {}, but no initial prompt was sent (pass --prompt or pipe stdin to wait on turn 1).",
                res.full_name
            ),
        )
        .with_stage("spawn")
        .with_host(res.host.as_str())
        .with_target(&res.pane_id)
        .with_operation_id(&res.operation_id)
        .with_recovery(ErrorRecovery::Terminal)
        .with_retry_safe(false)
        .with_next_step(format!(
            "Use `patmat ask {} --wait {wait_secs}` to send a task and wait for a reply.",
            res.full_name
        ));
        print_daemon_err(&err, mode.is_json());
        return err.exit_code;
    };

    if mode == ResultOutputMode::Text {
        println!("{}", res.message);
        for w in &res.warnings {
            eprintln!("patmat: warning: {w}");
        }
        if res
            .initial_prompt_error
            .as_ref()
            .is_some_and(|e| e.code == ErrorCode::DeliveryUnknown)
        {
            eprintln!(
                "patmat: notice: initial prompt delivery is unknown ({ask_id}); waiting up to {wait_secs}s for a late reply without resending..."
            );
        }
        let _ = std::io::stdout().flush();
    }
    install_cli_wait_sigint();
    let get_params = OrdinaryParams {
        operation_id: None,
        caller: claims,
        args: GetResultArgs {
            id: Some(ask_id.clone()),
            operation_id: None,
            child: None,
            turn: None,
            wait_seconds: wait_secs,
        },
    };
    let timeout = Duration::from_secs(wait_secs.saturating_add(RESULT_IPC_HEADROOM_SECS));
    match client.call_cancellable::<_, GetResultResult>(
        "get_result",
        &get_params,
        timeout,
        None,
        cli_interrupted,
    ) {
        CancellableCall::Ok(get_res) => {
            emit_cli_get_result_with_warnings(&get_res, mode, &res.warnings)
        }
        CancellableCall::Err(mut err) => {
            if err.request_id().is_none() {
                err = err.with_request_id(&ask_id);
            }
            if err.operation_id().is_none() {
                err = err.with_operation_id(&res.operation_id);
            }
            if err.host.is_none() {
                err = err.with_host(res.host.as_str());
            }
            if err.target.is_none() {
                err = err.with_target(&res.pane_id);
            }
            print_daemon_err(&err, mode.is_json());
            err.exit_code
        }
        CancellableCall::Cancelled => {
            eprintln!(
                "patmat: interrupted while waiting for {ask_id}; the ask remains open. Run `patmat result {ask_id}` later to check."
            );
            130
        }
    }
}

fn parse_positive_turn(flag: &str, raw: &str) -> Result<i64, PatmatError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} must be a positive integer >= 1: {raw}"),
        )
        .with_stage("input"));
    }
    let val: i64 = raw.parse().map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} must be a positive integer >= 1: {raw}"),
        )
        .with_stage("input")
    })?;
    if val <= 0 {
        return Err(
            PatmatError::new(ErrorCode::InvalidArgument, format!("{flag} must be >= 1"))
                .with_stage("input"),
        );
    }
    Ok(val)
}

#[allow(clippy::type_complexity)]
fn parse_cli_steer(
    args: &[String],
) -> Result<Option<(String, Option<i64>, Option<String>, bool)>, PatmatError> {
    let mut child: Option<String> = None;
    let mut turn: Option<i64> = None;
    let mut inline_body: Option<String> = None;
    let mut as_json = false;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        let cur = args[i].as_str();
        if !after_sep {
            if cur == "--" {
                after_sep = true;
                i += 1;
                continue;
            }
            if cur == "-h" || cur == "--help" {
                return Ok(None);
            }
            if cur == "--json" {
                as_json = true;
                i += 1;
                continue;
            }
            if cur == "--turn" {
                if turn.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "steer: duplicate --turn option",
                    ));
                }
                if i + 1 >= args.len() || args[i + 1].is_empty() {
                    return Err(PatmatError::new(ErrorCode::Usage, "--turn needs a value"));
                }
                turn = Some(parse_positive_turn("--turn", &args[i + 1])?);
                i += 2;
                continue;
            }
            if let Some(val) = cur.strip_prefix("--turn=") {
                if turn.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "steer: duplicate --turn option",
                    ));
                }
                turn = Some(parse_positive_turn("--turn", val)?);
                i += 1;
                continue;
            }
            if cur.starts_with('-') {
                return Err(PatmatError::new(
                    ErrorCode::Usage,
                    format!("steer: unknown argument {cur}"),
                )
                .with_next_step("Run `patmat steer --help` for usage."));
            }
        }
        if child.is_none() {
            child = Some(cur.to_string());
        } else if inline_body.is_none() {
            inline_body = Some(cur.to_string());
        } else {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                format!("steer: unexpected argument {cur}"),
            )
            .with_next_step("Run `patmat steer --help` for usage."));
        }
        i += 1;
    }
    let Some(child) = child.filter(|s| !s.is_empty()) else {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat steer <child> [--turn N] [--json] [<text>] (or body on stdin)",
        )
        .with_next_step("Run `patmat steer --help` for usage."));
    };
    Ok(Some((child, turn, inline_body, as_json)))
}

fn run_steer(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let parsed = match parse_cli_steer(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_subcommand_help("steer");
            return 0;
        }
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };
    let (child, turn, inline_body, as_json) = parsed;
    let body = match inline_body {
        Some(text) => text,
        None => match read_cli_stdin_body("steer") {
            Ok(b) => b,
            Err(err) => {
                print_daemon_err(&err, as_json);
                return err.exit_code;
            }
        },
    };
    match call_steer(ClientKind::Cli, None, SteerArgs { child, turn, body }) {
        Ok(res) => match &res.error {
            None => {
                if as_json {
                    let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.message);
                    for w in &res.warnings {
                        eprintln!("patmat: warning: {w}");
                    }
                }
                0
            }
            Some(err) => {
                let err = err.clone().normalized();
                if as_json {
                    let doc = json!({ "ok": false, "data": res, "error": err });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.message);
                }
                eprintln!("{}", err.cli_text());
                err.exit_code
            }
        },
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

fn parse_cli_stop(args: &[String]) -> Result<Option<(StopArgs, bool)>, PatmatError> {
    let mut child: Option<String> = None;
    let mut turn: Option<i64> = None;
    let mut abandon = false;
    let mut timeout_seconds: Option<u64> = None;
    let mut as_json = false;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        let cur = args[i].as_str();
        if !after_sep {
            if cur == "--" {
                after_sep = true;
                i += 1;
                continue;
            }
            if cur == "-h" || cur == "--help" {
                return Ok(None);
            }
            if cur == "--json" {
                as_json = true;
                i += 1;
                continue;
            }
            if cur == "--abandon" {
                abandon = true;
                i += 1;
                continue;
            }
            if cur == "--turn" {
                if turn.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "stop: duplicate --turn option",
                    ));
                }
                if i + 1 >= args.len() || args[i + 1].is_empty() {
                    return Err(PatmatError::new(ErrorCode::Usage, "--turn needs a value"));
                }
                turn = Some(parse_positive_turn("--turn", &args[i + 1])?);
                i += 2;
                continue;
            }
            if let Some(val) = cur.strip_prefix("--turn=") {
                if turn.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "stop: duplicate --turn option",
                    ));
                }
                turn = Some(parse_positive_turn("--turn", val)?);
                i += 1;
                continue;
            }
            if cur == "--timeout" {
                if timeout_seconds.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "stop: duplicate --timeout option",
                    ));
                }
                if i + 1 >= args.len() || args[i + 1].is_empty() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "--timeout needs a value",
                    ));
                }
                let secs = parse_stop_timeout_str(&args[i + 1])?;
                timeout_seconds = Some(secs);
                i += 2;
                continue;
            }
            if let Some(val) = cur.strip_prefix("--timeout=") {
                if timeout_seconds.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "stop: duplicate --timeout option",
                    ));
                }
                timeout_seconds = Some(parse_stop_timeout_str(val)?);
                i += 1;
                continue;
            }
            if cur.starts_with('-') {
                return Err(PatmatError::new(
                    ErrorCode::Usage,
                    format!("stop: unknown argument {cur}"),
                )
                .with_next_step("Run `patmat stop --help` for usage."));
            }
        }
        if child.is_some() {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                format!("stop: unexpected argument {cur}"),
            )
            .with_next_step("Run `patmat stop --help` for usage."));
        }
        child = Some(cur.to_string());
        i += 1;
    }
    let Some(child) = child.filter(|s| !s.is_empty()) else {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat stop <child> [--turn N] [--abandon] [--timeout SECONDS] [--json]",
        )
        .with_next_step("Run `patmat stop --help` for usage."));
    };
    if abandon && turn.is_none() {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "stop --abandon requires --turn N to prevent abandoning the wrong turn.",
        )
        .with_stage("input"));
    }
    Ok(Some((
        StopArgs {
            child,
            turn,
            abandon,
            timeout_seconds,
        },
        as_json,
    )))
}

fn parse_stop_timeout_str(raw: &str) -> Result<u64, PatmatError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("--timeout must be an integer between 1 and {MAX_STOP_TIMEOUT_SECONDS}: {raw}"),
        )
        .with_stage("input"));
    }
    let secs: u64 = raw.parse().map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("--timeout value {raw} is out of range (1..={MAX_STOP_TIMEOUT_SECONDS})"),
        )
        .with_stage("input")
    })?;
    if secs == 0 || secs > MAX_STOP_TIMEOUT_SECONDS {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("--timeout must be between 1 and {MAX_STOP_TIMEOUT_SECONDS} (got {secs})"),
        )
        .with_stage("input"));
    }
    Ok(secs)
}

fn run_stop(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let (spec, as_json) = match parse_cli_stop(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_subcommand_help("stop");
            return 0;
        }
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };
    match call_stop(ClientKind::Cli, None, spec) {
        Ok(res) => match &res.error {
            None => {
                if as_json {
                    let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.message);
                    for w in &res.warnings {
                        eprintln!("patmat: warning: {w}");
                    }
                }
                0
            }
            Some(err) => {
                let err = err.clone().normalized();
                if as_json {
                    let doc = json!({ "ok": false, "data": res, "error": err });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.message);
                }
                eprintln!("{}", err.cli_text());
                err.exit_code
            }
        },
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

enum CliDismissTarget {
    Child(DismissArgs),
    Reservation(ReleaseReservationArgs),
}

fn parse_cli_dismiss(args: &[String]) -> Result<Option<(CliDismissTarget, bool)>, PatmatError> {
    let mut target: Option<String> = None;
    let mut reservation_id: Option<String> = None;
    let mut force = false;
    let mut as_json = false;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if !after_sep {
            match arg {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => return Ok(None),
                "--force" => {
                    force = true;
                    i += 1;
                    continue;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--reservation" => {
                    let val = need_nonempty_val("--reservation", args.get(i + 1))?;
                    if reservation_id.is_some() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "dismiss: duplicate --reservation option",
                        ));
                    }
                    reservation_id = Some(val);
                    i += 2;
                    continue;
                }
                _ if arg.starts_with("--reservation=") => {
                    let val = &arg["--reservation=".len()..];
                    if val.is_empty() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "--reservation needs a value",
                        ));
                    }
                    if reservation_id.is_some() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "dismiss: duplicate --reservation option",
                        ));
                    }
                    reservation_id = Some(val.to_string());
                    i += 1;
                    continue;
                }
                other if other.starts_with('-') => {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        format!("dismiss: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat dismiss --help` for usage."));
                }
                _ => {}
            }
        }
        if target.is_some() {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                format!("dismiss: unexpected argument {arg}"),
            ));
        }
        target = Some(arg.to_string());
        i += 1;
    }
    match (target.filter(|s| !s.is_empty()), reservation_id) {
        (Some(_), Some(_)) => Err(PatmatError::new(
            ErrorCode::Usage,
            "dismiss: cannot combine <full name> with --reservation <id>",
        )),
        (Some(full_name), None) => Ok(Some((
            CliDismissTarget::Child(DismissArgs { full_name, force }),
            as_json,
        ))),
        (None, Some(res_id)) => Ok(Some((
            CliDismissTarget::Reservation(ReleaseReservationArgs {
                reservation_id: res_id,
                force,
            }),
            as_json,
        ))),
        (None, None) => Err(PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat dismiss (<full name> | --reservation <id>) [--force] [--json]",
        )),
    }
}

fn run_dismiss(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let (spec, as_json) = match parse_cli_dismiss(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_subcommand_help("dismiss");
            return 0;
        }
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };
    match spec {
        CliDismissTarget::Child(dismiss_args) => {
            match call_dismiss(ClientKind::Cli, None, dismiss_args) {
                Ok(res) => {
                    if as_json {
                        let doc = json!({ "ok": true, "data": res, "warnings": [] });
                        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                    } else {
                        println!("{}", res.message);
                    }
                    0
                }
                Err(err) => {
                    let err = err.normalized();
                    if as_json {
                        let doc = json!({ "ok": false, "error": err });
                        println!("{}", serde_json::to_string(&doc).unwrap_or_default());
                    }
                    eprintln!("{}", err.cli_text());
                    err.exit_code
                }
            }
        }
        CliDismissTarget::Reservation(rel_args) => {
            match call_release_reservation(ClientKind::Cli, None, rel_args) {
                Ok(res) => {
                    if as_json {
                        let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                    } else {
                        println!("{}", res.message);
                        for w in &res.warnings {
                            eprintln!("patmat: warning: {w}");
                        }
                    }
                    0
                }
                Err(err) => {
                    let err = err.normalized();
                    if as_json {
                        let doc = json!({ "ok": false, "error": err });
                        println!("{}", serde_json::to_string(&doc).unwrap_or_default());
                    }
                    eprintln!("{}", err.cli_text());
                    err.exit_code
                }
            }
        }
    }
}

pub(crate) fn call_peek(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: PeekArgs,
) -> Result<PeekResult, PatmatError> {
    validate_peek_lines(args.lines)?;
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    client.require_capability(capability::PEEK_AND_PROGRESS_V1, "peek")?;
    let params = OrdinaryParams {
        operation_id: None,
        caller: claims,
        args,
    };
    client.call_with_timeout("peek", &params, PEEK_IPC_TIMEOUT)
}

fn parse_cli_peek(args: &[String]) -> Result<Option<(PeekArgs, bool)>, PatmatError> {
    let mut child: Option<String> = None;
    let mut lines: Option<usize> = None;
    let mut as_json = false;
    let mut positional_only = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if !positional_only {
            match arg {
                "--" => {
                    positional_only = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => return Ok(None),
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--lines" => {
                    let Some(raw) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "peek: --lines requires an integer value",
                        )
                        .with_stage("input")
                        .with_next_step("Run `patmat peek --help` for usage."));
                    };
                    let parsed = raw.parse::<usize>().map_err(|_| {
                        PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "peek: --lines must be an integer between {PEEK_MIN_LINES} and {PEEK_MAX_LINES} (got '{raw}')"
                            ),
                        )
                        .with_stage("input")
                    })?;
                    validate_peek_lines(Some(parsed))?;
                    lines = Some(parsed);
                    i += 2;
                    continue;
                }
                s if s.starts_with("--lines=") => {
                    let raw = &s["--lines=".len()..];
                    let parsed = raw.parse::<usize>().map_err(|_| {
                        PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "peek: --lines must be an integer between {PEEK_MIN_LINES} and {PEEK_MAX_LINES} (got '{raw}')"
                            ),
                        )
                        .with_stage("input")
                    })?;
                    validate_peek_lines(Some(parsed))?;
                    lines = Some(parsed);
                    i += 1;
                    continue;
                }
                s if s.starts_with('-') => {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        format!("peek: unknown argument {s}"),
                    )
                    .with_stage("input")
                    .with_next_step("Run `patmat peek --help` for usage."));
                }
                _ => {}
            }
        }
        if child.is_some() {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat peek <child> [--lines N] [--json]",
            )
            .with_stage("input")
            .with_next_step("Run `patmat peek --help` for usage."));
        }
        child = Some(arg.to_string());
        i += 1;
    }
    let Some(child) = child.filter(|s| !s.trim().is_empty()) else {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat peek <child> [--lines N] [--json]",
        )
        .with_stage("input")
        .with_next_step("Run `patmat peek --help` for usage."));
    };
    Ok(Some((PeekArgs { child, lines }, as_json)))
}

fn run_peek(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let (spec, as_json) = match parse_cli_peek(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_subcommand_help("peek");
            return 0;
        }
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };
    match call_peek(ClientKind::Cli, None, spec) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.render_text());
                for w in &res.warnings {
                    eprintln!("patmat: warning: {w}");
                }
            }
            0
        }
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

/// Bounded stdin reader for `--text-stdin` restricted dialog answers (`patmat answer` &
/// `patmat manage answer`). Reads at most `RESTRICTED_TEXT_MAX_BYTES_DEFAULT + 3` bytes so
/// unbounded streams can never exhaust memory, strips at most ONE trailing line ending
/// (`\r\n` or `\n`), validates single-line/no-control/UTF-8/byte-cap rules, and NEVER echoes
/// rejected text into errors.
pub(crate) fn read_restricted_prompt_text_from_reader<R: Read>(
    reader: R,
    cmd_label: &str,
) -> Result<String, PatmatError> {
    let max_bytes = patmat_core::answer::RESTRICTED_TEXT_MAX_BYTES_DEFAULT;
    // Allow up to `max_bytes` payload + optional single trailing `\r\n` (2 bytes) + 1 sentinel byte.
    let cap = (max_bytes + 3) as u64;
    let mut raw_buf = Vec::with_capacity(cap as usize);
    Read::take(reader, cap)
        .read_to_end(&mut raw_buf)
        .map_err(|io_err| {
            PatmatError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "{cmd_label}: failed to read --text-stdin: {}",
                    io_err.kind()
                ),
            )
            .with_stage("input")
        })?;
    if raw_buf.len() > max_bytes + 2 {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "invalid prompt_text; must be non-empty single-line text without control/escape characters and at most {max_bytes} UTF-8 bytes."
            ),
        )
        .with_stage("input"));
    }
    let raw_str = String::from_utf8(raw_buf).map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "{cmd_label}: --text-stdin must be valid UTF-8 single-line text without control characters."
            ),
        )
        .with_stage("input")
    })?;
    // Strip at most ONE trailing line terminator from piped stdin; internal or extra newlines stay rejected.
    let stripped = raw_str
        .strip_suffix("\r\n")
        .or_else(|| raw_str.strip_suffix('\n'))
        .unwrap_or(&raw_str);
    patmat_core::answer::normalize_restricted_prompt_text(stripped, max_bytes)
}

pub(crate) fn read_restricted_prompt_text_from_stdin(
    cmd_label: &str,
) -> Result<String, PatmatError> {
    read_restricted_prompt_text_from_reader(std::io::stdin().lock(), cmd_label)
}

pub(crate) fn call_answer(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: AnswerArgs,
) -> Result<AnswerResult, PatmatError> {
    if !is_id(IdKind::Prompt, args.prompt_id.trim()) {
        return Err(PatmatError::new(
            ErrorCode::InvalidId,
            "answer requires a valid daemon-issued prompt_id (prm_<32 hex>); run `patmat peek <child>` first.",
        )
        .with_stage("input"));
    }
    let has_choice = !args.choice.trim().is_empty();
    let has_text = args.prompt_text.is_some();
    if has_choice == has_text {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "answer requires either a structured choice OR prompt-bounded prompt_text (mutually exclusive).",
        )
        .with_stage("input"));
    }
    let (normalized_choice, normalized_text) = if let Some(ref raw_text) = args.prompt_text {
        let validated = patmat_core::answer::normalize_restricted_prompt_text(
            raw_text,
            patmat_core::answer::RESTRICTED_TEXT_MAX_BYTES_DEFAULT,
        )?;
        (String::new(), Some(validated))
    } else {
        (normalize_structured_choice(&args.choice)?, None)
    };
    let clean_args = AnswerArgs {
        child: args.child.trim().to_string(),
        prompt_id: args.prompt_id.trim().to_string(),
        choice: normalized_choice,
        prompt_text: normalized_text,
    };
    let is_text_mode = clean_args.prompt_text.is_some();
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = if is_text_mode {
        // Restricted prompt_text MUST strictly traverse direct IPC and NEVER enter private file-relay.
        DaemonClient::connect_or_start_direct_only_ordinary(&paths, client_kind)?
    } else {
        DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?
    };
    client.require_capability(capability::MANAGED_ANSWER_V1, "answer")?;
    if is_text_mode {
        client.require_capability(capability::MANAGED_ANSWER_TEXT_V1, "restricted text answer")?;
    }
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args: clean_args,
    };
    client
        .call_with_timeout("answer", &params, ANSWER_IPC_TIMEOUT)
        .map_err(|err| {
            if err.code == ErrorCode::IpcError {
                PatmatError::new(
                    ErrorCode::OperationUnknown,
                    format!(
                        "Lost connection to patmat daemon during answer (operation_id={op_id}); inspect target with `patmat peek` before retrying."
                    ),
                )
                .with_stage("ipc")
                .with_operation_id(&op_id)
                .with_retry_safe(false)
                .normalized()
            } else {
                err
            }
        })
}

struct ParsedCliAnswerSpec {
    child: String,
    prompt_id: String,
    choice: Option<String>,
    text_stdin: bool,
    as_json: bool,
}

fn parse_cli_answer_spec(args: &[String]) -> Result<Option<ParsedCliAnswerSpec>, PatmatError> {
    let mut child: Option<String> = None;
    let mut prompt_id: Option<String> = None;
    let mut choice: Option<String> = None;
    let mut text_stdin = false;
    let mut as_json = false;
    let mut positional_only = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if !positional_only {
            match arg {
                "--" => {
                    positional_only = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => return Ok(None),
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--prompt-id" => {
                    let Some(raw) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "answer: --prompt-id requires a value (prm_<32 hex>)",
                        )
                        .with_stage("input")
                        .with_next_step("Run `patmat answer --help` for usage."));
                    };
                    prompt_id = Some(raw.clone());
                    i += 2;
                    continue;
                }
                s if s.starts_with("--prompt-id=") => {
                    prompt_id = Some(s["--prompt-id=".len()..].to_string());
                    i += 1;
                    continue;
                }
                "--choice" => {
                    let Some(raw) = args.get(i + 1) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "answer: --choice requires a structured action from `patmat peek` allowed_actions",
                        )
                        .with_stage("input")
                        .with_next_step("Run `patmat answer --help` for usage."));
                    };
                    choice = Some(raw.clone());
                    i += 2;
                    continue;
                }
                s if s.starts_with("--choice=") => {
                    choice = Some(s["--choice=".len()..].to_string());
                    i += 1;
                    continue;
                }
                "--text-stdin" => {
                    text_stdin = true;
                    i += 1;
                    continue;
                }
                "--keys" | "--raw-keys" | "--text" | "--input" | "--prompt-text" | "-k" => {
                    // Static error: NEVER echo rejected arbitrary keys/text input values.
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "answer: raw keys/text CLI arguments are not supported; pass --choice from `patmat peek` allowed_actions or --text-stdin when peek advertised text_input.",
                    )
                    .with_stage("input")
                    .with_next_step("Run `patmat answer --help` for usage."));
                }
                s if s.starts_with("--keys=")
                    || s.starts_with("--raw-keys=")
                    || s.starts_with("--text=")
                    || s.starts_with("--input=")
                    || s.starts_with("--prompt-text=") =>
                {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        "answer: raw keys/text CLI arguments are not supported; pass --choice from `patmat peek` allowed_actions or --text-stdin when peek advertised text_input.",
                    )
                    .with_stage("input")
                    .with_next_step("Run `patmat answer --help` for usage."));
                }
                s if s.starts_with('-') => {
                    // Strip any `=<value>` suffix so sensitive values can never echo to stderr/JSON.
                    let flag_name = s.split('=').next().unwrap_or(s);
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        format!("answer: unknown argument {flag_name}"),
                    )
                    .with_stage("input")
                    .with_next_step("Run `patmat answer --help` for usage."));
                }
                _ => {}
            }
        }
        if child.is_some() {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat answer <child> --prompt-id ID (--choice ACTION | --text-stdin) [--json]",
            )
            .with_stage("input")
            .with_next_step("Run `patmat answer --help` for usage."));
        }
        child = Some(arg.to_string());
        i += 1;
    }

    let Some(child) = child.filter(|s| !s.trim().is_empty()) else {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat answer <child> --prompt-id ID (--choice ACTION | --text-stdin) [--json]",
        )
        .with_stage("input")
        .with_next_step("Run `patmat answer --help` for usage."));
    };
    let Some(prompt_id) = prompt_id.filter(|s| !s.trim().is_empty()) else {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "answer requires --prompt-id <prm_...> obtained from `patmat peek <child>`",
        )
        .with_stage("input")
        .with_next_step("Run `patmat peek <child>` first to obtain a one-time prompt_id."));
    };
    if !is_id(IdKind::Prompt, prompt_id.trim()) {
        return Err(PatmatError::new(
            ErrorCode::InvalidId,
            "answer requires a valid daemon-issued prompt_id (prm_<32 hex>)",
        )
        .with_stage("input"));
    }
    if choice.is_some() && text_stdin {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "answer accepts either --choice or --text-stdin, not both",
        )
        .with_stage("input")
        .with_next_step("Run `patmat answer --help` for usage."));
    }
    if choice.is_none() && !text_stdin {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "answer requires --choice <action> (or --text-stdin when `patmat peek` advertised text_input)",
        )
        .with_stage("input")
        .with_next_step("Run `patmat answer --help` for usage."));
    }
    let canonical_choice = match choice {
        Some(raw) => Some(normalize_structured_choice(&raw)?),
        None => None,
    };
    Ok(Some(ParsedCliAnswerSpec {
        child,
        prompt_id: prompt_id.trim().to_string(),
        choice: canonical_choice,
        text_stdin,
        as_json,
    }))
}

fn parse_cli_answer(args: &[String]) -> Result<Option<(AnswerArgs, bool)>, PatmatError> {
    let Some(spec) = parse_cli_answer_spec(args)? else {
        return Ok(None);
    };
    let (choice, prompt_text) = if spec.text_stdin {
        (
            String::new(),
            Some(read_restricted_prompt_text_from_stdin("answer")?),
        )
    } else {
        (spec.choice.unwrap_or_default(), None)
    };
    Ok(Some((
        AnswerArgs {
            child: spec.child,
            prompt_id: spec.prompt_id,
            choice,
            prompt_text,
        },
        spec.as_json,
    )))
}

fn run_answer(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let (spec, as_json) = match parse_cli_answer(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_subcommand_help("answer");
            return 0;
        }
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };
    match call_answer(ClientKind::Cli, None, spec) {
        Ok(res) => match &res.error {
            None => {
                if as_json {
                    let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.render_text());
                    for w in &res.warnings {
                        eprintln!("patmat: warning: {w}");
                    }
                }
                0
            }
            Some(err) => {
                let err = err.clone().normalized();
                if as_json {
                    let doc = json!({ "ok": false, "data": res, "error": err });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                } else {
                    println!("{}", res.render_text());
                }
                eprintln!("{}", err.cli_text());
                err.exit_code
            }
        },
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

pub(crate) fn call_card(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: CardArgs,
) -> Result<CardResult, PatmatError> {
    if args.remember && args.forget {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "card: --remember and --forget cannot be used together",
        )
        .with_stage("validation"));
    }
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    if args.uses_long_term_card() {
        let feature = if args.remember {
            "card --remember"
        } else {
            "card --forget"
        };
        client.require_capability(capability::LONG_TERM_CARDS_V1, feature)?;
    }
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout("card", &params, CARD_IPC_TIMEOUT)
        .map_err(|e| attach_uncertain_op_id(e, &op_id))
}

fn extract_pending_slot_info(data: Option<Value>) -> Option<PendingSlotInfo> {
    let raw = data?.get("pending_item")?.clone();
    serde_json::from_value::<PendingSlotInfo>(raw).ok()
}

pub(crate) fn call_ask_rich(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: AskArgs,
) -> Result<AskResult, Box<(PatmatError, Option<PendingSlotInfo>)>> {
    let claims = collect_caller_claims(thread_override).map_err(|e| Box::new((e, None)))?;
    let paths = RuntimePaths::resolve().map_err(|e| Box::new((e, None)))?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)
        .map_err(|e| Box::new((e, None)))?;
    if args.requires_queue_control_cap() {
        client
            .require_capability(capability::QUEUE_CONTROL_V1, "ask --replace")
            .map_err(|e| Box::new((e, None)))?;
    }
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout_rich("ask", &params, ASK_IPC_TIMEOUT)
        .map_err(|boxed| {
            let (e, data) = *boxed;
            Box::new((
                attach_uncertain_op_id(e, &op_id),
                extract_pending_slot_info(data),
            ))
        })
}

#[allow(dead_code)]
pub(crate) fn call_ask(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: AskArgs,
) -> Result<AskResult, PatmatError> {
    call_ask_rich(client_kind, thread_override, args).map_err(|boxed| boxed.0)
}

pub(crate) fn call_cancel_task(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: CancelTaskArgs,
) -> Result<CancelTaskResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    client.require_capability(capability::QUEUE_CONTROL_V1, "cancel")?;
    let params = OrdinaryParams {
        operation_id: None,
        caller: claims,
        args,
    };
    client.call_with_timeout("cancel_task", &params, CANCEL_IPC_TIMEOUT)
}

pub(crate) fn call_reply(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: ReplyArgs,
) -> Result<ReplyResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout("reply", &params, REPLY_IPC_TIMEOUT)
        .map_err(|e| attach_uncertain_op_id(e, &op_id))
}

pub(crate) fn call_get_result(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: GetResultArgs,
    cancel: Option<&CancelToken>,
    is_interrupted: impl Fn() -> bool,
) -> CancellableCall<GetResultResult> {
    let claims = match collect_caller_claims(thread_override) {
        Ok(c) => c,
        Err(e) => return CancellableCall::Err(e),
    };
    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(e) => return CancellableCall::Err(e),
    };
    let mut client = match DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)
    {
        Ok(c) => c,
        Err(e) => return CancellableCall::Err(e),
    };
    if args.requires_managed_turns_cap() {
        if let Err(err) =
            client.require_capability(capability::MANAGED_TURNS_V1, "result --child/--turn")
        {
            return CancellableCall::Err(err);
        }
    }
    // Q5 L406: Wait request timeout = wait_seconds + 5 seconds.
    let timeout = Duration::from_secs(args.wait_seconds.saturating_add(RESULT_IPC_HEADROOM_SECS));
    let params = OrdinaryParams {
        operation_id: None,
        caller: claims,
        args,
    };
    client.call_cancellable("get_result", &params, timeout, cancel, is_interrupted)
}

/// Extract zero-wait `get_result` lookup parameters for MF-19a / F9 / Q20 durable-record recovery
/// when an admitted `ask` ends in exit 6 (`blocked` / `delivery_failed` / `target_gone`) or exit 7
/// (`delivery_unknown` / `operation_unknown`).
///
/// Returns `None` for non-6/7 errors or pre-persistence failures carrying neither `request_id` nor
/// `operation_id` so callers never fabricate `"data"`.
pub(crate) fn durable_ask_lookup_args(err: &PatmatError) -> Option<GetResultArgs> {
    if !matches!(err.exit_code, 6 | 7) {
        return None;
    }
    let id = err
        .request_id()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let operation_id = if id.is_none() {
        err.operation_id()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        None
    };
    if id.is_none() && operation_id.is_none() {
        return None;
    }
    Some(GetResultArgs {
        id,
        operation_id,
        child: None,
        turn: None,
        wait_seconds: 0,
    })
}

/// Shared CLI & MCP zero-wait durable-record recovery helper (MF-19a / F9 / Q20 L1862).
///
/// Queries the daemon read-only via `get_result(wait_seconds=0)` using the `request_id` (or
/// `operation_id` fallback) attached to an exit 6/7 `ask` error. If no ID is present (e.g.,
/// pre-persistence `blocked`) or if the lookup itself fails, returns `None` so callers preserve
/// the original `ask` error and NEVER resend `ask`.
pub(crate) fn lookup_durable_ask_record(
    client_kind: ClientKind,
    thread_override: Option<String>,
    err: &PatmatError,
    cancel: Option<&CancelToken>,
) -> Option<RequestRecord> {
    let args = durable_ask_lookup_args(err)?;
    match call_get_result(client_kind, thread_override, args, cancel, || false) {
        CancellableCall::Ok(res) => Some(res.record),
        CancellableCall::Err(_) | CancellableCall::Cancelled => None,
    }
}

fn parse_delivery_certainty_str(raw: &str) -> Option<DeliveryCertainty> {
    match raw {
        "queued" => Some(DeliveryCertainty::Queued),
        "sending" => Some(DeliveryCertainty::Sending),
        "delivered" => Some(DeliveryCertainty::Delivered),
        "failed" => Some(DeliveryCertainty::Failed),
        "unknown" => Some(DeliveryCertainty::Unknown),
        _ => None,
    }
}

/// Preserve known ask correlation & recovery metadata when a bounded wait on an already-admitted
/// ask fails at the IPC/daemon layer, without overwriting fields already set by the daemon error
/// (F9 / Q20 CLI/MCP parity).
pub(crate) fn enrich_wait_error_for_known_ask(
    mut err: PatmatError,
    record: &RequestRecord,
) -> PatmatError {
    if err.request_id().is_none() {
        err = err.with_request_id(&record.id);
    }
    if err.operation_id().is_none() {
        err = err.with_operation_id(&record.operation_id);
    }
    if err.host.is_none() {
        err = err.with_host(record.to.host.as_str());
    }
    if err.target.is_none() {
        err = err.with_target(&record.to.address);
    }
    if err.delivery.is_none() {
        if let Some(cert) = parse_delivery_certainty_str(&record.delivery) {
            err = err.with_delivery(cert);
        }
    }
    if err.next_step.is_none() {
        let cmd = if record.from.from_type == "management" {
            "patmat manage result"
        } else {
            "patmat result"
        };
        err = err.with_next_step(format!(
            "The ask remains preserved; run `{cmd} {}` later to check.",
            record.id
        ));
    }
    err.normalized()
}

/// Validate a CLI `--wait` / `--timeout` decimal integer in `0..=3600` (rulings Q16).
pub(crate) fn parse_wait_seconds_str(flag: &str, raw: &str) -> Result<u64, PatmatError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} requires a decimal integer between 0 and {MAX_WAIT_SECONDS}"),
        )
        .with_stage("input"));
    }
    let val: u64 = raw.parse().map_err(|_| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("{flag} value {raw} is out of range (0..={MAX_WAIT_SECONDS})"),
        )
        .with_stage("input")
    })?;
    if val > MAX_WAIT_SECONDS {
        return Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "{flag} value {val} exceeds maximum allowed wait of {MAX_WAIT_SECONDS} seconds"
            ),
        )
        .with_stage("input"));
    }
    Ok(val)
}

fn read_cli_stdin_body(cmd: &str) -> Result<String, PatmatError> {
    #[cfg(unix)]
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) == 1 };
    #[cfg(windows)]
    let is_tty = patmat::sys_windows::stdin_is_console_tty();
    if is_tty {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            format!(
                "The body goes on stdin: patmat {cmd} ... <<'EOF', then the body on the following lines, ending with EOF"
            ),
        ));
    }
    let mut raw_bytes = Vec::new();
    std::io::stdin().read_to_end(&mut raw_bytes).map_err(|e| {
        PatmatError::new(ErrorCode::InvalidBody, format!("failed to read stdin: {e}"))
    })?;
    String::from_utf8(raw_bytes)
        .map_err(|_| PatmatError::new(ErrorCode::InvalidBody, "message body must be valid UTF-8"))
}

fn run_ask(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut body_only = false;
    let mut target: Option<String> = None;
    let mut subject: Option<String> = None;
    let mut wait_seconds: Option<u64> = None;
    let mut replace = false;
    let mut replace_id: Option<String> = None;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("ask");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--body-only" => {
                    body_only = true;
                    i += 1;
                    continue;
                }
                "--replace" => {
                    replace = true;
                    i += 1;
                    continue;
                }
                "--replace-id" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err = PatmatError::new(ErrorCode::Usage, "--replace-id needs a value");
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    if replace_id.is_some() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, "ask: duplicate --replace-id flag");
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    replace = true;
                    replace_id = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "-s" | "--subject" => {
                    let flag = args[i].as_str();
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    if subject.is_some() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, "ask: duplicate --subject flag");
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    subject = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--wait" | "--timeout" => {
                    let flag = args[i].as_str();
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    if wait_seconds.is_some() {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "ask: duplicate --wait/--timeout option",
                        );
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    match parse_wait_seconds_str(flag, &args[i + 1]) {
                        Ok(secs) => wait_seconds = Some(secs),
                        Err(err) => {
                            print_daemon_err(&err, want_json);
                            return err.exit_code;
                        }
                    }
                    i += 2;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("ask: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat ask --help` for usage.");
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if target.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat ask <target> [-s SUBJECT] [--wait SECONDS] [--body-only | --json] <<'EOF' ...",
            );
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
        target = Some(args[i].clone());
        i += 1;
    }
    let mode = match ResultOutputMode::from_flags(as_json, body_only) {
        Ok(m) => m,
        Err(err) => {
            print_daemon_err(&err, false);
            return err.exit_code;
        }
    };
    let wait_secs = wait_seconds.unwrap_or(0);
    if mode.is_body_only() && wait_secs == 0 {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "ask: --body-only requires --wait SECONDS (with SECONDS > 0)",
        )
        .with_stage("input");
        print_daemon_err(&err, false);
        return err.exit_code;
    }
    let Some(to) = target else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat ask <target> [-s SUBJECT] [--wait SECONDS] [--body-only | --json] <<'EOF' ...",
        );
        print_daemon_err(&err, mode.is_json());
        return err.exit_code;
    };

    let body = match read_cli_stdin_body("ask") {
        Ok(b) => b,
        Err(err) => {
            print_daemon_err(&err, mode.is_json());
            return err.exit_code;
        }
    };

    let ask_res = match call_ask_rich(
        ClientKind::Cli,
        None,
        AskArgs {
            to,
            subject,
            body,
            replace,
            replace_id,
        },
    ) {
        Ok(res) => res,
        Err(boxed) => {
            let (err, pending_item) = *boxed;
            let err = err.normalized();
            if let Some(pending) = pending_item {
                if mode.is_json() {
                    let doc = json!({
                        "ok": false,
                        "data": { "existing": pending },
                        "error": err,
                    });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                    eprintln!("{}", err.cli_text());
                } else {
                    eprintln!("{}", pending.render_text());
                    eprintln!("{}", err.cli_text());
                }
                return err.exit_code;
            }
            // Phase 2 #27 AC2: for managed sub-agent turns (`turn.is_some()`), when `--wait > 0`
            // hits `delivery_unknown` (e.g. `agent_prompt_stalled`), DO NOT resend and DO NOT
            // abort early — continue into `get_result --wait` to observe any late explicit reply!
            // Ordinary peer asks (`turn.is_none()`) preserve Phase 1 ruling #221 immediate return.
            let durable_record =
                if mode.is_json() || (wait_secs > 0 && err.code == ErrorCode::DeliveryUnknown) {
                    lookup_durable_ask_record(ClientKind::Cli, None, &err, None)
                } else {
                    None
                };
            if wait_secs > 0 && err.code == ErrorCode::DeliveryUnknown {
                if let Some(ref rec) = durable_record {
                    if rec.turn.is_some() {
                        let ask_id = rec.id.clone();
                        if mode == ResultOutputMode::Text {
                            eprintln!(
                                "patmat: notice: delivery of {ask_id} is unknown; waiting up to {wait_secs}s for a late reply without resending..."
                            );
                        }
                        install_cli_wait_sigint();
                        return match call_get_result(
                            ClientKind::Cli,
                            None,
                            GetResultArgs {
                                id: Some(ask_id.clone()),
                                operation_id: None,
                                child: None,
                                turn: None,
                                wait_seconds: wait_secs,
                            },
                            None,
                            cli_interrupted,
                        ) {
                            CancellableCall::Ok(res) => emit_cli_get_result(&res, mode),
                            CancellableCall::Err(wait_err) => {
                                print_daemon_err(&wait_err, mode.is_json());
                                wait_err.exit_code
                            }
                            CancellableCall::Cancelled => {
                                eprintln!(
                                    "patmat: interrupted while waiting for {ask_id}; the ask remains open. Run `patmat result {ask_id}` later to check."
                                );
                                130
                            }
                        };
                    }
                }
            }
            // MF-19a / F9 / Q20 L1862: When an ask was admitted and delivery ended in exit 6
            // (`blocked` / `delivery_failed`) or exit 7 (`delivery_unknown` / `operation_unknown`),
            // include the durable `RequestRecord` in `"data"` on `--json`.
            if mode.is_json() {
                if let Some(record) = durable_record {
                    let doc = json!({ "ok": false, "data": record, "error": err });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                    eprintln!("{}", err.cli_text());
                    return err.exit_code;
                }
            }
            print_daemon_err(&err, mode.is_json());
            return err.exit_code;
        }
    };

    if wait_secs == 0 {
        if mode.is_json() {
            let mut data_val = serde_json::to_value(&ask_res.record).unwrap_or(Value::Null);
            if let Some(ref old_id) = ask_res.replaced_id {
                if let Some(obj) = data_val.as_object_mut() {
                    obj.insert("replaced_id".to_string(), Value::String(old_id.clone()));
                }
            }
            let doc = json!({ "ok": true, "data": data_val, "warnings": ask_res.warnings });
            println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
        } else {
            println!("{}", ask_res.cli_line());
            for w in &ask_res.warnings {
                eprintln!("patmat: warning: {w}");
            }
        }
        return 0;
    }

    // Q16 L1523 & Phase 2 #26: In text mode, print the admitted ask ID before blocking;
    // in `--json` and `--body-only` modes, keep stdout clean until final output (pure body
    // only on `--body-only`, never printing admission ID or non-blocking hints). On Ctrl-C,
    // print the known ask ID to stderr and exit 130.
    let ask_id = ask_res.record.id.clone();
    if mode == ResultOutputMode::Text {
        println!("{}", ask_res.cli_line());
        for w in &ask_res.warnings {
            eprintln!("patmat: warning: {w}");
        }
        let _ = std::io::stdout().flush();
    }
    install_cli_wait_sigint();
    match call_get_result(
        ClientKind::Cli,
        None,
        GetResultArgs {
            id: Some(ask_id.clone()),
            operation_id: None,
            child: None,
            turn: None,
            wait_seconds: wait_secs,
        },
        None,
        cli_interrupted,
    ) {
        CancellableCall::Ok(res) => {
            emit_cli_get_result_with_warnings(&res, mode, &ask_res.warnings)
        }
        CancellableCall::Err(err) => {
            let err = enrich_wait_error_for_known_ask(err, &ask_res.record);
            if mode.is_json() {
                let doc = json!({ "ok": false, "data": ask_res.record, "error": err });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                eprintln!("{}", err.cli_text());
            } else {
                print_daemon_err(&err, false);
            }
            err.exit_code
        }
        CancellableCall::Cancelled => {
            eprintln!(
                "patmat: interrupted while waiting for {ask_id}; the ask remains open. Run `patmat result {ask_id}` later to check."
            );
            130
        }
    }
}

fn parse_cli_result(
    args: &[String],
) -> Result<Option<(GetResultArgs, ResultOutputMode)>, PatmatError> {
    let mut as_json = false;
    let mut body_only = false;
    let mut id: Option<String> = None;
    let mut operation_id: Option<String> = None;
    let mut child: Option<String> = None;
    let mut turn: Option<i64> = None;
    let mut wait_seconds: Option<u64> = None;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            let cur = args[i].as_str();
            match cur {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => return Ok(None),
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--body-only" => {
                    body_only = true;
                    i += 1;
                    continue;
                }
                "--operation" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "--operation needs a value",
                        ));
                    }
                    if operation_id.is_some() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "result: duplicate --operation option",
                        ));
                    }
                    operation_id = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--child" => {
                    let val = need_nonempty_val("--child", args.get(i + 1))?;
                    if child.is_some() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "result: duplicate --child option",
                        ));
                    }
                    child = Some(val);
                    i += 2;
                    continue;
                }
                _ if cur.starts_with("--child=") => {
                    let val = &cur["--child=".len()..];
                    if val.is_empty() {
                        return Err(PatmatError::new(ErrorCode::Usage, "--child needs a value"));
                    }
                    if child.is_some() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "result: duplicate --child option",
                        ));
                    }
                    child = Some(val.to_string());
                    i += 1;
                    continue;
                }
                "--turn" => {
                    let val = need_nonempty_val("--turn", args.get(i + 1))?;
                    if turn.is_some() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "result: duplicate --turn option",
                        ));
                    }
                    let parsed_turn: i64 = val.parse().map_err(|_| {
                        PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("--turn must be a positive integer >= 1: {val}"),
                        )
                        .with_stage("input")
                    })?;
                    if parsed_turn <= 0 {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "--turn must be >= 1",
                        )
                        .with_stage("input"));
                    }
                    turn = Some(parsed_turn);
                    i += 2;
                    continue;
                }
                _ if cur.starts_with("--turn=") => {
                    let val = &cur["--turn=".len()..];
                    if val.is_empty() {
                        return Err(PatmatError::new(ErrorCode::Usage, "--turn needs a value"));
                    }
                    if turn.is_some() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "result: duplicate --turn option",
                        ));
                    }
                    let parsed_turn: i64 = val.parse().map_err(|_| {
                        PatmatError::new(
                            ErrorCode::InvalidArgument,
                            format!("--turn must be a positive integer >= 1: {val}"),
                        )
                        .with_stage("input")
                    })?;
                    if parsed_turn <= 0 {
                        return Err(PatmatError::new(
                            ErrorCode::InvalidArgument,
                            "--turn must be >= 1",
                        )
                        .with_stage("input"));
                    }
                    turn = Some(parsed_turn);
                    i += 1;
                    continue;
                }
                "--wait" | "--timeout" => {
                    let flag = args[i].as_str();
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            format!("{flag} needs a value"),
                        ));
                    }
                    if wait_seconds.is_some() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "result: duplicate --wait/--timeout option",
                        ));
                    }
                    wait_seconds = Some(parse_wait_seconds_str(flag, &args[i + 1])?);
                    i += 2;
                    continue;
                }
                other if other.starts_with('-') => {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        format!("result: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat result --help` for usage."));
                }
                _ => {}
            }
        }
        if id.is_some() {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                format!("result: unexpected argument {}", args[i]),
            ));
        }
        id = Some(args[i].clone());
        i += 1;
    }

    let mode = ResultOutputMode::from_flags(as_json, body_only)?;

    if turn.is_some() && child.is_none() {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "result: --turn requires --child <name|instance_id>",
        )
        .with_stage("input"));
    }

    let selector_count = usize::from(id.is_some())
        + usize::from(operation_id.is_some())
        + usize::from(child.is_some());
    if selector_count == 0 {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat result <id> [--wait SECONDS] [--body-only | --json] (or: --operation <op_id> | --child <name|instance_id> [--turn N])",
        ));
    }
    if selector_count > 1 {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "result: specify only one of <id>, --operation <operation_id>, or --child <name|instance_id>",
        ));
    }
    if let Some(req_id) = id.as_deref() {
        validate_opaque_id(req_id)?;
    } else if let Some(op_id) = operation_id.as_deref() {
        if !is_id(IdKind::Operation, op_id) {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid operation_id: {op_id}"),
            )
            .with_stage("input"));
        }
    } else if let Some(child_sel) = child.as_deref() {
        if child_sel.trim().is_empty() || child_sel.starts_with('-') || child_sel.contains('\0') {
            return Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("invalid child selector: {child_sel}"),
            )
            .with_stage("input"));
        }
    }

    Ok(Some((
        GetResultArgs {
            id,
            operation_id,
            child,
            turn,
            wait_seconds: wait_seconds.unwrap_or(0),
        },
        mode,
    )))
}

fn run_result(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let (req, mode) = match parse_cli_result(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_subcommand_help("result");
            return 0;
        }
        Err(err) => {
            print_daemon_err(&err, want_json_hint);
            return err.exit_code;
        }
    };

    let label = req
        .id
        .clone()
        .or_else(|| req.operation_id.clone())
        .or_else(|| req.child.clone())
        .unwrap_or_default();
    if req.wait_seconds > 0 {
        install_cli_wait_sigint();
    }
    match call_get_result(ClientKind::Cli, None, req, None, cli_interrupted) {
        CancellableCall::Ok(res) => emit_cli_get_result(&res, mode),
        CancellableCall::Err(err) => {
            print_daemon_err(&err, mode.is_json());
            err.exit_code
        }
        CancellableCall::Cancelled => {
            eprintln!(
                "patmat: interrupted while waiting for {label}; the ask remains open. Run `patmat result {label}` later to check."
            );
            130
        }
    }
}

/// Resolve the pure reply body for `--body-only` mode, or produce the structured error
/// (`no_reply` / `empty_reply` exit 14, or the daemon's own error) while keeping stdout empty.
pub(crate) fn resolve_body_only_result(
    res: &GetResultResult,
) -> Result<(&str, Option<String>), PatmatError> {
    if let Some(err) = &res.error {
        return Err(err.clone().normalized());
    }
    if let Some(reply) = res.record.reply.as_ref() {
        if reply.body.trim().is_empty() {
            return Err(PatmatError::new(
                ErrorCode::EmptyReply,
                format!("Request {} received an empty reply body.", res.record.id),
            )
            .with_stage("result")
            .with_host(res.record.to.host.as_str())
            .with_target(&res.record.to.address)
            .with_request_id(&res.record.id)
            .with_operation_id(&res.record.operation_id)
            .normalized());
        }
        let notice = if reply.kind == "refusal" {
            Some(format!(
                "patmat: notice: request {} received a refusal reply.",
                res.record.id
            ))
        } else {
            None
        };
        return Ok((reply.body.as_str(), notice));
    }
    if let Some(auto) = res.record.auto_result.as_ref() {
        if matches!(
            auto.kind.as_str(),
            "final_answer" | "clarification" | "refused"
        ) {
            if let Some(body) = auto.body.as_deref().filter(|b| !b.trim().is_empty()) {
                let notice = match auto.kind.as_str() {
                    "clarification" => Some(format!(
                        "patmat: notice: request {} returned a clarification prompt.",
                        res.record.id
                    )),
                    "refused" => Some(format!(
                        "patmat: notice: request {} received a refusal auto-result.",
                        res.record.id
                    )),
                    _ => None,
                };
                return Ok((body, notice));
            }
            if auto.kind == "refused" {
                return Err(PatmatError::new(
                    ErrorCode::EmptyReply,
                    format!(
                        "Request {} received an empty refusal auto-result.",
                        res.record.id
                    ),
                )
                .with_stage("result")
                .with_host(res.record.to.host.as_str())
                .with_target(&res.record.to.address)
                .with_request_id(&res.record.id)
                .with_operation_id(&res.record.operation_id)
                .normalized());
            }
        }
    }
    let mut err = PatmatError::new(
        ErrorCode::NoReply,
        format!(
            "Request {} has no reply yet (answer={}).",
            res.record.id, res.record.answer
        ),
    )
    .with_stage("wait")
    .with_host(res.record.to.host.as_str())
    .with_target(&res.record.to.address)
    .with_request_id(&res.record.id)
    .with_operation_id(&res.record.operation_id);
    if res.record.answer == "expired" {
        err = err
            .with_recovery(ErrorRecovery::Terminal)
            .with_retry_safe(false)
            .with_next_step(
                "The request expired before a reply was saved; send a new ask if still needed.",
            );
    }
    Err(err.normalized())
}

pub(crate) fn emit_cli_get_result(res: &GetResultResult, mode: ResultOutputMode) -> i32 {
    emit_cli_get_result_with_warnings(res, mode, &[])
}

pub(crate) fn emit_cli_get_result_with_warnings(
    res: &GetResultResult,
    mode: ResultOutputMode,
    warnings: &[String],
) -> i32 {
    if mode.is_body_only() {
        return match resolve_body_only_result(res) {
            Ok((body, notice)) => {
                print!("{body}");
                if !body.ends_with('\n') {
                    println!();
                }
                if let Some(n) = notice {
                    eprintln!("{n}");
                }
                0
            }
            Err(err) => {
                eprintln!("{}", err.cli_text());
                err.exit_code
            }
        };
    }

    match &res.error {
        None => {
            if mode.is_json() {
                let doc = json!({ "ok": true, "data": res.record, "warnings": warnings });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.record.render_text());
            }
            0
        }
        Some(err) => {
            let err = err.clone().normalized();
            if mode.is_json() {
                // Q20 L1862: Failed waits and uncertain deliveries include `data` when a durable record exists.
                let doc = json!({ "ok": false, "data": res.record, "error": err });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.record.render_text());
            }
            eprintln!("{}", err.cli_text());
            err.exit_code
        }
    }
}

fn run_mcp(args: &[String]) -> i32 {
    if args.is_empty() {
        return run_mcp_stdio(McpMode::Ordinary);
    }

    let mut manage = false;
    let mut client_id: Option<String> = None;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("mcp");
                    return 0;
                }
                "--manage" => {
                    manage = true;
                    i += 1;
                    continue;
                }
                "--client" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, "mcp: --client needs a client id")
                                .normalized();
                        eprintln!("{}", err.cli_text());
                        return err.exit_code;
                    }
                    client_id = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("mcp: unknown argument {}", args[i]),
        )
        .with_next_step("Run `patmat mcp --help` for usage.")
        .normalized();
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    if !manage {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "mcp: --client requires --manage (usage: patmat mcp --manage --client <client-id>)",
        )
        .normalized();
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }
    let Some(client_id) = client_id else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "mcp: --manage requires --client <client-id>",
        )
        .normalized();
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    };
    run_mcp_stdio(McpMode::Management { client_id })
}

type ParsedCliReply = (Option<String>, String, bool, bool);

/// Parse all three Q15 CLI reply forms:
/// - `patmat reply <id> [--refuse] [--json]`
/// - `patmat reply --re <id> [--refuse] [--json]`
/// - `patmat reply <target> --re <id> [--refuse] [--json]`
fn parse_cli_reply(args: &[String]) -> Result<Option<ParsedCliReply>, PatmatError> {
    let mut as_json = false;
    let mut refuse = false;
    let mut re_opt: Option<String> = None;
    let mut positional: Option<String> = None;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => return Ok(None),
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--refuse" => {
                    refuse = true;
                    i += 1;
                    continue;
                }
                "--re" => {
                    if re_opt.is_some() {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "reply: duplicate --re option",
                        ));
                    }
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        return Err(PatmatError::new(ErrorCode::Usage, "--re needs a value"));
                    }
                    re_opt = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                other if other.starts_with('-') => {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        format!("reply: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat reply --help` for usage."));
                }
                _ => {}
            }
        }
        if positional.is_some() {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                format!("reply: unexpected argument {}", args[i]),
            ));
        }
        positional = Some(args[i].clone());
        i += 1;
    }

    let (to, re) = match (positional, re_opt) {
        (Some(pos), Some(re)) => (Some(pos), re),
        (None, Some(re)) => (None, re),
        (Some(id), None) => (None, id),
        (None, None) => {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat reply <id> [--refuse] [--json] (or: patmat reply [<target>] --re <id> [--refuse]) <<'EOF' ...",
            ));
        }
    };

    validate_opaque_id(&re)?;
    Ok(Some((to, re, refuse, as_json)))
}

fn run_reply(args: &[String]) -> i32 {
    let want_json_hint = want_json_flag(args);
    let (to, re, refuse, as_json) = match parse_cli_reply(args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            print_subcommand_help("reply");
            return 0;
        }
        Err(err) => {
            print_daemon_err(&err, want_json_hint);
            return err.exit_code;
        }
    };

    let body = match read_cli_stdin_body("reply") {
        Ok(b) => b,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    match call_reply(
        ClientKind::Cli,
        None,
        ReplyArgs {
            re,
            to,
            body,
            refuse,
        },
    ) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res.record, "warnings": res.warnings });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.cli_line());
                for w in &res.warnings {
                    eprintln!("patmat: warning: {w}");
                }
            }
            0
        }
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

pub(crate) fn call_tell_rich(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: TellArgs,
) -> Result<TellResult, Box<(PatmatError, Option<PendingSlotInfo>)>> {
    let claims = collect_caller_claims(thread_override).map_err(|e| Box::new((e, None)))?;
    let paths = RuntimePaths::resolve().map_err(|e| Box::new((e, None)))?;
    let mut client = DaemonClient::connect_or_start_ordinary(&paths, client_kind, claims.host)
        .map_err(|e| Box::new((e, None)))?;
    if args.requires_queue_control_cap() {
        client
            .require_capability(capability::QUEUE_CONTROL_V1, "tell --replace")
            .map_err(|e| Box::new((e, None)))?;
    }
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout_rich("tell", &params, TELL_IPC_TIMEOUT)
        .map_err(|boxed| {
            let (e, data) = *boxed;
            Box::new((
                attach_uncertain_op_id(e, &op_id),
                extract_pending_slot_info(data),
            ))
        })
}

#[allow(dead_code)]
pub(crate) fn call_tell(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: TellArgs,
) -> Result<TellResult, PatmatError> {
    call_tell_rich(client_kind, thread_override, args).map_err(|boxed| boxed.0)
}

/// If an IPC transport failure occurred after a mutation may already have been sent to the daemon,
/// surface `operation_unknown` (exit 7) carrying the client-generated `operation_id` (Q5, Q20).
fn attach_uncertain_op_id(err: PatmatError, op_id: &str) -> PatmatError {
    if err.code == ErrorCode::IpcError {
        return PatmatError::new(
            ErrorCode::OperationUnknown,
            format!(
                "IPC connection failed after transmitting operation {op_id}: {}",
                err.message
            ),
        )
        .with_stage("ipc")
        .with_operation_id(op_id)
        .with_next_step("Check the target/roster before deciding whether to resend.");
    }
    err
}

fn run_card(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut card_args = CardArgs::default();
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("card");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--full-name" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err = PatmatError::new(ErrorCode::Usage, "--full-name needs a value");
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    card_args.full_name = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--name" | "--short" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            format!("{} needs a value", args[i]),
                        );
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    card_args.name = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--role" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(ErrorCode::Usage, "--role needs a value");
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    card_args.role = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--doing" => {
                    if i + 1 >= args.len() {
                        let err = PatmatError::new(ErrorCode::Usage, "--doing needs a value");
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    card_args.doing = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--remember" => {
                    card_args.remember = true;
                    i += 1;
                    continue;
                }
                "--forget" => {
                    card_args.forget = true;
                    i += 1;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("card: unknown argument {}", args[i]),
        )
        .with_next_step("Run `patmat card --help` for usage.");
        print_daemon_err(&err, want_json);
        return err.exit_code;
    }
    if card_args.remember && card_args.forget {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "card: --remember and --forget cannot be used together",
        );
        print_daemon_err(&err, want_json);
        return err.exit_code;
    }

    match call_card(ClientKind::Cli, None, card_args) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.cli_line());
                for w in &res.warnings {
                    eprintln!("patmat: warning: {w}");
                }
            }
            0
        }
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_tell(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut replace = false;
    let mut replace_id: Option<String> = None;
    let mut target: Option<String> = None;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("tell");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--replace" => {
                    replace = true;
                    i += 1;
                    continue;
                }
                "--replace-id" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err = PatmatError::new(ErrorCode::Usage, "--replace-id needs a value");
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    if replace_id.is_some() {
                        let err =
                            PatmatError::new(ErrorCode::Usage, "tell: duplicate --replace-id flag");
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    replace = true;
                    replace_id = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("tell: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat tell --help` for usage.");
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if target.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat tell <target> [--replace] [--replace-id ID] [--json] <<'EOF' ...",
            );
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
        target = Some(args[i].clone());
        i += 1;
    }
    let Some(to) = target else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat tell <target> [--replace] [--replace-id ID] [--json] <<'EOF' ...",
        );
        print_daemon_err(&err, want_json);
        return err.exit_code;
    };

    let body = match read_cli_stdin_body("tell") {
        Ok(b) => b,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    match call_tell_rich(
        ClientKind::Cli,
        None,
        TellArgs {
            to,
            body,
            replace,
            replace_id,
        },
    ) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": res.warnings });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.cli_line());
                for w in &res.warnings {
                    eprintln!("patmat: warning: {w}");
                }
            }
            0
        }
        Err(boxed) => {
            let (err, pending_item) = *boxed;
            let err = err.normalized();
            if let Some(pending) = pending_item {
                if as_json {
                    let doc = json!({
                        "ok": false,
                        "data": { "existing": pending },
                        "error": err,
                    });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                    eprintln!("{}", err.cli_text());
                } else {
                    eprintln!("{}", pending.render_text());
                    eprintln!("{}", err.cli_text());
                }
                return err.exit_code;
            }
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_cancel(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut id: Option<String> = None;
    let mut operation_id: Option<String> = None;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        if !after_sep {
            match args[i].as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("cancel");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--operation" => {
                    if i + 1 >= args.len() || args[i + 1].is_empty() {
                        let err = PatmatError::new(ErrorCode::Usage, "--operation needs a value");
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    if operation_id.is_some() {
                        let err = PatmatError::new(
                            ErrorCode::Usage,
                            "cancel: duplicate --operation flag",
                        );
                        print_daemon_err(&err, want_json);
                        return err.exit_code;
                    }
                    operation_id = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
                other if other.starts_with('-') => {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        format!("cancel: unknown argument {other}"),
                    )
                    .with_next_step("Run `patmat cancel --help` for usage.");
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                _ => {}
            }
        }
        if id.is_some() {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat cancel <id> [--json] | patmat cancel --operation <op_id> [--json]",
            );
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
        id = Some(args[i].clone());
        i += 1;
    }

    match (id.as_deref(), operation_id.as_deref()) {
        (Some(req_id), None) => {
            if let Err(err) = validate_opaque_id(req_id) {
                print_daemon_err(&err, as_json);
                return err.exit_code;
            }
        }
        (None, Some(op_id)) => {
            if !is_id(IdKind::Operation, op_id) {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("cancel: invalid operation_id {op_id}"),
                )
                .with_stage("input");
                print_daemon_err(&err, as_json);
                return err.exit_code;
            }
        }
        (Some(_), Some(_)) => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "cancel: specify either <id> or --operation <op_id>, not both",
            );
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
        (None, None) => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat cancel <id> [--json] | patmat cancel --operation <op_id> [--json]",
            );
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    }

    match call_cancel_task(ClientKind::Cli, None, CancelTaskArgs { id, operation_id }) {
        Ok(res) => {
            if as_json {
                let doc = json!({ "ok": true, "data": res, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.cli_line());
            }
            0
        }
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_daemon(args: &[String]) -> i32 {
    if args.is_empty() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat daemon <start [--json]|stop [--json]|restart [--json]|status [--json]|run>",
        );
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            print_subcommand_help("daemon");
            0
        }
        "start" => run_daemon_start(&args[1..]),
        "run" => {
            let mut opts = DaemonRunOptions::default();
            let mut after_sep = false;
            let mut i = 1usize;
            while i < args.len() {
                let a = &args[i];
                if !after_sep {
                    match a.as_str() {
                        "--" => {
                            after_sep = true;
                            i += 1;
                            continue;
                        }
                        "-h" | "--help" => {
                            print_subcommand_help("daemon run");
                            return 0;
                        }
                        "--login-autostart" => {
                            opts.start_mode = DaemonStartMode::LoginAutostart;
                            i += 1;
                            continue;
                        }
                        "--service-restart" => {
                            opts.service_restart = true;
                            i += 1;
                            continue;
                        }
                        "--start-mode" => {
                            let Some(val) = args.get(i + 1) else {
                                let err = PatmatError::new(
                                    ErrorCode::Usage,
                                    "daemon run: --start-mode requires a value",
                                )
                                .normalized();
                                eprintln!("{}", err.cli_text());
                                return err.exit_code;
                            };
                            let Some(mode) = DaemonStartMode::parse(val) else {
                                let err = PatmatError::new(
                                    ErrorCode::Usage,
                                    format!("daemon run: invalid --start-mode '{val}'"),
                                )
                                .normalized();
                                eprintln!("{}", err.cli_text());
                                return err.exit_code;
                            };
                            opts.start_mode = mode;
                            i += 2;
                            continue;
                        }
                        _ => {}
                    }
                }
                let err = PatmatError::new(
                    ErrorCode::Usage,
                    format!("daemon run: unexpected argument {a}"),
                )
                .normalized();
                eprintln!("{}", err.cli_text());
                return err.exit_code;
            }
            match daemon::run_foreground_with_options(opts) {
                Ok(()) => 0,
                Err(err) => {
                    eprintln!("{}", err.cli_text());
                    err.exit_code
                }
            }
        }
        "status" => run_daemon_status(&args[1..]),
        "stop" => run_daemon_stop(&args[1..]),
        "restart" => run_daemon_restart(&args[1..]),
        "resume-queue" => run_daemon_resume_queue(&args[1..]),
        other => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                format!(
                    "daemon: unknown subcommand {other} (expected start, stop, restart, status, resume-queue, run)"
                ),
            )
            .with_next_step("Run `patmat daemon --help` for usage.");
            eprintln!("{}", err.cli_text());
            err.exit_code
        }
    }
}

fn run_daemon_start(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut after_sep = false;
    for a in args {
        if !after_sep {
            match a.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("daemon start");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("daemon start: unexpected argument {a}"),
        );
        print_daemon_err(&err, want_json);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    match DaemonClient::start_explicit(&paths, ClientKind::Cli) {
        Ok((mut client, already_running)) => {
            let status = client.daemon_status().ok();
            let h = client.hello();
            if as_json {
                let doc = json!({
                    "ok": true,
                    "data": {
                        "started": !already_running,
                        "already_running": already_running,
                        "daemon_id": h.daemon_id,
                        "pid": h.pid,
                        "daemon_version": h.daemon_version,
                        "proto": h.proto,
                        "schema_version": h.schema_version,
                        "generation": status.as_ref().and_then(|s| s.generation),
                        "start_mode": status.as_ref().and_then(|s| s.start_mode),
                        "socket": paths.socket_path.to_string_lossy(),
                    },
                    "warnings": [],
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else if already_running {
                println!(
                    "patmat daemon already running: id={} pid={} version={}",
                    h.daemon_id, h.pid, h.daemon_version
                );
            } else {
                println!(
                    "Started patmat daemon: id={} pid={} version={}",
                    h.daemon_id, h.pid, h.daemon_version
                );
            }
            0
        }
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_daemon_status(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut after_sep = false;
    for a in args {
        if !after_sep {
            match a.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("daemon status");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("daemon status: unknown argument {a}"),
        );
        print_daemon_err(&err, want_json);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    let login_item = probe_login_autostart_readonly(&paths);
    let path_env = std::env::var("PATH").unwrap_or_default();
    let home = std::env::var("HOME").ok();

    // `status` never auto-starts and never creates directories/locks (rulings Q7, Issue #47 AC2).
    let mut client = match DaemonClient::connect_existing(&paths, ClientKind::Doctor) {
        Ok(c) => c,
        Err(err) => {
            // Preserve strict exit 9 (unsafe perms) and exit 4 (symlink/non-dir) without masking.
            if err.code != ErrorCode::DaemonUnavailable
                || err.message.contains("symlink")
                || err.message.contains("not a directory")
            {
                print_daemon_err(&err, as_json);
                return err.exit_code;
            }
            let state_rec = ServiceStateStore::load_readonly(&paths).ok().flatten();
            let last_error = read_last_daemon_error_readonly(&paths, state_rec.as_ref());
            let gate_state = QueueGateDiskState::load_readonly(&paths.state_dir, paths.uid);
            let queue_paused = gate_state.is_paused();
            let preserved_handles = ExecutionReattachRegistry::count_surviving_readonly(&paths);
            let hosts =
                probe_available_hosts_readonly(&path_env, home.as_deref(), !paths.test_mode);

            let paused_by_manual_stop = state_rec.as_ref().is_some_and(|r| r.paused_by_manual_stop);
            let process_state = if paused_by_manual_stop {
                "paused_by_manual_stop"
            } else if state_rec
                .as_ref()
                .is_some_and(|r| r.state == ServiceRunState::Running)
            {
                "crashed"
            } else {
                "stopped"
            };

            let mut repair_guidance: Vec<String> = Vec::new();
            if paused_by_manual_stop {
                repair_guidance.push(
                    "Scheduling is paused after manual `patmat daemon stop` (service manager will not auto-relaunch). Run `patmat daemon start` or any active `patmat` command to resume."
                        .to_string(),
                );
            } else if process_state == "crashed" {
                repair_guidance.push(
                    "Previous daemon exited uncleanly. Run `patmat doctor --no-start` to inspect logs, then `patmat daemon start`."
                        .to_string(),
                );
            } else {
                repair_guidance.push(
                    "Daemon is stopped. Run `patmat daemon start` (or any active `patmat` command) to start it."
                        .to_string(),
                );
            }
            if login_item.state == LoginItemState::Degraded {
                if let Some(step) = &login_item.next_step {
                    repair_guidance.push(step.clone());
                }
            }
            if let Some(reason) = gate_state.load_error() {
                repair_guidance.push(queue_gate_load_failed_remediation(&paths.state_dir, reason));
            } else if queue_paused {
                repair_guidance.push(
                    "Old queued work is paused pending explicit user confirmation after uninstall/reinstall. Inspect with `patmat daemon resume-queue --dry-run`, then confirm with `patmat daemon resume-queue --confirm` (delivery_unknown items still require `patmat manage resolve-delivery`)."
                        .to_string(),
                );
            }
            if let Some(ref le) = last_error {
                if let Some(ref step) = le.next_step {
                    if !repair_guidance.contains(step) {
                        repair_guidance.push(step.clone());
                    }
                }
            }

            let err = err.normalized();
            if as_json {
                let doc = json!({
                    "ok": false,
                    "error": err,
                    "data": {
                        "state": process_state,
                        "running": false,
                        "paused_by_manual_stop": paused_by_manual_stop,
                        "last_daemon_id": state_rec.as_ref().and_then(|r| r.daemon_id.clone()),
                        "last_pid": state_rec.as_ref().and_then(|r| r.pid),
                        "generation": state_rec.as_ref().map(|r| r.generation),
                        "last_start_mode": state_rec.as_ref().and_then(|r| r.start_mode),
                        "last_stop_reason": state_rec.as_ref().and_then(|r| r.stop_reason),
                        "stopped_at_ms": state_rec.as_ref().and_then(|r| r.stopped_at_ms),
                        "client_version": VERSION,
                        "daemon_version": state_rec.as_ref().and_then(|r| r.version.clone()),
                        "uptime_ms": Value::Null,
                        "socket": paths.socket_path.to_string_lossy(),
                        "state_dir": paths.state_dir.to_string_lossy(),
                        "test_mode": paths.test_mode,
                        "login_item": login_item,
                        "available_hosts": hosts,
                        "last_error": last_error,
                        "queue_paused_pending_confirm": queue_paused,
                        "queue_resume_gate_state": gate_state.as_str(),
                        "queue_resume_gate_error": gate_state.load_error(),
                        "preserved_exec_handles": preserved_handles,
                        "wake_operations": WAKE_OPERATIONS,
                        "passive_operations": PASSIVE_OPERATIONS,
                        "repair_guidance": repair_guidance,
                    },
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!(
                    "patmat daemon {}: version={} (client={}) uptime=n/a socket={}",
                    process_state,
                    state_rec
                        .as_ref()
                        .and_then(|r| r.version.as_deref())
                        .unwrap_or("unknown"),
                    VERSION,
                    paths.socket_path.display()
                );
                println!(
                    "  login item: {} ({}) — {}",
                    login_item.state.as_str(),
                    login_item.manager.as_str(),
                    login_item.summary
                );
                let hosts_txt: Vec<String> = hosts
                    .iter()
                    .map(|h| {
                        format!(
                            "{}={}",
                            h.host,
                            if h.installed {
                                "installed"
                            } else {
                                "not_installed"
                            }
                        )
                    })
                    .collect();
                println!("  hosts (passive): {}", hosts_txt.join(", "));
                if preserved_handles > 0 {
                    println!("  preserved execution handles: {preserved_handles}");
                }
                if let Some(reason) = gate_state.load_error() {
                    println!(
                        "  queue resume gate: paused (fail-closed; queue-resume-gate.json failed to load: {reason})"
                    );
                } else if queue_paused {
                    println!("  queue resume gate: paused (awaiting explicit user confirmation)");
                }
                if let Some(ref le) = last_error {
                    println!("  last error: {} — {}", le.code, le.summary);
                } else {
                    println!("  last error: none");
                }
                println!("  wake operations: {}", WAKE_OPERATIONS.join(", "));
                for step in &repair_guidance {
                    println!("  next: {step}");
                }
            }
            eprintln!("{}", err.cli_text());
            return err.exit_code;
        }
    };

    match client.daemon_status() {
        Ok(st) => {
            let hosts = if st.available_hosts.is_empty() {
                probe_available_hosts_readonly(&path_env, home.as_deref(), !paths.test_mode)
            } else {
                st.available_hosts.clone()
            };
            let last_error = st
                .last_error
                .clone()
                .or_else(|| read_last_daemon_error_readonly(&paths, None));
            let mut repair_guidance: Vec<String> = Vec::new();
            if login_item.state == LoginItemState::Degraded {
                if let Some(step) = &login_item.next_step {
                    repair_guidance.push(step.clone());
                }
            }
            // Passive read-only disk diagnosis so a corrupted gate surfaces its concrete error and
            // remediation even while the daemon runs fail-closed.
            let gate_state = QueueGateDiskState::load_readonly(&paths.state_dir, paths.uid);
            if let Some(reason) = gate_state.load_error() {
                repair_guidance.push(queue_gate_load_failed_remediation(&paths.state_dir, reason));
            } else if st.queue_paused_pending_confirm == Some(true) {
                repair_guidance.push(
                    "Old queued work is paused pending explicit user confirmation after uninstall/reinstall. Inspect with `patmat daemon resume-queue --dry-run`, then confirm with `patmat daemon resume-queue --confirm` (delivery_unknown items still require `patmat manage resolve-delivery`)."
                        .to_string(),
                );
            }
            if let Some(ref le) = last_error {
                if let Some(ref step) = le.next_step {
                    if !repair_guidance.contains(step) {
                        repair_guidance.push(step.clone());
                    }
                }
            }

            if as_json {
                let mut data = serde_json::to_value(&st).unwrap_or_else(|_| json!({}));
                if let Some(obj) = data.as_object_mut() {
                    obj.insert("state".into(), json!("running"));
                    obj.insert("running".into(), json!(true));
                    obj.insert(
                        "login_item".into(),
                        serde_json::to_value(&login_item).unwrap_or(Value::Null),
                    );
                    obj.insert(
                        "available_hosts".into(),
                        serde_json::to_value(&hosts).unwrap_or_else(|_| json!([])),
                    );
                    if let Some(ref le) = last_error {
                        obj.insert(
                            "last_error".into(),
                            serde_json::to_value(le).unwrap_or(Value::Null),
                        );
                    }
                    obj.insert("queue_resume_gate_state".into(), json!(gate_state.as_str()));
                    obj.insert(
                        "queue_resume_gate_error".into(),
                        json!(gate_state.load_error()),
                    );
                    obj.insert("wake_operations".into(), json!(WAKE_OPERATIONS));
                    obj.insert("passive_operations".into(), json!(PASSIVE_OPERATIONS));
                    obj.insert("repair_guidance".into(), json!(repair_guidance));
                }
                let doc = json!({ "ok": true, "data": data, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!(
                    "patmat daemon running: id={} pid={} version={} proto={} schema={} socket={}",
                    st.daemon_id, st.pid, st.daemon_version, st.proto, st.schema_version, st.socket
                );
                let uptime_txt = st
                    .uptime_ms
                    .map(format_uptime_compact)
                    .unwrap_or_else(|| "0s".to_string());
                println!(
                    "  uptime: {} (generation={}, start_mode={})",
                    uptime_txt,
                    st.generation.unwrap_or(1),
                    st.start_mode.map_or("unknown", DaemonStartMode::as_str)
                );
                println!(
                    "  login item: {} ({}) — {}",
                    login_item.state.as_str(),
                    login_item.manager.as_str(),
                    login_item.summary
                );
                let hosts_txt: Vec<String> = hosts
                    .iter()
                    .map(|h| {
                        format!(
                            "{}={}",
                            h.host,
                            if h.installed {
                                "installed"
                            } else {
                                "not_installed"
                            }
                        )
                    })
                    .collect();
                println!("  hosts (passive): {}", hosts_txt.join(", "));
                if let Some(n) = st.preserved_exec_handles.filter(|&n| n > 0) {
                    println!("  preserved execution handles: {n}");
                }
                if let Some(reason) = gate_state.load_error() {
                    println!(
                        "  queue resume gate: paused (fail-closed; queue-resume-gate.json failed to load: {reason})"
                    );
                } else if st.queue_paused_pending_confirm == Some(true) {
                    println!("  queue resume gate: paused (awaiting explicit user confirmation)");
                }
                if let Some(ref le) = last_error {
                    println!("  last error: {} — {}", le.code, le.summary);
                } else {
                    println!("  last error: none");
                }
                println!("  wake operations: {}", WAKE_OPERATIONS.join(", "));
                for step in &repair_guidance {
                    println!("  next: {step}");
                }
            }
            0
        }
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum DaemonStopParseOutcome {
    Help,
    Run {
        as_json: bool,
        reason: DaemonStopReason,
    },
}

fn parse_daemon_stop_args(args: &[String]) -> Result<DaemonStopParseOutcome, PatmatError> {
    let mut as_json = false;
    let mut reason = DaemonStopReason::ManualStop;
    let mut after_sep = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !after_sep {
            match a.as_str() {
                "--" => {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    return Ok(DaemonStopParseOutcome::Help);
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                    continue;
                }
                "--reason" => {
                    i += 1;
                    let Some(val) = args.get(i) else {
                        return Err(PatmatError::new(
                            ErrorCode::Usage,
                            "daemon stop: --reason requires a value (manual-stop|restart-handoff)",
                        ));
                    };
                    reason = parse_daemon_stop_reason_arg(val)?;
                    i += 1;
                    continue;
                }
                _ if a.starts_with("--reason=") => {
                    let val = &a["--reason=".len()..];
                    reason = parse_daemon_stop_reason_arg(val)?;
                    i += 1;
                    continue;
                }
                _ => {}
            }
        }
        return Err(PatmatError::new(
            ErrorCode::Usage,
            format!("daemon stop: unexpected argument {a}"),
        ));
    }
    Ok(DaemonStopParseOutcome::Run { as_json, reason })
}

fn parse_daemon_stop_reason_arg(raw: &str) -> Result<DaemonStopReason, PatmatError> {
    match DaemonStopReason::parse(raw) {
        Some(r @ (DaemonStopReason::ManualStop | DaemonStopReason::RestartHandoff)) => Ok(r),
        _ => Err(PatmatError::new(
            ErrorCode::Usage,
            format!(
                "daemon stop: invalid --reason `{raw}` (expected manual-stop or restart-handoff)"
            ),
        )),
    }
}

fn run_daemon_stop(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let (as_json, stop_reason) = match parse_daemon_stop_args(args) {
        Ok(DaemonStopParseOutcome::Help) => {
            print_subcommand_help("daemon stop");
            return 0;
        }
        Ok(DaemonStopParseOutcome::Run { as_json, reason }) => (as_json, reason),
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    // `stop` never auto-starts (rulings Q7).
    let mut client = match DaemonClient::connect_existing(&paths, ClientKind::Cli) {
        Ok(c) => c,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    let info: Value = match if stop_reason == DaemonStopReason::ManualStop {
        client.daemon_stop()
    } else {
        client.daemon_stop_with_reason(stop_reason)
    } {
        Ok(v) => v,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };
    drop(client);

    if let Err(err) = wait_for_daemon_lock_release(&paths, DAEMON_STOP_WAIT_TIMEOUT) {
        print_daemon_err(&err, as_json);
        return err.exit_code;
    }
    let id = info.get("daemon_id").and_then(Value::as_str).unwrap_or("");
    let paused_by_manual_stop = stop_reason == DaemonStopReason::ManualStop;
    if as_json {
        let doc = json!({
            "ok": true,
            "data": {
                "stopped": true,
                "daemon_id": id,
                "stop_reason": stop_reason.as_str(),
                "paused_by_manual_stop": paused_by_manual_stop,
                "preserved_exec_handles": info.get("preserved_exec_handles").and_then(Value::as_u64).unwrap_or(0),
            },
            "warnings": [],
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
    } else if paused_by_manual_stop {
        println!(
            "Stopped patmat daemon ({id}); scheduling paused until next active call, `patmat daemon start`, or re-login."
        );
    } else {
        println!(
            "Stopped patmat daemon ({id}, reason={}).",
            stop_reason.as_str()
        );
    }
    0
}

fn run_daemon_restart(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut after_sep = false;
    for a in args {
        if !after_sep {
            match a.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("daemon restart");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("daemon restart: unexpected argument {a}"),
        );
        print_daemon_err(&err, want_json);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    match DaemonClient::restart_handoff(&paths, ClientKind::Cli, DAEMON_STOP_WAIT_TIMEOUT) {
        Ok((mut client, stopped_id)) => {
            let status = client.daemon_status().ok();
            let h = client.hello();
            if as_json {
                let doc = json!({
                    "ok": true,
                    "data": {
                        "restarted": true,
                        "previous_daemon_id": stopped_id,
                        "daemon_id": h.daemon_id,
                        "pid": h.pid,
                        "daemon_version": h.daemon_version,
                        "generation": status.as_ref().and_then(|s| s.generation),
                        "start_mode": status.as_ref().and_then(|s| s.start_mode),
                        "preserved_exec_handles": status.as_ref().and_then(|s| s.preserved_exec_handles),
                    },
                    "warnings": [],
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!(
                    "Started patmat daemon: id={} pid={} version={}",
                    h.daemon_id, h.pid, h.daemon_version
                );
            }
            0
        }
        Err(err) => {
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

/// Strictly read-only three-state view of `queue-resume-gate.json` shared by offline
/// `patmat daemon status`, `patmat daemon resume-queue`, and `patmat doctor` (FIX-29).
///
/// - `Missing`: no gate file; old queued work is NOT paused.
/// - `Loaded`: a valid gate; paused iff [`QueueResumeGateRecord::has_pending_old_work_to_confirm`]
///   (a confirmed-empty `0/0` gate with zero captured work is NOT paused).
/// - `LoadFailed`: corrupted / unreadable / wrong-owner / oversized / symlinked / negative-cutoff
///   gate; reported as paused fail-closed with the concrete error and remediation guidance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum QueueGateDiskState {
    Missing,
    Loaded(patmat_core::service::QueueResumeGateRecord),
    LoadFailed(String),
}

impl QueueGateDiskState {
    pub(crate) fn load_readonly(state_dir: &std::path::Path, uid: u32) -> Self {
        match QueueResumeGateStore::load_readonly(state_dir, uid) {
            Ok(None) => Self::Missing,
            Ok(Some(rec)) => Self::Loaded(rec),
            Err(reason) => Self::LoadFailed(reason),
        }
    }

    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Loaded(_) => "loaded",
            Self::LoadFailed(_) => "load_failed",
        }
    }

    pub(crate) fn record(&self) -> Option<&patmat_core::service::QueueResumeGateRecord> {
        match self {
            Self::Loaded(rec) => Some(rec),
            Self::Missing | Self::LoadFailed(_) => None,
        }
    }

    pub(crate) fn load_error(&self) -> Option<&str> {
        match self {
            Self::LoadFailed(reason) => Some(reason.as_str()),
            Self::Missing | Self::Loaded(_) => None,
        }
    }

    /// Effective pause state, matching the resident daemon's
    /// `DaemonState::is_queue_paused_pending_confirm` (fail-closed on `LoadFailed`).
    pub(crate) fn is_paused(&self) -> bool {
        match self {
            Self::Missing => false,
            Self::Loaded(rec) => rec.has_pending_old_work_to_confirm(),
            Self::LoadFailed(_) => true,
        }
    }

    /// `(max_paused_queue_seq, paused_notification_cutoff)` used for the resume eligibility
    /// preview, mirroring `daemon_resume_queue(confirm=false)`. `None` when the gate failed to
    /// load (eligibility cannot be derived and MUST NOT be fabricated).
    pub(crate) fn preview_cutoffs(&self) -> Option<(Option<i64>, Option<Option<i64>>)> {
        match self {
            Self::Missing => Some((Some(0), None)),
            Self::Loaded(rec) if rec.has_pending_old_work_to_confirm() => {
                Some((rec.max_paused_queue_seq, rec.paused_notification_cutoff()))
            }
            Self::Loaded(_) => Some((Some(0), None)),
            Self::LoadFailed(_) => None,
        }
    }
}

/// Human remediation guidance for a `queue-resume-gate.json` that failed to load.
pub(crate) fn queue_gate_load_failed_remediation(
    state_dir: &std::path::Path,
    reason: &str,
) -> String {
    let path = QueueResumeGateStore::path_in(state_dir);
    let p = path.display();
    let lower = reason.to_ascii_lowercase();
    let fix = if lower.contains("symlink") || lower.contains("reparse") {
        format!(
            "{p} is a symlink/reparse point; replace it with the original regular owner-only (0600) file"
        )
    } else if lower.contains("owned by") || lower.contains("owner") {
        format!("{p} is owned by another user; restore ownership to the current user (0600)")
    } else if lower.contains("exceeds max size") {
        format!("{p} exceeds the 256 KiB limit; restore a valid gate file from backup")
    } else if lower.contains("cutoff") || lower.contains("non-negative") {
        format!(
            "{p} contains a negative sequence cutoff; restore a valid gate file (cutoffs must be >= 0) from backup"
        )
    } else if lower.contains("invalid json") || lower.contains("invalid utf-8") {
        format!("{p} is corrupted (invalid JSON); restore a valid gate file from backup")
    } else if lower.contains("not a regular file") {
        format!("{p} is not a regular file; replace it with a regular owner-only (0600) file")
    } else if lower.contains("permission denied")
        || lower.contains("failed to read")
        || lower.contains("cannot stat")
    {
        format!("{p} is unreadable; restore owner read/write permission (`chmod 600 {p}`)")
    } else {
        format!("inspect and repair {p}")
    };
    format!(
        "{fix}. Old queued work and pending notifications stay paused (fail-closed) until the gate loads cleanly; then run `patmat daemon resume-queue --dry-run` and `patmat daemon resume-queue --confirm`. Removing the file instead lets ALL old queued work resume automatically on next daemon start."
    )
}

fn queue_gate_load_failed_error(state_dir: &std::path::Path, reason: &str) -> PatmatError {
    PatmatError::new(
        ErrorCode::DaemonUnavailable,
        format!("queue-resume-gate.json failed to load (fail-closed): {reason}"),
    )
    .with_stage("daemon")
    .with_recovery(ErrorRecovery::NeedsUser)
    .with_next_step(queue_gate_load_failed_remediation(state_dir, reason))
}

/// Attach gate remediation to a daemon-side `queue-resume-gate.json` error so online and offline
/// `resume-queue` report the same guidance: load failures get load remediation, while a failed
/// `--confirm` persist (temp-file create/write/rename) gets persistence remediation.
fn with_queue_gate_remediation(
    err: PatmatError,
    state_dir: &std::path::Path,
    confirming: bool,
) -> PatmatError {
    if err.next_step.is_some() || !err.message.contains("queue-resume-gate.json") {
        return err;
    }
    let reason = err.message.clone();
    if reason.contains("failed to load") || reason.contains("unreadable or corrupt") {
        err.with_recovery(ErrorRecovery::NeedsUser)
            .with_next_step(queue_gate_load_failed_remediation(state_dir, &reason))
    } else if confirming {
        err.with_recovery(ErrorRecovery::NeedsUser).with_next_step(format!(
            "The confirmed queue-resume-gate.json could not be persisted, so the gate stays paused and nothing was resumed. Ensure {} is an owner-writable (0700) directory with free space, then rerun `patmat daemon resume-queue --confirm`.",
            state_dir.display()
        ))
    } else {
        err
    }
}

fn fmt_cutoff(cutoff: Option<i64>) -> String {
    cutoff.map_or_else(|| "none(fail-closed)".to_string(), |c| c.to_string())
}

fn fmt_seqs(seqs: &[i64]) -> String {
    seqs.iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Historical gate snapshot captured when the gate was armed (never live eligibility).
fn resume_queue_historical_snapshot(
    gate: Option<&patmat_core::service::QueueResumeGateRecord>,
) -> Value {
    match gate {
        None => json!({ "available": false }),
        Some(g) => json!({
            "available": true,
            "reason": g.reason,
            "paused_at_ms": g.paused_at_ms,
            "source_version": g.source_version,
            "running_count": g.pending_snapshot.running_count,
            "queued_count": g.pending_snapshot.queued_count,
            "delivery_unknown_count": g.pending_snapshot.delivery_unknown_count,
            "pending_notification_count": g.pending_notification_count,
            "max_paused_queue_seq": g.max_paused_queue_seq,
            "max_paused_notification_seq": g.max_paused_notification_seq,
            "snapshot_source": g.pending_snapshot.source,
        }),
    }
}

/// Live eligibility computed for this run (queue + notifications).
fn resume_queue_live_eligibility(res: &patmat_proto::DaemonResumeQueueResult) -> Value {
    json!({
        "resumed_queued_count": res.resumed_queued_count,
        "resumed_queued_ids": res.resumed_queued_ids,
        "resumed_targets": res.resumed_targets,
        "excluded_revoked_count": res.excluded_revoked_count,
        "excluded_ended_count": res.excluded_ended_count,
        "resumed_notification_count": res.resumed_notification_count,
        "resumed_notification_seqs": res.resumed_notification_seqs,
        "resumed_notification_targets": res.resumed_notification_targets,
        "excluded_ended_notification_count": res.excluded_ended_notification_count,
        "excluded_ended_notification_seqs": res.excluded_ended_notification_seqs,
        "paused_target_notification_count": res.paused_target_notification_count,
        "paused_target_notification_seqs": res.paused_target_notification_seqs,
    })
}

/// Structured `resume-queue` JSON `data`: the typed IPC result (wire-compatible) plus explicit
/// `historical_snapshot`, `live_eligibility`, and `isolated_delivery_unknown` sections.
fn resume_queue_report_data(
    res: &patmat_proto::DaemonResumeQueueResult,
    source: &str,
    paused: bool,
) -> Value {
    let mut data = serde_json::to_value(res).unwrap_or_else(|_| json!({}));
    if let Some(obj) = data.as_object_mut() {
        obj.insert("source".into(), json!(source));
        obj.insert("paused".into(), json!(paused));
        obj.insert("eligibility".into(), json!("verified"));
        obj.insert(
            "queue_resume_gate_state".into(),
            json!(if res.queue_resume_gate.is_some() {
                "loaded"
            } else {
                "missing"
            }),
        );
        obj.insert(
            "historical_snapshot".into(),
            resume_queue_historical_snapshot(res.queue_resume_gate.as_ref()),
        );
        obj.insert(
            "live_eligibility".into(),
            resume_queue_live_eligibility(res),
        );
        obj.insert(
            "isolated_delivery_unknown".into(),
            json!({
                "count": res.isolated_delivery_unknown_count,
                "ids": res.isolated_delivery_unknown_ids,
                "remain_isolated": res.unknown_deliveries_remain_isolated,
                "next_step": "patmat manage resolve-delivery",
            }),
        );
    }
    data
}

/// Human breakdown lines shared by online and offline `resume-queue` output.
fn resume_queue_breakdown_lines(res: &patmat_proto::DaemonResumeQueueResult) -> Vec<String> {
    let mut lines = Vec::new();
    match res.queue_resume_gate.as_ref() {
        Some(g) => lines.push(format!(
            "  historical snapshot (captured when gate was armed): queued={} running={} delivery_unknown={} pending_notifications={} (queue_cutoff={}, notification_cutoff={})",
            g.pending_snapshot.queued_count,
            g.pending_snapshot.running_count,
            g.pending_snapshot.delivery_unknown_count,
            g.pending_notification_count
                .map_or_else(|| "unknown".to_string(), |n| n.to_string()),
            fmt_cutoff(g.max_paused_queue_seq),
            fmt_cutoff(g.max_paused_notification_seq),
        )),
        None => lines.push(
            "  historical snapshot: none (no queue-resume-gate.json)".to_string(),
        ),
    }
    lines.push(format!(
        "  live eligibility (this run): queued={} notifications={} targets={}",
        res.resumed_queued_count,
        res.resumed_notification_count,
        res.resumed_targets.len()
    ));
    if !res.resumed_queued_ids.is_empty() {
        lines.push(format!(
            "    queued ids          : {}",
            res.resumed_queued_ids.join(", ")
        ));
    }
    if !res.resumed_notification_seqs.is_empty() {
        lines.push(format!(
            "    notification seqs   : {} (targets: {})",
            fmt_seqs(&res.resumed_notification_seqs),
            res.resumed_notification_targets.join(", ")
        ));
    }
    lines.push(format!(
        "    excluded            : revoked={} ended={} ended_notifications={}",
        res.excluded_revoked_count, res.excluded_ended_count, res.excluded_ended_notification_count
    ));
    if !res.excluded_ended_notification_seqs.is_empty() {
        lines.push(format!(
            "    ended notif seqs    : {}",
            fmt_seqs(&res.excluded_ended_notification_seqs)
        ));
    }
    lines.push(format!(
        "    paused-target notifications: {}{} (stay pending until the target is resolved)",
        res.paused_target_notification_count,
        if res.paused_target_notification_seqs.is_empty() {
            String::new()
        } else {
            format!(" [{}]", fmt_seqs(&res.paused_target_notification_seqs))
        }
    ));
    lines.push(format!(
        "  isolated delivery_unknown: {}{} (require `patmat manage resolve-delivery`)",
        res.isolated_delivery_unknown_count,
        if res.isolated_delivery_unknown_ids.is_empty() {
            String::new()
        } else {
            format!(" [{}]", res.isolated_delivery_unknown_ids.join(", "))
        }
    ));
    lines
}

/// Offline resume preview built strictly read-only from the on-disk gate and a verified
/// in-memory SQLite snapshot (FIX-22). Never fabricates zero items on an unverified snapshot.
fn offline_resume_queue_preview(
    paths: &RuntimePaths,
    gate_state: &QueueGateDiskState,
) -> Result<patmat_proto::DaemonResumeQueueResult, PatmatError> {
    let Some((queue_cutoff, notif_cutoff)) = gate_state.preview_cutoffs() else {
        return Err(queue_gate_load_failed_error(
            &paths.state_dir,
            gate_state.load_error().unwrap_or("unknown error"),
        ));
    };
    let snap = patmat_store::recovery::preview_resume_eligibility_readonly(
        &paths.state_dir,
        queue_cutoff,
        notif_cutoff,
    )?;
    let resumed_targets = snap.merged_eligible_target_ids();
    let gate = gate_state.record().cloned();
    let q = snap.queue;
    let n = snap.notifications;
    Ok(patmat_proto::DaemonResumeQueueResult {
        confirmed: false,
        already_resumed: !gate_state.is_paused(),
        confirmed_at_ms: gate.as_ref().and_then(|g| g.confirmed_at_ms),
        confirmed_by: gate.as_ref().and_then(|g| g.confirmed_by.clone()),
        resumed_targets,
        resumed_queued_count: q.eligible_queued_ids.len(),
        resumed_queued_ids: q.eligible_queued_ids,
        excluded_revoked_count: q.excluded_revoked_ids.len(),
        excluded_ended_count: q.excluded_ended_ids.len(),
        isolated_delivery_unknown_count: q.isolated_delivery_unknown_ids.len(),
        isolated_delivery_unknown_ids: q.isolated_delivery_unknown_ids,
        unknown_deliveries_remain_isolated: true,
        resumed_notification_count: n.eligible_job_seqs.len(),
        resumed_notification_seqs: n.eligible_job_seqs,
        resumed_notification_targets: n.eligible_target_ids,
        excluded_ended_notification_count: n.excluded_ended_job_seqs.len(),
        excluded_ended_notification_seqs: n.excluded_ended_job_seqs,
        paused_target_notification_count: n.paused_target_job_seqs.len(),
        paused_target_notification_seqs: n.paused_target_job_seqs,
        queue_resume_gate: gate,
    })
}

/// Print a `resume-queue` failure where the gate is paused (or failed to load) but live
/// eligibility could not be derived: NEVER emits `already_resumed` or fabricated zero counts.
fn print_resume_queue_unknown_eligibility(
    err: &PatmatError,
    gate_state: &QueueGateDiskState,
    source: &str,
    as_json: bool,
) {
    let err = err.clone().normalized();
    if as_json {
        let doc = json!({
            "ok": false,
            "error": err,
            "data": {
                "source": source,
                "paused": gate_state.is_paused(),
                "eligibility": "unknown",
                "queue_resume_gate_state": gate_state.as_str(),
                "queue_resume_gate_error": gate_state.load_error(),
                "historical_snapshot": resume_queue_historical_snapshot(gate_state.record()),
            },
            "warnings": [],
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
    } else {
        println!(
            "Queue resume gate: {} (paused={}, eligibility unknown; zero changes performed)",
            gate_state.as_str(),
            gate_state.is_paused()
        );
    }
    eprintln!("{}", err.cli_text());
}

fn run_daemon_resume_queue(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut confirm = false;
    let mut dry_run = false;
    let mut after_sep = false;
    for a in args {
        if !after_sep {
            match a.as_str() {
                "--" => {
                    after_sep = true;
                    continue;
                }
                "-h" | "--help" => {
                    print_subcommand_help("daemon resume-queue");
                    return 0;
                }
                "--json" => {
                    as_json = true;
                    continue;
                }
                "--confirm" => {
                    confirm = true;
                    continue;
                }
                "--dry-run" => {
                    dry_run = true;
                    continue;
                }
                _ => {}
            }
        }
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("daemon resume-queue: unexpected argument {a}"),
        )
        .with_next_step("Run `patmat daemon resume-queue --help` for usage.");
        print_daemon_err(&err, want_json);
        return err.exit_code;
    }

    if confirm && dry_run {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "daemon resume-queue: --confirm and --dry-run cannot be used together",
        )
        .with_next_step(
            "Use `--dry-run` to preview without changing state, or `--confirm` to resume eligible queued items.",
        );
        print_daemon_err(&err, as_json);
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    if !confirm {
        // Strictly zero-write, zero-wake preview path.
        let (preview, source) = match DaemonClient::connect_existing(&paths, ClientKind::Doctor) {
            Ok(mut client) => match client.daemon_resume_queue(false, None) {
                Ok(res) => (res, "daemon"),
                Err(err) => {
                    let err = with_queue_gate_remediation(err, &paths.state_dir, false);
                    print_daemon_err(&err, as_json);
                    return err.exit_code;
                }
            },
            Err(err) => {
                if err.code != ErrorCode::DaemonUnavailable
                    || err.message.contains("symlink")
                    || err.message.contains("not a directory")
                {
                    print_daemon_err(&err, as_json);
                    return err.exit_code;
                }
                let gate_state = QueueGateDiskState::load_readonly(&paths.state_dir, paths.uid);
                match offline_resume_queue_preview(&paths, &gate_state) {
                    Ok(res) => (res, "offline_readonly"),
                    Err(err) => {
                        let err = if gate_state.load_error().is_none() && err.next_step.is_none() {
                            err.with_next_step(
                                "The offline SQLite snapshot could not be verified, so live eligibility is unknown (no items were counted). Retry when the store is quiescent, or start the daemon with `patmat daemon start` and rerun `patmat daemon resume-queue --dry-run`.",
                            )
                        } else {
                            err
                        };
                        print_resume_queue_unknown_eligibility(
                            &err,
                            &gate_state,
                            "offline_readonly",
                            as_json,
                        );
                        return err.exit_code;
                    }
                }
            }
        };

        let paused = !preview.already_resumed;
        if dry_run || preview.already_resumed {
            if as_json {
                let doc = json!({
                    "ok": true,
                    "data": resume_queue_report_data(&preview, source, paused),
                    "warnings": [],
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                if preview.already_resumed {
                    println!(
                        "Queue resume gate is not paused (isolated delivery_unknown={}).",
                        preview.isolated_delivery_unknown_count
                    );
                } else {
                    println!(
                        "Queue resume gate preview (paused=true, zero changes performed): eligible_queued={}, eligible_notifications={}, isolated_delivery_unknown={}",
                        preview.resumed_queued_count,
                        preview.resumed_notification_count,
                        preview.isolated_delivery_unknown_count
                    );
                }
                for line in resume_queue_breakdown_lines(&preview) {
                    println!("{line}");
                }
                if !preview.already_resumed {
                    println!(
                        "  next: Run `patmat daemon resume-queue --confirm` to resume eligible queued items and notifications."
                    );
                }
            }
            return 0;
        }

        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            format!(
                "old queued work is paused after uninstall/reinstall (eligible_queued={}, eligible_notifications={}, isolated_delivery_unknown={}); explicit `--confirm` is required to resume eligible pending items.",
                preview.resumed_queued_count,
                preview.resumed_notification_count,
                preview.isolated_delivery_unknown_count
            ),
        )
        .with_stage("daemon")
        .with_recovery(ErrorRecovery::NeedsUser)
        .with_next_step(
            "Inspect pending items with `patmat daemon resume-queue --dry-run`, then rerun `patmat daemon resume-queue --confirm` (delivery_unknown items still require `patmat manage resolve-delivery`).",
        )
        .normalized();
        if as_json {
            let doc = json!({
                "ok": false,
                "error": err,
                "data": resume_queue_report_data(&preview, source, paused),
                "warnings": [],
            });
            println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
        } else {
            for line in resume_queue_breakdown_lines(&preview) {
                println!("{line}");
            }
        }
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    // Fail closed BEFORE connecting or auto-starting the daemon when the on-disk gate cannot be
    // loaded: the daemon would refuse to confirm anyway, and starting it gains nothing.
    let gate_state = QueueGateDiskState::load_readonly(&paths.state_dir, paths.uid);
    if let Some(reason) = gate_state.load_error() {
        let err = queue_gate_load_failed_error(&paths.state_dir, reason);
        print_resume_queue_unknown_eligibility(&err, &gate_state, "offline_readonly", as_json);
        return err.exit_code;
    }

    // Explicit user confirmation: connect or start the resident daemon and execute atomic resume.
    let mut client = match DaemonClient::connect_or_start(&paths, ClientKind::Cli) {
        Ok(c) => c,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };
    match client.daemon_resume_queue(true, Some("cli:explicit_user_confirm".to_string())) {
        Ok(res) => {
            if as_json {
                let doc = json!({
                    "ok": true,
                    "data": resume_queue_report_data(&res, "daemon", false),
                    "warnings": [],
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                if res.already_resumed {
                    println!(
                        "Queue resume gate was already confirmed (isolated delivery_unknown={}).",
                        res.isolated_delivery_unknown_count
                    );
                } else {
                    println!(
                        "Confirmed queue resume: resumed {} eligible queued item(s) and {} notification(s) across {} target(s) (excluded revoked={}, ended={}, ended_notifications={}; isolated delivery_unknown={} still require `patmat manage resolve-delivery`).",
                        res.resumed_queued_count,
                        res.resumed_notification_count,
                        res.resumed_targets.len(),
                        res.excluded_revoked_count,
                        res.excluded_ended_count,
                        res.excluded_ended_notification_count,
                        res.isolated_delivery_unknown_count
                    );
                }
                for line in resume_queue_breakdown_lines(&res) {
                    println!("{line}");
                }
            }
            0
        }
        Err(err) => {
            let err = with_queue_gate_remediation(err, &paths.state_dir, true);
            print_daemon_err(&err, as_json);
            err.exit_code
        }
    }
}

fn print_daemon_err(err: &PatmatError, as_json: bool) {
    let err = err.clone().normalized();
    if as_json {
        let doc = json!({ "ok": false, "error": err });
        println!("{}", serde_json::to_string(&doc).unwrap_or_default());
    }
    eprintln!("{}", err.cli_text());
}

fn print_subcommand_help(cmd: &str) {
    let text = match cmd {
        "patmat" => "\
usage: patmat <subcommand> [options]

Subcommands:
  me, who, find, card, ask, reply, result, tell, cancel, spawn, steer, stop, dismiss, peek, answer,
  presets, manage, daemon, doctor, selftest, install, uninstall, pointer, mcp, version

Run `patmat <subcommand> --help` for options, `--` separator rules, examples, and common failures.
Message bodies (`ask`, `reply`, `tell`) read UTF-8 text from stdin via quoted heredoc (`<<'EOF'`).
Docs: docs/privacy-and-retention.md | docs/troubleshooting.md",

        "me" => "\
usage: patmat me [--json] [--help]

Inspect your own identity, card, workspace session, and sub-agents (strictly read-only;
never writes to SQLite).

Options:
  --json      Emit structured JSON output
  --          End option parsing (no positional arguments accepted)
  -h, --help  Show this help message

Examples:
  patmat me
  patmat me --json

Common failures:
  exit 3 (not_in_host)      Run outside herdr or the Herdr app (`hc`)
  exit 4 (daemon_unavailable) Daemon socket unreachable; run `patmat doctor`",

        "who" | "find" => "\
usage: patmat who [QUERY...] [--peers | --mine] [--orphans] [--json] [--help]
       patmat find [QUERY...] [--peers | --mine] [--json] [--help]

List online agents in the current workspace session or search by name, responsibility,
directory, or current task. `find` is an alias for `who`.

Options:
  --peers     Limit results to peer Main Agents (mutually exclusive with --mine)
  --mine      Limit results to your own sub-agents (mutually exclusive with --peers)
  --orphans   List unreleased orphan/attention spawn reservations and current sub-agent capacity
  --json      Emit structured JSON output (unfiltered `who --json` preserves bare JSON array)
  --          End option parsing; remaining tokens are query terms (allows terms starting with `-`)
  -h, --help  Show this help message

Examples:
  patmat who
  patmat who --orphans
  patmat find auth --peers
  patmat find -- -v2

Common failures:
  exit 2 (usage)            Combined `--peers` and `--mine`, or empty query term
  exit 3 (not_in_host)      Run outside herdr or the Herdr app (`hc`)",

        "card" => "\
usage: patmat card [--name NAME] [--full-name N] [--role TEXT] [--doing TEXT] [--remember | --forget] [--json] [--help]

Post or update your own card in the current workspace session.
Main Agents may pass `--remember` to save a long-term card (keyed by project, worktree, and CLI;
never auto-expired, never stores `doing`, `instance_id`, or open requests) or `--forget` to remove it.

Options:
  --name, --short NAME  Short display label for the user (<= 12 display columns)
  --full-name N         Agent address used between peers (alphanumeric, `-`, `_`)
  --role TEXT           Long-term responsibility summary
  --doing TEXT          Current ephemeral task (`--doing \"\"` clears it)
  --remember            Save name + role as a Main Agent long-term card (forbidden for sub-agents)
  --forget              Remove this location's saved Main Agent long-term card
  --json                Emit structured JSON output
  --                    End option parsing (no positional arguments accepted)
  -h, --help            Show this help message

Examples:
  patmat card --name \"认证\" --role \"login & OAuth\" --doing \"fixing timeout\"
  patmat card --name \"认证\" --role \"login & OAuth\" --remember
  patmat card --doing \"\"

Common failures:
  exit 2 (invalid_argument) Display name exceeds 12 columns, or `--remember` + `--forget` combined
  exit 9 (not_authorized)   Sub-agents cannot read, write, or forget long-term cards",

        "ask" => "\
usage: patmat ask <target> [-s SUBJECT] [--replace] [--replace-id ID] [--wait SECONDS] [--body-only | --json] [--help] <<'EOF'
  <UTF-8 message body>
EOF

Send a question or work delegation to `<target>` and print its persistent request ID.
Async by default; pass `--wait SECONDS` (0..=3600) to wait for a reply.
Only one unstarted queued message is kept per sender -> target across `ask` and `tell`;
duplicates return the existing pending item without overwriting it unless `--replace` is passed.

Stdin body specification:
  The message body MUST be provided on non-TTY stdin as valid UTF-8 (never as a CLI argument).
  Prefer a single-quoted heredoc (`<<'EOF'`) so the shell does not expand `$` or backticks.
  Include goal, context, boundary (read-only vs edits), and expected return.

Options:
  -s, --subject TEXT    Explicit single-line subject (otherwise derived from first line)
  --replace             Atomically replace your existing unstarted queued `ask`/`tell` to `<target>`
  --replace-id ID       Replace only if the unstarted queued item has this exact ID (implies --replace)
  --wait, --timeout S   Wait up to S seconds (0..=3600) for a reply
  --body-only           With `--wait S` (S > 0), print ONLY the reply body to stdout (mutually exclusive with --json)
  --json                Emit structured JSON output (mutually exclusive with --body-only)
  --                    End option parsing; next argument is `<target>` even if it starts with `-`
  -h, --help            Show this help message (does not read stdin)

Examples:
  patmat ask db -s \"check orders_v2 index\" <<'EOF'
  Goal & context: confirm index (user_id, created_at) on orders_v2.
  Boundary: read-only. Return: index definition and migration path.
  EOF
  patmat ask db --replace <<'EOF'
  Updated question replacing my still-queued ask.
  EOF
  patmat ask db --wait 60 --body-only <<'EOF'
  Return only the schema version number.
  EOF

Common failures:
  exit 2 (usage)            Stdin is a TTY, or `--body-only` combined with `--json` / missing `--wait`
  exit 5 (ambiguous_target) Multiple peers share the name; disambiguate with `name@pane`
  exit 6 (blocked)          Target is blocked on an interactive prompt (retry_safe=true after unblocking)
  exit 7 (delivery_unknown) Delivery receipt lost (retry_safe=false; check `patmat result <id>` before resending)
  exit 8 (wait_timeout)     Wait timed out (retry_safe=false; ask stays open — poll `patmat result <id>`)
  exit 11 (pending_slot_occupied) You already have an unstarted queued message to this target",

        "reply" => "\
usage: patmat reply <id> [--refuse] [--json] [--help] <<'EOF'
  <UTF-8 reply body>
EOF
       patmat reply [<target>] --re <id> [--refuse] [--json] <<'EOF'

Send the final answer (or refusal with `--refuse`) to an open ask `<id>`.

Stdin body specification:
  The reply body MUST be non-empty valid UTF-8 on non-TTY stdin (prefer `<<'EOF'`).

Options:
  --re ID     Explicit request ID (for legacy `patmat reply <target> --re <id>` form)
  --refuse    Mark this final reply as a refusal rather than an answer
  --json      Emit structured JSON output
  --          End option parsing; remaining positional argument is `<id>` or `<target>`
  -h, --help  Show this help message (does not read stdin)

Examples:
  patmat reply web-0123456789abcdef0123456789abcdef <<'EOF'
  Index exists in migrations/0012.sql: (user_id, created_at).
  EOF
  patmat reply web-0123456789abcdef0123456789abcdef --refuse <<'EOF'
  Out of scope for my repo; ask the infra peer instead.
  EOF

Common failures:
  exit 2 (usage)            Stdin is a TTY or body is empty
  exit 5 (unknown_id)       Request ID not found (or `request_expired` if past retention window)
  exit 9 (not_recipient)    Caller is not the original recipient instance (`stale_instance` if restarted)
  exit 11 (already_answered) A final reply was already committed for this request",

        "result" => "\
usage: patmat result <id> [--wait SECONDS] [--body-only | --json] [--help]
       patmat result --operation <operation_id> [--wait SECONDS] [--body-only | --json] [--help]
       patmat result --child <name|instance_id> [--turn N] [--wait SECONDS] [--body-only | --json] [--help]

Query the durable status, delivery evidence, and reply for an ask by `<id>`, `--operation <op_id>`,
or managed sub-agent turn (`--child <name|instance_id> [--turn N]`).

Options:
  --operation OP_ID     Look up by `op_<hex>` operation ID instead of ask `<id>`
  --child TARGET        Look up a managed sub-agent turn by child full name or `instance_id`
  --turn N              With `--child`, select a specific turn number (N >= 1; default latest)
  --wait, --timeout S   Wait up to S seconds (0..=3600) if no reply has arrived yet
  --body-only           Print ONLY the reply body to stdout; diagnostics go to stderr (exit 14 if no reply)
  --json                Emit structured JSON output (mutually exclusive with --body-only)
  --                    End option parsing; next argument is `<id>`
  -h, --help            Show this help message

Examples:
  patmat result web-0123456789abcdef0123456789abcdef
  patmat result web-0123456789abcdef0123456789abcdef --wait 30 --body-only
  patmat result --operation op_0123456789abcdef0123456789abcdef --json
  patmat result --child review-codex --turn 1 --wait 60

Common failures:
  exit 2 (usage)            Combined multiple selectors, `--turn` without `--child`, or `--body-only` + `--json`
  exit 5 (request_expired)  Ask expired past the configured retention window (tombstoned)
  exit 8 (wait_timeout)     No reply arrived within `--wait SECONDS`
  exit 14 (no_reply)        With `--body-only`, ask has not received a reply yet",

        "tell" => "\
usage: patmat tell <target> [--replace] [--replace-id ID] [--json] [--help] <<'EOF'
  <UTF-8 notice body>
EOF

Send a one-way notice to `<target>` without expecting a reply.
Shares one unstarted pending slot with `ask` for the same sender -> target; pass `--replace` to overwrite.

Stdin body specification:
  The notice body MUST be valid UTF-8 on non-TTY stdin (prefer `<<'EOF'`).

Options:
  --replace         Atomically replace your existing unstarted queued `ask`/`tell` to `<target>`
  --replace-id ID   Replace only if the unstarted queued item has this exact ID (implies --replace)
  --json            Emit structured JSON output
  --                End option parsing; next argument is `<target>` even if it starts with `-`
  -h, --help        Show this help message (does not read stdin)

Examples:
  patmat tell db <<'EOF'
  Migration 0014 deployed to staging; no reply needed.
  EOF

Common failures:
  exit 2 (usage)                  Stdin is a TTY or missing `<target>`
  exit 5 (target_not_found)       No live peer matches `<target>`
  exit 6 (blocked)                Target is blocked on an interactive prompt
  exit 11 (pending_slot_occupied) You already have an unstarted queued message to this target",

        "cancel" => "\
usage: patmat cancel <id> [--json] [--help]
       patmat cancel --operation <operation_id> [--json] [--help]

Cancel your own unstarted queued `ask` or `tell` before delivery begins.
Once delivery has started (`sending`), outcome is unknown, or the task is running, cancellation
fails cleanly without falsely reporting cancelled (use `patmat stop` to interrupt a running sub-agent).

Options:
  --operation OP_ID  Cancel by `op_<hex>` operation ID instead of message `<id>`
  --json             Emit structured JSON output
  --                 End option parsing; next argument is `<id>`
  -h, --help         Show this help message

Common failures:
  exit 5 (unknown_id)      Task ID not found
  exit 9 (not_authorized)  Item belongs to another sender or management principal
  exit 11 (cannot_cancel)  Delivery already started, unknown, running, or already terminal",

        "spawn" => "\
usage: patmat spawn [<kind>] [--preset NAME] [--name NAME] [--full-name N] [--cwd DIR] [--role TEXT] [--prompt TEXT [-s SUBJECT] | --no-prompt] [--wait SECONDS] [--body-only | --json] [-- CLI args...]

Start another supported coding CLI as a sub-agent (directly by `<kind>` or via a named sub-agent
preset from `~/.config/patmat/config.toml`). Pass `--prompt TEXT` or pipe non-empty UTF-8 stdin
(`<<'EOF'`) to deliver Turn 1 immediately after startup (interactive TTY defaults to start-only).
Arguments after `--` are passed straight to the CLI.

Options:
  --preset NAME         Sub-agent preset name (e.g. built-in `review`, `implement`, or custom)
  --name, --short NAME  Short display label for the sub-agent (<= 12 display columns)
  --full-name N         Explicit address name for the sub-agent
  --cwd DIR             Working directory for the sub-agent
  --role TEXT           Responsibility summary shown on the sub-agent's card
  --prompt TEXT         Initial Turn 1 prompt to deliver after startup (alternative: pipe UTF-8 stdin)
  -s, --subject TEXT    Explicit single-line subject for the initial Turn 1 prompt
  --no-prompt           Start only without reading stdin or sending an initial prompt
  --wait, --timeout S   Wait up to S seconds for Turn 1 reply (requires an initial prompt)
  --body-only           With `--wait S` (S > 0), print ONLY the reply body to stdout
  --json                Emit structured JSON output
  --                    End patmat options; all following args are forwarded verbatim to the spawned CLI
  -h, --help            Show this help message (only before `--`; after `--` it passes to the CLI)

Examples:
  patmat spawn codex --cwd /path/to/repo --role \"PR review\"
  patmat spawn --preset review --cwd /path/to/repo --prompt \"Review HEAD~1\" --wait 60
  patmat spawn codex --cwd /path/to/repo -- --model gpt-5.4-mini

Common failures:
  exit 2 (invalid_argument) Unknown preset, duplicate preset, `--no-prompt` + `--prompt`/`--wait`, or `--` override violating read-only preset
  exit 6 (target_gone)      Child CLI exited immediately after starting (zero screen text persisted)
  exit 12 (client_unsupported) Direct pane-input delivery to `dsh` is unsupported; `dsh` runs over the managed ACP transport",

        "steer" => "\
usage: patmat steer <child> [--turn N] [--json] [--help] [<text>]
       patmat steer <child> [--turn N] [--json] <<'EOF'
  <UTF-8 supplementary guidance>
EOF

Send supplementary guidance to a sub-agent you started during its currently open
managed turn (`active` or `awaiting_reply`), continuing the exact same `ask_id` and `turn`.

Options:
  --turn N    Require the target open turn to equal N (N >= 1; fails closed on mismatch)
  --json      Emit structured JSON output (`steer_status`: injected | queued | unsupported | unknown)
  --          End option parsing; remaining arguments are `<child>` and optional `<text>`
  -h, --help  Show this help message (does not read stdin)

Examples:
  patmat steer review-codex \"Also check lock ordering in stop.rs\"
  patmat steer review-codex --turn 1 <<'EOF'
  Focus on edge cases and keep the diff minimal.
  EOF

Common failures:
  exit 2 (usage / message_too_large) Missing `<child>`/body or rendered body > 98,304B
  exit 6 (blocked)                   Child is blocked on a user confirmation prompt (`retry_safe=true`)
  exit 7 (delivery_unknown)          Delivery could not be confirmed (`retry_safe=false`; do not auto-retry)
  exit 9 (not_parent)                Only the direct parent agent that spawned `<child>` may steer it
  exit 11 (operation_conflict)       Turn is closed/stopping or `--turn N` does not match; use `patmat ask <child>`
  exit 12 (host_unsupported)         Host or CLI does not support mid-turn steer while working",

        "stop" => "\
usage: patmat stop <child> [--turn N] [--abandon] [--timeout SECONDS] [--json] [--help]

Interrupt your own sub-agent's currently running managed turn (`active` -> `stopping` ->
`closed(interrupted)`) while preserving the child's session for subsequent turns.

Options:
  --turn N           Target a specific turn number (N >= 1; prevents interrupting turn N+1)
  --abandon          Explicitly close `--turn N` as `closed(abandoned)` (requires `--turn N`)
  --timeout SECONDS  Maximum seconds to wait for stop confirmation (1..=30; default 5)
  --json             Emit structured JSON output (`stop_status`: interrupted | abandoned | exited | already_closed | unknown)
  --                 End option parsing; next argument is `<child>`
  -h, --help         Show this help message

Examples:
  patmat stop review-codex
  patmat stop review-codex --turn 1 --timeout 10
  patmat stop review-codex --turn 1 --abandon

Common failures:
  exit 2 (invalid_argument)   `--abandon` without `--turn N`, or `--timeout` outside 1..=30
  exit 7 (operation_unknown)  Child did not confirm stop within `--timeout`; turn remains in `stopping`
  exit 9 (not_parent)         Only the direct parent agent that spawned `<child>` may stop it
  exit 11 (operation_conflict) Turn already closed (`answered`/`refused`/etc.), idle in `awaiting_reply`, or stale `--turn`",

        "dismiss" => "\
usage: patmat dismiss (<full name> | --reservation ID) [--force] [--json] [--help]

Close a sub-agent that you started, or manually release an unreleased orphan spawn reservation
(never auto-kills or closes unknown terminals). By default refuses to close a working sub-agent.

Options:
  --reservation ID  Manually release an unreleased orphan/attention spawn reservation (never kills host terminal)
  --force           Close the sub-agent even if working, or release an orphan reservation while its terminal is still present
  --json            Emit structured JSON output
  --                End option parsing; next argument is `<full name>`
  -h, --help        Show this help message

Examples:
  patmat dismiss review-codex
  patmat dismiss review-codex --force
  patmat dismiss --reservation res_0123456789abcdef0123456789abcdef

Common failures:
  exit 9 (not_parent)       Only the parent agent that spawned this sub-agent may dismiss it
  exit 11 (child_working)   Sub-agent is still working; wait for it or pass `--force`",

        "peek" => "\
usage: patmat peek <child> [--lines N] [--json] [--help]

Read a bounded trailing screen preview and blocking/progress status for a sub-agent you started.
Strictly read-only: never writes to `operations` and never persists screen text to SQLite, WAL,
logs, or backups.

Options:
  --lines N   Number of trailing screen lines to return (default 30, range 1..=200; capped at 32 KiB)
  --json      Emit structured JSON output
  --          End option parsing; next argument is `<child>`
  -h, --help  Show this help message

Examples:
  patmat peek review-codex
  patmat peek review-codex --lines 50 --json

Common failures:
  exit 2 (usage)            Missing `<child>` or `--lines` outside 1..=200
  exit 5 (target_not_found) No live sub-agent owned by this parent matches `<child>`
  exit 9 (not_authorized)   Only the spawning parent agent inside a host may peek its own sub-agent
  exit 12 (daemon_capability_unsupported) Running daemon lacks `peek.progress.v1`; restart daemon",

        "answer" => "\
usage: patmat answer <child> --prompt-id ID (--choice ACTION | --text-stdin) [--json] [--help]

Answer a parent-answerable blocking dialog (approval, choice, update, or prompt-bounded text) on a
sub-agent you started using a short-lived one-time `prompt_id` from `patmat peek <child>`. Reads
back the target state and returns `unblocked`, `still_blocked` (with fresh screen summary, new
`prompt_id` and any `text_input` constraint if answerable, and human jump-in path), or `unknown`
(`retry_safe=false`). Login, directory trust, hook, and security/credential dialogs always remain
human-handled. Answer inputs and screen text are NEVER persisted to SQLite, WAL, logs, backups, or
private file-relay.

Options:
  --prompt-id ID     Required one-time `prm_<32 hex>` credential issued in daemon memory by `peek`
  --choice ACTION    Structured action from `allowed_actions` (e.g. 1..9, yes, no, always, cancel;
                     mutually exclusive with `--text-stdin`)
  --text-stdin       Read prompt-bounded single-line UTF-8 text (<= 200 bytes, no control chars, at
                     most one trailing newline) from stdin; permitted ONLY when `peek` advertised
                     `text_input` on this `prompt_id`. Mutually exclusive with `--choice`, requires
                     direct IPC (never private file-relay), and forbids `--text <value>`
  --json             Emit structured JSON output
  --                 End option parsing; next argument is `<child>`
  -h, --help         Show this help message

Examples:
  patmat peek review-codex --json
  patmat answer review-codex --prompt-id prm_0123456789abcdef0123456789abcdef --choice 1
  printf 'focus on auth.rs\\n' | patmat answer review-codex --prompt-id prm_0123456789abcdef0123456789abcdef --text-stdin --json

Common failures:
  exit 2 (usage/invalid_argument) Missing `--prompt-id`, missing/conflicting `--choice`/`--text-stdin`,
                                  forbidden `--keys`/`--text`, or disallowed choice/text
  exit 5 (unknown_id/request_expired) Unknown or expired `prompt_id`; rerun `patmat peek <child>`
  exit 6 (blocked)          Prompt escalated to human-only (login/trust/hook); follow `human_handoff`
  exit 7 (operation_unknown) Delivery or readback uncertain (`retry_safe=false`); inspect target first
  exit 9 (not_authorized/not_parent) Only the spawning parent agent may answer its own sub-agent
  exit 11 (operation_conflict) One-time `prompt_id` already consumed, or prompt/turn changed before send
  exit 12 (daemon_capability_unsupported/client_unsupported) Daemon lacks `managed.answer.v1` /
                                  `managed.answer.text.v1`, or target is ACP-managed `dsh`",

        "presets" => "\
usage: patmat presets [--scope main|sub|all] [--validate] [--json] [--help]

List and validate Main Agent and sub-agent launch presets defined in `~/.config/patmat/config.toml`
(strictly read-only; never creates or modifies `config.toml`).

Options:
  --scope main|sub|all  Filter presets by scope (default: all)
  --validate            Validate config syntax, schema, and preset safety baselines
  --json                Emit structured JSON output
  --                    End option parsing (no positional arguments accepted)
  -h, --help            Show this help message

Examples:
  patmat presets
  patmat presets --scope sub --validate --json

Common failures:
  exit 2 (invalid_argument) Syntax error, duplicate preset, or read-only conflict in `config.toml`
                            (original file is always preserved untouched)
  exit 12 (client_unsupported) Preset targets an unsupported CLI configuration (note: `dsh` uses managed ACP rather than ordinary pane-input spawning)",

        "doctor" => "\
usage: patmat doctor [--no-start] [--json] [--help]

Run layered diagnostics across 7 layers: install, version, daemon, host, identity, login,
and management. Never invokes paid models or grants management authority.

Options:
  --no-start  Passive inspection only (never starts the daemon or wakes host services)
  --json      Emit structured JSON output (same schema as MCP `doctor` tool)
  --          End option parsing (no positional arguments accepted)
  -h, --help  Show this help message

Examples:
  patmat doctor --no-start
  patmat doctor --json

Common failures:
  exit 1 (doctor_failed)  One or more `!!` checks failed; see `docs/troubleshooting.md`
  exit 4 (binary_missing) `patmat-rs` binary not built; run `patmat install`

Troubleshooting reference: docs/troubleshooting.md",

        "mcp" => "\
usage: patmat mcp [--help]
       patmat mcp --manage --client <client-id> [--help]

Serve pat&mat collaboration tools over stdio JSON-RPC 2.0 MCP.
- Ordinary mode (`patmat mcp`): exposes in-host collaboration tools inside herdr / Herdr app;
  outside a host it fails closed with 0 tools (`tools/list -> []`).
- Management mode (`--manage --client <client-id>`): exposes desktop management tools only to
  paired desktop apps with verified launcher provenance on supported platforms (`legacy_basic`
  pairings retain the original 3 tools: `list_agents`, `ask_agent`, `get_result`; after per-client
  upgrade confirmation via `patmat manage upgrade`, `full` scope exposes all 13 management tools).

Options:
  --manage             Run the desktop management MCP server (`patmat-manage`)
  --client CLIENT_ID   Paired desktop client ID (requires `--manage`)
  --                   End option parsing (no positional arguments accepted)
  -h, --help           Show this help message

Common failures:
  exit 2 (usage)       `--client` passed without `--manage`, or `--manage` missing `--client`
  exit 9 (auth_denied) Management client not paired, revoked, or launcher provenance unverified",

        "daemon" => "\
usage: patmat daemon <start [--json] | stop [--json] | restart [--json] | status [--json] | resume-queue [--confirm|--dry-run] [--json] | run> [--help]

Manage the resident per-user pat&mat daemon (`~/.local/state/patmat/`).

Subcommands:
  start         Explicitly start the resident daemon if not already running (idempotent)
  stop          Gracefully drain and pause scheduling (never auto-starts; preserves independent agents)
  restart       Serialized single-dispatcher stop + start handoff using the current binary
  status        Passively inspect daemon, login item, version, uptime, hosts, and errors (zero-wake)
  resume-queue  Preview or explicitly confirm resuming eligible old queued items after uninstall/reinstall
  run           Run the daemon in the foreground for debugging or login-service supervision

Common failures:
  exit 4 (daemon_unavailable) Daemon is not running (`status`/`stop`) or lock is already held (`run`)
  exit 10 (schema_too_new)    Database was created by a newer patmat version",

        "daemon start" => "\
usage: patmat daemon start [--json] [--help]

Explicitly start the per-user resident daemon under `spawn.lock` (single-dispatcher invariant).
Idempotent when a daemon is already running.",

        "daemon run" => "\
usage: patmat daemon run [--login-autostart] [--service-restart] [--start-mode MODE] [--help]

Run the patmat daemon in the foreground for debugging or OS service supervision.
Scrubs starter terminal/agent identity before starting and fails with exit 4 (`daemon_unavailable`)
if another daemon already holds `daemon.lock`.",

        "daemon status" => "\
usage: patmat daemon status [--json] [--help]

Passively inspect daemon process, login auto-start item, version, uptime, available hosts,
last error, wake operations, and repair guidance without starting any service (strictly zero-wake).
Fails with exit 4 (`daemon_unavailable`) if the daemon is stopped.",

        "daemon stop" => "\
usage: patmat daemon stop [--json] [--help]

Gracefully drain active mutations and stop the running patmat daemon (never auto-starts).
Pauses scheduling without triggering service-manager relaunch; preserves independent agents.
Required before running `patmat uninstall --purge-data`.",

        "daemon restart" => "\
usage: patmat daemon restart [--json] [--help]

Perform a serialized single-dispatcher stop + start handoff using the current binary.",

        "daemon resume-queue" => "\
usage: patmat daemon resume-queue [--confirm | --dry-run] [--json] [--help]

Inspect or explicitly confirm resuming eligible confirmed-unsent queued items preserved across
uninstall/reinstall (`queue-resume-gate.json`).

Options:
  --dry-run   Zero-write, zero-wake preview of eligible queued items, gated notifications, and isolated
              delivery_unknown items (works offline from a verified read-only SQLite snapshot)
  --confirm   Explicitly confirm resuming ONLY eligible confirmed-unsent queued items and notifications
              (revoked/ended items are excluded; delivery_unknown items STILL remain isolated for
              `patmat manage resolve-delivery`)
  --json      Emit structured JSON output
  -h, --help  Show this help message

Output separates the historical snapshot captured when the gate was armed from the live
eligibility computed for this run and the isolated delivery_unknown items.

Common failures:
  exit 4 (daemon_unavailable) queue-resume-gate.json failed to load (corrupted, unreadable, symlinked,
                              oversized, or negative cutoff); old work stays paused fail-closed
  exit 10 (store_failure)     Offline SQLite snapshot could not be verified; eligibility is unknown",

        "version" => "\
usage: patmat version [--help]

Print the patmat version. Aliases: `patmat --version`, `patmat -V`, `patmat -v`.",

        _ => "Run `patmat help` for usage.",
    };
    println!("{text}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use patmat_core::envelope::SubjectSource;
    use patmat_core::identity::HostKind;
    use patmat_core::service::{QueuePauseReason, QueueResumeGateRecord, UninstallWorkSummary};
    use patmat_proto::{AskFromInfo, AskToInfo, DaemonResumeQueueResult};

    fn fix29_gate(
        queue: Option<i64>,
        notif: Option<i64>,
        pending: Option<usize>,
    ) -> QueueResumeGateRecord {
        QueueResumeGateRecord::armed_with_cutoffs(
            QueuePauseReason::UninstallPreservedData,
            1_700_000_000_000,
            None,
            UninstallWorkSummary::default(),
            queue,
            notif,
            pending,
        )
    }

    #[test]
    fn queue_gate_disk_state_three_state_pause_and_preview_cutoffs() {
        let missing = QueueGateDiskState::Missing;
        assert!(!missing.is_paused());
        assert_eq!(missing.as_str(), "missing");
        assert_eq!(missing.preview_cutoffs(), Some((Some(0), None)));

        // Dual zero with no captured work: NOT paused.
        let dual_zero = QueueGateDiskState::Loaded(fix29_gate(Some(0), Some(0), Some(0)));
        assert!(!dual_zero.is_paused());
        assert_eq!(dual_zero.preview_cutoffs(), Some((Some(0), None)));

        // One-sided non-zero queue cutoff: paused with independent notification cutoff.
        let queue_only = QueueGateDiskState::Loaded(fix29_gate(Some(7), Some(0), Some(0)));
        assert!(queue_only.is_paused());
        assert_eq!(queue_only.preview_cutoffs(), Some((Some(7), Some(Some(0)))));

        // Notification-only pause.
        let notif_only = QueueGateDiskState::Loaded(fix29_gate(Some(0), Some(5), Some(1)));
        assert!(notif_only.is_paused());
        assert_eq!(notif_only.preview_cutoffs(), Some((Some(0), Some(Some(5)))));

        // Legacy gate without notification cutoff fails closed on notifications.
        let legacy = QueueGateDiskState::Loaded(fix29_gate(Some(0), None, None));
        assert!(legacy.is_paused());
        assert_eq!(legacy.preview_cutoffs(), Some((Some(0), Some(None))));

        // Confirmed (unpaused) gate.
        let mut confirmed = fix29_gate(Some(9), Some(4), Some(2));
        confirmed.confirm_resume(1, "test");
        let confirmed = QueueGateDiskState::Loaded(confirmed);
        assert!(!confirmed.is_paused());
        assert_eq!(confirmed.preview_cutoffs(), Some((Some(0), None)));

        // Load failure: paused fail-closed, no derivable cutoffs, concrete error kept.
        let failed = QueueGateDiskState::LoadFailed("invalid JSON in gate".to_string());
        assert!(failed.is_paused());
        assert_eq!(failed.as_str(), "load_failed");
        assert_eq!(failed.preview_cutoffs(), None);
        assert_eq!(failed.load_error(), Some("invalid JSON in gate"));
        assert!(failed.record().is_none());
    }

    #[test]
    fn queue_gate_disk_state_load_readonly_never_swallows_errors() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path();
        let uid = crate::paths::effective_uid();
        assert_eq!(
            QueueGateDiskState::load_readonly(dir, uid),
            QueueGateDiskState::Missing
        );
        let gate = QueueResumeGateStore::path_in(dir);
        std::fs::write(&gate, "{corrupt").unwrap();
        #[cfg(windows)]
        patmat::sys_windows::apply_owner_only_dacl(&gate).unwrap();
        let st = QueueGateDiskState::load_readonly(dir, uid);
        assert!(st.is_paused());
        assert!(st.load_error().unwrap().contains("invalid JSON"));
        std::fs::write(
            &gate,
            serde_json::to_string(&fix29_gate(Some(0), Some(0), Some(0))).unwrap(),
        )
        .unwrap();
        #[cfg(windows)]
        patmat::sys_windows::apply_owner_only_dacl(&gate).unwrap();
        let st = QueueGateDiskState::load_readonly(dir, uid);
        assert_eq!(st.as_str(), "loaded");
        assert!(!st.is_paused());
    }

    #[test]
    fn queue_gate_remediation_classifies_load_and_persist_failures() {
        let dir = std::path::Path::new("/state");
        for (reason, needle) in [
            ("refusing symlinked state file x", "symlink"),
            ("x is owned by uid 1, expected 2", "ownership"),
            ("x exceeds max size (262144 bytes)", "256 KiB"),
            (
                "invalid JSON in x: sequence cutoff must be non-negative (>= 0), got -1",
                "negative sequence cutoff",
            ),
            ("invalid JSON in x: key must be a string", "corrupted"),
            ("failed to read x: Permission denied", "chmod 600"),
        ] {
            let text = queue_gate_load_failed_remediation(dir, reason);
            assert!(text.contains(needle), "{reason} -> {text}");
            assert!(text.contains("fail-closed"));
        }

        let load_err = PatmatError::new(
            ErrorCode::DaemonUnavailable,
            "queue-resume-gate.json failed to load (fail-closed): invalid JSON in x",
        );
        let out = with_queue_gate_remediation(load_err, dir, false);
        assert!(out.next_step.unwrap().contains("corrupted"));

        let persist_err = PatmatError::new(
            ErrorCode::DaemonUnavailable,
            "failed to create temp file /state/.queue-resume-gate.json.tmp.1: Permission denied",
        );
        let out = with_queue_gate_remediation(persist_err.clone(), dir, true);
        let next = out.next_step.unwrap();
        assert!(next.contains("could not be persisted") && !next.contains("unreadable"));
        assert!(
            with_queue_gate_remediation(persist_err, dir, false)
                .next_step
                .is_none()
        );
    }

    #[test]
    fn resume_queue_report_separates_historical_live_and_isolated_sections() {
        let res = DaemonResumeQueueResult {
            confirmed: false,
            already_resumed: false,
            confirmed_at_ms: None,
            confirmed_by: None,
            resumed_targets: vec!["t1".into()],
            resumed_queued_count: 1,
            resumed_queued_ids: vec!["q1".into()],
            excluded_revoked_count: 0,
            excluded_ended_count: 0,
            isolated_delivery_unknown_count: 1,
            isolated_delivery_unknown_ids: vec!["u1".into()],
            unknown_deliveries_remain_isolated: true,
            resumed_notification_count: 2,
            resumed_notification_seqs: vec![3, 4],
            resumed_notification_targets: vec!["t1".into()],
            excluded_ended_notification_count: 1,
            excluded_ended_notification_seqs: vec![5],
            paused_target_notification_count: 1,
            paused_target_notification_seqs: vec![6],
            queue_resume_gate: Some(fix29_gate(Some(10), Some(6), Some(4))),
        };
        let data = resume_queue_report_data(&res, "offline_readonly", true);
        assert_eq!(data["source"], "offline_readonly");
        assert_eq!(data["paused"], true);
        assert_eq!(data["queue_resume_gate_state"], "loaded");
        assert_eq!(data["historical_snapshot"]["pending_notification_count"], 4);
        assert_eq!(data["historical_snapshot"]["max_paused_queue_seq"], 10);
        assert_eq!(data["live_eligibility"]["resumed_notification_count"], 2);
        assert_eq!(
            data["live_eligibility"]["resumed_notification_seqs"],
            json!([3, 4])
        );
        assert_eq!(
            data["live_eligibility"]["excluded_ended_notification_seqs"],
            json!([5])
        );
        assert_eq!(
            data["live_eligibility"]["paused_target_notification_seqs"],
            json!([6])
        );
        assert_eq!(data["isolated_delivery_unknown"]["ids"], json!(["u1"]));
        // Wire-compatible typed fields are preserved at the top level.
        assert_eq!(data["resumed_notification_count"], 2);
        assert_eq!(data["already_resumed"], false);

        let text = resume_queue_breakdown_lines(&res).join("\n");
        assert!(text.contains("historical snapshot (captured when gate was armed): queued=0"));
        assert!(text.contains("pending_notifications=4"));
        assert!(text.contains("live eligibility (this run): queued=1 notifications=2 targets=1"));
        assert!(text.contains("notification seqs   : 3, 4"));
        assert!(text.contains("paused-target notifications: 1 [6]"));
        assert!(text.contains("isolated delivery_unknown: 1 [u1]"));
    }

    #[test]
    fn daemon_stop_wait_timeout_covers_full_q7_60s_drain_window() {
        assert!(
            DAEMON_STOP_WAIT_TIMEOUT >= Duration::from_secs(65),
            "MF-16 / Q7: daemon stop/restart wait must exceed 60s drain window"
        );
    }

    #[test]
    fn daemon_stop_parses_restart_handoff_and_rejects_invalid_reasons() {
        assert_eq!(
            parse_daemon_stop_args(&[]),
            Ok(DaemonStopParseOutcome::Run {
                as_json: false,
                reason: DaemonStopReason::ManualStop,
            })
        );
        assert_eq!(
            parse_daemon_stop_args(
                &["--reason".into(), "restart-handoff".into(), "--json".into(),]
            ),
            Ok(DaemonStopParseOutcome::Run {
                as_json: true,
                reason: DaemonStopReason::RestartHandoff,
            })
        );
        assert_eq!(
            parse_daemon_stop_args(&["--reason=manual-stop".into()]),
            Ok(DaemonStopParseOutcome::Run {
                as_json: false,
                reason: DaemonStopReason::ManualStop,
            })
        );
        assert!(parse_daemon_stop_args(&["--reason".into()]).is_err());
        assert!(parse_daemon_stop_args(&["--reason".into(), "bogus".into()]).is_err());
        assert!(parse_daemon_stop_args(&["--reason".into(), "signal".into()]).is_err());
    }

    #[test]
    fn f13_legacy_transitional_mcp_subcommands_are_rejected_in_formal_builds() {
        for subcmd in [
            "mcp-tools",
            "mcp-who",
            "mcp-card",
            "mcp-ask",
            "mcp-reply",
            "mcp-tell",
            "mcp-spawn",
            "mcp-dismiss",
            "mcp-doctor",
            "mcp-log",
        ] {
            let code = run(&[subcmd.to_string()]);
            assert_eq!(
                code, 2,
                "transitional subcommand `{subcmd}` must be rejected with exit 2 (usage)"
            );
        }
    }

    #[test]
    fn f9_durable_ask_lookup_args_respects_exit_codes_and_never_fabricates_data() {
        // Pre-persistence `blocked` (exit 6, no request_id/operation_id) -> None.
        let pre_blocked = PatmatError::new(ErrorCode::Blocked, "target is blocked")
            .with_stage("delivery")
            .with_delivery(DeliveryCertainty::Failed)
            .normalized();
        assert!(durable_ask_lookup_args(&pre_blocked).is_none());

        // Post-persistence `blocked` (exit 6, request_id + operation_id) -> lookup by id, wait 0.
        let post_blocked = PatmatError::new(ErrorCode::Blocked, "target blocked on send")
            .with_request_id("web-0123456789abcdef0123456789abcdef")
            .with_operation_id("op_0123456789abcdef0123456789abcdef")
            .normalized();
        let args = durable_ask_lookup_args(&post_blocked).expect("expected lookup args");
        assert_eq!(
            args.id.as_deref(),
            Some("web-0123456789abcdef0123456789abcdef")
        );
        assert_eq!(args.operation_id, None);
        assert_eq!(args.wait_seconds, 0);

        // `operation_unknown` (exit 7, operation_id only) -> lookup by operation_id, wait 0.
        let op_unknown = PatmatError::new(ErrorCode::OperationUnknown, "ipc dropped")
            .with_operation_id("op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .normalized();
        let args = durable_ask_lookup_args(&op_unknown).expect("expected op lookup args");
        assert_eq!(args.id, None);
        assert_eq!(
            args.operation_id.as_deref(),
            Some("op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(args.wait_seconds, 0);

        // Non-6/7 error (e.g. exit 10 store_failure with request_id) -> None.
        let store_err = PatmatError::new(ErrorCode::StoreFailure, "disk full")
            .with_request_id("web-0123456789abcdef0123456789abcdef")
            .normalized();
        assert!(durable_ask_lookup_args(&store_err).is_none());
    }

    #[test]
    fn f9_enrich_wait_error_for_known_ask_fills_missing_context_without_overwriting_daemon_fields()
    {
        let record = RequestRecord {
            id: "web-0123456789abcdef0123456789abcdef".into(),
            operation_id: "op_0123456789abcdef0123456789abcdef".into(),
            from: AskFromInfo {
                from_type: "agent".into(),
                id: "i_from".into(),
                connection_id: None,
                conversation_id: None,
                address: "web@w1:p1".into(),
                pane_id: Some("w1:p1".into()),
                session_id: Some("ws_1".into()),
            },
            to: AskToInfo {
                instance_id: "i_to".into(),
                host: HostKind::Herdr,
                session_id: "ws_1".into(),
                pane_id: "w1:p2".into(),
                address: "db@w1:p2".into(),
            },
            subject: "Check".into(),
            subject_source: SubjectSource::Explicit,
            created_at: 1000,
            delivery: "delivered".into(),
            execution: "unknown".into(),
            answer: "pending".into(),
            acceptance: "unverified".into(),
            reply: None,
            notification: None,
            timed_out: false,
            turn: None,
            turn_state: None,
            terminal_outcome: None,
            result_status: None,
            queue_state: None,
            defer_reason: None,
            last_attempt_at: None,
            target_paused_reason: None,
            replaced_by: None,
            cancel_reason: None,
            task_kind: None,
            result_mode: None,
            result_source: None,
            result_availability: None,
            auto_result: None,
            discrepancy: None,
            parent_instance_id: None,
            elapsed_ms: None,
            completed_at: None,
            notification_suppressed: None,
            delivery_resolution: None,
            batch: None,
            retry_of_id: None,
        };

        // Raw IPC error gets full correlation, target, host, delivery, and concrete recovery hint.
        let ipc = PatmatError::new(ErrorCode::IpcError, "daemon closed socket").with_stage("ipc");
        let enriched = enrich_wait_error_for_known_ask(ipc, &record);
        assert_eq!(enriched.code, ErrorCode::IpcError);
        assert_eq!(enriched.stage.as_deref(), Some("ipc"));
        assert_eq!(enriched.host.as_deref(), Some("herdr"));
        assert_eq!(enriched.target.as_deref(), Some("db@w1:p2"));
        assert_eq!(enriched.request_id(), Some(record.id.as_str()));
        assert_eq!(enriched.operation_id(), Some(record.operation_id.as_str()));
        assert_eq!(enriched.delivery, Some(DeliveryCertainty::Delivered));
        assert!(
            enriched
                .next_step
                .as_deref()
                .unwrap()
                .contains(&format!("patmat result {}", record.id))
        );

        // DaemonStopping keeps its own stage/next_step while filling missing operation_id/target/delivery.
        let stopping = PatmatError::new(ErrorCode::DaemonStopping, "daemon stopping")
            .with_stage("daemon")
            .with_host("herdr")
            .with_request_id(&record.id)
            .with_next_step("custom stop hint");
        let enriched_stop = enrich_wait_error_for_known_ask(stopping, &record);
        assert_eq!(enriched_stop.stage.as_deref(), Some("daemon"));
        assert_eq!(enriched_stop.next_step.as_deref(), Some("custom stop hint"));
        assert_eq!(enriched_stop.target.as_deref(), Some("db@w1:p2"));
        assert_eq!(
            enriched_stop.operation_id(),
            Some(record.operation_id.as_str())
        );
        assert_eq!(enriched_stop.delivery, Some(DeliveryCertainty::Delivered));
    }

    #[test]
    fn body_only_flag_parsing_enforces_mutual_exclusion_and_wait_requirements() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        // `result --body-only` works; `--body-only --json` fails with exit 2.
        let (req, mode) =
            parse_cli_result(&s(&["web-0123456789abcdef0123456789abcdef", "--body-only"]))
                .unwrap()
                .unwrap();
        assert_eq!(mode, ResultOutputMode::BodyOnly);
        assert_eq!(req.wait_seconds, 0);

        let err = parse_cli_result(&s(&[
            "web-0123456789abcdef0123456789abcdef",
            "--body-only",
            "--json",
        ]))
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::Usage);
        assert_eq!(err.exit_code, 2);

        // `spawn --body-only` requires `--wait > 0` and rejects `--json`.
        let err = parse_cli_spawn(&s(&["codex", "--body-only"])).unwrap_err();
        assert_eq!(err.code, ErrorCode::Usage);
        assert_eq!(err.exit_code, 2);

        let err = parse_cli_spawn(&s(&["codex", "--wait", "0", "--body-only"])).unwrap_err();
        assert_eq!(err.code, ErrorCode::Usage);
        assert_eq!(err.exit_code, 2);

        let err =
            parse_cli_spawn(&s(&["codex", "--wait", "30", "--body-only", "--json"])).unwrap_err();
        assert_eq!(err.code, ErrorCode::Usage);
        assert_eq!(err.exit_code, 2);

        let (spec, wait, mode) = parse_cli_spawn(&s(&[
            "codex",
            "--wait",
            "45",
            "--body-only",
            "--",
            "--model",
            "x",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(spec.kind, "codex");
        assert_eq!(wait, 45);
        assert_eq!(mode, ResultOutputMode::BodyOnly);
        assert_eq!(spec.args, vec!["--model", "x"]);

        // `want_json_flag` MUST stop at `--` so child CLI args never spoof `--json` or suppress it.
        assert!(!want_json_flag(&s(&[
            "claude",
            "--bad-flag",
            "--",
            "--json"
        ])));
        assert!(want_json_flag(&s(&[
            "claude",
            "--json",
            "--bad-flag",
            "--",
            "--body-only"
        ])));
        assert!(!want_json_flag(&s(&[
            "claude",
            "--json",
            "--body-only",
            "--",
            "x"
        ])));
    }

    #[test]
    fn resolve_body_only_result_handles_answered_refusal_pending_expired_and_empty() {
        use patmat_proto::ReplyInfo;

        let base_record = |answer: &str, reply: Option<ReplyInfo>| RequestRecord {
            id: "web-0123456789abcdef0123456789abcdef".into(),
            operation_id: "op_0123456789abcdef0123456789abcdef".into(),
            from: AskFromInfo {
                from_type: "agent".into(),
                id: "i_from".into(),
                connection_id: None,
                conversation_id: None,
                address: "web@w1:p1".into(),
                pane_id: Some("w1:p1".into()),
                session_id: Some("ws_1".into()),
            },
            to: AskToInfo {
                instance_id: "i_to".into(),
                host: HostKind::Herdr,
                session_id: "ws_1".into(),
                pane_id: "w1:p2".into(),
                address: "db@w1:p2".into(),
            },
            subject: "Check".into(),
            subject_source: SubjectSource::Explicit,
            created_at: 1000,
            delivery: "delivered".into(),
            execution: "started".into(),
            answer: answer.into(),
            acceptance: "unverified".into(),
            reply,
            notification: None,
            timed_out: false,
            turn: None,
            turn_state: None,
            terminal_outcome: None,
            result_status: None,
            queue_state: None,
            defer_reason: None,
            last_attempt_at: None,
            target_paused_reason: None,
            replaced_by: None,
            cancel_reason: None,
            task_kind: None,
            result_mode: None,
            result_source: None,
            result_availability: None,
            auto_result: None,
            discrepancy: None,
            parent_instance_id: None,
            elapsed_ms: None,
            completed_at: None,
            notification_suppressed: None,
            delivery_resolution: None,
            batch: None,
            retry_of_id: None,
        };

        // Pending -> no_reply (exit 14, waitable, retry_safe=true)
        let pending = GetResultResult {
            record: base_record("pending", None),
            error: None,
        };
        let err = resolve_body_only_result(&pending).unwrap_err();
        assert_eq!(err.code, ErrorCode::NoReply);
        assert_eq!(err.exit_code, 14);
        assert_eq!(err.recovery, ErrorRecovery::Waitable);
        assert!(err.retry_safe);

        // Expired -> no_reply (exit 14, terminal, retry_safe=false)
        let expired = GetResultResult {
            record: base_record("expired", None),
            error: None,
        };
        let err = resolve_body_only_result(&expired).unwrap_err();
        assert_eq!(err.code, ErrorCode::NoReply);
        assert_eq!(err.exit_code, 14);
        assert_eq!(err.recovery, ErrorRecovery::Terminal);
        assert!(!err.retry_safe);

        // Whitespace-only reply -> empty_reply (exit 14, terminal, retry_safe=false)
        let empty = GetResultResult {
            record: base_record(
                "answered",
                Some(ReplyInfo {
                    kind: "answer".into(),
                    by_instance_id: "i_to".into(),
                    by_address: "db@w1:p2".into(),
                    body: "  \n\t ".into(),
                    saved_at: 2000,
                }),
            ),
            error: None,
        };
        let err = resolve_body_only_result(&empty).unwrap_err();
        assert_eq!(err.code, ErrorCode::EmptyReply);
        assert_eq!(err.exit_code, 14);
        assert_eq!(err.recovery, ErrorRecovery::Terminal);
        assert!(!err.retry_safe);

        // Normal answer -> pure body, no stderr notice
        let ok = GetResultResult {
            record: base_record(
                "answered",
                Some(ReplyInfo {
                    kind: "answer".into(),
                    by_instance_id: "i_to".into(),
                    by_address: "db@w1:p2".into(),
                    body: "第一行\n第二行".into(),
                    saved_at: 2000,
                }),
            ),
            error: None,
        };
        let (body, notice) = resolve_body_only_result(&ok).unwrap();
        assert_eq!(body, "第一行\n第二行");
        assert!(notice.is_none());

        // Refusal -> pure body + stderr notice
        let refusal = GetResultResult {
            record: base_record(
                "refused",
                Some(ReplyInfo {
                    kind: "refusal".into(),
                    by_instance_id: "i_to".into(),
                    by_address: "db@w1:p2".into(),
                    body: "Cannot touch prod DB".into(),
                    saved_at: 2000,
                }),
            ),
            error: None,
        };
        let (body, notice) = resolve_body_only_result(&refusal).unwrap();
        assert_eq!(body, "Cannot touch prod DB");
        assert!(notice.as_deref().unwrap().contains("refusal"));

        // Auto-result refusal with non-empty body -> pure body + stderr refusal notice
        let mut auto_refusal_rec = base_record("answered", None);
        auto_refusal_rec.result_status = Some("refused".into());
        auto_refusal_rec.result_availability = Some("refused".into());
        auto_refusal_rec.auto_result = Some(patmat_proto::AutoResultInfo {
            kind: "refused".into(),
            source: Some("claude_project_jsonl".into()),
            body: Some("I cannot modify production secrets.".into()),
            saved_at: 2100,
            session_id: Some("sess-ref".into()),
            turn_id: Some("msg_ref".into()),
            duration_ms: Some(120),
        });
        let auto_refusal = GetResultResult {
            record: auto_refusal_rec,
            error: None,
        };
        let (body, notice) = resolve_body_only_result(&auto_refusal).unwrap();
        assert_eq!(body, "I cannot modify production secrets.");
        assert_eq!(
            notice.as_deref(),
            Some(
                "patmat: notice: request web-0123456789abcdef0123456789abcdef received a refusal auto-result."
            )
        );

        // Auto-result refusal with None or whitespace-only body -> EmptyReply (exit 14, stage="result")
        for empty_body in [None, Some("  \n\t ".to_string())] {
            let mut empty_refusal_rec = base_record("answered", None);
            empty_refusal_rec.result_status = Some("refused".into());
            empty_refusal_rec.result_availability = Some("refused".into());
            empty_refusal_rec.auto_result = Some(patmat_proto::AutoResultInfo {
                kind: "refused".into(),
                source: Some("claude_project_jsonl".into()),
                body: empty_body,
                saved_at: 2200,
                session_id: Some("sess-ref".into()),
                turn_id: Some("msg_ref_empty".into()),
                duration_ms: Some(90),
            });
            let empty_refusal = GetResultResult {
                record: empty_refusal_rec,
                error: None,
            };
            let err = resolve_body_only_result(&empty_refusal).unwrap_err();
            assert_eq!(err.code, ErrorCode::EmptyReply);
            assert_eq!(err.exit_code, 14);
            assert_eq!(err.stage.as_deref(), Some("result"));
            assert_eq!(
                err.message,
                "Request web-0123456789abcdef0123456789abcdef received an empty refusal auto-result."
            );
            assert_eq!(err.recovery, ErrorRecovery::Terminal);
            assert!(!err.retry_safe);
        }
    }

    #[test]
    fn parse_cli_presets_and_spawn_preset_flags() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        // `presets` flag combinations
        let (sc, val, js) = parse_cli_presets(&s(&[])).unwrap().unwrap();
        assert_eq!((sc, val, js), (PresetScopeFilter::All, false, false));

        let (sc, val, js) = parse_cli_presets(&s(&["--scope", "sub", "--validate", "--json"]))
            .unwrap()
            .unwrap();
        assert_eq!((sc, val, js), (PresetScopeFilter::Sub, true, true));

        let (sc, _, _) = parse_cli_presets(&s(&["--scope=main"])).unwrap().unwrap();
        assert_eq!(sc, PresetScopeFilter::Main);

        assert_eq!(
            parse_cli_presets(&s(&["--scope", "bogus"]))
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            parse_cli_presets(&s(&["--scope", "sub", "--scope", "main"]))
                .unwrap_err()
                .code,
            ErrorCode::Usage
        );

        // `spawn --preset` works without `<kind>`, with `<kind>` before/after `--preset`, and with `--`
        let (spec, _, _) = parse_cli_spawn(&s(&["--preset", "review", "--", "-m", "o3"]))
            .unwrap()
            .unwrap();
        assert_eq!(spec.kind, "");
        assert_eq!(spec.preset.as_deref(), Some("review"));
        assert_eq!(spec.args, vec!["-m", "o3"]);

        let (spec, _, _) = parse_cli_spawn(&s(&["claude", "--preset=review", "--role", "audit"]))
            .unwrap()
            .unwrap();
        assert_eq!(spec.kind, "claude");
        assert_eq!(spec.preset.as_deref(), Some("review"));
        assert_eq!(spec.role.as_deref(), Some("audit"));

        assert_eq!(
            parse_cli_spawn(&s(&["--preset", "review", "--preset", "implement"]))
                .unwrap_err()
                .code,
            ErrorCode::Usage
        );
        assert_eq!(
            parse_cli_spawn(&s(&["--role", "orphan"])).unwrap_err().code,
            ErrorCode::Usage
        );

        // #27: spawn --prompt / --subject / --no-prompt & result --child / --turn parsing.
        let (spec, wait, _) = parse_cli_spawn(&s(&[
            "claude",
            "--prompt",
            "audit code",
            "-s",
            "Audit",
            "--wait",
            "15",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(spec.prompt.as_deref(), Some("audit code"));
        assert_eq!(spec.subject.as_deref(), Some("Audit"));
        assert!(!spec.no_prompt);
        assert_eq!(wait, 15);
        assert!(spec.requires_initial_prompt_cap());

        assert_eq!(
            parse_cli_spawn(&s(&["claude", "--no-prompt", "--prompt", "x"]))
                .unwrap_err()
                .code,
            ErrorCode::Usage
        );
        assert_eq!(
            parse_cli_spawn(&s(&["claude", "--no-prompt", "--wait", "5"]))
                .unwrap_err()
                .code,
            ErrorCode::Usage
        );

        let (res_args, _) = parse_cli_result(&s(&["--child", "reviewer", "--turn", "2", "--json"]))
            .unwrap()
            .unwrap();
        assert_eq!(res_args.child.as_deref(), Some("reviewer"));
        assert_eq!(res_args.turn, Some(2));
        assert!(res_args.requires_managed_turns_cap());

        assert_eq!(
            parse_cli_result(&s(&["--turn", "1"])).unwrap_err().code,
            ErrorCode::Usage
        );
        assert_eq!(
            parse_cli_result(&s(&["--child", "reviewer", "--turn", "0"]))
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            parse_cli_result(&s(&[
                "web-0123456789abcdef0123456789abcdef",
                "--child",
                "reviewer"
            ]))
            .unwrap_err()
            .code,
            ErrorCode::Usage
        );
    }

    #[test]
    fn subcommand_help_and_double_dash_separator_boundaries() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        // `--help` / `-h` before `--` returns Ok(None) (help requested)
        assert!(parse_cli_who("who", &s(&["--help"])).unwrap().is_none());
        assert!(parse_cli_who("find", &s(&["-h"])).unwrap().is_none());
        assert!(parse_cli_presets(&s(&["--help"])).unwrap().is_none());
        assert!(parse_cli_spawn(&s(&["--help"])).unwrap().is_none());
        assert!(parse_cli_dismiss(&s(&["--help"])).unwrap().is_none());
        assert!(parse_cli_peek(&s(&["--help"])).unwrap().is_none());
        assert!(parse_cli_peek(&s(&["-h"])).unwrap().is_none());
        assert!(parse_cli_steer(&s(&["--help"])).unwrap().is_none());
        assert!(parse_cli_steer(&s(&["-h"])).unwrap().is_none());
        assert!(parse_cli_stop(&s(&["--help"])).unwrap().is_none());
        assert!(parse_cli_stop(&s(&["-h"])).unwrap().is_none());
        assert!(parse_cli_result(&s(&["--help"])).unwrap().is_none());
        assert!(parse_cli_reply(&s(&["--help"])).unwrap().is_none());

        // `steer` and `stop` `--` end-of-options separator boundaries
        let (st_child, st_turn, st_body, st_json) =
            parse_cli_steer(&s(&["--turn", "2", "--", "worker", "--help"]))
                .unwrap()
                .unwrap();
        assert_eq!(st_child, "worker");
        assert_eq!(st_turn, Some(2));
        assert_eq!(st_body.as_deref(), Some("--help"));
        assert!(!st_json);

        let (sp_args, sp_json) = parse_cli_stop(&s(&["--turn", "1", "--", "-child-name"]))
            .unwrap()
            .unwrap();
        assert_eq!(sp_args.child, "-child-name");
        assert_eq!(sp_args.turn, Some(1));
        assert!(!sp_json);

        // `--` stops option parsing so `--help` after `--` is NOT treated as a help flag!
        let (who_after, as_json) = parse_cli_who("who", &s(&["--", "--help", "-x"]))
            .unwrap()
            .unwrap();
        assert!(!as_json);
        assert_eq!(who_after.query, vec!["--help", "-x"]);

        let (spawn_after, _, _) = parse_cli_spawn(&s(&["codex", "--", "--help"]))
            .unwrap()
            .unwrap();
        assert_eq!(spawn_after.kind, "codex");
        assert_eq!(spawn_after.args, vec!["--help"]);

        let (dismiss_after, _) = parse_cli_dismiss(&s(&["--", "-sub-agent"]))
            .unwrap()
            .unwrap();
        match dismiss_after {
            CliDismissTarget::Child(d) => assert_eq!(d.full_name, "-sub-agent"),
            CliDismissTarget::Reservation(_) => panic!("expected child dismiss target"),
        }
        let (dismiss_res, _) = parse_cli_dismiss(&s(&["--reservation", "res_abc", "--force"]))
            .unwrap()
            .unwrap();
        match dismiss_res {
            CliDismissTarget::Reservation(r) => {
                assert_eq!(r.reservation_id, "res_abc");
                assert!(r.force);
            }
            CliDismissTarget::Child(_) => panic!("expected reservation dismiss target"),
        }

        let (peek_after, peek_json) = parse_cli_peek(&s(&["--lines", "12", "--", "--help"]))
            .unwrap()
            .unwrap();
        assert!(!peek_json);
        assert_eq!(peek_after.child, "--help");
        assert_eq!(peek_after.lines, Some(12));

        // `answer --help` before `--` returns Ok(None); `--help` after `--` is positional `<child>`.
        assert!(parse_cli_answer(&s(&["--help"])).unwrap().is_none());
        assert!(parse_cli_answer(&s(&["-h"])).unwrap().is_none());
        let (ans_after, ans_json) = parse_cli_answer(&s(&[
            "--prompt-id",
            "prm_0123456789abcdef0123456789abcdef",
            "--choice",
            "Y",
            "--json",
            "--",
            "--help",
        ]))
        .unwrap()
        .unwrap();
        assert!(ans_json);
        assert_eq!(ans_after.child, "--help");
        assert_eq!(ans_after.choice, "yes");
        // `--keys` rejected cleanly; invalid `--choice` never echoes canary.
        assert_eq!(
            parse_cli_answer(&s(&[
                "worker",
                "--prompt-id",
                "prm_0123456789abcdef0123456789abcdef",
                "--keys",
                "enter"
            ]))
            .unwrap_err()
            .code,
            ErrorCode::Usage
        );
        let bad_choice_err = parse_cli_answer(&s(&[
            "worker",
            "--prompt-id",
            "prm_0123456789abcdef0123456789abcdef",
            "--choice",
            "CANARY_CLI_BAD_CHOICE",
        ]))
        .unwrap_err();
        assert_eq!(bad_choice_err.code, ErrorCode::InvalidArgument);
        assert!(!bad_choice_err.message.contains("CANARY_CLI_BAD_CHOICE"));

        // `--text` / `--text=...` forbidden without echoing canary; `--choice` + `--text-stdin` rejected.
        let bad_text_flag = parse_cli_answer(&s(&[
            "worker",
            "--prompt-id",
            "prm_0123456789abcdef0123456789abcdef",
            "--text=CANARY_CLI_TEXT_FLAG",
        ]))
        .unwrap_err();
        assert_eq!(bad_text_flag.code, ErrorCode::Usage);
        assert!(!bad_text_flag.message.contains("CANARY_CLI_TEXT_FLAG"));
        assert_eq!(
            parse_cli_answer(&s(&[
                "worker",
                "--prompt-id",
                "prm_0123456789abcdef0123456789abcdef",
                "--choice",
                "1",
                "--text-stdin",
            ]))
            .unwrap_err()
            .code,
            ErrorCode::Usage
        );
        let text_spec = parse_cli_answer_spec(&s(&[
            "worker",
            "--prompt-id",
            "prm_0123456789abcdef0123456789abcdef",
            "--text-stdin",
            "--json",
        ]))
        .unwrap()
        .unwrap();
        assert!(text_spec.text_stdin);
        assert!(text_spec.choice.is_none());
        assert!(text_spec.as_json);

        // Bounded `--text-stdin` reader: allows one trailing LF/CRLF, rejects empty, multiline,
        // control/ANSI, U+2028/U+2029, invalid UTF-8, and oversized/unbounded streams without echoing.
        assert_eq!(
            read_restricted_prompt_text_from_reader(
                std::io::Cursor::new(b"focus on auth.rs\n"),
                "answer",
            )
            .unwrap(),
            "focus on auth.rs"
        );
        assert_eq!(
            read_restricted_prompt_text_from_reader(
                std::io::Cursor::new(b"focus on auth.rs\r\n"),
                "answer",
            )
            .unwrap(),
            "focus on auth.rs"
        );
        assert_eq!(
            read_restricted_prompt_text_from_reader(
                std::io::Cursor::new(format!("{}\r\n", "a".repeat(200)).into_bytes()),
                "answer",
            )
            .unwrap()
            .len(),
            200
        );
        let canary = "CANARY_BOUNDED_STDIN_SECRET";
        for bad_bytes in [
            b"".to_vec(),
            b"   \n".to_vec(),
            format!("{canary}\nsecond-line\n").into_bytes(),
            format!("{canary}\n\n").into_bytes(),
            format!("{canary}\x1b[31mred\x1b[0m\n").into_bytes(),
            format!("{canary}\u{2028}sep\n").into_bytes(),
            format!("{canary}\u{2029}sep\n").into_bytes(),
            format!("{canary}{}\n", "x".repeat(200)).into_bytes(),
            vec![0xff, 0xfe, b'x'],
        ] {
            let err =
                read_restricted_prompt_text_from_reader(std::io::Cursor::new(bad_bytes), "answer")
                    .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument);
            assert!(
                !err.message.contains(canary),
                "bounded stdin error MUST NEVER echo rejected text"
            );
        }
        // Infinite reader MUST stop after bounded prefix (never OOM / hang).
        let infinite_err =
            read_restricted_prompt_text_from_reader(std::io::repeat(b'z'), "answer").unwrap_err();
        assert_eq!(infinite_err.code, ErrorCode::InvalidArgument);

        let (result_after, _) =
            parse_cli_result(&s(&["--", "web-0123456789abcdef0123456789abcdef"]))
                .unwrap()
                .unwrap();
        assert_eq!(
            result_after.id.as_deref(),
            Some("web-0123456789abcdef0123456789abcdef")
        );

        let (to, re, refuse, _) =
            parse_cli_reply(&s(&["--", "web-0123456789abcdef0123456789abcdef"]))
                .unwrap()
                .unwrap();
        assert_eq!(to, None);
        assert_eq!(re, "web-0123456789abcdef0123456789abcdef");
        assert!(!refuse);

        // `presets --` rejects unexpected positional after `--`
        assert_eq!(
            parse_cli_presets(&s(&["--", "--help"])).unwrap_err().code,
            ErrorCode::Usage
        );
    }
}
