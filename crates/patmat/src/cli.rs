//! CLI subcommand dispatch for `patmat-rs`:
//! - `who [--json]` (daemon-backed, zero direct-host fallback)
//! - `daemon run | status [--json] | stop | restart`
//! - `mcp-tools` (prints the shared Rust ordinary MCP tool registry JSON for the Bash MCP bridge
//!   and contract tests; board #25 Q2)
//! - `mcp-who [--json] [--thread-id <id>]` (daemon-backed `who` with `client_kind=mcp`, returning
//!   one structured Q20 envelope on stdout so the Bash MCP bridge never scrapes English text;
//!   board #25 Q2)
//! - `mcp-log --direction <in|out> --method <name> [--error-code <code>] [--byte-count <n>]`
//!   (writes a Q10 redacted entry to `$PATMAT_MCP_LOG`)
//! - `version`

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::select_entry;
use patmat_core::ids::{IdKind, format_id, is_id, validate_opaque_id};
use patmat_core::roster::render_who_lines;
use patmat_proto::{
    AskArgs, AskResult, CardArgs, CardResult, ClientKind, DismissArgs, DismissResult,
    GetResultArgs, GetResultResult, MAX_WAIT_SECONDS, OrdinaryParams, ReplyArgs, ReplyResult,
    SpawnArgs, SpawnResult, TellArgs, TellResult, WhoArgs, WhoResult, ordinary_mcp_tools,
};
use serde_json::{Value, json};

use crate::client::{CancelToken, CancellableCall, DaemonClient, wait_for_daemon_lock_release};
use crate::daemon;
use crate::doctor::{DoctorOptions, run_doctor};
use crate::mcp::{McpMode, run_stdio as run_mcp_stdio};
use crate::paths::RuntimePaths;
use crate::sys::{RedactedLogEntry, append_redacted_log, random_16};

const CARD_IPC_TIMEOUT: Duration = Duration::from_secs(15);
const ASK_IPC_TIMEOUT: Duration = Duration::from_secs(45);
const REPLY_IPC_TIMEOUT: Duration = Duration::from_secs(45);
const TELL_IPC_TIMEOUT: Duration = Duration::from_secs(45);
const SPAWN_IPC_TIMEOUT: Duration = Duration::from_secs(65);
const DISMISS_IPC_TIMEOUT: Duration = Duration::from_secs(20);
const RESULT_IPC_HEADROOM_SECS: u64 = 5;
/// Q7 / MF-16: Allow the full 60s daemon graceful shutdown drain window plus teardown margin.
const DAEMON_STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(65);

fn want_json_flag(args: &[String]) -> bool {
    args.iter().any(|a| a == "--json")
}

static CLI_INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_cli_sigint(_sig: libc::c_int) {
    CLI_INTERRUPTED.store(true, Ordering::SeqCst);
}

/// Install a `SIGINT` handler WITHOUT `SA_RESTART` so blocking IPC reads wake immediately on
/// Ctrl-C and exit with code 130 (rulings Q16, Q20).
fn install_cli_wait_sigint() {
    CLI_INTERRUPTED.store(false, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_cli_sigint as *const () as usize;
        libc::sigemptyset(&raw mut sa.sa_mask);
        sa.sa_flags = 0; // Explicitly omit SA_RESTART so read() returns EINTR immediately.
        libc::sigaction(libc::SIGINT, &raw const sa, std::ptr::null_mut());
    }
}

fn cli_interrupted() -> bool {
    CLI_INTERRUPTED.load(Ordering::SeqCst)
}

pub fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "patmat-rs requires a subcommand (who, card, ask, reply, result, tell, spawn, dismiss, manage, daemon, doctor, selftest, mcp, version)",
        )
        .normalized();
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    match args[0].as_str() {
        "who" => run_who(&args[1..]),
        "card" => run_card(&args[1..]),
        "ask" => run_ask(&args[1..]),
        "reply" => run_reply(&args[1..]),
        "result" => run_result(&args[1..]),
        "tell" => run_tell(&args[1..]),
        "spawn" => run_spawn(&args[1..]),
        "dismiss" => run_dismiss(&args[1..]),
        "manage" => crate::manage::run_manage(&args[1..]),
        "daemon" => run_daemon(&args[1..]),
        "doctor" => run_doctor_cli(&args[1..]),
        "selftest" => crate::selftest::run_selftest_cli(&args[1..]),
        "dsh-bridge" => crate::daemon::dsh::run_dsh_bridge_cli(&args[1..]),
        "mcp" => run_mcp(&args[1..]),
        "mcp-tools" => {
            println!(
                "{}",
                serde_json::to_string(&ordinary_mcp_tools()).unwrap_or_else(|_| "[]".into())
            );
            0
        }
        "mcp-who" => run_mcp_who(&args[1..]),
        "mcp-card" => run_mcp_card(&args[1..]),
        "mcp-ask" => run_mcp_ask(&args[1..]),
        "mcp-reply" => run_mcp_reply(&args[1..]),
        "mcp-tell" => run_mcp_tell(&args[1..]),
        "mcp-spawn" => run_mcp_spawn(&args[1..]),
        "mcp-dismiss" => run_mcp_dismiss(&args[1..]),
        "mcp-doctor" => run_mcp_doctor(&args[1..]),
        "mcp-log" => run_mcp_log(&args[1..]),
        "version" | "-v" | "-V" | "--version" => {
            println!("patmat {VERSION}");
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

pub(crate) fn fetch_who(
    client_kind: ClientKind,
    thread_override: Option<String>,
) -> Result<WhoResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, client_kind)?;
    let params = OrdinaryParams {
        operation_id: None,
        caller: claims,
        args: WhoArgs {},
    };
    client.call("who", &params)
}

pub(crate) fn format_who_output(res: &WhoResult, as_json: bool) -> String {
    if as_json {
        serde_json::to_string_pretty(&res.agents).unwrap_or_else(|_| "[]".into())
    } else {
        let home = std::env::var("HOME").unwrap_or_default();
        render_who_lines(&res.agents, res.me.as_deref(), &home).join("\n")
    }
}

fn run_who(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            other => {
                let err =
                    PatmatError::new(ErrorCode::Usage, format!("who: unknown argument {other}"));
                print_daemon_err(&err, want_json);
                return err.exit_code;
            }
        }
    }

    match fetch_who(ClientKind::Cli, None) {
        Ok(res) => {
            let text = format_who_output(&res, as_json);
            if !text.is_empty() || as_json {
                println!("{text}");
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
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            "--no-start" => no_start = true,
            other => {
                let err = PatmatError::new(
                    ErrorCode::Usage,
                    format!("doctor: unknown argument {other}"),
                );
                print_daemon_err(&err, want_json);
                return err.exit_code;
            }
        }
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

/// Bridge helper for `scripts/patmat mcp` `tools/call doctor` (rulings Q20, Q26):
/// Uses the exact same layered diagnostic engine, text renderer, and JSON envelope as CLI `doctor`.
fn run_mcp_doctor(args: &[String]) -> i32 {
    let mut no_start = false;
    let mut thread_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--no-start" => {
                no_start = true;
                i += 1;
            }
            "--thread-id" => {
                if i + 1 < args.len() {
                    if !args[i + 1].is_empty() {
                        thread_override = Some(args[i + 1].clone());
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            other => {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("doctor: unknown argument {other}"),
                )
                .normalized();
                emit_mcp_error(&err);
                return err.exit_code;
            }
        }
    }

    let report = run_doctor(&DoctorOptions {
        no_start,
        thread_override,
        client_kind: Some(ClientKind::Mcp),
    });
    let out = json!({
        "text": report.render_text(),
        "isError": report.has_failures(),
        "structuredContent": report.to_json_envelope(),
    });
    println!("{}", serde_json::to_string(&out).unwrap_or_default());
    report.exit_code()
}

/// Bridge helper for `scripts/patmat mcp` `tools/call who` (board #25 Q2):
/// Connects with `client_kind = mcp`, passes per-call `_meta` thread ID without caching, and
/// emits a single JSON document `{text, isError, structuredContent}` on stdout so the Bash MCP
/// bridge never reconstructs structured errors by scraping English CLI text.
fn run_mcp_who(args: &[String]) -> i32 {
    let mut as_json = false;
    let mut thread_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--thread-id" => {
                if i + 1 < args.len() {
                    if !args[i + 1].is_empty() {
                        thread_override = Some(args[i + 1].clone());
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("who: unknown argument {}", args[i]),
                );
                emit_mcp_error(&err);
                return err.exit_code;
            }
        }
    }

    match fetch_who(ClientKind::Mcp, thread_override) {
        Ok(res) => {
            let text = format_who_output(&res, as_json);
            let structured = json!({
                "ok": true,
                "data": {
                    "agents": res.agents,
                    "me": res.me,
                    "session": res.session,
                },
                "warnings": [],
            });
            let out = json!({
                "text": text,
                "isError": false,
                "structuredContent": structured,
            });
            println!("{}", serde_json::to_string(&out).unwrap_or_default());
            0
        }
        Err(err) => {
            emit_mcp_error(&err);
            err.exit_code
        }
    }
}

fn emit_mcp_error(err: &PatmatError) {
    let err = err.clone().normalized();
    let structured = json!({
        "ok": false,
        "error": err,
    });
    let out = json!({
        "text": err.cli_text(),
        "isError": true,
        "structuredContent": structured,
    });
    println!("{}", serde_json::to_string(&out).unwrap_or_default());
}

pub(crate) fn call_spawn(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: SpawnArgs,
) -> Result<SpawnResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, client_kind)?;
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

pub(crate) fn call_dismiss(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: DismissArgs,
) -> Result<DismissResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, client_kind)?;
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

fn parse_cli_spawn(args: &[String]) -> Result<(SpawnArgs, bool), PatmatError> {
    if args.is_empty() {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat spawn <kind> [--name NAME] [--full-name N] [--cwd DIR] [--role TEXT] [-- CLI args...]",
        ));
    }
    let kind = args[0].clone();
    if kind.is_empty() || kind.starts_with('-') {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat spawn <kind> [--name NAME] [--full-name N] [--cwd DIR] [--role TEXT] [-- CLI args...]",
        ));
    }
    let mut spec = SpawnArgs {
        kind,
        ..SpawnArgs::default()
    };
    let mut as_json = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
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
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--" => {
                spec.args = args[i + 1..].to_vec();
                break;
            }
            other => {
                return Err(PatmatError::new(
                    ErrorCode::Usage,
                    format!("spawn: unknown argument {other}"),
                ));
            }
        }
    }
    Ok((spec, as_json))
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
    let (spec, as_json) = match parse_cli_spawn(args) {
        Ok(v) => v,
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };
    match call_spawn(ClientKind::Cli, None, spec) {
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

fn parse_cli_dismiss(args: &[String]) -> Result<(DismissArgs, bool), PatmatError> {
    let mut target: Option<String> = None;
    let mut force = false;
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--force" => force = true,
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                return Err(PatmatError::new(
                    ErrorCode::Usage,
                    format!("dismiss: unknown argument {other}"),
                ));
            }
            pos => {
                if target.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        format!("dismiss: unexpected argument {pos}"),
                    ));
                }
                target = Some(pos.to_string());
            }
        }
    }
    let Some(full_name) = target.filter(|s| !s.is_empty()) else {
        return Err(PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat dismiss <full name> [--force]",
        ));
    };
    Ok((DismissArgs { full_name, force }, as_json))
}

fn run_dismiss(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let (spec, as_json) = match parse_cli_dismiss(args) {
        Ok(v) => v,
        Err(err) => {
            print_daemon_err(&err, want_json);
            return err.exit_code;
        }
    };
    match call_dismiss(ClientKind::Cli, None, spec) {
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

fn parse_mcp_thread_flag(args: &[String]) -> Result<Option<String>, PatmatError> {
    let mut thread_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--thread-id" => {
                if i + 1 < args.len() {
                    if !args[i + 1].is_empty() {
                        thread_override = Some(args[i + 1].clone());
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            other => {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("unknown mcp helper argument: {other}"),
                ));
            }
        }
    }
    Ok(thread_override)
}

fn read_mcp_arguments_from_stdin() -> Result<serde_json::Map<String, Value>, PatmatError> {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf).map_err(|e| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("failed to read MCP arguments: {e}"),
        )
        .with_stage("mcp")
    })?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        return Ok(serde_json::Map::new());
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| {
        PatmatError::new(
            ErrorCode::InvalidArgument,
            format!("invalid arguments JSON: {e}"),
        )
        .with_stage("mcp")
    })?;
    match val {
        Value::Object(map) => Ok(map),
        Value::Null => Ok(serde_json::Map::new()),
        _ => Err(PatmatError::new(
            ErrorCode::InvalidArgument,
            "invalid arguments: expected an object",
        )
        .with_stage("mcp")),
    }
}

fn run_mcp_spawn(args: &[String]) -> i32 {
    let thread_override = match parse_mcp_thread_flag(args) {
        Ok(t) => t,
        Err(err) => {
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };
    let map = match read_mcp_arguments_from_stdin() {
        Ok(m) => m,
        Err(err) => {
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };

    const ALLOWED: &[&str] = &["kind", "name", "full_name", "cwd", "role", "args"];
    for k in map.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("spawn: unknown argument {k}"),
            )
            .with_stage("mcp");
            emit_mcp_error(&err);
            return err.exit_code;
        }
    }

    let kind = match map.get("kind").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "spawn requires a non-empty string \"kind\"",
            )
            .with_stage("mcp");
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };

    let opt_str = |key: &str| -> Result<Option<String>, PatmatError> {
        match map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if s.is_empty() => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("spawn: {key} must be a string"),
            )
            .with_stage("mcp")),
        }
    };

    let name = match opt_str("name") {
        Ok(v) => v,
        Err(err) => {
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };
    let full_name = match opt_str("full_name") {
        Ok(v) => v,
        Err(err) => {
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };
    let cwd = match opt_str("cwd") {
        Ok(v) => v,
        Err(err) => {
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };
    let role = match opt_str("role") {
        Ok(v) => v,
        Err(err) => {
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };

    let cli_args = match map.get("args") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "invalid arguments: args must be an array of strings",
                    )
                    .with_stage("mcp");
                    emit_mcp_error(&err);
                    return err.exit_code;
                };
                out.push(s.to_string());
            }
            out
        }
        Some(_) => {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "invalid arguments: args must be an array of strings",
            )
            .with_stage("mcp");
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };

    let spec = SpawnArgs {
        kind,
        name,
        full_name,
        cwd,
        role,
        args: cli_args,
    };

    match call_spawn(ClientKind::Mcp, thread_override, spec) {
        Ok(res) => {
            let structured = json!({
                "ok": true,
                "data": res,
                "warnings": [],
            });
            let out = json!({
                "text": res.message,
                "isError": false,
                "structuredContent": structured,
            });
            println!("{}", serde_json::to_string(&out).unwrap_or_default());
            0
        }
        Err(err) => {
            emit_mcp_error(&err);
            err.exit_code
        }
    }
}

fn run_mcp_dismiss(args: &[String]) -> i32 {
    let thread_override = match parse_mcp_thread_flag(args) {
        Ok(t) => t,
        Err(err) => {
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };
    let map = match read_mcp_arguments_from_stdin() {
        Ok(m) => m,
        Err(err) => {
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };

    const ALLOWED: &[&str] = &["full_name", "force"];
    for k in map.keys() {
        if !ALLOWED.contains(&k.as_str()) {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("dismiss: unknown argument {k}"),
            )
            .with_stage("mcp");
            emit_mcp_error(&err);
            return err.exit_code;
        }
    }

    let full_name = match map.get("full_name").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "dismiss requires a non-empty string \"full_name\"",
            )
            .with_stage("mcp");
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };

    let force = match map.get("force") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                "dismiss: force must be a boolean",
            )
            .with_stage("mcp");
            emit_mcp_error(&err);
            return err.exit_code;
        }
    };

    let spec = DismissArgs { full_name, force };
    match call_dismiss(ClientKind::Mcp, thread_override, spec) {
        Ok(res) => {
            let structured = json!({
                "ok": true,
                "data": res,
                "warnings": [],
            });
            let out = json!({
                "text": res.message,
                "isError": false,
                "structuredContent": structured,
            });
            println!("{}", serde_json::to_string(&out).unwrap_or_default());
            0
        }
        Err(err) => {
            emit_mcp_error(&err);
            err.exit_code
        }
    }
}

pub(crate) fn call_card(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: CardArgs,
) -> Result<CardResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, client_kind)?;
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

pub(crate) fn call_ask(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: AskArgs,
) -> Result<AskResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, client_kind)?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout("ask", &params, ASK_IPC_TIMEOUT)
        .map_err(|e| attach_uncertain_op_id(e, &op_id))
}

pub(crate) fn call_reply(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: ReplyArgs,
) -> Result<ReplyResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, client_kind)?;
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
    let mut client = match DaemonClient::connect_or_start(&paths, client_kind) {
        Ok(c) => c,
        Err(e) => return CancellableCall::Err(e),
    };
    // Q5 L406: Wait request timeout = wait_seconds + 5 seconds.
    let timeout = Duration::from_secs(args.wait_seconds.saturating_add(RESULT_IPC_HEADROOM_SECS));
    let params = OrdinaryParams {
        operation_id: None,
        caller: claims,
        args,
    };
    client.call_cancellable("get_result", &params, timeout, cancel, is_interrupted)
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
    if unsafe { libc::isatty(libc::STDIN_FILENO) == 1 } {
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
    let mut target: Option<String> = None;
    let mut subject: Option<String> = None;
    let mut wait_seconds: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                as_json = true;
                i += 1;
            }
            "-s" | "--subject" => {
                let flag = args[i].as_str();
                if i + 1 >= args.len() || args[i + 1].is_empty() {
                    let err = PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                if subject.is_some() {
                    let err = PatmatError::new(ErrorCode::Usage, "ask: duplicate --subject flag");
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                subject = Some(args[i + 1].clone());
                i += 2;
            }
            "--wait" | "--timeout" => {
                let flag = args[i].as_str();
                if i + 1 >= args.len() || args[i + 1].is_empty() {
                    let err = PatmatError::new(ErrorCode::Usage, format!("{flag} needs a value"));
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
            }
            other if other.starts_with('-') => {
                let err =
                    PatmatError::new(ErrorCode::Usage, format!("ask: unknown argument {other}"));
                print_daemon_err(&err, want_json);
                return err.exit_code;
            }
            other => {
                if target.is_some() {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "usage: patmat ask <target> [-s SUBJECT] [--wait SECONDS] [--json] <<'EOF' ...",
                    );
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                target = Some(other.to_string());
                i += 1;
            }
        }
    }
    let Some(to) = target else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat ask <target> [-s SUBJECT] [--wait SECONDS] [--json] <<'EOF' ...",
        );
        print_daemon_err(&err, want_json);
        return err.exit_code;
    };

    let body = match read_cli_stdin_body("ask") {
        Ok(b) => b,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    let wait_secs = wait_seconds.unwrap_or(0);
    let ask_res = match call_ask(ClientKind::Cli, None, AskArgs { to, subject, body }) {
        Ok(res) => res,
        Err(err) => {
            let err = err.normalized();
            // MF-19a / Q20 L1862: When an ask was admitted and delivery ended in exit 6
            // (`agent_blocked`) or exit 7 (`delivery_unknown` / `agent_prompt_stalled`), include
            // the durable `RequestRecord` in `"data"` on `--json`.
            let durable_record = if as_json && matches!(err.exit_code, 6 | 7) {
                let lookup_id = err.request_id().map(str::to_string);
                let lookup_op = if lookup_id.is_none() {
                    err.operation_id().map(str::to_string)
                } else {
                    None
                };
                if lookup_id.is_some() || lookup_op.is_some() {
                    match call_get_result(
                        ClientKind::Cli,
                        None,
                        GetResultArgs {
                            id: lookup_id,
                            operation_id: lookup_op,
                            wait_seconds: 0,
                        },
                        None,
                        || false,
                    ) {
                        CancellableCall::Ok(res) => Some(res.record),
                        _ => None,
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(record) = durable_record {
                let doc = json!({ "ok": false, "data": record, "error": err });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                eprintln!("{}", err.cli_text());
            } else {
                print_daemon_err(&err, as_json);
            }
            return err.exit_code;
        }
    };

    if wait_secs == 0 {
        if as_json {
            let doc = json!({ "ok": true, "data": ask_res.record, "warnings": [] });
            println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
        } else {
            println!("{}", ask_res.cli_line());
        }
        return 0;
    }

    // Q16 L1523: In text mode, print the admitted ask ID before blocking; in JSON mode, emit one
    // final JSON document at the end. On Ctrl-C, print the known ask ID to stderr and exit 130.
    let ask_id = ask_res.record.id.clone();
    if !as_json {
        println!("{}", ask_res.cli_line());
        let _ = std::io::stdout().flush();
    }
    install_cli_wait_sigint();
    match call_get_result(
        ClientKind::Cli,
        None,
        GetResultArgs {
            id: Some(ask_id.clone()),
            operation_id: None,
            wait_seconds: wait_secs,
        },
        None,
        cli_interrupted,
    ) {
        CancellableCall::Ok(res) => emit_cli_get_result(&res, as_json),
        CancellableCall::Err(err) => {
            let err = err.normalized();
            if as_json {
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

fn parse_cli_result(args: &[String]) -> Result<(GetResultArgs, bool), PatmatError> {
    let mut as_json = false;
    let mut id: Option<String> = None;
    let mut operation_id: Option<String> = None;
    let mut wait_seconds: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                as_json = true;
                i += 1;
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
            }
            other if other.starts_with('-') => {
                return Err(PatmatError::new(
                    ErrorCode::Usage,
                    format!("result: unknown argument {other}"),
                ));
            }
            pos => {
                if id.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        format!("result: unexpected argument {pos}"),
                    ));
                }
                id = Some(pos.to_string());
                i += 1;
            }
        }
    }

    match (id.as_deref(), operation_id.as_deref()) {
        (Some(req_id), None) => {
            validate_opaque_id(req_id)?;
        }
        (None, Some(op_id)) => {
            if !is_id(IdKind::Operation, op_id) {
                return Err(PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid operation_id: {op_id}"),
                )
                .with_stage("input"));
            }
        }
        (Some(_), Some(_)) => {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                "result: specify either <id> or --operation <operation_id>, not both",
            ));
        }
        (None, None) => {
            return Err(PatmatError::new(
                ErrorCode::Usage,
                "usage: patmat result <id> [--wait SECONDS] [--json] (or: patmat result --operation <operation_id> [--wait SECONDS] [--json])",
            ));
        }
    }

    Ok((
        GetResultArgs {
            id,
            operation_id,
            wait_seconds: wait_seconds.unwrap_or(0),
        },
        as_json,
    ))
}

fn run_result(args: &[String]) -> i32 {
    let want_json_hint = args.iter().any(|a| a == "--json");
    let (req, as_json) = match parse_cli_result(args) {
        Ok(v) => v,
        Err(err) => {
            print_daemon_err(&err, want_json_hint);
            return err.exit_code;
        }
    };

    let label = req
        .id
        .clone()
        .or_else(|| req.operation_id.clone())
        .unwrap_or_default();
    if req.wait_seconds > 0 {
        install_cli_wait_sigint();
    }
    match call_get_result(ClientKind::Cli, None, req, None, cli_interrupted) {
        CancellableCall::Ok(res) => emit_cli_get_result(&res, as_json),
        CancellableCall::Err(err) => {
            print_daemon_err(&err, as_json);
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

fn emit_cli_get_result(res: &GetResultResult, as_json: bool) -> i32 {
    match &res.error {
        None => {
            if as_json {
                let doc = json!({ "ok": true, "data": res.record, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!("{}", res.record.render_text());
            }
            0
        }
        Some(err) => {
            let err = err.clone().normalized();
            if as_json {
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
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manage" => {
                manage = true;
                i += 1;
            }
            "--client" => {
                if i + 1 >= args.len() || args[i + 1].is_empty() {
                    let err = PatmatError::new(ErrorCode::Usage, "mcp: --client needs a client id")
                        .normalized();
                    eprintln!("{}", err.cli_text());
                    return err.exit_code;
                }
                client_id = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                let err =
                    PatmatError::new(ErrorCode::Usage, format!("mcp: unknown argument {other}"))
                        .normalized();
                eprintln!("{}", err.cli_text());
                return err.exit_code;
            }
        }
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

/// Parse all three Q15 CLI reply forms:
/// - `patmat reply <id> [--refuse] [--json]`
/// - `patmat reply --re <id> [--refuse] [--json]`
/// - `patmat reply <target> --re <id> [--refuse] [--json]`
fn parse_cli_reply(args: &[String]) -> Result<(Option<String>, String, bool, bool), PatmatError> {
    let mut as_json = false;
    let mut refuse = false;
    let mut re_opt: Option<String> = None;
    let mut positional: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--refuse" => {
                refuse = true;
                i += 1;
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
            }
            other if other.starts_with('-') => {
                return Err(PatmatError::new(
                    ErrorCode::Usage,
                    format!("reply: unknown argument {other}"),
                ));
            }
            pos => {
                if positional.is_some() {
                    return Err(PatmatError::new(
                        ErrorCode::Usage,
                        format!("reply: unexpected argument {pos}"),
                    ));
                }
                positional = Some(pos.to_string());
                i += 1;
            }
        }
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
    Ok((to, re, refuse, as_json))
}

fn run_reply(args: &[String]) -> i32 {
    let want_json_hint = args.iter().any(|a| a == "--json");
    let (to, re, refuse, as_json) = match parse_cli_reply(args) {
        Ok(v) => v,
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

fn run_mcp_ask(args: &[String]) -> i32 {
    let thread_override = match parse_mcp_thread_flag(args) {
        Ok(t) => t,
        Err(e) => {
            emit_mcp_error(&e);
            return e.exit_code;
        }
    };
    let obj = match read_mcp_arguments_from_stdin() {
        Ok(m) => m,
        Err(e) => {
            emit_mcp_error(&e);
            return e.exit_code;
        }
    };

    let mut to: Option<String> = None;
    let mut subject: Option<String> = None;
    let mut body: Option<String> = None;
    for (k, v) in obj {
        match k.as_str() {
            "to" => match v.as_str() {
                Some(s) if !s.is_empty() => to = Some(s.to_string()),
                _ => {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "ask requires a non-empty string \"to\"",
                    )
                    .with_stage("mcp");
                    emit_mcp_error(&err);
                    return err.exit_code;
                }
            },
            "subject" => match v {
                Value::Null => {}
                Value::String(s) if s.is_empty() => {}
                Value::String(s) => subject = Some(s),
                _ => {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "ask: subject must be a string",
                    )
                    .with_stage("mcp");
                    emit_mcp_error(&err);
                    return err.exit_code;
                }
            },
            "body" => match v.as_str() {
                Some(s) => body = Some(s.to_string()),
                None => {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "ask requires a string \"body\"",
                    )
                    .with_stage("mcp");
                    emit_mcp_error(&err);
                    return err.exit_code;
                }
            },
            other => {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("ask: unknown argument {other}"),
                )
                .with_stage("mcp");
                emit_mcp_error(&err);
                return err.exit_code;
            }
        }
    }

    let Some(to) = to else {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            "ask requires a non-empty string \"to\"",
        )
        .with_stage("mcp");
        emit_mcp_error(&err);
        return err.exit_code;
    };
    let Some(body) = body else {
        let err = PatmatError::new(ErrorCode::InvalidBody, "The body is empty").with_stage("mcp");
        emit_mcp_error(&err);
        return err.exit_code;
    };

    match call_ask(
        ClientKind::Mcp,
        thread_override,
        AskArgs { to, subject, body },
    ) {
        Ok(res) => {
            let text = res.cli_line();
            let structured = json!({
                "ok": true,
                "data": res.record,
                "warnings": [],
            });
            let out = json!({
                "text": text,
                "isError": false,
                "structuredContent": structured,
            });
            println!("{}", serde_json::to_string(&out).unwrap_or_default());
            0
        }
        Err(err) => {
            emit_mcp_error(&err);
            err.exit_code
        }
    }
}

fn run_mcp_reply(args: &[String]) -> i32 {
    let thread_override = match parse_mcp_thread_flag(args) {
        Ok(t) => t,
        Err(e) => {
            emit_mcp_error(&e);
            return e.exit_code;
        }
    };
    let obj = match read_mcp_arguments_from_stdin() {
        Ok(m) => m,
        Err(e) => {
            emit_mcp_error(&e);
            return e.exit_code;
        }
    };

    let mut re: Option<String> = None;
    let mut to: Option<String> = None;
    let mut body: Option<String> = None;
    let mut refuse = false;
    for (k, v) in obj {
        match k.as_str() {
            "re" => match v.as_str() {
                Some(s) if !s.is_empty() => re = Some(s.to_string()),
                _ => {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "reply requires a non-empty string \"re\"",
                    )
                    .with_stage("mcp");
                    emit_mcp_error(&err);
                    return err.exit_code;
                }
            },
            "to" => match v {
                Value::Null => {}
                Value::String(s) if s.is_empty() => {}
                Value::String(s) => to = Some(s),
                _ => {
                    let err =
                        PatmatError::new(ErrorCode::InvalidArgument, "reply: to must be a string")
                            .with_stage("mcp");
                    emit_mcp_error(&err);
                    return err.exit_code;
                }
            },
            "body" => match v.as_str() {
                Some(s) => body = Some(s.to_string()),
                None => {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "reply requires a string \"body\"",
                    )
                    .with_stage("mcp");
                    emit_mcp_error(&err);
                    return err.exit_code;
                }
            },
            "refuse" => match v {
                Value::Null => {}
                Value::Bool(b) => refuse = b,
                _ => {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "reply: refuse must be a boolean",
                    )
                    .with_stage("mcp");
                    emit_mcp_error(&err);
                    return err.exit_code;
                }
            },
            other => {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("reply: unknown argument {other}"),
                )
                .with_stage("mcp");
                emit_mcp_error(&err);
                return err.exit_code;
            }
        }
    }

    let Some(re) = re else {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            "reply requires a non-empty string \"re\"",
        )
        .with_stage("mcp");
        emit_mcp_error(&err);
        return err.exit_code;
    };
    if let Err(err) = validate_opaque_id(&re) {
        emit_mcp_error(&err);
        return err.exit_code;
    }
    let Some(body) = body else {
        let err = PatmatError::new(ErrorCode::InvalidBody, "The body is empty").with_stage("mcp");
        emit_mcp_error(&err);
        return err.exit_code;
    };

    match call_reply(
        ClientKind::Mcp,
        thread_override,
        ReplyArgs {
            re,
            to,
            body,
            refuse,
        },
    ) {
        Ok(res) => {
            let text = res.cli_line();
            let structured = json!({
                "ok": true,
                "data": res.record,
                "warnings": res.warnings,
            });
            let out = json!({
                "text": text,
                "isError": false,
                "structuredContent": structured,
            });
            println!("{}", serde_json::to_string(&out).unwrap_or_default());
            0
        }
        Err(err) => {
            emit_mcp_error(&err);
            err.exit_code
        }
    }
}

pub(crate) fn call_tell(
    client_kind: ClientKind,
    thread_override: Option<String>,
    args: TellArgs,
) -> Result<TellResult, PatmatError> {
    let claims = collect_caller_claims(thread_override)?;
    let paths = RuntimePaths::resolve()?;
    let mut client = DaemonClient::connect_or_start(&paths, client_kind)?;
    let op_id = format_id(IdKind::Operation, random_16());
    let params = OrdinaryParams {
        operation_id: Some(op_id.clone()),
        caller: claims,
        args,
    };
    client
        .call_with_timeout("tell", &params, TELL_IPC_TIMEOUT)
        .map_err(|e| attach_uncertain_op_id(e, &op_id))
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
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--full-name" => {
                if i + 1 >= args.len() || args[i + 1].is_empty() {
                    let err = PatmatError::new(ErrorCode::Usage, "--full-name needs a value");
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                card_args.full_name = Some(args[i + 1].clone());
                i += 2;
            }
            "--name" | "--short" => {
                if i + 1 >= args.len() {
                    let err =
                        PatmatError::new(ErrorCode::Usage, format!("{} needs a value", args[i]));
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                card_args.name = Some(args[i + 1].clone());
                i += 2;
            }
            "--role" => {
                if i + 1 >= args.len() {
                    let err = PatmatError::new(ErrorCode::Usage, "--role needs a value");
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                card_args.role = Some(args[i + 1].clone());
                i += 2;
            }
            "--doing" => {
                if i + 1 >= args.len() {
                    let err = PatmatError::new(ErrorCode::Usage, "--doing needs a value");
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                card_args.doing = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                let err =
                    PatmatError::new(ErrorCode::Usage, format!("card: unknown argument {other}"));
                print_daemon_err(&err, want_json);
                return err.exit_code;
            }
        }
    }

    match call_card(ClientKind::Cli, None, card_args) {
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

fn run_tell(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    let mut target: Option<String> = None;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                let err =
                    PatmatError::new(ErrorCode::Usage, format!("tell: unknown argument {other}"));
                print_daemon_err(&err, want_json);
                return err.exit_code;
            }
            other => {
                if target.is_some() {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "usage: patmat tell <target> [--json] <<'EOF' ...",
                    );
                    print_daemon_err(&err, want_json);
                    return err.exit_code;
                }
                target = Some(other.to_string());
            }
        }
    }
    let Some(to) = target else {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat tell <target> [--json] <<'EOF' ...",
        );
        print_daemon_err(&err, want_json);
        return err.exit_code;
    };

    if unsafe { libc::isatty(libc::STDIN_FILENO) == 1 } {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "The body goes on stdin: patmat tell ... <<'EOF', then the body on the following lines, ending with EOF",
        );
        print_daemon_err(&err, as_json);
        return err.exit_code;
    }
    let mut raw_bytes = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut raw_bytes) {
        let err = PatmatError::new(ErrorCode::InvalidBody, format!("failed to read stdin: {e}"));
        print_daemon_err(&err, as_json);
        return err.exit_code;
    }
    let body = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            let err = PatmatError::new(ErrorCode::InvalidBody, "message body must be valid UTF-8");
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    match call_tell(ClientKind::Cli, None, TellArgs { to, body }) {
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

fn run_mcp_card(args: &[String]) -> i32 {
    let thread_override = match parse_mcp_thread_flag(args) {
        Ok(t) => t,
        Err(e) => {
            emit_mcp_error(&e);
            return e.exit_code;
        }
    };
    let obj = match read_mcp_arguments_from_stdin() {
        Ok(m) => m,
        Err(e) => {
            emit_mcp_error(&e);
            return e.exit_code;
        }
    };

    let mut card_args = CardArgs::default();
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        let Some(s) = v.as_str() else {
            let err = PatmatError::new(
                ErrorCode::InvalidArgument,
                format!("card: {k} must be a string"),
            )
            .with_stage("mcp");
            emit_mcp_error(&err);
            return err.exit_code;
        };
        match k.as_str() {
            "name" => card_args.name = Some(s.to_string()),
            "full_name" => {
                if !s.is_empty() {
                    card_args.full_name = Some(s.to_string());
                }
            }
            "role" => card_args.role = Some(s.to_string()),
            "doing" => card_args.doing = Some(s.to_string()),
            other => {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("card: unknown argument {other}"),
                )
                .with_stage("mcp");
                emit_mcp_error(&err);
                return err.exit_code;
            }
        }
    }

    match call_card(ClientKind::Mcp, thread_override, card_args) {
        Ok(res) => {
            let text = res.cli_line();
            let structured = json!({
                "ok": true,
                "data": res,
                "warnings": [],
            });
            let out = json!({
                "text": text,
                "isError": false,
                "structuredContent": structured,
            });
            println!("{}", serde_json::to_string(&out).unwrap_or_default());
            0
        }
        Err(err) => {
            emit_mcp_error(&err);
            err.exit_code
        }
    }
}

fn run_mcp_tell(args: &[String]) -> i32 {
    let thread_override = match parse_mcp_thread_flag(args) {
        Ok(t) => t,
        Err(e) => {
            emit_mcp_error(&e);
            return e.exit_code;
        }
    };
    let obj = match read_mcp_arguments_from_stdin() {
        Ok(m) => m,
        Err(e) => {
            emit_mcp_error(&e);
            return e.exit_code;
        }
    };

    let mut to: Option<String> = None;
    let mut body: Option<String> = None;
    for (k, v) in obj {
        match k.as_str() {
            "to" => match v.as_str() {
                Some(s) if !s.is_empty() => to = Some(s.to_string()),
                _ => {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "tell requires a non-empty string \"to\"",
                    )
                    .with_stage("mcp");
                    emit_mcp_error(&err);
                    return err.exit_code;
                }
            },
            "body" => match v.as_str() {
                Some(s) => body = Some(s.to_string()),
                None => {
                    let err = PatmatError::new(
                        ErrorCode::InvalidArgument,
                        "tell requires a string \"body\"",
                    )
                    .with_stage("mcp");
                    emit_mcp_error(&err);
                    return err.exit_code;
                }
            },
            other => {
                let err = PatmatError::new(
                    ErrorCode::InvalidArgument,
                    format!("tell: unknown argument {other}"),
                )
                .with_stage("mcp");
                emit_mcp_error(&err);
                return err.exit_code;
            }
        }
    }

    let Some(to) = to else {
        let err = PatmatError::new(
            ErrorCode::InvalidArgument,
            "tell requires a non-empty string \"to\"",
        )
        .with_stage("mcp");
        emit_mcp_error(&err);
        return err.exit_code;
    };
    let Some(body) = body else {
        let err = PatmatError::new(ErrorCode::InvalidBody, "The body is empty").with_stage("mcp");
        emit_mcp_error(&err);
        return err.exit_code;
    };

    match call_tell(ClientKind::Mcp, thread_override, TellArgs { to, body }) {
        Ok(res) => {
            let text = res.cli_line();
            let structured = json!({
                "ok": true,
                "data": res,
                "warnings": [],
            });
            let out = json!({
                "text": text,
                "isError": false,
                "structuredContent": structured,
            });
            println!("{}", serde_json::to_string(&out).unwrap_or_default());
            0
        }
        Err(err) => {
            emit_mcp_error(&err);
            err.exit_code
        }
    }
}

fn run_mcp_log(args: &[String]) -> i32 {
    let Ok(log_path) = std::env::var("PATMAT_MCP_LOG") else {
        return 0;
    };
    if log_path.is_empty() {
        return 0;
    }
    let mut direction = String::new();
    let mut method = String::new();
    let mut error_code: Option<String> = None;
    let mut byte_count: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--direction" if i + 1 < args.len() => {
                direction = args[i + 1].clone();
                i += 2;
            }
            "--method" if i + 1 < args.len() => {
                method = args[i + 1].clone();
                i += 2;
            }
            "--error-code" if i + 1 < args.len() => {
                if !args[i + 1].is_empty() {
                    error_code = Some(args[i + 1].clone());
                }
                i += 2;
            }
            "--byte-count" if i + 1 < args.len() => {
                byte_count = args[i + 1].parse().ok();
                i += 2;
            }
            _ => i += 1,
        }
    }
    append_redacted_log(
        std::path::Path::new(&log_path),
        false,
        &RedactedLogEntry {
            direction: &direction,
            method: &method,
            request_id: None,
            operation_id: None,
            host: None,
            stage: Some("mcp"),
            error_code: error_code.as_deref(),
            duration_ms: None,
            byte_count,
        },
    );
    0
}

fn run_daemon(args: &[String]) -> i32 {
    if args.is_empty() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "usage: patmat daemon <run|status [--json]|stop|restart>",
        );
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    match args[0].as_str() {
        "run" => match daemon::run_foreground() {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("{}", err.cli_text());
                err.exit_code
            }
        },
        "status" => run_daemon_status(&args[1..]),
        "stop" => run_daemon_stop(&args[1..]),
        "restart" => run_daemon_restart(&args[1..]),
        other => {
            let err = PatmatError::new(
                ErrorCode::Usage,
                format!("daemon: unknown subcommand {other} (expected run, status, stop, restart)"),
            );
            eprintln!("{}", err.cli_text());
            err.exit_code
        }
    }
}

fn run_daemon_status(args: &[String]) -> i32 {
    let want_json = want_json_flag(args);
    let mut as_json = false;
    for a in args {
        match a.as_str() {
            "--json" => as_json = true,
            other => {
                let err = PatmatError::new(
                    ErrorCode::Usage,
                    format!("daemon status: unknown argument {other}"),
                );
                print_daemon_err(&err, want_json);
                return err.exit_code;
            }
        }
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    // `status` never auto-starts (rulings Q7).
    let mut client = match DaemonClient::connect_existing(&paths, ClientKind::Doctor) {
        Ok(c) => c,
        Err(err) => {
            print_daemon_err(&err, as_json);
            return err.exit_code;
        }
    };

    match client.daemon_status() {
        Ok(st) => {
            if as_json {
                let doc = json!({ "ok": true, "data": st, "warnings": [] });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
            } else {
                println!(
                    "patmat daemon running: id={} pid={} version={} proto={} schema={} socket={}",
                    st.daemon_id, st.pid, st.daemon_version, st.proto, st.schema_version, st.socket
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

fn run_daemon_stop(args: &[String]) -> i32 {
    if !args.is_empty() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("daemon stop: unexpected argument {}", args[0]),
        );
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{}", err.cli_text());
            return err.exit_code;
        }
    };

    // `stop` never auto-starts (rulings Q7).
    let mut client = match DaemonClient::connect_existing(&paths, ClientKind::Cli) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{}", err.cli_text());
            return err.exit_code;
        }
    };

    let info: Value = match client.daemon_stop() {
        Ok(v) => v,
        Err(err) => {
            eprintln!("{}", err.cli_text());
            return err.exit_code;
        }
    };
    drop(client);

    if let Err(err) = wait_for_daemon_lock_release(&paths, DAEMON_STOP_WAIT_TIMEOUT) {
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }
    let id = info.get("daemon_id").and_then(Value::as_str).unwrap_or("");
    println!("Stopped patmat daemon ({id}).");
    0
}

fn run_daemon_restart(args: &[String]) -> i32 {
    if !args.is_empty() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            format!("daemon restart: unexpected argument {}", args[0]),
        );
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    let paths = match RuntimePaths::resolve() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{}", err.cli_text());
            return err.exit_code;
        }
    };

    if let Ok(mut client) = DaemonClient::connect_existing(&paths, ClientKind::Cli) {
        if let Err(err) = client.daemon_stop() {
            eprintln!("{}", err.cli_text());
            return err.exit_code;
        }
        drop(client);
        if let Err(err) = wait_for_daemon_lock_release(&paths, DAEMON_STOP_WAIT_TIMEOUT) {
            eprintln!("{}", err.cli_text());
            return err.exit_code;
        }
    }

    match DaemonClient::connect_or_start(&paths, ClientKind::Cli) {
        Ok(client) => {
            let h = client.hello();
            println!(
                "Started patmat daemon: id={} pid={} version={}",
                h.daemon_id, h.pid, h.daemon_version
            );
            0
        }
        Err(err) => {
            eprintln!("{}", err.cli_text());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_stop_wait_timeout_covers_full_q7_60s_drain_window() {
        assert!(
            DAEMON_STOP_WAIT_TIMEOUT >= Duration::from_secs(65),
            "MF-16 / Q7: daemon stop/restart wait must exceed 60s drain window"
        );
    }
}
