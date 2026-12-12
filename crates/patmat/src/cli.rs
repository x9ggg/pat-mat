//! CLI subcommand dispatch for `patmat-rs`:
//! - `who [--json]` (daemon-backed, zero direct-host fallback)
//! - `card [--full-name N] [--name|--short LABEL] [--role TEXT] [--doing TEXT] [--json]`
//! - `tell <target> [--json]` (reads notice body from stdin)
//! - `daemon run | status [--json] | stop | restart`
//! - `mcp-tools` (prints the shared Rust ordinary MCP tool registry JSON for the Bash MCP bridge
//!   and contract tests; board #25 Q2)
//! - `mcp-who [--json] [--thread-id <id>]`
//! - `mcp-card [--thread-id <id>]` (reads MCP arguments JSON from stdin)
//! - `mcp-tell [--thread-id <id>]` (reads MCP arguments JSON from stdin)
//! - `mcp-log --direction <in|out> --method <name> [--error-code <code>] [--byte-count <n>]`
//!   (writes a Q10 redacted entry to `$PATMAT_MCP_LOG`)
//! - `version`

use std::io::Read;
use std::time::Duration;

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::select_entry;
use patmat_core::ids::{IdKind, format_id};
use patmat_core::roster::render_who_lines;
use patmat_proto::{
    CardArgs, CardResult, ClientKind, OrdinaryParams, TellArgs, TellResult, WhoArgs, WhoResult,
    ordinary_mcp_tools,
};
use serde_json::{Value, json};

use crate::client::{DaemonClient, wait_for_daemon_lock_release};
use crate::daemon;
use crate::doctor::{DoctorOptions, run_doctor};
use crate::paths::RuntimePaths;
use crate::sys::{RedactedLogEntry, append_redacted_log, random_16};

const CARD_CALL_TIMEOUT: Duration = Duration::from_secs(15);
const TELL_CALL_TIMEOUT: Duration = Duration::from_secs(45);

pub fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "patmat-rs requires a subcommand (who, daemon, doctor, version)",
        )
        .normalized();
        eprintln!("{}", err.cli_text());
        return err.exit_code;
    }

    match args[0].as_str() {
        "who" => run_who(&args[1..]),
        "card" => run_card(&args[1..]),
        "tell" => run_tell(&args[1..]),
        "daemon" => run_daemon(&args[1..]),
        "doctor" => run_doctor_cli(&args[1..]),
        "mcp-tools" => {
            println!(
                "{}",
                serde_json::to_string(&ordinary_mcp_tools()).unwrap_or_else(|_| "[]".into())
            );
            0
        }
        "mcp-who" => run_mcp_who(&args[1..]),
        "mcp-card" => run_mcp_card(&args[1..]),
        "mcp-tell" => run_mcp_tell(&args[1..]),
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

fn collect_caller_claims(
    thread_override: Option<String>,
) -> Result<patmat_core::identity::CallerClaims, PatmatError> {
    let mut claims = select_entry(|k| std::env::var(k).ok(), thread_override)?;
    claims.pid = Some(std::process::id());
    Ok(claims)
}

fn fetch_who(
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

fn format_who_output(res: &WhoResult, as_json: bool) -> String {
    if as_json {
        serde_json::to_string_pretty(&res.agents).unwrap_or_else(|_| "[]".into())
    } else {
        let home = std::env::var("HOME").unwrap_or_default();
        render_who_lines(&res.agents, res.me.as_deref(), &home).join("\n")
    }
}

fn run_who(args: &[String]) -> i32 {
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            other => {
                let err =
                    PatmatError::new(ErrorCode::Usage, format!("who: unknown argument {other}"));
                eprintln!("{}", err.cli_text());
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
                )
                .normalized();
                if as_json {
                    let doc = json!({ "ok": false, "error": err });
                    println!("{}", serde_json::to_string(&doc).unwrap_or_default());
                }
                eprintln!("{}", err.cli_text());
                return err.exit_code;
            }
        }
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

fn call_card(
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
        .call_with_timeout("card", &params, CARD_CALL_TIMEOUT)
        .map_err(|e| attach_uncertain_op_id(e, &op_id))
}

fn call_tell(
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
        .call_with_timeout("tell", &params, TELL_CALL_TIMEOUT)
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
                    print_cli_err(&err, as_json);
                    return err.exit_code;
                }
                card_args.full_name = Some(args[i + 1].clone());
                i += 2;
            }
            "--name" | "--short" => {
                if i + 1 >= args.len() {
                    let err =
                        PatmatError::new(ErrorCode::Usage, format!("{} needs a value", args[i]));
                    print_cli_err(&err, as_json);
                    return err.exit_code;
                }
                card_args.name = Some(args[i + 1].clone());
                i += 2;
            }
            "--role" => {
                if i + 1 >= args.len() {
                    let err = PatmatError::new(ErrorCode::Usage, "--role needs a value");
                    print_cli_err(&err, as_json);
                    return err.exit_code;
                }
                card_args.role = Some(args[i + 1].clone());
                i += 2;
            }
            "--doing" => {
                if i + 1 >= args.len() {
                    let err = PatmatError::new(ErrorCode::Usage, "--doing needs a value");
                    print_cli_err(&err, as_json);
                    return err.exit_code;
                }
                card_args.doing = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                let err =
                    PatmatError::new(ErrorCode::Usage, format!("card: unknown argument {other}"));
                print_cli_err(&err, as_json);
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
            print_cli_err(&err, as_json);
            err.exit_code
        }
    }
}

fn run_tell(args: &[String]) -> i32 {
    let mut as_json = false;
    let mut target: Option<String> = None;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                let err =
                    PatmatError::new(ErrorCode::Usage, format!("tell: unknown argument {other}"));
                print_cli_err(&err, as_json);
                return err.exit_code;
            }
            other => {
                if target.is_some() {
                    let err = PatmatError::new(
                        ErrorCode::Usage,
                        "usage: patmat tell <target> [--json] <<'EOF' ...",
                    );
                    print_cli_err(&err, as_json);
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
        print_cli_err(&err, as_json);
        return err.exit_code;
    };

    if unsafe { libc::isatty(libc::STDIN_FILENO) == 1 } {
        let err = PatmatError::new(
            ErrorCode::Usage,
            "The body goes on stdin: patmat tell ... <<'EOF', then the body on the following lines, ending with EOF",
        );
        print_cli_err(&err, as_json);
        return err.exit_code;
    }
    let mut raw_bytes = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut raw_bytes) {
        let err = PatmatError::new(ErrorCode::InvalidBody, format!("failed to read stdin: {e}"));
        print_cli_err(&err, as_json);
        return err.exit_code;
    }
    let body = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            let err = PatmatError::new(ErrorCode::InvalidBody, "message body must be valid UTF-8");
            print_cli_err(&err, as_json);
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
            print_cli_err(&err, as_json);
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
                    format!("unknown MCP bridge argument: {other}"),
                )
                .with_stage("mcp"));
            }
        }
    }
    Ok(thread_override)
}

fn read_mcp_stdin_object() -> Result<serde_json::Map<String, Value>, PatmatError> {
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

fn run_mcp_card(args: &[String]) -> i32 {
    let thread_override = match parse_mcp_thread_flag(args) {
        Ok(t) => t,
        Err(e) => {
            emit_mcp_error(&e);
            return e.exit_code;
        }
    };
    let obj = match read_mcp_stdin_object() {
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
                // Empty optional full_name treated as omitted in MCP (baseline test_mcp.sh).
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
    let obj = match read_mcp_stdin_object() {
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

fn print_cli_err(err: &PatmatError, as_json: bool) {
    if as_json {
        let doc = json!({ "ok": false, "error": err });
        println!("{}", serde_json::to_string(&doc).unwrap_or_default());
    }
    eprintln!("{}", err.cli_text());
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
    let mut as_json = false;
    for a in args {
        match a.as_str() {
            "--json" => as_json = true,
            other => {
                let err = PatmatError::new(
                    ErrorCode::Usage,
                    format!("daemon status: unknown argument {other}"),
                );
                eprintln!("{}", err.cli_text());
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

    if let Err(err) = wait_for_daemon_lock_release(&paths, Duration::from_secs(10)) {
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
        if let Err(err) = wait_for_daemon_lock_release(&paths, Duration::from_secs(10)) {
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
