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

use std::time::Duration;

use patmat_core::VERSION;
use patmat_core::error::{ErrorCode, PatmatError};
use patmat_core::identity::select_entry;
use patmat_core::roster::render_who_lines;
use patmat_proto::{ClientKind, OrdinaryParams, WhoArgs, WhoResult, ordinary_mcp_tools};
use serde_json::{Value, json};

use crate::client::{DaemonClient, wait_for_daemon_lock_release};
use crate::daemon;
use crate::doctor::{DoctorOptions, run_doctor};
use crate::paths::RuntimePaths;
use crate::sys::{RedactedLogEntry, append_redacted_log};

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
