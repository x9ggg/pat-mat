//! End-to-end Rust integration tests for Issue #12 layered `doctor` diagnostics (rulings Q20, Q26).
//!
//! Covers:
//! - Passive `--no-start` does not start daemon, create socket, or wake host services (`would_start_service`)
//! - Active `doctor` in ordinary terminal skips pane identity (`not_applicable`) while checking all other layers
//! - Distinct presentation of `delivery_unknown` records from SQLite store and paired/revoked `management_clients`
//! - CLI (`doctor --json`, `who --json`) and formal stdio MCP (`tools/call doctor`, `tools/call who`) diagnostic field parity

#![cfg(feature = "test-support")]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

struct DoctorSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
}

impl DoctorSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pmdoc-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let bin_dir = root.path().join("bin");
        let home_dir = root.path().join("home");
        let mock_state = root.path().join("mock-state");
        let state_dir = root.path().join("daemon-state");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        DoctorSandbox {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            mock_state,
            state_dir,
            socket_path,
        }
    }

    fn patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn path_env(&self) -> String {
        format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.bin_dir.display())
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(self.patmat_bin());
        c.args(args);
        c.env_clear();
        c.env("PATH", self.path_env());
        c.env("HOME", &self.home_dir);
        c.env("MOCK_STATE", &self.mock_state);
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", &self.state_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"
case "${1:-}" in
  --version) printf 'herdr 0.9.5-mock\n' ;;
  integration) printf 'claude: current (/mock)\ncodex: current (/mock)\n' ;;
  session)
    if [ "${2:-}" = list ] && [ -f "$state/sessions.json" ]; then
      cat "$state/sessions.json"
    fi
    ;;
  agent)
    if [ "${2:-}" = list ]; then
      cat "$state/agents.json"
    fi
    ;;
  pane)
    if [ "${2:-}" = get ]; then
      printf '{"error":{"code":"not_found","message":"no pane"}}\n' >&2
      exit 1
    fi
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("herdr"), script);
    }

    fn install_guard_cli(&self, name: &str, version_line: &str) {
        let script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
printf '%s %s\n' "{name}" "$*" >>"$state/cli.log"
if [ "${{1:-}}" = "--version" ]; then
  printf '%s\n' "{version_line}"
  exit 0
fi
printf 'PAID_MODEL_INVOKED %s %s\n' "{name}" "$*" >>"$state/paid_model.log"
exit 99
"#
        );
        write_exec(&self.bin_dir.join(name), &script);
    }

    fn stop_daemon(&self) {
        for _ in 0..10 {
            let stop_out = self.cmd(&["daemon", "stop"]).output();
            if matches!(stop_out, Ok(ref o) if o.status.success()) {
                return;
            }
            if !self.socket_path.exists() {
                return;
            }
            thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

impl Drop for DoctorSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn doctor_no_start_is_passive_and_ordinary_terminal_skips_identity() {
    let sb = DoctorSandbox::new();
    sb.install_mock_herdr();
    sb.install_guard_cli("codex", "codex 0.177.3");
    sb.install_guard_cli("dsh", "dsh 0.2.2-rc.5");
    // Even if a credential file exists locally, Q26 requires login status = `unknown`.
    fs::create_dir_all(sb.home_dir.join(".codex")).unwrap();
    fs::write(sb.home_dir.join(".codex/auth.json"), r#"{"token":"fake"}"#).unwrap();

    // Run `doctor --no-start --json` in an ordinary terminal (no HERDR_ENV, no HC_TERMINAL_ID).
    let out = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .output()
        .unwrap();
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["data"]["may_start_daemon"], false);
    assert_eq!(doc["data"]["may_start_host"], false);

    // Passive mode MUST NOT start the daemon or create the socket.
    assert!(
        !sb.socket_path.exists(),
        "doctor --no-start must not start the daemon"
    );

    let checks = doc["data"]["checks"].as_array().unwrap();
    // Daemon layer distinguishes intentionally stopped daemon in passive mode (`warn`, `daemon_stopped`).
    let daemon_chk = checks
        .iter()
        .find(|c| c["layer"] == "daemon" && c["component"] == "daemon")
        .unwrap();
    assert_eq!(daemon_chk["status"], "warn");
    assert_eq!(daemon_chk["code"], "daemon_stopped");
    assert_eq!(daemon_chk["wakes_service"], false);

    // Host layer skips live probe with `unknown` + `reason = would_start_service`.
    let herdr_host = checks
        .iter()
        .find(|c| c["layer"] == "host" && c["component"] == "herdr")
        .unwrap();
    assert_eq!(herdr_host["status"], "unknown");
    assert_eq!(herdr_host["reason"], "would_start_service");

    // Identity layer is `not_applicable` in an ordinary terminal.
    let id_chk = checks.iter().find(|c| c["layer"] == "identity").unwrap();
    assert_eq!(id_chk["status"], "not_applicable");

    // Login layer reports `unknown` even with credential file present, and ZERO paid model calls!
    let codex_login = checks
        .iter()
        .find(|c| c["layer"] == "login" && c["component"] == "codex")
        .unwrap();
    assert_eq!(codex_login["status"], "unknown");
    assert_eq!(codex_login["login_status"], "unknown");
    assert!(!sb.mock_state.join("paid_model.log").exists());

    // Version layer marks herdr/codex `unverified` and dsh `unsupported`.
    let herdr_ver = checks
        .iter()
        .find(|c| c["layer"] == "version" && c["component"] == "herdr")
        .unwrap();
    assert_eq!(herdr_ver["compatibility"], "unverified");
    let dsh_ver = checks
        .iter()
        .find(|c| c["layer"] == "version" && c["component"] == "dsh")
        .unwrap();
    assert_eq!(dsh_ver["compatibility"], "unsupported");

    // Mock herdr was only invoked for `--version`, never `agent list` or `session list` or `integration status`.
    let herdr_log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap_or_default();
    for line in herdr_log.lines() {
        assert_eq!(
            line.trim(),
            "--version",
            "passive doctor invoked unexpected herdr subcommand: {line}"
        );
    }
}

#[test]
fn doctor_reports_delivery_unknown_and_management_clients_and_matches_mcp_errors() {
    let sb = DoctorSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[{"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"working","cwd":"/tmp/web","tokens":{"name":"web"}}]}}"#,
    )
    .unwrap();

    // First active doctor call starts the daemon and initializes state.sqlite3.
    let init_out = sb
        .cmd(&["doctor", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(sb.socket_path.exists());
    let init_doc: Value = serde_json::from_slice(&init_out.stdout).unwrap();
    assert_eq!(init_doc["data"]["may_start_daemon"], true);

    // Stop daemon cleanly, inject a `delivery_unknown` record and a revoked `management_clients`
    // record into state.sqlite3, then restart via `doctor --json` to verify distinct presentation.
    sb.stop_daemon();
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let store = Store::open(&sb.state_dir, now).unwrap();
        let conn = store.connection();
        conn.execute_batch(&format!(
            "INSERT INTO workspace_sessions (session_id, host, session_name, endpoint, host_generation, last_seen_at)
             VALUES ('ws_00000000000000000000000000000001', 'herdr', 'default', 'default', 'gen1', {now});
             INSERT INTO instances (instance_id, session_id, pane_id, kind, incarnation_kind, incarnation_value, current_name, first_seen_at, last_seen_at, ended_at)
             VALUES ('i_00000000000000000000000000000001', 'ws_00000000000000000000000000000001', 'w1:p2', 'codex', 'host_session', 's1', 'db', {now}, {now}, NULL);
             INSERT INTO operations (operation_id, principal_id, method, args_sha256, state, request_id, outcome_json, created_at, updated_at)
             VALUES ('op_00000000000000000000000000000001', 'i_00000000000000000000000000000001', 'ask', 'abcd', 'unknown', 'web-00000000000000000000000000000001', NULL, {now}, {now});
             INSERT INTO deliveries (message_id, operation_id, message_kind, target_instance_id, state, host_code, evidence_json, started_at, finished_at)
             VALUES ('web-00000000000000000000000000000001', 'op_00000000000000000000000000000001', 'ask', 'i_00000000000000000000000000000001', 'unknown', 'interrupted_during_send', NULL, {now}, {now});
             INSERT INTO management_clients (client_id, client_type, display_name, origin_requirement, credential_hash, paired_at, revoked_at, last_used_at)
             VALUES ('claude-desktop', 'desktop', 'Claude Desktop', 'req', X'DEADBEEF', {now}, {now}, NULL);"
        ))
        .unwrap();
    }

    let cli_out = sb
        .cmd(&["doctor", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    let cli_doc: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    let checks = cli_doc["data"]["checks"].as_array().unwrap();

    // Distinct `delivery_unknown` warning with Q17 guidance.
    let deliv = checks
        .iter()
        .find(|c| c["layer"] == "daemon" && c["component"] == "delivery_state")
        .unwrap();
    assert_eq!(deliv["status"], "warn");
    assert_eq!(deliv["code"], "delivery_unknown");
    assert_eq!(deliv["delivery"], "unknown");
    assert!(
        deliv["next_step"]
            .as_str()
            .unwrap()
            .contains("Check the original target and request ID")
    );

    // Management layer reports revoked client without leaking credential bytes.
    let mgmt = checks
        .iter()
        .find(|c| c["layer"] == "management" && c["component"] == "claude-desktop")
        .unwrap();
    assert_eq!(mgmt["status"], "warn");
    assert_eq!(mgmt["code"], "credential_revoked");
    assert!(!cli_doc.to_string().contains("DEADBEEF"));

    // Formal stdio MCP `tools/call doctor` produces the exact same `structuredContent` as CLI `doctor --json`!
    let run_stdio_mcp_tool = |pane_id: &str, name: &str, arguments: Value| -> Value {
        let mut child = sb
            .cmd(&["mcp"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", pane_id)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})
            )
            .unwrap();
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":arguments}})
            )
            .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "patmat-rs mcp exited {:?}: stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let frames: Vec<Value> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect();
        assert_eq!(
            frames.len(),
            2,
            "expected initialize + tools/call responses"
        );
        assert_eq!(frames[0]["id"], 1);
        assert_eq!(frames[1]["id"], 2);
        frames[1]["result"].clone()
    };

    let mcp_doc = run_stdio_mcp_tool("w1:p1", "doctor", json!({}));
    assert_eq!(mcp_doc["structuredContent"]["ok"], cli_doc["ok"]);
    assert_eq!(
        mcp_doc["isError"],
        !cli_doc["ok"].as_bool().unwrap_or(false)
    );
    assert_eq!(
        mcp_doc["structuredContent"]["error"]["code"],
        cli_doc["error"]["code"]
    );
    assert_eq!(
        mcp_doc["structuredContent"]["error"]["stage"],
        cli_doc["error"]["stage"]
    );
    assert_eq!(
        mcp_doc["structuredContent"]["error"]["target"],
        cli_doc["error"]["target"]
    );
    assert_eq!(
        mcp_doc["structuredContent"]["error"]["next_step"],
        cli_doc["error"]["next_step"]
    );
    assert!(!mcp_doc.to_string().contains("DEADBEEF"));
    let mcp_checks = mcp_doc["structuredContent"]["data"]["checks"]
        .as_array()
        .unwrap();
    let mcp_deliv = mcp_checks
        .iter()
        .find(|c| c["layer"] == "daemon" && c["component"] == "delivery_state")
        .unwrap();
    assert_eq!(mcp_deliv["code"], "delivery_unknown");
    assert_eq!(mcp_deliv["delivery"], "unknown");

    // CLI `who --json` and formal stdio MCP `tools/call who` agree on stage/target/delivery/next_step on error.
    let cli_who = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p9")
        .output()
        .unwrap();
    assert_eq!(cli_who.status.code(), Some(9));
    let cli_who_doc: Value = serde_json::from_slice(&cli_who.stdout).unwrap();
    let mcp_who_doc = run_stdio_mcp_tool("w1:p9", "who", json!({"json": true}));
    assert_eq!(mcp_who_doc["isError"], true);
    assert_eq!(mcp_who_doc["structuredContent"]["ok"], false);
    assert_eq!(
        cli_who_doc["error"],
        mcp_who_doc["structuredContent"]["error"]
    );
    assert_eq!(cli_who_doc["error"]["exit_code"], 9);
    assert_eq!(cli_who_doc["error"]["code"], "identity_unverified");
    assert_eq!(cli_who_doc["error"]["stage"], "identity");
    assert_eq!(cli_who_doc["error"]["host"], "herdr");
    assert!(cli_who_doc["error"]["next_step"].is_string());
}

/// Regression tests for MF-20 (Q26 strict 7-layer ordering + upfront active service-startup notice)
/// and MF-19a (`ask --json` exit 6/7 durable `"data"` + `--json` parse error JSON output across CLI).
#[test]
fn mf20_doctor_layer_order_and_upfront_notice_and_mf19a_cli_json_contracts() {
    let sb = DoctorSandbox::new();
    // Custom mock `herdr` that supports `agent list`, `agent get`, and `agent prompt` returning
    // `agent_prompt_stalled` (exit 7) or `agent_blocked` (exit 6) on demand!
    let herdr_script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"
case "${1:-}" in
  --version) printf 'herdr 0.9.5-mock\n' ;;
  integration) printf 'claude: current (/mock)\ncodex: current (/mock)\n' ;;
  session)
    if [ "${2:-}" = list ]; then
      printf '{"sessions":[{"name":"default","running":true,"socket_path":"%s/herdr.sock"}]}\n' "$state"
    fi
    ;;
  agent)
    case "${2:-}" in
      list) cat "$state/agents.json" ;;
      get)
        target=$3
        if [ "$target" = "w1:p1" ] || [ "$target" = "web" ]; then
          printf '{"result":{"agent":{"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"s-web"},"tokens":{"name":"web"}}}}\n'
        elif [ "$target" = "w1:p2" ] || [ "$target" = "db" ]; then
          printf '{"result":{"agent":{"pane_id":"w1:p2","name":"db","agent":"claude","agent_status":"idle","cwd":"/tmp/db","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"s-db"},"tokens":{"name":"db"}}}}\n'
        else
          printf '{"error":{"code":"not_found","message":"no agent"}}\n' >&2
          exit 1
        fi
        ;;
      prompt)
        mode=$(cat "$state/prompt_mode" 2>/dev/null || echo stalled)
        if [ "$mode" = "blocked" ]; then
          printf '{"error":{"code":"agent_blocked","message":"waiting on approval"}}\n' >&2
          exit 1
        elif [ "$mode" = "rejected" ]; then
          printf '{"error":{"code":"pane_closed","message":"pane closed"}}\n' >&2
          exit 1
        else
          printf '{"error":{"code":"agent_prompt_stalled","message":"prompt stalled"}}\n' >&2
          exit 1
        fi
        ;;
      read)
        printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        ;;
    esac
    ;;
  pane)
    printf '{"error":{"code":"not_found","message":"no pane"}}\n' >&2
    exit 1
    ;;
esac
"#;
    write_exec(&sb.bin_dir.join("herdr"), herdr_script);
    fs::write(sb.mock_state.join("herdr.sock"), "mock").unwrap();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
          {"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"s-web"},"tokens":{"name":"web"}},
          {"pane_id":"w1:p2","name":"db","agent":"claude","agent_status":"idle","cwd":"/tmp/db","state_change_seq":1,"agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"s-db"},"tokens":{"name":"db"}}
        ]}}"#,
    )
    .unwrap();

    // 1. MF-20: Active `doctor --json` MUST place checks in exact Q26 monotonic 7-layer order:
    //    `install`, `version`, `daemon`, `host`, `identity`, `login`, `management`, with
    //    `daemon_version` inside `version` BEFORE any `daemon` check!
    let active_json = sb
        .cmd(&["doctor", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", sb.mock_state.join("herdr.sock"))
        .output()
        .unwrap();
    let doc: Value = serde_json::from_slice(&active_json.stdout).unwrap();
    let checks = doc["data"]["checks"].as_array().unwrap();
    let layer_rank = |l: &str| -> usize {
        match l {
            "install" => 0,
            "version" => 1,
            "daemon" => 2,
            "host" => 3,
            "identity" => 4,
            "login" => 5,
            "management" => 6,
            other => panic!("unexpected doctor layer {other}"),
        }
    };
    let mut prev_rank = 0usize;
    let mut saw_daemon_version = false;
    for chk in checks {
        let l = chk["layer"].as_str().unwrap();
        let rank = layer_rank(l);
        assert!(
            rank >= prev_rank,
            "MF-20: doctor checks out of Q26 7-layer order (saw {l} after rank {prev_rank}): {checks:?}"
        );
        prev_rank = rank;
        if l == "version" && chk["component"] == "daemon" {
            saw_daemon_version = true;
        }
    }
    assert!(
        saw_daemon_version,
        "expected version/daemon check in active doctor output"
    );

    // 2. MF-20: Non-JSON active `doctor` prints upfront active service-startup notice on stdout
    //    as the very first line; `--no-start` does NOT print the active startup notice.
    let active_txt = sb
        .cmd(&["doctor"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", sb.mock_state.join("herdr.sock"))
        .output()
        .unwrap();
    let first_line = String::from_utf8_lossy(&active_txt.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    assert!(
        first_line.contains("active check may start the patmat daemon"),
        "MF-20: expected upfront active startup notice as first line, got: {first_line:?}"
    );
    let passive_txt = sb.cmd(&["doctor", "--no-start"]).output().unwrap();
    let passive_stdout = String::from_utf8_lossy(&passive_txt.stdout);
    assert!(!passive_stdout.contains("active check may start the patmat daemon"));

    // 3. MF-19a: `ask --json` hitting `pane_closed` (exit 6) and `agent_prompt_stalled` (exit 7)
    //    MUST include the durable `RequestRecord` in `"data"` alongside `"ok": false` and `"error"`.
    //    (Run `rejected` before `stalled` because Phase 3 #39 pauses `db` after `delivery_unknown`.)
    for (mode, exp_exit, exp_code, exp_deliv) in [
        ("rejected", 6, "delivery_failed", "failed"),
        ("stalled", 7, "delivery_unknown", "unknown"),
    ] {
        fs::write(sb.mock_state.join("prompt_mode"), mode).unwrap();
        let mut child = sb
            .cmd(&["ask", "db", "-s", "mf19-test", "--json"])
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("HERDR_SOCKET_PATH", sb.mock_state.join("herdr.sock"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"hello mf19")
            .unwrap();
        drop(child.stdin.take());
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(exp_exit),
            "mode={mode}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["ok"], false);
        assert_eq!(j["error"]["code"], exp_code);
        assert!(
            j["data"].is_object(),
            "MF-19a: ask --json exit {exp_exit} MUST include durable data object: {j}"
        );
        assert_eq!(j["data"]["id"], j["error"]["request_id"]);
        assert_eq!(j["data"]["delivery"], exp_deliv);
        assert_eq!(j["data"]["to"]["pane_id"], "w1:p2");
    }

    // Subsequent ask to paused `db` after `delivery_unknown` queues with `target_paused` (#39 AC4).
    fs::write(sb.mock_state.join("prompt_mode"), "blocked").unwrap();
    let mut paused_child = sb
        .cmd(&["ask", "db", "-s", "mf19-paused", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .env("HERDR_SOCKET_PATH", sb.mock_state.join("herdr.sock"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        paused_child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"after unknown")
            .unwrap();
    }
    drop(paused_child.stdin.take());
    let paused_out = paused_child.wait_with_output().unwrap();
    assert_eq!(paused_out.status.code(), Some(0));
    let pj: Value = serde_json::from_slice(&paused_out.stdout).unwrap();
    assert_eq!(pj["data"]["delivery"], "queued");
    assert_eq!(pj["data"]["defer_reason"], "target_paused");
    assert_eq!(pj["data"]["target_paused_reason"], "delivery_unknown");

    // 4. MF-19a: Parse errors across ALL JSON-capable CLI commands emit one structured JSON error
    //    on stdout regardless of whether `--json` appears BEFORE or AFTER the bad flag!
    for args in [
        vec!["who", "--json", "--bad"],
        vec!["who", "--bad", "--json"],
        vec!["doctor", "--bad", "--json"],
        vec!["spawn", "codex", "--bad", "--json"],
        vec!["dismiss", "foo", "--bad", "--json"],
        vec!["ask", "--bad", "--json"],
        vec!["card", "--bad", "--json"],
        vec!["tell", "--bad", "--json"],
        vec!["daemon", "status", "--json", "--bad"],
        vec!["daemon", "status", "--bad", "--json"],
        vec!["reply", "--bad", "--json"],
        vec!["result", "--bad", "--json"],
    ] {
        let out = sb.cmd(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "parse error must exit 2: {args:?}"
        );
        let j: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "MF-19a: {args:?} MUST emit valid JSON error on stdout (err={e}): stdout={:?} stderr={:?}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        assert_eq!(j["ok"], false, "expected ok:false for {args:?}: {j}");
        assert_eq!(
            j["error"]["code"], "usage",
            "expected usage error for {args:?}: {j}"
        );
    }
}

#[test]
fn issue47_doctor_no_start_reports_manual_stop_login_item_last_error_and_queue_gate() {
    let sb = DoctorSandbox::new();
    sb.install_mock_herdr();
    let service_dir = sb.state_dir.join("service-isolated");
    fs::create_dir_all(&service_dir).unwrap();

    // 1. Start then manually stop the daemon so service-state.json records paused_by_manual_stop.
    let start = sb
        .cmd(&["daemon", "start", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .output()
        .unwrap();
    assert!(start.status.success());
    let stop = sb
        .cmd(&["daemon", "stop", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .output()
        .unwrap();
    assert!(stop.status.success());
    assert!(!sb.socket_path.exists());

    // 2. Seed a degraded service unit (unsafe KeepAlive=true / Restart=always), a redacted
    //    last_error in service-state.json, and an armed queue-resume-gate.json.
    let platform = patmat_core::service::TargetPlatform::current()
        .unwrap_or(patmat_core::service::TargetPlatform::MacosArm64);
    let unit_fname = Path::new(platform.default_service_unit_rel_path())
        .file_name()
        .unwrap();
    let unit_path = service_dir.join(unit_fname);
    let degraded_unit = match platform.service_manager_kind() {
        patmat_core::service::ServiceManagerKind::Launchd => {
            "<plist><dict><key>Label</key><string>com.patmat.daemon</string><key>KeepAlive</key><true/></dict></plist>"
        }
        patmat_core::service::ServiceManagerKind::SystemdUser => "[Service]\nRestart=always\n",
        patmat_core::service::ServiceManagerKind::WindowsLoginItem => "@echo off\r\n",
    };
    fs::write(&unit_path, degraded_unit).unwrap();

    let state_path = sb.state_dir.join("service-state.json");
    let mut svc_rec: patmat_core::service::ServiceLifecycleRecord =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    svc_rec.last_error = Some(patmat_core::service::LastDaemonError::redacted(
        1_700_000_000_000,
        "host_unavailable",
        Some("ipc".into()),
        Some("who".into()),
        "daemon returned 'host_unavailable' for who",
        Some("Verify herdr is installed and run `patmat doctor`.".into()),
    ));
    fs::write(&state_path, serde_json::to_vec_pretty(&svc_rec).unwrap()).unwrap();
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();

    let gate_path = sb.state_dir.join("queue-resume-gate.json");
    let gate = patmat_core::service::QueueResumeGateRecord::armed(
        patmat_core::service::QueuePauseReason::UninstallPreservedData,
        1_700_000_000_000,
        Some("0.1.0".into()),
        patmat_core::service::UninstallWorkSummary {
            running_count: 0,
            queued_count: 2,
            delivery_unknown_count: 1,
            items: Vec::new(),
            source: "test".into(),
        },
    );
    fs::write(&gate_path, serde_json::to_vec_pretty(&gate).unwrap()).unwrap();
    fs::set_permissions(&gate_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 3. Run `doctor --no-start --json` -> strictly zero-wake & reports every required signal!
    let out = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .output()
        .unwrap();
    assert!(
        !sb.socket_path.exists(),
        "doctor --no-start must remain strictly zero-wake"
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        !doc["data"]["wake_operations"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !doc["data"]["passive_operations"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let checks = doc["data"]["checks"].as_array().unwrap();
    let daemon_chk = checks
        .iter()
        .find(|c| c["layer"] == "daemon" && c["component"] == "daemon")
        .unwrap();
    assert_eq!(daemon_chk["status"], "warn");
    assert_eq!(daemon_chk["code"], "daemon_stopped");
    assert_eq!(daemon_chk["wakes_service"], false);
    assert!(
        daemon_chk["message"]
            .as_str()
            .unwrap()
            .contains("manual `daemon stop`")
    );

    let login_chk = checks
        .iter()
        .find(|c| c["layer"] == "daemon" && c["component"] == "login_autostart")
        .unwrap();
    assert_eq!(login_chk["status"], "warn");
    assert_eq!(login_chk["code"], "login_autostart_degraded");
    assert_eq!(login_chk["wakes_service"], false);

    let err_chk = checks
        .iter()
        .find(|c| c["layer"] == "daemon" && c["component"] == "last_error")
        .unwrap();
    assert_eq!(err_chk["status"], "warn");
    assert_eq!(err_chk["code"], "host_unavailable");
    assert_eq!(err_chk["wakes_service"], false);

    let gate_chk = checks
        .iter()
        .find(|c| c["layer"] == "daemon" && c["component"] == "queue_resume_gate")
        .unwrap();
    assert_eq!(gate_chk["status"], "warn");
    assert_eq!(gate_chk["code"], "queue_paused_pending_confirm");
    assert_eq!(gate_chk["wakes_service"], false);

    // 4. Replace degraded unit with policy-compliant preview -> login_autostart turns `pass`!
    //    On Linux systemd, `WantedBy=default.target` alone without a `default.target.wants`
    //    symlink must first report `login_autostart_disabled`, then turn `pass` once enabled.
    let valid_unit = patmat_core::service::ServiceUnitPolicy::default()
        .render_unit_preview(platform, "/tmp/patmat-rs");
    fs::write(&unit_path, valid_unit).unwrap();
    if platform.service_manager_kind() == patmat_core::service::ServiceManagerKind::SystemdUser {
        let out_no_wants = sb
            .cmd(&["doctor", "--no-start", "--json"])
            .env("PATMAT_SERVICE_DIR", &service_dir)
            .output()
            .unwrap();
        let doc_no_wants: Value = serde_json::from_slice(&out_no_wants.stdout).unwrap();
        let login_no_wants = doc_no_wants["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["layer"] == "daemon" && c["component"] == "login_autostart")
            .unwrap();
        assert_eq!(login_no_wants["status"], "warn");
        assert_eq!(login_no_wants["code"], "login_autostart_disabled");

        let wants_dir = service_dir.join("default.target.wants");
        fs::create_dir_all(&wants_dir).unwrap();
        std::os::unix::fs::symlink(
            format!("../{}", unit_fname.to_string_lossy()),
            wants_dir.join(unit_fname),
        )
        .unwrap();
    }
    let out2 = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATMAT_SERVICE_DIR", &service_dir)
        .output()
        .unwrap();
    assert!(!sb.socket_path.exists());
    let doc2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    let login_chk2 = doc2["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["layer"] == "daemon" && c["component"] == "login_autostart")
        .unwrap();
    assert_eq!(login_chk2["status"], "pass");
    assert_eq!(login_chk2["wakes_service"], false);
}
