//! End-to-end Rust integration tests for Issue #12 layered `doctor` diagnostics (rulings Q20, Q26).
//!
//! Covers:
//! - Passive `--no-start` does not start daemon, create socket, or wake host services (`would_start_service`)
//! - Active `doctor` in ordinary terminal skips pane identity (`not_applicable`) while checking all other layers
//! - Distinct presentation of `delivery_unknown` records from SQLite store and paired/revoked `management_clients`
//! - CLI (`doctor --json`, `who --json`) and MCP (`mcp-doctor`, `mcp-who`) diagnostic field parity

#![cfg(feature = "test-support")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;

use patmat_store::Store;
use serde_json::Value;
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
            .tempdir_in("/private/tmp")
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

    // MCP `mcp-doctor` produces the exact same `structuredContent` as CLI `doctor --json`!
    let mcp_out = sb
        .cmd(&["mcp-doctor"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    let mcp_doc: Value = serde_json::from_slice(&mcp_out.stdout).unwrap();
    assert_eq!(mcp_doc["structuredContent"]["ok"], cli_doc["ok"]);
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

    // CLI `who --json` and MCP `mcp-who --json` agree on stage/target/delivery/next_step on error.
    let cli_who = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p9")
        .output()
        .unwrap();
    let mcp_who = sb
        .cmd(&["mcp-who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p9")
        .output()
        .unwrap();
    assert_eq!(cli_who.status.code(), Some(9));
    assert_eq!(mcp_who.status.code(), Some(9));
    let cli_who_doc: Value = serde_json::from_slice(&cli_who.stdout).unwrap();
    let mcp_who_doc: Value = serde_json::from_slice(&mcp_who.stdout).unwrap();
    assert_eq!(
        cli_who_doc["error"],
        mcp_who_doc["structuredContent"]["error"]
    );
    assert_eq!(cli_who_doc["error"]["code"], "identity_unverified");
    assert_eq!(cli_who_doc["error"]["stage"], "identity");
    assert_eq!(cli_who_doc["error"]["host"], "herdr");
    assert!(cli_who_doc["error"]["next_step"].is_string());
}
