//! Shared isolated desktop integration test harness for `#16`–`#19` (`tests/desktop_<product>.rs`)
//! and P0 security regression tests (`tests/management_integration.rs`), per ruling #83.
//!
//! Include from any `#![cfg(feature = "test-support")]` integration test via:
//! ```ignore
//! #[path = "common/desktop.rs"]
//! mod desktop_common;
//! ```
//!
//! Security & isolation guarantees:
//! - Uses an isolated temp `HOME`, `PATMAT_STATE_DIR`, short `/private/tmp/pmdesk-*` `PATMAT_SOCKET`,
//!   `PATMAT_TEST_MODE=1`, `MOCK_STATE`, and sanitized `PATH`.
//! - Calls `env_clear()` on every child process so inherited `HERDR_*`, `HC_*`, `CODEX_*`,
//!   `PATMAT_*`, `DSH_*`, etc. can never leak into tests.
//! - Origin fixtures ALWAYS populate `chains` in `test_origin_policy.json` (NEVER `allowed_clients`),
//!   so isolated MCP tests exercise the full production `evaluate_origin_with_invariants` +
//!   `DesktopProfile::evaluate_origin` pipeline end-to-end.
//! - `Drop` stops the isolated daemon and kills any running MCP child cleanly.

#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use patmat::desktop::{
    ProcessArgvRole, SigningPolicy, VerifiedChain, VerifiedCodeSignature, VerifiedProcessNode,
};
use serde_json::{Value, json};
use tempfile::TempDir;

/// Seeded two-host mock workspace fixture (`herdr/alpha`, `herdr/beta`, `hc/app`).
#[derive(Clone, Debug)]
pub struct TwoHostFixture {
    pub herdr_alpha_socket: String,
    pub herdr_beta_socket: String,
}

/// Isolated test sandbox owning a temp `HOME`, daemon state dir, socket dir, mock hosts, and
/// mock `.app` bundles. Stops the daemon automatically on drop.
pub struct DesktopSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    apps_dir: PathBuf,
}

impl DesktopSandbox {
    pub fn new() -> Self {
        let root = TempDir::new().expect("create temp root");
        let sock_dir = tempfile::Builder::new()
            .prefix("pmdesk-")
            .tempdir_in("/private/tmp")
            .expect("create short socket dir in /private/tmp");
        fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 sock_dir");

        let bin_dir = root.path().join("bin");
        let home_dir = root.path().join("home");
        let mock_state = root.path().join("mock-state");
        let state_dir = root.path().join("daemon-state");
        let apps_dir = root.path().join("Applications");
        fs::create_dir_all(&bin_dir).expect("create bin_dir");
        fs::create_dir_all(&home_dir).expect("create home_dir");
        fs::create_dir_all(&mock_state).expect("create mock_state");
        fs::create_dir_all(&state_dir).expect("create state_dir");
        fs::create_dir_all(&apps_dir).expect("create apps_dir");
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 state_dir");

        let socket_path = sock_dir.path().join("d.sock");
        DesktopSandbox {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            mock_state,
            state_dir,
            socket_path,
            apps_dir,
        }
    }

    pub fn patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn apps_dir(&self) -> &Path {
        &self.apps_dir
    }

    pub fn mock_state(&self) -> &Path {
        &self.mock_state
    }

    pub fn bin_dir(&self) -> &Path {
        &self.bin_dir
    }

    pub fn path_env(&self) -> String {
        let jq_dir = Command::new("which")
            .arg("jq")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| {
                Path::new(s.trim())
                    .parent()
                    .map(|p| p.display().to_string())
            })
            .unwrap_or_else(|| "/opt/homebrew/bin".into());
        format!(
            "{}:{jq_dir}:/usr/bin:/bin:/usr/sbin:/sbin",
            self.bin_dir.display()
        )
    }

    pub fn set_auth_policy(&self, policy: Value) {
        fs::write(
            self.state_dir.join("test_auth_policy.json"),
            serde_json::to_string(&policy).expect("serialize auth policy"),
        )
        .expect("write test_auth_policy.json");
    }

    pub fn approve_cli_auth(&self) {
        self.set_auth_policy(json!({ "mode": "approve" }));
    }

    pub fn deny_cli_auth(&self) {
        self.set_auth_policy(json!({ "mode": "deny" }));
    }

    pub fn set_origin_policy(&self, policy: Value) {
        fs::write(
            self.state_dir.join("test_origin_policy.json"),
            serde_json::to_string(&policy).expect("serialize origin policy"),
        )
        .expect("write test_origin_policy.json");
    }

    /// Configure `test_origin_policy.json` with `allow_mock_bundles: true` and explicit per-client
    /// `VerifiedChain` fixtures (NEVER `allowed_clients`), exercising the full production
    /// provenance & `DesktopProfile::evaluate_origin` pipeline inside the daemon.
    pub fn set_mock_chains(&self, chains: &[(&str, VerifiedChain)]) {
        let map: HashMap<String, VerifiedChain> = chains
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        self.set_origin_policy(json!({
            "allow_mock_bundles": true,
            "chains": map,
        }));
    }

    pub fn set_mock_chain(&self, client_id: &str, chain: &VerifiedChain) {
        self.set_mock_chains(&[(client_id, chain.clone())]);
    }

    /// Clear all configured chains (keeping `allow_mock_bundles: true` so pairing tests work while
    /// runtime origin verification fails closed).
    pub fn clear_mock_chains(&self) {
        self.set_origin_policy(json!({
            "allow_mock_bundles": true,
            "chains": {},
        }));
    }

    /// Create a mock signed `.app` bundle with realistic Apple Generic Developer ID metadata and
    /// return its canonicalized path.
    pub fn create_mock_app(
        &self,
        name: &str,
        bundle_id: &str,
        team_id: &str,
        signing_policy: SigningPolicy,
    ) -> PathBuf {
        let dr = format!(
            "identifier \"{bundle_id}\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"{team_id}\""
        );
        self.create_mock_app_custom(
            name,
            json!({
                "bundle_id": bundle_id,
                "signing_id": bundle_id,
                "team_id": team_id,
                "signing_policy": signing_policy,
                "designated_requirement": dr,
                "signature_valid": true,
            }),
        )
    }

    /// Create a mock `.app` bundle with arbitrary `Contents/patmat-mock-bundle.json` metadata
    /// (for negative signing/policy tests) and return its canonicalized path.
    pub fn create_mock_app_custom(&self, name: &str, meta: Value) -> PathBuf {
        let app = self.apps_dir.join(format!("{name}.app"));
        let contents = app.join("Contents");
        let macos = contents.join("MacOS");
        fs::create_dir_all(&macos).expect("create mock app Contents/MacOS");
        fs::write(
            contents.join("patmat-mock-bundle.json"),
            serde_json::to_string_pretty(&meta).expect("serialize mock bundle meta"),
        )
        .expect("write patmat-mock-bundle.json");
        let bin = macos.join(name);
        if !bin.exists() {
            fs::write(&bin, "#!/bin/sh\nexit 0\n").expect("write mock main exe");
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
                .expect("chmod mock main exe");
        }
        fs::canonicalize(&app).expect("canonicalize mock app")
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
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

    pub fn run_cmd(&self, args: &[&str], envs: &[(&str, &str)], stdin: Option<&str>) -> Output {
        let mut cmd = self.cmd(args);
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        if let Some(input) = stdin {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().expect("spawn patmat-rs");
            if let Some(mut s) = child.stdin.take() {
                s.write_all(input.as_bytes()).expect("write stdin");
            }
            child.wait_with_output().expect("wait patmat-rs")
        } else {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            cmd.output().expect("run patmat-rs")
        }
    }

    pub fn pair_desktop(&self, client_id: &str, app_path: &Path) -> Output {
        self.run_cmd(
            &[
                "manage",
                "pair",
                client_id,
                "--app",
                app_path.to_str().expect("utf8 app_path"),
                "--json",
            ],
            &[],
            None,
        )
    }

    pub fn revoke_desktop(&self, client_id: &str) -> Output {
        self.run_cmd(&["manage", "revoke", client_id, "--json"], &[], None)
    }

    pub fn connections_json(&self) -> Value {
        let out = self.run_cmd(&["manage", "connections", "--json"], &[], None);
        assert!(
            out.status.success(),
            "manage connections failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("parse connections json")
    }

    pub fn spawn_manage_mcp(&self, client_id: &str, extra_envs: &[(&str, &str)]) -> McpClient {
        self.spawn_mcp(&["mcp", "--manage", "--client", client_id], extra_envs)
    }

    pub fn spawn_ordinary_mcp(&self, envs: &[(&str, &str)]) -> McpClient {
        self.spawn_mcp(&["mcp"], envs)
    }

    pub fn spawn_mcp(&self, args: &[&str], envs: &[(&str, &str)]) -> McpClient {
        let mut cmd = self.cmd(args);
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn mcp");
        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = BufReader::new(child.stdout.take().expect("mcp stdout"));
        McpClient {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    pub fn daemon_status(&self) -> Value {
        let out = self.run_cmd(&["daemon", "status", "--json"], &[], None);
        assert!(
            out.status.success(),
            "daemon status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("parse daemon status")
    }

    pub fn active_waiters(&self) -> u64 {
        self.daemon_status()["data"]["active_waiters"]
            .as_u64()
            .unwrap_or(0)
    }

    pub fn wait_for_waiters(&self, target: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.active_waiters() == target {
                return true;
            }
            thread::sleep(Duration::from_millis(25));
        }
        self.active_waiters() == target
    }

    pub fn deliveries(&self) -> Vec<Value> {
        let path = self.mock_state.join("deliveries");
        let Ok(raw) = fs::read_to_string(path) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("parse delivery json"))
            .collect()
    }

    pub fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"
sock="${HERDR_SOCKET_PATH:-default}"
agents_file="$state/agents.json"
if [ -f "$state/session_agents.json" ]; then
  if jq -e --arg s "$sock" 'has($s)' "$state/session_agents.json" >/dev/null 2>&1; then
    agents_file="$state/tmp_agents_$$.json"
    jq -c --arg s "$sock" '.[$s]' "$state/session_agents.json" >"$agents_file"
    trap 'rm -f "$agents_file"' EXIT
  fi
fi
case "${1:-}" in
  session)
    if [ "${2:-}" = list ] && [ -f "$state/sessions.json" ]; then
      cat "$state/sessions.json"
    fi
    ;;
  agent)
    sub=${2:-}; shift 2
    case "$sub" in
      list)
        cat "$agents_file"
        ;;
      get)
        target=$1
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$agents_file")
        if [ -z "$out" ]; then
          printf '{"error":{"code":"not_found","message":"no agent %s"}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      prompt)
        target=$1 text=$2
        mode=$(cat "$state/prompt_mode" 2>/dev/null || echo ok)
        if [ "$mode" != blocked ] && [ "$mode" != rejected ]; then
          jq -cn --arg s "$sock" --arg p "$target" --arg t "$text" '{host:"herdr", socket:$s, pane:$p, text:$t}' >>"$state/deliveries"
        fi
        case "$mode" in
          ok) printf '{"result":{"ok":true}}\n' ;;
          blocked) printf '{"error":{"code":"agent_blocked","message":"blocked"}}\n' >&2; exit 1 ;;
          rejected) printf '{"error":{"code":"pane_closed","message":"pane closed"}}\n' >&2; exit 1 ;;
        esac
        ;;
    esac
    ;;
esac
"#;
        write_executable(&self.bin_dir.join("herdr"), script);
    }

    pub fn install_mock_hc(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/hc.log"
if [ -f "$state/hc_down" ]; then
  printf 'herdr-core is not running\n' >&2
  exit 1
fi
case "${1:-}" in
  connect)
    cat >/dev/null
    cat "$state/terminals.json"
    ;;
  get)
    addr=$2
    out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0] // empty' "$state/terminals.json")
    if [ -z "$out" ]; then
      printf '{"error":{"kind":"not_found","message":"no terminal %s"}}\n' "$addr" >&2
      exit 1
    fi
    printf '%s\n' "$out"
    ;;
  send)
    addr=$2; text=$3
    mode=$(cat "$state/send_mode" 2>/dev/null || echo started)
    [ "$mode" = blocked ] || jq -cn --arg p "$addr" --arg t "$text" '{host:"hc", socket:"default", pane:$p, text:$t}' >>"$state/deliveries"
    case "$mode" in
      started) printf '{"started":true}\n' ;;
      blocked) printf '{"error":{"kind":"blocked","message":"blocked"}}\n' >&2; exit 1 ;;
    esac
    ;;
esac
"#;
        write_executable(&self.bin_dir.join("hc"), script);
    }

    /// Install mock `herdr` and `hc` binaries and seed two `herdr` sessions (`alpha`, `beta`)
    /// containing duplicate `db@w1:p2` targets plus `hc/app/ops@t1`.
    pub fn seed_two_host_roster(&self) -> TwoHostFixture {
        self.install_mock_herdr();
        self.install_mock_hc();

        let sock_alpha = self.mock_state.join("alpha.sock");
        let sock_beta = self.mock_state.join("beta.sock");
        fs::write(&sock_alpha, "").expect("write alpha.sock");
        fs::write(&sock_beta, "").expect("write beta.sock");
        let sock_a = sock_alpha.to_string_lossy().into_owned();
        let sock_b = sock_beta.to_string_lossy().into_owned();

        fs::write(
            self.mock_state.join("sessions.json"),
            serde_json::to_string(&json!({
                "sessions": [
                    { "name": "alpha", "socket_path": sock_a, "running": true, "generation": "gen-alpha-1" },
                    { "name": "beta", "socket_path": sock_b, "running": true, "generation": "gen-beta-1" }
                ]
            }))
            .expect("serialize sessions"),
        )
        .expect("write sessions.json");

        fs::write(
            self.mock_state.join("session_agents.json"),
            serde_json::to_string(&json!({
                sock_a.clone(): {
                    "result": {
                        "agents": [
                            {
                                "pane_id": "w1:p1", "name": "web", "agent": "claude",
                                "agent_status": "idle", "cwd": "/tmp/alpha-web", "tab_id": "t1",
                                "state_change_seq": 1, "agent_session": { "value": "alpha-web-1" },
                                "tokens": { "name": "web", "short": "前端", "role": "Alpha Web", "doing": "ui" }
                            },
                            {
                                "pane_id": "w1:p2", "name": "db", "agent": "codex",
                                "agent_status": "idle", "cwd": "/tmp/alpha-db", "tab_id": "t2",
                                "state_change_seq": 1, "agent_session": { "value": "alpha-db-1" },
                                "tokens": { "name": "db", "short": "数据库", "role": "Alpha DB", "doing": "schema" }
                            }
                        ]
                    }
                },
                sock_b.clone(): {
                    "result": {
                        "agents": [
                            {
                                "pane_id": "w1:p2", "name": "db", "agent": "codex",
                                "agent_status": "idle", "cwd": "/tmp/beta-db", "tab_id": "t2",
                                "state_change_seq": 1, "agent_session": { "value": "beta-db-1" },
                                "tokens": { "name": "db", "short": "数据库", "role": "Beta DB", "doing": "perf" }
                            },
                            {
                                "pane_id": "w1:p3", "name": "qa", "agent": "claude",
                                "agent_status": "idle", "cwd": "/tmp/beta-qa", "tab_id": "t3",
                                "state_change_seq": 1, "agent_session": { "value": "beta-qa-1" },
                                "tokens": { "name": "qa", "short": "测试", "role": "Beta QA", "doing": "regression" }
                            }
                        ]
                    }
                }
            }))
            .expect("serialize session_agents"),
        )
        .expect("write session_agents.json");

        fs::write(
            self.mock_state.join("terminals.json"),
            serde_json::to_string(&json!({
                "result": {
                    "terminals": [
                        {
                            "address": "t1",
                            "state": "live",
                            "reported": true,
                            "cwd": "/tmp/hc-ops",
                            "created_ms": 1797118200000_u64,
                            "terminal_id": "hc-term-ops-1",
                            "foreground": { "name": "claude", "pid": 4001 },
                            "program": { "name": "claude", "pid": 4001 },
                            "status": { "app": "claude", "state": "idle" },
                            "labels": { "patmat.name": "ops", "patmat.short": "运维", "patmat.role": "Infra" }
                        }
                    ]
                }
            }))
            .expect("serialize terminals"),
        )
        .expect("write terminals.json");

        TwoHostFixture {
            herdr_alpha_socket: sock_a,
            herdr_beta_socket: sock_b,
        }
    }

    pub fn stop_daemon(&self) {
        for _ in 0..15 {
            let stop_out = self.cmd(&["daemon", "stop"]).output();
            if matches!(stop_out, Ok(ref o) if o.status.success()) {
                return;
            }
            if !self.socket_path.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(40));
        }
    }
}

impl Default for DesktopSandbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for DesktopSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

/// Interactive JSON-RPC 2.0 stdio client driving a real `patmat-rs mcp ...` subprocess.
pub struct McpClient {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
}

impl McpClient {
    pub fn send_raw(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("mcp stdin still open");
        writeln!(
            stdin,
            "{}",
            serde_json::to_string(msg).expect("serialize mcp msg")
        )
        .expect("write mcp stdin");
        stdin.flush().expect("flush mcp stdin");
    }

    pub fn recv(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read mcp stdout");
        assert!(n > 0, "MCP process closed stdout unexpectedly");
        serde_json::from_str(line.trim()).expect("parse mcp json")
    }

    pub fn initialize(&mut self) -> Value {
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        }));
        self.recv()
    }

    pub fn send_initialized(&mut self) {
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
    }

    pub fn tools_list(&mut self, id: i64) -> Value {
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/list"
        }));
        self.recv()
    }

    pub fn send_tool_call(&mut self, id: i64, name: &str, arguments: Value, meta: Option<Value>) {
        let mut params = json!({
            "name": name,
            "arguments": arguments,
        });
        if let Some(m) = meta {
            params["_meta"] = m;
        }
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": params,
        }));
    }

    pub fn call_tool(
        &mut self,
        id: i64,
        name: &str,
        arguments: Value,
        meta: Option<Value>,
    ) -> Value {
        self.send_tool_call(id, name, arguments, meta);
        self.recv()
    }

    pub fn close_and_wait(&mut self) {
        self.stdin.take();
        let _ = self.child.wait();
    }

    pub fn kill(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        self.kill();
    }
}

fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).expect("write mock script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755 mock script");
}

// ---------------------------------------------------------------------------
// Synthetic `VerifiedChain` & signature fixture builders for provenance tests
// ---------------------------------------------------------------------------

pub fn mock_signed_sig(
    signing_id: &str,
    team_id: &str,
    policy: SigningPolicy,
    matches_paired_requirement: bool,
) -> VerifiedCodeSignature {
    VerifiedCodeSignature {
        valid: true,
        bundle_id: None,
        signing_id: Some(signing_id.to_string()),
        team_id: Some(team_id.to_string()),
        signing_policy: policy,
        cdhash: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
        matches_paired_requirement,
    }
}

pub fn mock_signed_sig_with_bundle(
    bundle_id: &str,
    signing_id: &str,
    team_id: &str,
    policy: SigningPolicy,
    matches_paired_requirement: bool,
) -> VerifiedCodeSignature {
    let mut sig = mock_signed_sig(signing_id, team_id, policy, matches_paired_requirement);
    sig.bundle_id = Some(bundle_id.to_string());
    sig
}

pub fn mock_unsigned_sig() -> VerifiedCodeSignature {
    VerifiedCodeSignature {
        valid: false,
        bundle_id: None,
        signing_id: None,
        team_id: None,
        signing_policy: SigningPolicy::Unsigned,
        cdhash: None,
        matches_paired_requirement: false,
    }
}

pub fn mock_process_node(
    pid: i32,
    ppid: i32,
    start_time_us: u64,
    canonical_executable: PathBuf,
    in_paired_bundle: bool,
    signature: VerifiedCodeSignature,
) -> VerifiedProcessNode {
    VerifiedProcessNode {
        pid,
        ppid,
        start_time_us,
        canonical_executable,
        in_paired_bundle,
        signature,
        argv_role: None,
    }
}

pub fn mock_process_node_with_role(
    pid: i32,
    ppid: i32,
    start_time_us: u64,
    canonical_executable: PathBuf,
    in_paired_bundle: bool,
    signature: VerifiedCodeSignature,
    argv_role: Option<ProcessArgvRole>,
) -> VerifiedProcessNode {
    VerifiedProcessNode {
        pid,
        ppid,
        start_time_us,
        canonical_executable,
        in_paired_bundle,
        signature,
        argv_role,
    }
}

/// Build a valid 0-intermediate direct launch chain: `peer (patmat-rs) -> anchor (main app)`.
pub fn mock_direct_launch_chain(
    canonical_app_path: &Path,
    bundle_id: &str,
    team_id: &str,
    patmat_exe: &Path,
) -> VerifiedChain {
    let app_name = canonical_app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("App");
    let anchor_exe = canonical_app_path.join("Contents/MacOS").join(app_name);
    let peer_exe = fs::canonicalize(patmat_exe).unwrap_or_else(|_| patmat_exe.to_path_buf());
    VerifiedChain {
        paired_app_path: canonical_app_path.to_path_buf(),
        paired_bundle_id: bundle_id.to_string(),
        paired_team_id: team_id.to_string(),
        peer: mock_process_node(
            3000,
            1000,
            3_000_000,
            peer_exe,
            false,
            VerifiedCodeSignature {
                valid: true,
                bundle_id: None,
                signing_id: Some("patmat-rs".to_string()),
                team_id: None,
                signing_policy: SigningPolicy::Adhoc,
                cdhash: None,
                matches_paired_requirement: false,
            },
        ),
        intermediates: Vec::new(),
        anchor: Some(mock_process_node(
            1000,
            1,
            1_000_000,
            anchor_exe,
            true,
            mock_signed_sig_with_bundle(
                bundle_id,
                bundle_id,
                team_id,
                SigningPolicy::AppleGenericDeveloperId,
                true,
            ),
        )),
        truncated: false,
    }
}

/// Build a helper-mediated launch chain linking
/// `peer -> helpers[0] -> ... -> helpers[n-1] -> anchor` with consistent PIDs, PPIDs, and
/// monotonically non-decreasing `start_time_us`.
pub fn mock_helper_launch_chain(
    canonical_app_path: &Path,
    bundle_id: &str,
    team_id: &str,
    mut helpers: Vec<VerifiedProcessNode>,
    patmat_exe: &Path,
) -> VerifiedChain {
    let mut chain = mock_direct_launch_chain(canonical_app_path, bundle_id, team_id, patmat_exe);
    if helpers.is_empty() {
        return chain;
    }
    let anchor_pid = chain.anchor.as_ref().expect("anchor").pid;
    let total = helpers.len();
    for (idx, h) in helpers.iter_mut().enumerate() {
        // Leaf-to-root: helpers[0] is peer's parent; helpers[total-1] is anchor's child.
        h.pid = 2000 + (total - idx) as i32;
        h.start_time_us = 1_500_000 + ((total - idx) as u64) * 100_000;
    }
    for idx in 0..total {
        let next_ppid = if idx + 1 < total {
            helpers[idx + 1].pid
        } else {
            anchor_pid
        };
        helpers[idx].ppid = next_ppid;
    }
    chain.peer.ppid = helpers[0].pid;
    chain.peer.start_time_us = helpers[0].start_time_us + 500_000;
    chain.intermediates = helpers;
    chain
}
