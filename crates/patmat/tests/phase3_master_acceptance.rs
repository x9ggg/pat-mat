//! Master Installed-Bundle Phase 3 Acceptance Suite (GitHub Issue #53 — `[50] 第三期总验收与四目标发行证据`).
//!
//! Executes AC3, AC4, and AC5 strictly through an **ACTUALLY PACKAGED AND INSTALLED** macOS arm64
//! standalone release bundle (`scripts/package-macos-arm64.sh` -> `install.sh` via `file://` ->
//! `$PATMAT_HOME/scripts/patmat` -> `$PATMAT_HOME/bin/patmat-rs`, with `PATMAT_BIN` UNSET!) inside
//! an isolated temporary sandbox (zero mutations to real user dotfiles, real `~/Library/LaunchAgents`,
//! live `launchctl gui/<uid>`, real desktop configs, or paid live LLM APIs):
//!
//! - **AC3** (`ac3_installed_bundle_offline_restart_repeat_recovery_revoke_parent_exit_impostor`):
//!   Queues work on a busy target from management entries, closes ALL management entries, proves
//!   delivery + SQLite persistence strictly BEFORE reconnect (both explicit `reply` and Codex
//!   `auto_result`), restarts the installed-bundle daemon gracefully AND via `SIGKILL` (repeat
//!   recovery), verifies retrieval by original ID and cross-entry `list_tasks`, covers lost ack /
//!   `delivery_unknown` + human `resolve_delivery` + duplicate-resolution rejection, revocation
//!   (cancelling unstarted queued tasks while continuing in-flight tasks readable from sibling entry),
//!   transient host unreachable vs confirmed parent exit (cleaning ONLY owned sub-agent while
//!   preserving independent colleague), same-name impostor non-inheritance & fail-closed reply, and
//!   strictly zero duplicate execution or notification across all restarts.
//! - **AC4** (`ac4_installed_bundle_dsh_acp_manual_stop_and_crash_restart_continuity_both_roles`):
//!   Launches BOTH an independent Main `dsh` (`manage start --kind dsh`) AND a parent-managed
//!   sub-agent `dsh` (`spawn dsh`) through the installed bundle (`$PATMAT_HOME/bin/patmat-rs dsh-bridge`),
//!   verifies BOTH across **manual `daemon stop` + restart** (Turn 1) AND **crash-restart (`SIGKILL` +
//!   restart)** (Turn 2): identical original ACP OS `exec_pid` & `wrapper_pid`, identical
//!   `acp_session_id`, original task & turn continuity, disconnected output collected cleanly,
//!   **EXACT 1 execution per turn** (`prompt_received`), `startup == 2` (zero new-session
//!   impersonation), `pane_writes.log == 0`, PLUS fail-closed `ContinuityGap` (`allow_silent_redispatch
//!   == false`) when an ACP process dies during outage.
//! - **AC5** (`ac5_installed_bundle_auth_security_relay_migration_desktop_uninstall_reinstall_purge`):
//!   Verifies per-client legacy 3-tool -> 13-tool auth upgrade, unknown-origin rejection (zero side
//!   effects even with stolen/existing token), ambiguous-origin (`deepseek-desktop`) independent human
//!   confirmation (deny vs approve), restricted private file relay non-escalation (ordinary peer `who`
//!   succeeds; all management RPCs fail closed with `not_authorized` exit 9 and zero relay residue),
//!   config/preset/long-term-card migration across v1 -> v2 bundle upgrade + selective desktop setup
//!   (backup, symlink preservation, zero credentials in config, pending-until-connected), default
//!   uninstall pause when running + queued + `delivery_unknown` work exists (zero body leaks), standard
//!   uninstall (`--continue-with-active-work`) preserving personal data & arming `queue-resume-gate.json`,
//!   reinstall + `--login-autostart` holding old queue until explicit `daemon resume-queue --confirm`
//!   while keeping unresolved `delivery_unknown` strictly blocked until `manage resolve-delivery`,
//!   and explicit `--purge-data` refusal while running + clean purge after `daemon stop`.

#![cfg(all(target_os = "macos", feature = "test-support"))]

#[path = "common/desktop.rs"]
mod desktop_common;
#[path = "common/relay_http.rs"]
mod relay_http;

use std::cell::RefCell;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use patmat::desktop::{
    PeerArgvContext, ProcessArgvRole, SigningPolicy, VerifiedChain, antigravity,
    classify_process_argv_with_peer, claude, deepseek, profile_for_client,
};
use patmat_core::identity::HostKind;
use patmat_store::{Store, inspect_active_work_readonly};
use serde_json::{Value, json};
use tempfile::TempDir;

const CODEX_OFFLINE_SID: &str = "53535353-1111-2222-3333-444444444444";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn write_exec(path: &Path, body: &str) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, body).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

fn parse_json_stdout(out: &Output) -> Value {
    let raw = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&raw).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}): status={:?}\nstdout:\n{raw}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn wait_until(timeout: Duration, desc: &str, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        thread::sleep(Duration::from_millis(35));
    }
    panic!("timed out after {timeout:?} waiting for: {desc}");
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn extract_plist_program_args(plist_xml: &str) -> Vec<String> {
    let start = plist_xml
        .find("<key>ProgramArguments</key>")
        .expect("plist missing ProgramArguments key");
    let after = &plist_xml[start..];
    let arr_start = after.find("<array>").expect("missing <array>");
    let arr_end = after.find("</array>").expect("missing </array>");
    let inner = &after[arr_start..arr_end];
    let mut args = Vec::new();
    let mut rest = inner;
    while let Some(s) = rest.find("<string>") {
        let after_open = &rest[s + 8..];
        let e = after_open.find("</string>").expect("unclosed <string>");
        args.push(after_open[..e].to_string());
        rest = &after_open[e + 9..];
    }
    args
}

fn build_claude_desktop_chain(app: &Path, patmat_bin: &Path) -> VerifiedChain {
    let canonical = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
    let disclaimer_exe = canonical.join(claude::DISCLAIMER_HELPER_RELATIVE_PATH);
    let peer_exe = fs::canonicalize(patmat_bin).unwrap_or_else(|_| patmat_bin.to_path_buf());
    let peer_ctx = PeerArgvContext {
        canonical_peer_executable: &peer_exe,
        trusted_patmat_executable: &peer_exe,
    };
    let disclaimer_str = disclaimer_exe.to_string_lossy().into_owned();
    let peer_str = peer_exe.to_string_lossy().into_owned();
    let role = classify_process_argv_with_peer(
        &disclaimer_exe,
        &[
            &disclaimer_str,
            "--pgroup",
            "--",
            &peer_str,
            "mcp",
            "--manage",
            "--client",
            claude::CLIENT_ID,
        ],
        Some(&peer_ctx),
        |p| Some(p.to_path_buf()),
    );
    assert_eq!(role, Some(ProcessArgvRole::ClaudeDisclaimerMcp));
    let sig = desktop_common::mock_signed_sig(
        claude::DISCLAIMER_HELPER_SIGNING_ID,
        claude::EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
        false,
    );
    let helper =
        desktop_common::mock_process_node_with_role(0, 0, 0, disclaimer_exe, true, sig, role);
    desktop_common::mock_helper_launch_chain(
        &canonical,
        claude::EXPECTED_BUNDLE_ID,
        claude::EXPECTED_TEAM_ID,
        vec![helper],
        patmat_bin,
    )
}

fn build_antigravity_chain(app: &Path, patmat_bin: &Path) -> VerifiedChain {
    let canonical = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
    let ls_node = desktop_common::mock_process_node(
        0,
        0,
        0,
        canonical.join(antigravity::LANGUAGE_SERVER_RELATIVE_PATH),
        true,
        desktop_common::mock_signed_sig(
            antigravity::LANGUAGE_SERVER_SIGNING_ID,
            antigravity::TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
    );
    desktop_common::mock_helper_launch_chain(
        &canonical,
        antigravity::BUNDLE_ID,
        antigravity::TEAM_ID,
        vec![ls_node],
        patmat_bin,
    )
}

fn build_deepseek_desktop_chain(app: &Path, patmat_bin: &Path) -> VerifiedChain {
    let canonical = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
    desktop_common::mock_direct_launch_chain(
        &canonical,
        deepseek::EXPECTED_BUNDLE_ID,
        deepseek::EXPECTED_TEAM_ID,
        patmat_bin,
    )
}

fn build_unknown_origin_chain(app: &Path, patmat_bin: &Path) -> VerifiedChain {
    let canonical = fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
    desktop_common::mock_direct_launch_chain(
        &canonical,
        "com.untrusted.unknown.impostor",
        "UNTRUSTED99",
        patmat_bin,
    )
}

// ============================================================================
// Installed-Bundle MCP Client Helper
// ============================================================================

struct InstalledMcp {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl InstalledMcp {
    fn send_json(&mut self, msg: &Value) {
        let line = serde_json::to_string(msg).unwrap();
        let stdin = self.stdin.as_mut().expect("mcp stdin open");
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    fn read_json(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "installed MCP process closed stdout unexpectedly");
        serde_json::from_str(line.trim()).unwrap_or_else(|e| {
            panic!("invalid MCP JSON line ({e}): {line}");
        })
    }

    fn initialize(&mut self) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "issue-53-master-acceptance", "version": "0.1.0" }
            }
        }));
        let resp = self.read_json();
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }));
        resp
    }

    fn tools_list(&mut self) -> Vec<String> {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/list",
            "params": {}
        }));
        let resp = self.read_json();
        resp["result"]["tools"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|t| t["name"].as_str().map(String::from))
            .collect()
    }

    fn call_tool_structured(&mut self, name: &str, arguments: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }));
        let resp = self.read_json();
        if let Some(sc) = resp.pointer("/result/structuredContent") {
            return sc.clone();
        }
        resp
    }

    fn close_and_wait(&mut self) {
        let _ = self.stdin.take();
        let _ = self.child.wait();
    }
}

impl Drop for InstalledMcp {
    fn drop(&mut self) {
        let _ = self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ============================================================================
// Master Installed-Bundle Sandbox (Actual `package-macos-arm64.sh` -> `install.sh`)
// ============================================================================

struct MasterBundleSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    root_dir: PathBuf,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    codex_home: PathBuf,
    config_dir: PathBuf,
    state_dir: PathBuf,
    service_dir: PathBuf,
    apps_dir: PathBuf,
    work_dir: PathBuf,
    install_dir: PathBuf,
    mock_state: PathBuf,
    socket_path: PathBuf,
    herdr_sock: String,
    launchctl_bin: PathBuf,
    launchctl_log: PathBuf,
    launchctl_state: PathBuf,
    deliveries_log: PathBuf,
    pane_writes_log: PathBuf,
    closed_log: PathBuf,
    acp_log: PathBuf,
    daemon_child: RefCell<Option<Child>>,
}

impl MasterBundleSandbox {
    fn new() -> Self {
        let root = TempDir::new().expect("create temp root");
        let sock_dir = tempfile::Builder::new()
            .prefix("pm53-")
            .tempdir_in("/private/tmp")
            .expect("create short socket dir in /private/tmp");
        fs::set_permissions(sock_dir.path(), Permissions::from_mode(0o700)).unwrap();

        let root_dir = root.path().to_path_buf();
        let bin_dir = root_dir.join("bin");
        let home_dir = root_dir.join("home");
        let codex_home = root_dir.join("codex-home");
        let config_dir = home_dir.join(".config/patmat");
        let state_dir = home_dir.join(".local/state/patmat");
        let service_dir = home_dir.join("Library/LaunchAgents");
        let apps_dir = root_dir.join("Applications");
        let work_dir = root_dir.join("work");
        let install_dir = root_dir.join("pat-mat-installed");
        let mock_state = root_dir.join("mock-state");
        let socket_path = sock_dir.path().join("d.sock");
        let xdg_runtime = sock_dir.path().join("xdg");
        let launchctl_bin = bin_dir.join("sandbox-launchctl");
        let launchctl_log = mock_state.join("launchctl.log");
        let launchctl_state = mock_state.join("launchctl.loaded");
        let deliveries_log = mock_state.join("herdr_deliveries.jsonl");
        let pane_writes_log = mock_state.join("pane_writes.log");
        let closed_log = mock_state.join("herdr_closed.log");
        let acp_log = mock_state.join("acp_events.jsonl");

        for d in [
            &bin_dir,
            &home_dir,
            &codex_home.join("sessions/2026/12/18"),
            &config_dir,
            &state_dir,
            &service_dir,
            &apps_dir,
            &work_dir,
            &mock_state,
            &xdg_runtime,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&state_dir, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&xdg_runtime, Permissions::from_mode(0o700)).unwrap();

        let sock_main = sock_dir.path().join("herdr-main.sock");
        fs::write(&sock_main, "").unwrap();
        let herdr_sock = fs::canonicalize(&sock_main)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let sb = MasterBundleSandbox {
            _root: root,
            _sock_dir: sock_dir,
            root_dir,
            bin_dir,
            home_dir,
            codex_home,
            config_dir,
            state_dir,
            service_dir,
            apps_dir,
            work_dir,
            install_dir,
            mock_state,
            socket_path,
            herdr_sock,
            launchctl_bin,
            launchctl_log,
            launchctl_state,
            deliveries_log,
            pane_writes_log,
            closed_log,
            acp_log,
            daemon_child: RefCell::new(None),
        };
        sb.install_sandbox_launchctl();
        sb.install_mock_herdr();
        sb.install_fake_dsh();
        sb.install_dummy_cli("claude");
        sb.install_dummy_cli("codex");
        sb.write_herdr_state(json!({
            "sessions": {
                "main": { "name": "main", "running": true, "socket_path": sb.herdr_sock }
            },
            "panes": {},
            "agents": [],
            "nextPane": 20
        }));
        sb
    }

    fn compiled_patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn installed_launcher(&self) -> PathBuf {
        self.install_dir.join("scripts/patmat")
    }

    fn installed_bin(&self) -> PathBuf {
        self.install_dir.join("bin/patmat-rs")
    }

    fn plist_path(&self) -> PathBuf {
        self.service_dir.join("com.patmat.daemon.plist")
    }

    fn xdg_runtime_dir(&self) -> PathBuf {
        self._sock_dir.path().join("xdg")
    }

    fn path_env(&self) -> String {
        let sys_path =
            std::env::var("PATH").unwrap_or_else(|_| "/opt/homebrew/bin:/usr/bin:/bin".into());
        format!(
            "{}:{}:{sys_path}",
            self.bin_dir.display(),
            self.home_dir.join(".local/bin").display()
        )
    }

    fn apply_sandbox_envs(&self, cmd: &mut Command) {
        cmd.env("PATH", self.path_env());
        cmd.env("HOME", &self.home_dir);
        cmd.env("CODEX_HOME", &self.codex_home);
        cmd.env("MOCK_STATE", &self.mock_state);
        cmd.env("XDG_RUNTIME_DIR", self.xdg_runtime_dir());
        cmd.env("PATMAT_TEST_MODE", "1");
        cmd.env("PATMAT_STATE_DIR", &self.state_dir);
        cmd.env("PATMAT_INSTALL_STATE_DIR", &self.state_dir);
        cmd.env("PATMAT_CONFIG_DIR", &self.config_dir);
        cmd.env("PATMAT_SERVICE_DIR", &self.service_dir);
        cmd.env("PATMAT_SOCKET", &self.socket_path);
        cmd.env("PATMAT_LAUNCHCTL_BIN", &self.launchctl_bin);
        cmd.env("SANDBOX_LAUNCHCTL_LOG", &self.launchctl_log);
        cmd.env("SANDBOX_LAUNCHCTL_STATE", &self.launchctl_state);
        cmd.env("PATMAT_DESKTOP_PROBE_ROOT", &self.apps_dir);
        // CRITICAL: PATMAT_BIN is intentionally UNSET so `$PATMAT_HOME/scripts/patmat` ALWAYS
        // executes `$PATMAT_HOME/bin/patmat-rs` from the actually installed bundle!
    }

    fn install_dummy_cli(&self, name: &str) {
        write_exec(
            &self.bin_dir.join(name),
            &format!("#!/usr/bin/env bash\necho '{name} 0.1.0-mock'\nexit 0\n"),
        );
    }

    fn install_fake_dsh(&self) {
        let peer_script =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dsh/fake_acp_peer.mjs");
        assert!(peer_script.is_file(), "missing fake_acp_peer.mjs");
        let node_bin = Command::new("which")
            .arg("node")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/opt/homebrew/bin/node".into());
        write_exec(
            &self.bin_dir.join("dsh"),
            &format!(
                "#!/bin/sh\nexport FAKE_ACP_LOG={}\nexec {} {} \"$@\"\n",
                sh_quote(&self.acp_log.to_string_lossy()),
                sh_quote(&node_bin),
                sh_quote(&peer_script.to_string_lossy()),
            ),
        );
    }

    fn install_sandbox_launchctl(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
log=${SANDBOX_LAUNCHCTL_LOG:?}
printf '%s\n' "$*" >>"$log"
case "${1:-}" in
  print)
    if [ -f "${SANDBOX_LAUNCHCTL_STATE:-/nonexistent}" ]; then
      printf 'state = waiting\n'
      exit 0
    fi
    exit 113
    ;;
  bootstrap)
    if [ -n "${SANDBOX_LAUNCHCTL_STATE:-}" ]; then
      printf 'loaded\n' >"$SANDBOX_LAUNCHCTL_STATE"
    fi
    exit 0
    ;;
  bootout)
    if [ -n "${SANDBOX_LAUNCHCTL_STATE:-}" ]; then
      rm -f "$SANDBOX_LAUNCHCTL_STATE"
    fi
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#;
        write_exec(&self.launchctl_bin, script);
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");

const stateDir = process.env.MOCK_STATE;
const dbPath = path.join(stateDir, "herdr_state.json");
const delivLog = path.join(stateDir, "herdr_deliveries.jsonl");
const spyLog = path.join(stateDir, "pane_writes.log");
const closedLog = path.join(stateDir, "herdr_closed.log");
const unreachableFlag = path.join(stateDir, "herdr_unreachable.flag");

function load() {
  return JSON.parse(fs.readFileSync(dbPath, "utf8"));
}
function save(db) {
  fs.writeFileSync(dbPath, JSON.stringify(db, null, 2));
}
function isAlive(pid) {
  if (!pid || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch { return false; }
}

let args = process.argv.slice(2);
if (args[0] === "--socket") {
  args = args.slice(2);
}
if (args[0] === "--version") {
  process.stdout.write("herdr 0.9.5-mock\n");
  process.exit(0);
}
if (fs.existsSync(unreachableFlag)) {
  process.stderr.write(JSON.stringify({ error: { code: "host_unavailable", message: "mock herdr temporarily unreachable" } }) + "\n");
  process.exit(1);
}
if (args[0] === "session" && args[1] === "list") {
  const db = load();
  process.stdout.write(JSON.stringify({ sessions: Object.values(db.sessions || {}) }) + "\n");
  process.exit(0);
}
if (args[0] === "workspace" && args[1] === "list") {
  process.stdout.write(JSON.stringify({ result: { workspaces: [{ workspace_id: "ws-1", focused: true }] } }) + "\n");
  process.exit(0);
}
if (args[0] === "pane" && args[1] === "get") {
  const paneId = args[2] || "w1:p1";
  process.stdout.write(JSON.stringify({ result: { pane: { pane_id: paneId, workspace_id: "ws-1" } } }) + "\n");
  process.exit(0);
}
if (args[0] === "pane" && args[1] === "report-metadata") {
  const paneId = args[2];
  const db = load();
  const agent = (db.agents || []).find((a) => a.pane_id === paneId);
  if (agent) {
    agent.tokens = agent.tokens || {};
    let i = 3;
    while (i < args.length) {
      if (args[i] === "--token" && args[i + 1]) {
        const kv = args[i + 1];
        const eq = kv.indexOf("=");
        if (eq > 0) agent.tokens[kv.slice(0, eq)] = kv.slice(eq + 1);
        i += 2;
      } else if (args[i] === "--clear-token" && args[i + 1]) {
        delete agent.tokens[args[i + 1]];
        i += 2;
      } else if (args[i] === "--source" || args[i] === "--ttl-ms") {
        i += 2;
      } else {
        i += 1;
      }
    }
    save(db);
  }
  process.stdout.write(JSON.stringify({ result: { ok: true } }) + "\n");
  process.exit(0);
}
if ((args[0] === "workspace" || args[0] === "tab") && args[1] === "create") {
  const db = load();
  const num = db.nextPane || 20;
  db.nextPane = num + 1;
  const paneId = `w1:p${num}`;
  const tabId = `tab-${num}`;
  db.panes = db.panes || {};
  db.panes[paneId] = { pane_id: paneId, tab_id: tabId, fg_name: "zsh", fg_pid: 0, is_dsh: false };
  save(db);
  process.stdout.write(JSON.stringify({
    result: {
      workspace: { workspace_id: "ws-1" },
      tab: { tab_id: tabId },
      root_pane: { pane_id: paneId }
    }
  }) + "\n");
  process.exit(0);
}
if (args[0] === "pane" && args[1] === "run") {
  const paneId = args[2];
  const cmdStr = args.slice(3).join(" ");
  const isDshBridge = cmdStr.includes("dsh-bridge");
  const child = spawn("/bin/sh", ["-c", `exec ${cmdStr}`], {
    detached: true,
    stdio: "ignore",
    env: process.env,
  });
  child.unref();
  const db = load();
  db.panes = db.panes || {};
  const prev = db.panes[paneId] || { pane_id: paneId, tab_id: null };
  db.panes[paneId] = { ...prev, pane_id: paneId, fg_name: isDshBridge ? "patmat-rs" : "claude", fg_pid: child.pid, is_dsh: isDshBridge };
  if (!isDshBridge) {
    db.agents = db.agents || [];
    const existing = db.agents.find((a) => a.pane_id === paneId);
    if (!existing) {
      db.agents.push({
        pane_id: paneId,
        name: `agent-${paneId}`,
        agent: "claude",
        agent_status: "idle",
        cwd: process.cwd(),
        tab_id: prev.tab_id || `tab-${paneId}`,
        terminal_id: `term_${paneId}`,
        agent_session: { agent: "claude", kind: "id", source: "herdr:claude", value: `sess-${paneId}` },
        state_change_seq: 1,
        pid: child.pid,
        tokens: {}
      });
    }
  }
  save(db);
  process.stdout.write(JSON.stringify({ ok: true, pid: child.pid }) + "\n");
  process.exit(0);
}
if (args[0] === "pane" && args[1] === "process-info") {
  const idx = args.indexOf("--pane");
  const paneId = idx >= 0 ? args[idx + 1] : "";
  const db = load();
  const p = (db.panes || {})[paneId];
  if (!p) {
    process.stderr.write(`{"error":"pane_not_found"}\n`);
    process.exit(1);
  }
  const alive = isAlive(p.fg_pid);
  const fg = alive
    ? [{ name: p.fg_name, pid: p.fg_pid }]
    : [{ name: "zsh", pid: process.pid }];
  process.stdout.write(JSON.stringify({
    id: "cli:pane:process_info",
    result: {
      process_info: { pane_id: paneId, foreground_processes: fg, shell_pid: process.pid },
      type: "pane_process_info"
    }
  }) + "\n");
  process.exit(0);
}
if ((args[0] === "pane" || args[0] === "tab") && args[1] === "close") {
  const id = args[2];
  const db = load();
  fs.appendFileSync(closedLog, JSON.stringify({ kind: args[0], id, ts_ms: Date.now() }) + "\n");
  if (args[0] === "pane") {
    if (db.panes) delete db.panes[id];
    db.agents = (db.agents || []).filter((a) => a.pane_id !== id);
  } else {
    const removedPanes = new Set();
    for (const [pid, p] of Object.entries(db.panes || {})) {
      if (p.tab_id === id) {
        removedPanes.add(pid);
        delete db.panes[pid];
      }
    }
    db.agents = (db.agents || []).filter((a) => a.tab_id !== id && !removedPanes.has(a.pane_id));
  }
  save(db);
  process.stdout.write("{}\n");
  process.exit(0);
}
if (args[0] === "agent" && args[1] === "list") {
  const db = load();
  process.stdout.write(JSON.stringify({ result: { agents: db.agents || [] } }) + "\n");
  process.exit(0);
}
if (args[0] === "agent" && args[1] === "get") {
  const target = args[2];
  const db = load();
  const found = (db.agents || []).find((a) => a.pane_id === target || a.name === target);
  if (!found) {
    process.stderr.write(JSON.stringify({ error: { code: "not_found", message: `no agent ${target}` } }) + "\n");
    process.exit(1);
  }
  process.stdout.write(JSON.stringify({ result: { agent: found } }) + "\n");
  process.exit(0);
}
if (args[0] === "agent" && args[1] === "read") {
  const target = args[2];
  const db = load();
  const p = (db.panes || {})[target];
  if (p && p.is_dsh) {
    fs.appendFileSync(spyLog, JSON.stringify({ host: "herdr", op: "agent_read", args }) + "\n");
    process.stderr.write(`{"error":"forbidden_dsh_read_screen"}\n`);
    process.exit(99);
  }
  process.stdout.write("\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n  ? for shortcuts\n");
  process.exit(0);
}
if (args[0] === "agent" && (args[1] === "prompt" || args[1] === "send-keys")) {
  const paneId = args[2];
  const db = load();
  const p = (db.panes || {})[paneId];
  if (p && p.is_dsh) {
    fs.appendFileSync(spyLog, JSON.stringify({ host: "herdr", op: args[1], args }) + "\n");
    process.stderr.write(`{"error":"forbidden_dsh_pane_input"}\n`);
    process.exit(99);
  }
  let text = "";
  const msgIdx = args.indexOf("--message");
  if (msgIdx >= 0 && args[msgIdx + 1]) {
    text = args[msgIdx + 1];
  } else {
    text = args.slice(3).join(" ");
  }
  const agent = (db.agents || []).find((a) => a.pane_id === paneId);
  if (!agent) {
    process.stderr.write(JSON.stringify({ error: { code: "not_found", message: `no agent ${paneId}` } }) + "\n");
    process.exit(1);
  }
  const lostAckPath = path.join(stateDir, `lost_ack_${paneId.replace(/[:/]/g, "_")}.flag`);
  if (fs.existsSync(lostAckPath)) {
    fs.unlinkSync(lostAckPath);
    fs.appendFileSync(delivLog, JSON.stringify({
      ts_ms: Date.now(),
      pane_id: paneId,
      name: agent.name,
      session_val: agent.agent_session ? agent.agent_session.value : null,
      lost_ack: true,
      text
    }) + "\n");
    process.stderr.write(JSON.stringify({ error: { code: "agent_prompt_stalled", message: "ack lost after write" } }) + "\n");
    process.exit(1);
  }
  agent.state_change_seq = (agent.state_change_seq || 1) + 1;
  save(db);
  fs.appendFileSync(delivLog, JSON.stringify({
    ts_ms: Date.now(),
    pane_id: paneId,
    name: agent.name,
    session_val: agent.agent_session ? agent.agent_session.value : null,
    lost_ack: false,
    text
  }) + "\n");
  process.stdout.write(JSON.stringify({
    result: {
      delivered: true,
      state_change_seq: agent.state_change_seq,
      agent_status: "working"
    }
  }) + "\n");
  process.exit(0);
}
if (args[0] === "integration") {
  if (args[1] === "status") {
    process.stdout.write("claude: current (/mock)\n");
  } else {
    process.stdout.write(JSON.stringify({ ok: true, status: "installed" }) + "\n");
  }
  process.exit(0);
}
process.stdout.write("{}\n");
"#;
        write_exec(&self.bin_dir.join("herdr"), script);
    }

    fn write_herdr_state(&self, val: Value) {
        fs::write(
            self.mock_state.join("herdr_state.json"),
            serde_json::to_string_pretty(&val).unwrap(),
        )
        .unwrap();
    }

    fn read_herdr_state(&self) -> Value {
        serde_json::from_str(&fs::read_to_string(self.mock_state.join("herdr_state.json")).unwrap())
            .unwrap()
    }

    fn update_herdr_state(&self, f: impl FnOnce(&mut Value)) {
        let mut db = self.read_herdr_state();
        f(&mut db);
        self.write_herdr_state(db);
    }

    fn add_herdr_agent(
        &self,
        pane_id: &str,
        name: &str,
        kind: &str,
        status: &str,
        session_val: &str,
        tab_id: &str,
    ) {
        let work = self.work_dir.to_string_lossy().into_owned();
        let pid = std::process::id();
        self.update_herdr_state(|db| {
            db["panes"][pane_id] = json!({
                "pane_id": pane_id,
                "tab_id": tab_id,
                "fg_name": kind,
                "fg_pid": pid,
                "is_dsh": false
            });
            let arr = db["agents"].as_array_mut().unwrap();
            arr.retain(|a| a["pane_id"] != pane_id);
            arr.push(json!({
                "pane_id": pane_id,
                "name": name,
                "agent": kind,
                "agent_status": status,
                "cwd": work,
                "tab_id": tab_id,
                "terminal_id": format!("term_{pane_id}"),
                "agent_session": {
                    "agent": kind,
                    "kind": "id",
                    "source": format!("herdr:{kind}"),
                    "value": session_val
                },
                "state_change_seq": 1,
                "pid": pid,
                "tokens": { "name": name, "short": name, "role": "worker" }
            }));
        });
    }

    fn remove_herdr_agent(&self, pane_id: &str) {
        self.update_herdr_state(|db| {
            if let Some(obj) = db["panes"].as_object_mut() {
                obj.remove(pane_id);
            }
            if let Some(arr) = db["agents"].as_array_mut() {
                arr.retain(|a| a["pane_id"] != pane_id);
            }
        });
    }

    fn set_herdr_agent_status(&self, pane_id: &str, status: &str) {
        self.update_herdr_state(|db| {
            if let Some(arr) = db["agents"].as_array_mut() {
                for a in arr {
                    if a["pane_id"] == pane_id {
                        a["agent_status"] = json!(status);
                    }
                }
            }
        });
    }

    fn set_herdr_unreachable(&self, unreachable: bool) {
        let flag = self.mock_state.join("herdr_unreachable.flag");
        if unreachable {
            fs::write(&flag, "1").unwrap();
        } else {
            let _ = fs::remove_file(&flag);
        }
    }

    fn arm_lost_ack_once(&self, pane_id: &str) {
        let norm = pane_id.replace([':', '/'], "_");
        fs::write(self.mock_state.join(format!("lost_ack_{norm}.flag")), "1").unwrap();
    }

    fn deliveries(&self) -> Vec<Value> {
        let Ok(raw) = fs::read_to_string(&self.deliveries_log) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect()
    }

    fn deliveries_for_pane(&self, pane_id: &str) -> Vec<Value> {
        self.deliveries()
            .into_iter()
            .filter(|d| d["pane_id"] == pane_id)
            .collect()
    }

    fn acp_events(&self) -> Vec<Value> {
        let Ok(raw) = fs::read_to_string(&self.acp_log) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect()
    }

    fn closed_events(&self) -> Vec<Value> {
        let Ok(raw) = fs::read_to_string(&self.closed_log) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect()
    }

    fn exec_handle_for_instance(&self, instance_id: &str) -> Value {
        fs::read_dir(self.state_dir.join("exec-handles"))
            .unwrap()
            .flatten()
            .filter_map(|e| fs::read_to_string(e.path()).ok())
            .filter_map(|s| serde_json::from_str::<Value>(&s).ok())
            .find(|v| v["instance_id"] == instance_id)
            .unwrap_or_else(|| panic!("missing exec handle for instance {instance_id}"))
    }

    fn set_auth_policy(&self, policy: Value) {
        fs::write(
            self.state_dir.join("test_auth_policy.json"),
            serde_json::to_string(&policy).unwrap(),
        )
        .unwrap();
    }

    fn set_sensitive_auth_policy(&self, policy: Value) {
        fs::write(
            self.state_dir.join("test_sensitive_auth_policy.json"),
            serde_json::to_string(&policy).unwrap(),
        )
        .unwrap();
    }

    fn set_origin_policy(&self, policy: Value) {
        fs::write(
            self.state_dir.join("test_origin_policy.json"),
            serde_json::to_string_pretty(&policy).unwrap(),
        )
        .unwrap();
    }

    fn create_mock_app(
        &self,
        app_name: &str,
        bundle_id: &str,
        team_id: &str,
        signing_policy: SigningPolicy,
    ) -> PathBuf {
        let app = self.apps_dir.join(format!("{app_name}.app"));
        let contents = app.join("Contents");
        let macos = contents.join("MacOS");
        fs::create_dir_all(&macos).unwrap();
        let dr = format!(
            "identifier \"{bundle_id}\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \"{team_id}\""
        );
        fs::write(
            contents.join("patmat-mock-bundle.json"),
            serde_json::to_string_pretty(&json!({
                "bundle_id": bundle_id,
                "signing_id": bundle_id,
                "team_id": team_id,
                "signing_policy": signing_policy,
                "designated_requirement": dr,
                "signature_valid": true,
            }))
            .unwrap(),
        )
        .unwrap();
        write_exec(&macos.join(app_name), "#!/bin/sh\nexit 0\n");
        app
    }

    /// Package an ACTUAL macOS arm64 bundle via `scripts/package-macos-arm64.sh`.
    fn package_bundle(&self, dist_dir: &Path, git_commit: &str) -> Value {
        let out = Command::new(repo_root().join("scripts/package-macos-arm64.sh"))
            .args([
                "--binary",
                self.compiled_patmat_bin().to_str().unwrap(),
                "--output-dir",
                dist_dir.to_str().unwrap(),
                "--version",
                env!("CARGO_PKG_VERSION"),
                "--git-commit",
                git_commit,
                "--json",
            ])
            .output()
            .expect("run scripts/package-macos-arm64.sh");
        assert!(
            out.status.success(),
            "package-macos-arm64.sh failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc = parse_json_stdout(&out);
        assert_eq!(doc["ok"], true);
        assert_eq!(doc["data"]["target"], "macos-arm64");
        assert_eq!(doc["data"]["verified"], true);
        doc
    }

    /// Install packaged bundle via `install.sh` (`file://`, `PATMAT_BIN` UNSET).
    fn install_via_install_sh(&self, dist_dir: &Path, extra_args: &[&str]) -> Output {
        let mut cmd = Command::new(repo_root().join("install.sh"));
        cmd.args(extra_args);
        cmd.env_clear();
        self.apply_sandbox_envs(&mut cmd);
        cmd.env("PATMAT_HOME", &self.install_dir);
        cmd.env(
            "PATMAT_RELEASE_BASE_URL",
            format!("file://{}", dist_dir.display()),
        );
        cmd.env("PATMAT_RELEASE_VERSION", env!("CARGO_PKG_VERSION"));
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.output().expect("run install.sh")
    }

    fn package_and_install(&self, tag: &str) {
        let dist = self.root_dir.join(format!("dist-{tag}"));
        self.package_bundle(&dist, tag);
        let out = self.install_via_install_sh(&dist, &[]);
        assert!(
            out.status.success(),
            "install.sh ({tag}) failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Run ACTUAL installed `$PATMAT_HOME/scripts/patmat` (`PATMAT_BIN` UNSET!).
    fn run_installed(
        &self,
        args: &[&str],
        extra_envs: &[(&str, &str)],
        stdin_body: Option<&str>,
    ) -> Output {
        let mut cmd = Command::new(self.installed_launcher());
        cmd.args(args);
        cmd.env_clear();
        self.apply_sandbox_envs(&mut cmd);
        for &(k, v) in extra_envs {
            cmd.env(k, v);
        }
        if stdin_body.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn installed patmat launcher");
        if let Some(body) = stdin_body {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(body.as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn run_herdr_installed(
        &self,
        pane_id: &str,
        args: &[&str],
        stdin_body: Option<&str>,
    ) -> Output {
        self.run_installed(
            args,
            &[
                ("HERDR_ENV", "1"),
                ("HERDR_PANE_ID", pane_id),
                ("HERDR_SOCKET_PATH", &self.herdr_sock),
            ],
            stdin_body,
        )
    }

    /// Spawn ACTUAL installed `$PATMAT_HOME/bin/patmat-rs mcp --manage --client <id>`.
    fn spawn_installed_mcp(&self, client_id: &str) -> InstalledMcp {
        let mut cmd = Command::new(self.installed_bin());
        cmd.args(["mcp", "--manage", "--client", client_id]);
        cmd.env_clear();
        self.apply_sandbox_envs(&mut cmd);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn installed patmat-rs mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut proc = InstalledMcp {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        };
        let init = proc.initialize();
        assert!(init.get("result").is_some(), "mcp init failed: {init}");
        proc
    }

    fn spawn_plist_program_args(&self, program_args: &[String], login_session_id: &str) -> Child {
        let mut cmd = Command::new(&program_args[0]);
        cmd.args(&program_args[1..]);
        cmd.env_clear();
        self.apply_sandbox_envs(&mut cmd);
        cmd.env("PATMAT_LOGIN_SESSION_ID", login_session_id);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn().expect("spawn plist ProgramArguments")
    }

    fn start_daemon(&self) -> Value {
        let out = self.run_installed(&["daemon", "start", "--json"], &[], None);
        assert!(
            out.status.success(),
            "installed daemon start failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        parse_json_stdout(&out)
    }

    fn daemon_pid(&self) -> Option<u32> {
        let out = self.run_installed(&["daemon", "status", "--json"], &[], None);
        if !out.status.success() {
            return None;
        }
        let doc = parse_json_stdout(&out);
        if doc["data"]["running"] == true {
            doc["data"]["pid"].as_u64().map(|p| p as u32)
        } else {
            None
        }
    }

    fn stop_daemon_gracefully(&self) {
        if self.installed_launcher().is_file() {
            let _ = self.run_installed(&["daemon", "stop", "--json"], &[], None);
        }
        if let Some(mut ch) = self.daemon_child.borrow_mut().take() {
            let _ = ch.wait();
        }
    }

    fn kill_daemon_sigkill(&self) {
        if let Some(pid) = self.daemon_pid() {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            wait_until(Duration::from_secs(5), "daemon killed via SIGKILL", || {
                !is_pid_alive(pid)
            });
        }
        if let Some(mut ch) = self.daemon_child.borrow_mut().take() {
            let _ = ch.wait();
        }
    }

    fn write_codex_rollout(&self, sid: &str, lines: &[Value]) -> PathBuf {
        let p = self.codex_home.join(format!(
            "sessions/2026/12/18/rollout-2026-12-18T00-00-00-{sid}.jsonl"
        ));
        let mut content = String::new();
        for l in lines {
            content.push_str(&serde_json::to_string(l).unwrap());
            content.push('\n');
        }
        fs::write(&p, content).unwrap();
        p
    }

    fn append_codex_rollout(&self, path: &Path, lines: &[Value]) {
        let mut f = fs::OpenOptions::new().append(true).open(path).unwrap();
        for l in lines {
            writeln!(f, "{}", serde_json::to_string(l).unwrap()).unwrap();
        }
        f.sync_all().unwrap();
    }
}

impl Drop for MasterBundleSandbox {
    fn drop(&mut self) {
        self.stop_daemon_gracefully();
        if let Ok(entries) = fs::read_dir(self.state_dir.join("exec-handles")) {
            for e in entries.flatten() {
                let Ok(raw) = fs::read_to_string(e.path()) else {
                    continue;
                };
                let Ok(v) = serde_json::from_str::<Value>(&raw) else {
                    continue;
                };
                for key in ["exec_pid", "wrapper_pid"] {
                    let Some(pid) = v.get(key).and_then(Value::as_u64) else {
                        continue;
                    };
                    if pid > 1 {
                        unsafe {
                            libc::kill(pid as libc::pid_t, libc::SIGKILL);
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// AC3: Installed-Bundle Offline Execution, Service Restart & Repeat Recovery,
// Lost Ack / `delivery_unknown` + Human `resolve_delivery`, Revocation,
// Confirmed Parent Exit, and Same-Name Impostor Protection
// ============================================================================
#[test]
fn ac3_installed_bundle_offline_restart_repeat_recovery_revoke_parent_exit_impostor() {
    let sb = MasterBundleSandbox::new();
    sb.set_auth_policy(json!({ "mode": "approve" }));

    // 1. Seed agents on mock `herdr/main`:
    sb.add_herdr_agent(
        "w1:p1",
        "parent-lead",
        "claude",
        "idle",
        "sess-parent-1",
        "tab-1",
    );
    sb.add_herdr_agent(
        "w1:p2",
        "worker-offline",
        "codex",
        "working",
        CODEX_OFFLINE_SID,
        "tab-2",
    );
    sb.add_herdr_agent(
        "w1:p3",
        "worker-inflight",
        "claude",
        "idle",
        "sess-inflight-1",
        "tab-3",
    );
    sb.add_herdr_agent(
        "w1:p4",
        "worker-unk",
        "claude",
        "idle",
        "sess-unk-1",
        "tab-4",
    );
    sb.add_herdr_agent(
        "w1:p5",
        "worker-impostor",
        "claude",
        "working",
        "sess-impostor-orig",
        "tab-5",
    );
    sb.add_herdr_agent(
        "w1:p6",
        "worker-revoke",
        "claude",
        "working",
        "sess-revoke-1",
        "tab-6",
    );
    sb.add_herdr_agent(
        "w1:p7",
        "colleague-keep",
        "claude",
        "idle",
        "sess-colleague-1",
        "tab-7",
    );

    let rollout_path = sb.write_codex_rollout(
        CODEX_OFFLINE_SID,
        &[json!({
            "type": "session_meta",
            "payload": {
                "id": CODEX_OFFLINE_SID,
                "cwd": sb.work_dir.to_string_lossy()
            }
        })],
    );

    // 2. Package & install the ACTUAL macOS arm64 bundle via `install.sh` and start daemon.
    sb.package_and_install("ac3-v1");
    sb.start_daemon();

    let claude_app = sb.create_mock_app(
        "Claude",
        claude::EXPECTED_BUNDLE_ID,
        claude::EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let agy_app = sb.create_mock_app(
        "Antigravity",
        antigravity::BUNDLE_ID,
        antigravity::TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let claude_chain = build_claude_desktop_chain(&claude_app, &sb.installed_bin());
    let agy_chain = build_antigravity_chain(&agy_app, &sb.installed_bin());
    sb.set_origin_policy(json!({
        "allow_mock_bundles": true,
        "chains": {
            "claude-desktop": claude_chain,
            "antigravity-desktop": agy_chain
        }
    }));

    for (client, app_path) in [
        ("claude-desktop", claude_app.to_str().unwrap()),
        ("antigravity-desktop", agy_app.to_str().unwrap()),
    ] {
        let p_out = sb.run_installed(
            &["manage", "pair", client, "--app", app_path, "--json"],
            &[],
            None,
        );
        assert!(
            p_out.status.success(),
            "manage pair {client} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&p_out.stdout),
            String::from_utf8_lossy(&p_out.stderr)
        );
        let u_out = sb.run_installed(&["manage", "upgrade", client, "--json"], &[], None);
        assert!(
            u_out.status.success(),
            "manage upgrade {client} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&u_out.stdout),
            String::from_utf8_lossy(&u_out.stderr)
        );
    }

    // 3. Queue work onto busy `worker-offline@w1:p2` from Entry A (`claude-desktop`), then close
    //    ALL management entries (both Entry A and Entry B)!
    let mut mcp_a = sb.spawn_installed_mcp("claude-desktop");
    let mut mcp_b = sb.spawn_installed_mcp("antigravity-desktop");
    assert_eq!(mcp_a.tools_list().len(), 13);
    assert_eq!(mcp_b.tools_list().len(), 13);

    let off_send = mcp_a.call_tool_structured(
        "send_message",
        json!({
            "to": "herdr/main/worker-offline@w1:p2",
            "subject": "offline auto-result",
            "body": "DO_OFFLINE_AUTO_RESULT_53"
        }),
    );
    assert_eq!(off_send["ok"], true, "off_send failed: {off_send}");
    assert_eq!(off_send["data"]["delivery"], "queued");
    let off_send_id = off_send["data"]["id"].as_str().unwrap().to_string();

    let off_ask = mcp_a.call_tool_structured(
        "ask_agent",
        json!({
            "to": "herdr/main/worker-offline@w1:p2",
            "subject": "offline explicit reply",
            "body": "DO_OFFLINE_EXPLICIT_REPLY_53"
        }),
    );
    assert_eq!(off_ask["ok"], true, "off_ask failed: {off_ask}");
    assert_eq!(off_ask["data"]["delivery"], "queued");
    let off_ask_id = off_ask["data"]["id"].as_str().unwrap().to_string();

    // Close ALL management entries completely!
    mcp_a.close_and_wait();
    mcp_b.close_and_wait();
    drop(mcp_a);
    drop(mcp_b);

    wait_until(
        Duration::from_secs(5),
        "all management entries closed (0 active connections)",
        || {
            let c = parse_json_stdout(&sb.run_installed(
                &["manage", "connections", "--poll", "--json"],
                &[],
                None,
            ));
            c["data"]["clients"]
                .as_array()
                .unwrap()
                .iter()
                .all(|cl| cl["active_connections"].as_u64().unwrap_or(0) == 0)
        },
    );
    assert_eq!(
        sb.deliveries_for_pane("w1:p2").len(),
        0,
        "must not deliver while worker-offline is busy"
    );

    // 4. WHILE ZERO MANAGEMENT ENTRIES ARE CONNECTED: unblock `worker-offline`, prove resident
    //    installed-bundle daemon delivers BOTH queued tasks AND persists BOTH results in SQLite
    //    strictly BEFORE any management entry reconnects!
    sb.set_herdr_agent_status("w1:p2", "idle");
    wait_until(
        Duration::from_secs(6),
        "installed-bundle daemon delivered both offline tasks before reconnect",
        || sb.deliveries_for_pane("w1:p2").len() == 2,
    );
    let delivs_p2 = sb.deliveries_for_pane("w1:p2");
    assert!(
        delivs_p2[0]["text"]
            .as_str()
            .unwrap()
            .contains(&off_send_id)
    );
    assert!(delivs_p2[1]["text"].as_str().unwrap().contains(&off_ask_id));
    let delivered_ts = delivs_p2[1]["ts_ms"].as_i64().unwrap();

    // Append Codex rollout completion for `off_send_id` + explicit reply for `off_ask_id` while
    // STILL ZERO management clients are connected.
    let send_env = delivs_p2[0]["text"].as_str().unwrap();
    sb.append_codex_rollout(
        &rollout_path,
        &[
            json!({
                "type": "event_msg",
                "payload": { "type": "task_started", "turn_id": "turn-53-off-1" }
            }),
            json!({
                "type": "event_msg",
                "payload": { "type": "user_message", "message": send_env }
            }),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "turn-53-off-1",
                    "last_agent_message": "OFFLINE_AUTO_SAVED_BEFORE_RECONNECT_53"
                }
            }),
        ],
    );
    assert!(
        sb.run_herdr_installed(
            "w1:p2",
            &["reply", &off_ask_id, "--json"],
            Some("OFFLINE_EXPLICIT_SAVED_BEFORE_RECONNECT_53"),
        )
        .status
        .success()
    );

    // Directly prove SQLite persistence via strictly READ-ONLY store BEFORE ANY reconnect!
    wait_until(
        Duration::from_secs(6),
        "read-only SQLite proves both offline tasks delivered & persisted before reconnect",
        || {
            let Ok(ro) = Store::open_readonly(&sb.state_dir) else {
                return false;
            };
            let ask_ok = ro
                .get_ask_record(&off_ask_id)
                .ok()
                .flatten()
                .is_some_and(|r| {
                    r.delivery == "delivered"
                        && r.reply.as_ref().is_some_and(|rep| {
                            rep.body == "OFFLINE_EXPLICIT_SAVED_BEFORE_RECONNECT_53"
                        })
                });
            let snap = inspect_active_work_readonly(&sb.state_dir);
            ask_ok && snap.db_readable && snap.summary.total_active() == 0
        },
    );
    let persisted_before_reconnect_ts = now_epoch_ms();
    assert!(delivered_ts <= persisted_before_reconnect_ts);

    // 5. Seed in-flight turn, lost ack (`delivery_unknown`), revocation, same-name impostor queue,
    //    and parent->sub-agent task BEFORE restarts!
    let mut mcp_a2 = sb.spawn_installed_mcp("claude-desktop");
    let mut mcp_b2 = sb.spawn_installed_mcp("antigravity-desktop");

    // 5a. In-flight turn on `worker-inflight@w1:p3` (must be observed ONLY across repeat restarts!)
    let inflight_doc = mcp_b2.call_tool_structured(
        "ask_agent",
        json!({
            "to": "herdr/main/worker-inflight@w1:p3",
            "subject": "inflight observe only",
            "body": "INFLIGHT_OBSERVE_ONLY_53"
        }),
    );
    assert_eq!(inflight_doc["data"]["delivery"], "delivered");
    let inflight_id = inflight_doc["data"]["id"].as_str().unwrap().to_string();
    sb.set_herdr_agent_status("w1:p3", "working");
    assert_eq!(sb.deliveries_for_pane("w1:p3").len(), 1);

    // 5b. Lost ack -> `delivery_unknown` on `worker-unk@w1:p4` + queued dependent task behind it.
    sb.arm_lost_ack_once("w1:p4");
    let unk_doc = mcp_b2.call_tool_structured(
        "send_message",
        json!({
            "to": "herdr/main/worker-unk@w1:p4",
            "subject": "lost ack item",
            "body": "LOST_ACK_ITEM_53"
        }),
    );
    let unk_id = unk_doc["data"]["id"]
        .as_str()
        .or_else(|| unk_doc["error"]["request_id"].as_str())
        .unwrap()
        .to_string();
    let behind_unk_doc = mcp_b2.call_tool_structured(
        "send_message",
        json!({
            "to": "herdr/main/worker-unk@w1:p4",
            "subject": "behind unknown",
            "body": "BEHIND_UNKNOWN_53"
        }),
    );
    assert_eq!(behind_unk_doc["data"]["delivery"], "queued");
    assert_eq!(
        behind_unk_doc["data"]["target_paused_reason"],
        "delivery_unknown"
    );
    let behind_unk_id = behind_unk_doc["data"]["id"].as_str().unwrap().to_string();

    // 5c. Queued task on `worker-impostor@w1:p5` (original incarnation).
    let impostor_q_doc = mcp_b2.call_tool_structured(
        "ask_agent",
        json!({
            "to": "herdr/main/worker-impostor@w1:p5",
            "subject": "for original only",
            "body": "NEVER_DELIVER_TO_IMPOSTOR_53"
        }),
    );
    assert_eq!(impostor_q_doc["data"]["delivery"], "queued");
    let impostor_q_id = impostor_q_doc["data"]["id"].as_str().unwrap().to_string();

    // 5d. Revocation: queue unstarted task on `worker-revoke@w1:p6` AND dispatch already-delivered
    //     in-flight task on `colleague-keep@w1:p7` under `claude-desktop`, then REVOKE `claude-desktop`!
    let rev_q_doc = mcp_a2.call_tool_structured(
        "ask_agent",
        json!({
            "to": "herdr/main/worker-revoke@w1:p6",
            "subject": "revoked queued",
            "body": "SHOULD_CANCEL_ON_REVOKE_53"
        }),
    );
    assert_eq!(rev_q_doc["data"]["delivery"], "queued");
    let rev_q_id = rev_q_doc["data"]["id"].as_str().unwrap().to_string();

    let rev_live_doc = mcp_a2.call_tool_structured(
        "ask_agent",
        json!({
            "to": "herdr/main/colleague-keep@w1:p7",
            "subject": "inflight before revoke",
            "body": "KEEP_RUNNING_AFTER_REVOKE_53"
        }),
    );
    assert_eq!(rev_live_doc["data"]["delivery"], "delivered");
    let rev_live_id = rev_live_doc["data"]["id"].as_str().unwrap().to_string();

    assert!(
        sb.run_installed(&["manage", "revoke", "claude-desktop", "--json"], &[], None)
            .status
            .success()
    );
    let rev_q_res = mcp_b2.call_tool_structured("get_result", json!({ "id": rev_q_id }));
    assert_eq!(
        rev_q_res["data"]["queue_state"], "cancelled",
        "revocation must cancel unstarted queued task: {rev_q_res}"
    );
    // Reply to `rev_live_id` succeeds despite revocation of originating client!
    assert!(
        sb.run_herdr_installed(
            "w1:p7",
            &["reply", &rev_live_id, "--json"],
            Some("REVOKED_CLIENT_INFLIGHT_STILL_SAVED_53"),
        )
        .status
        .success()
    );

    // 5e. Parent `parent-lead@w1:p1` spawns formal `dsh` sub-agent; Entry B dispatches a task to it.
    let sub_spawn = parse_json_stdout(&sb.run_herdr_installed(
        "w1:p1",
        &[
            "spawn",
            "dsh",
            "--cwd",
            sb.work_dir.to_str().unwrap(),
            "--full-name",
            "sub-exit-target",
            "--json",
        ],
        None,
    ));
    assert_eq!(
        sub_spawn["ok"], true,
        "spawn sub-exit-target failed: {sub_spawn}"
    );
    let sub_inst = sub_spawn["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sub_gate = sb.work_dir.join("gate-ac3-sub-exit");
    let sub_task_doc = mcp_b2.call_tool_structured(
        "send_message",
        json!({
            "to": format!("instance:{sub_inst}"),
            "subject": "sub task before parent exit",
            "body": format!("DIRECTIVE:WAIT_FILE {} SUB_SHOULD_EXIT", sub_gate.display())
        }),
    );
    assert_eq!(
        sub_task_doc["ok"], true,
        "sub_task_doc failed: {sub_task_doc}"
    );
    let sub_task_id = sub_task_doc["data"]["id"].as_str().unwrap().to_string();
    wait_until(
        Duration::from_secs(6),
        "sub-agent ACP prompt received",
        || {
            sb.acp_events()
                .iter()
                .filter(|e| e["event"] == "prompt_received")
                .count()
                == 1
        },
    );

    mcp_a2.close_and_wait();
    mcp_b2.close_and_wait();
    drop(mcp_a2);
    drop(mcp_b2);

    // 6. Swap `worker-impostor@w1:p5` to same-name impostor (NEW session incarnation, idle!) AND
    //    unblock `worker-revoke@w1:p6` (to prove revoked item never resurrects!), then perform
    //    Restart #1 (manual `daemon stop` + `start`) AND Restart #2 (`SIGKILL` repeat recovery)!
    sb.add_herdr_agent(
        "w1:p5",
        "worker-impostor",
        "claude",
        "idle",
        "sess-impostor-NEW-REPLACEMENT",
        "tab-5",
    );
    sb.set_herdr_agent_status("w1:p6", "idle");

    // Restart #1: graceful manual stop + start
    sb.stop_daemon_gracefully();
    sb.start_daemon();
    // Restart #2: repeat recovery via abrupt SIGKILL + fresh start
    sb.kill_daemon_sigkill();
    sb.start_daemon();

    // 7. Reconnect via cross-entry `antigravity-desktop` MCP -> verify ALL AC3 invariants!
    let mut mcp_b3 = sb.spawn_installed_mcp("antigravity-desktop");

    // 7a. Original ID retrieval + cross-entry `list_tasks` for offline tasks & revoked-client live task
    let got_off_send = mcp_b3.call_tool_structured("get_result", json!({ "id": off_send_id }));
    assert_eq!(
        got_off_send["data"]["auto_result"]["body"],
        "OFFLINE_AUTO_SAVED_BEFORE_RECONNECT_53"
    );
    let got_off_ask = mcp_b3.call_tool_structured("get_result", json!({ "id": off_ask_id }));
    assert_eq!(
        got_off_ask["data"]["reply"]["body"],
        "OFFLINE_EXPLICIT_SAVED_BEFORE_RECONNECT_53"
    );
    let got_rev_live = mcp_b3.call_tool_structured("get_result", json!({ "id": rev_live_id }));
    assert_eq!(
        got_rev_live["data"]["reply"]["body"],
        "REVOKED_CLIENT_INFLIGHT_STILL_SAVED_53"
    );

    let listed = mcp_b3.call_tool_structured("list_tasks", json!({ "limit": 50 }));
    let task_ids: Vec<&str> = listed["data"]["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["id"].as_str())
        .collect();
    for expected in [
        &off_send_id,
        &off_ask_id,
        &inflight_id,
        &unk_id,
        &rev_live_id,
    ] {
        assert!(
            task_ids.contains(&expected.as_str()),
            "cross-entry list_tasks missing {expected}: {task_ids:?}"
        );
    }

    // 7b. Revoked queued task NEVER resurrected across either restart!
    assert_eq!(
        sb.deliveries_for_pane("w1:p6").len(),
        0,
        "revoked queued task must NEVER resurrect after restart or repeat recovery"
    );

    // 7c. In-flight turn was OBSERVED ONLY across BOTH restarts (exact 1 delivery, 0 duplicate exec/notice)!
    assert_eq!(
        sb.deliveries_for_pane("w1:p3").len(),
        1,
        "in-flight turn MUST NOT re-deliver across repeat restarts"
    );
    assert!(
        sb.run_herdr_installed(
            "w1:p3",
            &["reply", &inflight_id, "--json"],
            Some("INFLIGHT_SINGLE_REPLY_53"),
        )
        .status
        .success()
    );
    let got_inf = mcp_b3.call_tool_structured("get_result", json!({ "id": inflight_id }));
    assert_eq!(got_inf["data"]["reply"]["body"], "INFLIGHT_SINGLE_REPLY_53");

    // 7d. Same-name impostor (`w1:p5` new incarnation) NEVER inherited `impostor_q_id`, and cannot
    //     forge a reply to the original `impostor_q_id`!
    wait_until(
        Duration::from_secs(5),
        "impostor_q_id terminated cleanly as ended_target_gone",
        || {
            let r = mcp_b3.call_tool_structured("get_result", json!({ "id": impostor_q_id }));
            r["data"]["queue_state"] == "ended_target_gone"
        },
    );
    assert_eq!(
        sb.deliveries_for_pane("w1:p5").len(),
        0,
        "same-name impostor MUST NEVER receive original instance's queued work"
    );
    let forged_reply = sb.run_herdr_installed(
        "w1:p5",
        &["reply", &impostor_q_id, "--json"],
        Some("FORGED_BY_IMPOSTOR"),
    );
    assert!(
        !forged_reply.status.success(),
        "same-name impostor reply to original task must fail closed"
    );

    // 7e. `delivery_unknown` stayed isolated & paused across BOTH restarts; human `resolve_delivery`
    //     (`redispatch` with explicit human confirmation) mints linked new ID, rejects duplicate
    //     resolution, delivers re-dispatch BEFORE queued dependent item, and never resurrects old unk!
    let unk_after = mcp_b3.call_tool_structured("get_result", json!({ "id": unk_id }));
    assert_eq!(unk_after["data"]["delivery"], "unknown");
    assert_eq!(
        unk_after["data"]["target_paused_reason"],
        "delivery_unknown"
    );
    assert_eq!(sb.deliveries_for_pane("w1:p4").len(), 1); // only the single lost-ack write

    // Unconfirmed redispatch fails closed!
    let unconf = mcp_b3.call_tool_structured(
        "resolve_delivery",
        json!({
            "id": unk_id,
            "action": "redispatch",
            "confirm_not_received": false,
            "user_confirmed": false
        }),
    );
    assert_eq!(
        unconf["ok"], false,
        "unconfirmed redispatch must fail closed"
    );

    let resolved = mcp_b3.call_tool_structured(
        "resolve_delivery",
        json!({
            "id": unk_id,
            "action": "redispatch",
            "confirm_not_received": true,
            "user_confirmed": true,
            "note": "verified not received on target"
        }),
    );
    assert_eq!(
        resolved["ok"], true,
        "confirmed redispatch failed: {resolved}"
    );
    assert_eq!(resolved["data"]["host_receipt_recorded"], false);
    assert_eq!(resolved["data"]["target_unpaused"], true);
    let retry_id = resolved["data"]["resolution"]["redispatched_id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected resolution.redispatched_id: {resolved}"))
        .to_string();
    assert_ne!(retry_id, unk_id);

    // Duplicate `resolve_delivery` must be rejected!
    let dup_res = mcp_b3.call_tool_structured(
        "resolve_delivery",
        json!({
            "id": unk_id,
            "action": "abandon"
        }),
    );
    assert_eq!(dup_res["ok"], false, "duplicate resolve_delivery must fail");

    wait_until(
        Duration::from_secs(6),
        "redispatched item and behind_unk delivered in strict order",
        || sb.deliveries_for_pane("w1:p4").len() == 3,
    );
    let delivs_p4 = sb.deliveries_for_pane("w1:p4");
    assert!(delivs_p4[1]["text"].as_str().unwrap().contains(&retry_id));
    assert!(
        delivs_p4[2]["text"]
            .as_str()
            .unwrap()
            .contains(&behind_unk_id)
    );

    // 7f. Transient host unreachable MUST NOT trigger parent-exit cleanup; confirmed parent exit
    //     cleans ONLY owned sub-agent, preserves independent colleague, and updates initiator!
    let sub_exec_pid = sb.exec_handle_for_instance(&sub_inst)["exec_pid"]
        .as_u64()
        .unwrap() as u32;
    assert!(is_pid_alive(sub_exec_pid));

    sb.set_herdr_unreachable(true);
    sb.stop_daemon_gracefully();
    sb.start_daemon();
    thread::sleep(Duration::from_millis(250));
    assert!(
        is_pid_alive(sub_exec_pid),
        "transient host unreachable MUST NEVER clean up owned sub-agent"
    );
    assert_eq!(sb.closed_events().len(), 0);

    // Restore host reachability and confirm true exit of `parent-lead@w1:p1`!
    sb.set_herdr_unreachable(false);
    sb.remove_herdr_agent("w1:p1");

    // Reconnect Entry B after daemon restart & trigger reconciliation (`list_agents` -> poll).
    let mut mcp_b4 = sb.spawn_installed_mcp("antigravity-desktop");
    wait_until(
        Duration::from_secs(8),
        "confirmed parent exit cleaned owned sub-agent and marked sub_task exited",
        || {
            let _ = mcp_b4.call_tool_structured("list_agents", json!({}));
            let r = mcp_b4.call_tool_structured("get_result", json!({ "id": sub_task_id }));
            r["data"]["turn_state"] == "closed" && r["data"]["terminal_outcome"] == "exited"
        },
    );
    // Independent colleague `colleague-keep@w1:p7` MUST remain alive!
    let final_roster = mcp_b4.call_tool_structured("list_agents", json!({}));
    assert!(
        final_roster["data"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "colleague-keep"
                && a["pane_id"] == "w1:p7"
                && a["reachability"] == "live"),
        "independent colleague must survive parent exit: {final_roster}"
    );
    assert_eq!(
        sb.acp_events()
            .iter()
            .filter(|e| e["event"] == "prompt_received")
            .count(),
        1,
        "sub-agent ACP task must have executed strictly once"
    );
    assert!(
        !sb.pane_writes_log.exists(),
        "zero pane writes on dsh target"
    );
}

// ============================================================================
// AC4: Installed-Bundle `dsh` ACP Continuity Across BOTH Manual `daemon stop`
// AND Crash-Restart (`SIGKILL`) for BOTH Independent Main `dsh` AND Sub-Agent `dsh`
// ============================================================================
#[test]
fn ac4_installed_bundle_dsh_acp_manual_stop_and_crash_restart_continuity_both_roles() {
    let sb = MasterBundleSandbox::new();
    sb.set_auth_policy(json!({ "mode": "approve" }));
    sb.add_herdr_agent(
        "w1:p1",
        "parent-lead",
        "claude",
        "idle",
        "sess-parent-4",
        "tab-1",
    );

    // 1. Package & install the ACTUAL macOS arm64 bundle via `install.sh`, then start daemon.
    sb.package_and_install("ac4-v1");
    sb.start_daemon();

    // 2. Launch BOTH Independent Main `dsh` AND Parent-managed Sub-Agent `dsh` through the
    //    installed bundle (`$PATMAT_HOME/scripts/patmat` -> `$PATMAT_HOME/bin/patmat-rs dsh-bridge`).
    let main_start = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "start",
            "--host",
            "herdr",
            "--session",
            "main",
            "--kind",
            "dsh",
            "--cwd",
            sb.work_dir.to_str().unwrap(),
            "--full-name",
            "dsh-main-ac4",
            "--no-prompt",
            "--json",
        ],
        &[],
        None,
    ));
    assert_eq!(
        main_start["ok"], true,
        "start dsh-main failed: {main_start}"
    );
    let main_inst = main_start["data"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let main_addr = main_start["data"]["address"].as_str().unwrap().to_string();

    let sub_spawn = parse_json_stdout(&sb.run_herdr_installed(
        "w1:p1",
        &[
            "spawn",
            "dsh",
            "--cwd",
            sb.work_dir.to_str().unwrap(),
            "--full-name",
            "dsh-sub-ac4",
            "--json",
        ],
        None,
    ));
    assert_eq!(sub_spawn["ok"], true, "spawn dsh-sub failed: {sub_spawn}");
    let sub_inst = sub_spawn["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sub_name = sub_spawn["data"]["full_name"].as_str().unwrap().to_string();

    // Record ORIGINAL ACP process PIDs, wrapper PIDs, and ACP session IDs before ANY restart!
    let main_h0 = sb.exec_handle_for_instance(&main_inst);
    let sub_h0 = sb.exec_handle_for_instance(&sub_inst);
    let main_dsh_pid = main_h0["exec_pid"].as_u64().unwrap() as u32;
    let main_wrap_pid = main_h0["wrapper_pid"].as_u64().unwrap() as u32;
    let main_acp_sid = main_h0["acp_session_id"].as_str().unwrap().to_string();
    let sub_dsh_pid = sub_h0["exec_pid"].as_u64().unwrap() as u32;
    let sub_wrap_pid = sub_h0["wrapper_pid"].as_u64().unwrap() as u32;
    let sub_acp_sid = sub_h0["acp_session_id"].as_str().unwrap().to_string();
    assert!(is_pid_alive(main_dsh_pid) && is_pid_alive(main_wrap_pid));
    assert!(is_pid_alive(sub_dsh_pid) && is_pid_alive(sub_wrap_pid));
    assert_ne!(main_dsh_pid, sub_dsh_pid);
    assert_ne!(main_acp_sid, sub_acp_sid);

    // ------------------------------------------------------------------------
    // Phase 1: MANUAL `daemon stop` + Restart (Turn 1 on BOTH Main & Sub `dsh`)
    // ------------------------------------------------------------------------
    let gate_main_t1 = sb.work_dir.join("gate-ac4-main-t1");
    let gate_sub_t1 = sb.work_dir.join("gate-ac4-sub-t1");

    let main_t1 = parse_json_stdout(&sb.run_installed(
        &["manage", "send", &main_addr, "--json"],
        &[],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE {} DSH_MAIN_T1_MANUAL_STOP_OUTPUT_53",
            gate_main_t1.display()
        )),
    ));
    assert_eq!(main_t1["ok"], true, "main_t1 send failed: {main_t1}");
    let main_t1_id = main_t1["data"]["id"].as_str().unwrap().to_string();

    let sub_t1 = parse_json_stdout(&sb.run_herdr_installed(
        "w1:p1",
        &["ask", &sub_name, "--json"],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE {} DSH_SUB_T1_MANUAL_STOP_OUTPUT_53",
            gate_sub_t1.display()
        )),
    ));
    assert_eq!(sub_t1["ok"], true, "sub_t1 ask failed: {sub_t1}");
    let sub_t1_id = sub_t1["data"]["id"].as_str().unwrap().to_string();

    wait_until(
        Duration::from_secs(6),
        "Turn 1 prompts received by both dsh ACP peers",
        || {
            sb.acp_events()
                .iter()
                .filter(|e| e["event"] == "prompt_received")
                .count()
                == 2
        },
    );

    // Manual `daemon stop` -> BOTH ACP processes + bridges stay ALIVE!
    sb.stop_daemon_gracefully();
    assert!(is_pid_alive(main_dsh_pid) && is_pid_alive(main_wrap_pid));
    assert!(is_pid_alive(sub_dsh_pid) && is_pid_alive(sub_wrap_pid));

    // Produce disconnected output WHILE daemon is manually stopped!
    fs::write(&gate_main_t1, "go\n").unwrap();
    fs::write(&gate_sub_t1, "go\n").unwrap();
    thread::sleep(Duration::from_millis(300));

    // Restart installed-bundle daemon -> verify reattach on ORIGINAL PID, session, task, turn!
    sb.start_daemon();
    let st1 = parse_json_stdout(&sb.run_installed(&["daemon", "status", "--json"], &[], None));
    let decs1 = st1["data"]["reattach_decisions"].as_array().unwrap();
    for (inst, label) in [(&main_inst, "main"), (&sub_inst, "sub")] {
        let dec = decs1
            .iter()
            .find(|d| d["instance_id"] == inst.as_str())
            .unwrap_or_else(|| {
                panic!("missing manual-stop reattach decision for {label}: {decs1:?}")
            });
        assert_eq!(dec["outcome"], "reattached", "{label}: {dec}");
        assert_eq!(
            dec["task_status"], "completed_while_detached",
            "{label}: {dec}"
        );
    }

    // Verify original PIDs & ACP session IDs unchanged!
    let main_h1 = sb.exec_handle_for_instance(&main_inst);
    let sub_h1 = sb.exec_handle_for_instance(&sub_inst);
    assert_eq!(main_h1["exec_pid"].as_u64().unwrap() as u32, main_dsh_pid);
    assert_eq!(
        main_h1["wrapper_pid"].as_u64().unwrap() as u32,
        main_wrap_pid
    );
    assert_eq!(main_h1["acp_session_id"], main_acp_sid);
    assert_eq!(sub_h1["exec_pid"].as_u64().unwrap() as u32, sub_dsh_pid);
    assert_eq!(sub_h1["wrapper_pid"].as_u64().unwrap() as u32, sub_wrap_pid);
    assert_eq!(sub_h1["acp_session_id"], sub_acp_sid);

    let res_main_t1 = parse_json_stdout(&sb.run_installed(
        &["manage", "result", &main_t1_id, "--wait", "5", "--json"],
        &[],
        None,
    ));
    assert_eq!(
        res_main_t1["data"]["auto_result"]["body"],
        "DSH_MAIN_T1_MANUAL_STOP_OUTPUT_53"
    );
    let res_sub_t1 = parse_json_stdout(&sb.run_herdr_installed(
        "w1:p1",
        &["result", &sub_t1_id, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(
        res_sub_t1["data"]["auto_result"]["body"],
        "DSH_SUB_T1_MANUAL_STOP_OUTPUT_53"
    );
    assert_eq!(res_sub_t1["data"]["turn"], 1);

    // ------------------------------------------------------------------------
    // Phase 2: CRASH-RESTART (`SIGKILL`) + Restart (Turn 2 on BOTH Main & Sub `dsh`)
    // ------------------------------------------------------------------------
    let gate_main_t2 = sb.work_dir.join("gate-ac4-main-t2");
    let gate_sub_t2 = sb.work_dir.join("gate-ac4-sub-t2");

    let main_t2 = parse_json_stdout(&sb.run_installed(
        &["manage", "send", &main_addr, "--json"],
        &[],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE {} DSH_MAIN_T2_CRASH_RESTART_OUTPUT_53",
            gate_main_t2.display()
        )),
    ));
    assert_eq!(main_t2["ok"], true, "main_t2 send failed: {main_t2}");
    let main_t2_id = main_t2["data"]["id"].as_str().unwrap().to_string();

    let sub_t2 = parse_json_stdout(&sb.run_herdr_installed(
        "w1:p1",
        &["ask", &sub_name, "--json"],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE {} DSH_SUB_T2_CRASH_RESTART_OUTPUT_53",
            gate_sub_t2.display()
        )),
    ));
    assert_eq!(sub_t2["ok"], true, "sub_t2 ask failed: {sub_t2}");
    let sub_t2_id = sub_t2["data"]["id"].as_str().unwrap().to_string();

    wait_until(
        Duration::from_secs(6),
        "Turn 2 prompts received by both surviving dsh ACP peers",
        || {
            sb.acp_events()
                .iter()
                .filter(|e| e["event"] == "prompt_received")
                .count()
                == 4
        },
    );

    // Abruptly CRASH the installed-bundle daemon via SIGKILL!
    sb.kill_daemon_sigkill();
    assert!(is_pid_alive(main_dsh_pid) && is_pid_alive(main_wrap_pid));
    assert!(is_pid_alive(sub_dsh_pid) && is_pid_alive(sub_wrap_pid));

    // Produce disconnected output WHILE daemon is dead from crash!
    fs::write(&gate_main_t2, "go\n").unwrap();
    fs::write(&gate_sub_t2, "go\n").unwrap();
    thread::sleep(Duration::from_millis(300));

    // Start fresh installed-bundle daemon after crash -> verify original continuity!
    sb.start_daemon();
    let st2 = parse_json_stdout(&sb.run_installed(&["daemon", "status", "--json"], &[], None));
    let decs2 = st2["data"]["reattach_decisions"].as_array().unwrap();
    for (inst, label) in [(&main_inst, "main"), (&sub_inst, "sub")] {
        let dec = decs2
            .iter()
            .find(|d| d["instance_id"] == inst.as_str())
            .unwrap_or_else(|| {
                panic!("missing crash-restart reattach decision for {label}: {decs2:?}")
            });
        assert_eq!(dec["outcome"], "reattached", "{label}: {dec}");
        assert_eq!(
            dec["task_status"], "completed_while_detached",
            "{label}: {dec}"
        );
    }

    // Verify original PIDs & ACP session IDs STILL identical after crash-restart!
    let main_h2 = sb.exec_handle_for_instance(&main_inst);
    let sub_h2 = sb.exec_handle_for_instance(&sub_inst);
    assert_eq!(main_h2["exec_pid"].as_u64().unwrap() as u32, main_dsh_pid);
    assert_eq!(
        main_h2["wrapper_pid"].as_u64().unwrap() as u32,
        main_wrap_pid
    );
    assert_eq!(main_h2["acp_session_id"], main_acp_sid);
    assert_eq!(sub_h2["exec_pid"].as_u64().unwrap() as u32, sub_dsh_pid);
    assert_eq!(sub_h2["wrapper_pid"].as_u64().unwrap() as u32, sub_wrap_pid);
    assert_eq!(sub_h2["acp_session_id"], sub_acp_sid);

    let res_main_t2 = parse_json_stdout(&sb.run_installed(
        &["manage", "result", &main_t2_id, "--wait", "5", "--json"],
        &[],
        None,
    ));
    assert_eq!(
        res_main_t2["data"]["auto_result"]["body"],
        "DSH_MAIN_T2_CRASH_RESTART_OUTPUT_53"
    );
    let res_sub_t2 = parse_json_stdout(&sb.run_herdr_installed(
        "w1:p1",
        &["result", &sub_t2_id, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(
        res_sub_t2["data"]["auto_result"]["body"],
        "DSH_SUB_T2_CRASH_RESTART_OUTPUT_53"
    );
    assert_eq!(res_sub_t2["data"]["turn"], 2);

    // Strict execution-count & anti-impersonation proof from `FAKE_ACP_LOG`:
    let evs = sb.acp_events();
    let startups = evs.iter().filter(|e| e["event"] == "startup").count();
    let inits = evs.iter().filter(|e| e["event"] == "initialize").count();
    let prompts_main = evs
        .iter()
        .filter(|e| {
            e["event"] == "prompt_received"
                && e["pid"].as_u64() == Some(u64::from(main_dsh_pid))
                && e["sessionId"] == main_acp_sid
        })
        .count();
    let prompts_sub = evs
        .iter()
        .filter(|e| {
            e["event"] == "prompt_received"
                && e["pid"].as_u64() == Some(u64::from(sub_dsh_pid))
                && e["sessionId"] == sub_acp_sid
        })
        .count();
    assert_eq!(
        startups, 2,
        "ZERO new ACP processes may be spawned to impersonate continuity"
    );
    assert_eq!(inits, 2, "ZERO new ACP sessions may be initialized");
    assert_eq!(
        prompts_main, 2,
        "exact 1 execution per turn (2 turns) for Main dsh"
    );
    assert_eq!(
        prompts_sub, 2,
        "exact 1 execution per turn (2 turns) for Sub dsh"
    );
    assert!(
        !sb.pane_writes_log.exists(),
        "ZERO pane text/key/read injections permitted for dsh ACP targets"
    );

    // ------------------------------------------------------------------------
    // Phase 3: Negative Anti-Impersonation Check (Killed ACP Process -> ContinuityGap)
    // ------------------------------------------------------------------------
    sb.stop_daemon_gracefully();
    unsafe {
        libc::kill(main_dsh_pid as libc::pid_t, libc::SIGKILL);
    }
    wait_until(Duration::from_secs(5), "main dsh killed", || {
        !is_pid_alive(main_dsh_pid)
    });
    sb.start_daemon();

    let st3 = parse_json_stdout(&sb.run_installed(&["daemon", "status", "--json"], &[], None));
    let decs3 = st3["data"]["reattach_decisions"].as_array().unwrap();
    let gap_dec = decs3
        .iter()
        .find(|d| d["instance_id"] == main_inst.as_str())
        .unwrap_or_else(|| panic!("missing ContinuityGap decision for killed dsh-main: {decs3:?}"));
    assert_eq!(gap_dec["outcome"], "continuity_gap", "got: {gap_dec}");
    assert_eq!(gap_dec["allow_silent_redispatch"], false, "got: {gap_dec}");

    // Confirm STILL strictly 2 startups total (NEVER impersonated with a brand-new ACP session!)
    assert_eq!(
        sb.acp_events()
            .iter()
            .filter(|e| e["event"] == "startup")
            .count(),
        2,
        "ContinuityGap MUST NEVER spawn a replacement ACP session"
    );
    // Surviving `dsh-sub` still reattached cleanly!
    let sub_dec3 = decs3
        .iter()
        .find(|d| d["instance_id"] == sub_inst.as_str())
        .unwrap();
    assert_eq!(sub_dec3["outcome"], "reattached");
}

// ============================================================================
// AC5: Installed-Bundle Per-Client Auth Upgrade, Unknown-Origin Rejection,
// Ambiguous-Origin Confirmation, Restricted Relay Non-Escalation, Config
// Migration & Selective Desktop Setup, Uninstall Default Pause, Standard
// Uninstall Preserving Personal Data, Reinstall Queue-Resume Gate Keeping
// Unresolved `delivery_unknown` Blocked, and Explicit Purge
// ============================================================================
#[test]
fn ac5_installed_bundle_auth_security_relay_migration_desktop_uninstall_reinstall_purge() {
    let sb = MasterBundleSandbox::new();
    sb.set_auth_policy(json!({ "mode": "approve" }));
    sb.add_herdr_agent("w1:p1", "web", "claude", "idle", "sess-web-5", "tab-1");
    sb.add_herdr_agent("w1:p2", "db", "codex", "idle", "sess-db-5", "tab-2");

    // 1. Pre-populate legacy/existing user `~/.config/patmat/config.toml` (with `[relay] enabled=true`,
    //    `[retention]`, and custom preset), symlinked Claude Desktop config, and DeepSeek sentinel!
    let custom_cfg = "\
[relay]
enabled = true
allowed_hosts = [\"herdr\"]

[retention]
max_age_days = 42

[main.presets.auditor]
kind = \"claude\"
role = \"release auditor\"
";
    fs::write(sb.config_dir.join("config.toml"), custom_cfg).unwrap();

    let real_cfg_dir = sb.root_dir.join("real-desktop-configs");
    fs::create_dir_all(&real_cfg_dir).unwrap();
    let claude_real = real_cfg_dir.join("claude_real.json");
    fs::write(
        &claude_real,
        serde_json::to_string_pretty(&json!({
            "theme": "light",
            "mcpServers": {
                "existing-server": { "command": "/usr/bin/true", "args": ["--keep"] }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let claude_link = sb
        .home_dir
        .join("Library/Application Support/Claude/claude_desktop_config.json");
    fs::create_dir_all(claude_link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&claude_real, &claude_link).unwrap();

    let ds_sentinel_path = sb.home_dir.join(".dsh/profiles/desktop/cordis.patch.yml");
    fs::create_dir_all(ds_sentinel_path.parent().unwrap()).unwrap();
    let ds_sentinel = "sentinel: issue-53-never-mutate-deepseek\n";
    fs::write(&ds_sentinel_path, ds_sentinel).unwrap();

    let claude_app = sb.create_mock_app(
        "Claude",
        claude::EXPECTED_BUNDLE_ID,
        claude::EXPECTED_TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let agy_app = sb.create_mock_app(
        "Antigravity",
        antigravity::BUNDLE_ID,
        antigravity::TEAM_ID,
        SigningPolicy::AppleGenericDeveloperId,
    );
    let ds_ident = profile_for_client("deepseek-desktop")
        .unwrap()
        .expected_identity();
    let ds_app = sb.create_mock_app(
        "DeepSeek Harness",
        ds_ident.bundle_id,
        ds_ident.team_id,
        ds_ident.signing_policy,
    );
    let evil_app = sb.create_mock_app(
        "UnknownImpostor",
        "com.untrusted.unknown.impostor",
        "UNTRUSTED99",
        SigningPolicy::AppleGenericDeveloperId,
    );

    // 2. Package & install v1 bundle via `install.sh`, start daemon, remember long-term card, and
    //    verify config migration + selective desktop setup across v1 -> v2 upgrade!
    sb.package_and_install("ac5-v1");
    sb.start_daemon();

    assert!(
        sb.run_herdr_installed(
            "w1:p1",
            &[
                "card",
                "--name",
                "发布",
                "--role",
                "Release Captain",
                "--remember"
            ],
            None,
        )
        .status
        .success()
    );

    // Upgrade v1 -> v2 via `install.sh` WITHOUT calling manual `daemon restart`!
    // Regression proof (#49/#51 x #35): `install.sh` gracefully hands off the running v1 daemon
    // before unlinking the old bundle binary, so the new v2 daemon starts with a valid
    // `proc_pidpath` and immediate `--desktop` pairing succeeds on the first try!
    let v1_pid = sb
        .daemon_pid()
        .expect("v1 daemon must be running before upgrade");
    sb.package_and_install("ac5-v2");
    let v2_pid = sb
        .daemon_pid()
        .expect("install.sh upgrade must seamlessly hand off running daemon to v2");
    assert_ne!(
        v2_pid, v1_pid,
        "install.sh upgrade must retire stale v1 daemon PID and run new v2 daemon binary"
    );
    wait_until(Duration::from_secs(5), "stale v1 daemon exited", || {
        !is_pid_alive(v1_pid)
    });
    assert_eq!(
        fs::read_to_string(sb.config_dir.join("config.toml")).unwrap(),
        custom_cfg,
        "upgrade must preserve user config.toml byte-for-byte"
    );
    let presets = parse_json_stdout(&sb.run_installed(&["presets", "--json"], &[], None));
    assert!(
        presets["data"]["presets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "auditor")
    );
    let me_p1 = parse_json_stdout(&sb.run_herdr_installed("w1:p1", &["me", "--json"], None));
    assert_eq!(me_p1["data"]["card"]["role"], "Release Captain");

    let claude_chain = build_claude_desktop_chain(&claude_app, &sb.installed_bin());
    let agy_chain = build_antigravity_chain(&agy_app, &sb.installed_bin());
    let ds_chain = build_deepseek_desktop_chain(&ds_app, &sb.installed_bin());
    sb.set_origin_policy(json!({
        "allow_mock_bundles": true,
        "chains": {
            "claude-desktop": claude_chain,
            "antigravity-desktop": agy_chain,
            "deepseek-desktop": ds_chain
        }
    }));

    // Selective desktop setup: Claude (legacy 3-tool initial scope + dedicated JSON backup & symlink merge)
    // and DeepSeek (in-app Connectors guidance only).
    let claude_setup = parse_json_stdout(&sb.run_installed(
        &[
            "install",
            "--desktop",
            "claude-desktop",
            "--desktop-scope",
            "legacy_basic",
            "--json",
        ],
        &[],
        None,
    ));
    let claude_row = claude_setup["data"]["plan"]["desktop_clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "claude-desktop")
        .unwrap();
    assert_eq!(
        claude_row["status"], "pending_verification",
        "unexpected claude desktop setup: {claude_setup}"
    );
    assert_eq!(claude_row["credentials_written_to_config"], false);
    assert!(
        !claude_setup["data"]["backups"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        fs::symlink_metadata(&claude_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let claude_raw = fs::read_to_string(&claude_real).unwrap();
    let claude_json: Value = serde_json::from_str(&claude_raw).unwrap();
    assert_eq!(claude_json["theme"], "light");
    assert_eq!(
        claude_json["mcpServers"]["existing-server"]["command"],
        "/usr/bin/true"
    );
    assert_eq!(
        claude_json["mcpServers"]["patmat-manage"]["args"],
        json!(["mcp", "--manage", "--client", "claude-desktop"])
    );
    let claude_tok = fs::read_to_string(sb.state_dir.join("credentials/claude-desktop.token"))
        .unwrap()
        .trim()
        .to_string();
    assert!(!claude_raw.contains(&claude_tok));

    let ds_setup = parse_json_stdout(&sb.run_installed(
        &[
            "install",
            "--desktop",
            "deepseek-desktop",
            "--desktop-scope",
            "legacy_basic",
            "--json",
        ],
        &[],
        None,
    ));
    let ds_row = ds_setup["data"]["plan"]["desktop_clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "deepseek-desktop")
        .unwrap();
    assert_eq!(
        ds_row["status"], "guided_in_app",
        "unexpected ds setup: {ds_setup}"
    );
    assert_eq!(fs::read_to_string(&ds_sentinel_path).unwrap(), ds_sentinel);

    // 3. Per-client auth upgrade: pair `antigravity-desktop` at default legacy 3-tool scope too;
    //    verify BOTH start at strictly 3 tools -> upgrade ONLY `claude-desktop` -> 13 tools while
    //    `antigravity-desktop` remains strictly at 3 tools!
    let agy_pair = sb.run_installed(
        &[
            "manage",
            "pair",
            "antigravity-desktop",
            "--app",
            agy_app.to_str().unwrap(),
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        agy_pair.status.success(),
        "pair agy failed: stdout={} stderr={}",
        String::from_utf8_lossy(&agy_pair.stdout),
        String::from_utf8_lossy(&agy_pair.stderr)
    );
    {
        let mut c_leg = sb.spawn_installed_mcp("claude-desktop");
        let mut a_leg = sb.spawn_installed_mcp("antigravity-desktop");
        assert_eq!(c_leg.tools_list().len(), 3);
        assert_eq!(a_leg.tools_list().len(), 3);
        c_leg.close_and_wait();
        a_leg.close_and_wait();
    }
    assert!(
        sb.run_installed(
            &["manage", "upgrade", "claude-desktop", "--json"],
            &[],
            None
        )
        .status
        .success()
    );
    {
        let mut c_full = sb.spawn_installed_mcp("claude-desktop");
        let mut a_still_leg = sb.spawn_installed_mcp("antigravity-desktop");
        assert_eq!(c_full.tools_list().len(), 13);
        assert_eq!(a_still_leg.tools_list().len(), 3);
        c_full.close_and_wait();
        a_still_leg.close_and_wait();
    }

    // 4. Unknown-origin rejection (ZERO side effects even when pointing at an existing valid token!):
    let delivs_before_unknown = sb.deliveries().len();
    let unknown_chain = build_unknown_origin_chain(&evil_app, &sb.installed_bin());
    sb.set_origin_policy(json!({
        "allow_mock_bundles": true,
        "chains": {
            "claude-desktop": unknown_chain,
            "deepseek-desktop": ds_chain
        }
    }));
    {
        let mut evil_mcp = sb.spawn_installed_mcp("claude-desktop");
        assert!(
            evil_mcp.tools_list().is_empty(),
            "unknown origin MUST receive 0 tools even with valid claude-desktop token"
        );
        let denied_call = evil_mcp.call_tool_structured(
            "send_message",
            json!({ "to": "herdr/main/web@w1:p1", "body": "EVIL_INJECTION" }),
        );
        assert!(
            denied_call["ok"] == false || denied_call["error"].is_object(),
            "unknown origin send must fail closed: {denied_call}"
        );
        evil_mcp.close_and_wait();
    }
    assert_eq!(sb.deliveries().len(), delivs_before_unknown);

    // Restore legitimate chains!
    sb.set_origin_policy(json!({
        "allow_mock_bundles": true,
        "chains": {
            "claude-desktop": claude_chain,
            "antigravity-desktop": agy_chain,
            "deepseek-desktop": ds_chain
        }
    }));

    // 5. Ambiguous-origin (`deepseek-desktop`) independent human confirmation on sensitive Phase 3 ops:
    assert!(
        sb.run_installed(
            &["manage", "upgrade", "deepseek-desktop", "--json"],
            &[],
            None
        )
        .status
        .success()
    );
    sb.set_sensitive_auth_policy(json!({ "mode": "deny" }));
    let delivs_before_ambig = sb.deliveries().len();
    {
        let mut ds_mcp = sb.spawn_installed_mcp("deepseek-desktop");
        let denied = ds_mcp.call_tool_structured(
            "send_message",
            json!({ "to": "herdr/main/web@w1:p1", "body": "AMBIGUOUS_SHOULD_DENY" }),
        );
        assert_eq!(denied["ok"], false);
        assert_eq!(denied["error"]["code"], "auth_denied");
        assert_eq!(sb.deliveries().len(), delivs_before_ambig);

        sb.set_sensitive_auth_policy(json!({ "mode": "approve" }));
        let approved = ds_mcp.call_tool_structured(
            "send_message",
            json!({ "to": "herdr/main/web@w1:p1", "body": "AMBIGUOUS_APPROVED_53" }),
        );
        assert_eq!(
            approved["ok"], true,
            "approved ambiguous-origin op failed: {approved}"
        );
        ds_mcp.close_and_wait();
    }
    // Settle `w1:p1` back to idle.
    sb.set_herdr_agent_status("w1:p1", "idle");

    // 6. Restricted private file relay non-escalation on installed-bundle daemon!
    wait_until(
        Duration::from_secs(5),
        "installed-bundle daemon created relay.json",
        || sb.state_dir.join("relay/relay.json").is_file(),
    );
    let relay_desc = relay_http::read_relay_descriptor(&sb.state_dir);
    let now_ms = relay_http::now_utc_ms();

    let peer_who = relay_http::build_signed_relay_envelope(
        &relay_desc,
        relay_http::new_relay_id(),
        relay_http::new_nonce(),
        "cli",
        "who",
        HostKind::Herdr,
        Some("w1:p1".into()),
        Some(sb.herdr_sock.clone()),
        now_ms,
        now_ms + 30_000,
        json!({
            "caller": { "host": "herdr", "pane_id": "w1:p1", "socket_path": sb.herdr_sock },
            "args": {}
        }),
    );
    let peer_resp =
        relay_http::send_relay_envelope(&sb.state_dir, &peer_who, true, Duration::from_secs(5));
    assert!(
        peer_resp.response.get("error").is_none() || peer_resp.response["error"].is_null(),
        "ordinary peer who over private relay must succeed: {peer_resp:?}"
    );

    let delivs_before_relay = sb.deliveries().len();
    for mgmt_method in [
        "manage_authorize",
        "list_agents",
        "send_message",
        "ask_agent",
        "start_agent",
        "close_agent",
        "resolve_delivery",
    ] {
        let env = relay_http::build_signed_relay_envelope(
            &relay_desc,
            relay_http::new_relay_id(),
            relay_http::new_nonce(),
            "manage_cli",
            mgmt_method,
            HostKind::Herdr,
            Some("w1:p1".into()),
            Some(sb.herdr_sock.clone()),
            now_ms,
            now_ms + 30_000,
            json!({}),
        );
        let resp =
            relay_http::send_relay_envelope(&sb.state_dir, &env, true, Duration::from_secs(5));
        assert_eq!(
            resp.response["error"]["data"]["code"], "not_authorized",
            "relay MUST reject management method {mgmt_method}: {resp:?}"
        );
        assert_eq!(resp.response["error"]["data"]["exit_code"], 9);
    }
    assert_eq!(sb.deliveries().len(), delivs_before_relay);
    assert!(
        relay_http::wait_relay_dirs_empty(&sb.state_dir, Duration::from_secs(4)),
        "private relay must leave zero residue files"
    );

    // 7. Seed simultaneous running + queued + `delivery_unknown` work -> verify default uninstall
    //    pauses (zero body leak), standard uninstall preserves personal data & arms
    //    `queue-resume-gate.json`, reinstall holds old queue until explicit `--confirm` while
    //    keeping unresolved `delivery_unknown` STRICTLY blocked, and explicit `--purge-data` cleans up!
    let secret_run = "SECRET_53_RUNNING_NEVER_LEAK";
    let secret_q = "SECRET_53_QUEUED_NEVER_LEAK";
    let secret_unk = "SECRET_53_UNKNOWN_NEVER_LEAK";

    // Make `w1:p1` working after accepting a running ask, then queue behind it!
    let run_ask = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "ask",
            "herdr/main/web@w1:p1",
            "-s",
            "run",
            "--json",
        ],
        &[],
        Some(secret_run),
    ));
    let run_id = run_ask["data"]["id"].as_str().unwrap().to_string();
    sb.set_herdr_agent_status("w1:p1", "working");

    let q_ask = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "ask",
            "herdr/main/web@w1:p1",
            "-s",
            "queued",
            "--json",
        ],
        &[],
        Some(secret_q),
    ));
    assert_eq!(q_ask["data"]["delivery"], "queued");
    let q_id = q_ask["data"]["id"].as_str().unwrap().to_string();

    sb.arm_lost_ack_once("w1:p2");
    let u_send = parse_json_stdout(&sb.run_installed(
        &[
            "manage",
            "send",
            "herdr/main/db@w1:p2",
            "-s",
            "unk",
            "--json",
        ],
        &[],
        Some(secret_unk),
    ));
    let u_id = u_send["data"]["id"]
        .as_str()
        .or_else(|| u_send["error"]["request_id"].as_str())
        .unwrap()
        .to_string();

    // 7a. `uninstall --dry-run` & default `uninstall`: zero body leaks, pause enforced, plist intact!
    let dry_un = sb.run_installed(&["uninstall", "--dry-run", "--json"], &[], None);
    let dry_text = String::from_utf8_lossy(&dry_un.stdout);
    assert!(!dry_text.contains(secret_run));
    assert!(!dry_text.contains(secret_q));
    assert!(!dry_text.contains(secret_unk));
    let dry_doc = parse_json_stdout(&dry_un);
    assert_eq!(dry_doc["data"]["uninstall_impact"]["pause_enforced"], true);

    let def_un = sb.run_installed(&["uninstall", "--json"], &[], None);
    assert!(
        !def_un.status.success(),
        "default uninstall must pause when work exists"
    );
    assert!(
        sb.plist_path().is_file(),
        "paused uninstall must leave LaunchAgent plist intact"
    );

    // 7b. Standard uninstall (`--continue-with-active-work`): removes plist, preserves personal data,
    //     arms `queue-resume-gate.json`!
    let cont_un = sb.run_installed(
        &["uninstall", "--continue-with-active-work", "--json"],
        &[],
        None,
    );
    assert!(
        cont_un.status.success(),
        "uninstall --continue-with-active-work failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cont_un.stdout),
        String::from_utf8_lossy(&cont_un.stderr)
    );
    assert!(
        !sb.plist_path().exists(),
        "plist must be removed on uninstall"
    );
    assert!(
        sb.config_dir.join("config.toml").is_file(),
        "personal config.toml preserved"
    );
    assert!(
        sb.state_dir.join("state.sqlite3").is_file(),
        "personal history DB preserved"
    );
    assert!(
        sb.state_dir.join("queue-resume-gate.json").is_file(),
        "queue-resume-gate.json must be armed"
    );

    // 7c. Reinstall via `install.sh` + launch via plist `--login-autostart`: make BOTH `w1:p1` and
    //     `w1:p2` idle -> ZERO old queued items auto-deliver before explicit confirmation!
    sb.set_herdr_agent_status("w1:p1", "idle");
    sb.set_herdr_agent_status("w1:p2", "idle");
    let delivs_before_reinstall = sb.deliveries().len();

    let dist_v2 = sb.root_dir.join("dist-ac5-v2");
    let reinst = sb.install_via_install_sh(&dist_v2, &[]);
    assert!(reinst.status.success(), "reinstall failed");
    let plist_xml = fs::read_to_string(sb.plist_path()).unwrap();
    let prog_args = extract_plist_program_args(&plist_xml);
    let child = sb.spawn_plist_program_args(&prog_args, "reinstall-login-53");
    *sb.daemon_child.borrow_mut() = Some(child);
    wait_until(Duration::from_secs(6), "reinstalled daemon ready", || {
        sb.daemon_pid().is_some()
    });
    thread::sleep(Duration::from_millis(450));
    assert_eq!(
        sb.deliveries().len(),
        delivs_before_reinstall,
        "reinstall + login autostart MUST deliver 0 old-queue items before confirmation"
    );

    // Dry-run confirmation still delivers 0!
    let dry_res = parse_json_stdout(&sb.run_installed(
        &["daemon", "resume-queue", "--dry-run", "--json"],
        &[],
        None,
    ));
    assert_eq!(dry_res["ok"], true);
    thread::sleep(Duration::from_millis(250));
    assert_eq!(sb.deliveries().len(), delivs_before_reinstall);

    // Reply to `run_id` so `w1:p1` is clean, then confirm queue resume!
    assert!(
        sb.run_herdr_installed("w1:p1", &["reply", &run_id, "--json"], Some("run settled"))
            .status
            .success()
    );
    let conf_res = parse_json_stdout(&sb.run_installed(
        &["daemon", "resume-queue", "--confirm", "--json"],
        &[],
        None,
    ));
    assert_eq!(
        conf_res["ok"], true,
        "resume-queue --confirm failed: {conf_res}"
    );

    // Confirmed-unsent `q_id` delivers cleanly, while unresolved `u_id` (`delivery_unknown`) stays
    // STRICTLY blocked/paused until explicit `manage resolve-delivery`!
    wait_until(
        Duration::from_secs(6),
        "confirmed-unsent q_id delivered after resume-queue --confirm",
        || {
            sb.deliveries_for_pane("w1:p1")
                .iter()
                .any(|d| d["text"].as_str().unwrap().contains(&q_id))
        },
    );
    let u_still =
        parse_json_stdout(&sb.run_installed(&["manage", "result", &u_id, "--json"], &[], None));
    assert_eq!(
        u_still["data"]["delivery"], "unknown",
        "resume-queue --confirm MUST NEVER clear or auto-dispatch unresolved delivery_unknown"
    );
    assert_eq!(u_still["data"]["target_paused_reason"], "delivery_unknown");

    // Queue another item behind `u_id` after `--confirm` -> STILL paused by `delivery_unknown`!
    let post_conf_behind = parse_json_stdout(&sb.run_installed(
        &["manage", "send", "herdr/main/db@w1:p2", "--json"],
        &[],
        Some("STILL_BLOCKED_BY_UNRESOLVED_UNKNOWN_53"),
    ));
    assert_eq!(post_conf_behind["data"]["delivery"], "queued");
    assert_eq!(
        post_conf_behind["data"]["target_paused_reason"],
        "delivery_unknown"
    );

    // Explicit `resolve-delivery --action abandon` finally unpauses `w1:p2`!
    assert!(
        sb.run_installed(
            &[
                "manage",
                "resolve-delivery",
                &u_id,
                "--action",
                "abandon",
                "--json"
            ],
            &[],
            None,
        )
        .status
        .success()
    );
    wait_until(
        Duration::from_secs(6),
        "post_conf_behind delivered only AFTER explicit resolve-delivery",
        || {
            sb.deliveries_for_pane("w1:p2").iter().any(|d| {
                d["text"]
                    .as_str()
                    .unwrap()
                    .contains("STILL_BLOCKED_BY_UNRESOLVED_UNKNOWN_53")
            })
        },
    );

    // 7d. Explicit `--purge-data`: fails closed while daemon is running; succeeds cleanly after stop!
    let purge_while_running = sb.run_installed(
        &[
            "uninstall",
            "--purge-data",
            "--continue-with-active-work",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        !purge_while_running.status.success(),
        "--purge-data MUST fail closed while daemon is running"
    );
    sb.stop_daemon_gracefully();
    let purge_ok = sb.run_installed(
        &[
            "uninstall",
            "--purge-data",
            "--continue-with-active-work",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        purge_ok.status.success(),
        "--purge-data after stop failed: stdout={} stderr={}",
        String::from_utf8_lossy(&purge_ok.stdout),
        String::from_utf8_lossy(&purge_ok.stderr)
    );
    assert!(
        !sb.config_dir.exists() && !sb.state_dir.exists(),
        "explicit --purge-data must remove ~/.config/patmat and ~/.local/state/patmat"
    );
}
