//! End-to-end Rust daemon, CLI, MCP, detached `dsh` ACP, and installer/uninstaller integration
//! tests for Phase 3 Issue #46 (`[43] 在途恢复、离线执行与卸载保护`; ADR 0004, ADR 0007, ADR 0008,
//! ADR 0009; Q13, Q14, Q15, Q16, Q20, Q23, Q31).
//!
//! Uses isolated temp `HOME`/config/state/socket/service directories, deterministic mock `herdr`
//! and `hc` hosts, real `fake_acp_peer.mjs` detached `dsh` ACP bridges, real `patmat-manage`
//! desktop MCP clients, fixed timelines, and redacted IDs (never touching user environment or
//! running paid live models):
//!
//! - AC1 (`ac1_offline_execution_waiter_release_cross_entry_retrieval_and_suppression_no_resurrect`):
//!   Queues work while target is busy, verifies `--wait` timeout and abrupt client disconnect
//!   release waiter slots ONLY without cancelling tasks or revoking credentials, closes ALL
//!   management entries/windows, proves resident daemon delivers & persists both explicit `reply`
//!   and Codex `auto_result` strictly BEFORE any client reconnects, verifies retrieval by original
//!   ID and other full management entries (`get_result` & `list_tasks`), and proves already-claimed
//!   / suppressed notifications NEVER resurrect across restarts (while bystander views do not
//!   suppress).
//! - AC2 (`ac2_restart_upgrade_crash_recovery_detached_acp_and_unreachable_parent_exit_reopen`):
//!   Verifies service restart/upgrade/crash recovery: confirmed-unsent items resume in original
//!   FIFO order, in-flight turns are observed only (0 re-dispatch), mid-send crash `delivery_unknown`
//!   stays isolated & paused, revoked/cancelled items never resurrect, detached `dsh` Main Agent
//!   and `dsh` sub-agent ACP tasks that finish while disconnected recover with EXACT 1 execution
//!   count and 0 pane writes, and host unreachable vs confirmed parent exit (including formal `dsh`
//!   sub-agent & crash-interrupted cleanup) vs same-name reopen are handled separately.
//! - AC3 (`ac3_uninstall_impact_pause_wait_proceed_reinstall_autostart_and_explicit_resume`):
//!   Verifies live store/daemon task inventory in `patmat uninstall` listing running, queued, and
//!   `delivery_unknown` tasks (zero body leak, zero write on `--dry-run`), default pause when ANY
//!   exists, wait-until-complete (`--wait` timeout & settle), explicit proceed
//!   (`--continue-with-active-work`) preserving personal data & arming `queue-resume-gate.json`,
//!   reinstall + `--login-autostart` NEVER auto-delivering the old queue, explicit user
//!   confirmation (`patmat daemon resume-queue --confirm`) resuming ONLY eligible pending items in
//!   FIFO order while excluding revoked/ended items and keeping `delivery_unknown` strictly paused
//!   for human `resolve_delivery`, and confirmed gate staying unpaused across subsequent restarts.
//! - AC4 (`ac4_concurrent_enqueue_and_reconnect_during_stop_upgrade_uninstall_and_resume`):
//!   Verifies concurrent enqueue & reconnect during `daemon restart`, deterministic pre-apply
//!   concurrent enqueue during both default `patmat uninstall` (atomic pause) and
//!   `--continue-with-active-work` (captured in `max_paused_queue_seq`), and concurrent duplicate
//!   `resume-queue --confirm` + enqueue to gated target + independent target + reconnect — proving
//!   zero lost work, zero double-delivery, zero harm to unrelated instances, and temporary
//!   disconnect never mistaken for revocation.

#![cfg(feature = "test-support")]

#[path = "common/desktop.rs"]
mod desktop_common;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use patmat::desktop::claude::{
    DISCLAIMER_HELPER_RELATIVE_PATH, DISCLAIMER_HELPER_SIGNING_ID,
    EXPECTED_BUNDLE_ID as CLAUDE_BUNDLE_ID, EXPECTED_TEAM_ID as CLAUDE_TEAM_ID,
};
use patmat::desktop::codex::{
    CODEX_APERITIF_FRAMEWORK_VERSIONS_PREFIX, CODEX_APERITIF_HELPER_BUNDLE_ID,
    CODEX_APERITIF_HELPER_SIGNING_ID, CODEX_APERITIF_HELPER_SUFFIX, CODEX_BUNDLE_ID,
    CODEX_CLI_APP_BUNDLE_ID, CODEX_CLI_APP_REL_PATH, CODEX_CLI_APP_SIGNING_ID, CODEX_TEAM_ID,
};
use patmat::desktop::{ProcessArgvRole, SigningPolicy};
use patmat_core::service::{QueueResumeGateRecord, UninstallWorkCategory};
use patmat_store::inspect_active_work_readonly;
use serde_json::{Value, json};
use tempfile::TempDir;

const CODEX_WORKER_SID: &str = "46464646-1111-2222-3333-444444444444";
const SECRET_BODY_CANARY: &str = "SECRET_ISSUE46_BODY_NEVER_LEAK_IN_UNINSTALL_PREVIEW";

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn parse_json_stdout(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON stdout ({e}):\nstatus={:?}\nstdout={}\nstderr={}",
            out.status.code(),
            text,
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn wait_until(timeout: Duration, desc: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(30));
    }
    panic!("timed out waiting for: {desc}");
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

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, (u64, SystemTime)> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, (u64, SystemTime)>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let rel = p.strip_prefix(base).unwrap_or(&p).to_path_buf();
            if meta.file_type().is_dir() {
                walk(base, &p, out);
            } else {
                out.insert(
                    rel,
                    (
                        meta.len(),
                        meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    ),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Unified isolated Phase 3 #46 sandbox supporting:
/// - Mock `herdr` (Node.js) with dynamic status/unreachable/incarnation/pane-close/delivery logging
/// - Real `fake_acp_peer.mjs` detached `dsh` ACP sessions (with `FAKE_ACP_LOG` execution counter)
/// - Isolated Codex rollout JSONL directory (`CODEX_HOME`)
/// - Desktop MCP `patmat-manage` (`claude-desktop`) with real origin chains
/// - Full `patmat install` / `patmat uninstall` / `patmat daemon` lifecycle isolation
struct Recovery46Sandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    home_dir: PathBuf,
    bin_dir: PathBuf,
    codex_home: PathBuf,
    config_dir: PathBuf,
    state_dir: PathBuf,
    service_dir: PathBuf,
    mock_state: PathBuf,
    apps_dir: PathBuf,
    work_dir: PathBuf,
    socket_path: PathBuf,
    herdr_sock: String,
    deliveries_log: PathBuf,
    pane_writes_log: PathBuf,
    acp_log: PathBuf,
    daemon_child: RefCell<Option<Child>>,
}

impl Recovery46Sandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm46-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        fs::set_permissions(sock_dir.path(), Permissions::from_mode(0o700)).unwrap();

        let home_dir = root.path().join("home");
        let bin_dir = root.path().join("bin");
        let codex_home = root.path().join("codex-home");
        let config_dir = root.path().join("config");
        let state_dir = root.path().join("daemon-state");
        let service_dir = root.path().join("service");
        let mock_state = root.path().join("mock-state");
        let apps_dir = root.path().join("Applications");
        let work_dir = root.path().join("work");

        for d in [
            &home_dir,
            &bin_dir,
            &codex_home.join("sessions/2026/12/18"),
            &config_dir,
            &state_dir,
            &service_dir,
            &mock_state,
            &apps_dir,
            &work_dir,
            &sock_dir.path().join("xdg"),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&state_dir, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(sock_dir.path().join("xdg"), Permissions::from_mode(0o700)).unwrap();

        let sock_main = home_dir.join("herdr-main.sock");
        fs::write(&sock_main, "").unwrap();
        let herdr_sock = fs::canonicalize(&sock_main)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        fs::write(
            state_dir.join("test_auth_policy.json"),
            json!({ "mode": "approve" }).to_string(),
        )
        .unwrap();

        let deliveries_log = mock_state.join("herdr_deliveries.jsonl");
        let pane_writes_log = mock_state.join("pane_writes.log");
        let acp_log = mock_state.join("acp_events.jsonl");

        // Fake `dsh` wrapper pointing to the real ACP peer fixture from #45.
        let peer_script =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dsh/fake_acp_peer.mjs");
        assert!(
            peer_script.is_file(),
            "missing fake ACP peer fixture: {}",
            peer_script.display()
        );
        let node_bin = Command::new("which")
            .arg("node")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/opt/homebrew/bin/node".into());

        let fake_dsh = bin_dir.join("dsh");
        fs::write(
            &fake_dsh,
            format!(
                "#!/bin/sh\nexport FAKE_ACP_LOG={}\nexec {} {} \"$@\"\n",
                sh_quote(&acp_log.to_string_lossy()),
                sh_quote(&node_bin),
                sh_quote(&peer_script.to_string_lossy()),
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_dsh, Permissions::from_mode(0o755)).unwrap();

        // Install a mock `codex` CLI binary so `patmat install` detects it cleanly.
        let fake_codex = bin_dir.join("codex");
        fs::write(&fake_codex, "#!/bin/sh\necho 'codex 0.1.0'\n").unwrap();
        fs::set_permissions(&fake_codex, Permissions::from_mode(0o755)).unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        let sb = Recovery46Sandbox {
            _root: root,
            _sock_dir: sock_dir,
            home_dir,
            bin_dir,
            codex_home,
            config_dir,
            state_dir,
            service_dir,
            mock_state,
            apps_dir,
            work_dir,
            socket_path,
            herdr_sock,
            deliveries_log,
            pane_writes_log,
            acp_log,
            daemon_child: RefCell::new(None),
        };
        sb.install_mock_herdr();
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

    fn patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn path_env(&self) -> String {
        let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
        format!("{}:{sys_path}", self.bin_dir.display())
    }

    fn xdg_runtime_dir(&self) -> PathBuf {
        self._sock_dir.path().join("xdg")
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
  db.panes[paneId] = { ...prev, pane_id: paneId, fg_name: isDshBridge ? "patmat-rs" : "codex", fg_pid: child.pid, is_dsh: isDshBridge };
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
  const screenPath = path.join(stateDir, `screen_${target.replace(/[:/]/g, "_")}.txt`);
  if (fs.existsSync(screenPath)) {
    process.stdout.write(fs.readFileSync(screenPath, "utf8"));
  } else {
    process.stdout.write("\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n  ? for shortcuts\n");
  }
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
  process.stdout.write(JSON.stringify({ ok: true, status: "installed" }) + "\n");
  process.exit(0);
}
process.stdout.write("{}\n");
"#;
        let path = self.bin_dir.join("herdr");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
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

    fn set_herdr_screen(&self, pane_id: &str, text: Option<&str>) {
        let fname = format!("screen_{}.txt", pane_id.replace([':', '/'], "_"));
        let p = self.mock_state.join(fname);
        match text {
            Some(content) => fs::write(p, content).unwrap(),
            None => {
                let _ = fs::remove_file(p);
            }
        }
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

    fn set_herdr_unreachable(&self, unreachable: bool) {
        let flag = self.mock_state.join("herdr_unreachable.flag");
        if unreachable {
            fs::write(&flag, "1").unwrap();
        } else {
            let _ = fs::remove_file(&flag);
        }
    }

    fn arm_lost_ack_once(&self, pane_id: &str) {
        let fname = format!("lost_ack_{}.flag", pane_id.replace([':', '/'], "_"));
        fs::write(self.mock_state.join(fname), "1").unwrap();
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

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(self.patmat_bin());
        c.args(args);
        c.env_clear();
        c.env("PATH", self.path_env());
        c.env("HOME", &self.home_dir);
        c.env("CODEX_HOME", &self.codex_home);
        c.env("MOCK_STATE", &self.mock_state);
        c.env("XDG_RUNTIME_DIR", self.xdg_runtime_dir());
        c.env("PATMAT_TEST_MODE", "1");
        c.env("PATMAT_STATE_DIR", &self.state_dir);
        c.env("PATMAT_INSTALL_STATE_DIR", &self.state_dir);
        c.env("PATMAT_CONFIG_DIR", &self.config_dir);
        c.env("PATMAT_SERVICE_DIR", &self.service_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c.env("PATMAT_SHIM_PATH", repo_root().join("scripts/patmat"));
        c.env("PATMAT_BIN", self.patmat_bin());
        c.env("PATMAT_DESKTOP_PROBE_ROOT", &self.apps_dir);
        c
    }

    fn run_cli(&self, args: &[&str], stdin_body: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        if stdin_body.is_some() {
            c.stdin(Stdio::piped());
        } else {
            c.stdin(Stdio::null());
        }
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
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

    fn run_herdr(&self, pane: &str, args: &[&str], stdin_body: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "1");
        c.env("HERDR_PANE_ID", pane);
        c.env("HERDR_SOCKET", &self.herdr_sock);
        if stdin_body.is_some() {
            c.stdin(Stdio::piped());
        } else {
            c.stdin(Stdio::null());
        }
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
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

    fn start_daemon(&self) {
        let out = self.run_cli(&["daemon", "start", "--json"], None);
        assert!(
            out.status.success(),
            "daemon start failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn start_daemon_login_autostart(&self, login_session_id: &str) {
        let mut c = self.cmd(&["daemon", "run", "--login-autostart"]);
        c.env("PATMAT_LOGIN_SESSION_ID", login_session_id);
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = c.spawn().unwrap();
        *self.daemon_child.borrow_mut() = Some(child);
        wait_until(
            Duration::from_secs(6),
            "login-autostart daemon ready",
            || {
                let st = self.run_cli(&["daemon", "status", "--json"], None);
                st.status.success()
            },
        );
    }

    fn stop_daemon_gracefully(&self) {
        let _ = self.run_cli(&["daemon", "stop", "--json"], None);
        if let Some(mut ch) = self.daemon_child.borrow_mut().take() {
            let _ = ch.wait();
        }
    }

    fn daemon_pid(&self) -> Option<u32> {
        let out = self.run_cli(&["daemon", "status", "--json"], None);
        if !out.status.success() {
            return None;
        }
        let doc = parse_json_stdout(&out);
        doc["data"]["pid"].as_u64().map(|p| p as u32)
    }

    fn kill_daemon_sigkill(&self) {
        if let Some(pid) = self.daemon_pid() {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            wait_until(Duration::from_secs(5), "daemon killed", || {
                !is_pid_alive(pid)
            });
        }
        if let Some(mut ch) = self.daemon_child.borrow_mut().take() {
            let _ = ch.wait();
        }
    }

    fn setup_desktop_origin_and_pair_full(&self, client_id: &str) {
        let (app_name, bundle_id, team_id) = match client_id {
            "claude-desktop" => ("Claude", CLAUDE_BUNDLE_ID, CLAUDE_TEAM_ID),
            "codex-desktop" => ("ChatGPT", CODEX_BUNDLE_ID, CODEX_TEAM_ID),
            _ => ("Claude", CLAUDE_BUNDLE_ID, CLAUDE_TEAM_ID),
        };
        let app_dir = self.apps_dir.join(format!("{app_name}.app"));
        let contents = app_dir.join("Contents");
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
                "signing_policy": SigningPolicy::AppleGenericDeveloperId,
                "designated_requirement": dr,
                "signature_valid": true,
            }))
            .unwrap(),
        )
        .unwrap();
        let app_exe = macos.join(app_name);
        if !app_exe.exists() {
            fs::write(&app_exe, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&app_exe, Permissions::from_mode(0o755)).unwrap();
        }
        let canonical_app = fs::canonicalize(&app_dir).unwrap();
        let chain = match client_id {
            "codex-desktop" => {
                let codex_cli = desktop_common::mock_process_node_with_role(
                    2002,
                    2001,
                    2_500_000,
                    canonical_app.join(CODEX_CLI_APP_REL_PATH),
                    true,
                    desktop_common::mock_signed_sig_with_bundle(
                        CODEX_CLI_APP_BUNDLE_ID,
                        CODEX_CLI_APP_SIGNING_ID,
                        CODEX_TEAM_ID,
                        SigningPolicy::AppleGenericDeveloperId,
                        false,
                    ),
                    Some(ProcessArgvRole::CodexCliAppServer),
                );
                let aperitif = desktop_common::mock_process_node_with_role(
                    2001,
                    1000,
                    2_000_000,
                    canonical_app.join(format!(
                        "{CODEX_APERITIF_FRAMEWORK_VERSIONS_PREFIX}/159.0.8154.59/{CODEX_APERITIF_HELPER_SUFFIX}"
                    )),
                    true,
                    desktop_common::mock_signed_sig_with_bundle(
                        CODEX_APERITIF_HELPER_BUNDLE_ID,
                        CODEX_APERITIF_HELPER_SIGNING_ID,
                        CODEX_TEAM_ID,
                        SigningPolicy::AppleGenericDeveloperId,
                        false,
                    ),
                    Some(ProcessArgvRole::CodexAperitifNodeService),
                );
                desktop_common::mock_helper_launch_chain(
                    &canonical_app,
                    CODEX_BUNDLE_ID,
                    CODEX_TEAM_ID,
                    vec![codex_cli, aperitif],
                    &self.patmat_bin(),
                )
            }
            _ => {
                let disclaimer = desktop_common::mock_process_node_with_role(
                    0,
                    0,
                    0,
                    canonical_app.join(DISCLAIMER_HELPER_RELATIVE_PATH),
                    true,
                    desktop_common::mock_signed_sig(
                        DISCLAIMER_HELPER_SIGNING_ID,
                        CLAUDE_TEAM_ID,
                        SigningPolicy::AppleGenericDeveloperId,
                        false,
                    ),
                    Some(ProcessArgvRole::ClaudeDisclaimerMcp),
                );
                desktop_common::mock_helper_launch_chain(
                    &canonical_app,
                    CLAUDE_BUNDLE_ID,
                    CLAUDE_TEAM_ID,
                    vec![disclaimer],
                    &self.patmat_bin(),
                )
            }
        };
        let policy_path = self.state_dir.join("test_origin_policy.json");
        let mut policy_doc: Value = fs::read_to_string(&policy_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({ "allow_mock_bundles": true, "chains": {} }));
        policy_doc["allow_mock_bundles"] = json!(true);
        policy_doc["chains"][client_id] = serde_json::to_value(&chain).unwrap();
        fs::write(
            &policy_path,
            serde_json::to_string_pretty(&policy_doc).unwrap(),
        )
        .unwrap();

        let pair = self.run_cli(
            &[
                "manage",
                "pair",
                client_id,
                "--app",
                canonical_app.to_str().unwrap(),
                "--scope",
                "full",
                "--json",
            ],
            None,
        );
        assert!(
            pair.status.success(),
            "pair {client_id} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&pair.stdout),
            String::from_utf8_lossy(&pair.stderr)
        );
    }

    fn spawn_manage_mcp(&self, client_id: &str) -> ManageMcpProc {
        let mut c = self.cmd(&["mcp", "--manage", "--client", client_id]);
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut proc = ManageMcpProc {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init = proc.rpc("initialize", json!({ "protocolVersion": "2025-06-18" }));
        assert!(init.get("result").is_some(), "mcp init failed: {init}");
        writeln!(
            proc.stdin,
            "{}",
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .unwrap()
        )
        .unwrap();
        proc.stdin.flush().unwrap();
        proc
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

impl Drop for Recovery46Sandbox {
    fn drop(&mut self) {
        self.stop_daemon_gracefully();
        // Clean up any leftover detached fake dsh processes spawned in this sandbox.
        if let Ok(entries) = fs::read_dir(self.state_dir.join("exec-handles")) {
            for e in entries.flatten() {
                if let Ok(raw) = fs::read_to_string(e.path()) {
                    if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                        for key in ["exec_pid", "wrapper_pid"] {
                            if let Some(pid) = v.get(key).and_then(Value::as_u64) {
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
        }
    }
}

struct ManageMcpProc {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl ManageMcpProc {
    fn send_raw(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        writeln!(self.stdin, "{}", serde_json::to_string(&msg).unwrap()).unwrap();
        self.stdin.flush().unwrap();
        id
    }

    fn read_resp(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "MCP process closed stdout unexpectedly");
        serde_json::from_str(&line).unwrap()
    }

    fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.send_raw(method, params);
        self.read_resp()
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        let resp = self.rpc(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        if resp["result"]["structuredContent"].is_null() {
            resp
        } else {
            resp["result"]["structuredContent"].clone()
        }
    }

    fn close_cleanly(mut self) {
        drop(self.stdin);
        let _ = self.child.wait();
    }

    fn kill_abruptly(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ============================================================================
// AC1: Offline Execution, Waiter Release, Cross-Entry Retrieval & Suppression
// ============================================================================

#[test]
fn ac1_offline_execution_waiter_release_cross_entry_retrieval_and_suppression_no_resurrect() {
    let sb = Recovery46Sandbox::new();
    // Seed busy Codex worker, plus peer colleagues for notification suppression verification.
    sb.add_herdr_agent(
        "w1:p2",
        "worker-codex",
        "codex",
        "working",
        CODEX_WORKER_SID,
        "tab-2",
    );
    sb.add_herdr_agent(
        "w1:p3",
        "peer-lead",
        "claude",
        "idle",
        "peer-lead-sess-1",
        "tab-3",
    );
    sb.add_herdr_agent(
        "w1:p4",
        "peer-helper",
        "claude",
        "idle",
        "peer-helper-sess-1",
        "tab-4",
    );

    let rollout_path = sb.write_codex_rollout(
        CODEX_WORKER_SID,
        &[json!({
            "type": "session_meta",
            "payload": {
                "id": CODEX_WORKER_SID,
                "cwd": sb.work_dir.to_string_lossy()
            }
        })],
    );

    sb.start_daemon();
    sb.setup_desktop_origin_and_pair_full("claude-desktop");

    // 1. Desktop MCP Entry A queues BOTH `send_message` (auto-result) and `ask_agent` (explicit
    //    reply) while `worker-codex` is busy (`working`).
    let mut mcp_a = sb.spawn_manage_mcp("claude-desktop");
    let send_sc = mcp_a.call_tool(
        "send_message",
        json!({
            "to": "herdr/main/worker-codex@w1:p2",
            "subject": "offline-auto-task",
            "body": "Compute offline summary"
        }),
    );
    assert_eq!(send_sc["ok"], true, "send_message failed: {send_sc}");
    assert_eq!(send_sc["data"]["delivery"], "queued");
    let send_id = send_sc["data"]["id"].as_str().unwrap().to_string();
    let send_op = send_sc["data"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_sc = mcp_a.call_tool(
        "ask_agent",
        json!({
            "to": "herdr/main/worker-codex@w1:p2",
            "subject": "offline-explicit-ask",
            "body": "Confirm deployment flag"
        }),
    );
    assert_eq!(ask_sc["ok"], true, "ask_agent failed: {ask_sc}");
    assert_eq!(ask_sc["data"]["delivery"], "queued");
    let ask_id = ask_sc["data"]["id"].as_str().unwrap().to_string();
    let ask_op = ask_sc["data"]["operation_id"].as_str().unwrap().to_string();

    // 2. Bounded `--wait` timeout releases waiter resources ONLY (never cancels or revokes).
    let timeout_sc = mcp_a.call_tool("get_result", json!({ "id": ask_id, "wait_seconds": 1 }));
    assert_eq!(timeout_sc["data"]["timed_out"], true);
    let st_after_timeout = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
    assert_eq!(
        st_after_timeout["data"]["active_waiters"], 0,
        "wait timeout must release waiter slot immediately"
    );

    // 3. Abrupt management client disconnect while waiting releases waiter resources ONLY.
    let mut mcp_waiter = sb.spawn_manage_mcp("claude-desktop");
    mcp_waiter.send_raw(
        "tools/call",
        json!({
            "name": "get_result",
            "arguments": { "id": ask_id, "wait_seconds": 30 }
        }),
    );
    wait_until(Duration::from_secs(4), "active waiter registered", || {
        let st = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
        st["data"]["active_waiters"].as_u64().unwrap_or(0) >= 1
    });
    mcp_waiter.kill_abruptly();
    wait_until(
        Duration::from_secs(4),
        "disconnected waiter slot released",
        || {
            let st = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
            st["data"]["active_waiters"].as_u64().unwrap_or(99) == 0
        },
    );

    // 4. Close ALL management entries/windows!
    mcp_a.close_cleanly();
    wait_until(
        Duration::from_secs(4),
        "all management connections closed",
        || {
            let conns = parse_json_stdout(&sb.run_cli(&["manage", "connections", "--json"], None));
            conns["data"]["clients"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["active_connections"].as_u64().unwrap_or(0) == 0)
        },
    );
    assert_eq!(
        sb.deliveries_for_pane("w1:p2").len(),
        0,
        "must not deliver while target is still busy"
    );

    // 5. WHILE ALL MANAGEMENT ENTRIES ARE OFFLINE: target becomes idle -> resident daemon delivers
    //    BOTH queued items and persists BOTH results BEFORE any management client reconnects!
    sb.set_herdr_agent_status("w1:p2", "idle");

    wait_until(
        Duration::from_secs(6),
        "offline daemon delivered both queued items to worker-codex",
        || sb.deliveries_for_pane("w1:p2").len() == 2,
    );
    let delivs = sb.deliveries_for_pane("w1:p2");
    assert!(
        delivs[0]["text"].as_str().unwrap().contains(&send_id),
        "first FIFO delivery must be send_id={send_id}, got: {}",
        delivs[0]
    );
    assert!(
        delivs[1]["text"].as_str().unwrap().contains(&ask_id),
        "second FIFO delivery must be ask_id={ask_id}, got: {}",
        delivs[1]
    );
    let offline_delivered_ts = delivs[1]["ts_ms"].as_i64().unwrap();

    // Extract exact input marker from the delivered envelope for `send_id` and append Codex
    // rollout final answer while management is STILL completely offline!
    let send_env = delivs[0]["text"].as_str().unwrap();
    sb.append_codex_rollout(
        &rollout_path,
        &[
            json!({
                "type": "event_msg",
                "payload": { "type": "task_started", "turn_id": "turn-offline-1" }
            }),
            json!({
                "type": "event_msg",
                "payload": { "type": "user_message", "message": send_env }
            }),
            json!({
                "type": "event_msg",
                "payload": {
                    "type": "task_complete",
                    "turn_id": "turn-offline-1",
                    "last_agent_message": "OFFLINE_AUTO_RESULT_SAVED_BEFORE_RECONNECT"
                }
            }),
        ],
    );

    // Worker explicitly replies to `ask_id` while ALL management entries remain offline!
    let rep_out = sb.run_herdr(
        "w1:p2",
        &["reply", &ask_id, "--json"],
        Some("OFFLINE_EXPLICIT_REPLY_SAVED_BEFORE_RECONNECT"),
    );
    assert!(
        rep_out.status.success(),
        "worker reply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_out.stdout),
        String::from_utf8_lossy(&rep_out.stderr)
    );

    // Wait until the resident daemon's background auto-result observer persists `send_id` too
    // (checking via zero-write `inspect_active_work_readonly` — STILL ZERO management clients!).
    wait_until(
        Duration::from_secs(6),
        "resident daemon persisted auto_result offline before any reconnect",
        || {
            let snap = inspect_active_work_readonly(&sb.state_dir);
            snap.db_readable && snap.summary.total_active() == 0
        },
    );
    let reconnect_ts = now_epoch_ms();
    assert!(
        offline_delivered_ts <= reconnect_ts,
        "delivery timestamp must precede client reconnect"
    );

    // 6. Reconnect ORIGINAL entry (claude-desktop MCP) -> retrieve BOTH via original ID & op_id.
    let mut mcp_reconnected = sb.spawn_manage_mcp("claude-desktop");
    let got_send_orig = mcp_reconnected.call_tool("get_result", json!({ "id": send_id }));
    assert_eq!(
        got_send_orig["ok"], true,
        "orig get_result send: {got_send_orig}"
    );
    assert_eq!(
        got_send_orig["data"]["auto_result"]["body"],
        "OFFLINE_AUTO_RESULT_SAVED_BEFORE_RECONNECT"
    );
    let saved_at = got_send_orig["data"]["auto_result"]["saved_at"]
        .as_i64()
        .expect("auto_result.saved_at must be set");
    assert!(
        saved_at <= reconnect_ts,
        "auto_result must have been persisted offline BEFORE reconnect (saved_at={saved_at}, reconnect_ts={reconnect_ts})"
    );

    let got_ask_orig = mcp_reconnected.call_tool("get_result", json!({ "operation_id": ask_op }));
    assert_eq!(
        got_ask_orig["ok"], true,
        "orig get_result ask: {got_ask_orig}"
    );
    assert_eq!(
        got_ask_orig["data"]["reply"]["body"],
        "OFFLINE_EXPLICIT_REPLY_SAVED_BEFORE_RECONNECT"
    );
    let replied_at = got_ask_orig["data"]["reply"]["saved_at"]
        .as_i64()
        .expect("reply.saved_at must be set");
    assert!(
        replied_at <= reconnect_ts,
        "explicit reply must have been persisted offline BEFORE reconnect"
    );
    mcp_reconnected.close_cleanly();

    // 7. Retrieve BOTH results from ANOTHER full management entry (explicit management CLI) by
    //    original ID, operation_id, and `list_tasks`!
    let cli_send = parse_json_stdout(&sb.run_cli(
        &["manage", "result", "--operation", &send_op, "--json"],
        None,
    ));
    assert_eq!(cli_send["ok"], true);
    assert_eq!(
        cli_send["data"]["auto_result"]["body"],
        "OFFLINE_AUTO_RESULT_SAVED_BEFORE_RECONNECT"
    );

    let cli_ask = parse_json_stdout(&sb.run_cli(&["manage", "result", &ask_id, "--json"], None));
    assert_eq!(cli_ask["ok"], true);
    assert_eq!(
        cli_ask["data"]["reply"]["body"],
        "OFFLINE_EXPLICIT_REPLY_SAVED_BEFORE_RECONNECT"
    );

    let tasks = parse_json_stdout(&sb.run_cli(&["manage", "tasks", "--json"], None));
    let task_ids: Vec<&str> = tasks["data"]["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["id"].as_str())
        .collect();
    assert!(task_ids.contains(&send_id.as_str()));
    assert!(task_ids.contains(&ask_id.as_str()));

    // 8. Already-claimed / suppressed notifications NEVER resurrect across daemon restart!
    //    Peer-lead asks peer-helper, actively waits (`result --wait 5`), peer-helper replies ->
    //    success notification to peer-lead is suppressed (`skipped`), 0 deliveries to peer-lead,
    //    and remains suppressed (0 resurrected notifications) after `daemon restart` & `SIGKILL`!
    let peer_ask = parse_json_stdout(&sb.run_herdr(
        "w1:p3",
        &["ask", "peer-helper", "--json"],
        Some("Quick peer check"),
    ));
    assert_eq!(peer_ask["ok"], true, "peer ask failed: {peer_ask}");
    let peer_ask_id = peer_ask["data"]["id"].as_str().unwrap().to_string();

    // Bystander management query while still pending MUST NOT consume/suppress initiator's notification!
    let bystander =
        parse_json_stdout(&sb.run_cli(&["manage", "result", &peer_ask_id, "--json"], None));
    assert_eq!(bystander["data"]["answer"], "pending");

    let lead_notifs_before = sb.deliveries_for_pane("w1:p3").len();
    let patmat_bin = sb.patmat_bin();
    let path_env = sb.path_env();
    let home_dir = sb.home_dir.clone();
    let codex_home = sb.codex_home.clone();
    let mock_state = sb.mock_state.clone();
    let state_dir = sb.state_dir.clone();
    let config_dir = sb.config_dir.clone();
    let socket_path = sb.socket_path.clone();
    let herdr_sock = sb.herdr_sock.clone();
    let xdg = sb.xdg_runtime_dir();
    let wait_id = peer_ask_id.clone();

    let wait_handle = thread::spawn(move || {
        let mut c = Command::new(patmat_bin);
        c.args(["result", &wait_id, "--wait", "5", "--json"])
            .env_clear()
            .env("PATH", path_env)
            .env("HOME", home_dir)
            .env("CODEX_HOME", codex_home)
            .env("MOCK_STATE", mock_state)
            .env("XDG_RUNTIME_DIR", xdg)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_STATE_DIR", state_dir)
            .env("PATMAT_CONFIG_DIR", config_dir)
            .env("PATMAT_SOCKET", socket_path)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p3")
            .env("HERDR_SOCKET", herdr_sock);
        c.output().unwrap()
    });
    wait_until(Duration::from_secs(4), "peer-lead waiter active", || {
        let st = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
        st["data"]["active_waiters"].as_u64().unwrap_or(0) >= 1
    });

    let peer_rep = sb.run_herdr(
        "w1:p4",
        &["reply", &peer_ask_id, "--json"],
        Some("PEER_ANSWER_CLAIMED_BY_WAITER"),
    );
    assert!(peer_rep.status.success(), "peer reply failed");
    let wait_out = wait_handle.join().unwrap();
    let wait_doc = parse_json_stdout(&wait_out);
    assert_eq!(
        wait_doc["data"]["reply"]["body"],
        "PEER_ANSWER_CLAIMED_BY_WAITER"
    );
    assert_eq!(wait_doc["data"]["notification_suppressed"], true);
    assert_eq!(
        sb.deliveries_for_pane("w1:p3").len(),
        lead_notifs_before,
        "suppressed notification MUST NOT deliver to peer-lead"
    );

    // Restart daemon gracefully AND via SIGKILL -> suppressed notification NEVER resurrects!
    assert!(
        sb.run_cli(&["daemon", "restart", "--json"], None)
            .status
            .success()
    );
    thread::sleep(Duration::from_millis(200));
    sb.kill_daemon_sigkill();
    sb.start_daemon();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        sb.deliveries_for_pane("w1:p3").len(),
        lead_notifs_before,
        "suppressed notification MUST NEVER resurrect after daemon restart or crash"
    );
}

// ============================================================================
// AC2: Service Restart/Upgrade/Crash Recovery, Detached ACP, Unreachable,
//      Confirmed Parent Exit (including formal `dsh` sub-agent), Same-Name Reopen
// ============================================================================

#[test]
fn ac2_restart_upgrade_crash_recovery_detached_acp_and_unreachable_parent_exit_reopen() {
    let sb = Recovery46Sandbox::new();
    sb.add_herdr_agent(
        "w1:p1",
        "herdr-parent",
        "codex",
        "idle",
        "parent-codex-1",
        "tab-1",
    );
    sb.add_herdr_agent(
        "w1:p2",
        "worker-fifo",
        "claude",
        "working",
        "fifo-sess-1",
        "tab-2",
    );
    sb.add_herdr_agent(
        "w1:p3",
        "worker-inflight",
        "claude",
        "idle",
        "inflight-sess-1",
        "tab-3",
    );
    sb.add_herdr_agent(
        "w1:p4",
        "worker-unk",
        "claude",
        "idle",
        "unk-sess-1",
        "tab-4",
    );
    sb.add_herdr_agent(
        "w1:p5",
        "worker-unreach",
        "claude",
        "working",
        "unreach-sess-1",
        "tab-5",
    );
    sb.add_herdr_agent(
        "w1:p6",
        "worker-reopen",
        "claude",
        "working",
        "reopen-old-1",
        "tab-6",
    );
    sb.add_herdr_agent(
        "w1:p7",
        "colleague-indep",
        "claude",
        "idle",
        "indep-sess-1",
        "tab-7",
    );

    sb.start_daemon();
    sb.setup_desktop_origin_and_pair_full("claude-desktop");
    sb.setup_desktop_origin_and_pair_full("codex-desktop");

    // 1. Queue 2 confirmed-unsent FIFO items on `worker-fifo` (`Q1`, `Q2`), plus 1 cancelled item
    //    (`Q_cancel`) and 1 item from `codex-desktop` that will be revoked before restart (`Q_rev`).
    let q1 = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-fifo@w1:p2", "--json"],
        Some("FIFO_FIRST_ITEM"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let q_cancel = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-fifo@w1:p2", "--json"],
        Some("CANCELLED_NEVER_RESURRECT"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let q2 = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-fifo@w1:p2", "--json"],
        Some("FIFO_SECOND_ITEM"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Cancel `q_cancel` cleanly before restart.
    let cancel_out = sb.run_cli(&["manage", "cancel", &q_cancel, "--json"], None);
    assert!(cancel_out.status.success(), "cancel failed");

    // Enqueue `q_rev` from `codex-desktop`, then revoke `codex-desktop` before restart.
    let mut mcp_codex = sb.spawn_manage_mcp("codex-desktop");
    let q_rev_sc = mcp_codex.call_tool(
        "ask_agent",
        json!({ "to": "herdr/main/worker-fifo@w1:p2", "body": "REVOKED_NEVER_RESURRECT" }),
    );
    assert_eq!(q_rev_sc["ok"], true);
    let q_rev = q_rev_sc["data"]["id"].as_str().unwrap().to_string();
    mcp_codex.close_cleanly();
    assert!(
        sb.run_cli(&["manage", "revoke", "codex-desktop", "--json"], None)
            .status
            .success()
    );

    // 2. Dispatch an in-flight delivered turn `INF1` on `worker-inflight` (MUST be observed only,
    //    NEVER re-dispatched on restart!).
    let inf1 = parse_json_stdout(&sb.run_cli(
        &[
            "manage",
            "ask",
            "herdr/main/worker-inflight@w1:p3",
            "--json",
        ],
        Some("INFLIGHT_OBSERVE_ONLY"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    sb.set_herdr_agent_status("w1:p3", "working");
    assert_eq!(sb.deliveries_for_pane("w1:p3").len(), 1);

    // 3. Queue items on `worker-unreach` and `worker-reopen` while busy.
    let q_unreach = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-unreach@w1:p5", "--json"],
        Some("UNREACHABLE_RECOVER_LATER"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let q_reopen = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-reopen@w1:p6", "--json"],
        Some("OLD_INCARNATION_NEVER_SEND_TO_REOPEN"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Launch detached `dsh` Main Agent (`dsh-main`) AND formal `dsh` sub-agent (`dsh-sub` owned
    //    by `herdr-parent`), start gated ACP tasks on both, then crash mid-send on `worker-unk`!
    let dsh_main = parse_json_stdout(&sb.run_cli(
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
            "dsh-main",
            "--no-prompt",
            "--json",
        ],
        None,
    ));
    assert_eq!(dsh_main["ok"], true, "start dsh-main failed: {dsh_main}");
    let dsh_main_inst = dsh_main["data"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let dsh_main_addr = dsh_main["data"]["address"].as_str().unwrap().to_string();

    let dsh_sub = parse_json_stdout(&sb.run_herdr(
        "w1:p1",
        &[
            "spawn",
            "dsh",
            "--cwd",
            sb.work_dir.to_str().unwrap(),
            "--full-name",
            "dsh-sub",
            "--json",
        ],
        None,
    ));
    assert_eq!(dsh_sub["ok"], true, "spawn dsh-sub failed: {dsh_sub}");
    let dsh_sub_inst = dsh_sub["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let dsh_sub_name = dsh_sub["data"]["full_name"].as_str().unwrap().to_string();

    let gate_main = sb.work_dir.join("gate-ac2-dsh-main");
    let gate_sub = sb.work_dir.join("gate-ac2-dsh-sub");
    let acp_main_doc = parse_json_stdout(&sb.run_cli(
        &["manage", "send", &dsh_main_addr, "--json"],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE {} DSH_MAIN_DONE_WHILE_OFFLINE",
            gate_main.display()
        )),
    ));
    assert_eq!(
        acp_main_doc["ok"], true,
        "manage send dsh-main failed: {acp_main_doc}"
    );
    let acp_main_id = acp_main_doc["data"]["id"].as_str().unwrap().to_string();
    let acp_sub_doc = parse_json_stdout(&sb.run_herdr(
        "w1:p1",
        &["ask", &dsh_sub_name, "--json"],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE {} DSH_SUB_DONE_WHILE_OFFLINE",
            gate_sub.display()
        )),
    ));
    assert_eq!(acp_sub_doc["ok"], true, "ask dsh-sub failed: {acp_sub_doc}");
    let acp_sub_id = acp_sub_doc["data"]["id"].as_str().unwrap().to_string();

    wait_until(
        Duration::from_secs(6),
        "both dsh ACP prompts received before crash",
        || {
            sb.acp_events()
                .iter()
                .filter(|e| e["event"] == "prompt_received")
                .count()
                == 2
        },
    );

    // 5. Trigger a real mid-send crash on `worker-unk` (`test_crash_after_claim.flag`), leaving
    //    `UNK1` in `state = 'sending'` when daemon dies!
    fs::write(sb.state_dir.join("test_crash_after_claim.flag"), "1").unwrap();
    let crash_call = sb.run_cli(
        &["manage", "ask", "herdr/main/worker-unk@w1:p4", "--json"],
        Some("MID_SEND_CRASH_ITEM"),
    );
    assert!(
        !crash_call.status.success(),
        "mid-send crash call must fail IPC when daemon exits 99"
    );
    let unk1 = fs::read_to_string(sb.state_dir.join("test_crashed_after_claim.marker"))
        .expect("crash marker must record exact mid-send message_id")
        .trim()
        .to_string();
    assert!(!unk1.is_empty());

    // Release BOTH detached `dsh` gates WHILE DAEMON IS DEAD (simulating completion during outage)!
    fs::write(&gate_main, "go\n").unwrap();
    fs::write(&gate_sub, "go\n").unwrap();
    thread::sleep(Duration::from_millis(300));

    // Also replace `worker-reopen` with a brand-new incarnation keeping the SAME name & pane_id!
    sb.add_herdr_agent(
        "w1:p6",
        "worker-reopen",
        "claude",
        "idle",
        "reopen-NEW-incarnation-2",
        "tab-6",
    );
    // Make `worker-fifo` idle so recovered FIFO items can dispatch on restart.
    sb.set_herdr_agent_status("w1:p2", "idle");

    // 6. Restart daemon after crash!
    sb.start_daemon();

    // 6a. Verify `Q1` then `Q2` resumed in EXACT FIFO order, and `q_cancel`/`q_rev` NEVER resurrected!
    wait_until(
        Duration::from_secs(6),
        "Q1 and Q2 delivered in FIFO order after restart",
        || sb.deliveries_for_pane("w1:p2").len() == 2,
    );
    let fifo_delivs = sb.deliveries_for_pane("w1:p2");
    assert!(fifo_delivs[0]["text"].as_str().unwrap().contains(&q1));
    assert!(fifo_delivs[1]["text"].as_str().unwrap().contains(&q2));
    for d in &fifo_delivs {
        let t = d["text"].as_str().unwrap();
        assert!(!t.contains(&q_cancel), "cancelled item resurrected: {t}");
        assert!(!t.contains(&q_rev), "revoked item resurrected: {t}");
    }

    // 6b. Verify in-flight `INF1` was observed ONLY (still EXACT 1 delivery!) and accepts reply.
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        sb.deliveries_for_pane("w1:p3").len(),
        1,
        "in-flight turn MUST NOT be re-dispatched after restart"
    );
    assert!(
        sb.run_herdr("w1:p3", &["reply", &inf1, "--json"], Some("INFLIGHT_DONE"))
            .status
            .success()
    );
    let inf_res = parse_json_stdout(&sb.run_cli(&["manage", "result", &inf1, "--json"], None));
    assert_eq!(inf_res["data"]["reply"]["body"], "INFLIGHT_DONE");

    // 6c. Verify `UNK1` recovered to `delivery_unknown` and PAUSED `worker-unk`!
    let unk_res = parse_json_stdout(&sb.run_cli(&["manage", "result", &unk1, "--json"], None));
    assert_eq!(unk_res["data"]["delivery"], "unknown");
    assert_eq!(unk_res["data"]["target_paused_reason"], "delivery_unknown");
    // Queue another item behind `UNK1` -> must remain deferred behind paused `worker-unk`.
    let q_behind_unk = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-unk@w1:p4", "--json"],
        Some("BEHIND_UNKNOWN_MUST_STAY_PAUSED"),
    ));
    assert_eq!(q_behind_unk["data"]["delivery"], "queued");
    assert_eq!(
        q_behind_unk["data"]["target_paused_reason"],
        "delivery_unknown"
    );
    assert_eq!(sb.deliveries_for_pane("w1:p4").len(), 0);

    // 6d. Verify detached `dsh` Main Agent & `dsh` sub-agent reattached cleanly, recovered their
    //     offline results, executed EXACTLY ONCE each, and performed ZERO pane writes!
    let st = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
    let decs = st["data"]["reattach_decisions"].as_array().unwrap();
    let find_dec = |inst: &str| {
        decs.iter()
            .find(|d| d["instance_id"] == inst)
            .unwrap_or_else(|| panic!("missing reattach decision for {inst}: {decs:?}"))
    };
    assert_eq!(find_dec(&dsh_main_inst)["outcome"], "reattached");
    assert_eq!(
        find_dec(&dsh_main_inst)["task_status"],
        "completed_while_detached"
    );
    assert_eq!(find_dec(&dsh_sub_inst)["outcome"], "reattached");
    assert_eq!(
        find_dec(&dsh_sub_inst)["task_status"],
        "completed_while_detached"
    );

    let res_dsh_main = parse_json_stdout(&sb.run_cli(
        &["manage", "result", &acp_main_id, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(
        res_dsh_main["data"]["auto_result"]["body"],
        "DSH_MAIN_DONE_WHILE_OFFLINE"
    );
    let res_dsh_sub = parse_json_stdout(&sb.run_cli(
        &["manage", "result", &acp_sub_id, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(
        res_dsh_sub["data"]["auto_result"]["body"],
        "DSH_SUB_DONE_WHILE_OFFLINE"
    );
    let acp_prompt_count = sb
        .acp_events()
        .iter()
        .filter(|e| e["event"] == "prompt_received")
        .count();
    assert_eq!(
        acp_prompt_count, 2,
        "detached dsh ACP tasks MUST execute EXACTLY ONCE each (zero re-dispatch)"
    );
    assert!(
        !sb.pane_writes_log.exists(),
        "ZERO pane reads/writes permitted for dsh ACP targets"
    );

    // 6e. Verify same-name reopened `worker-reopen` NEVER received `q_reopen`, and `q_reopen`
    //     terminated cleanly as `ended_target_gone`!
    wait_until(
        Duration::from_secs(5),
        "q_reopen terminated for replaced same-name instance",
        || {
            let r =
                parse_json_stdout(&sb.run_cli(&["manage", "result", &q_reopen, "--json"], None));
            r["data"]["queue_state"] == "ended_target_gone"
        },
    );
    assert_eq!(
        sb.deliveries_for_pane("w1:p6").len(),
        0,
        "same-name reopened instance MUST NEVER inherit old queued messages"
    );

    // 7. Host unreachable vs confirmed parent exit (including formal `dsh` sub-agent!).
    //    First: make host unreachable across a restart -> `q_unreach` stays `queued` (NOT ended),
    //    and `dsh-sub` is NOT cleaned up while host is unreachable!
    let dsh_sub_handle: Value = fs::read_dir(sb.state_dir.join("exec-handles"))
        .unwrap()
        .flatten()
        .filter_map(|e| fs::read_to_string(e.path()).ok())
        .filter_map(|s| serde_json::from_str::<Value>(&s).ok())
        .find(|v| v["instance_id"] == dsh_sub_inst)
        .expect("dsh-sub exec handle must exist");
    let dsh_sub_pid = dsh_sub_handle["exec_pid"].as_u64().unwrap() as u32;
    assert!(is_pid_alive(dsh_sub_pid));

    sb.set_herdr_unreachable(true);
    assert!(
        sb.run_cli(&["daemon", "restart", "--json"], None)
            .status
            .success()
    );
    thread::sleep(Duration::from_millis(250));
    let unreach_res =
        parse_json_stdout(&sb.run_cli(&["manage", "result", &q_unreach, "--json"], None));
    assert_eq!(
        unreach_res["data"]["queue_state"], "queued",
        "host unreachable must keep item queued, never mark target gone: {unreach_res}"
    );
    assert!(
        is_pid_alive(dsh_sub_pid),
        "host unreachable MUST NEVER trigger sub-agent cleanup"
    );

    // Restore host reachability and make `worker-unreach` idle -> `q_unreach` delivers cleanly!
    sb.set_herdr_unreachable(false);
    sb.set_herdr_agent_status("w1:p5", "idle");
    wait_until(
        Duration::from_secs(6),
        "q_unreach delivered after host recovered",
        || sb.deliveries_for_pane("w1:p5").len() == 1,
    );
    assert!(
        sb.deliveries_for_pane("w1:p5")[0]["text"]
            .as_str()
            .unwrap()
            .contains(&q_unreach)
    );

    // Now test CONFIRMED PARENT EXIT (`herdr-parent` exits on reachable host):
    // Enable fast parent-exit monitor + remove `herdr-parent` from live `herdr_state.json`.
    fs::write(
        sb.state_dir.join("test_parent_monitor_config.json"),
        json!({ "poll_interval_ms": 60 }).to_string(),
    )
    .unwrap();
    sb.remove_herdr_agent("w1:p1");

    // Confirmed parent exit MUST clean up owned formal `dsh-sub` while leaving independent
    // colleagues (`colleague-indep` and `dsh-main`) alive and untouched!
    wait_until(
        Duration::from_secs(6),
        "confirmed parent exit cleaned up owned dsh-sub",
        || !is_pid_alive(dsh_sub_pid),
    );
    let agents_after = parse_json_stdout(&sb.run_cli(&["manage", "who", "--json"], None));
    let live_names: Vec<&str> = agents_after["data"]["agents"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["name"].as_str())
        .collect();
    assert!(
        live_names.contains(&"colleague-indep"),
        "independent terminal colleague must survive parent exit: {live_names:?}"
    );
    assert!(
        live_names.contains(&"dsh-main"),
        "independent dsh Main Agent must survive another parent's exit: {live_names:?}"
    );
    assert!(
        !live_names.contains(&"dsh-sub"),
        "owned dsh sub-agent must be cleaned up on confirmed parent exit: {live_names:?}"
    );
}

// ============================================================================
// AC3: Uninstall Impact Preview, Default Pause, Wait-Until-Complete, Explicit
//      Proceed, Reinstall + Login Auto-Start Gate, Explicit Resume Confirmation
// ============================================================================

#[test]
fn ac3_uninstall_impact_pause_wait_proceed_reinstall_autostart_and_explicit_resume() {
    let sb = Recovery46Sandbox::new();
    sb.add_herdr_agent(
        "w1:p2",
        "worker-run",
        "claude",
        "idle",
        "run-sess-1",
        "tab-2",
    );
    sb.add_herdr_agent(
        "w1:p3", "worker-q", "claude", "working", "q-sess-1", "tab-3",
    );
    sb.add_herdr_agent("w1:p4", "worker-u", "claude", "idle", "u-sess-1", "tab-4");

    // 1. Install normally and write personal config (`config.toml`) + long-term card.
    let inst = sb.run_cli(&["install", "--json"], None);
    assert!(
        inst.status.success(),
        "initial install failed: stdout={} stderr={}",
        String::from_utf8_lossy(&inst.stdout),
        String::from_utf8_lossy(&inst.stderr)
    );
    assert!(sb.home_dir.join(".local/bin/patmat").exists());
    let custom_cfg = "schema_version = 1\n\n[retention]\nnotice_days = 14\n";
    fs::write(sb.config_dir.join("config.toml"), custom_cfg).unwrap();

    sb.start_daemon();
    sb.setup_desktop_origin_and_pair_full("claude-desktop");
    sb.setup_desktop_origin_and_pair_full("codex-desktop");

    // Seed a long-term card via `card --remember` to verify personal data preservation.
    let card_out = sb.run_herdr(
        "w1:p2",
        &[
            "card",
            "--name",
            "worker-run",
            "--role",
            "runner",
            "--remember",
            "--json",
        ],
        None,
    );
    assert!(card_out.status.success(), "card --remember failed");

    // 2. Test `--wait` success path first with a single running task that finishes while waiting!
    let r_wait_id = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-run@w1:p2", "--json"],
        Some("WAIT_UNTIL_COMPLETE_TASK"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Default `uninstall --dry-run` (WITHOUT `--check-active-work`!) pauses by default!
    let state_before_dry = snapshot_tree(&sb.state_dir);
    let home_before_dry = snapshot_tree(&sb.home_dir);
    let dry_wait = sb.run_cli(&["uninstall", "--dry-run", "--json"], None);
    assert_eq!(dry_wait.status.code(), Some(1));
    let dry_wait_doc = parse_json_stdout(&dry_wait);
    assert_eq!(
        dry_wait_doc["data"]["uninstall_impact"]["work"]["running_count"],
        1
    );
    assert_eq!(
        dry_wait_doc["data"]["uninstall_impact"]["pause_by_default"],
        true
    );
    assert_eq!(
        dry_wait_doc["data"]["uninstall_impact"]["pause_enforced"],
        true
    );
    assert_eq!(state_before_dry, snapshot_tree(&sb.state_dir));
    assert_eq!(home_before_dry, snapshot_tree(&sb.home_dir));

    // Start `patmat uninstall --wait --wait-timeout 5 --json` while background thread replies to
    // `r_wait_id` after 200ms -> `--wait` settles cleanly and exits 0!
    let patmat_bin = sb.patmat_bin();
    let path_env = sb.path_env();
    let home_dir = sb.home_dir.clone();
    let codex_home = sb.codex_home.clone();
    let mock_state = sb.mock_state.clone();
    let state_dir = sb.state_dir.clone();
    let config_dir = sb.config_dir.clone();
    let socket_path = sb.socket_path.clone();
    let herdr_sock = sb.herdr_sock.clone();
    let xdg = sb.xdg_runtime_dir();
    let reply_id = r_wait_id.clone();

    let reply_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(220));
        let mut c = Command::new(patmat_bin);
        c.args(["reply", &reply_id, "--json"])
            .env_clear()
            .env("PATH", path_env)
            .env("HOME", home_dir)
            .env("CODEX_HOME", codex_home)
            .env("MOCK_STATE", mock_state)
            .env("XDG_RUNTIME_DIR", xdg)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_STATE_DIR", state_dir)
            .env("PATMAT_CONFIG_DIR", config_dir)
            .env("PATMAT_SOCKET", socket_path)
            .env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p2")
            .env("HERDR_SOCKET", herdr_sock)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        ch.stdin
            .as_mut()
            .unwrap()
            .write_all(b"SETTLED_FOR_UNINSTALL_WAIT")
            .unwrap();
        ch.wait_with_output().unwrap()
    });
    let wait_un = sb.run_cli(
        &["uninstall", "--wait", "--wait-timeout", "5", "--json"],
        None,
    );
    let rep_out = reply_thread.join().unwrap();
    assert!(rep_out.status.success());
    assert_eq!(
        wait_un.status.code(),
        Some(0),
        "uninstall --wait should proceed once work settles: stdout={} stderr={}",
        String::from_utf8_lossy(&wait_un.stdout),
        String::from_utf8_lossy(&wait_un.stderr)
    );
    assert!(!sb.home_dir.join(".local/bin/patmat").exists());

    // Clear the empty gate from that clean uninstall and reinstall for the full 3-category test!
    let _ = fs::remove_file(sb.state_dir.join("queue-resume-gate.json"));
    let restart_out = sb.run_cli(&["daemon", "restart", "--json"], None);
    assert!(
        restart_out.status.success(),
        "daemon restart after uninstall --wait failed: code={:?} stdout={} stderr={}",
        restart_out.status.code(),
        String::from_utf8_lossy(&restart_out.stdout),
        String::from_utf8_lossy(&restart_out.stderr)
    );
    assert!(sb.run_cli(&["install", "--json"], None).status.success());

    // 3. Seed ALL THREE active work categories simultaneously:
    //    - Running: `R1` on `worker-run`
    //    - Queued (FIFO): `Q1`, `Q2` on busy `worker-q`, plus `Q_rev_pending` from `codex-desktop`
    //    - `delivery_unknown`: `U1` on `worker-u` (via `lost_ack`), plus `Q_u2` queued behind `U1`
    let r1 = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-run@w1:p2", "--json"],
        Some(&format!("Running task {SECRET_BODY_CANARY}")),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let q1 = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-q@w1:p3", "--json"],
        Some(&format!("Queued FIFO #1 {SECRET_BODY_CANARY}")),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let q2 = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-q@w1:p3", "--json"],
        Some(&format!("Queued FIFO #2 {SECRET_BODY_CANARY}")),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut mcp_rev = sb.spawn_manage_mcp("codex-desktop");
    let q_rev_sc = mcp_rev.call_tool(
        "ask_agent",
        json!({ "to": "herdr/main/worker-q@w1:p3", "body": "Will be revoked before confirm" }),
    );
    let q_rev = q_rev_sc["data"]["id"].as_str().unwrap().to_string();
    mcp_rev.close_cleanly();

    sb.arm_lost_ack_once("w1:p4");
    let u1_out = sb.run_cli(
        &["manage", "ask", "herdr/main/worker-u@w1:p4", "--json"],
        Some(&format!("Unknown delivery {SECRET_BODY_CANARY}")),
    );
    let u1_doc = parse_json_stdout(&u1_out);
    let u1 = u1_doc["error"]["request_id"]
        .as_str()
        .or_else(|| u1_doc["data"]["id"].as_str())
        .expect("lost_ack must surface request_id")
        .to_string();
    let q_u2 = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/worker-u@w1:p4", "--json"],
        Some("Queued behind delivery_unknown"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Default `uninstall --dry-run` lists ALL THREE categories accurately, zero writes, zero
    //    body leak, and pauses by default (exit 1)!
    let before_home = snapshot_tree(&sb.home_dir);
    let before_config = snapshot_tree(&sb.config_dir);
    let before_manifest = fs::read(sb.state_dir.join("install-manifest.json")).unwrap();
    let dry = sb.run_cli(&["uninstall", "--dry-run", "--json"], None);
    assert_eq!(dry.status.code(), Some(1));
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(
        !dry_stdout.contains(SECRET_BODY_CANARY),
        "uninstall preview MUST NEVER leak prompt bodies: {dry_stdout}"
    );
    let dry_doc = parse_json_stdout(&dry);
    let work = &dry_doc["data"]["uninstall_impact"]["work"];
    assert_eq!(work["running_count"], 1, "work={work}");
    assert_eq!(work["queued_count"], 4, "work={work}");
    assert_eq!(work["delivery_unknown_count"], 1, "work={work}");
    let items = work["items"].as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|i| i["task_id"] == r1 && i["category"] == "running")
    );
    assert!(
        items
            .iter()
            .any(|i| i["task_id"] == q1 && i["category"] == "queued")
    );
    assert!(
        items
            .iter()
            .any(|i| i["task_id"] == q2 && i["category"] == "queued")
    );
    assert!(
        items
            .iter()
            .any(|i| i["task_id"] == u1 && i["category"] == "delivery_unknown")
    );
    assert_eq!(before_home, snapshot_tree(&sb.home_dir));
    assert_eq!(before_config, snapshot_tree(&sb.config_dir));
    assert_eq!(
        before_manifest,
        fs::read(sb.state_dir.join("install-manifest.json")).unwrap()
    );
    assert!(
        !sb.state_dir.join("queue-resume-gate.json").exists(),
        "dry-run must NOT create queue-resume-gate.json"
    );

    // Default `uninstall` (and `--wait-timeout 1` while work remains) pause without removing files!
    let paused_default = sb.run_cli(&["uninstall", "--json"], None);
    assert_eq!(paused_default.status.code(), Some(1));
    assert!(sb.home_dir.join(".local/bin/patmat").exists());

    let paused_wait = sb.run_cli(&["uninstall", "--wait-timeout", "1", "--json"], None);
    assert_eq!(paused_wait.status.code(), Some(1));
    assert!(sb.home_dir.join(".local/bin/patmat").exists());

    // 5. Explicit proceed (`--continue-with-active-work`) removes installer links, preserves ALL
    //    personal data, and arms `queue-resume-gate.json` with exact `max_paused_queue_seq`!
    let cont = sb.run_cli(
        &["uninstall", "--continue-with-active-work", "--json"],
        None,
    );
    assert_eq!(
        cont.status.code(),
        Some(0),
        "uninstall --continue-with-active-work failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cont.stdout),
        String::from_utf8_lossy(&cont.stderr)
    );
    assert!(!sb.home_dir.join(".local/bin/patmat").exists());
    assert_eq!(
        fs::read_to_string(sb.config_dir.join("config.toml")).unwrap(),
        custom_cfg,
        "personal config.toml MUST be preserved on standard uninstall"
    );
    assert!(sb.state_dir.join("state.sqlite3").is_file());
    let gate_path = sb.state_dir.join("queue-resume-gate.json");
    let gate: QueueResumeGateRecord =
        serde_json::from_str(&fs::read_to_string(&gate_path).unwrap()).unwrap();
    assert!(gate.paused);
    assert!(gate.requires_user_confirmation);
    assert!(gate.unknown_deliveries_remain_isolated);
    assert!(gate.max_paused_queue_seq.is_some());

    // 6. Stop daemon, reinstall (`patmat install`), make `worker-q` IDLE, and start daemon via
    //    `--login-autostart` (new login session!) -> old queue MUST NEVER auto-deliver!
    sb.stop_daemon_gracefully();
    let reinst = sb.run_cli(&["install", "--json"], None);
    assert_eq!(reinst.status.code(), Some(0));
    let reinst_doc = parse_json_stdout(&reinst);
    assert_eq!(
        reinst_doc["data"]["plan"]["queue_resume_gate"]["paused"],
        true
    );

    // Revoke `codex-desktop` in SQLite before login auto-start (or right after) so `q_rev` is
    // ineligible when user confirms!
    let delivs_q_before = sb.deliveries_for_pane("w1:p3").len();
    let delivs_u_before = sb.deliveries_for_pane("w1:p4").len();
    sb.set_herdr_agent_status("w1:p3", "idle");

    sb.start_daemon_login_autostart("relogin-session-ac3");
    let st_auto = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
    assert_eq!(st_auto["data"]["start_mode"], "login_autostart");
    assert_eq!(st_auto["data"]["queue_paused_pending_confirm"], true);

    // Wait generously while `worker-q` is completely idle -> ZERO old items may auto-deliver!
    thread::sleep(Duration::from_millis(450));
    assert_eq!(
        sb.deliveries_for_pane("w1:p3").len(),
        delivs_q_before,
        "reinstall + login auto-start MUST NEVER auto-deliver old queued items"
    );
    assert_eq!(
        sb.deliveries_for_pane("w1:p4").len(),
        delivs_u_before,
        "delivery_unknown target MUST remain paused"
    );

    // `doctor --no-start` reports the paused gate with exact resume command guidance.
    let doc_out = parse_json_stdout(&sb.run_cli(&["doctor", "--no-start", "--json"], None));
    let gate_chk = doc_out["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["component"] == "queue_resume_gate")
        .expect("doctor must surface queue_resume_gate check");
    assert_eq!(gate_chk["code"], "queue_paused_pending_confirm");

    // Revoke `codex-desktop` before confirming so `q_rev` is cancelled and never delivered!
    assert!(
        sb.run_cli(&["manage", "revoke", "codex-desktop", "--json"], None)
            .status
            .success()
    );

    // `resume-queue --dry-run` previews without delivering; `resume-queue` without `--confirm`
    // refuses to resume (exit 2) and delivers nothing!
    let preview =
        parse_json_stdout(&sb.run_cli(&["daemon", "resume-queue", "--dry-run", "--json"], None));
    assert_eq!(preview["ok"], true);
    assert_eq!(preview["data"]["confirmed"], false);
    assert_eq!(preview["data"]["unknown_deliveries_remain_isolated"], true);

    let no_confirm = sb.run_cli(&["daemon", "resume-queue", "--json"], None);
    assert_eq!(no_confirm.status.code(), Some(2));
    assert_eq!(sb.deliveries_for_pane("w1:p3").len(), delivs_q_before);

    // 7. Explicit user confirmation (`patmat daemon resume-queue --confirm`) resumes ONLY eligible
    //    pending items (`Q1`, `Q2`) in original FIFO order; `q_rev` does NOT resurrect; `U1` and
    //    `Q_u2` STILL stay paused & isolated for manual `resolve_delivery`!
    let confirm_out = sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None);
    assert!(
        confirm_out.status.success(),
        "resume-queue --confirm failed: stdout={} stderr={}",
        String::from_utf8_lossy(&confirm_out.stdout),
        String::from_utf8_lossy(&confirm_out.stderr)
    );
    let confirm_doc = parse_json_stdout(&confirm_out);
    assert_eq!(confirm_doc["data"]["confirmed"], true);
    assert_eq!(confirm_doc["data"]["already_resumed"], false);
    assert_eq!(
        confirm_doc["data"]["unknown_deliveries_remain_isolated"],
        true
    );
    let iso_ids: Vec<&str> = confirm_doc["data"]["isolated_delivery_unknown_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(iso_ids.contains(&u1.as_str()));

    wait_until(
        Duration::from_secs(6),
        "eligible Q1 and Q2 delivered in FIFO order after explicit confirmation",
        || sb.deliveries_for_pane("w1:p3").len() == delivs_q_before + 2,
    );
    let q_delivs = sb.deliveries_for_pane("w1:p3");
    assert!(q_delivs[0]["text"].as_str().unwrap().contains(&q1));
    assert!(q_delivs[1]["text"].as_str().unwrap().contains(&q2));
    for d in &q_delivs {
        assert!(!d["text"].as_str().unwrap().contains(&q_rev));
    }

    // `U1` & `Q_u2` STILL stay paused & isolated on `worker-u`!
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        sb.deliveries_for_pane("w1:p4").len(),
        delivs_u_before,
        "confirming queue resume MUST NEVER bypass delivery_unknown manual resolution"
    );

    // Human `resolve_delivery --action abandon` on `U1` unpauses `worker-u` -> `Q_u2` now delivers!
    let resolve_out = sb.run_cli(
        &[
            "manage",
            "resolve-delivery",
            &u1,
            "--action",
            "abandon",
            "--note",
            "verified manually not needed",
            "--json",
        ],
        None,
    );
    assert!(
        resolve_out.status.success(),
        "resolve-delivery failed: stdout={} stderr={}",
        String::from_utf8_lossy(&resolve_out.stdout),
        String::from_utf8_lossy(&resolve_out.stderr)
    );
    wait_until(
        Duration::from_secs(6),
        "Q_u2 delivered after manual resolve_delivery on U1",
        || sb.deliveries_for_pane("w1:p4").len() == delivs_u_before + 1,
    );
    assert!(
        sb.deliveries_for_pane("w1:p4")[delivs_u_before]["text"]
            .as_str()
            .unwrap()
            .contains(&q_u2)
    );

    // 8. Subsequent daemon restart AFTER confirmation stays unpaused (does NOT re-pause!).
    assert!(
        sb.run_cli(&["daemon", "restart", "--json"], None)
            .status
            .success()
    );
    let st_after = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
    assert_eq!(
        st_after["data"]["queue_paused_pending_confirm"], false,
        "confirmed queue-resume-gate.json must NOT re-pause on subsequent restarts"
    );
    // Reference category enum so unused warning cannot appear.
    let _ = UninstallWorkCategory::DeliveryUnknown;
}

// ============================================================================
// AC4: Concurrency During Stop/Upgrade, Uninstall, and Resume Transitions
// ============================================================================

#[test]
fn ac4_concurrent_enqueue_and_reconnect_during_stop_upgrade_uninstall_and_resume() {
    let sb = Recovery46Sandbox::new();
    sb.add_herdr_agent(
        "w1:p2", "target-a", "claude", "working", "a-sess-1", "tab-2",
    );
    sb.add_herdr_agent("w1:p3", "target-b", "claude", "idle", "b-sess-1", "tab-3");
    sb.add_herdr_agent("w1:p4", "target-c", "claude", "idle", "c-sess-1", "tab-4");

    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    sb.start_daemon();
    sb.setup_desktop_origin_and_pair_full("claude-desktop");

    // ------------------------------------------------------------------
    // Race 1: Concurrent enqueue & reconnect during `daemon restart` (upgrade handoff)
    // ------------------------------------------------------------------
    let barrier_r1 = Arc::new(Barrier::new(3));
    let spawn_cmd_base = || {
        (
            sb.patmat_bin(),
            sb.path_env(),
            sb.home_dir.clone(),
            sb.codex_home.clone(),
            sb.mock_state.clone(),
            sb.state_dir.clone(),
            sb.config_dir.clone(),
            sb.service_dir.clone(),
            sb.socket_path.clone(),
            sb.xdg_runtime_dir(),
            sb.apps_dir.clone(),
        )
    };

    let (bin, p_env, home, codex_h, mstate, sdir, cdir, svdir, sock, xdg, apps) = spawn_cmd_base();
    let b1 = Arc::clone(&barrier_r1);
    let t_restart = thread::spawn(move || {
        b1.wait();
        Command::new(bin)
            .args(["daemon", "restart", "--json"])
            .env_clear()
            .env("PATH", p_env)
            .env("HOME", home)
            .env("CODEX_HOME", codex_h)
            .env("MOCK_STATE", mstate)
            .env("XDG_RUNTIME_DIR", xdg)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_STATE_DIR", &sdir)
            .env("PATMAT_INSTALL_STATE_DIR", &sdir)
            .env("PATMAT_CONFIG_DIR", cdir)
            .env("PATMAT_SERVICE_DIR", svdir)
            .env("PATMAT_SOCKET", sock)
            .env("PATMAT_DESKTOP_PROBE_ROOT", apps)
            .output()
            .unwrap()
    });

    let (bin, p_env, home, codex_h, mstate, sdir, cdir, svdir, sock, xdg, apps) = spawn_cmd_base();
    let b2 = Arc::clone(&barrier_r1);
    let t_enqueue = thread::spawn(move || {
        b2.wait();
        let mut c = Command::new(bin);
        c.args(["manage", "ask", "herdr/main/target-a@w1:p2", "--json"])
            .env_clear()
            .env("PATH", p_env)
            .env("HOME", home)
            .env("CODEX_HOME", codex_h)
            .env("MOCK_STATE", mstate)
            .env("XDG_RUNTIME_DIR", xdg)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_STATE_DIR", sdir)
            .env("PATMAT_CONFIG_DIR", cdir)
            .env("PATMAT_SERVICE_DIR", svdir)
            .env("PATMAT_SOCKET", sock)
            .env("PATMAT_DESKTOP_PROBE_ROOT", apps)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        ch.stdin
            .as_mut()
            .unwrap()
            .write_all(b"CONCURRENT_DURING_RESTART")
            .unwrap();
        ch.wait_with_output().unwrap()
    });

    barrier_r1.wait();
    let out_restart = t_restart.join().unwrap();
    let out_enq = t_enqueue.join().unwrap();
    assert!(
        out_restart.status.success(),
        "restart handoff failed: {}",
        String::from_utf8_lossy(&out_restart.stderr)
    );
    let enq_doc = parse_json_stdout(&out_enq);
    let r1_task_id = if enq_doc["ok"] == true {
        enq_doc["data"]["id"].as_str().unwrap().to_string()
    } else {
        // If rejected during stop window, error MUST be transient stop/ipc, NEVER revocation!
        let code = enq_doc["error"]["code"].as_str().unwrap_or("");
        assert_ne!(
            code, "credential_revoked",
            "temporary disconnect during restart MUST NEVER be mistaken for revocation: {enq_doc}"
        );
        // Retry cleanly after restart completes -> exact 1 admission.
        parse_json_stdout(&sb.run_cli(
            &["manage", "ask", "herdr/main/target-a@w1:p2", "--json"],
            Some("CONCURRENT_DURING_RESTART"),
        ))["data"]["id"]
            .as_str()
            .unwrap()
            .to_string()
    };

    // Desktop pairing MUST still be active (never revoked by restart disconnect!).
    let conns = parse_json_stdout(&sb.run_cli(&["manage", "connections", "--json"], None));
    assert!(
        conns["data"]["clients"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["client_id"] == "claude-desktop" && c["revoked_at"].is_null()),
        "claude-desktop must remain non-revoked across restart: {conns}"
    );

    // Let `target-a` go idle -> verify `r1_task_id` delivers EXACTLY ONCE, then answer it so
    // active work returns to 0 before Race 2!
    sb.set_herdr_agent_status("w1:p2", "idle");
    wait_until(
        Duration::from_secs(6),
        "r1_task_id delivered once after restart",
        || sb.deliveries_for_pane("w1:p2").len() == 1,
    );
    assert!(
        sb.deliveries_for_pane("w1:p2")[0]["text"]
            .as_str()
            .unwrap()
            .contains(&r1_task_id)
    );
    assert!(
        sb.run_herdr("w1:p2", &["reply", &r1_task_id, "--json"], Some("R1_DONE"))
            .status
            .success()
    );
    sb.set_herdr_agent_status("w1:p2", "working");

    // ------------------------------------------------------------------
    // Race 2: Deterministic concurrent enqueue right during `patmat uninstall`!
    // ------------------------------------------------------------------
    // 2a. Default `patmat uninstall`: initial plan sees 0 active work, pauses at pre-apply hook ->
    //     concurrent enqueue `q_race_1` lands -> release hook -> `daemon_prepare_uninstall` MUST
    //     catch `q_race_1` atomically, PAUSE uninstall (exit 1), remove ZERO files, and list `q_race_1`!
    fs::write(
        sb.state_dir.join("test_pause_before_uninstall_apply.flag"),
        "1",
    )
    .unwrap();
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_paused_before_uninstall_apply.marker"),
    );
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_pause_before_uninstall_apply.release"),
    );

    let (bin, p_env, home, codex_h, mstate, sdir, cdir, svdir, sock, xdg, apps) = spawn_cmd_base();
    let shim = repo_root().join("scripts/patmat");
    let un_default_thread = thread::spawn(move || {
        Command::new(&bin)
            .args(["uninstall", "--json"])
            .env_clear()
            .env("PATH", p_env)
            .env("HOME", home)
            .env("CODEX_HOME", codex_h)
            .env("MOCK_STATE", mstate)
            .env("XDG_RUNTIME_DIR", xdg)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_STATE_DIR", &sdir)
            .env("PATMAT_INSTALL_STATE_DIR", &sdir)
            .env("PATMAT_CONFIG_DIR", cdir)
            .env("PATMAT_SERVICE_DIR", svdir)
            .env("PATMAT_SOCKET", sock)
            .env("PATMAT_SHIM_PATH", shim)
            .env("PATMAT_BIN", &bin)
            .env("PATMAT_DESKTOP_PROBE_ROOT", apps)
            .output()
            .unwrap()
    });

    wait_until(
        Duration::from_secs(5),
        "uninstall reached pre-apply pause hook",
        || {
            sb.state_dir
                .join("test_paused_before_uninstall_apply.marker")
                .exists()
        },
    );

    // Concurrent enqueue arrives right before uninstall applies!
    let q_race_1 = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-a@w1:p2", "--json"],
        Some("CONCURRENT_ENQUEUE_DURING_DEFAULT_UNINSTALL"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.state_dir
            .join("test_pause_before_uninstall_apply.release"),
        "go",
    )
    .unwrap();

    let un_default_out = un_default_thread.join().unwrap();
    assert_eq!(
        un_default_out.status.code(),
        Some(1),
        "default uninstall MUST pause when concurrent enqueue arrives pre-apply: stdout={}",
        String::from_utf8_lossy(&un_default_out.stdout)
    );
    let un_default_doc = parse_json_stdout(&un_default_out);
    assert_eq!(
        un_default_doc["data"]["uninstall_impact"]["work"]["queued_count"],
        1
    );
    assert!(
        un_default_doc["data"]["uninstall_impact"]["work"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["task_id"] == q_race_1)
    );
    assert!(
        sb.home_dir.join(".local/bin/patmat").exists(),
        "paused uninstall MUST remove ZERO files"
    );

    // Also seed a `delivery_unknown` item `u_iso` on `target-c` so Race 3 verifies it stays isolated.
    sb.arm_lost_ack_once("w1:p4");
    let u_iso_doc = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-c@w1:p4", "--json"],
        Some("ISOLATED_UNKNOWN_AC4"),
    ));
    let u_iso = u_iso_doc["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2b. `patmat uninstall --continue-with-active-work`: enqueue `q_race_2` concurrently right
    //     before apply -> MUST be captured inside `queue-resume-gate.json` `max_paused_queue_seq`!
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_paused_before_uninstall_apply.marker"),
    );
    let _ = fs::remove_file(
        sb.state_dir
            .join("test_pause_before_uninstall_apply.release"),
    );
    fs::write(
        sb.state_dir.join("test_pause_before_uninstall_apply.flag"),
        "1",
    )
    .unwrap();

    let (bin, p_env, home, codex_h, mstate, sdir, cdir, svdir, sock, xdg, apps) = spawn_cmd_base();
    let shim = repo_root().join("scripts/patmat");
    let un_cont_thread = thread::spawn(move || {
        Command::new(&bin)
            .args(["uninstall", "--continue-with-active-work", "--json"])
            .env_clear()
            .env("PATH", p_env)
            .env("HOME", home)
            .env("CODEX_HOME", codex_h)
            .env("MOCK_STATE", mstate)
            .env("XDG_RUNTIME_DIR", xdg)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_STATE_DIR", &sdir)
            .env("PATMAT_INSTALL_STATE_DIR", &sdir)
            .env("PATMAT_CONFIG_DIR", cdir)
            .env("PATMAT_SERVICE_DIR", svdir)
            .env("PATMAT_SOCKET", sock)
            .env("PATMAT_SHIM_PATH", shim)
            .env("PATMAT_BIN", &bin)
            .env("PATMAT_DESKTOP_PROBE_ROOT", apps)
            .output()
            .unwrap()
    });

    wait_until(
        Duration::from_secs(5),
        "continue-with-active-work uninstall reached pre-apply hook",
        || {
            sb.state_dir
                .join("test_paused_before_uninstall_apply.marker")
                .exists()
        },
    );
    let q_race_2 = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-a@w1:p2", "--json"],
        Some("CONCURRENT_ENQUEUE_DURING_CONTINUE_UNINSTALL"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(
        sb.state_dir
            .join("test_pause_before_uninstall_apply.release"),
        "go",
    )
    .unwrap();

    let un_cont_out = un_cont_thread.join().unwrap();
    assert_eq!(un_cont_out.status.code(), Some(0));

    // Reinstall & start with `--login-autostart` -> `target-a` becomes idle, old queue stays paused!
    sb.stop_daemon_gracefully();
    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    sb.set_herdr_agent_status("w1:p2", "idle");
    sb.start_daemon_login_autostart("relogin-session-ac4");

    thread::sleep(Duration::from_millis(350));
    let delivs_a_before_resume = sb.deliveries_for_pane("w1:p2").len();
    assert_eq!(
        delivs_a_before_resume, 1,
        "NEITHER q_race_1 nor q_race_2 may auto-deliver before user confirms"
    );

    // Unrelated `target-b` (has NO old queued items!) is NOT harmed by `target-a`'s paused old queue!
    let q_new_b = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-b@w1:p3", "--json"],
        Some("UNRELATED_TARGET_B_UNHARMED"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    wait_until(
        Duration::from_secs(5),
        "unrelated target-b delivered cleanly while old queue on target-a stays paused",
        || sb.deliveries_for_pane("w1:p3").len() == 1,
    );
    assert!(
        sb.deliveries_for_pane("w1:p3")[0]["text"]
            .as_str()
            .unwrap()
            .contains(&q_new_b)
    );
    // Confirm `target-a`'s old queue STILL did not leak!
    assert_eq!(
        sb.deliveries_for_pane("w1:p2").len(),
        delivs_a_before_resume
    );

    // ------------------------------------------------------------------
    // Race 3: Concurrent duplicate `resume-queue --confirm` + concurrent enqueue
    //         onto gated `target-a` + concurrent management reconnect/list_tasks!
    // ------------------------------------------------------------------
    let barrier_r3 = Arc::new(Barrier::new(4));

    let spawn_resume_thread = |b: Arc<Barrier>| {
        let (bin, p_env, home, codex_h, mstate, sdir, cdir, svdir, sock, xdg, apps) =
            spawn_cmd_base();
        thread::spawn(move || {
            b.wait();
            Command::new(bin)
                .args(["daemon", "resume-queue", "--confirm", "--json"])
                .env_clear()
                .env("PATH", p_env)
                .env("HOME", home)
                .env("CODEX_HOME", codex_h)
                .env("MOCK_STATE", mstate)
                .env("XDG_RUNTIME_DIR", xdg)
                .env("PATMAT_TEST_MODE", "1")
                .env("PATMAT_STATE_DIR", sdir)
                .env("PATMAT_CONFIG_DIR", cdir)
                .env("PATMAT_SERVICE_DIR", svdir)
                .env("PATMAT_SOCKET", sock)
                .env("PATMAT_DESKTOP_PROBE_ROOT", apps)
                .output()
                .unwrap()
        })
    };

    let t_res_1 = spawn_resume_thread(Arc::clone(&barrier_r3));
    let t_res_2 = spawn_resume_thread(Arc::clone(&barrier_r3));

    let (bin, p_env, home, codex_h, mstate, sdir, cdir, svdir, sock, xdg, apps) = spawn_cmd_base();
    let b3 = Arc::clone(&barrier_r3);
    let t_enq_a = thread::spawn(move || {
        b3.wait();
        let mut c = Command::new(bin);
        c.args(["manage", "ask", "herdr/main/target-a@w1:p2", "--json"])
            .env_clear()
            .env("PATH", p_env)
            .env("HOME", home)
            .env("CODEX_HOME", codex_h)
            .env("MOCK_STATE", mstate)
            .env("XDG_RUNTIME_DIR", xdg)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_STATE_DIR", sdir)
            .env("PATMAT_CONFIG_DIR", cdir)
            .env("PATMAT_SERVICE_DIR", svdir)
            .env("PATMAT_SOCKET", sock)
            .env("PATMAT_DESKTOP_PROBE_ROOT", apps)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        ch.stdin
            .as_mut()
            .unwrap()
            .write_all(b"CONCURRENT_NEW_ITEM_DURING_RESUME")
            .unwrap();
        ch.wait_with_output().unwrap()
    });

    let (bin, p_env, home, codex_h, mstate, sdir, cdir, svdir, sock, xdg, apps) = spawn_cmd_base();
    let b4 = Arc::clone(&barrier_r3);
    let t_tasks = thread::spawn(move || {
        b4.wait();
        Command::new(bin)
            .args(["manage", "tasks", "--json"])
            .env_clear()
            .env("PATH", p_env)
            .env("HOME", home)
            .env("CODEX_HOME", codex_h)
            .env("MOCK_STATE", mstate)
            .env("XDG_RUNTIME_DIR", xdg)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_STATE_DIR", sdir)
            .env("PATMAT_CONFIG_DIR", cdir)
            .env("PATMAT_SERVICE_DIR", svdir)
            .env("PATMAT_SOCKET", sock)
            .env("PATMAT_DESKTOP_PROBE_ROOT", apps)
            .output()
            .unwrap()
    });

    let r_doc_1 = parse_json_stdout(&t_res_1.join().unwrap());
    let r_doc_2 = parse_json_stdout(&t_res_2.join().unwrap());
    let enq_a_doc = parse_json_stdout(&t_enq_a.join().unwrap());
    let tasks_doc = parse_json_stdout(&t_tasks.join().unwrap());

    assert_eq!(r_doc_1["ok"], true, "resume 1 failed: {r_doc_1}");
    assert_eq!(r_doc_2["ok"], true, "resume 2 failed: {r_doc_2}");
    assert_eq!(
        enq_a_doc["ok"], true,
        "concurrent enqueue A failed: {enq_a_doc}"
    );
    assert_eq!(
        tasks_doc["ok"], true,
        "concurrent list_tasks failed: {tasks_doc}"
    );
    let q_new_a = enq_a_doc["data"]["id"].as_str().unwrap().to_string();

    // Exactly ONE confirmation performed the resume; the second was an idempotent `already_resumed`.
    let fresh_count = usize::from(r_doc_1["data"]["already_resumed"] == false)
        + usize::from(r_doc_2["data"]["already_resumed"] == false);
    assert_eq!(
        fresh_count, 1,
        "exactly one concurrent resume-queue --confirm should execute transition: r1={r_doc_1} r2={r_doc_2}"
    );

    // Target A MUST deliver `[q_race_1, q_race_2, q_new_a]` in EXACT FIFO order with EXACT 1
    // delivery each (zero lost work, zero double-delivery)!
    wait_until(
        Duration::from_secs(6),
        "all 3 items delivered in exact FIFO order to target-a",
        || sb.deliveries_for_pane("w1:p2").len() == delivs_a_before_resume + 3,
    );
    thread::sleep(Duration::from_millis(200));
    let final_a = sb.deliveries_for_pane("w1:p2");
    assert_eq!(
        final_a.len(),
        delivs_a_before_resume + 3,
        "ZERO duplicate deliveries allowed on target-a"
    );
    assert!(final_a[1]["text"].as_str().unwrap().contains(&q_race_1));
    assert!(final_a[2]["text"].as_str().unwrap().contains(&q_race_2));
    assert!(final_a[3]["text"].as_str().unwrap().contains(&q_new_a));

    // Target B still has exact 1 delivery (unharmed), and Target C's `u_iso` stays isolated!
    assert_eq!(sb.deliveries_for_pane("w1:p3").len(), 1);
    let u_iso_res = parse_json_stdout(&sb.run_cli(&["manage", "result", &u_iso, "--json"], None));
    assert_eq!(u_iso_res["data"]["delivery"], "unknown");
    assert_eq!(
        u_iso_res["data"]["target_paused_reason"],
        "delivery_unknown"
    );
}

/// Regression test for Standards #9 (D7):
/// `patmat uninstall --dry-run` against an offline WAL-mode SQLite database with a non-empty
/// uncheckpointed `state.sqlite3-wal` MUST perform strictly ZERO filesystem writes in BOTH
/// `PATMAT_HOME`/`PATMAT_STATE_DIR` AND `TMPDIR` (enforced with a `0555` read-only `TMPDIR` AND
/// full directory/byte/mtime snapshots!), while still reporting 100% accurate active-work counts
/// (`running_count`, `queued_count`, `delivery_unknown_count`) purely from in-memory WAL overlay.
#[test]
fn uninstall_dry_run_offline_nonempty_wal_performs_zero_writes_in_patmat_home_and_tmpdir() {
    use patmat_core::envelope::SubjectSource;
    use patmat_core::evidence::ExecutionState;
    use patmat_core::identity::{HostKind, Incarnation};
    use patmat_core::queue::{QueueMessageKind, QueueOriginClass};
    use patmat_core::results::{ResultMode, TaskKind};
    use patmat_store::{
        AskAdmission, NewAskParams, NewTaskMetaParams, QueueBatchClaimResult, QueueEnqueueMeta,
        Store,
    };

    let sb = Recovery46Sandbox::new();
    let t0 = 1_700_000_000_000i64;

    // 1. Populate an offline WAL-mode SQLite DB inside `sb.state_dir`, disable auto-checkpoint so
    //    active work (1 running, 1 queued, 1 delivery_unknown) lives ONLY in `state.sqlite3-wal`!
    {
        let mut store = Store::open(&sb.state_dir, t0).unwrap();
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "main",
                "/tmp/d7-main.sock",
                "g-d7",
                t0,
                || [0x71; 16],
            )
            .unwrap();
        let target_a = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "codex",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "d7-target-a".into(),
                    source: "herdr".into(),
                },
                Some("worker-a"),
                t0,
                || [0x72; 16],
            )
            .unwrap();
        let target_b = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p3",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "d7-target-b".into(),
                    source: "herdr".into(),
                },
                Some("worker-b"),
                t0,
                || [0x73; 16],
            )
            .unwrap();
        store
            .upsert_management_client(
                "claude-desktop",
                "claude-desktop",
                "Claude Desktop",
                "local",
                &[0xaa; 32],
                t0,
            )
            .unwrap();

        // Checkpoint baseline schema/instances, then turn off autocheckpoint so ALL tasks stay in WAL!
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
            .unwrap();

        let admit = |store: &mut Store,
                     op: &str,
                     target: &patmat_store::InstanceRecord,
                     b: u8,
                     now: i64|
         -> String {
            let ask = NewAskParams {
                operation_id: op,
                principal_id: "mgmt:claude-desktop",
                canonical_args: op.as_bytes(),
                from_type: "management",
                from_id: "mgmt:claude-desktop",
                from_connection_id: Some("conn-d7"),
                from_conversation_id: Some("conv-d7"),
                from_address: "Claude Desktop",
                from_session_id: None,
                from_pane_id: None,
                to_instance_id: &target.instance_id,
                to_session_id: &sess.session_id,
                to_pane_id: &target.pane_id,
                to_address: target.current_name.as_deref().unwrap_or(&target.pane_id),
                subject: "d7",
                subject_source: SubjectSource::Explicit,
                body: SECRET_BODY_CANARY,
                id_prefix: "mgmt",
                now_ms: now,
            };
            let scope = format!("management:client:claude-desktop@{t0}");
            let label = target.current_name.as_deref().unwrap_or(&target.pane_id);
            let qmeta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::SendMessage,
                origin_class: QueueOriginClass::Management,
                from_type: "management",
                from_id: "mgmt:claude-desktop",
                auth_scope: &scope,
                auth_connection_id: Some("conn-d7"),
                auth_conversation_id: Some("conv-d7"),
                target_host: HostKind::Herdr,
                target_session_id: &sess.session_id,
                target_instance_id: &target.instance_id,
                target_pane_id: &target.pane_id,
                target_address: label,
                target_display: label,
                subject: Some("d7"),
            };
            let tmeta = NewTaskMetaParams {
                task_kind: TaskKind::ManagementSend,
                result_mode: ResultMode::AutoResult,
                parent_instance_id: None,
                target_cwd: Some("/repo"),
                target_kind: Some(&target.kind),
                target_name: target.current_name.as_deref(),
                codex_session_id: None,
                input_marker: None,
                transcript_path: None,
                transcript_baseline_offset: None,
            };
            match store
                .admit_ask_with_meta_and_queue(
                    &ask,
                    Some(&qmeta),
                    Some(&tmeta),
                    || Ok([b; 16]),
                    |id| Ok((format!("mk-{id}"), format!("env-{id}"))),
                )
                .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                other => panic!("expected admitted ask: {other:?}"),
            }
        };

        let run_id = admit(
            &mut store,
            "op_d7000000000000000000000000000001",
            &target_a,
            0x81,
            t0 + 10,
        );
        let claimed_run = match store
            .claim_next_delivery_batch(&target_a.instance_id, Some(&run_id), t0 + 11)
            .unwrap()
        {
            QueueBatchClaimResult::Claimed { items, .. } => items,
            other => panic!("expected claimed running item: {other:?}"),
        };
        store
            .finish_queue_batch_delivered(
                &claimed_run,
                ExecutionState::Started,
                None,
                &[r#"{"receipt":true}"#.to_string()],
                &[None],
                false,
                t0 + 12,
            )
            .unwrap();

        let _queued_id = admit(
            &mut store,
            "op_d7000000000000000000000000000002",
            &target_a,
            0x82,
            t0 + 20,
        );

        let unk_id = admit(
            &mut store,
            "op_d7000000000000000000000000000003",
            &target_b,
            0x83,
            t0 + 30,
        );
        let claimed_unk = match store
            .claim_next_delivery_batch(&target_b.instance_id, Some(&unk_id), t0 + 31)
            .unwrap()
        {
            QueueBatchClaimResult::Claimed { items, .. } => items,
            other => panic!("expected claimed unknown item: {other:?}"),
        };
        store
            .finish_queue_batch_unknown_and_pause_target(
                &claimed_unk,
                ExecutionState::Unknown,
                Some("ack_lost"),
                "ack lost",
                &[r#"{"receipt":false}"#.to_string()],
                &[None],
                false,
                t0 + 32,
            )
            .unwrap();

        // Keep `store` open inside a second block OR drop after persisting non-empty WAL!
        // Note: SQLite checkpoints WAL on clean last connection close unless another reader holds
        // it or we snapshot/restore the raw DB + non-empty WAL bytes to simulate an offline crash/
        // uncheckpointed WAL on disk! Copy the uncheckpointed bytes now, then restore after drop.
        let db_path = sb.state_dir.join("state.sqlite3");
        let wal_path = sb.state_dir.join("state.sqlite3-wal");
        let db_snap = fs::read(&db_path).unwrap();
        let wal_snap = fs::read(&wal_path).unwrap();
        assert!(!wal_snap.is_empty(), "WAL must be non-empty before close");
        drop(store);
        fs::write(&db_path, &db_snap).unwrap();
        fs::write(&wal_path, &wal_snap).unwrap();
        let shm_path = sb.state_dir.join("state.sqlite3-shm");
        if shm_path.exists() {
            let _ = fs::remove_file(&shm_path);
        }
    }

    // 2. Snapshot EVERY file (path, len, mtime, bytes) under `sb.home_dir`, `sb.state_dir`,
    //    `sb.config_dir`, and create a `0555` READ-ONLY `TMPDIR` so ANY write to `TMPDIR` fails!
    fn snapshot_tree_with_bytes(
        root: &Path,
    ) -> BTreeMap<PathBuf, (u64, std::time::SystemTime, Vec<u8>)> {
        let mut out = BTreeMap::new();
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, (u64, std::time::SystemTime, Vec<u8>)>) {
            let Ok(rd) = fs::read_dir(dir) else {
                return;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let m = fs::symlink_metadata(&p).unwrap();
                if m.file_type().is_dir() {
                    walk(&p, out);
                } else if m.file_type().is_file() {
                    out.insert(
                        p.clone(),
                        (m.len(), m.modified().unwrap(), fs::read(&p).unwrap()),
                    );
                }
            }
        }
        walk(root, &mut out);
        out
    }

    let ro_tmp = TempDir::new().unwrap();
    fs::set_permissions(ro_tmp.path(), Permissions::from_mode(0o555)).unwrap();
    let ro_tmp_mtime_before = fs::metadata(ro_tmp.path()).unwrap().modified().unwrap();

    let before_home = snapshot_tree_with_bytes(&sb.home_dir);
    let before_state = snapshot_tree_with_bytes(&sb.state_dir);
    let before_config = snapshot_tree_with_bytes(&sb.config_dir);
    assert!(
        sb.state_dir
            .join("state.sqlite3-wal")
            .metadata()
            .unwrap()
            .len()
            > 0,
        "offline WAL must be non-empty before uninstall --dry-run"
    );

    // 3. Run BOTH `patmat uninstall --dry-run --json` (default pause-guard on active work) AND
    //    `patmat uninstall --dry-run --continue-with-active-work --json` with NO daemon running
    //    and `TMPDIR` set to `0555`!
    let mut cmd = sb.cmd(&["uninstall", "--dry-run", "--json"]);
    cmd.env("TMPDIR", ro_tmp.path())
        .env("TEMP", ro_tmp.path())
        .env("TMP", ro_tmp.path())
        .env("PATMAT_HOME", &sb.home_dir);
    let out = cmd.output().unwrap();

    let mut cmd_cont = sb.cmd(&[
        "uninstall",
        "--dry-run",
        "--continue-with-active-work",
        "--json",
    ]);
    cmd_cont
        .env("TMPDIR", ro_tmp.path())
        .env("TEMP", ro_tmp.path())
        .env("TMP", ro_tmp.path())
        .env("PATMAT_HOME", &sb.home_dir);
    let out_cont = cmd_cont.output().unwrap();

    // Capture post-run snapshots BEFORE restoring `ro_tmp` permissions for TempDir cleanup.
    let after_home = snapshot_tree_with_bytes(&sb.home_dir);
    let after_state = snapshot_tree_with_bytes(&sb.state_dir);
    let after_config = snapshot_tree_with_bytes(&sb.config_dir);
    let ro_tmp_entries: Vec<_> = fs::read_dir(ro_tmp.path()).unwrap().collect();
    let ro_tmp_mtime_after = fs::metadata(ro_tmp.path()).unwrap().modified().unwrap();
    fs::set_permissions(ro_tmp.path(), Permissions::from_mode(0o755)).unwrap();

    // Default `--dry-run` pauses on active work (exit 1, `pause_enforced: true`) while still
    // surfacing the exact in-memory WAL inventory.
    assert_eq!(out.status.code(), Some(1));
    let doc = parse_json_stdout(&out);
    assert_eq!(doc["data"]["uninstall_impact"]["pause_enforced"], true);
    let work = &doc["data"]["uninstall_impact"]["work"];
    assert_eq!(work["source"], "readonly_store_wal_memory+exec_handles");
    assert_eq!(
        work["running_count"], 1,
        "expected 1 running task from WAL: {doc}"
    );
    assert_eq!(
        work["queued_count"], 1,
        "expected 1 queued task from WAL: {doc}"
    );
    assert_eq!(
        work["delivery_unknown_count"], 1,
        "expected 1 delivery_unknown task from WAL: {doc}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(SECRET_BODY_CANARY),
        "uninstall --dry-run must never leak message bodies"
    );

    // `--dry-run --continue-with-active-work` succeeds (exit 0) with the same exact WAL inventory.
    assert!(
        out_cont.status.success(),
        "uninstall --dry-run --continue-with-active-work failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_cont.stdout),
        String::from_utf8_lossy(&out_cont.stderr)
    );
    let doc_cont = parse_json_stdout(&out_cont);
    assert_eq!(doc_cont["ok"], true);
    let work_cont = &doc_cont["data"]["uninstall_impact"]["work"];
    assert_eq!(
        work_cont["source"],
        "readonly_store_wal_memory+exec_handles"
    );
    assert_eq!(work_cont["running_count"], 1);
    assert_eq!(work_cont["queued_count"], 1);
    assert_eq!(work_cont["delivery_unknown_count"], 1);
    assert!(
        !String::from_utf8_lossy(&out_cont.stdout).contains(SECRET_BODY_CANARY),
        "uninstall --dry-run --continue-with-active-work must never leak message bodies"
    );

    // Strictly ZERO writes in PATMAT_HOME, PATMAT_STATE_DIR, PATMAT_CONFIG_DIR, AND TMPDIR!
    assert_eq!(
        before_home, after_home,
        "PATMAT_HOME must have ZERO writes on --dry-run"
    );
    assert_eq!(
        before_state, after_state,
        "PATMAT_STATE_DIR must have ZERO writes on --dry-run"
    );
    assert_eq!(
        before_config, after_config,
        "PATMAT_CONFIG_DIR must have ZERO writes on --dry-run"
    );
    assert!(
        ro_tmp_entries.is_empty(),
        "TMPDIR must remain 100% empty on --dry-run"
    );
    assert_eq!(
        ro_tmp_mtime_before, ro_tmp_mtime_after,
        "TMPDIR mtime must not change"
    );
    assert!(
        !sb.socket_path.exists(),
        "uninstall --dry-run must NEVER wake the stopped daemon"
    );
}

// ============================================================================
// FIX-05 Regressions: Confirmed-empty `Some(0)` cutoff, large AUTOINCREMENT,
// same-target FIFO, legacy `cutoff=null`, bidirectional claim-vs-prepare race,
// WAL truncation/overflow, corrupt/unreadable/oversized gate, preview SQL err,
// post-reinstall delivery_unknown isolation, and normal restart semantics.
// ============================================================================

#[test]
fn fix05_empty_db_large_autoincrement_and_normal_restart_without_gate() {
    use patmat_store::Store;

    let sb = Recovery46Sandbox::new();
    sb.add_herdr_agent("w1:p2", "target-a", "claude", "idle", "a-empty-1", "tab-2");
    sb.add_herdr_agent(
        "w1:p3",
        "target-b",
        "claude",
        "working",
        "b-empty-1",
        "tab-3",
    );

    // 1. Empty DB normal uninstall -> reinstall -> new ask delivers IMMEDIATELY without confirm!
    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    sb.start_daemon();
    sb.setup_desktop_origin_and_pair_full("claude-desktop");

    let un_empty = sb.run_cli(&["uninstall", "--json"], None);
    assert_eq!(
        un_empty.status.code(),
        Some(0),
        "empty DB uninstall must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&un_empty.stdout),
        String::from_utf8_lossy(&un_empty.stderr)
    );
    let gate_path = sb.state_dir.join("queue-resume-gate.json");
    let gate: QueueResumeGateRecord =
        serde_json::from_str(&fs::read_to_string(&gate_path).unwrap()).unwrap();
    assert!(gate.paused);
    assert_eq!(
        gate.max_paused_queue_seq,
        Some(0),
        "confirmed empty delivery_queue must record cutoff Some(0), never None"
    );
    assert!(!gate.has_gated_old_queue());
    assert!(!gate.has_pending_old_work_to_confirm());

    sb.stop_daemon_gracefully();
    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    sb.start_daemon_login_autostart("relogin-empty-db");

    let st_empty = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
    assert_eq!(
        st_empty["data"]["queue_paused_pending_confirm"], false,
        "confirmed-empty gate (cutoff=Some(0), 0 active work) should not claim pending old queue: {st_empty}"
    );

    let ask_new = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-a@w1:p2", "--json"],
        Some("EMPTY_DB_NEW_ASK_NO_CONFIRM"),
    ));
    assert_eq!(
        ask_new["ok"], true,
        "new ask after empty uninstall failed: {ask_new}"
    );
    let ask_new_id = ask_new["data"]["id"].as_str().unwrap().to_string();
    wait_until(
        Duration::from_secs(5),
        "new ask delivers without resume-queue --confirm after empty DB uninstall",
        || sb.deliveries_for_pane("w1:p2").len() == 1,
    );
    assert!(
        sb.deliveries_for_pane("w1:p2")[0]["text"]
            .as_str()
            .unwrap()
            .contains(&ask_new_id)
    );
    // Complete `ask_new_id` so active work returns to 0 before testing emptied-table AUTOINCREMENT.
    assert!(
        sb.run_herdr("w1:p2", &["reply", &ask_new_id, "--json"], Some("DONE"))
            .status
            .success()
    );

    // 2. Emptied `delivery_queue` with large SQLite AUTOINCREMENT sequence (5000):
    //    uninstall records `Some(0)`, reinstall allocates `seq = 5001 > 0` -> delivers without confirm!
    sb.stop_daemon_gracefully();
    {
        let store = Store::open(&sb.state_dir, now_epoch_ms()).unwrap();
        store
            .connection()
            .execute_batch(
                "DELETE FROM delivery_queue;
                 INSERT OR REPLACE INTO sqlite_sequence(name, seq) VALUES ('delivery_queue', 5000);
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .unwrap();
    }
    let un_emptied = sb.run_cli(&["uninstall", "--json"], None);
    assert_eq!(
        un_emptied.status.code(),
        Some(0),
        "emptied DB uninstall failed: stdout={} stderr={}",
        String::from_utf8_lossy(&un_emptied.stdout),
        String::from_utf8_lossy(&un_emptied.stderr)
    );
    let gate_emptied: QueueResumeGateRecord =
        serde_json::from_str(&fs::read_to_string(&gate_path).unwrap()).unwrap();
    assert_eq!(gate_emptied.max_paused_queue_seq, Some(0));

    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    sb.start_daemon_login_autostart("relogin-emptied-autoinc");

    let ask_5001 = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-a@w1:p2", "--json"],
        Some("LARGE_AUTOINC_NEW_ASK"),
    ));
    assert_eq!(
        ask_5001["ok"], true,
        "ask after emptied autoinc failed: {ask_5001}"
    );
    let ask_5001_id = ask_5001["data"]["id"].as_str().unwrap().to_string();
    wait_until(
        Duration::from_secs(5),
        "seq=5001 delivers immediately without confirm",
        || sb.deliveries_for_pane("w1:p2").len() == 2,
    );
    assert!(
        sb.deliveries_for_pane("w1:p2")[1]["text"]
            .as_str()
            .unwrap()
            .contains(&ask_5001_id)
    );

    // 3. Normal daemon restart WITHOUT any queue-resume-gate.json preserves existing recovery semantics.
    sb.stop_daemon_gracefully();
    let _ = fs::remove_file(&gate_path);
    sb.start_daemon();
    let q_normal = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-b@w1:p3", "--json"],
        Some("NORMAL_RESTART_QUEUED_ITEM"),
    ));
    assert_eq!(q_normal["ok"], true);
    let q_normal_id = q_normal["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(q_normal["data"]["delivery"], "queued");

    assert!(
        sb.run_cli(&["daemon", "restart", "--json"], None)
            .status
            .success()
    );
    let st_normal = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
    assert_eq!(st_normal["data"]["queue_paused_pending_confirm"], false);
    sb.set_herdr_agent_status("w1:p3", "idle");
    wait_until(
        Duration::from_secs(5),
        "normal restart without gate auto-resumes queued item",
        || sb.deliveries_for_pane("w1:p3").len() == 1,
    );
    assert!(
        sb.deliveries_for_pane("w1:p3")[0]["text"]
            .as_str()
            .unwrap()
            .contains(&q_normal_id)
    );
}

#[test]
fn fix05_same_target_fifo_old_a_new_a_new_b_and_post_reinstall_unknown_isolation() {
    let sb = Recovery46Sandbox::new();
    sb.add_herdr_agent(
        "w1:p2", "target-a", "claude", "working", "a-fifo-1", "tab-2",
    );
    sb.add_herdr_agent("w1:p3", "target-b", "claude", "idle", "b-fifo-1", "tab-3");
    sb.add_herdr_agent("w1:p4", "target-c", "claude", "idle", "c-fifo-1", "tab-4");

    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    sb.start_daemon();
    sb.setup_desktop_origin_and_pair_full("claude-desktop");

    // Old A queued while Target A is working.
    let old_a = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-a@w1:p2", "--json"],
        Some("OLD_A_SEQ_BEFORE_UNINSTALL"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Uninstall with --continue-with-active-work -> arms bounded cutoff covering `old_a`.
    let un = sb.run_cli(
        &["uninstall", "--continue-with-active-work", "--json"],
        None,
    );
    assert_eq!(un.status.code(), Some(0));
    let gate: QueueResumeGateRecord = serde_json::from_str(
        &fs::read_to_string(sb.state_dir.join("queue-resume-gate.json")).unwrap(),
    )
    .unwrap();
    assert!(gate.paused);
    assert!(gate.max_paused_queue_seq.is_some_and(|n| n >= 1));

    // Stop daemon, reinstall, make Target A idle, start via --login-autostart.
    sb.stop_daemon_gracefully();
    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    sb.set_herdr_agent_status("w1:p2", "idle");
    sb.start_daemon_login_autostart("relogin-fifo-test");

    thread::sleep(Duration::from_millis(300));
    assert_eq!(
        sb.deliveries_for_pane("w1:p2").len(),
        0,
        "old A must stay paused before confirmation"
    );

    // Enqueue New A (same target behind Old A) and New B (different target).
    let new_a_doc = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-a@w1:p2", "--json"],
        Some("NEW_A_BEHIND_OLD_A"),
    ));
    assert_eq!(new_a_doc["ok"], true, "new A enqueue failed: {new_a_doc}");
    let new_a = new_a_doc["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(new_a_doc["data"]["delivery"], "queued");

    let new_b_doc = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-b@w1:p3", "--json"],
        Some("NEW_B_DISPATCHES_NORMALLY"),
    ));
    assert_eq!(new_b_doc["ok"], true, "new B enqueue failed: {new_b_doc}");
    let new_b = new_b_doc["data"]["id"].as_str().unwrap().to_string();

    // New B delivers immediately, while Old A stays paused and New A CANNOT jump ahead of Old A!
    wait_until(
        Duration::from_secs(5),
        "new B delivers normally while old A is gated",
        || sb.deliveries_for_pane("w1:p3").len() == 1,
    );
    assert!(
        sb.deliveries_for_pane("w1:p3")[0]["text"]
            .as_str()
            .unwrap()
            .contains(&new_b)
    );
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        sb.deliveries_for_pane("w1:p2").len(),
        0,
        "new A must NOT jump ahead of gated old A"
    );

    // Create a post-reinstall `delivery_unknown` on Target C + a queued item behind it.
    sb.arm_lost_ack_once("w1:p4");
    let post_u_doc = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-c@w1:p4", "--json"],
        Some("POST_REINSTALL_UNKNOWN"),
    ));
    let post_u = post_u_doc["error"]["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    let delivs_c_after_unknown = sb.deliveries_for_pane("w1:p4").len();
    let q_behind_post_u = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-c@w1:p4", "--json"],
        Some("QUEUED_BEHIND_POST_REINSTALL_UNKNOWN"),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!q_behind_post_u.is_empty());

    // Preview lists ONLY old gated item (`old_a`), NEVER `new_a` or `new_b`!
    let preview =
        parse_json_stdout(&sb.run_cli(&["daemon", "resume-queue", "--dry-run", "--json"], None));
    assert_eq!(preview["ok"], true);
    let preview_ids: Vec<&str> = preview["data"]["resumed_queued_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        preview_ids,
        vec![old_a.as_str()],
        "preview must list ONLY old gated items, not new A or new B: {preview}"
    );
    let preview_unknowns: Vec<&str> = preview["data"]["isolated_delivery_unknown_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(preview_unknowns.contains(&post_u.as_str()));

    // Confirm resumes Target A in STRICT FIFO order `[old_a, new_a]` while post-reinstall
    // `delivery_unknown` on Target C stays strictly isolated!
    let confirm =
        parse_json_stdout(&sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None));
    assert_eq!(confirm["ok"], true, "confirm failed: {confirm}");
    let confirm_ids: Vec<&str> = confirm["data"]["resumed_queued_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(confirm_ids, vec![old_a.as_str()]);

    wait_until(
        Duration::from_secs(6),
        "Target A delivers old_a then new_a in strict FIFO order",
        || sb.deliveries_for_pane("w1:p2").len() == 2,
    );
    thread::sleep(Duration::from_millis(200));
    let delivs_a = sb.deliveries_for_pane("w1:p2");
    assert_eq!(delivs_a.len(), 2);
    assert!(
        delivs_a[0]["text"].as_str().unwrap().contains(&old_a),
        "first delivery on A must be old_a"
    );
    assert!(
        delivs_a[1]["text"].as_str().unwrap().contains(&new_a),
        "second delivery on A must be new_a"
    );

    // Post-reinstall `delivery_unknown` target MUST remain paused & isolated after gate confirm!
    assert_eq!(
        sb.deliveries_for_pane("w1:p4").len(),
        delivs_c_after_unknown,
        "confirming queue resume gate MUST NOT clear post-reinstall delivery_unknown pause"
    );
    let post_u_res = parse_json_stdout(&sb.run_cli(&["manage", "result", &post_u, "--json"], None));
    assert_eq!(post_u_res["data"]["delivery"], "unknown");
    assert_eq!(
        post_u_res["data"]["target_paused_reason"],
        "delivery_unknown"
    );
}

#[test]
fn fix05_legacy_null_cutoff_corrupt_unreadable_oversized_gate_and_write_error_propagation() {
    use patmat_store::Store;

    let sb = Recovery46Sandbox::new();
    sb.add_herdr_agent("w1:p2", "target-a", "claude", "idle", "a-fail-1", "tab-2");
    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    sb.start_daemon();
    sb.setup_desktop_origin_and_pair_full("claude-desktop");
    sb.stop_daemon_gracefully();

    let gate_path = sb.state_dir.join("queue-resume-gate.json");

    // 1. Legacy `cutoff=null` (`max_paused_queue_seq` absent) stays fail-closed on ALL queued seqs.
    let legacy_json = r#"{
        "schema_version": 1,
        "paused": true,
        "reason": "uninstall_preserved_data",
        "paused_at_ms": 1700000000000,
        "requires_user_confirmation": true,
        "unknown_deliveries_remain_isolated": true,
        "pending_snapshot": {
            "running_count": 0,
            "queued_count": 0,
            "delivery_unknown_count": 0,
            "source": "legacy"
        }
    }"#;
    fs::write(&gate_path, legacy_json).unwrap();
    fs::set_permissions(&gate_path, Permissions::from_mode(0o600)).unwrap();

    sb.start_daemon();
    let st_leg = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
    assert_eq!(st_leg["data"]["queue_paused_pending_confirm"], true);
    let ask_leg = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-a@w1:p2", "--json"],
        Some("LEGACY_NULL_CUTOFF_MUST_PAUSE"),
    ));
    assert_eq!(ask_leg["ok"], true);
    assert_eq!(ask_leg["data"]["delivery"], "queued");
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        sb.deliveries_for_pane("w1:p2").len(),
        0,
        "legacy cutoff=null gate must fail closed and block new tasks until confirmed"
    );
    assert!(
        sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None)
            .status
            .success()
    );
    wait_until(
        Duration::from_secs(5),
        "legacy gate item delivers after explicit confirm",
        || sb.deliveries_for_pane("w1:p2").len() == 1,
    );
    sb.stop_daemon_gracefully();

    // 2. Corrupt JSON gate -> daemon starts FAIL-CLOSED, blocks dispatch, preview & confirm refuse!
    fs::write(&gate_path, "{corrupt json").unwrap();
    fs::set_permissions(&gate_path, Permissions::from_mode(0o600)).unwrap();
    sb.start_daemon();
    let st_corrupt = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
    assert_eq!(st_corrupt["data"]["queue_paused_pending_confirm"], true);
    assert_eq!(
        st_corrupt["data"]["last_error"]["method"],
        "load_queue_resume_gate"
    );
    let ask_corrupt = parse_json_stdout(&sb.run_cli(
        &["manage", "ask", "herdr/main/target-a@w1:p2", "--json"],
        Some("CORRUPT_GATE_MUST_BLOCK"),
    ));
    assert_eq!(ask_corrupt["ok"], true);
    assert_eq!(ask_corrupt["data"]["delivery"], "queued");
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        sb.deliveries_for_pane("w1:p2").len(),
        1,
        "corrupt gate must forbid all dispatch fail-closed"
    );
    let prev_corrupt = sb.run_cli(&["daemon", "resume-queue", "--dry-run", "--json"], None);
    assert!(
        !prev_corrupt.status.success(),
        "preview must fail closed on corrupt gate"
    );
    let conf_corrupt = sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None);
    assert!(
        !conf_corrupt.status.success(),
        "confirm must fail closed on corrupt gate"
    );
    sb.stop_daemon_gracefully();

    // 3. Unreadable (`0000`) gate -> daemon starts FAIL-CLOSED (when non-root), blocks dispatch!
    if unsafe { libc::geteuid() } != 0 {
        fs::write(&gate_path, legacy_json).unwrap();
        fs::set_permissions(&gate_path, Permissions::from_mode(0o000)).unwrap();
        sb.start_daemon();
        let st_unreadable = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
        assert_eq!(st_unreadable["data"]["queue_paused_pending_confirm"], true);
        thread::sleep(Duration::from_millis(250));
        assert_eq!(
            sb.deliveries_for_pane("w1:p2").len(),
            1,
            "unreadable gate must forbid all dispatch fail-closed"
        );
        let conf_unreadable = sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None);
        assert!(!conf_unreadable.status.success());
        sb.stop_daemon_gracefully();
        fs::set_permissions(&gate_path, Permissions::from_mode(0o600)).unwrap();
    }

    // 4. Oversized (>256 KiB) gate -> daemon starts FAIL-CLOSED, blocks dispatch!
    fs::write(&gate_path, "x".repeat(256 * 1024 + 64)).unwrap();
    fs::set_permissions(&gate_path, Permissions::from_mode(0o600)).unwrap();
    sb.start_daemon();
    let st_over = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
    assert_eq!(st_over["data"]["queue_paused_pending_confirm"], true);
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        sb.deliveries_for_pane("w1:p2").len(),
        1,
        "oversized gate must forbid all dispatch fail-closed"
    );
    let conf_over = sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None);
    assert!(!conf_over.status.success());
    sb.stop_daemon_gracefully();

    // 5. Gate write failure propagation: symlinked `queue-resume-gate.json` MUST make BOTH
    //    `uninstall --continue-with-active-work` AND `install --pause-old-queue` fail cleanly!
    fs::remove_file(&gate_path).unwrap();
    let dummy_target = sb.state_dir.join("dummy-gate-target.json");
    fs::write(&dummy_target, "{}").unwrap();
    std::os::unix::fs::symlink(&dummy_target, &gate_path).unwrap();

    let un_fail = sb.run_cli(
        &["uninstall", "--continue-with-active-work", "--json"],
        None,
    );
    assert!(
        !un_fail.status.success(),
        "uninstall MUST propagate queue-resume-gate write failure instead of swallowing it: stdout={}",
        String::from_utf8_lossy(&un_fail.stdout)
    );
    let un_fail_doc = parse_json_stdout(&un_fail);
    assert_eq!(un_fail_doc["ok"], false);
    assert_eq!(un_fail_doc["error"]["code"], "install_failed");

    let inst_fail = sb.run_cli(&["install", "--pause-old-queue", "--json"], None);
    assert!(
        !inst_fail.status.success(),
        "install --pause-old-queue MUST propagate gate write failure: stdout={}",
        String::from_utf8_lossy(&inst_fail.stdout)
    );
    let inst_fail_doc = parse_json_stdout(&inst_fail);
    assert_eq!(inst_fail_doc["ok"], false);
    assert_eq!(inst_fail_doc["error"]["code"], "install_failed");

    // 6. Resume preview SQL failure propagates `store_failure` via live daemon RPC (never
    //    masquerading as `excluded_revoked_ids`).
    fs::remove_file(&gate_path).unwrap();
    fs::write(&gate_path, legacy_json).unwrap();
    fs::set_permissions(&gate_path, Permissions::from_mode(0o600)).unwrap();
    sb.start_daemon();
    {
        let mut mcp = sb.spawn_manage_mcp("claude-desktop");
        let enq = mcp.call_tool(
            "ask_agent",
            json!({ "to": "herdr/main/target-a@w1:p2", "body": "PREVIEW_SQL_ERROR_TEST" }),
        );
        assert_eq!(enq["ok"], true, "desktop mcp ask_agent failed: {enq}");
        mcp.close_cleanly();
    }
    {
        let store = Store::open(&sb.state_dir, now_epoch_ms()).unwrap();
        store
            .connection()
            .execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE management_clients;")
            .unwrap();
    }
    let prev_sql_err = sb.run_cli(&["daemon", "resume-queue", "--dry-run", "--json"], None);
    assert!(
        !prev_sql_err.status.success(),
        "resume-queue preview MUST propagate SQLite error instead of misreporting revocation: stdout={}",
        String::from_utf8_lossy(&prev_sql_err.stdout)
    );
    let prev_sql_doc = parse_json_stdout(&prev_sql_err);
    assert_eq!(prev_sql_doc["ok"], false);
    assert_eq!(prev_sql_doc["error"]["code"], "store_failure");
}

#[test]
fn fix05_bidirectional_claim_vs_prepare_uninstall_race() {
    // ------------------------------------------------------------------------
    // Direction A: `prepare_uninstall` wins `queue_gate_lock` before `claim`
    // ------------------------------------------------------------------------
    {
        let sb = Recovery46Sandbox::new();
        sb.add_herdr_agent("w1:p2", "target-a", "claude", "idle", "a-race-1", "tab-2");
        assert!(sb.run_cli(&["install", "--json"], None).status.success());
        sb.start_daemon();
        sb.setup_desktop_origin_and_pair_full("claude-desktop");

        let pre_claim_gate = sb.state_dir.join("test_pause_before_claim.gate");
        let pre_claim_marker = sb.state_dir.join("test_paused_before_claim.marker");
        fs::write(&pre_claim_gate, "").unwrap();

        let bin = sb.patmat_bin();
        let p_env = sb.path_env();
        let home = sb.home_dir.clone();
        let codex_h = sb.codex_home.clone();
        let mstate = sb.mock_state.clone();
        let sdir = sb.state_dir.clone();
        let cdir = sb.config_dir.clone();
        let svdir = sb.service_dir.clone();
        let sock = sb.socket_path.clone();
        let xdg = sb.xdg_runtime_dir();
        let apps = sb.apps_dir.clone();
        let ask_thread = thread::spawn(move || {
            let mut c = Command::new(bin);
            c.args(["manage", "ask", "herdr/main/target-a@w1:p2", "--json"])
                .env_clear()
                .env("PATH", p_env)
                .env("HOME", home)
                .env("CODEX_HOME", codex_h)
                .env("MOCK_STATE", mstate)
                .env("XDG_RUNTIME_DIR", xdg)
                .env("PATMAT_TEST_MODE", "1")
                .env("PATMAT_STATE_DIR", sdir)
                .env("PATMAT_CONFIG_DIR", cdir)
                .env("PATMAT_SERVICE_DIR", svdir)
                .env("PATMAT_SOCKET", sock)
                .env("PATMAT_DESKTOP_PROBE_ROOT", apps)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut ch = c.spawn().unwrap();
            ch.stdin
                .as_mut()
                .unwrap()
                .write_all(b"RACE_PREPARE_WINS")
                .unwrap();
            ch.wait_with_output().unwrap()
        });

        // Wait until worker passed host input-protection and paused strictly BEFORE `queue_gate_lock`.
        wait_until(
            Duration::from_secs(6),
            "worker reached pre-claim pause injection point",
            || pre_claim_marker.exists(),
        );

        // `prepare_uninstall` acquires `queue_gate_lock`, persists gate, updates RAM gate.
        let un = sb.run_cli(
            &["uninstall", "--continue-with-active-work", "--json"],
            None,
        );
        assert_eq!(
            un.status.code(),
            Some(0),
            "uninstall during pre-claim pause failed: stdout={} stderr={}",
            String::from_utf8_lossy(&un.stdout),
            String::from_utf8_lossy(&un.stderr)
        );

        // Release worker -> it locks `queue_gate_lock`, observes newly armed gate, MUST NOT claim!
        fs::remove_file(&pre_claim_gate).unwrap();
        let ask_out = ask_thread.join().unwrap();
        let ask_doc = parse_json_stdout(&ask_out);
        assert_eq!(ask_doc["ok"], true, "ask failed: {ask_doc}");
        assert_eq!(ask_doc["data"]["delivery"], "queued");

        thread::sleep(Duration::from_millis(300));
        assert_eq!(
            sb.deliveries_for_pane("w1:p2").len(),
            0,
            "when prepare_uninstall wins queue_gate_lock, worker MUST NOT claim or deliver old item"
        );
    }

    // ------------------------------------------------------------------------
    // Direction B: `claim` wins `queue_gate_lock` before `prepare_uninstall`
    // ------------------------------------------------------------------------
    {
        let sb = Recovery46Sandbox::new();
        sb.add_herdr_agent("w1:p2", "target-b", "claude", "idle", "b-race-1", "tab-2");
        assert!(sb.run_cli(&["install", "--json"], None).status.success());
        sb.start_daemon();
        sb.setup_desktop_origin_and_pair_full("claude-desktop");

        let post_claim_gate = sb.state_dir.join("test_pause_after_claim.gate");
        let post_claim_marker = sb.state_dir.join("test_paused_after_claim.marker");
        fs::write(&post_claim_gate, "").unwrap();

        let bin = sb.patmat_bin();
        let p_env = sb.path_env();
        let home = sb.home_dir.clone();
        let codex_h = sb.codex_home.clone();
        let mstate = sb.mock_state.clone();
        let sdir = sb.state_dir.clone();
        let cdir = sb.config_dir.clone();
        let svdir = sb.service_dir.clone();
        let sock = sb.socket_path.clone();
        let xdg = sb.xdg_runtime_dir();
        let apps = sb.apps_dir.clone();
        let ask_thread = thread::spawn(move || {
            let mut c = Command::new(bin);
            c.args(["manage", "ask", "herdr/main/target-b@w1:p2", "--json"])
                .env_clear()
                .env("PATH", p_env)
                .env("HOME", home)
                .env("CODEX_HOME", codex_h)
                .env("MOCK_STATE", mstate)
                .env("XDG_RUNTIME_DIR", xdg)
                .env("PATMAT_TEST_MODE", "1")
                .env("PATMAT_STATE_DIR", sdir)
                .env("PATMAT_CONFIG_DIR", cdir)
                .env("PATMAT_SERVICE_DIR", svdir)
                .env("PATMAT_SOCKET", sock)
                .env("PATMAT_DESKTOP_PROBE_ROOT", apps)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut ch = c.spawn().unwrap();
            ch.stdin
                .as_mut()
                .unwrap()
                .write_all(b"RACE_CLAIM_WINS")
                .unwrap();
            ch.wait_with_output().unwrap()
        });

        // Wait until worker committed `state = 'sending'` in SQLite and released `queue_gate_lock`.
        wait_until(
            Duration::from_secs(6),
            "worker reached post-claim pause injection point",
            || post_claim_marker.exists(),
        );
        let claimed_id = fs::read_to_string(&post_claim_marker)
            .unwrap()
            .trim()
            .to_string();

        // Default uninstall MUST NOT block on `queue_gate_lock`, MUST observe `sending` as running,
        // and MUST pause cleanly (exit 1, zero files removed)!
        let un_paused = sb.run_cli(&["uninstall", "--json"], None);
        assert_eq!(
            un_paused.status.code(),
            Some(1),
            "when claim wins queue_gate_lock, default uninstall MUST see active sending task and pause: stdout={}",
            String::from_utf8_lossy(&un_paused.stdout)
        );
        let un_doc = parse_json_stdout(&un_paused);
        assert_eq!(
            un_doc["data"]["uninstall_impact"]["work"]["running_count"],
            1
        );
        assert!(
            un_doc["data"]["uninstall_impact"]["work"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|it| it["task_id"] == claimed_id && it["category"] == "running"),
            "claimed sending item must appear as running in uninstall inventory: {un_doc}"
        );
        assert!(
            sb.home_dir.join(".local/bin/patmat").exists(),
            "paused uninstall must remove zero files"
        );

        // Release worker -> delivery finishes cleanly with exact 1 delivery.
        fs::remove_file(&post_claim_gate).unwrap();
        let ask_out = ask_thread.join().unwrap();
        let ask_doc = parse_json_stdout(&ask_out);
        assert_eq!(
            ask_doc["ok"], true,
            "claimed ask failed to complete: {ask_doc}"
        );
        assert_eq!(sb.deliveries_for_pane("w1:p2").len(), 1);
    }
}

#[test]
fn fix05_incomplete_wal_truncated_and_overflow_block_uninstall_and_arm_conservative_null_cutoff() {
    use patmat_core::envelope::SubjectSource;
    use patmat_core::evidence::{ExecutionState, ReplyKind};
    use patmat_core::identity::{HostKind, Incarnation};
    use patmat_core::queue::{QueueMessageKind, QueueOriginClass};
    use patmat_core::results::{ResultMode, TaskKind};
    use patmat_store::{
        AskAdmission, CommitReplyParams, NewAskParams, NewTaskMetaParams, QueueBatchClaimResult,
        QueueEnqueueMeta, Store,
    };

    let sb = Recovery46Sandbox::new();
    assert!(sb.run_cli(&["install", "--json"], None).status.success());

    // Build an offline DB where main DB has ONLY a finished ask (seq=1, 0 active work),
    // while `state.sqlite3-wal` holds an uncheckpointed queued task (seq=2)!
    let db_path = sb.state_dir.join("state.sqlite3");
    let wal_path = sb.state_dir.join("state.sqlite3-wal");
    let shm_path = sb.state_dir.join("state.sqlite3-shm");
    let (db_snap, wal_snap) = {
        let t0 = 1_700_000_000_000i64;
        let mut store = Store::open(&sb.state_dir, t0).unwrap();
        let sess = store
            .upsert_workspace_session(
                HostKind::Herdr,
                "main",
                "/tmp/fix05-wal.sock",
                "g-wal",
                t0,
                || [0x91; 16],
            )
            .unwrap();
        let target = store
            .reconcile_instance(
                &sess.session_id,
                "w1:p2",
                "claude",
                &Incarnation {
                    kind: "host_session".into(),
                    value: "wal-worker".into(),
                    source: "herdr".into(),
                },
                Some("worker-wal"),
                t0,
                || [0x92; 16],
            )
            .unwrap();
        store
            .upsert_management_client(
                "claude-desktop",
                "claude-desktop",
                "Claude Desktop",
                "local",
                &[0xee; 32],
                t0,
            )
            .unwrap();
        let admit = |store: &mut Store, op: &str, rb: u8, now: i64| -> String {
            let ask = NewAskParams {
                operation_id: op,
                principal_id: "mgmt:claude-desktop",
                canonical_args: op.as_bytes(),
                from_type: "management",
                from_id: "mgmt:claude-desktop",
                from_connection_id: Some("conn-w"),
                from_conversation_id: Some("conv-w"),
                from_address: "Claude Desktop",
                from_session_id: None,
                from_pane_id: None,
                to_instance_id: &target.instance_id,
                to_session_id: &sess.session_id,
                to_pane_id: &target.pane_id,
                to_address: "worker-wal",
                subject: "wal-test",
                subject_source: SubjectSource::Explicit,
                body: "body",
                id_prefix: "mgmt",
                now_ms: now,
            };
            let scope =
                patmat_core::queue::format_management_client_auth_scope("claude-desktop", t0);
            let qmeta = QueueEnqueueMeta {
                message_kind: QueueMessageKind::SendMessage,
                origin_class: QueueOriginClass::Management,
                from_type: "management",
                from_id: "mgmt:claude-desktop",
                auth_scope: &scope,
                auth_connection_id: Some("conn-w"),
                auth_conversation_id: Some("conv-w"),
                target_host: HostKind::Herdr,
                target_session_id: &sess.session_id,
                target_instance_id: &target.instance_id,
                target_pane_id: &target.pane_id,
                target_address: "worker-wal",
                target_display: "worker-wal",
                subject: Some("wal-test"),
            };
            let tmeta = NewTaskMetaParams {
                task_kind: TaskKind::ManagementSend,
                result_mode: ResultMode::AutoResult,
                parent_instance_id: None,
                target_cwd: Some("/repo"),
                target_kind: Some("claude"),
                target_name: Some("worker-wal"),
                codex_session_id: None,
                input_marker: None,
                transcript_path: None,
                transcript_baseline_offset: None,
            };
            match store
                .admit_ask_with_meta_and_queue(
                    &ask,
                    Some(&qmeta),
                    Some(&tmeta),
                    || Ok([rb; 16]),
                    |id| Ok((format!("mk-{id}"), format!("env-{id}"))),
                )
                .unwrap()
            {
                AskAdmission::Admitted { ask_id } => ask_id,
                other => panic!("expected admitted ask: {other:?}"),
            }
        };

        // Seq 1: delivered and answered, then checkpointed into main DB (so main DB shows 0 active work).
        let done_id = admit(
            &mut store,
            "op_f5000000000000000000000000000001",
            0x93,
            t0 + 1,
        );
        let claimed = match store
            .claim_next_delivery_batch(&target.instance_id, Some(&done_id), t0 + 2)
            .unwrap()
        {
            QueueBatchClaimResult::Claimed { items, .. } => items,
            other => panic!("expected claimed: {other:?}"),
        };
        store
            .finish_queue_batch_delivered(
                &claimed,
                ExecutionState::TurnEnded,
                None,
                &[r#"{"receipt":true}"#.to_string()],
                &[None],
                false,
                t0 + 3,
            )
            .unwrap();
        store
            .commit_reply(&CommitReplyParams {
                operation_id: "op_f5000000000000000000000000000002",
                ask_id: &done_id,
                canonical_args: b"done",
                caller_inst: &target,
                caller_by_address: "worker-wal@w1:p2",
                explicit_target: None,
                live_roster: &[],
                kind: ReplyKind::Answer,
                body: "done",
                now_ms: t0 + 4,
            })
            .unwrap();
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
            .unwrap();

        // Seq 2: WAL-only queued task (never checkpointed to main DB!).
        let _wal_only_id = admit(
            &mut store,
            "op_f5000000000000000000000000000003",
            0x94,
            t0 + 5,
        );
        let db_bytes = fs::read(&db_path).unwrap();
        let wal_bytes = fs::read(&wal_path).unwrap();
        assert!(!wal_bytes.is_empty());
        drop(store);
        (db_bytes, wal_bytes)
    };

    let gate_path = sb.state_dir.join("queue-resume-gate.json");

    // 1. Truncated 16-byte WAL -> dry-run warns + incomplete; real uninstall stops by default;
    //    explicit --continue-with-active-work writes conservative full-pause gate (`cutoff=null`),
    //    NEVER stale main DB cutoff `1`!
    fs::write(&db_path, &db_snap).unwrap();
    fs::write(&wal_path, vec![0x37u8; 16]).unwrap();
    let _ = fs::remove_file(&shm_path);

    let dry_trunc = sb.run_cli(&["uninstall", "--dry-run", "--json"], None);
    assert_eq!(dry_trunc.status.code(), Some(1));
    let dry_trunc_doc = parse_json_stdout(&dry_trunc);
    assert!(
        dry_trunc_doc["data"]["incomplete_checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ic| ic["check"] == "active_work_inventory"),
        "dry-run must report incomplete active_work_inventory: {dry_trunc_doc}"
    );
    assert!(
        dry_trunc_doc["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w
                .as_str()
                .is_some_and(|s| s.contains("truncated SQLite WAL header"))),
        "dry-run warnings must surface truncated WAL: {dry_trunc_doc}"
    );

    let real_trunc_stop = sb.run_cli(&["uninstall", "--json"], None);
    assert_eq!(
        real_trunc_stop.status.code(),
        Some(1),
        "real uninstall MUST stop by default on truncated WAL even though main DB shows 0 active work"
    );
    assert!(sb.home_dir.join(".local/bin/patmat").exists());
    assert!(!gate_path.exists());

    let real_trunc_force = sb.run_cli(
        &["uninstall", "--continue-with-active-work", "--json"],
        None,
    );
    assert_eq!(
        real_trunc_force.status.code(),
        Some(0),
        "explicit --continue-with-active-work failed: stdout={} stderr={}",
        String::from_utf8_lossy(&real_trunc_force.stdout),
        String::from_utf8_lossy(&real_trunc_force.stderr)
    );
    let trunc_gate: QueueResumeGateRecord =
        serde_json::from_str(&fs::read_to_string(&gate_path).unwrap()).unwrap();
    assert!(trunc_gate.paused);
    assert_eq!(
        trunc_gate.max_paused_queue_seq, None,
        "incomplete truncated WAL MUST arm conservative full-pause gate (cutoff=None), NEVER stale main DB cutoff 1"
    );

    // 2. Snapshot size overflow (> 64 MiB WAL containing real WAL-only seq=2 at head):
    //    dry-run warns + incomplete; real uninstall stops by default; explicit force writes `cutoff=None`!
    let _ = fs::remove_file(&gate_path);
    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    fs::write(&db_path, &db_snap).unwrap();
    fs::write(&wal_path, &wal_snap).unwrap();
    let _ = fs::remove_file(&shm_path);
    {
        let f = fs::OpenOptions::new().write(true).open(&wal_path).unwrap();
        f.set_len(64 * 1024 * 1024 + 4096).unwrap();
    }

    let dry_over = sb.run_cli(&["uninstall", "--dry-run", "--json"], None);
    assert_eq!(dry_over.status.code(), Some(1));
    let dry_over_doc = parse_json_stdout(&dry_over);
    assert!(
        dry_over_doc["data"]["incomplete_checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ic| ic["check"] == "active_work_inventory"),
        "dry-run must report incomplete check on WAL size overflow: {dry_over_doc}"
    );
    assert!(
        dry_over_doc["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w
                .as_str()
                .is_some_and(|s| s.contains("exceeds in-memory snapshot limit"))),
        "dry-run warnings must surface snapshot overflow: {dry_over_doc}"
    );

    let real_over_stop = sb.run_cli(&["uninstall", "--json"], None);
    assert_eq!(
        real_over_stop.status.code(),
        Some(1),
        "real uninstall MUST stop by default on WAL snapshot overflow"
    );
    assert!(sb.home_dir.join(".local/bin/patmat").exists());

    let real_over_force = sb.run_cli(
        &["uninstall", "--continue-with-active-work", "--json"],
        None,
    );
    assert_eq!(real_over_force.status.code(), Some(0));
    let over_gate: QueueResumeGateRecord =
        serde_json::from_str(&fs::read_to_string(&gate_path).unwrap()).unwrap();
    assert!(over_gate.paused);
    assert_eq!(
        over_gate.max_paused_queue_seq, None,
        "WAL snapshot overflow MUST arm conservative full-pause gate (cutoff=None), NEVER stale main DB cutoff 1"
    );
}

#[test]
fn fix10_uninstall_reinstall_notification_cutoff_gate_and_empty_cutoff_pass_through() {
    use patmat_store::Store;

    // ------------------------------------------------------------------------
    // Part A: Non-empty pending notification cutoff (`max_paused_notification_seq = Some(N)`)
    // - Old pending notification (`seq <= N`) stays gated (0 host prompts) across
    //   uninstall -> reinstall -> daemon restart EVEN after requester draft clears!
    // - New notification (`seq > N`) created after restart delivers immediately WITHOUT confirm!
    // - `resume-queue --dry-run` previews `resumed_notification_count == 1` with 0 host prompts!
    // - `resume-queue --confirm` releases and delivers old notification EXACTLY ONCE!
    // ------------------------------------------------------------------------
    {
        let sb = Recovery46Sandbox::new();
        sb.add_herdr_agent("w1:p2", "req-a", "claude", "idle", "req-a-sess", "tab-2");
        sb.add_herdr_agent("w1:p3", "rep-a", "codex", "idle", "rep-a-sess", "tab-3");
        assert!(sb.run_cli(&["install", "--json"], None).status.success());
        sb.start_daemon();

        let old_ask = parse_json_stdout(&sb.run_herdr(
            "w1:p2",
            &["ask", "rep-a", "-s", "Old pending notif", "--json"],
            Some("Old ask before uninstall"),
        ));
        assert_eq!(old_ask["ok"], true, "old ask failed: {old_ask}");
        let old_ask_id = old_ask["data"]["id"].as_str().unwrap().to_string();

        // Hold `req-a` (`w1:p2`) with an unsent draft so reply notification stays `pending`.
        sb.set_herdr_screen(
            "w1:p2",
            Some("› draft holding old notification pending\n  ? for shortcuts\n"),
        );
        let old_rep = parse_json_stdout(&sb.run_herdr(
            "w1:p3",
            &["reply", &old_ask_id, "--json"],
            Some("Old reply deferred before uninstall"),
        ));
        assert_eq!(old_rep["ok"], true, "old reply failed: {old_rep}");
        assert_eq!(old_rep["data"]["notification"], "pending");
        assert_eq!(sb.deliveries_for_pane("w1:p2").len(), 0);

        let old_notif_seq: i64 = {
            let ro = Store::open_readonly(&sb.state_dir).unwrap();
            ro.connection()
                .query_row(
                    "SELECT seq FROM notification_jobs WHERE task_id = ?1 AND notification_kind = 'success' AND revision_seq = 1",
                    [&old_ask_id],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert!(old_notif_seq >= 1);

        // Uninstall with `--continue-with-active-work` -> captures `max_paused_notification_seq = Some(old_notif_seq)`.
        let un_out = sb.run_cli(
            &["uninstall", "--continue-with-active-work", "--json"],
            None,
        );
        assert_eq!(
            un_out.status.code(),
            Some(0),
            "uninstall --continue-with-active-work failed: stdout={} stderr={}",
            String::from_utf8_lossy(&un_out.stdout),
            String::from_utf8_lossy(&un_out.stderr)
        );
        let gate_path = sb.state_dir.join("queue-resume-gate.json");
        let gate: QueueResumeGateRecord =
            serde_json::from_str(&fs::read_to_string(&gate_path).unwrap()).unwrap();
        assert!(gate.paused);
        assert_eq!(gate.max_paused_notification_seq, Some(old_notif_seq));
        assert_eq!(gate.pending_notification_count, Some(1));

        // Clear draft BEFORE reinstall & restart so `w1:p2` is completely `idle` + empty screen!
        sb.set_herdr_screen("w1:p2", None);
        assert!(sb.run_cli(&["install", "--json"], None).status.success());
        sb.start_daemon_login_autostart("login-fix10-notif-gate-a");

        // Old notification (`seq <= old_notif_seq`) MUST stay gated (0 host prompts)!
        thread::sleep(Duration::from_millis(350));
        assert_eq!(
            sb.deliveries_for_pane("w1:p2")
                .iter()
                .filter(|d| d["text"].as_str().is_some_and(|t| t.contains(&old_ask_id)))
                .count(),
            0,
            "gated old pending notification MUST NOT auto-deliver after reinstall"
        );

        // New ask + reply AFTER cutoff (`seq > old_notif_seq`) MUST deliver immediately WITHOUT confirm!
        let new_ask = parse_json_stdout(&sb.run_herdr(
            "w1:p2",
            &["ask", "rep-a", "-s", "Post-reinstall new notif", "--json"],
            Some("New ask after reinstall"),
        ));
        assert_eq!(new_ask["ok"], true, "new ask failed: {new_ask}");
        let new_ask_id = new_ask["data"]["id"].as_str().unwrap().to_string();
        let new_rep = parse_json_stdout(&sb.run_herdr(
            "w1:p3",
            &["reply", &new_ask_id, "--json"],
            Some("New reply delivers without confirm"),
        ));
        assert_eq!(new_rep["ok"], true, "new reply failed: {new_rep}");
        assert_eq!(
            new_rep["data"]["notification"], "delivered",
            "new notification above cutoff MUST deliver immediately without confirm: {new_rep}"
        );
        assert_eq!(
            sb.deliveries_for_pane("w1:p2")
                .iter()
                .filter(|d| d["text"].as_str().is_some_and(|t| t.contains(&new_ask_id)))
                .count(),
            1
        );
        // Old notification STILL has 0 deliveries!
        assert_eq!(
            sb.deliveries_for_pane("w1:p2")
                .iter()
                .filter(|d| d["text"].as_str().is_some_and(|t| t.contains(&old_ask_id)))
                .count(),
            0
        );

        // Preview `resume-queue --dry-run` (CLI + raw daemon IPC) shows gate paused with 1 gated
        // notification and sends 0 host prompts!
        let preview = parse_json_stdout(
            &sb.run_cli(&["daemon", "resume-queue", "--dry-run", "--json"], None),
        );
        assert_eq!(
            preview["ok"], true,
            "resume-queue --dry-run failed: {preview}"
        );
        assert_eq!(preview["data"]["confirmed"], false);
        assert_eq!(preview["data"]["queue_resume_gate"]["paused"], true);
        let ipc_preview: Value = {
            use patmat_proto::{MAX_FRAME_BYTES, PROTO_VERSION, read_frame, write_frame};
            use std::io::BufWriter;
            use std::os::unix::net::UnixStream;
            let stream = UnixStream::connect(&sb.socket_path).unwrap();
            let mut r = BufReader::new(stream.try_clone().unwrap());
            let mut w = BufWriter::new(stream);
            let hello = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "hello",
                "params": {"proto": PROTO_VERSION, "client_version": "0.1.0", "client_kind": "cli"}
            });
            write_frame(&mut w, &serde_json::to_vec(&hello).unwrap()).unwrap();
            let _ = read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap();
            let req = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "daemon_resume_queue",
                "params": {"confirm": false}
            });
            write_frame(&mut w, &serde_json::to_vec(&req).unwrap()).unwrap();
            serde_json::from_slice(&read_frame(&mut r, MAX_FRAME_BYTES).unwrap().unwrap()).unwrap()
        };
        assert_eq!(
            ipc_preview["result"]["resumed_notification_count"], 1,
            "daemon_resume_queue preview must report 1 gated notification: {ipc_preview}"
        );
        assert_eq!(
            ipc_preview["result"]["resumed_notification_seqs"],
            json!([old_notif_seq])
        );
        thread::sleep(Duration::from_millis(220));
        assert_eq!(
            sb.deliveries_for_pane("w1:p2")
                .iter()
                .filter(|d| d["text"].as_str().is_some_and(|t| t.contains(&old_ask_id)))
                .count(),
            0,
            "resume-queue preview MUST NOT release gated notifications"
        );

        // Confirm `resume-queue --confirm` -> old notification drains and delivers EXACTLY ONCE!
        let confirm = parse_json_stdout(
            &sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None),
        );
        assert_eq!(
            confirm["ok"], true,
            "resume-queue --confirm failed: {confirm}"
        );
        assert_eq!(confirm["data"]["confirmed"], true);
        assert_eq!(confirm["data"]["queue_resume_gate"]["paused"], false);

        wait_until(
            Duration::from_secs(6),
            "old gated notification delivered after resume-queue --confirm",
            || {
                sb.deliveries_for_pane("w1:p2")
                    .iter()
                    .filter(|d| d["text"].as_str().is_some_and(|t| t.contains(&old_ask_id)))
                    .count()
                    == 1
            },
        );
        thread::sleep(Duration::from_millis(220));
        assert_eq!(
            sb.deliveries_for_pane("w1:p2")
                .iter()
                .filter(|d| d["text"].as_str().is_some_and(|t| t.contains(&old_ask_id)))
                .count(),
            1,
            "resumed old notification must deliver EXACTLY ONCE"
        );
    }

    // ------------------------------------------------------------------------
    // Part B: Confirmed empty notification cutoff (`max_paused_notification_seq = Some(0)`)
    // - Queue has 1 old queued task (`max_paused_queue_seq = Some(N)`), while notification_jobs is
    //   confirmed empty (`max_paused_notification_seq = Some(0)`, `pending_notification_count = Some(0)`).
    // - After uninstall -> reinstall -> restart: old queued task stays paused, while a brand-new
    //   notification delivers immediately WITHOUT requiring `resume-queue --confirm`!
    // ------------------------------------------------------------------------
    {
        let sb = Recovery46Sandbox::new();
        sb.add_herdr_agent("w1:p2", "req-b", "claude", "idle", "req-b-sess", "tab-2");
        sb.add_herdr_agent("w1:p3", "rep-b", "codex", "idle", "rep-b-sess", "tab-3");
        sb.add_herdr_agent(
            "w1:p4",
            "busy-b",
            "claude",
            "working",
            "busy-b-sess",
            "tab-4",
        );
        assert!(sb.run_cli(&["install", "--json"], None).status.success());
        sb.start_daemon();

        // Enqueue 1 old queued ask targeting busy `w1:p4` (0 notifications in DB!).
        let q_old = parse_json_stdout(&sb.run_herdr(
            "w1:p2",
            &["ask", "busy-b", "-s", "Queued before uninstall", "--json"],
            Some("Old queued task"),
        ));
        assert_eq!(q_old["ok"], true, "queued ask failed: {q_old}");
        assert_eq!(q_old["data"]["delivery"], "queued");

        let un_out = sb.run_cli(
            &["uninstall", "--continue-with-active-work", "--json"],
            None,
        );
        assert_eq!(un_out.status.code(), Some(0));
        let gate: QueueResumeGateRecord = serde_json::from_str(
            &fs::read_to_string(sb.state_dir.join("queue-resume-gate.json")).unwrap(),
        )
        .unwrap();
        assert!(gate.paused);
        assert!(gate.max_paused_queue_seq.unwrap_or(0) >= 1);
        assert_eq!(
            gate.max_paused_notification_seq,
            Some(0),
            "empty notification_jobs must arm confirmed-empty cutoff Some(0): {gate:?}"
        );
        assert_eq!(gate.pending_notification_count, Some(0));

        // Make `busy-b` idle, reinstall, and start daemon via login-autostart.
        sb.set_herdr_agent_status("w1:p4", "idle");
        assert!(sb.run_cli(&["install", "--json"], None).status.success());
        sb.start_daemon_login_autostart("login-fix10-notif-gate-b");

        // Old queued task to `busy-b` stays gated (0 deliveries)!
        thread::sleep(Duration::from_millis(250));
        assert_eq!(sb.deliveries_for_pane("w1:p4").len(), 0);

        // New ask + reply between `req-b` and `rep-b` has `notification_jobs.seq = 1 > 0` ->
        // delivers immediately WITHOUT needing `resume-queue --confirm`!
        let fresh_ask = parse_json_stdout(&sb.run_herdr(
            "w1:p2",
            &[
                "ask",
                "rep-b",
                "-s",
                "Fresh after empty notif cutoff",
                "--json",
            ],
            Some("Fresh ask"),
        ));
        assert_eq!(fresh_ask["ok"], true, "fresh ask failed: {fresh_ask}");
        let fresh_ask_id = fresh_ask["data"]["id"].as_str().unwrap().to_string();
        let fresh_rep = parse_json_stdout(&sb.run_herdr(
            "w1:p3",
            &["reply", &fresh_ask_id, "--json"],
            Some("Fresh reply passes empty cutoff"),
        ));
        assert_eq!(fresh_rep["ok"], true, "fresh reply failed: {fresh_rep}");
        assert_eq!(
            fresh_rep["data"]["notification"], "delivered",
            "new notification after confirmed empty cutoff Some(0) MUST deliver without confirm: {fresh_rep}"
        );
        assert_eq!(
            sb.deliveries_for_pane("w1:p2")
                .iter()
                .filter(|d| d["text"]
                    .as_str()
                    .is_some_and(|t| t.contains(&fresh_ask_id)))
                .count(),
            1
        );
        // Meanwhile old queued task to `busy-b` STILL remained paused!
        assert_eq!(sb.deliveries_for_pane("w1:p4").len(), 0);
    }
}

// ----------------------------------------------------------------------------
// FIX-29: three-state (`missing` / `loaded` / `load_failed`) queue-resume-gate diagnostics and
// notification-aware `resume-queue` reporting, exercised through the real CLI.
// ----------------------------------------------------------------------------

fn fix29_gate_doc(fields: Value) -> String {
    let mut doc = json!({
        "schema_version": 1,
        "paused": true,
        "reason": "uninstall_preserved_data",
        "paused_at_ms": 1_700_000_000_000_i64,
        "requires_user_confirmation": true,
        "unknown_deliveries_remain_isolated": true,
        "pending_snapshot": {
            "running_count": 0,
            "queued_count": 0,
            "delivery_unknown_count": 0,
            "source": "fix29"
        }
    });
    for (k, v) in fields.as_object().unwrap() {
        doc[k] = v.clone();
    }
    doc.to_string()
}

fn fix29_write_gate(path: &Path, raw: &str, mode: u32) {
    if fs::symlink_metadata(path).is_ok() {
        fs::remove_file(path).unwrap();
    }
    fs::write(path, raw).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn fix29_out_text(out: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[derive(Clone, Copy, Debug)]
enum Fix29Expect {
    NotPaused(&'static str),
    Paused,
    LoadFailed(&'static str),
}

#[test]
fn fix29_offline_three_state_gate_cli_diagnostics_zero_write_zero_daemon_start() {
    let sb = Recovery46Sandbox::new();
    let gate_path = sb.state_dir.join("queue-resume-gate.json");
    let symlink_target = sb.state_dir.join("fix29-symlink-target.json");
    let is_root = unsafe { libc::geteuid() } == 0;

    type Setup = Box<dyn Fn(&Path)>;
    let mut cases: Vec<(&str, Setup, Fix29Expect)> = vec![
        (
            "missing",
            Box::new(|p: &Path| {
                if fs::symlink_metadata(p).is_ok() {
                    fs::remove_file(p).unwrap();
                }
            }),
            Fix29Expect::NotPaused("missing"),
        ),
        (
            "dual_zero",
            Box::new(|p: &Path| {
                fix29_write_gate(
                    p,
                    &fix29_gate_doc(json!({
                        "max_paused_queue_seq": 0,
                        "max_paused_notification_seq": 0,
                        "pending_notification_count": 0
                    })),
                    0o600,
                )
            }),
            Fix29Expect::NotPaused("loaded"),
        ),
        (
            "one_sided_queue_nonzero",
            Box::new(|p: &Path| {
                fix29_write_gate(
                    p,
                    &fix29_gate_doc(json!({
                        "max_paused_queue_seq": 7,
                        "max_paused_notification_seq": 0,
                        "pending_notification_count": 0
                    })),
                    0o600,
                )
            }),
            Fix29Expect::Paused,
        ),
        (
            "notification_only_pause",
            Box::new(|p: &Path| {
                fix29_write_gate(
                    p,
                    &fix29_gate_doc(json!({
                        "max_paused_queue_seq": 0,
                        "max_paused_notification_seq": 5,
                        "pending_notification_count": 1
                    })),
                    0o600,
                )
            }),
            Fix29Expect::Paused,
        ),
        (
            "legacy_missing_notification_cutoff",
            Box::new(|p: &Path| {
                fix29_write_gate(
                    p,
                    &fix29_gate_doc(json!({ "max_paused_queue_seq": 0 })),
                    0o600,
                )
            }),
            Fix29Expect::Paused,
        ),
        (
            "corrupt_json",
            Box::new(|p: &Path| fix29_write_gate(p, "{corrupt json", 0o600)),
            Fix29Expect::LoadFailed("invalid JSON"),
        ),
        (
            "negative_queue_cutoff",
            Box::new(|p: &Path| {
                fix29_write_gate(
                    p,
                    &fix29_gate_doc(json!({
                        "max_paused_queue_seq": -1,
                        "max_paused_notification_seq": 0
                    })),
                    0o600,
                )
            }),
            Fix29Expect::LoadFailed("non-negative"),
        ),
        (
            "negative_notification_cutoff",
            Box::new(|p: &Path| {
                fix29_write_gate(
                    p,
                    &fix29_gate_doc(json!({
                        "max_paused_queue_seq": 0,
                        "max_paused_notification_seq": -3
                    })),
                    0o600,
                )
            }),
            Fix29Expect::LoadFailed("non-negative"),
        ),
        (
            "oversized",
            Box::new(|p: &Path| fix29_write_gate(p, &"x".repeat(256 * 1024 + 64), 0o600)),
            Fix29Expect::LoadFailed("exceeds max size"),
        ),
        (
            "symlink",
            Box::new({
                let target = symlink_target.clone();
                move |p: &Path| {
                    fix29_write_gate(
                        &target,
                        &fix29_gate_doc(json!({
                            "max_paused_queue_seq": 0,
                            "max_paused_notification_seq": 0,
                            "pending_notification_count": 0
                        })),
                        0o600,
                    );
                    if fs::symlink_metadata(p).is_ok() {
                        fs::remove_file(p).unwrap();
                    }
                    std::os::unix::fs::symlink(&target, p).unwrap();
                }
            }),
            Fix29Expect::LoadFailed("symlink"),
        ),
    ];
    if !is_root {
        cases.push((
            "bad_permissions_unreadable",
            Box::new(|p: &Path| {
                fix29_write_gate(
                    p,
                    &fix29_gate_doc(json!({
                        "max_paused_queue_seq": 0,
                        "max_paused_notification_seq": 0,
                        "pending_notification_count": 0
                    })),
                    0o000,
                )
            }),
            Fix29Expect::LoadFailed("failed to read"),
        ));
    }

    for (name, setup, expect) in &cases {
        setup(&gate_path);
        let before = snapshot_tree(&sb.state_dir);
        let ctx = |what: &str, out: &Output| {
            let (o, e) = fix29_out_text(out);
            format!(
                "[{name}] {what}: status={:?}\nstdout={o}\nstderr={e}",
                out.status.code()
            )
        };
        let (want_paused, want_state) = match expect {
            Fix29Expect::NotPaused(state) => (false, *state),
            Fix29Expect::Paused => (true, "loaded"),
            Fix29Expect::LoadFailed(_) => (true, "load_failed"),
        };

        // 1. `daemon status --json` preserves the stopped exit-code convention (4) for every state.
        let st = sb.run_cli(&["daemon", "status", "--json"], None);
        assert_eq!(st.status.code(), Some(4), "{}", ctx("status --json", &st));
        let st_doc = parse_json_stdout(&st);
        assert_eq!(st_doc["data"]["state"], "stopped", "{}", ctx("status", &st));
        assert_eq!(
            st_doc["data"]["queue_paused_pending_confirm"],
            want_paused,
            "{}",
            ctx("status paused", &st)
        );
        assert_eq!(
            st_doc["data"]["queue_resume_gate_state"],
            want_state,
            "{}",
            ctx("status gate state", &st)
        );
        let guidance = st_doc["data"]["repair_guidance"].to_string();
        match expect {
            Fix29Expect::LoadFailed(needle) => {
                let gate_err = st_doc["data"]["queue_resume_gate_error"]
                    .as_str()
                    .unwrap_or_default();
                assert!(gate_err.contains(needle), "{}", ctx("status error", &st));
                assert!(
                    guidance.contains("fail-closed") && guidance.contains("queue-resume-gate.json"),
                    "{}",
                    ctx("status remediation", &st)
                );
            }
            Fix29Expect::Paused => {
                assert!(st_doc["data"]["queue_resume_gate_error"].is_null());
                assert!(guidance.contains("resume-queue --dry-run"));
            }
            Fix29Expect::NotPaused(_) => {
                assert!(st_doc["data"]["queue_resume_gate_error"].is_null());
                assert!(
                    !guidance.contains("resume-queue"),
                    "{}",
                    ctx("status guidance", &st)
                );
            }
        }

        // 2. Human `daemon status`.
        let st_txt = sb.run_cli(&["daemon", "status"], None);
        assert_eq!(st_txt.status.code(), Some(4), "{}", ctx("status", &st_txt));
        let (st_out, _) = fix29_out_text(&st_txt);
        match expect {
            Fix29Expect::LoadFailed(needle) => {
                assert!(
                    st_out.contains("queue resume gate: paused (fail-closed")
                        && st_out.contains(needle),
                    "{}",
                    ctx("status text", &st_txt)
                );
            }
            Fix29Expect::Paused => assert!(st_out.contains("queue resume gate: paused")),
            Fix29Expect::NotPaused(_) => assert!(
                !st_out.contains("queue resume gate"),
                "{}",
                ctx("status text", &st_txt)
            ),
        }

        // 3. `resume-queue --dry-run --json` and bare `resume-queue --json` (offline).
        for (label, args, bare) in [
            (
                "dry-run",
                &["daemon", "resume-queue", "--dry-run", "--json"][..],
                false,
            ),
            ("bare", &["daemon", "resume-queue", "--json"][..], true),
        ] {
            let out = sb.run_cli(args, None);
            let (o, _) = fix29_out_text(&out);
            let doc = parse_json_stdout(&out);
            match expect {
                Fix29Expect::LoadFailed(needle) => {
                    assert_eq!(out.status.code(), Some(4), "{}", ctx(label, &out));
                    assert_eq!(doc["ok"], false);
                    assert_eq!(doc["error"]["code"], "daemon_unavailable");
                    assert!(doc["error"]["message"].as_str().unwrap().contains(needle));
                    assert!(
                        doc["error"]["next_step"]
                            .as_str()
                            .is_some_and(|s| s.contains("fail-closed")),
                        "{}",
                        ctx(label, &out)
                    );
                    assert_eq!(doc["data"]["paused"], true);
                    assert_eq!(doc["data"]["eligibility"], "unknown");
                    assert_eq!(doc["data"]["queue_resume_gate_state"], "load_failed");
                    assert!(
                        !o.contains("already_resumed"),
                        "load_failed gate MUST NEVER emit already_resumed: {}",
                        ctx(label, &out)
                    );
                    assert!(!o.contains("resumed_queued_count"));
                }
                Fix29Expect::Paused => {
                    if bare {
                        assert_eq!(out.status.code(), Some(2), "{}", ctx(label, &out));
                        assert_eq!(doc["ok"], false);
                        assert_eq!(doc["error"]["code"], "invalid_argument");
                    } else {
                        assert_eq!(out.status.code(), Some(0), "{}", ctx(label, &out));
                        assert_eq!(doc["ok"], true);
                    }
                    assert_eq!(doc["data"]["already_resumed"], false);
                    assert_eq!(doc["data"]["paused"], true);
                    assert_eq!(doc["data"]["source"], "offline_readonly");
                    assert_eq!(doc["data"]["eligibility"], "verified");
                    assert_eq!(doc["data"]["historical_snapshot"]["available"], true);
                    // No SQLite store exists: verified-absent DB -> truthful zero eligibility.
                    assert_eq!(doc["data"]["live_eligibility"]["resumed_queued_count"], 0);
                    assert_eq!(
                        doc["data"]["live_eligibility"]["resumed_notification_count"],
                        0
                    );
                    assert_eq!(doc["data"]["isolated_delivery_unknown"]["count"], 0);
                }
                Fix29Expect::NotPaused(state) => {
                    assert_eq!(out.status.code(), Some(0), "{}", ctx(label, &out));
                    assert_eq!(doc["ok"], true);
                    assert_eq!(doc["data"]["already_resumed"], true);
                    assert_eq!(doc["data"]["paused"], false);
                    assert_eq!(doc["data"]["queue_resume_gate_state"], *state);
                }
            }
        }

        // 4. Human `resume-queue --dry-run` and bare `resume-queue`.
        for args in [
            &["daemon", "resume-queue", "--dry-run"][..],
            &["daemon", "resume-queue"][..],
        ] {
            let out = sb.run_cli(args, None);
            let (o, e) = fix29_out_text(&out);
            match expect {
                Fix29Expect::LoadFailed(needle) => {
                    assert_eq!(out.status.code(), Some(4), "{}", ctx("text", &out));
                    assert!(!o.contains("not paused"), "{}", ctx("text", &out));
                    assert!(o.contains("eligibility unknown"), "{}", ctx("text", &out));
                    assert!(
                        e.contains("failed to load") && e.contains(needle),
                        "{}",
                        ctx("text", &out)
                    );
                }
                Fix29Expect::Paused => {
                    assert!(o.contains("historical snapshot (captured when gate was armed)"));
                    assert!(o.contains("live eligibility (this run)"));
                    assert!(o.contains("isolated delivery_unknown: 0"));
                }
                Fix29Expect::NotPaused(_) => {
                    assert_eq!(out.status.code(), Some(0), "{}", ctx("text", &out));
                    assert!(o.contains("Queue resume gate is not paused"));
                }
            }
        }

        // 5. Passive `doctor --no-start --json` reports the same three-state diagnosis.
        let dr = sb.run_cli(&["doctor", "--no-start", "--json"], None);
        let dr_doc = parse_json_stdout(&dr);
        let gate_checks: Vec<&Value> = dr_doc["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["component"] == "queue_resume_gate")
            .collect();
        match expect {
            Fix29Expect::LoadFailed(needle) => {
                assert_eq!(gate_checks.len(), 1, "{}", ctx("doctor", &dr));
                assert_eq!(gate_checks[0]["status"], "fail");
                assert_eq!(gate_checks[0]["code"], "queue_resume_gate_load_failed");
                assert!(gate_checks[0]["message"].as_str().unwrap().contains(needle));
                assert!(
                    gate_checks[0]["next_step"]
                        .as_str()
                        .is_some_and(|s| s.contains("fail-closed"))
                );
                assert_eq!(dr.status.code(), Some(1), "{}", ctx("doctor", &dr));
            }
            Fix29Expect::Paused => {
                assert_eq!(gate_checks.len(), 1, "{}", ctx("doctor", &dr));
                assert_eq!(gate_checks[0]["status"], "warn");
                assert_eq!(gate_checks[0]["code"], "queue_paused_pending_confirm");
            }
            Fix29Expect::NotPaused(_) => {
                assert!(gate_checks.is_empty(), "{}", ctx("doctor", &dr));
            }
        }

        // 6. Zero writes and zero daemon start across every offline read-only command.
        assert_eq!(
            snapshot_tree(&sb.state_dir),
            before,
            "[{name}] offline status/resume-queue/doctor MUST perform zero writes"
        );
        assert!(
            !sb.socket_path.exists(),
            "[{name}] offline read-only commands MUST NOT start the daemon"
        );
        assert!(!sb.state_dir.join("state.sqlite3-shm").exists());
    }

    // 7. `--confirm` on a load-failed gate refuses BEFORE connecting/auto-starting the daemon.
    fix29_write_gate(&gate_path, "{corrupt json", 0o600);
    let before = snapshot_tree(&sb.state_dir);
    let conf = sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None);
    let (conf_out, _) = fix29_out_text(&conf);
    assert_eq!(conf.status.code(), Some(4), "stdout={conf_out}");
    let conf_doc = parse_json_stdout(&conf);
    assert_eq!(conf_doc["ok"], false);
    assert_eq!(conf_doc["data"]["queue_resume_gate_state"], "load_failed");
    assert!(!conf_out.contains("already_resumed"));
    assert!(
        !sb.socket_path.exists(),
        "confirm on corrupt gate MUST NOT start daemon"
    );
    assert_eq!(snapshot_tree(&sb.state_dir), before);
}

fn fix29_strip_source(mut doc: Value) -> Value {
    if let Some(obj) = doc["data"].as_object_mut() {
        obj.remove("source");
    }
    doc
}

#[test]
fn fix29_online_offline_cli_consistency_notification_counts_persist_failure_and_duplicate_confirm()
{
    use patmat_store::Store;

    let sb = Recovery46Sandbox::new();
    sb.add_herdr_agent("w1:p2", "req-c", "claude", "idle", "req-c-sess", "tab-2");
    sb.add_herdr_agent("w1:p3", "rep-c", "codex", "idle", "rep-c-sess", "tab-3");
    sb.add_herdr_agent(
        "w1:p4",
        "busy-c",
        "claude",
        "working",
        "busy-c-sess",
        "tab-4",
    );
    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    sb.start_daemon();

    // Old pending notification (req-c holds an unsent draft) + old queued ask to busy target.
    let old_ask = parse_json_stdout(&sb.run_herdr(
        "w1:p2",
        &["ask", "rep-c", "-s", "Old pending notif", "--json"],
        Some("Old ask before uninstall"),
    ));
    assert_eq!(old_ask["ok"], true, "old ask failed: {old_ask}");
    let old_ask_id = old_ask["data"]["id"].as_str().unwrap().to_string();
    sb.set_herdr_screen(
        "w1:p2",
        Some("› draft holding old notification pending\n  ? for shortcuts\n"),
    );
    let old_rep = parse_json_stdout(&sb.run_herdr(
        "w1:p3",
        &["reply", &old_ask_id, "--json"],
        Some("Old reply deferred before uninstall"),
    ));
    assert_eq!(old_rep["data"]["notification"], "pending", "{old_rep}");
    let queued = parse_json_stdout(&sb.run_herdr(
        "w1:p3",
        &["ask", "busy-c", "-s", "Queued before uninstall", "--json"],
        Some("Old queued task"),
    ));
    assert_eq!(queued["data"]["delivery"], "queued", "{queued}");
    let queued_id = queued["data"]["id"].as_str().unwrap().to_string();
    let old_notif_seq: i64 = {
        let ro = Store::open_readonly(&sb.state_dir).unwrap();
        ro.connection()
            .query_row(
                "SELECT seq FROM notification_jobs WHERE task_id = ?1 AND notification_kind = 'success' AND revision_seq = 1",
                [&old_ask_id],
                |r| r.get(0),
            )
            .unwrap()
    };

    let un_out = sb.run_cli(
        &["uninstall", "--continue-with-active-work", "--json"],
        None,
    );
    assert_eq!(
        un_out.status.code(),
        Some(0),
        "{:?}",
        fix29_out_text(&un_out)
    );
    assert!(sb.run_cli(&["install", "--json"], None).status.success());
    sb.stop_daemon_gracefully();
    assert_eq!(
        sb.run_cli(&["daemon", "status", "--json"], None)
            .status
            .code(),
        Some(4),
        "daemon must be stopped before offline checks"
    );

    // ---- Offline (daemon stopped): strictly read-only preview + zero writes / zero start.
    let before = snapshot_tree(&sb.state_dir);
    let off_json_out = sb.run_cli(&["daemon", "resume-queue", "--dry-run", "--json"], None);
    assert_eq!(
        off_json_out.status.code(),
        Some(0),
        "{:?}",
        fix29_out_text(&off_json_out)
    );
    let off_json = parse_json_stdout(&off_json_out);
    let off_txt = sb.run_cli(&["daemon", "resume-queue", "--dry-run"], None);
    assert_eq!(off_txt.status.code(), Some(0));
    let off_bare = sb.run_cli(&["daemon", "resume-queue", "--json"], None);
    assert_eq!(
        off_bare.status.code(),
        Some(2),
        "{:?}",
        fix29_out_text(&off_bare)
    );
    let off_status = sb.run_cli(&["daemon", "status", "--json"], None);
    assert_eq!(off_status.status.code(), Some(4));
    assert_eq!(
        parse_json_stdout(&off_status)["data"]["queue_paused_pending_confirm"],
        true
    );
    let _ = sb.run_cli(&["doctor", "--no-start", "--json"], None);
    assert_eq!(
        snapshot_tree(&sb.state_dir),
        before,
        "offline dry-run/bare/status/doctor MUST perform zero writes"
    );
    assert!(
        !sb.socket_path.exists(),
        "offline commands MUST NOT start daemon"
    );
    assert!(!sb.state_dir.join("state.sqlite3-shm").exists());

    let d = &off_json["data"];
    assert_eq!(d["source"], "offline_readonly");
    assert_eq!(d["paused"], true);
    assert_eq!(d["already_resumed"], false);
    assert_eq!(d["queue_resume_gate_state"], "loaded");
    assert_eq!(d["historical_snapshot"]["pending_notification_count"], 1);
    assert_eq!(
        d["historical_snapshot"]["max_paused_notification_seq"],
        old_notif_seq
    );
    assert!(d["historical_snapshot"]["queued_count"].as_u64().unwrap() >= 1);
    assert_eq!(d["live_eligibility"]["resumed_queued_count"], 1, "{d}");
    assert_eq!(
        d["live_eligibility"]["resumed_queued_ids"],
        json!([queued_id])
    );
    assert_eq!(
        d["live_eligibility"]["resumed_notification_count"], 1,
        "{d}"
    );
    assert_eq!(
        d["live_eligibility"]["resumed_notification_seqs"],
        json!([old_notif_seq])
    );
    assert_eq!(d["resumed_notification_count"], 1);
    assert_eq!(d["isolated_delivery_unknown"]["count"], 0);
    let (off_txt_out, _) = fix29_out_text(&off_txt);
    assert!(
        off_txt_out.contains("eligible_notifications=1"),
        "{off_txt_out}"
    );
    assert!(
        off_txt_out.contains("pending_notifications=1"),
        "{off_txt_out}"
    );
    assert!(
        off_txt_out.contains(&format!("notification seqs   : {old_notif_seq}")),
        "{off_txt_out}"
    );

    // ---- Online (daemon running): identical CLI JSON (minus `source`) and identical text.
    sb.start_daemon();
    thread::sleep(Duration::from_millis(250));
    let on_json_out = sb.run_cli(&["daemon", "resume-queue", "--dry-run", "--json"], None);
    assert_eq!(on_json_out.status.code(), Some(0));
    let on_json = parse_json_stdout(&on_json_out);
    assert_eq!(on_json["data"]["source"], "daemon");
    assert_eq!(
        fix29_strip_source(on_json.clone()),
        fix29_strip_source(off_json.clone()),
        "online vs offline resume-queue --dry-run --json MUST match"
    );
    let on_txt = sb.run_cli(&["daemon", "resume-queue", "--dry-run"], None);
    assert_eq!(
        fix29_out_text(&on_txt).0,
        off_txt_out,
        "online vs offline resume-queue --dry-run text MUST match"
    );
    let on_bare = sb.run_cli(&["daemon", "resume-queue", "--json"], None);
    assert_eq!(on_bare.status.code(), Some(2));
    assert_eq!(
        fix29_strip_source(parse_json_stdout(&on_bare)),
        fix29_strip_source(parse_json_stdout(&off_bare)),
        "online vs offline bare resume-queue MUST match"
    );

    // ---- Confirm persistence failure: gate write fails -> non-zero, never already_resumed.
    if unsafe { libc::geteuid() } != 0 {
        fs::set_permissions(&sb.state_dir, Permissions::from_mode(0o500)).unwrap();
        let fail = sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None);
        fs::set_permissions(&sb.state_dir, Permissions::from_mode(0o700)).unwrap();
        let (fail_out, fail_err) = fix29_out_text(&fail);
        assert_ne!(
            fail.status.code(),
            Some(0),
            "confirm MUST fail when the confirmed gate cannot be persisted: stdout={fail_out} stderr={fail_err}"
        );
        let fail_doc = parse_json_stdout(&fail);
        assert_eq!(fail_doc["ok"], false);
        let fail_next = fail_doc["error"]["next_step"].as_str().unwrap_or_default();
        assert!(
            fail_next.contains("could not be persisted") && !fail_next.contains("unreadable"),
            "persist failure MUST get persistence remediation, not load remediation: {fail_out}"
        );
        assert!(!fail_out.contains("already_resumed"));
        let st = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
        assert_eq!(
            st["data"]["queue_paused_pending_confirm"], true,
            "gate MUST stay paused after a failed confirm persist"
        );
        let gate: QueueResumeGateRecord = serde_json::from_str(
            &fs::read_to_string(sb.state_dir.join("queue-resume-gate.json")).unwrap(),
        )
        .unwrap();
        assert!(gate.paused);
    }

    // ---- Successful confirm, then duplicate confirm (idempotent `already_resumed`).
    let conf = sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None);
    assert_eq!(conf.status.code(), Some(0), "{:?}", fix29_out_text(&conf));
    let conf_doc = parse_json_stdout(&conf);
    assert_eq!(conf_doc["data"]["confirmed"], true);
    assert_eq!(conf_doc["data"]["already_resumed"], false);
    assert_eq!(conf_doc["data"]["paused"], false);
    assert_eq!(conf_doc["data"]["queue_resume_gate"]["paused"], false);
    assert_eq!(
        conf_doc["data"]["historical_snapshot"]["pending_notification_count"],
        1
    );
    assert!(conf_doc["data"]["live_eligibility"].is_object());

    let dup = sb.run_cli(&["daemon", "resume-queue", "--confirm", "--json"], None);
    assert_eq!(dup.status.code(), Some(0));
    let dup_doc = parse_json_stdout(&dup);
    assert_eq!(dup_doc["data"]["already_resumed"], true);
    assert_eq!(
        dup_doc["data"]["live_eligibility"]["resumed_queued_count"],
        0
    );
    assert_eq!(
        dup_doc["data"]["live_eligibility"]["resumed_notification_count"],
        0
    );
    let dup_txt = sb.run_cli(&["daemon", "resume-queue", "--confirm"], None);
    assert_eq!(dup_txt.status.code(), Some(0));
    assert!(
        fix29_out_text(&dup_txt)
            .0
            .contains("Queue resume gate was already confirmed")
    );

    // ---- Online vs offline consistency for a load-failed gate.
    sb.stop_daemon_gracefully();
    let gate_path = sb.state_dir.join("queue-resume-gate.json");
    fix29_write_gate(&gate_path, "{corrupt json", 0o600);
    let off_fail = sb.run_cli(&["daemon", "resume-queue", "--dry-run", "--json"], None);
    assert_eq!(off_fail.status.code(), Some(4));
    let off_fail_doc = parse_json_stdout(&off_fail);
    sb.start_daemon();
    let on_fail = sb.run_cli(&["daemon", "resume-queue", "--dry-run", "--json"], None);
    let (on_fail_out, _) = fix29_out_text(&on_fail);
    assert_eq!(on_fail.status.code(), Some(4), "{on_fail_out}");
    let on_fail_doc = parse_json_stdout(&on_fail);
    assert_eq!(on_fail_doc["ok"], false);
    assert_eq!(on_fail_doc["error"]["code"], off_fail_doc["error"]["code"]);
    assert!(
        on_fail_doc["error"]["next_step"]
            .as_str()
            .is_some_and(|s| s.contains("fail-closed")),
        "{on_fail_out}"
    );
    assert!(!on_fail_out.contains("already_resumed"));
    let on_status = parse_json_stdout(&sb.run_cli(&["daemon", "status", "--json"], None));
    assert_eq!(on_status["data"]["queue_paused_pending_confirm"], true);
    assert_eq!(on_status["data"]["queue_resume_gate_state"], "load_failed");
}
