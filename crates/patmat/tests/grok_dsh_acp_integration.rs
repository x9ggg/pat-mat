//! End-to-end Rust daemon, CLI, and MCP integration tests for Phase 3 Issue #45
//! (`[42] Grok 结果回收与 DeepSeek ACP 正式执行`; ADR 0007 / ADR 0008 / ADR 0009).
//!
//! Zero paid LLM calls and zero mutations to real `~/.grok`, `~/.dsh`, or live hosts.
//! Uses isolated temp directories (`GROK_HOME`, `PATMAT_STATE_DIR`, `PATMAT_SOCKET`, temp `HOME`),
//! the real compiled `patmat-rs` binary (daemon + `dsh-bridge` + CLI + MCP), stateful mock `herdr`
//! & `hc` hosts with a strict pane-input write spy (`pane_writes.log`), and the real Node.js
//! `tests/fixtures/dsh/fake_acp_peer.mjs` ACP peer (which spawns real `patmat-rs mcp`).
//!
//! 1. `grok_management_dispatch_outcomes_and_format_specific_failures` (AC1):
//!    - Explicit `ask` and `manage ask` (`ask_agent`) NEVER auto-complete; explicit `reply` works.
//!    - Management `send_message` matches real `grok 1.0.112` `sessions/<sid>/chat_history.jsonl`
//!      by instance, `input_marker`, turn boundary, and `baseline_offset`; excludes stale Turn 0,
//!      adjacent same-dir sessions, `subagents/` nested logs, bootstrap `<user_info>`/`<system-reminder>`,
//!      reasoning, `tool_result`, `backend_tool_call`, and interim `tool_calls` narration; keeps
//!      pending nested tasks (`updates.jsonl` + `resume_status.json`) in progress until resumed.
//!    - Verifies `final_answer`, `clarification`, `no_output`, `failed`, `interrupted`, real source
//!      (`grok_chat_history_jsonl`), and elapsed time.
//!    - Verifies sanitized failure fixtures -> `unmatched` (NEVER backfills stale text, explicit
//!      `reply` stays open): same-dir multi-instance ambiguity, file truncation below baseline,
//!      duplicate trailing assistant entry, and schema/format drift.
//! 2. `grok_parent_child_continuous_turns_reconciliation_and_notifications` (AC1):
//!    - `spawn grok --prompt` (Turn 1) and continuous `ask <grok-child>` (Turns 2–5).
//!    - Early initiator pull/wait suppresses unstarted success notification (`0` pushes), bystander
//!      queries do NOT consume parent notification (`1` push), clarification notifies, and late
//!      explicit `reply` reconciliation works in BOTH arrival orders (differing correction preserves
//!      discrepancy trace without harming Turn N+1 or double-advancing).
//! 3. `dsh_formal_dual_role_herdr_and_hc_full_lifecycle_acp_only` (AC1 + AC2 + AC4):
//!    - Formal independent Main Agent (`manage start --kind dsh`) AND formal parent Sub-Agent
//!      (`spawn dsh`) across BOTH `herdr` AND `hc` (ZERO selftest substitution!).
//!    - Real launch, identity (`manage list`), `send_message` / `ask` / explicit `reply`,
//!      follow-up turns, `rename_agent`, `steer` (`awaiting_reply` succeeds via ACP; `working`
//!      reports truthful single-in-flight `unsupported`), approval block (`peek`/`peek_agent`,
//!      ZERO auto-approval!), authorized `answer`/`answer_dialog`, `interrupt_agent`/`stop` via ACP
//!      `session/cancel` preserving session, auto-result outcomes (`final_answer`, `clarification`,
//!      `no_output`, `failed`) + late reply reconciliation, verified `dismiss` cleanup,
//!      AND replacement-instance protection (never kills/closes a replaced pane/terminal!).
//!    - Strictly enforces `pane_writes.log == 0` (ZERO pane text/key injections or `read_screen`),
//!      per-instance `0700` `dsh_home`, real `$HOME/.dsh` untouched, and zero leaked API keys/bodies
//!      in `exec-handles/*.json` or SQLite.
//! 4. `dsh_cross_restart_reattach_completed_blocked_and_continuity_gaps_herdr_and_hc` (AC3 + AC4):
//!    - Separates `dsh` execution lifecycle from Daemon lifecycle across real manual `daemon stop`
//!      and fresh `daemon run` restarts on BOTH `herdr` AND `hc`, BOTH `IndependentMainAgent` AND
//!      `ManagedSubAgent`!
//!    - Proves `CompletedWhileDetached` AND `BlockedWhileDetached`: original `dsh_pid` &
//!      `wrapper_pid` survive `daemon stop`, reattach verifies original PID/process, `acp_session_id`,
//!      and turn/input continuity, auto-result / pending approval resumes cleanly, and `FAKE_ACP_LOG`
//!      proves **EXACT 1 `prompt_received`** (single deliverer, zero re-dispatch).
//!    - Proves explicit `ContinuityGap` with `allow_silent_redispatch == false` (never recreates or
//!      re-dispatches, and cleanup leaves replacement instances untouched) for: tampered
//!      `acp_session_id`, wrong `active_request_id` binding, replaced host terminal, and killed
//!      original `dsh` process.

#![cfg(feature = "test-support")]

use std::cell::RefCell;
use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use patmat_core::evidence::ManagedTurnState;
use patmat_core::results::{AutoResultKind, ResultAvailability, ResultSource};
use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

const GROK_MAIN_SID: &str = "11111111-9999-4444-8888-111111111111";
const GROK_ADJ_SID: &str = "22222222-9999-4444-8888-222222222222";
const GROK_CHILD_SID: &str = "33333333-9999-4444-8888-333333333333";
const GROK_TRUNC_SID: &str = "55555555-9999-4444-8888-555555555555";
const GROK_DUP_SID: &str = "66666666-9999-4444-8888-666666666666";
const GROK_DRIFT_SID: &str = "77777777-9999-4444-8888-777777777777";
const GROK_AMBIG_A_SID: &str = "88888888-9999-4444-8888-aaaaaaaaaaaa";
const GROK_AMBIG_B_SID: &str = "88888888-9999-4444-8888-bbbbbbbbbbbb";

const DSH_SECRET_CANARY: &str = "sk-patmat-issue45-secret-canary-do-not-persist";

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
}

fn fixture_peer_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("dsh")
        .join("fake_acp_peer.mjs")
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn run_with_stdin(mut cmd: Command, stdin_body: Option<&str>) -> Output {
    if let Some(body) = stdin_body {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(body.as_bytes()).unwrap();
        }
        child.wait_with_output().unwrap()
    } else {
        cmd.stdin(Stdio::null()).output().unwrap()
    }
}

fn parse_json_stdout(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "failed to parse JSON stdout ({e}):\nstatus={:?}\nstdout={}\nstderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        )
    })
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    )
}

fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(40));
    }
    panic!("timed out after {timeout:?} waiting for: {desc}");
}

// ============================================================================
// Grok Build (`grok 1.0.112`) Sandbox & Fixture Helpers
// ============================================================================

struct GrokSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    grok_home: PathBuf,
    config_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    herdr_sock: String,
    project_shared: PathBuf,
    project_ambig: PathBuf,
}

impl GrokSandbox {
    fn new<F>(build_agents: F) -> Self
    where
        F: FnOnce(&Path, &Path) -> Value,
    {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm45g-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        fs::set_permissions(sock_dir.path(), Permissions::from_mode(0o700)).unwrap();

        let bin_dir = root.path().join("bin");
        let home_dir = root.path().join("home");
        let grok_home = root.path().join("grok-home");
        let config_dir = root.path().join("config");
        let mock_state = root.path().join("mock-state");
        let state_dir = root.path().join("daemon-state");
        let project_shared = root.path().join("proj-shared");
        let project_ambig = root.path().join("proj-ambig");
        for d in [
            &bin_dir,
            &home_dir,
            &grok_home.join("sessions"),
            &config_dir,
            &mock_state,
            &state_dir,
            &project_shared,
            &project_ambig,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&state_dir, Permissions::from_mode(0o700)).unwrap();

        let sock_main = home_dir.join("herdr-main.sock");
        fs::write(&sock_main, "").unwrap();
        let herdr_sock = fs::canonicalize(&sock_main)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        fs::write(
            mock_state.join("sessions.json"),
            json!({
                "sessions": [
                    {"name": "main", "running": true, "socket_path": herdr_sock}
                ]
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            state_dir.join("test_auth_policy.json"),
            json!({"mode": "approve"}).to_string(),
        )
        .unwrap();
        let initial_agents = build_agents(&project_shared, &project_ambig);
        fs::write(
            mock_state.join("agents.json"),
            json!({ "result": { "agents": initial_agents } }).to_string(),
        )
        .unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        let sb = GrokSandbox {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            grok_home,
            config_dir,
            mock_state,
            state_dir,
            socket_path,
            herdr_sock,
            project_shared,
            project_ambig,
        };
        if let Ok(out) = Command::new("which").arg("node").output() {
            let node_path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !node_path.is_empty() {
                let _ = std::os::unix::fs::symlink(node_path, sb.bin_dir.join("node"));
            }
        }
        sb.install_mock_herdr();
        sb
    }

    fn path_env(&self) -> String {
        format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.bin_dir.display())
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");

const stateDir = process.env.MOCK_STATE;
const agentsPath = path.join(stateDir, "agents.json");
const sessionsPath = path.join(stateDir, "sessions.json");
const delivLog = path.join(stateDir, "deliveries.jsonl");

function loadAgents() {
  return JSON.parse(fs.readFileSync(agentsPath, "utf8"));
}
function saveAgents(doc) {
  fs.writeFileSync(agentsPath, JSON.stringify(doc, null, 2));
}

let args = process.argv.slice(2);
if (args[0] === "--socket") {
  args = args.slice(2);
}
if (args[0] === "--version") {
  process.stdout.write("herdr 0.9.5-mock\n");
  process.exit(0);
}
if (args[0] === "session" && args[1] === "list") {
  process.stdout.write(fs.readFileSync(sessionsPath, "utf8"));
  process.exit(0);
}
if (args[0] === "pane" && args[1] === "get") {
  const paneId = args[2] || "w1:p1";
  process.stdout.write(JSON.stringify({ result: { pane: { pane_id: paneId, workspace_id: "ws-1" } } }) + "\n");
  process.exit(0);
}
if (args[0] === "pane" && args[1] === "report-metadata") {
  const paneId = args[2];
  const doc = loadAgents();
  const found = doc.result.agents.find((a) => a.pane_id === paneId);
  if (found) {
    found.tokens = found.tokens || {};
    for (let i = 3; i < args.length; i++) {
      if (args[i] === "--token") {
        const kv = args[++i];
        const eq = kv.indexOf("=");
        if (eq > 0) found.tokens[kv.slice(0, eq)] = kv.slice(eq + 1);
      }
    }
    saveAgents(doc);
  }
  process.stdout.write(JSON.stringify({ result: { ok: true } }) + "\n");
  process.exit(0);
}
if (args[0] === "tab" && args[1] === "create") {
  const doc = loadAgents();
  const next = doc.result.agents.length + 50;
  const paneId = `w1:p${next}`;
  let cwd = process.cwd();
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--cwd") cwd = args[++i];
  }
  fs.writeFileSync(path.join(stateDir, `cwd_${paneId.replace(/:/g, "_")}`), cwd);
  process.stdout.write(JSON.stringify({
    result: {
      workspace: { workspace_id: "ws-1" },
      tab: { tab_id: `tab-${next}` },
      root_pane: { pane_id: paneId }
    }
  }) + "\n");
  process.exit(0);
}
if (args[0] === "agent" && args[1] === "list") {
  process.stdout.write(fs.readFileSync(agentsPath, "utf8"));
  process.exit(0);
}
if (args[0] === "agent" && args[1] === "get") {
  const target = args[2];
  const doc = loadAgents();
  const found = doc.result.agents.find((a) => a.pane_id === target || a.name === target);
  if (!found) {
    process.stderr.write('{"error":"not_found"}\n');
    process.exit(1);
  }
  process.stdout.write(JSON.stringify({ result: { agent: found } }) + "\n");
  process.exit(0);
}
if (args[0] === "agent" && args[1] === "read") {
  process.stdout.write("\x1b[1m›\x1b[0m \x1b[2mAsk to do anything\x1b[0m\n  ? for shortcuts\n");
  process.exit(0);
}
if (args[0] === "agent" && args[1] === "start") {
  const fullName = args[2];
  let kind = "grok";
  let paneId = "w1:p99";
  for (let i = 3; i < args.length; i++) {
    if (args[i] === "--kind") kind = args[++i];
    else if (args[i] === "--pane") paneId = args[++i];
    else if (args[i] === "--") break;
  }
  const cwdFile = path.join(stateDir, `cwd_${paneId.replace(/:/g, "_")}`);
  const cwd = fs.existsSync(cwdFile) ? fs.readFileSync(cwdFile, "utf8").trim() : process.cwd();
  const sidFile = path.join(stateDir, `spawn_sid_${kind}.txt`);
  const sid = fs.existsSync(sidFile) ? fs.readFileSync(sidFile, "utf8").trim() : "33333333-9999-4444-8888-333333333333";
  const doc = loadAgents();
  const agent = {
    pane_id: paneId,
    name: fullName,
    agent: kind,
    agent_status: "idle",
    cwd,
    tab_id: "tab-spawn",
    terminal_id: `term_${paneId}`,
    agent_session: { agent: kind, kind: "id", source: `herdr:${kind}`, value: sid },
    state_change_seq: 1,
    pid: 42000 + doc.result.agents.length,
    tokens: { name: fullName, short: fullName },
  };
  doc.result.agents.push(agent);
  saveAgents(doc);
  process.stdout.write(JSON.stringify({ result: { ok: true, agent } }) + "\n");
  process.exit(0);
}
if (args[0] === "agent" && args[1] === "prompt") {
  const target = args[2];
  const text = args[3] || "";
  const doc = loadAgents();
  const found = doc.result.agents.find((a) => a.pane_id === target || a.name === target);
  if (!found) {
    process.stderr.write('{"error":"not_found"}\n');
    process.exit(1);
  }
  found.state_change_seq = (found.state_change_seq || 1) + 1;
  fs.appendFileSync(delivLog, JSON.stringify({ pane: found.pane_id, text }) + "\n");
  saveAgents(doc);
  process.stdout.write(JSON.stringify({ result: { ok: true, agent_status: "working" } }) + "\n");
  process.exit(0);
}
process.stdout.write("{}\n");
"#;
        let path = self.bin_dir.join("herdr");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(bin_path());
        c.args(args)
            .env("HOME", &self.home_dir)
            .env("XDG_RUNTIME_DIR", self._sock_dir.path().join("xdg-empty"))
            .env("GROK_HOME", &self.grok_home)
            .env("PATMAT_CONFIG_DIR", &self.config_dir)
            .env("PATMAT_STATE_DIR", &self.state_dir)
            .env("PATMAT_SOCKET", &self.socket_path)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATH", self.path_env())
            .env("MOCK_STATE", &self.mock_state)
            .env_remove("HERDR_ENV")
            .env_remove("HERDR_PANE_ID")
            .env_remove("HERDR_SOCKET_PATH")
            .env_remove("HC_TERMINAL_ID")
            .env_remove("HC_SOCKET")
            .env_remove("CODEX_THREAD_ID");
        c
    }

    fn start_daemon(&self) {
        let out = self.cmd(&["daemon", "start", "--json"]).output().unwrap();
        assert!(
            out.status.success(),
            "daemon start failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn run_manage(&self, args: &[&str], stdin_body: Option<&str>) -> Output {
        run_with_stdin(self.cmd(args), stdin_body)
    }

    fn run_peer(&self, pane_id: &str, args: &[&str], stdin_body: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", pane_id)
            .env("HERDR_SOCKET_PATH", &self.herdr_sock);
        run_with_stdin(c, stdin_body)
    }

    fn spawn_peer(&self, pane_id: &str, args: &[&str]) -> Child {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", pane_id)
            .env("HERDR_SOCKET_PATH", &self.herdr_sock)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.spawn().unwrap()
    }

    fn set_agent_status(&self, pane_id: &str, status: &str) {
        let p = self.mock_state.join("agents.json");
        let mut doc: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        for a in doc["result"]["agents"].as_array_mut().unwrap() {
            if a["pane_id"] == pane_id {
                a["agent_status"] = json!(status);
                a["state_change_seq"] = json!(a["state_change_seq"].as_i64().unwrap_or(0) + 1);
            }
        }
        fs::write(&p, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    }

    fn grok_session_dir(&self, sid: &str) -> PathBuf {
        let dir = self
            .grok_home
            .join("sessions")
            .join("encoded-workspace")
            .join(sid);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_grok_summary(&self, sid: &str, cwd: &Path) {
        let dir = self.grok_session_dir(sid);
        fs::write(
            dir.join("summary.json"),
            json!({
                "info": {
                    "id": sid,
                    "cwd": cwd.to_string_lossy(),
                    "created_at": "2026-12-18T00:00:00Z",
                    "updated_at": "2026-12-18T00:01:00Z"
                },
                "session_kind": "primary",
                "chat_format_version": 1
            })
            .to_string(),
        )
        .unwrap();
    }

    fn append_grok_history(&self, sid: &str, line: &Value) {
        let dir = self.grok_session_dir(sid);
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("chat_history.jsonl"))
            .unwrap();
        writeln!(f, "{line}").unwrap();
        f.flush().unwrap();
    }

    fn count_deliveries_to(&self, pane_id: &str, needle: &str) -> usize {
        let p = self.mock_state.join("deliveries.jsonl");
        let Ok(raw) = fs::read_to_string(&p) else {
            return 0;
        };
        raw.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| {
                v["pane"] == pane_id && v["text"].as_str().is_some_and(|t| t.contains(needle))
            })
            .count()
    }
}

impl Drop for GrokSandbox {
    fn drop(&mut self) {
        let _ = self.cmd(&["daemon", "stop", "--json"]).output();
    }
}

fn grok_user_entry(text: &str, _ts_ms: i64) -> Value {
    json!({
        "type": "user",
        "content": [{"type": "text", "text": text}]
    })
}

fn grok_assistant_tool_entry(narration: &str, tool_name: &str, _ts_ms: i64) -> Value {
    json!({
        "type": "assistant",
        "content": narration,
        "tool_calls": [
            {"id": "tc-1", "name": tool_name, "arguments": "{}"}
        ]
    })
}

fn grok_assistant_final_entry(text: &str, _ts_ms: i64) -> Value {
    json!({
        "type": "assistant",
        "content": text
    })
}

// ============================================================================
// TEST 1: Grok Build management dispatch, outcomes, and format-specific failures
// ============================================================================

#[test]
fn grok_management_dispatch_outcomes_and_format_specific_failures() {
    let sb = GrokSandbox::new(|shared, ambig| {
        json!([
            {
                "pane_id": "w1:p1",
                "name": "peer-codex",
                "agent": "codex",
                "agent_status": "idle",
                "cwd": shared.to_string_lossy(),
                "tab_id": "t1",
                "terminal_id": "term_w1:p1",
                "agent_session": { "agent": "codex", "kind": "id", "source": "herdr:codex", "value": "codex-peer-1" },
                "state_change_seq": 1,
                "tokens": { "name": "peer-codex", "short": "Peer", "role": "coord" }
            },
            {
                "pane_id": "w1:p2",
                "name": "grok-main",
                "agent": "grok",
                "agent_status": "idle",
                "cwd": shared.to_string_lossy(),
                "tab_id": "t2",
                "terminal_id": "term_w1:p2",
                "agent_session": { "agent": "grok", "kind": "id", "source": "herdr:grok", "value": GROK_MAIN_SID },
                "state_change_seq": 1,
                "tokens": { "name": "grok-main", "short": "Grok", "role": "impl" }
            },
            {
                "pane_id": "w1:p3",
                "name": "grok-adj",
                "agent": "grok",
                "agent_status": "idle",
                "cwd": shared.to_string_lossy(),
                "tab_id": "t3",
                "terminal_id": "term_w1:p3",
                "agent_session": { "agent": "grok", "kind": "id", "source": "herdr:grok", "value": GROK_ADJ_SID },
                "state_change_seq": 1,
                "tokens": { "name": "grok-adj", "short": "Adj" }
            },
            {
                "pane_id": "w1:p4",
                "name": "grok-ambig-a",
                "agent": "grok",
                "agent_status": "idle",
                "cwd": ambig.to_string_lossy(),
                "tab_id": "t4",
                "terminal_id": "term_w1:p4",
                "agent_session": null,
                "state_change_seq": 1,
                "tokens": { "name": "grok-ambig-a", "short": "AmbA" }
            },
            {
                "pane_id": "w1:p5",
                "name": "grok-ambig-b",
                "agent": "grok",
                "agent_status": "idle",
                "cwd": ambig.to_string_lossy(),
                "tab_id": "t5",
                "terminal_id": "term_w1:p5",
                "agent_session": null,
                "state_change_seq": 1,
                "tokens": { "name": "grok-ambig-b", "short": "AmbB" }
            },
            {
                "pane_id": "w1:p6",
                "name": "grok-trunc",
                "agent": "grok",
                "agent_status": "idle",
                "cwd": shared.to_string_lossy(),
                "tab_id": "t6",
                "terminal_id": "term_w1:p6",
                "agent_session": { "agent": "grok", "kind": "id", "source": "herdr:grok", "value": GROK_TRUNC_SID },
                "state_change_seq": 1,
                "tokens": { "name": "grok-trunc", "short": "Trunc" }
            },
            {
                "pane_id": "w1:p7",
                "name": "grok-dup",
                "agent": "grok",
                "agent_status": "idle",
                "cwd": shared.to_string_lossy(),
                "tab_id": "t7",
                "terminal_id": "term_w1:p7",
                "agent_session": { "agent": "grok", "kind": "id", "source": "herdr:grok", "value": GROK_DUP_SID },
                "state_change_seq": 1,
                "tokens": { "name": "grok-dup", "short": "Dup" }
            },
            {
                "pane_id": "w1:p8",
                "name": "grok-drift",
                "agent": "grok",
                "agent_status": "idle",
                "cwd": shared.to_string_lossy(),
                "tab_id": "t8",
                "terminal_id": "term_w1:p8",
                "agent_session": { "agent": "grok", "kind": "id", "source": "herdr:grok", "value": GROK_DRIFT_SID },
                "state_change_seq": 1,
                "tokens": { "name": "grok-drift", "short": "Drift" }
            }
        ])
    });

    // Seed summary.json + stale Turn 0 in GROK_MAIN_SID and decoy adjacent/subagent logs.
    sb.write_grok_summary(GROK_MAIN_SID, &sb.project_shared);
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_user_entry("<user_info>bootstrap</user_info>", 1000),
    );
    sb.append_grok_history(GROK_MAIN_SID, &grok_user_entry("old turn 0 prompt", 1010));
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_assistant_final_entry("STALE_TURN_0_TEXT", 1050),
    );

    sb.write_grok_summary(GROK_ADJ_SID, &sb.project_shared);
    sb.append_grok_history(
        GROK_ADJ_SID,
        &grok_user_entry("adjacent session task", 1100),
    );
    sb.append_grok_history(
        GROK_ADJ_SID,
        &grok_assistant_final_entry("ADJACENT_DECOY_TEXT", 1150),
    );

    let nested_dir = sb
        .grok_session_dir(GROK_MAIN_SID)
        .join("subagents")
        .join("sub-1");
    fs::create_dir_all(&nested_dir).unwrap();
    fs::write(
        nested_dir.join("chat_history.jsonl"),
        format!(
            "{}\n{}\n",
            grok_user_entry("[pat&mat send decoy] nested", 1200),
            grok_assistant_final_entry("NESTED_SUBAGENT_LEAK", 1250)
        ),
    )
    .unwrap();

    sb.write_grok_summary(GROK_TRUNC_SID, &sb.project_shared);
    sb.append_grok_history(
        GROK_TRUNC_SID,
        &grok_user_entry("seed line 1 for truncation baseline", 1000),
    );
    sb.append_grok_history(
        GROK_TRUNC_SID,
        &grok_assistant_final_entry("OLD_TRUNC_STALE", 1050),
    );

    sb.write_grok_summary(GROK_DUP_SID, &sb.project_shared);
    sb.append_grok_history(GROK_DUP_SID, &grok_user_entry("seed dup baseline", 1000));
    sb.append_grok_history(
        GROK_DUP_SID,
        &grok_assistant_final_entry("OLD_DUP_STALE", 1050),
    );

    sb.write_grok_summary(GROK_DRIFT_SID, &sb.project_shared);
    sb.append_grok_history(
        GROK_DRIFT_SID,
        &grok_user_entry("seed drift baseline", 1000),
    );
    sb.append_grok_history(
        GROK_DRIFT_SID,
        &grok_assistant_final_entry("OLD_DRIFT_STALE", 1050),
    );

    sb.write_grok_summary(GROK_AMBIG_A_SID, &sb.project_ambig);
    sb.write_grok_summary(GROK_AMBIG_B_SID, &sb.project_ambig);

    sb.start_daemon();

    // 1. Explicit peer `ask` & `manage ask` MUST stay pending (`explicit_reply`), NEVER auto-complete!
    let peer_ask = parse_json_stdout(&sb.run_peer(
        "w1:p1",
        &["ask", "grok-main", "-s", "Peer Q", "--json"],
        Some("Explicit peer question"),
    ));
    assert_eq!(peer_ask["ok"], true, "peer ask failed: {peer_ask}");
    let peer_ask_id = peer_ask["data"]["id"].as_str().unwrap().to_string();

    let mgmt_ask = parse_json_stdout(&sb.run_manage(
        &["manage", "ask", "grok-main", "-s", "Mgmt Q", "--json"],
        Some("Explicit mgmt question"),
    ));
    assert_eq!(mgmt_ask["ok"], true, "manage ask failed: {mgmt_ask}");
    let mgmt_ask_id = mgmt_ask["data"]["id"].as_str().unwrap().to_string();

    for id in [&peer_ask_id, &mgmt_ask_id] {
        sb.append_grok_history(
            GROK_MAIN_SID,
            &grok_user_entry(&format!("[pat&mat ask {id}] question"), 2000),
        );
        sb.append_grok_history(
            GROK_MAIN_SID,
            &grok_assistant_final_entry("MUST_NOT_AUTO_COMPLETE_EXPLICIT_ASK", 2100),
        );
    }
    thread::sleep(Duration::from_millis(200));

    let check_peer =
        parse_json_stdout(&sb.run_peer("w1:p1", &["result", &peer_ask_id, "--json"], None));
    assert_eq!(check_peer["data"]["answer"], "pending");
    assert_eq!(check_peer["data"]["result_mode"], "explicit_reply");
    assert!(check_peer["data"]["auto_result"].is_null());

    let check_mgmt =
        parse_json_stdout(&sb.run_manage(&["manage", "result", &mgmt_ask_id, "--json"], None));
    assert_eq!(check_mgmt["data"]["answer"], "pending");
    assert_eq!(check_mgmt["data"]["result_mode"], "explicit_reply");
    assert!(check_mgmt["data"]["auto_result"].is_null());

    assert!(
        sb.run_peer(
            "w1:p2",
            &["reply", &peer_ask_id, "--json"],
            Some("Explicit peer answer")
        )
        .status
        .success()
    );
    assert!(
        sb.run_peer(
            "w1:p2",
            &["reply", &mgmt_ask_id, "--json"],
            Some("Explicit mgmt answer")
        )
        .status
        .success()
    );

    // 2. Management `send_message` -> excludes adjacent/subagent/tool noise/interim narration +
    //    stays pending while nested `resume_status.json` has pending subagents -> `final_answer`!
    let send1 = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "grok-main", "-s", "Grok send", "--json"],
        Some("Analyze Grok transcript"),
    ));
    assert_eq!(send1["ok"], true, "manage send failed: {send1}");
    let ask1 = send1["data"]["id"].as_str().unwrap().to_string();

    // Decoy marker in adjacent session & nested subagent -> MUST NOT match!
    sb.append_grok_history(
        GROK_ADJ_SID,
        &grok_user_entry(
            &format!("[pat&mat send {ask1}] Analyze Grok transcript"),
            2900,
        ),
    );
    sb.append_grok_history(
        GROK_ADJ_SID,
        &grok_assistant_final_entry("WRONG_ADJACENT_OUTPUT", 2950),
    );
    thread::sleep(Duration::from_millis(150));
    let p_adj = parse_json_stdout(&sb.run_manage(&["manage", "result", &ask1, "--json"], None));
    assert_eq!(p_adj["data"]["answer"], "pending");

    // Append real turn + tool noise + active nested subagent wakeup via updates.jsonl & resume_status.json!
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_user_entry(
            &format!("<user_query>[pat&mat send {ask1}] Analyze Grok transcript</user_query>"),
            3000,
        ),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &json!({"type": "reasoning", "content": "planning nested lookup"}),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_assistant_tool_entry("Running search tool...", "read_file", 3100),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &json!({"type": "tool_result", "tool_call_id": "tc-1", "content": "RAW_TOOL_NOISE_OUTPUT"}),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &json!({"type": "backend_tool_call", "name": "grep"}),
    );
    let main_dir = sb.grok_session_dir(GROK_MAIN_SID);
    fs::write(
        main_dir.join("updates.jsonl"),
        format!(
            "{}\n",
            json!({"timestamp": 1, "method": "session/update", "params": {"sessionId": GROK_MAIN_SID, "update": {"sessionUpdate": "subagent_spawned"}}})
        ),
    )
    .unwrap();
    fs::write(
        main_dir.join("resume_status.json"),
        json!({"background": [{"id": "bg-1"}], "monitors": []}).to_string(),
    )
    .unwrap();
    thread::sleep(Duration::from_millis(180));
    let mid1 = parse_json_stdout(&sb.run_manage(&["manage", "result", &ask1, "--json"], None));
    assert_eq!(
        mid1["data"]["answer"], "pending",
        "pending nested subagents must keep Grok turn in progress: {mid1}"
    );

    // Subagent completes -> resume_status idle + updates.jsonl finished + wakeup + final tool-free output.
    fs::write(
        main_dir.join("resume_status.json"),
        json!({"background": [], "monitors": []}).to_string(),
    )
    .unwrap();
    fs::write(
        main_dir.join("updates.jsonl"),
        format!(
            "{}\n{}\n",
            json!({"timestamp": 1, "method": "session/update", "params": {"sessionId": GROK_MAIN_SID, "update": {"sessionUpdate": "subagent_spawned"}}}),
            json!({"timestamp": 2, "method": "session/update", "params": {"sessionId": GROK_MAIN_SID, "update": {"sessionUpdate": "subagent_finished"}}})
        ),
    )
    .unwrap();
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_user_entry("<task-notification>subagent done</task-notification>", 3250),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_assistant_final_entry("Grok final verified answer.", 3500),
    );

    let res1 = parse_json_stdout(
        &sb.run_manage(&["manage", "result", &ask1, "--wait", "5", "--json"], None),
    );
    assert_eq!(res1["data"]["answer"], "answered", "res1={res1}");
    assert_eq!(res1["data"]["result_source"], "auto_transcript");
    assert_eq!(res1["data"]["result_availability"], "available");
    assert_eq!(res1["data"]["auto_result"]["kind"], "final_answer");
    assert_eq!(
        res1["data"]["auto_result"]["source"],
        "grok_chat_history_jsonl"
    );
    assert_eq!(
        res1["data"]["auto_result"]["body"],
        "Grok final verified answer."
    );
    assert!(res1["data"]["elapsed_ms"].as_i64().unwrap_or(-1) >= 0);

    // 3. Outcomes: clarification, no_output, failed, interrupted.
    let send_clar = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "grok-main", "--json"],
        Some("Deploy changes"),
    ));
    let ask_clar = send_clar["data"]["id"].as_str().unwrap().to_string();
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_user_entry(&format!("[pat&mat send {ask_clar}] Deploy changes"), 4000),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_assistant_final_entry(
            "Which target environment should I deploy to: staging or prod?",
            4200,
        ),
    );
    let res_clar = parse_json_stdout(&sb.run_manage(
        &["manage", "result", &ask_clar, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(
        res_clar["data"]["result_availability"], "clarification",
        "res_clar={res_clar}"
    );
    assert_eq!(res_clar["data"]["auto_result"]["kind"], "clarification");

    let send_no = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "grok-main", "--json"],
        Some("Silent tool run"),
    ));
    let ask_no = send_no["data"]["id"].as_str().unwrap().to_string();
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_user_entry(&format!("[pat&mat send {ask_no}] Silent tool run"), 5000),
    );
    sb.append_grok_history(GROK_MAIN_SID, &grok_assistant_final_entry("   ", 5200));
    let res_no = parse_json_stdout(&sb.run_manage(
        &["manage", "result", &ask_no, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(
        res_no["data"]["auto_result"]["kind"], "no_output",
        "res_no={res_no}"
    );

    let send_fail = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "grok-main", "--json"],
        Some("Trigger error"),
    ));
    let ask_fail = send_fail["data"]["id"].as_str().unwrap().to_string();
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_user_entry(&format!("[pat&mat send {ask_fail}] Trigger error"), 6000),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &json!({"type": "error", "error": "upstream_rate_limit"}),
    );
    let res_fail = parse_json_stdout(&sb.run_manage(
        &["manage", "result", &ask_fail, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(
        res_fail["data"]["auto_result"]["kind"], "failed",
        "res_fail={res_fail}"
    );

    let send_intr = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "grok-main", "--json"],
        Some("Cancel me"),
    ));
    let ask_intr = send_intr["data"]["id"].as_str().unwrap().to_string();
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_user_entry(&format!("[pat&mat send {ask_intr}] Cancel me"), 7000),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_user_entry("[Request interrupted by user]", 7200),
    );
    let res_intr = parse_json_stdout(&sb.run_manage(
        &["manage", "result", &ask_intr, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(
        res_intr["data"]["auto_result"]["kind"], "interrupted",
        "res_intr={res_intr}"
    );

    // 4. Sanitized failure fixtures -> fail closed (`unmatched`), NEVER backfill stale text!
    // 4a. Same-dir multi-instance ambiguity
    let send_ambig = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "grok-ambig-a", "--json"],
        Some("Ambiguous dir prompt"),
    ));
    let ask_ambig = send_ambig["data"]["id"].as_str().unwrap().to_string();
    sb.append_grok_history(
        GROK_AMBIG_A_SID,
        &grok_user_entry(
            &format!("[pat&mat send {ask_ambig}] Ambiguous dir prompt"),
            8000,
        ),
    );
    sb.append_grok_history(
        GROK_AMBIG_A_SID,
        &grok_assistant_final_entry("MUST_NOT_GUESS_AMBIGUOUS", 8100),
    );
    sb.set_agent_status("w1:p4", "idle");
    wait_until(Duration::from_secs(4), "grok-ambig-a unmatched", || {
        let d =
            parse_json_stdout(&sb.run_manage(&["manage", "result", &ask_ambig, "--json"], None));
        d["data"]["result_availability"] == "unmatched"
    });
    let res_ambig =
        parse_json_stdout(&sb.run_manage(&["manage", "result", &ask_ambig, "--json"], None));
    assert!(res_ambig["data"]["auto_result"].is_null());

    // 4b. Truncation below baseline offset
    let send_trunc = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "grok-trunc", "--json"],
        Some("Truncated log prompt"),
    ));
    let ask_trunc = send_trunc["data"]["id"].as_str().unwrap().to_string();
    fs::write(
        sb.grok_session_dir(GROK_TRUNC_SID)
            .join("chat_history.jsonl"),
        format!("{}\n", grok_user_entry("tiny", 8500)),
    )
    .unwrap();
    sb.set_agent_status("w1:p6", "idle");
    wait_until(Duration::from_secs(4), "grok-trunc unmatched", || {
        let d =
            parse_json_stdout(&sb.run_manage(&["manage", "result", &ask_trunc, "--json"], None));
        d["data"]["result_availability"] == "unmatched"
    });
    let res_trunc =
        parse_json_stdout(&sb.run_manage(&["manage", "result", &ask_trunc, "--json"], None));
    assert!(
        res_trunc["data"]["auto_result"].is_null(),
        "must never backfill OLD_TRUNC_STALE"
    );

    // 4c. Duplicate trailing assistant entry
    let send_dup = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "grok-dup", "--json"],
        Some("Duplicate tail prompt"),
    ));
    let ask_dup = send_dup["data"]["id"].as_str().unwrap().to_string();
    sb.append_grok_history(
        GROK_DUP_SID,
        &grok_user_entry(
            &format!("[pat&mat send {ask_dup}] Duplicate tail prompt"),
            9000,
        ),
    );
    sb.append_grok_history(
        GROK_DUP_SID,
        &grok_assistant_final_entry("Duplicate answer A", 9100),
    );
    sb.append_grok_history(
        GROK_DUP_SID,
        &grok_assistant_final_entry("Duplicate answer B", 9150),
    );
    sb.set_agent_status("w1:p7", "idle");
    wait_until(Duration::from_secs(4), "grok-dup unmatched", || {
        let d = parse_json_stdout(&sb.run_manage(&["manage", "result", &ask_dup, "--json"], None));
        d["data"]["result_availability"] == "unmatched"
    });
    let res_dup =
        parse_json_stdout(&sb.run_manage(&["manage", "result", &ask_dup, "--json"], None));
    assert!(res_dup["data"]["auto_result"].is_null());

    // 4d. Schema / format drift -> unmatched + explicit reply fallback still works!
    let send_drift = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "grok-drift", "--json"],
        Some("Format drift prompt"),
    ));
    let ask_drift = send_drift["data"]["id"].as_str().unwrap().to_string();
    sb.append_grok_history(
        GROK_DRIFT_SID,
        &grok_user_entry(
            &format!("[pat&mat send {ask_drift}] Format drift prompt"),
            9500,
        ),
    );
    sb.append_grok_history(
        GROK_DRIFT_SID,
        &json!({"type": "assistant", "content": [{"v2_binary_blob": [1, 2, 3]}]}),
    );
    sb.set_agent_status("w1:p8", "idle");
    wait_until(Duration::from_secs(4), "grok-drift unmatched", || {
        let d =
            parse_json_stdout(&sb.run_manage(&["manage", "result", &ask_drift, "--json"], None));
        d["data"]["result_availability"] == "unmatched"
    });
    let fb = sb.run_peer(
        "w1:p8",
        &["reply", &ask_drift, "--json"],
        Some("Explicit fallback reply"),
    );
    assert!(fb.status.success());
    let after_fb =
        parse_json_stdout(&sb.run_manage(&["manage", "result", &ask_drift, "--json"], None));
    assert_eq!(after_fb["data"]["answer"], "answered");
    assert_eq!(after_fb["data"]["reply"]["body"], "Explicit fallback reply");
}

// ============================================================================
// TEST 2: Grok Build parent-child continuous turns, notifications & reconciliation
// ============================================================================

#[test]
fn grok_parent_child_continuous_turns_reconciliation_and_notifications() {
    let sb = GrokSandbox::new(|shared, _| {
        json!([
            {
                "pane_id": "w1:p1",
                "name": "parent-codex",
                "agent": "codex",
                "agent_status": "idle",
                "cwd": shared.to_string_lossy(),
                "tab_id": "t1",
                "terminal_id": "term_w1:p1",
                "agent_session": { "agent": "codex", "kind": "id", "source": "herdr:codex", "value": "parent-codex-1" },
                "state_change_seq": 1,
                "tokens": { "name": "parent-codex", "short": "Parent", "role": "lead" }
            }
        ])
    });
    fs::write(sb.mock_state.join("spawn_sid_grok.txt"), GROK_CHILD_SID).unwrap();
    sb.write_grok_summary(GROK_CHILD_SID, &sb.project_shared);
    sb.start_daemon();

    // Turn 1: `spawn grok --prompt` + early initiator pull/wait suppresses unstarted success push!
    let sp = parse_json_stdout(&sb.run_peer(
        "w1:p1",
        &[
            "spawn",
            "grok",
            "--cwd",
            &sb.project_shared.to_string_lossy(),
            "--full-name",
            "grok-child",
            "--prompt",
            "Grok Turn 1 task",
            "--json",
        ],
        None,
    ));
    assert_eq!(sp["ok"], true, "spawn grok failed: {sp}");
    let child_pane = sp["data"]["pane_id"].as_str().unwrap().to_string();
    let t1_id = sp["data"]["initial_ask_id"].as_str().unwrap().to_string();

    // Start parent's active wait BEFORE the Grok turn finishes so the background auto-result
    // observer sees the active initiator waiter and suppresses the unstarted success push.
    let parent_wait = sb.spawn_peer("w1:p1", &["result", &t1_id, "--wait", "5", "--json"]);
    thread::sleep(Duration::from_millis(120));

    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_user_entry(&format!("[pat&mat ask {t1_id}] Grok Turn 1 task"), 10000),
    );
    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_assistant_final_entry("Grok Turn 1 output", 10200),
    );

    let t1_res = parse_json_stdout(&parent_wait.wait_with_output().unwrap());
    assert_eq!(t1_res["data"]["turn"], 1);
    assert_eq!(t1_res["data"]["turn_state"], "closed");
    assert_eq!(t1_res["data"]["result_source"], "auto_transcript");
    assert_eq!(
        t1_res["data"]["auto_result"]["source"],
        "grok_chat_history_jsonl"
    );
    assert_eq!(t1_res["data"]["auto_result"]["body"], "Grok Turn 1 output");
    assert_eq!(t1_res["data"]["notification_suppressed"], true);
    thread::sleep(Duration::from_millis(180));
    assert_eq!(sb.count_deliveries_to("w1:p1", &t1_id), 0);

    // Turn 2: continuous `ask grok-child`; bystander `manage result` does NOT consume notification!
    sb.set_agent_status(&child_pane, "idle");
    let t2 = parse_json_stdout(&sb.run_peer(
        "w1:p1",
        &["ask", "grok-child", "--json"],
        Some("Grok Turn 2"),
    ));
    assert_eq!(t2["ok"], true, "ask turn 2 failed: {t2}");
    let t2_id = t2["data"]["id"].as_str().unwrap().to_string();
    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_user_entry(&format!("[pat&mat ask {t2_id}] Grok Turn 2"), 11000),
    );
    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_assistant_final_entry("Grok Turn 2 output", 11200),
    );

    let _ = sb.run_manage(&["manage", "tasks", "--json"], None);
    let bystander = parse_json_stdout(
        &sb.run_manage(&["manage", "result", &t2_id, "--wait", "5", "--json"], None),
    );
    assert_eq!(
        bystander["data"]["auto_result"]["body"],
        "Grok Turn 2 output"
    );
    assert!(bystander["data"]["notification_suppressed"].is_null());
    wait_until(
        Duration::from_secs(4),
        "parent receives Turn 2 push",
        || sb.count_deliveries_to("w1:p1", &t2_id) == 1,
    );

    // Turn 3: clarification notifies initiator even if pulled!
    let t3 = parse_json_stdout(&sb.run_peer(
        "w1:p1",
        &["ask", "grok-child", "--json"],
        Some("Grok Turn 3"),
    ));
    let t3_id = t3["data"]["id"].as_str().unwrap().to_string();
    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_user_entry(&format!("[pat&mat ask {t3_id}] Grok Turn 3"), 12000),
    );
    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_assistant_final_entry("Should I modify schema v2 or keep v1?", 12200),
    );
    let t3_res = parse_json_stdout(&sb.run_peer(
        "w1:p1",
        &["result", &t3_id, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(t3_res["data"]["turn"], 3);
    assert_eq!(t3_res["data"]["result_availability"], "clarification");
    wait_until(
        Duration::from_secs(4),
        "parent receives Turn 3 clarification push",
        || sb.count_deliveries_to("w1:p1", &t3_id) == 1,
    );

    // Turn 4: auto-result FIRST, open Turn 5, then late explicit correction on Turn 4 ->
    // supersedes Turn 4 with discrepancy trace and NEVER harms Turn 5!
    let t4 = parse_json_stdout(&sb.run_peer(
        "w1:p1",
        &["ask", "grok-child", "--json"],
        Some("Grok Turn 4"),
    ));
    let t4_id = t4["data"]["id"].as_str().unwrap().to_string();
    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_user_entry(&format!("[pat&mat ask {t4_id}] Grok Turn 4"), 13000),
    );
    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_assistant_final_entry("Grok Turn 4 auto draft", 13200),
    );
    let t4_auto = parse_json_stdout(&sb.run_peer(
        "w1:p1",
        &["result", &t4_id, "--wait", "5", "--json"],
        None,
    ));
    assert_eq!(t4_auto["data"]["turn"], 4);
    assert_eq!(t4_auto["data"]["turn_state"], "closed");

    let t5 = parse_json_stdout(&sb.run_peer(
        "w1:p1",
        &["ask", "grok-child", "--json"],
        Some("Grok Turn 5"),
    ));
    assert_eq!(t5["data"]["turn"], 5);
    let t5_id = t5["data"]["id"].as_str().unwrap().to_string();
    sb.set_agent_status(&child_pane, "working");

    // Late explicit correction on Turn 4!
    let late4 = sb.run_peer(
        &child_pane,
        &["reply", &t4_id, "--json"],
        Some("Grok Turn 4 authoritative correction"),
    );
    assert!(late4.status.success());
    let t4_after = parse_json_stdout(&sb.run_peer("w1:p1", &["result", &t4_id, "--json"], None));
    assert_eq!(
        t4_after["data"]["result_source"],
        "explicit_reply_corrected"
    );
    assert_eq!(
        t4_after["data"]["reply"]["body"],
        "Grok Turn 4 authoritative correction"
    );
    assert_eq!(
        t4_after["data"]["auto_result"]["body"],
        "Grok Turn 4 auto draft"
    );
    assert_eq!(t4_after["data"]["discrepancy"]["detected"], true);
    assert_eq!(
        t4_after["data"]["discrepancy"]["revisions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Turn 5 must remain active!
    let t5_mid = parse_json_stdout(&sb.run_peer("w1:p1", &["result", &t5_id, "--json"], None));
    assert_eq!(t5_mid["data"]["turn"], 5);
    assert_eq!(t5_mid["data"]["turn_state"], "active");

    // Reverse arrival order on Turn 5: explicit FIRST, then differing transcript tail!
    assert!(
        sb.run_peer(
            &child_pane,
            &["reply", &t5_id, "--json"],
            Some("Grok Turn 5 explicit first")
        )
        .status
        .success()
    );
    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_user_entry(&format!("[pat&mat ask {t5_id}] Grok Turn 5"), 14000),
    );
    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_assistant_final_entry("Grok Turn 5 late differing auto", 14200),
    );
    wait_until(
        Duration::from_secs(4),
        "Turn 5 late differing auto observed",
        || {
            let d = parse_json_stdout(&sb.run_peer("w1:p1", &["result", &t5_id, "--json"], None));
            d["data"]["auto_result"]["body"] == "Grok Turn 5 late differing auto"
        },
    );
    let t5_final = parse_json_stdout(&sb.run_peer("w1:p1", &["result", &t5_id, "--json"], None));
    assert_eq!(t5_final["data"]["result_source"], "explicit_reply");
    assert_eq!(
        t5_final["data"]["reply"]["body"],
        "Grok Turn 5 explicit first"
    );
    assert_eq!(t5_final["data"]["discrepancy"]["detected"], true);
    assert_eq!(
        t5_final["data"]["discrepancy"]["revisions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

// ============================================================================
// Dual-Host (`herdr` + `hc`) Formal `dsh` ACP Sandbox
// ============================================================================

struct FormalDshSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    home: PathBuf,
    config_dir: PathBuf,
    work: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    mock_bin: PathBuf,
    mock_state: PathBuf,
    write_spy_log: PathBuf,
    acp_log: PathBuf,
    herdr_sock: String,
    hc_sock: String,
    daemon_child: RefCell<Option<Child>>,
    extra_children: RefCell<Vec<Child>>,
}

impl FormalDshSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm45d-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .unwrap();
        fs::set_permissions(sock_dir.path(), Permissions::from_mode(0o700)).unwrap();

        let home = root.path().join("home");
        let config_dir = root.path().join("config");
        let work = root.path().join("work");
        let state_dir = root.path().join("state");
        let mock_bin = root.path().join("mock_bin");
        let mock_state = root.path().join("mock_state");
        let xdg_run = sock_dir.path().join("xdg");
        let hc_dir = xdg_run.join("herdr-core");
        for d in [
            &home,
            &config_dir,
            &work,
            &state_dir,
            &mock_bin,
            &mock_state,
            &hc_dir,
        ] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, Permissions::from_mode(0o700)).unwrap();
        }
        // Seed sentinel in fake `$HOME/.dsh` to prove formal `dsh` NEVER touches `$HOME/.dsh`!
        let user_dsh = home.join(".dsh");
        fs::create_dir_all(&user_dsh).unwrap();
        fs::write(user_dsh.join("sentinel.txt"), "USER_HOME_DSH_UNTOUCHED").unwrap();

        fs::write(
            state_dir.join("test_auth_policy.json"),
            json!({"mode": "approve"}).to_string(),
        )
        .unwrap();

        let herdr_sock_path = sock_dir.path().join("herdr-main.sock");
        fs::write(&herdr_sock_path, "mock").unwrap();
        let herdr_sock = fs::canonicalize(&herdr_sock_path)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let hc_sock_path = hc_dir.join("app.sock");
        fs::write(&hc_sock_path, "mock").unwrap();
        let hc_sock = fs::canonicalize(&hc_sock_path)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let socket_path = sock_dir.path().join("d.sock");
        let write_spy_log = mock_state.join("pane_writes.log");
        let acp_log = mock_state.join("acp.log");

        // Install fake `dsh` wrapper pointing to `fake_acp_peer.mjs`.
        let fake_dsh = mock_bin.join("dsh");
        let peer = fixture_peer_path();
        let wrapper = format!(
            "#!/bin/sh\nexport FAKE_ACP_LOG={}\nexec node {} \"$@\"\n",
            sh_quote(&acp_log.to_string_lossy()),
            sh_quote(&peer.to_string_lossy()),
        );
        fs::write(&fake_dsh, wrapper).unwrap();
        fs::set_permissions(&fake_dsh, Permissions::from_mode(0o755)).unwrap();

        // Seed herdr initial state (1 verified parent codex agent `herdr-parent` at `w1:p1`).
        fs::write(
            mock_state.join("herdr_state.json"),
            json!({
                "sessions": {
                    "main": { "name": "main", "running": true, "socket_path": herdr_sock }
                },
                "panes": {
                    "w1:p1": { "pane_id": "w1:p1", "tab_id": "tab-1", "fg_name": "codex", "fg_pid": std::process::id(), "is_dsh": false }
                },
                "agents": [
                    {
                        "pane_id": "w1:p1",
                        "name": "herdr-parent",
                        "agent": "codex",
                        "agent_status": "idle",
                        "cwd": work.to_string_lossy(),
                        "tab_id": "tab-1",
                        "terminal_id": "term_w1:p1",
                        "agent_session": { "agent": "codex", "kind": "id", "source": "herdr:codex", "value": "herdr-parent-codex-1" },
                        "state_change_seq": 1,
                        "pid": std::process::id(),
                        "tokens": { "name": "herdr-parent", "short": "Herdr父", "role": "lead" }
                    }
                ],
                "nextPane": 10
            })
            .to_string(),
        )
        .unwrap();

        // Seed hc initial state (1 verified parent codex terminal `hc-parent` at `t1`).
        fs::write(
            mock_state.join("hc_state.json"),
            json!({
                "coreId": "core-issue45-1",
                "nextTerm": 10,
                "terms": {
                    "t1": {
                        "address": "t1",
                        "name": "hc-parent",
                        "cwd": work.to_string_lossy(),
                        "pid": std::process::id(),
                        "created_ms": 1700000000001_i64,
                        "is_dsh": false,
                        "reported": true,
                        "fg_name": "codex",
                        "status": { "app": "codex", "state": "idle" },
                        "labels": { "patmat.name": "hc-parent", "patmat.short": "HC父", "patmat.role": "lead" }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let sb = FormalDshSandbox {
            _root: root,
            _sock_dir: sock_dir,
            home,
            config_dir,
            work,
            state_dir,
            socket_path,
            mock_bin,
            mock_state,
            write_spy_log,
            acp_log,
            herdr_sock,
            hc_sock,
            daemon_child: RefCell::new(None),
            extra_children: RefCell::new(Vec::new()),
        };
        sb.install_mock_herdr();
        sb.install_mock_hc();
        sb
    }

    fn path_env(&self) -> String {
        let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
        format!("{}:{sys_path}", self.mock_bin.display())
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
const spyLog = path.join(stateDir, "pane_writes.log");
const closedLog = path.join(stateDir, "herdr_closed.log");
const notifyLog = path.join(stateDir, "herdr_notifications.log");
const dbPath = path.join(stateDir, "herdr_state.json");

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
if (args[0] === "session" && args[1] === "list") {
  const db = load();
  process.stdout.write(JSON.stringify({ sessions: Object.values(db.sessions) }) + "\n");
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
  const num = db.nextPane++;
  const paneId = `w1:p${num}`;
  const tabId = `tab-${num}`;
  db.panes[paneId] = { pane_id: paneId, tab_id: tabId, fg_name: "zsh", fg_pid: 0, is_dsh: true };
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
  const child = spawn("/bin/sh", ["-c", `exec ${cmdStr}`], {
    detached: true,
    stdio: "ignore",
    env: process.env,
  });
  child.unref();
  const db = load();
  const prev = db.panes[paneId] || { pane_id: paneId, tab_id: null };
  db.panes[paneId] = { ...prev, pane_id: paneId, fg_name: "patmat-rs", fg_pid: child.pid, is_dsh: true };
  save(db);
  process.stdout.write(JSON.stringify({ ok: true, pid: child.pid }) + "\n");
  process.exit(0);
}
if (args[0] === "pane" && args[1] === "process-info") {
  const idx = args.indexOf("--pane");
  const paneId = idx >= 0 ? args[idx + 1] : "";
  const db = load();
  const p = db.panes[paneId];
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
  fs.appendFileSync(closedLog, JSON.stringify({ kind: args[0], id }) + "\n");
  if (args[0] === "pane") {
    delete db.panes[id];
  } else {
    for (const [pid, p] of Object.entries(db.panes)) {
      if (p.tab_id === id) delete db.panes[pid];
    }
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
    process.stderr.write(`{"error":"agent_not_found"}\n`);
    process.exit(1);
  }
  process.stdout.write(JSON.stringify({ result: { agent: found } }) + "\n");
  process.exit(0);
}
if (args[0] === "agent" && args[1] === "read") {
  const target = args[2];
  const db = load();
  const p = db.panes[target];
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
  const isParent = (db.agents || []).some((a) => a.pane_id === paneId || a.name === paneId);
  if (!isParent) {
    // STRICT WRITE SPY: ANY pane-input attempt targeting a dsh pane is forbidden!
    fs.appendFileSync(spyLog, JSON.stringify({ host: "herdr", args }) + "\n");
    process.stderr.write(`{"error":"forbidden_pane_input"}\n`);
    process.exit(99);
  }
  fs.appendFileSync(notifyLog, JSON.stringify({ pane_id: paneId, body: args.slice(3).join(" ") }) + "\n");
  process.stdout.write(JSON.stringify({ result: { ok: true, agent_status: "idle" } }) + "\n");
  process.exit(0);
}
if (args[0] === "pane" && (args[1] === "read" || args[1] === "screen")) {
  const paneId = args[2];
  const db = load();
  const p = db.panes[paneId];
  if (p && p.is_dsh) {
    fs.appendFileSync(spyLog, JSON.stringify({ host: "herdr", op: "read_screen", args }) + "\n");
    process.stderr.write(`{"error":"forbidden_dsh_read_screen"}\n`);
    process.exit(99);
  }
  process.stdout.write(JSON.stringify({ result: { content: "> \n" } }) + "\n");
  process.exit(0);
}
process.stdout.write("{}\n");
"#;
        let p = self.mock_bin.join("herdr");
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, Permissions::from_mode(0o755)).unwrap();
    }

    fn install_mock_hc(&self) {
        let script = r#"#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");

const stateDir = process.env.MOCK_STATE;
const spyLog = path.join(stateDir, "pane_writes.log");
const closedLog = path.join(stateDir, "hc_closed.log");
const notifyLog = path.join(stateDir, "hc_notifications.log");
const dbPath = path.join(stateDir, "hc_state.json");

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
function projectTerm(t) {
  const alive = isAlive(t.pid);
  return {
    address: t.address,
    name: t.name,
    state: alive ? "live" : "finished",
    reported: !!t.reported,
    turn: t.turn || 1,
    pid: t.pid,
    created_ms: t.created_ms,
    cwd: t.cwd,
    status: t.status || null,
    labels: t.labels || {},
    foreground: alive ? { name: t.fg_name || "patmat-rs", pid: t.pid, cwd: t.cwd } : null,
  };
}

const args = process.argv.slice(2);
if (args[0] === "--version") {
  process.stdout.write("hc 0.1.23-mock\n");
  process.exit(0);
}
if (args[0] === "server" && args[1] === "status") {
  const db = load();
  process.stdout.write(JSON.stringify({ core: { id: db.coreId } }) + "\n");
  process.exit(0);
}
if (args[0] === "run") {
  const sep = args.indexOf("--");
  const argv = sep >= 0 ? args.slice(sep + 1) : [];
  const nameIdx = args.indexOf("--name");
  const name = nameIdx >= 0 ? args[nameIdx + 1] : "term";
  const cwdIdx = args.indexOf("--cwd");
  const cwd = cwdIdx >= 0 ? args[cwdIdx + 1] : process.cwd();
  const child = spawn(argv[0], argv.slice(1), {
    cwd,
    detached: true,
    stdio: "ignore",
    env: process.env,
  });
  child.unref();
  const db = load();
  const addr = `t${db.nextTerm++}`;
  db.terms[addr] = {
    address: addr,
    name,
    cwd,
    pid: child.pid,
    created_ms: Date.now(),
    is_dsh: true,
    reported: false,
    fg_name: "patmat-rs",
    status: null,
    labels: {},
  };
  save(db);
  process.stdout.write(JSON.stringify({
    address: addr,
    agent: argv[0] || "cmd",
    cwd,
    state: "live",
    turn: 0,
    pid: child.pid,
    created_ms: db.terms[addr].created_ms
  }) + "\n");
  process.exit(0);
}
if (args[0] === "get") {
  const addr = args[args.length - 1];
  const db = load();
  const t = db.terms[addr];
  if (!t) {
    process.stderr.write(`{"error":"not_found"}\n`);
    process.exit(1);
  }
  process.stdout.write(JSON.stringify(projectTerm(t)) + "\n");
  process.exit(0);
}
if (args[0] === "connect") {
  const db = load();
  const terms = Object.values(db.terms).map(projectTerm);
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { terminals: terms } }) + "\n");
  process.exit(0);
}
if (args[0] === "kill") {
  const addr = args[1];
  const db = load();
  const t = db.terms[addr];
  fs.appendFileSync(closedLog, JSON.stringify({ op: "kill", addr }) + "\n");
  if (t && isAlive(t.pid)) {
    try { process.kill(t.pid, "SIGTERM"); } catch {}
  }
  process.stdout.write("{}\n");
  process.exit(0);
}
if (args[0] === "rm") {
  const addr = args[1];
  const db = load();
  fs.appendFileSync(closedLog, JSON.stringify({ op: "rm", addr }) + "\n");
  delete db.terms[addr];
  save(db);
  process.stdout.write("{}\n");
  process.exit(0);
}
if (args[0] === "send" || args[0] === "keys" || args[0] === "screen" || args[0] === "read") {
  const db = load();
  const target = args.find((a) => db.terms[a]);
  const t = target ? db.terms[target] : null;
  if (!t || t.is_dsh) {
    // STRICT WRITE SPY: ZERO pane send/keys/screen allowed on dsh terminals!
    fs.appendFileSync(spyLog, JSON.stringify({ host: "hc", args }) + "\n");
    process.stderr.write(`{"error":"forbidden_pane_input"}\n`);
    process.exit(99);
  }
  if (args[0] === "send") {
    fs.appendFileSync(notifyLog, JSON.stringify({ addr: target, args }) + "\n");
    process.stdout.write(JSON.stringify({ started: true, turn: (t.turn || 1) + 1 }) + "\n");
  } else {
    process.stdout.write("> \n");
  }
  process.exit(0);
}
process.stdout.write("{}\n");
"#;
        let p = self.mock_bin.join("hc");
        fs::write(&p, script).unwrap();
        fs::set_permissions(&p, Permissions::from_mode(0o755)).unwrap();
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(bin_path());
        c.args(args)
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", self.xdg_runtime_dir())
            .env("PATMAT_CONFIG_DIR", &self.config_dir)
            .env("PATMAT_STATE_DIR", &self.state_dir)
            .env("PATMAT_SOCKET", &self.socket_path)
            .env("PATMAT_TEST_MODE", "1")
            .env("PATH", self.path_env())
            .env("MOCK_STATE", &self.mock_state)
            .env("DEEPSEEK_API_KEY", DSH_SECRET_CANARY)
            .env("FAKE_ACP_LOG", &self.acp_log)
            .env_remove("PATMAT_SELFTEST_DSH_FAKE_AUTH")
            .env_remove("HERDR_ENV")
            .env_remove("HERDR_PANE_ID")
            .env_remove("HERDR_SOCKET_PATH")
            .env_remove("HC_TERMINAL_ID")
            .env_remove("HC_TERMINAL_SOCKET")
            .env_remove("HC_SOCKET")
            .env_remove("HC_SCOPE")
            .env_remove("CODEX_THREAD_ID");
        c
    }

    fn start_daemon(&self) {
        let mut child = self
            .cmd(&["daemon", "run"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if UnixStream::connect(&self.socket_path).is_ok() {
                *self.daemon_child.borrow_mut() = Some(child);
                return;
            }
            thread::sleep(Duration::from_millis(30));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("isolated formal-dsh daemon did not start within 6s");
    }

    fn stop_daemon_gracefully(&self) -> Value {
        let out = self.cmd(&["daemon", "stop", "--json"]).output().unwrap();
        assert!(
            out.status.success(),
            "daemon stop failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if let Some(mut child) = self.daemon_child.borrow_mut().take() {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        parse_json_stdout(&out)
    }

    fn run_manage(&self, args: &[&str], stdin_body: Option<&str>) -> Output {
        run_with_stdin(self.cmd(args), stdin_body)
    }

    fn run_herdr_parent(&self, args: &[&str], stdin_body: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "1")
            .env("HERDR_PANE_ID", "w1:p1")
            .env("HERDR_SOCKET_PATH", &self.herdr_sock);
        run_with_stdin(c, stdin_body)
    }

    fn run_hc_parent(&self, args: &[&str], stdin_body: Option<&str>) -> Output {
        let mut c = self.cmd(args);
        c.env("HERDR_ENV", "0")
            .env("HC_TERMINAL_ID", "t1")
            .env("HC_SOCKET", &self.hc_sock);
        run_with_stdin(c, stdin_body)
    }

    fn pane_write_count(&self) -> usize {
        fs::read_to_string(&self.write_spy_log)
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    }

    fn acp_events(&self) -> Vec<Value> {
        fs::read_to_string(&self.acp_log)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect()
    }

    fn exec_handle_files(&self) -> Vec<(PathBuf, Value)> {
        let dir = self.state_dir.join("exec-handles");
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) == Some("json") {
                if let Ok(raw) = fs::read_to_string(&p) {
                    if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                        out.push((p, v));
                    }
                }
            }
        }
        out
    }

    fn wait_manage_result_raw(&self, ask_id: &str) -> (Output, Value) {
        let out = self.run_manage(&["manage", "result", ask_id, "--wait", "8", "--json"], None);
        let doc = parse_json_stdout(&out);
        (out, doc)
    }

    fn wait_manage_result(&self, ask_id: &str) -> Value {
        let (out, doc) = self.wait_manage_result_raw(ask_id);
        assert!(
            out.status.success(),
            "manage result --wait failed for {ask_id}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        doc
    }

    fn spawn_unrelated_sleeper(&self) -> u32 {
        let child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        self.extra_children.borrow_mut().push(child);
        pid
    }

    fn replace_herdr_pane_with_process(&self, pane_id: &str, fg_name: &str, pid: u32) {
        let p = self.mock_state.join("herdr_state.json");
        let mut db: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        if let Some(entry) = db["panes"].get_mut(pane_id) {
            entry["fg_name"] = json!(fg_name);
            entry["fg_pid"] = json!(pid);
        }
        fs::write(&p, serde_json::to_string_pretty(&db).unwrap()).unwrap();
    }

    fn replace_hc_terminal_with_process(&self, addr: &str, fg_name: &str, pid: u32) {
        let p = self.mock_state.join("hc_state.json");
        let mut db: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        if let Some(entry) = db["terms"].get_mut(addr) {
            entry["fg_name"] = json!(fg_name);
            entry["pid"] = json!(pid);
            entry["created_ms"] = json!(1700000999999_i64);
        }
        fs::write(&p, serde_json::to_string_pretty(&db).unwrap()).unwrap();
    }
}

impl Drop for FormalDshSandbox {
    fn drop(&mut self) {
        for (_, h) in self.exec_handle_files() {
            for field in ["exec_pid", "wrapper_pid"] {
                if let Some(pid) = h[field].as_u64() {
                    if pid > 0 {
                        unsafe {
                            libc::kill(pid as libc::pid_t, libc::SIGKILL);
                        }
                    }
                }
            }
        }
        let _ = self.cmd(&["daemon", "stop", "--json"]).output();
        if let Some(mut c) = self.daemon_child.borrow_mut().take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        for mut c in self.extra_children.borrow_mut().drain(..) {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

// ============================================================================
// TEST 3: Formal `dsh` ACP execution across BOTH `herdr` & `hc`, BOTH Main Agent & Sub-Agent
// ============================================================================

#[test]
fn dsh_formal_dual_role_herdr_and_hc_full_lifecycle_acp_only() {
    let sb = FormalDshSandbox::new();
    sb.start_daemon();

    for (host, sess) in [("herdr", "main"), ("hc", "app")] {
        // ------------------------------------------------------------------
        // A. Independent Main Agent via formal `manage start --kind dsh`
        //    (ZERO selftest substitution!)
        // ------------------------------------------------------------------
        let main_name = format!("dsh-main-{host}");
        let started = parse_json_stdout(&sb.run_manage(
            &[
                "manage",
                "start",
                "--host",
                host,
                "--session",
                sess,
                "--kind",
                "dsh",
                "--cwd",
                sb.work.to_str().unwrap(),
                "--full-name",
                &main_name,
                "--prompt",
                "DIRECTIVE:ANSWER formal main turn 1",
                "--json",
            ],
            None,
        ));
        assert_eq!(
            started["ok"], true,
            "start_agent dsh on {host} failed: {started}"
        );
        let main_pane = started["data"]["pane_id"].as_str().unwrap().to_string();
        let main_inst = started["data"]["instance_id"].as_str().unwrap().to_string();
        let first_ask = started["data"]["initial_ask_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Turn 1 auto-result via ACP stream!
        let r1 = sb.wait_manage_result(&first_ask);
        assert_eq!(r1["data"]["answer"], "answered", "host={host} r1={r1}");
        assert_eq!(
            r1["data"]["result_source"], "auto_transcript",
            "host={host} r1={r1}"
        );
        assert_eq!(
            r1["data"]["auto_result"]["kind"], "final_answer",
            "host={host} r1={r1}"
        );
        assert_eq!(r1["data"]["auto_result"]["source"], "dsh_acp_events");
        assert_eq!(r1["data"]["auto_result"]["body"], "formal main turn 1");

        // Identity visible on `manage who` as `kind == "dsh"` and `agent_role == "main"`
        let list_doc = parse_json_stdout(&sb.run_manage(&["manage", "who", "--json"], None));
        let listed_main = list_doc["data"]["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["instance_id"] == main_inst)
            .unwrap_or_else(|| panic!("main dsh missing from manage who on {host}: {list_doc}"));
        assert_eq!(listed_main["kind"], "dsh");
        assert_eq!(listed_main["agent_role"], "main");
        assert_eq!(listed_main["pane_id"], main_pane);

        // `manage rename` works on `dsh` Main Agent without breaking identity!
        let renamed_name = format!("dsh-renamed-{host}");
        let ren = parse_json_stdout(&sb.run_manage(
            &["manage", "rename", &main_name, &renamed_name, "--json"],
            None,
        ));
        assert_eq!(ren["ok"], true, "rename dsh on {host} failed: {ren}");

        // Follow-up outcomes on Main Agent: clarification, no_output, failed!
        let clar = parse_json_stdout(&sb.run_manage(
            &["manage", "send", &renamed_name, "--json"],
            Some("DIRECTIVE:CLARIFY Which branch should I audit?"),
        ));
        let clar_res = sb.wait_manage_result(clar["data"]["id"].as_str().unwrap());
        assert_eq!(
            clar_res["data"]["auto_result"]["kind"], "clarification",
            "host={host} clar={clar_res}"
        );

        let no_out = parse_json_stdout(&sb.run_manage(
            &["manage", "send", &renamed_name, "--json"],
            Some("DIRECTIVE:NO_OUTPUT"),
        ));
        let (no_out_proc, no_out_res) =
            sb.wait_manage_result_raw(no_out["data"]["id"].as_str().unwrap());
        assert_eq!(
            no_out_proc.status.code(),
            Some(14),
            "host={host} no_out={no_out_res}"
        );
        assert_eq!(no_out_res["data"]["result_availability"], "no_output");
        assert_eq!(
            no_out_res["data"]["auto_result"]["kind"], "no_output",
            "host={host} no_out={no_out_res}"
        );

        let fail_turn = parse_json_stdout(&sb.run_manage(
            &["manage", "send", &renamed_name, "--json"],
            Some("DIRECTIVE:ERROR simulated_dsh_error"),
        ));
        let (fail_proc, fail_res) =
            sb.wait_manage_result_raw(fail_turn["data"]["id"].as_str().unwrap());
        assert_eq!(
            fail_proc.status.code(),
            Some(14),
            "host={host} fail={fail_res}"
        );
        assert_eq!(fail_res["data"]["result_availability"], "failed");
        assert_eq!(
            fail_res["data"]["auto_result"]["kind"], "failed",
            "host={host} fail={fail_res}"
        );

        // Explicit `manage ask` (`ask_agent`) completed by real nested MCP `reply` from inside `dsh`!
        let exp_ask = parse_json_stdout(&sb.run_manage(
            &["manage", "ask", &renamed_name, "--json"],
            Some("DIRECTIVE:REPLY"),
        ));
        assert_eq!(
            exp_ask["ok"], true,
            "manage ask dsh on {host} failed: {exp_ask}"
        );
        let exp_ask_id = exp_ask["data"]["id"].as_str().unwrap().to_string();
        let exp_res = sb.wait_manage_result(&exp_ask_id);
        assert_eq!(
            exp_res["data"]["result_source"], "explicit_reply",
            "host={host} exp={exp_res}"
        );
        assert!(
            exp_res["data"]["reply"]["body"]
                .as_str()
                .unwrap_or("")
                .contains(&format!("Ack {exp_ask_id}")),
            "nested MCP reply body unexpected on {host}: {exp_res}"
        );

        // Approval block on Main Agent: `DIRECTIVE:PERMISSION` -> NEVER auto-approved!
        // `manage peek` exposes live ACP approval + one-time `prompt_id` -> `manage answer` unblocks!
        let perm_send = parse_json_stdout(&sb.run_manage(
            &["manage", "send", &renamed_name, "--json"],
            Some("DIRECTIVE:PERMISSION ANSWER=approved main migration"),
        ));
        let perm_ask = perm_send["data"]["id"].as_str().unwrap().to_string();
        let mut main_prompt_id = String::new();
        wait_until(
            Duration::from_secs(6),
            &format!("main dsh on {host} enters ACP approval block"),
            || {
                let pk = parse_json_stdout(
                    &sb.run_manage(&["manage", "peek", &renamed_name, "--json"], None),
                );
                if pk["ok"] == true && pk["data"]["host_status"] == "blocked" {
                    if let Some(pid) = pk["data"]["blocking"]["prompt_id"].as_str() {
                        main_prompt_id = pid.to_string();
                        return true;
                    }
                }
                false
            },
        );
        let still_pend =
            parse_json_stdout(&sb.run_manage(&["manage", "result", &perm_ask, "--json"], None));
        assert_eq!(
            still_pend["data"]["answer"], "pending",
            "approval must NEVER auto-approve!"
        );

        let ans_main = parse_json_stdout(&sb.run_manage(
            &[
                "manage",
                "answer",
                &renamed_name,
                "--prompt-id",
                &main_prompt_id,
                "--choice",
                "yes",
                "--json",
            ],
            None,
        ));
        assert_eq!(
            ans_main["ok"], true,
            "manage answer dsh on {host} failed: {ans_main}"
        );
        let perm_done = sb.wait_manage_result(&perm_ask);
        assert_eq!(
            perm_done["data"]["auto_result"]["kind"], "final_answer",
            "perm_done={perm_done}"
        );
        assert!(
            perm_done["data"]["auto_result"]["body"]
                .as_str()
                .unwrap_or("")
                .contains("approved main migration"),
            "expected approved answer body: {perm_done}"
        );

        // `manage interrupt` on active `DIRECTIVE:SLOW` cancels via ACP `session/cancel` and preserves session!
        let slow_send = parse_json_stdout(&sb.run_manage(
            &["manage", "send", &renamed_name, "--json"],
            Some("DIRECTIVE:SLOW 30000"),
        ));
        let _slow_ask = slow_send["data"]["id"].as_str().unwrap().to_string();
        wait_until(
            Duration::from_secs(5),
            &format!("main dsh on {host} working on SLOW turn"),
            || {
                let pk = parse_json_stdout(
                    &sb.run_manage(&["manage", "peek", &renamed_name, "--json"], None),
                );
                pk["data"]["host_status"] == "working"
            },
        );
        let intr = parse_json_stdout(
            &sb.run_manage(&["manage", "interrupt", &renamed_name, "--json"], None),
        );
        assert_eq!(
            intr["ok"], true,
            "manage interrupt dsh on {host} failed: {intr}"
        );
        assert_eq!(intr["data"]["stop_status"], "interrupted");
        assert_eq!(intr["data"]["session_preserved"], true);

        // Subsequent turn on the EXACT SAME preserved session succeeds!
        let after_intr = parse_json_stdout(&sb.run_manage(
            &["manage", "send", &renamed_name, "--json"],
            Some("DIRECTIVE:ANSWER survived interrupt"),
        ));
        let after_intr_res = sb.wait_manage_result(after_intr["data"]["id"].as_str().unwrap());
        assert_eq!(
            after_intr_res["data"]["auto_result"]["body"],
            "survived interrupt"
        );

        // ------------------------------------------------------------------
        // B. Managed Sub-Agent via formal parent `spawn dsh`
        // ------------------------------------------------------------------
        let run_parent = |args: &[&str], stdin_body: Option<&str>| -> Output {
            if host == "herdr" {
                sb.run_herdr_parent(args, stdin_body)
            } else {
                sb.run_hc_parent(args, stdin_body)
            }
        };

        let sub_name = format!("dsh-sub-{host}");
        let sp_out = run_parent(
            &[
                "spawn",
                "dsh",
                "--cwd",
                sb.work.to_str().unwrap(),
                "--full-name",
                &sub_name,
                "--prompt",
                "DIRECTIVE:ANSWER formal subagent turn 1",
                "--json",
            ],
            None,
        );
        assert!(
            sp_out.status.success(),
            "spawn dsh on {host} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sp_out.stdout),
            String::from_utf8_lossy(&sp_out.stderr)
        );
        let sp_doc = parse_json_stdout(&sp_out);
        let sub_ask1 = sp_doc["data"]["initial_ask_id"]
            .as_str()
            .unwrap()
            .to_string();
        let sub_r1 = sb.wait_manage_result(&sub_ask1);
        assert_eq!(sub_r1["data"]["result_source"], "auto_transcript");
        assert_eq!(
            sub_r1["data"]["auto_result"]["body"],
            "formal subagent turn 1"
        );

        // Sub-agent approval block via parent `peek` + parent `answer` (strictly ACP)!
        let sub_perm = parse_json_stdout(&run_parent(
            &["ask", &sub_name, "--json"],
            Some("DIRECTIVE:PERMISSION ANSWER=approved sub tool"),
        ));
        assert_eq!(
            sub_perm["ok"], true,
            "ask dsh sub on {host} failed: {sub_perm}"
        );
        let sub_perm_ask = sub_perm["data"]["id"].as_str().unwrap().to_string();
        let mut sub_prompt_id = String::new();
        wait_until(
            Duration::from_secs(6),
            &format!("sub dsh on {host} enters ACP approval block"),
            || {
                let pk = parse_json_stdout(&run_parent(&["peek", &sub_name, "--json"], None));
                if pk["ok"] == true && pk["data"]["host_status"] == "blocked" {
                    if let Some(pid) = pk["data"]["blocking"]["prompt_id"].as_str() {
                        sub_prompt_id = pid.to_string();
                        return true;
                    }
                }
                false
            },
        );
        let sub_ans = parse_json_stdout(&run_parent(
            &[
                "answer",
                &sub_name,
                "--prompt-id",
                &sub_prompt_id,
                "--choice",
                "1",
                "--json",
            ],
            None,
        ));
        assert_eq!(
            sub_ans["ok"], true,
            "parent answer dsh on {host} failed: {sub_ans}"
        );
        let sub_perm_done = sb.wait_manage_result(&sub_perm_ask);
        assert_eq!(sub_perm_done["data"]["auto_result"]["kind"], "final_answer");

        // Sub-agent `steer`:
        // 1) While `working` -> truthful ACP single-in-flight `unsupported` (ZERO pane writes!)
        // 2) `stop` via ACP `session/cancel` -> session preserved!
        // 3) While `awaiting_reply` (`DIRECTIVE:AWAIT_STEER`) -> ACP steer succeeds & unblocks turn!
        let sub_slow = parse_json_stdout(&run_parent(
            &["ask", &sub_name, "--json"],
            Some("DIRECTIVE:SLOW 30000"),
        ));
        assert_eq!(sub_slow["ok"], true);
        wait_until(
            Duration::from_secs(5),
            &format!("sub dsh on {host} working on SLOW"),
            || {
                let pk = parse_json_stdout(&run_parent(&["peek", &sub_name, "--json"], None));
                pk["data"]["host_status"] == "working"
            },
        );
        let steer_busy = run_parent(&["steer", &sub_name, "--json"], Some("redirect while busy"));
        let steer_busy_doc = parse_json_stdout(&steer_busy);
        assert_eq!(
            steer_busy_doc["data"]["steer_status"], "unsupported",
            "dsh working steer must truthfully report unsupported: {steer_busy_doc}"
        );
        let sub_stop = parse_json_stdout(&run_parent(&["stop", &sub_name, "--json"], None));
        assert_eq!(
            sub_stop["ok"], true,
            "stop dsh sub on {host} failed: {sub_stop}"
        );
        assert_eq!(sub_stop["data"]["stop_status"], "interrupted");
        assert_eq!(sub_stop["data"]["turn_state"], "closed");
        assert_eq!(sub_stop["data"]["terminal_outcome"], "interrupted");

        // Steer while `awaiting_reply` via ACP!
        let sub_wait_steer = parse_json_stdout(&run_parent(
            &["ask", &sub_name, "--json"],
            Some("DIRECTIVE:AWAIT_STEER"),
        ));
        assert_eq!(sub_wait_steer["ok"], true);
        let wait_steer_ask = sub_wait_steer["data"]["id"].as_str().unwrap().to_string();
        wait_until(
            Duration::from_secs(6),
            &format!("sub dsh on {host} enters idle/awaiting_reply"),
            || {
                let res =
                    parse_json_stdout(&run_parent(&["result", &wait_steer_ask, "--json"], None));
                res["data"]["turn_state"] == "awaiting_reply"
            },
        );
        let steer_ok = parse_json_stdout(&run_parent(
            &["steer", &sub_name, "--json"],
            Some("STEER_REPLY:steered via ACP cleanly"),
        ));
        assert_eq!(
            steer_ok["ok"], true,
            "steer awaiting_reply dsh on {host} failed: {steer_ok}"
        );
        assert_eq!(steer_ok["data"]["steer_status"], "injected");
        let mut steered_res = Value::Null;
        wait_until(
            Duration::from_secs(6),
            &format!("steered dsh sub on {host} delivers explicit reply"),
            || {
                let d = parse_json_stdout(
                    &sb.run_manage(&["manage", "result", &wait_steer_ask, "--json"], None),
                );
                let ok = d["data"]["answer"] == "answered";
                steered_res = d;
                ok
            },
        );
        assert_eq!(
            steered_res["data"]["reply"]["body"],
            "steered via ACP cleanly"
        );

        // Verified `dismiss` cleanly closes the sub-agent!
        let dis = parse_json_stdout(&run_parent(&["dismiss", &sub_name, "--json"], None));
        assert_eq!(dis["ok"], true, "dismiss dsh sub on {host} failed: {dis}");

        // Replacement-instance protection (AC4): spawn a second sub-agent, replace its host
        // pane/terminal with an unrelated live `sleep` process, then call `dismiss` -> MUST NEVER
        // kill the replacement process!
        let sub2_name = format!("dsh-replace-{host}");
        let sp2 = parse_json_stdout(&run_parent(
            &[
                "spawn",
                "dsh",
                "--cwd",
                sb.work.to_str().unwrap(),
                "--full-name",
                &sub2_name,
                "--json",
            ],
            None,
        ));
        assert_eq!(sp2["ok"], true);
        let sub2_pane = sp2["data"]["pane_id"].as_str().unwrap().to_string();
        let replacement_pid = sb.spawn_unrelated_sleeper();
        if host == "herdr" {
            sb.replace_herdr_pane_with_process(&sub2_pane, "vim", replacement_pid);
        } else {
            sb.replace_hc_terminal_with_process(&sub2_pane, "vim", replacement_pid);
        }
        let _dis2 = run_parent(&["dismiss", &sub2_name, "--force", "--json"], None);
        thread::sleep(Duration::from_millis(150));
        assert!(
            is_pid_alive(replacement_pid),
            "cleanup/dismiss on {host} MUST NEVER kill an unrelated replacement process (pid={replacement_pid})!"
        );
    }

    // ------------------------------------------------------------------
    // C. Hard Safety & Credential Isolation Invariants across BOTH hosts
    // ------------------------------------------------------------------
    assert_eq!(
        sb.pane_write_count(),
        0,
        "ZERO pane send/keys/read_screen calls allowed for dsh; spy log:\n{}",
        fs::read_to_string(&sb.write_spy_log).unwrap_or_default()
    );
    assert_eq!(
        fs::read_to_string(sb.home.join(".dsh/sentinel.txt")).unwrap(),
        "USER_HOME_DSH_UNTOUCHED"
    );
    let dsh_homes_dir = sb.state_dir.join("dsh-homes");
    assert!(dsh_homes_dir.is_dir());
    assert_eq!(
        fs::metadata(&dsh_homes_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for (p, v) in sb.exec_handle_files() {
        assert!(
            !v.to_string().contains(DSH_SECRET_CANARY),
            "API key leaked into exec-handle {}!",
            p.display()
        );
    }
    let db_bytes = fs::read(sb.state_dir.join("patmat.db")).unwrap_or_default();
    assert!(
        !String::from_utf8_lossy(&db_bytes).contains(DSH_SECRET_CANARY),
        "API key leaked into SQLite patmat.db!"
    );
}

// ============================================================================
// TEST 4: Cross-Restart `dsh` ACP Reattach (`CompletedWhileDetached`,
//         `BlockedWhileDetached`, & Negative `ContinuityGap`) on BOTH `herdr` & `hc`
// ============================================================================

#[test]
fn dsh_cross_restart_reattach_completed_blocked_and_continuity_gaps_herdr_and_hc() {
    let sb = FormalDshSandbox::new();
    sb.start_daemon();

    // ------------------------------------------------------------------
    // 1. Launch BOTH roles across BOTH hosts:
    //    - `herdr` IndependentMainAgent (`main-herdr`) -> tests `CompletedWhileDetached`
    //    - `hc`    ManagedSubAgent      (`sub-hc`)     -> tests `CompletedWhileDetached`
    //    - `hc`    IndependentMainAgent (`main-hc`)    -> tests `BlockedWhileDetached`
    //    - `herdr` ManagedSubAgent      (`sub-herdr`)  -> tests `BlockedWhileDetached`
    // ------------------------------------------------------------------
    let m_herdr = parse_json_stdout(&sb.run_manage(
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
            sb.work.to_str().unwrap(),
            "--full-name",
            "main-herdr",
            "--no-prompt",
            "--json",
        ],
        None,
    ));
    assert_eq!(m_herdr["ok"], true, "start main-herdr failed: {m_herdr}");
    let m_herdr_inst = m_herdr["data"]["instance_id"].as_str().unwrap().to_string();

    let s_hc = parse_json_stdout(&sb.run_hc_parent(
        &[
            "spawn",
            "dsh",
            "--cwd",
            sb.work.to_str().unwrap(),
            "--full-name",
            "sub-hc",
            "--json",
        ],
        None,
    ));
    assert_eq!(s_hc["ok"], true, "spawn sub-hc failed: {s_hc}");
    let s_hc_inst = s_hc["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    let m_hc = parse_json_stdout(&sb.run_manage(
        &[
            "manage",
            "start",
            "--host",
            "hc",
            "--session",
            "app",
            "--kind",
            "dsh",
            "--cwd",
            sb.work.to_str().unwrap(),
            "--full-name",
            "main-hc",
            "--no-prompt",
            "--json",
        ],
        None,
    ));
    assert_eq!(m_hc["ok"], true, "start main-hc failed: {m_hc}");
    let m_hc_inst = m_hc["data"]["instance_id"].as_str().unwrap().to_string();

    let s_herdr = parse_json_stdout(&sb.run_herdr_parent(
        &[
            "spawn",
            "dsh",
            "--cwd",
            sb.work.to_str().unwrap(),
            "--full-name",
            "sub-herdr",
            "--json",
        ],
        None,
    ));
    assert_eq!(s_herdr["ok"], true, "spawn sub-herdr failed: {s_herdr}");
    let s_herdr_inst = s_herdr["data"]["child_instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    let find_handle = |inst_id: &str| -> (PathBuf, Value) {
        sb.exec_handle_files()
            .into_iter()
            .find(|(_, v)| v["instance_id"] == inst_id)
            .unwrap_or_else(|| panic!("missing exec-handle for {inst_id}"))
    };
    let (_, h_m_herdr) = find_handle(&m_herdr_inst);
    let (_, h_s_hc) = find_handle(&s_hc_inst);
    let (_, h_m_hc) = find_handle(&m_hc_inst);
    let (_, h_s_herdr) = find_handle(&s_herdr_inst);

    let orig_pids = [
        (
            "main-herdr",
            h_m_herdr["exec_pid"].as_u64().unwrap() as u32,
            h_m_herdr["wrapper_pid"].as_u64().unwrap() as u32,
            h_m_herdr["acp_session_id"].as_str().unwrap().to_string(),
        ),
        (
            "sub-hc",
            h_s_hc["exec_pid"].as_u64().unwrap() as u32,
            h_s_hc["wrapper_pid"].as_u64().unwrap() as u32,
            h_s_hc["acp_session_id"].as_str().unwrap().to_string(),
        ),
        (
            "main-hc",
            h_m_hc["exec_pid"].as_u64().unwrap() as u32,
            h_m_hc["wrapper_pid"].as_u64().unwrap() as u32,
            h_m_hc["acp_session_id"].as_str().unwrap().to_string(),
        ),
        (
            "sub-herdr",
            h_s_herdr["exec_pid"].as_u64().unwrap() as u32,
            h_s_herdr["wrapper_pid"].as_u64().unwrap() as u32,
            h_s_herdr["acp_session_id"].as_str().unwrap().to_string(),
        ),
    ];

    // ------------------------------------------------------------------
    // 2. Dispatch 4 active turns gated on temp files, then run REAL `patmat daemon stop`!
    // ------------------------------------------------------------------
    let gate_m_herdr = sb.work.join("gate-m-herdr");
    let gate_s_hc = sb.work.join("gate-s-hc");
    let gate_m_hc = sb.work.join("gate-m-hc");
    let gate_s_herdr = sb.work.join("gate-s-herdr");

    let ask_m_herdr = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "main-herdr", "--json"],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE {} completed herdr main while detached",
            gate_m_herdr.display()
        )),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_s_hc = parse_json_stdout(&sb.run_hc_parent(
        &["ask", "sub-hc", "--json"],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE {} completed hc sub while detached",
            gate_s_hc.display()
        )),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_m_hc = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "main-hc", "--json"],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE_PERMISSION {} unblocked hc main after restart",
            gate_m_hc.display()
        )),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_s_herdr = parse_json_stdout(&sb.run_herdr_parent(
        &["ask", "sub-herdr", "--json"],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE_PERMISSION {} unblocked herdr sub after restart",
            gate_s_herdr.display()
        )),
    ))["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    wait_until(
        Duration::from_secs(6),
        "all 4 prompts received before stop",
        || {
            sb.acp_events()
                .iter()
                .filter(|e| e["event"] == "prompt_received")
                .count()
                >= 4
        },
    );

    // Manual `patmat daemon stop`!
    let stop_doc = sb.stop_daemon_gracefully();
    assert_eq!(stop_doc["ok"], true, "daemon stop failed: {stop_doc}");

    // ALL 4 original `dsh_pid` & `wrapper_pid` processes MUST survive Daemon stop!
    for (label, dsh_pid, wrap_pid, _) in &orig_pids {
        assert!(
            is_pid_alive(*dsh_pid),
            "{label} dsh_pid={dsh_pid} died on daemon stop!"
        );
        assert!(
            is_pid_alive(*wrap_pid),
            "{label} wrapper_pid={wrap_pid} died on daemon stop!"
        );
    }

    // Trigger all 4 gates WHILE DAEMON IS COMPLETELY STOPPED!
    for gate in [&gate_m_herdr, &gate_s_hc, &gate_m_hc, &gate_s_herdr] {
        fs::write(gate, "go\n").unwrap();
    }
    thread::sleep(Duration::from_millis(350));

    // ------------------------------------------------------------------
    // 3. Restart fresh Daemon -> verify startup reattach decisions & exact 1 execution!
    // ------------------------------------------------------------------
    sb.start_daemon();

    let status_doc = parse_json_stdout(&sb.cmd(&["daemon", "status", "--json"]).output().unwrap());
    assert_eq!(status_doc["ok"], true, "daemon status failed: {status_doc}");
    let decisions = status_doc["data"]["reattach_decisions"]
        .as_array()
        .expect("daemon status must expose reattach_decisions");
    assert!(
        decisions.len() >= 4,
        "expected >= 4 reattach_decisions after restart, got: {status_doc}"
    );
    let find_dec = |inst_id: &str| -> &Value {
        decisions
            .iter()
            .find(|d| d["instance_id"] == inst_id)
            .unwrap_or_else(|| panic!("missing reattach decision for {inst_id}: {decisions:?}"))
    };
    assert_eq!(find_dec(&m_herdr_inst)["outcome"], "reattached");
    assert_eq!(
        find_dec(&m_herdr_inst)["task_status"],
        "completed_while_detached"
    );
    assert_eq!(find_dec(&s_hc_inst)["outcome"], "reattached");
    assert_eq!(
        find_dec(&s_hc_inst)["task_status"],
        "completed_while_detached"
    );
    assert_eq!(find_dec(&m_hc_inst)["outcome"], "reattached");
    assert_eq!(
        find_dec(&m_hc_inst)["task_status"],
        "blocked_while_detached"
    );
    assert_eq!(find_dec(&s_herdr_inst)["outcome"], "reattached");
    assert_eq!(
        find_dec(&s_herdr_inst)["task_status"],
        "blocked_while_detached"
    );

    // 3a. `CompletedWhileDetached` results collected immediately without re-dispatch!
    let res_m_herdr = sb.wait_manage_result(&ask_m_herdr);
    assert_eq!(
        res_m_herdr["data"]["auto_result"]["body"],
        "completed herdr main while detached"
    );
    let res_s_hc = sb.wait_manage_result(&ask_s_hc);
    assert_eq!(
        res_s_hc["data"]["auto_result"]["body"],
        "completed hc sub while detached"
    );

    // 3b. `BlockedWhileDetached` stays pending (NEVER auto-approved!), then authorized
    //     `manage answer` (for `main-hc`) and parent `answer` (for `sub-herdr`) unblock them!
    let pend_m_hc =
        parse_json_stdout(&sb.run_manage(&["manage", "result", &ask_m_hc, "--json"], None));
    assert_eq!(pend_m_hc["data"]["answer"], "pending");
    let pend_s_herdr =
        parse_json_stdout(&sb.run_manage(&["manage", "result", &ask_s_herdr, "--json"], None));
    assert_eq!(pend_s_herdr["data"]["answer"], "pending");

    let pk_m_hc = parse_json_stdout(&sb.run_manage(&["manage", "peek", "main-hc", "--json"], None));
    assert_eq!(
        pk_m_hc["data"]["host_status"], "blocked",
        "main-hc peek: {pk_m_hc}"
    );
    let pid_m_hc = pk_m_hc["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ans_m_hc = parse_json_stdout(&sb.run_manage(
        &[
            "manage",
            "answer",
            "main-hc",
            "--prompt-id",
            &pid_m_hc,
            "--choice",
            "yes",
            "--json",
        ],
        None,
    ));
    assert_eq!(
        ans_m_hc["ok"], true,
        "manage answer main-hc after restart failed: {ans_m_hc}"
    );
    let res_m_hc = sb.wait_manage_result(&ask_m_hc);
    assert_eq!(
        res_m_hc["data"]["auto_result"]["body"],
        "unblocked hc main after restart"
    );

    let pk_s_herdr =
        parse_json_stdout(&sb.run_herdr_parent(&["peek", "sub-herdr", "--json"], None));
    assert_eq!(
        pk_s_herdr["data"]["host_status"], "blocked",
        "sub-herdr peek: {pk_s_herdr}"
    );
    let pid_s_herdr = pk_s_herdr["data"]["blocking"]["prompt_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ans_s_herdr = parse_json_stdout(&sb.run_herdr_parent(
        &[
            "answer",
            "sub-herdr",
            "--prompt-id",
            &pid_s_herdr,
            "--choice",
            "1",
            "--json",
        ],
        None,
    ));
    assert_eq!(
        ans_s_herdr["ok"], true,
        "parent answer sub-herdr after restart failed: {ans_s_herdr}"
    );
    let res_s_herdr = sb.wait_manage_result(&ask_s_herdr);
    assert_eq!(
        res_s_herdr["data"]["auto_result"]["body"],
        "unblocked herdr sub after restart"
    );

    // 3c. Verify ORIGINAL PIDs + ACP session IDs unchanged AND EXACT 1 `prompt_received` per turn!
    let evs_after = sb.acp_events();
    let prompt_count_after = evs_after
        .iter()
        .filter(|e| e["event"] == "prompt_received")
        .count();
    assert_eq!(
        prompt_count_after, 4,
        "MUST have EXACT 1 execution per detached turn (4 total, ZERO re-dispatch!); events={evs_after:?}"
    );
    for (idx, inst_id) in [&m_herdr_inst, &s_hc_inst, &m_hc_inst, &s_herdr_inst]
        .iter()
        .enumerate()
    {
        let (_, cur_h) = find_handle(inst_id);
        assert_eq!(cur_h["exec_pid"].as_u64().unwrap() as u32, orig_pids[idx].1);
        assert_eq!(
            cur_h["wrapper_pid"].as_u64().unwrap() as u32,
            orig_pids[idx].2
        );
        assert_eq!(cur_h["acp_session_id"].as_str().unwrap(), orig_pids[idx].3);
    }

    // ------------------------------------------------------------------
    // 4. Negative `ContinuityGap` proofs across a second restart:
    //    - `main-herdr`: tamper `acp_session_id` -> `session_id_mismatch`
    //    - `sub-hc`: tamper `active_request_id` -> `active_turn_binding_mismatch`
    //    - `main-hc`: replace host terminal with unrelated live process -> replacement untouched!
    //    - `sub-herdr`: kill original `dsh` process -> `process_exited`
    //    NONE may silently recreate, re-dispatch, or kill replacement instances!
    // ------------------------------------------------------------------
    let _ = sb.stop_daemon_gracefully();

    let (p_mh, mut v_mh) = find_handle(&m_herdr_inst);
    v_mh["acp_session_id"] = json!("forged-acp-session-999");
    fs::write(&p_mh, serde_json::to_string_pretty(&v_mh).unwrap()).unwrap();

    let (p_shc, mut v_shc) = find_handle(&s_hc_inst);
    v_shc["active_request_id"] = json!("ask_forgedwrongbinding000000000000");
    fs::write(&p_shc, serde_json::to_string_pretty(&v_shc).unwrap()).unwrap();

    let replacement_pid = sb.spawn_unrelated_sleeper();
    let main_hc_pane = h_m_hc["pane_id"].as_str().unwrap().to_string();
    sb.replace_hc_terminal_with_process(&main_hc_pane, "nvim", replacement_pid);

    unsafe {
        libc::kill(orig_pids[3].1 as libc::pid_t, libc::SIGKILL);
        libc::kill(orig_pids[3].2 as libc::pid_t, libc::SIGKILL);
    }
    thread::sleep(Duration::from_millis(120));

    sb.start_daemon();
    let status2 = parse_json_stdout(&sb.cmd(&["daemon", "status", "--json"]).output().unwrap());
    let decs2 = status2["data"]["reattach_decisions"].as_array().unwrap();
    let find_dec2 = |inst_id: &str| -> &Value {
        decs2
            .iter()
            .find(|d| d["instance_id"] == inst_id)
            .unwrap_or_else(|| panic!("missing gap decision for {inst_id}: {decs2:?}"))
    };

    for inst_id in [&m_herdr_inst, &s_hc_inst, &m_hc_inst, &s_herdr_inst] {
        let d = find_dec2(inst_id);
        assert_eq!(
            d["outcome"], "continuity_gap",
            "expected continuity_gap for {inst_id}: {d}"
        );
        assert_eq!(
            d["allow_silent_redispatch"], false,
            "allow_silent_redispatch MUST be false: {d}"
        );
    }
    assert_eq!(find_dec2(&m_herdr_inst)["gap"], "acp_session_mismatch");
    assert_eq!(find_dec2(&s_hc_inst)["gap"], "request_mismatch");

    assert!(
        is_pid_alive(replacement_pid),
        "continuity gap handling MUST NEVER kill unrelated replacement process!"
    );
    let evs_final = sb.acp_events();
    assert_eq!(
        evs_final
            .iter()
            .filter(|e| e["event"] == "prompt_received")
            .count(),
        4,
        "continuity gaps MUST NEVER trigger silent re-dispatch!"
    );
    assert_eq!(sb.pane_write_count(), 0);
}

// ============================================================================
// TEST 5: Background Grok auto-result persistence without get_result/list_tasks
//         + NoOutput completed_at == None + get_result Grok CLI label (FIX-12)
// ============================================================================

#[test]
fn grok_background_auto_result_persists_without_get_result_and_no_output_keeps_open_state() {
    let sb = GrokSandbox::new(|shared, _| {
        json!([
            {
                "pane_id": "w1:p1",
                "name": "parent-codex",
                "agent": "codex",
                "agent_status": "idle",
                "cwd": shared.to_string_lossy(),
                "tab_id": "t1",
                "terminal_id": "term_w1:p1",
                "agent_session": { "agent": "codex", "kind": "id", "source": "herdr:codex", "value": "parent-codex-bg-1" },
                "state_change_seq": 1,
                "tokens": { "name": "parent-codex", "short": "Parent", "role": "lead" }
            },
            {
                "pane_id": "w1:p2",
                "name": "grok-main",
                "agent": "grok",
                "agent_status": "idle",
                "cwd": shared.to_string_lossy(),
                "tab_id": "t2",
                "terminal_id": "term_w1:p2",
                "agent_session": { "agent": "grok", "kind": "id", "source": "herdr:grok", "value": GROK_MAIN_SID },
                "state_change_seq": 1,
                "tokens": { "name": "grok-main", "short": "Grok", "role": "impl" }
            }
        ])
    });
    fs::write(sb.mock_state.join("spawn_sid_grok.txt"), GROK_CHILD_SID).unwrap();
    sb.write_grok_summary(GROK_MAIN_SID, &sb.project_shared);
    sb.write_grok_summary(GROK_CHILD_SID, &sb.project_shared);
    sb.start_daemon();

    // 1. Dispatch a management `send` (auto_result) and `ask` (explicit_reply), then close ALL
    //    management CLI processes. NEVER call `get_result` or `list_tasks`!
    let bg_send = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "grok-main", "-s", "Grok bg", "--json"],
        Some("Background Grok task"),
    ));
    assert_eq!(bg_send["ok"], true, "manage send failed: {bg_send}");
    let bg_send_id = bg_send["data"]["id"].as_str().unwrap().to_string();

    let bg_exp = parse_json_stdout(&sb.run_manage(
        &[
            "manage",
            "ask",
            "grok-main",
            "-s",
            "Grok explicit",
            "--json",
        ],
        Some("Explicit Grok question"),
    ));
    assert_eq!(bg_exp["ok"], true, "manage ask failed: {bg_exp}");
    let bg_exp_id = bg_exp["data"]["id"].as_str().unwrap().to_string();

    // Append final Grok responses to transcript while ZERO management connections exist.
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_user_entry(
            &format!("[pat&mat send {bg_send_id}] Background Grok task"),
            2000,
        ),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_assistant_final_entry("Grok background observer persisted answer.", 2200),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_user_entry(
            &format!("[pat&mat ask {bg_exp_id}] Explicit Grok question"),
            2300,
        ),
    );
    sb.append_grok_history(
        GROK_MAIN_SID,
        &grok_assistant_final_entry("MUST_NOT_AUTO_COMPLETE_EXPLICIT", 2400),
    );

    // Independently observe SQLite read-only WITHOUT calling `get_result` or `list_tasks`!
    wait_until(
        Duration::from_secs(5),
        "background observer persists Grok auto_result to SQLite",
        || {
            let Ok(store) = Store::open_readonly(&sb.state_dir) else {
                return false;
            };
            store
                .get_ask_record(&bg_send_id)
                .ok()
                .flatten()
                .and_then(|r| r.task_meta)
                .is_some_and(|m| m.auto_result_saved_at.is_some())
        },
    );

    let ro_store = Store::open_readonly(&sb.state_dir).unwrap();
    let saved_send = ro_store.get_ask_record(&bg_send_id).unwrap().unwrap();
    let send_meta = saved_send.task_meta.as_ref().unwrap();
    assert_eq!(send_meta.result_source, ResultSource::AutoTranscript);
    assert_eq!(send_meta.result_availability, ResultAvailability::Available);
    assert_eq!(
        send_meta.auto_result_kind,
        Some(AutoResultKind::FinalAnswer)
    );
    assert_eq!(
        send_meta.auto_result_body.as_deref(),
        Some("Grok background observer persisted answer.")
    );
    assert!(send_meta.completed_at.is_some());

    // Explicit `ask` MUST remain untouched by the background scanner!
    let saved_exp = ro_store.get_ask_record(&bg_exp_id).unwrap().unwrap();
    let exp_meta = saved_exp.task_meta.as_ref().unwrap();
    assert_eq!(exp_meta.auto_result_saved_at, None);
    assert_eq!(exp_meta.completed_at, None);
    assert_eq!(exp_meta.result_source, ResultSource::None);
    drop(ro_store);

    // 2. Grok sub-agent `no_output`: background observer commits `no_output` with
    //    `completed_at == None` and `awaiting_reply`, `patmat result` (get_result.rs) reports
    //    `Grok turn` with `ErrorCode::NoReply`, and subsequent explicit reply sets `completed_at`.
    let sp = parse_json_stdout(&sb.run_peer(
        "w1:p1",
        &[
            "spawn",
            "grok",
            "--cwd",
            &sb.project_shared.to_string_lossy(),
            "--full-name",
            "grok-bg-sub",
            "--prompt",
            "Silent grok sub turn",
            "--json",
        ],
        None,
    ));
    assert_eq!(sp["ok"], true, "spawn grok failed: {sp}");
    let child_pane = sp["data"]["pane_id"].as_str().unwrap().to_string();
    let sub_ask_id = sp["data"]["initial_ask_id"].as_str().unwrap().to_string();

    sb.append_grok_history(
        GROK_CHILD_SID,
        &grok_user_entry(
            &format!("[pat&mat ask {sub_ask_id}] Silent grok sub turn"),
            3000,
        ),
    );
    sb.append_grok_history(GROK_CHILD_SID, &grok_assistant_final_entry("   ", 3100));

    wait_until(
        Duration::from_secs(5),
        "background observer persists Grok sub-agent no_output to SQLite",
        || {
            let Ok(store) = Store::open_readonly(&sb.state_dir) else {
                return false;
            };
            store
                .get_ask_record(&sub_ask_id)
                .ok()
                .flatten()
                .and_then(|r| r.task_meta)
                .is_some_and(|m| m.auto_result_saved_at.is_some())
        },
    );

    let ro_store = Store::open_readonly(&sb.state_dir).unwrap();
    let sub_no_rec = ro_store.get_ask_record(&sub_ask_id).unwrap().unwrap();
    let sub_no_meta = sub_no_rec.task_meta.as_ref().unwrap();
    assert_eq!(sub_no_meta.auto_result_kind, Some(AutoResultKind::NoOutput));
    assert_eq!(
        sub_no_meta.result_availability,
        ResultAvailability::NoOutput
    );
    assert_eq!(sub_no_meta.result_source, ResultSource::AutoTranscript);
    assert_eq!(sub_no_meta.completed_at, None);
    assert_eq!(sub_no_rec.turn_state, Some(ManagedTurnState::AwaitingReply));
    drop(ro_store);

    let peer_res_out = sb.run_peer("w1:p1", &["result", &sub_ask_id, "--json"], None);
    assert_eq!(peer_res_out.status.code(), Some(14));
    let peer_res = parse_json_stdout(&peer_res_out);
    assert_eq!(peer_res["error"]["code"], "no_reply", "peer_res={peer_res}");
    assert!(
        peer_res["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("Grok turn"),
        "expected Grok CLI label in get_result error message: {peer_res}"
    );
    assert!(peer_res["data"]["completed_at"].is_null());

    assert!(
        sb.run_peer(
            &child_pane,
            &["reply", &sub_ask_id, "--json"],
            Some("Explicit Grok answer after no_output"),
        )
        .status
        .success()
    );
    let ro_store = Store::open_readonly(&sb.state_dir).unwrap();
    let sub_replied = ro_store.get_ask_record(&sub_ask_id).unwrap().unwrap();
    assert_eq!(sub_replied.turn_state, Some(ManagedTurnState::Closed));
    assert!(
        sub_replied
            .task_meta
            .as_ref()
            .unwrap()
            .completed_at
            .is_some()
    );
}

// ============================================================================
// TEST 6: Background `dsh` auto-result persistence without get_result/list_tasks
//         + NoOutput completed_at == None + get_result dsh CLI label (FIX-12)
// ============================================================================

#[test]
fn dsh_background_auto_result_persists_without_get_result_and_no_output_reports_dsh_label() {
    let sb = FormalDshSandbox::new();
    sb.start_daemon();

    // 1. Launch formal `dsh` Main Agent and send a gated turn, then close ALL management commands
    //    and NEVER call `get_result` or `list_tasks`!
    let started = parse_json_stdout(&sb.run_manage(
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
            sb.work.to_str().unwrap(),
            "--full-name",
            "dsh-bg-main",
            "--no-prompt",
            "--json",
        ],
        None,
    ));
    assert_eq!(started["ok"], true, "start dsh-bg-main failed: {started}");

    let gate = sb.work.join("gate-dsh-bg");
    let sent = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "dsh-bg-main", "--json"],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE {} dsh background observer persisted answer",
            gate.display()
        )),
    ));
    assert_eq!(sent["ok"], true, "manage send dsh-bg-main failed: {sent}");
    let bg_ask_id = sent["data"]["id"].as_str().unwrap().to_string();

    wait_until(
        Duration::from_secs(6),
        "dsh-bg-main receives prompt",
        || {
            sb.acp_events()
                .iter()
                .any(|e| e["event"] == "prompt_received")
        },
    );

    // Release the ACP peer while ZERO management connections exist and ZERO get_result/list_tasks calls happen!
    fs::write(&gate, "go\n").unwrap();

    wait_until(
        Duration::from_secs(6),
        "background observer persists dsh auto_result to SQLite without get_result",
        || {
            let Ok(store) = Store::open_readonly(&sb.state_dir) else {
                return false;
            };
            store
                .get_ask_record(&bg_ask_id)
                .ok()
                .flatten()
                .and_then(|r| r.task_meta)
                .is_some_and(|m| m.auto_result_saved_at.is_some())
        },
    );

    let ro_store = Store::open_readonly(&sb.state_dir).unwrap();
    let saved = ro_store.get_ask_record(&bg_ask_id).unwrap().unwrap();
    let meta = saved.task_meta.as_ref().unwrap();
    assert_eq!(meta.result_source, ResultSource::AutoTranscript);
    assert_eq!(meta.result_availability, ResultAvailability::Available);
    assert_eq!(meta.auto_result_kind, Some(AutoResultKind::FinalAnswer));
    assert_eq!(
        meta.auto_result_body.as_deref(),
        Some("dsh background observer persisted answer")
    );
    assert!(meta.completed_at.is_some());
    drop(ro_store);

    // 2. Formal `dsh` sub-agent `no_output`: persisted in background with `completed_at == None`
    //    and `awaiting_reply`, and parent `patmat result` (get_result.rs) reports `dsh turn` with
    //    `ErrorCode::NoReply`.
    let sp = parse_json_stdout(&sb.run_herdr_parent(
        &[
            "spawn",
            "dsh",
            "--cwd",
            sb.work.to_str().unwrap(),
            "--full-name",
            "dsh-bg-sub",
            "--prompt",
            "DIRECTIVE:NO_OUTPUT",
            "--json",
        ],
        None,
    ));
    assert_eq!(sp["ok"], true, "spawn dsh-bg-sub failed: {sp}");
    let sub_ask_id = sp["data"]["initial_ask_id"].as_str().unwrap().to_string();

    wait_until(
        Duration::from_secs(6),
        "background observer persists dsh sub-agent no_output to SQLite",
        || {
            let Ok(store) = Store::open_readonly(&sb.state_dir) else {
                return false;
            };
            store
                .get_ask_record(&sub_ask_id)
                .ok()
                .flatten()
                .and_then(|r| r.task_meta)
                .is_some_and(|m| m.auto_result_saved_at.is_some())
        },
    );

    let ro_store = Store::open_readonly(&sb.state_dir).unwrap();
    let sub_rec = ro_store.get_ask_record(&sub_ask_id).unwrap().unwrap();
    let sub_meta = sub_rec.task_meta.as_ref().unwrap();
    assert_eq!(sub_meta.auto_result_kind, Some(AutoResultKind::NoOutput));
    assert_eq!(sub_meta.result_availability, ResultAvailability::NoOutput);
    assert_eq!(sub_meta.result_source, ResultSource::AutoTranscript);
    assert_eq!(sub_meta.completed_at, None);
    assert_eq!(sub_rec.turn_state, Some(ManagedTurnState::AwaitingReply));
    drop(ro_store);

    let parent_res_out = sb.run_herdr_parent(&["result", &sub_ask_id, "--json"], None);
    assert_eq!(parent_res_out.status.code(), Some(14));
    let parent_res = parse_json_stdout(&parent_res_out);
    assert_eq!(
        parent_res["error"]["code"], "no_reply",
        "parent_res={parent_res}"
    );
    assert!(
        parent_res["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("dsh turn"),
        "expected dsh CLI label in get_result error message: {parent_res}"
    );
    assert!(parent_res["data"]["completed_at"].is_null());
    assert_eq!(sb.pane_write_count(), 0);
}

// ============================================================================
// TEST 7: FIX-10.9 #6 & #7 — Busy `dsh` reply returns `pending` immediately
//         (non-blocking), and daemon restart recovers pending ACP notification
//         while original `dsh` task execution count stays strictly 1!
// ============================================================================

#[test]
fn fix10_dsh_busy_reply_nonblocking_and_restart_recovers_pending_notification_without_rerun() {
    let sb = FormalDshSandbox::new();
    sb.start_daemon();

    // 1. Start formal `dsh` Main Agent `dsh-req` on `herdr/main`.
    let started = parse_json_stdout(&sb.run_manage(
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
            sb.work.to_str().unwrap(),
            "--full-name",
            "dsh-req",
            "--no-prompt",
            "--json",
        ],
        None,
    ));
    assert_eq!(started["ok"], true, "start dsh-req failed: {started}");
    let dsh_req_inst = started["data"]["instance_id"].as_str().unwrap().to_string();

    let find_handle = |inst_id: &str| -> Value {
        sb.exec_handle_files()
            .into_iter()
            .find(|(_, v)| v["instance_id"] == inst_id)
            .map(|(_, v)| v)
            .unwrap_or_else(|| panic!("missing exec-handle for {inst_id}"))
    };
    let orig_h = find_handle(&dsh_req_inst);
    let orig_dsh_pid = orig_h["exec_pid"].as_u64().unwrap() as u32;
    let orig_wrap_pid = orig_h["wrapper_pid"].as_u64().unwrap() as u32;
    let orig_acp_sid = orig_h["acp_session_id"].as_str().unwrap().to_string();

    // 2. Have `dsh-req` send a real peer `ask` to `herdr-parent` via nested MCP `ask`.
    let ask_trigger = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "dsh-req", "--json"],
        Some("Patmat selftest S1 to=\"herdr-parent\" subject=\"restart-notif\" body=\"Ask from formal dsh\""),
    ));
    assert_eq!(
        ask_trigger["ok"], true,
        "manage send DIRECTIVE:ASK failed: {ask_trigger}"
    );
    let ask_trigger_id = ask_trigger["data"]["id"].as_str().unwrap().to_string();
    let ask_trigger_res = sb.wait_manage_result(&ask_trigger_id);
    assert_eq!(
        ask_trigger_res["data"]["answer"], "answered",
        "ask_trigger_res={ask_trigger_res}"
    );

    let peer_ask_id: String = {
        let ro = Store::open_readonly(&sb.state_dir).unwrap();
        ro.connection()
            .query_row(
                "SELECT id FROM asks WHERE from_id = ?1 ORDER BY created_at DESC LIMIT 1",
                [&dsh_req_inst],
                |r| r.get(0),
            )
            .expect("dsh-req must have created a persisted peer ask to herdr-parent")
    };
    assert_eq!(
        sb.acp_events()
            .iter()
            .filter(|e| e["event"] == "prompt_received")
            .count(),
        1,
        "expected exactly 1 prompt_received after DIRECTIVE:ASK"
    );

    // 3. Dispatch a long gated task (`DIRECTIVE:WAIT_FILE`) to make `dsh-req` busy.
    let gate = sb.work.join("gate-dsh-notif-restart");
    let busy_send = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "dsh-req", "--json"],
        Some(&format!(
            "DIRECTIVE:WAIT_FILE {} original task finished once",
            gate.display()
        )),
    ));
    assert_eq!(
        busy_send["ok"], true,
        "manage send WAIT_FILE failed: {busy_send}"
    );
    let busy_task_id = busy_send["data"]["id"].as_str().unwrap().to_string();

    wait_until(
        Duration::from_secs(6),
        "dsh-req receives WAIT_FILE prompt",
        || {
            sb.acp_events()
                .iter()
                .filter(|e| e["event"] == "prompt_received")
                .count()
                >= 2
        },
    );

    // 4. FIX-10.9 #6: While `dsh-req` is busy, `herdr-parent` replies -> MUST return
    //    `notification == "pending"` immediately (non-blocking) without interrupting ACP!
    let reply_t0 = Instant::now();
    let rep_out = sb.run_herdr_parent(
        &["reply", &peer_ask_id, "--json"],
        Some("Reply while dsh-req is busy across daemon restart"),
    );
    let reply_elapsed = reply_t0.elapsed();
    assert!(
        rep_out.status.success(),
        "herdr-parent reply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_out.stdout),
        String::from_utf8_lossy(&rep_out.stderr)
    );
    assert!(
        reply_elapsed < Duration::from_secs(3),
        "reply to busy dsh MUST return immediately (non-blocking), took {reply_elapsed:?}"
    );
    let rep_doc = parse_json_stdout(&rep_out);
    assert_eq!(
        rep_doc["data"]["notification"], "pending",
        "rep_doc={rep_doc}"
    );
    assert_eq!(
        sb.acp_events()
            .iter()
            .filter(|e| e["event"] == "prompt_received")
            .count(),
        2
    );

    // 5. FIX-10.9 #7: Gracefully stop daemon while `dsh-req` is STILL busy and notification is
    //    `pending` -> `detach_without_closing()` keeps `dsh-req` alive and preserves SQLite `pending`!
    let stop_doc = sb.stop_daemon_gracefully();
    assert_eq!(stop_doc["ok"], true, "daemon stop failed: {stop_doc}");
    assert!(
        is_pid_alive(orig_dsh_pid),
        "dsh exec_pid must survive daemon stop"
    );
    assert!(
        is_pid_alive(orig_wrap_pid),
        "dsh wrapper_pid must survive daemon stop"
    );

    {
        let ro = Store::open_readonly(&sb.state_dir).unwrap();
        let notif_state: String = ro
            .connection()
            .query_row(
                "SELECT state FROM notification_jobs WHERE task_id = ?1 AND notification_kind = 'success' AND revision_seq = 1",
                [&peer_ask_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            notif_state, "pending",
            "pending dsh notification must stay durably pending in SQLite across daemon stop"
        );
    }

    // 6. Restart daemon -> reattaches original `dsh-req` (0 re-dispatch of WAIT_FILE!).
    sb.start_daemon();
    let st_doc = parse_json_stdout(&sb.cmd(&["daemon", "status", "--json"]).output().unwrap());
    let decs = st_doc["data"]["reattach_decisions"].as_array().unwrap();
    let dsh_dec = decs
        .iter()
        .find(|d| d["instance_id"] == dsh_req_inst)
        .unwrap_or_else(|| panic!("missing reattach decision for dsh-req: {decs:?}"));
    assert_eq!(dsh_dec["outcome"], "reattached");

    let cur_h = find_handle(&dsh_req_inst);
    assert_eq!(cur_h["exec_pid"].as_u64().unwrap() as u32, orig_dsh_pid);
    assert_eq!(cur_h["wrapper_pid"].as_u64().unwrap() as u32, orig_wrap_pid);
    assert_eq!(cur_h["acp_session_id"].as_str().unwrap(), orig_acp_sid);
    assert_eq!(
        sb.acp_events()
            .iter()
            .filter(|e| e["event"] == "prompt_received")
            .count(),
        2,
        "reattach MUST NOT re-execute WAIT_FILE!"
    );

    // 7. Release gate -> original WAIT_FILE finishes once, AND pending notification recovers and
    //    delivers EXACTLY ONCE over the reattached ACP session!
    fs::write(&gate, "go\n").unwrap();
    let busy_res = sb.wait_manage_result(&busy_task_id);
    assert_eq!(
        busy_res["data"]["auto_result"]["body"],
        "original task finished once"
    );

    wait_until(
        Duration::from_secs(8),
        "recovered ACP notification job transitions to delivered",
        || {
            let Ok(ro) = Store::open_readonly(&sb.state_dir) else {
                return false;
            };
            ro.connection()
                .query_row(
                    "SELECT state FROM notification_jobs WHERE task_id = ?1 AND notification_kind = 'success' AND revision_seq = 1",
                    [&peer_ask_id],
                    |r| r.get::<_, String>(0),
                )
                .ok()
                .as_deref()
                == Some("delivered")
        },
    );

    thread::sleep(Duration::from_millis(300));
    let final_peer_res =
        parse_json_stdout(&sb.run_manage(&["manage", "result", &peer_ask_id, "--json"], None));
    assert_eq!(final_peer_res["data"]["notification"], "delivered");

    let evs = sb.acp_events();
    let prompt_count = evs
        .iter()
        .filter(|e| e["event"] == "prompt_received")
        .count();
    assert_eq!(
        prompt_count, 3,
        "expected EXACTLY 3 ACP prompts (1 DIRECTIVE:ASK + 1 original WAIT_FILE + 1 recovered reply notification); events={evs:?}"
    );
    assert_eq!(sb.pane_write_count(), 0);
}

// ============================================================================
// TEST 8: FIX-27 SPEC-2 — Approval-blocked formal `dsh` requester keeps the reply
//         notification durably `pending` (0 ACP prompts, never `blocked`-failed, never
//         TTL-killed) beyond `ttl_ms`, across a daemon restart, and recovers EXACTLY ONCE
//         after the human approves — without re-running the original task.
// ============================================================================

#[test]
fn fix27_formal_dsh_approval_blocked_reply_pending_beyond_ttl_survives_restart_and_recovers_once() {
    let sb = FormalDshSandbox::new();
    fs::write(
        sb.state_dir.join("test_dsh_notify_config.json"),
        r#"{"queue_cap": 1, "ttl_ms": 250}"#,
    )
    .unwrap();
    sb.start_daemon();

    // 1. Start formal `dsh` Main Agent `dsh-req` on `herdr/main`.
    let started = parse_json_stdout(&sb.run_manage(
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
            sb.work.to_str().unwrap(),
            "--full-name",
            "dsh-req",
            "--no-prompt",
            "--json",
        ],
        None,
    ));
    assert_eq!(started["ok"], true, "start dsh-req failed: {started}");
    let dsh_req_inst = started["data"]["instance_id"].as_str().unwrap().to_string();
    let handle = sb
        .exec_handle_files()
        .into_iter()
        .find(|(_, v)| v["instance_id"] == dsh_req_inst.as_str())
        .map(|(_, v)| v)
        .expect("exec-handle for dsh-req");
    let orig_dsh_pid = handle["exec_pid"].as_u64().unwrap() as u32;

    let prompts = || {
        sb.acp_events()
            .iter()
            .filter(|e| e["event"] == "prompt_received")
            .count()
    };
    let perm_outcomes = || -> Vec<Value> {
        sb.acp_events()
            .into_iter()
            .filter(|e| e["event"] == "permission_outcome")
            .collect()
    };
    // Read-only SQLite observation: NEVER an initiator pull (which would suppress `success`).
    let notif_state = |ask_id: &str| -> Option<String> {
        let ro = Store::open_readonly(&sb.state_dir).ok()?;
        ro.connection()
            .query_row(
                "SELECT state FROM notification_jobs WHERE task_id = ?1 AND notification_kind = 'success' AND revision_seq = 1",
                [ask_id],
                |r| r.get::<_, String>(0),
            )
            .ok()
    };

    // 2. `dsh-req` sends a real peer `ask` to `herdr-parent` via nested MCP `ask`.
    let ask_trigger = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "dsh-req", "--json"],
        Some("Patmat selftest S1 to=\"herdr-parent\" subject=\"fix27-blocked\" body=\"Ask from blocked dsh\""),
    ));
    assert_eq!(ask_trigger["ok"], true, "ask trigger failed: {ask_trigger}");
    let ask_trigger_res = sb.wait_manage_result(ask_trigger["data"]["id"].as_str().unwrap());
    assert_eq!(ask_trigger_res["data"]["answer"], "answered");
    let peer_ask_id: String = {
        let ro = Store::open_readonly(&sb.state_dir).unwrap();
        ro.connection()
            .query_row(
                "SELECT id FROM asks WHERE from_id = ?1 ORDER BY created_at DESC LIMIT 1",
                [&dsh_req_inst],
                |r| r.get(0),
            )
            .expect("dsh-req must have created a persisted peer ask to herdr-parent")
    };
    assert_eq!(prompts(), 1);

    // 3. Put `dsh-req` into an ACP approval block (NEVER auto-approved).
    let perm_send = parse_json_stdout(&sb.run_manage(
        &["manage", "send", "dsh-req", "--json"],
        Some("DIRECTIVE:PERMISSION ANSWER=approved after long wait"),
    ));
    assert_eq!(perm_send["ok"], true, "permission send failed: {perm_send}");
    let perm_task = perm_send["data"]["id"].as_str().unwrap().to_string();
    let wait_blocked_prompt_id = || -> String {
        let mut prompt_id = String::new();
        wait_until(
            Duration::from_secs(8),
            "dsh-req enters ACP approval block",
            || {
                let pk = parse_json_stdout(
                    &sb.run_manage(&["manage", "peek", "dsh-req", "--json"], None),
                );
                if pk["ok"] == true && pk["data"]["host_status"] == "blocked" {
                    if let Some(pid) = pk["data"]["blocking"]["prompt_id"].as_str() {
                        prompt_id = pid.to_string();
                        return true;
                    }
                }
                false
            },
        );
        prompt_id
    };
    let _ = wait_blocked_prompt_id();
    assert_eq!(prompts(), 2);

    // 4. `herdr-parent` replies while `dsh-req` is approval-blocked -> `pending` (NOT `failed`).
    let reply_t0 = Instant::now();
    let rep_out = sb.run_herdr_parent(
        &["reply", &peer_ask_id, "--json"],
        Some("Reply while dsh-req awaits human approval"),
    );
    assert!(
        rep_out.status.success(),
        "herdr-parent reply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_out.stdout),
        String::from_utf8_lossy(&rep_out.stderr)
    );
    assert!(reply_t0.elapsed() < Duration::from_secs(3));
    let rep_doc = parse_json_stdout(&rep_out);
    assert_eq!(
        rep_doc["data"]["notification"], "pending",
        "reply to approval-blocked dsh MUST stay pending (SPEC-2): {rep_doc}"
    );

    // 5. Approval wait far beyond `ttl_ms` (250ms): still `pending`, 0 extra prompts, 0 approvals.
    thread::sleep(Duration::from_millis(1000));
    assert_eq!(notif_state(&peer_ask_id).as_deref(), Some("pending"));
    assert_eq!(
        prompts(),
        2,
        "blocked requester MUST receive zero ACP prompts"
    );
    assert!(perm_outcomes().is_empty(), "daemon MUST NEVER auto-approve");

    // 6. Daemon restart while still blocked: `dsh-req` survives, SQLite stays `pending`.
    let stop_doc = sb.stop_daemon_gracefully();
    assert_eq!(stop_doc["ok"], true, "daemon stop failed: {stop_doc}");
    assert!(is_pid_alive(orig_dsh_pid), "dsh must survive daemon stop");
    assert_eq!(notif_state(&peer_ask_id).as_deref(), Some("pending"));
    sb.start_daemon();
    let st_doc = parse_json_stdout(&sb.cmd(&["daemon", "status", "--json"]).output().unwrap());
    let dsh_dec = st_doc["data"]["reattach_decisions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["instance_id"] == dsh_req_inst.as_str())
        .cloned()
        .unwrap_or_else(|| panic!("missing reattach decision for dsh-req: {st_doc}"));
    assert_eq!(dsh_dec["outcome"], "reattached");
    thread::sleep(Duration::from_millis(700));
    assert_eq!(notif_state(&peer_ask_id).as_deref(), Some("pending"));
    assert_eq!(prompts(), 2, "reattach MUST NOT re-run the blocked task");
    assert!(perm_outcomes().is_empty());

    // 7. Human approves via the authorized one-time `prompt_id` -> original task finishes ONCE
    //    and the pending notification recovers EXACTLY ONCE.
    let prompt_id = wait_blocked_prompt_id();
    let ans = parse_json_stdout(&sb.run_manage(
        &[
            "manage",
            "answer",
            "dsh-req",
            "--prompt-id",
            &prompt_id,
            "--choice",
            "yes",
            "--json",
        ],
        None,
    ));
    assert_eq!(ans["ok"], true, "manage answer failed: {ans}");
    let perm_done = sb.wait_manage_result(&perm_task);
    assert!(
        perm_done["data"]["auto_result"]["body"]
            .as_str()
            .unwrap_or("")
            .contains("approved after long wait"),
        "perm_done={perm_done}"
    );
    wait_until(
        Duration::from_secs(10),
        "approval-blocked notification recovers to delivered",
        || notif_state(&peer_ask_id).as_deref() == Some("delivered"),
    );
    thread::sleep(Duration::from_millis(300));
    let final_peer_res =
        parse_json_stdout(&sb.run_manage(&["manage", "result", &peer_ask_id, "--json"], None));
    assert_eq!(final_peer_res["data"]["notification"], "delivered");
    let evs = sb.acp_events();
    assert_eq!(
        prompts(),
        3,
        "expected EXACTLY 3 ACP prompts (ask + permission task + 1 recovered notification); events={evs:?}"
    );
    let outcomes = perm_outcomes();
    assert_eq!(
        outcomes.len(),
        1,
        "exactly one human approval: {outcomes:?}"
    );
    assert_eq!(outcomes[0]["outcome"], "allow-once");
    assert_eq!(sb.pane_write_count(), 0);
}
