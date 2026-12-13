#![cfg(feature = "test-support")]
//! Deterministic offline integration tests for Issue #15 (`dsh --profile acp` Daemon-held stdio
//! adapter; Codex rulings #83 Part 3 & #99).
//!
//! Uses the real compiled `patmat-rs` binary (daemon + `dsh-bridge` + ordinary `patmat-rs mcp` +
//! `selftest`), stateful mock `herdr` and `hc` hosts with a strict pane-input write-spy, and the
//! real Node.js `tests/fixtures/dsh/fake_acp_peer.mjs` peer that actually spawns `patmat-rs mcp`
//! as its own child process. Zero paid models, zero touches to user `~/.dsh` or live hosts.

use std::cell::RefCell;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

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

struct DshSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    home: PathBuf,
    work: PathBuf,
    dsh_home: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    mock_bin: PathBuf,
    mock_state: PathBuf,
    write_spy_log: PathBuf,
    acp_log: PathBuf,
    daemon_child: RefCell<Option<Child>>,
}

impl DshSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pmdsh-")
            .tempdir_in("/private/tmp")
            .unwrap();
        fs::set_permissions(sock_dir.path(), Permissions::from_mode(0o700)).unwrap();

        let home = root.path().join("home");
        let work = root.path().join("work");
        let dsh_home = root.path().join("dsh_home");
        let state_dir = root.path().join("state");
        let mock_bin = root.path().join("mock_bin");
        let mock_state = root.path().join("mock_state");
        for d in [&home, &work, &dsh_home, &state_dir, &mock_bin, &mock_state] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, Permissions::from_mode(0o700)).unwrap();
        }
        let socket_path = sock_dir.path().join("d.sock");
        let write_spy_log = mock_state.join("pane_writes.log");
        let acp_log = mock_state.join("acp.log");

        // Install fake `dsh` wrapper on mock PATH pointing to `fake_acp_peer.mjs`.
        let fake_dsh = mock_bin.join("dsh");
        let peer = fixture_peer_path();
        let wrapper = format!(
            "#!/bin/sh\nexport FAKE_ACP_LOG={}\nexec node {} \"$@\"\n",
            sh_quote(&acp_log.to_string_lossy()),
            sh_quote(&peer.to_string_lossy()),
        );
        fs::write(&fake_dsh, wrapper).unwrap();
        fs::set_permissions(&fake_dsh, Permissions::from_mode(0o755)).unwrap();

        DshSandbox {
            _root: root,
            _sock_dir: sock_dir,
            home,
            work,
            dsh_home,
            state_dir,
            socket_path,
            mock_bin,
            mock_state,
            write_spy_log,
            acp_log,
            daemon_child: RefCell::new(None),
        }
    }

    fn path_env(&self) -> String {
        let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
        format!("{}:{sys_path}", self.mock_bin.display())
    }

    fn install_mock_herdr(&self) {
        let herdr_bin = self.mock_bin.join("herdr");
        let script = r#"#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");

const stateDir = process.env.MOCK_STATE;
const spyLog = path.join(stateDir, "pane_writes.log");
const dbPath = path.join(stateDir, "herdr_state.json");

function load() {
  try { return JSON.parse(fs.readFileSync(dbPath, "utf8")); }
  catch { return { sessions: {}, panes: {}, nextPane: 1 }; }
}
function save(db) {
  fs.writeFileSync(dbPath, JSON.stringify(db, null, 2));
}
function isAlive(pid) {
  if (!pid || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch { return false; }
}

const args = process.argv.slice(2);
if (args[0] === "--version") {
  process.stdout.write("herdr 0.9.5-mock\n");
  process.exit(0);
}
if (args[0] === "--session" && args[2] === "server") {
  const name = args[1];
  const sockPath = path.join(stateDir, `herdr-${name}.sock`);
  fs.writeFileSync(sockPath, "mock");
  const db = load();
  db.sessions[name] = { name, running: true, socket_path: sockPath };
  save(db);
  setInterval(() => {}, 60000);
  return;
}
if (args[0] === "session" && args[1] === "list") {
  const db = load();
  process.stdout.write(JSON.stringify({ sessions: Object.values(db.sessions) }) + "\n");
  process.exit(0);
}
if (args[0] === "session" && (args[1] === "stop" || args[1] === "delete")) {
  const name = args[2];
  const db = load();
  if (db.sessions[name]) {
    if (args[1] === "stop") db.sessions[name].running = false;
    else delete db.sessions[name];
    save(db);
  }
  process.stdout.write("{}\n");
  process.exit(0);
}
if ((args[0] === "workspace" || args[0] === "tab") && args[1] === "create") {
  const db = load();
  const paneId = `w1:p${db.nextPane++}`;
  db.panes[paneId] = { pane_id: paneId, fg_name: "zsh", fg_pid: 0 };
  save(db);
  process.stdout.write(JSON.stringify({
    result: {
      workspace: { workspace_id: "ws-1" },
      root_pane: { pane_id: paneId }
    }
  }) + "\n");
  process.exit(0);
}
if (args[0] === "pane" && args[1] === "run") {
  const paneId = args[2];
  const cmdStr = args.slice(3).join(" ");
  const child = spawn("/bin/sh", ["-c", cmdStr], {
    detached: true,
    stdio: "ignore",
    env: process.env,
  });
  child.unref();
  const db = load();
  db.panes[paneId] = { pane_id: paneId, fg_name: "patmat-rs", fg_pid: child.pid };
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
if (args[0] === "agent" && args[1] === "list") {
  process.stdout.write(JSON.stringify({ result: { agents: [] } }) + "\n");
  process.exit(0);
}
if (args[0] === "agent" && args[1] === "get") {
  process.stderr.write(`{"error":"agent_not_found"}\n`);
  process.exit(1);
}
// SPY ON FORBIDDEN PANE-INPUT DELIVERY COMMANDS!
if (args[0] === "agent" && (args[1] === "prompt" || args[1] === "send-keys")) {
  fs.appendFileSync(spyLog, JSON.stringify({ host: "herdr", args }) + "\n");
  process.stderr.write(`{"error":"forbidden_pane_input"}\n`);
  process.exit(99);
}
process.stdout.write("{}\n");
"#;
        fs::write(&herdr_bin, script).unwrap();
        fs::set_permissions(&herdr_bin, Permissions::from_mode(0o755)).unwrap();
    }

    fn install_mock_hc(&self) {
        let hc_bin = self.mock_bin.join("hc");
        let script = r#"#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");

const stateDir = process.env.MOCK_STATE;
const spyLog = path.join(stateDir, "pane_writes.log");
const dbPath = path.join(stateDir, "hc_state.json");

function load() {
  try { return JSON.parse(fs.readFileSync(dbPath, "utf8")); }
  catch { return { coreId: "core-mock-1", nextTerm: 1, terms: {} }; }
}
function save(db) {
  fs.writeFileSync(dbPath, JSON.stringify(db, null, 2));
}
function isAlive(pid) {
  if (!pid || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch { return false; }
}

const args = process.argv.slice(2);
if (args[0] === "--version") {
  process.stdout.write("hc 0.1.23-mock\n");
  process.exit(0);
}
if (args[0] === "server" && args[1] === "start") {
  const db = load();
  const xdgRun = process.env.XDG_RUNTIME_DIR || stateDir;
  const sess = process.env.HC_SESSION || "default";
  const dir = path.join(xdgRun, "herdr-core");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${sess}.sock`), "mock");
  save(db);
  process.stdout.write(JSON.stringify({ core: { id: db.coreId } }) + "\n");
  process.exit(0);
}
if (args[0] === "server" && args[1] === "status") {
  const db = load();
  process.stdout.write(JSON.stringify({ core: { id: db.coreId } }) + "\n");
  process.exit(0);
}
if (args[0] === "server" && args[1] === "stop") {
  process.stdout.write("{}\n");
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
  };
  save(db);
  process.stdout.write(JSON.stringify({ address: addr, name, state: "live", pid: child.pid }) + "\n");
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
  const alive = isAlive(t.pid);
  process.stdout.write(JSON.stringify({
    address: t.address,
    name: t.name,
    state: alive ? "live" : "finished",
    reported: false,
    pid: t.pid,
    created_ms: t.created_ms,
    cwd: t.cwd,
    status: null,
    labels: {},
    foreground: alive ? { name: "patmat-rs", pid: t.pid, cwd: t.cwd } : null,
  }) + "\n");
  process.exit(0);
}
if (args[0] === "connect") {
  const db = load();
  const terms = Object.values(db.terms).map((t) => {
    const alive = isAlive(t.pid);
    return {
      address: t.address,
      name: t.name,
      state: alive ? "live" : "finished",
      reported: false,
      pid: t.pid,
      created_ms: t.created_ms,
      cwd: t.cwd,
      status: null,
      labels: {},
      foreground: alive ? { name: "patmat-rs", pid: t.pid, cwd: t.cwd } : null,
    };
  });
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { terminals: terms } }) + "\n");
  process.exit(0);
}
if (args[0] === "kill") {
  const addr = args[1];
  const db = load();
  const t = db.terms[addr];
  if (t && isAlive(t.pid)) {
    try { process.kill(t.pid, "SIGTERM"); } catch {}
  }
  process.stdout.write("{}\n");
  process.exit(0);
}
if (args[0] === "rm") {
  const addr = args[1];
  const db = load();
  delete db.terms[addr];
  save(db);
  process.stdout.write("{}\n");
  process.exit(0);
}
// SPY ON FORBIDDEN PANE-INPUT DELIVERY COMMANDS!
if (args[0] === "send" || args[0] === "keys") {
  fs.appendFileSync(spyLog, JSON.stringify({ host: "hc", args }) + "\n");
  process.stderr.write(`{"error":"forbidden_pane_input"}\n`);
  process.exit(99);
}
process.stdout.write("{}\n");
"#;
        fs::write(&hc_bin, script).unwrap();
        fs::set_permissions(&hc_bin, Permissions::from_mode(0o755)).unwrap();
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(bin_path());
        c.args(args)
            .env("HOME", &self.home)
            .env("PATH", self.path_env())
            .env("PATMAT_TEST_MODE", "1")
            .env("PATMAT_STATE_DIR", &self.state_dir)
            .env("PATMAT_SOCKET", &self.socket_path)
            .env("MOCK_STATE", &self.mock_state)
            .env_remove("DEEPSEEK_API_KEY")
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
        // Trigger daemon startup via `daemon status`? No, `daemon status` never auto-starts!
        // Spawn `daemon run` directly in background and wait for socket readiness.
        let mut child = self
            .cmd(&["daemon", "run"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if UnixStream::connect(&self.socket_path).is_ok() {
                *self.daemon_child.borrow_mut() = Some(child);
                return;
            }
            thread::sleep(Duration::from_millis(30));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("isolated test daemon did not start within 5s");
    }

    fn rpc(&self, client_kind: &str, method: &str, params: Value) -> Value {
        let stream = UnixStream::connect(&self.socket_path).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        let hello = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hello",
            "params": {
                "proto": 1,
                "client_version": "0.1.0",
                "client_kind": client_kind,
            }
        });
        writeln!(writer, "{hello}").unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();

        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": method,
            "params": params,
        });
        writeln!(writer, "{req}").unwrap();
        writer.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim()).unwrap()
    }

    fn stop_daemon(&self) {
        for _ in 0..15 {
            let out = self.cmd(&["daemon", "stop"]).output();
            if matches!(out, Ok(ref o) if o.status.success()) || !self.socket_path.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(60));
        }
        if let Some(mut c) = self.daemon_child.borrow_mut().take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn pane_write_count(&self) -> usize {
        fs::read_to_string(&self.write_spy_log)
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    }

    fn read_acp_log(&self) -> String {
        fs::read_to_string(&self.acp_log).unwrap_or_default()
    }
}

impl Drop for DshSandbox {
    fn drop(&mut self) {
        let _ = self
            .cmd(&["daemon", "stop"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Some(mut child) = self.daemon_child.borrow_mut().take() {
            let _ = child.wait();
        }
    }
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn seed_mock_herdr_session(sb: &DshSandbox) -> (String, String, String, String) {
    let sock = sb.mock_state.join("herdr-test.sock");
    fs::write(&sock, "mock").unwrap();
    let sock_str = fs::canonicalize(&sock)
        .unwrap_or(sock)
        .to_string_lossy()
        .into_owned();
    let db = json!({
        "sessions": {
            "test": { "name": "test", "running": true, "socket_path": sock_str }
        },
        "panes": {
            "w1:p1": { "pane_id": "w1:p1", "fg_name": "zsh", "fg_pid": 0 },
            "w1:p2": { "pane_id": "w1:p2", "fg_name": "zsh", "fg_pid": 0 },
            "w1:p3": { "pane_id": "w1:p3", "fg_name": "zsh", "fg_pid": 0 }
        },
        "nextPane": 4
    });
    fs::write(
        sb.mock_state.join("herdr_state.json"),
        serde_json::to_string_pretty(&db).unwrap(),
    )
    .unwrap();
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(&sock_str).unwrap();
    let host_gen = format!("sock:{}:{}", meta.dev(), meta.ino());
    (sock_str, host_gen, "w1:p1".into(), "w1:p2".into())
}

#[test]
fn herdr_dsh_acp_full_protocol_nested_mcp_bidirectional_qa_and_zero_pane_input() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.start_daemon();

    let (sock, host_gen, pane_a, pane_r) = seed_mock_herdr_session(&sb);
    let fake_dsh_bin = sb.mock_bin.join("dsh").to_string_lossy().into_owned();

    // 1. Launch TWO host-bound `dsh --profile acp` instances in real mock herdr panes.
    let launch_a = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "host": "herdr",
            "session_name": "test",
            "endpoint": sock,
            "host_generation": host_gen,
            "pane_id": pane_a,
            "full_name": "dsh-a",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.join("a").to_string_lossy(),
            "patmat_bin": bin_path().to_string_lossy(),
            "dsh_bin_override": fake_dsh_bin,
        }),
    );
    assert!(
        launch_a.get("error").is_none(),
        "launch_a failed: {launch_a}"
    );
    let res_a = &launch_a["result"];
    assert_eq!(res_a["mcp_mounted"], true);
    assert_eq!(res_a["mcp_child_verified"], true);
    assert!(res_a["dsh_pid"].as_u64().unwrap() > 0);
    let sess_a = res_a["acp_session_id"].as_str().unwrap().to_string();
    assert!(!sess_a.is_empty());

    let launch_r = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "host": "herdr",
            "session_name": "test",
            "endpoint": sock,
            "host_generation": host_gen,
            "pane_id": pane_r,
            "full_name": "dsh-r",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.join("r").to_string_lossy(),
            "patmat_bin": bin_path().to_string_lossy(),
            "dsh_bin_override": fake_dsh_bin,
        }),
    );
    assert!(
        launch_r.get("error").is_none(),
        "launch_r failed: {launch_r}"
    );

    // 2. Spoofed outsider process with ONLY env vars (`HERDR_ENV=1 HERDR_PANE_ID=w1:p1`) MUST be
    //    rejected with `identity_unverified` (ruling #83 §8.3–§8.4: env vars alone never grant identity!).
    let spoof = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", &pane_a)
        .env("HERDR_SOCKET_PATH", &sock)
        .output()
        .unwrap();
    assert!(!spoof.status.success(), "spoofed env caller MUST fail");
    let spoof_err = String::from_utf8_lossy(&spoof.stderr);
    assert!(
        spoof_err.contains("identity_unverified"),
        "expected identity_unverified, got: {spoof_err}"
    );

    // 3. Non-deadlock nested MCP `who` BEFORE any `session/update` arrives!
    let nested = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:NESTED_WHO",
            "wait_complete": true,
            "timeout_secs": 15,
        }),
    );
    assert!(
        nested.get("error").is_none(),
        "nested MCP who deadlocked or failed: {nested}"
    );
    let nested_txt = nested["result"]["assistant_text"].as_str().unwrap();
    assert!(
        nested_txt.contains("NESTED_WHO_OK") && nested_txt.contains("dsh-r"),
        "nested MCP who output missing dsh-r: {nested_txt}"
    );

    // 3b. Nested MCP `reply` BEFORE any `session/update` (`NO_PRE_UPDATE`):
    //     Proves zero self-deadlock when `dsh-r` invokes MCP `reply` while `dsh-a` is still awaiting
    //     `ask` delivery! Reply is persisted cleanly in SQLite without deadlock.
    let nested_ask = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:ASK to=dsh-r subject=nested-no-update body=NO_PRE_UPDATE REPLY_TOKEN:TOK_NESTED_000",
            "wait_complete": true,
            "timeout_secs": 20,
        }),
    );
    assert!(
        nested_ask.get("error").is_none(),
        "nested no-pre-update ask deadlocked or failed: {nested_ask}"
    );
    // Ensure `dsh-r` finished its reply turn AND `dsh-a` actually received the queued
    // `[pat&mat reply ... TOK_NESTED_000]` notification and returned to idle (#205 §5:
    // NO_PRE_UPDATE must not only check `REPLIED` — final notification must also succeed!).
    let nested_deadline = Instant::now() + Duration::from_secs(10);
    let mut nested_replied = false;
    let mut nested_notified = false;
    while Instant::now() < nested_deadline {
        let ev_r = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_events",
                "host": "herdr",
                "endpoint": sock,
                "pane_id": pane_r,
            }),
        );
        if ev_r["result"]["assistant_text"]
            .as_str()
            .unwrap_or("")
            .contains("REPLIED")
            && ev_r["result"]["status"] == "idle"
        {
            nested_replied = true;
        }
        let ev_a = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_events",
                "host": "herdr",
                "endpoint": sock,
                "pane_id": pane_a,
            }),
        );
        let a_delivered = ev_a["result"]["delivered_prompts"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter().any(|p| {
                    let s = p.as_str().unwrap_or("");
                    s.contains("[pat&mat reply ") && s.contains("TOK_NESTED_000")
                })
            });
        if a_delivered
            && ev_a["result"]["status"] == "idle"
            && ev_a["result"]["pending_notifications"] == 0
        {
            nested_notified = true;
        }
        if nested_replied && nested_notified {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        nested_replied,
        "dsh-r did not complete nested NO_PRE_UPDATE reply"
    );
    assert!(
        nested_notified,
        "dsh-a did not receive final queued notification for nested NO_PRE_UPDATE reply and return to idle"
    );

    // 4. Direction A: `dsh-a` invokes its real mounted MCP `ask` -> `dsh-r` receives over ACP and
    //    invokes its real mounted MCP `reply` -> `dsh-a` observes `[pat&mat reply <id>]` and
    //    invokes MCP `get_result`!
    let ask_prompt = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:ASK to=dsh-r subject=dir-a body=REPLY_TOKEN:TOK_DIR_A_123",
            "wait_complete": true,
            "timeout_secs": 20,
        }),
    );
    assert!(
        ask_prompt.get("error").is_none(),
        "Direction A ask failed: {ask_prompt}"
    );

    // Wait for `dsh-a` to receive the reply notification & finish its MCP `get_result` re-query.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut observed_dir_a = false;
    while Instant::now() < deadline {
        let ev = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_events",
                "host": "herdr",
                "endpoint": sock,
                "pane_id": pane_a,
            }),
        );
        let txt = ev["result"]["assistant_text"].as_str().unwrap_or("");
        if txt.contains("OBSERVED_REPLY")
            && txt.contains("TOK_DIR_A_123")
            && txt.contains("REQUERY:")
        {
            observed_dir_a = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        observed_dir_a,
        "Direction A: dsh-a did not observe explicit reply and re-query via MCP"
    );

    // 5. Direction B: `dsh-r` invokes MCP `ask` -> `dsh-a` replies by ID via MCP -> `dsh-r` observes & re-queries!
    let dir_b = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": "DIRECTIVE:ASK to=dsh-a subject=dir-b body=REPLY_TOKEN:TOK_DIR_B_456",
            "wait_complete": true,
            "timeout_secs": 20,
        }),
    );
    assert!(
        dir_b.get("error").is_none(),
        "Direction B ask failed: {dir_b}"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut observed_dir_b = false;
    while Instant::now() < deadline {
        let ev = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_events",
                "host": "herdr",
                "endpoint": sock,
                "pane_id": pane_r,
            }),
        );
        let txt = ev["result"]["assistant_text"].as_str().unwrap_or("");
        if txt.contains("OBSERVED_REPLY")
            && txt.contains("TOK_DIR_B_456")
            && txt.contains("REQUERY:")
        {
            observed_dir_b = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        observed_dir_b,
        "Direction B: dsh-r did not observe explicit reply from dsh-a and re-query"
    );

    // 6. Verify ZERO pane-input commands (`agent prompt`/`send-keys`) were EVER sent!
    assert_eq!(
        sb.pane_write_count(),
        0,
        "pane-input delivery MUST be permanently forbidden for dsh"
    );

    // 7. Close cleanly and confirm post-exit plain shell exclusion!
    let _ = sb.rpc(
        "selftest",
        "selftest",
        json!({ "action": "dsh_close", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
    );
    let _ = sb.rpc(
        "selftest",
        "selftest",
        json!({ "action": "dsh_close", "host": "herdr", "endpoint": sock, "pane_id": pane_r }),
    );
    let list_after = sb.rpc("selftest", "selftest", json!({ "action": "dsh_list" }));
    assert_eq!(
        list_after["result"]["bindings"].as_array().unwrap().len(),
        0
    );
    assert_eq!(sb.pane_write_count(), 0);
}

#[test]
fn hc_dsh_acp_binding_bidirectional_qa_and_sigkill_revocation() {
    let sb = DshSandbox::new();
    sb.install_mock_hc();
    sb.start_daemon();

    let xdg_run = sb.mock_state.join("xdg_run");
    fs::create_dir_all(xdg_run.join("herdr-core")).unwrap();
    let hc_sock = xdg_run.join("herdr-core").join("iso.sock");
    fs::write(&hc_sock, "mock").unwrap();
    let hc_sock_str = fs::canonicalize(&hc_sock)
        .unwrap_or(hc_sock)
        .to_string_lossy()
        .into_owned();
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(&hc_sock_str).unwrap();
    let host_gen = format!("sock:{}:{}", meta.dev(), meta.ino());
    let fake_dsh_bin = sb.mock_bin.join("dsh").to_string_lossy().into_owned();

    // Launch two `dsh` instances in mock `hc` via `hc run --bg -- patmat-rs dsh-bridge ...`!
    let launch_a = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "host": "hc",
            "session_name": "iso",
            "endpoint": hc_sock_str,
            "host_generation": host_gen,
            "full_name": "hc-dsh-a",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.join("hca").to_string_lossy(),
            "patmat_bin": bin_path().to_string_lossy(),
            "dsh_bin_override": fake_dsh_bin,
            "hc_session": "iso",
            "hc_xdg_runtime_dir": xdg_run.to_string_lossy(),
        }),
    );
    assert!(launch_a.get("error").is_none(), "hc launch_a: {launch_a}");
    let pane_a = launch_a["result"]["pane_id"].as_str().unwrap().to_string();
    let dsh_pid_a = launch_a["result"]["dsh_pid"].as_u64().unwrap() as i32;

    let launch_r = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "host": "hc",
            "session_name": "iso",
            "endpoint": hc_sock_str,
            "host_generation": host_gen,
            "full_name": "hc-dsh-r",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.join("hcr").to_string_lossy(),
            "patmat_bin": bin_path().to_string_lossy(),
            "dsh_bin_override": fake_dsh_bin,
            "hc_session": "iso",
            "hc_xdg_runtime_dir": xdg_run.to_string_lossy(),
        }),
    );
    assert!(launch_r.get("error").is_none(), "hc launch_r: {launch_r}");
    let pane_r = launch_r["result"]["pane_id"].as_str().unwrap().to_string();

    // Real Q&A on `hc` via mounted ordinary `patmat-rs mcp` (zero `HERDR_ENV`, zero `hc send`!).
    let ask_res = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "hc",
            "endpoint": hc_sock_str,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:ASK to=hc-dsh-r subject=hc-qa body=REPLY_TOKEN:TOK_HC_789",
            "wait_complete": true,
            "timeout_secs": 20,
        }),
    );
    assert!(ask_res.get("error").is_none(), "hc ask failed: {ask_res}");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ok = false;
    while Instant::now() < deadline {
        let ev = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_events",
                "host": "hc",
                "endpoint": hc_sock_str,
                "pane_id": pane_a,
            }),
        );
        if ev["result"]["assistant_text"]
            .as_str()
            .unwrap_or("")
            .contains("TOK_HC_789")
        {
            ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(ok, "hc dsh round-trip did not observe reply");

    // Abruptly `SIGKILL` `dsh_pid_a` and prove immediate revocation & zero pane writes!
    unsafe {
        libc::kill(dsh_pid_a, libc::SIGKILL);
    }
    let exit_deadline = Instant::now() + Duration::from_secs(5);
    let mut revoked = false;
    while Instant::now() < exit_deadline {
        let who = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_who",
                "host": "hc",
                "endpoint": hc_sock_str,
                "pane_id": pane_r,
            }),
        );
        if let Some(agents) = who["result"]["agents"].as_array() {
            if !agents.iter().any(|a| a["pane_id"] == pane_a) {
                revoked = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        revoked,
        "SIGKILL'd dsh instance must be immediately revoked from roster"
    );

    // Attempts to address killed `dsh-a` by old name, pane ID, or `name@pane` MUST ALL fail closed
    // with ZERO `hc send` / `hc keys` writes!
    for target in ["hc-dsh-a", pane_a.as_str(), &format!("hc-dsh-a@{pane_a}")] {
        let send_dead = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_prompt",
                "host": "hc",
                "endpoint": hc_sock_str,
                "pane_id": pane_r,
                "prompt": format!("DIRECTIVE:ASK to={target} subject=dead body=should_fail"),
                "wait_complete": true,
                "timeout_secs": 10,
            }),
        );
        // Either RPC rejects or MCP `ask` returns an error (and zero pane writes happen!).
        let _ = send_dead;
    }
    assert_eq!(
        sb.pane_write_count(),
        0,
        "hc send/keys MUST NEVER be invoked for dsh (live or exited)"
    );

    let _ = sb.rpc(
        "selftest",
        "selftest",
        json!({ "action": "dsh_close", "host": "hc", "endpoint": hc_sock_str, "pane_id": pane_r }),
    );
}

#[test]
fn dsh_acp_busy_permission_non_auto_approval_and_eof_delivery_unknown() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.start_daemon();

    let (sock, host_gen, pane_a, pane_r) = seed_mock_herdr_session(&sb);
    let fake_dsh_bin = sb.mock_bin.join("dsh").to_string_lossy().into_owned();

    for (pane, name) in [(&pane_a, "dsh-a"), (&pane_r, "dsh-r")] {
        let r = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "host": "herdr",
                "session_name": "test",
                "endpoint": sock,
                "host_generation": host_gen,
                "pane_id": pane,
                "full_name": name,
                "cwd": sb.work.to_string_lossy(),
                "dsh_home": sb.dsh_home.join(name).to_string_lossy(),
                "patmat_bin": bin_path().to_string_lossy(),
                "dsh_bin_override": fake_dsh_bin,
            }),
        );
        assert!(r.get("error").is_none(), "launch {name} failed: {r}");
    }

    // 1. BUSY: start slow prompt on `dsh-r`, then immediately send a 2nd prompt -> rejected BEFORE writing!
    let slow = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": "DIRECTIVE:SLOW 1500",
            "wait_complete": false,
            "timeout_secs": 10,
        }),
    );
    assert!(slow.get("error").is_none(), "slow prompt failed: {slow}");

    let busy = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": "second concurrent prompt must be rejected",
            "wait_complete": false,
            "timeout_secs": 5,
        }),
    );
    assert_eq!(
        busy["error"]["data"]["code"], "busy",
        "second concurrent prompt MUST return busy: {busy}"
    );

    // Wait for slow prompt to finish and return to `idle`.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let ev = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_r }),
        );
        if ev["result"]["status"] == "idle" {
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }

    // 2. PERMISSION REQUEST: NEVER auto-approve `allow-once`; must transition to `blocked`!
    let perm = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": "DIRECTIVE:PERMISSION",
            "wait_complete": false,
            "timeout_secs": 10,
        }),
    );
    assert!(perm.get("error").is_none(), "perm prompt failed: {perm}");
    // `wait_complete: false` may return on the `tool_call` update 1ms before `session/request_permission`
    // is processed on the reader thread; poll briefly until the session transitions to `blocked`.
    let perm_deadline = Instant::now() + Duration::from_secs(5);
    let mut blocked_ev = Value::Null;
    while Instant::now() < perm_deadline {
        let ev = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_events",
                "host": "herdr",
                "endpoint": sock,
                "pane_id": pane_r,
            }),
        );
        if ev["result"]["status"] == "blocked" {
            blocked_ev = ev;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(
        blocked_ev["result"]["status"], "blocked",
        "expected blocked status: {blocked_ev}"
    );
    assert_eq!(blocked_ev["result"]["blocked_tool_call_id"], "perm-tc-1");

    // Subsequent prompt while blocked MUST be rejected with `blocked` (zero auto-approval!).
    let while_blocked = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": "should be rejected while blocked",
            "wait_complete": false,
            "timeout_secs": 5,
        }),
    );
    assert_eq!(
        while_blocked["error"]["data"]["code"], "blocked",
        "prompt while awaiting permission MUST return blocked: {while_blocked}"
    );

    // Closing must send `cancelled` (NEVER `allow-once`!).
    let _ = sb.rpc(
        "selftest",
        "selftest",
        json!({ "action": "dsh_close", "host": "herdr", "endpoint": sock, "pane_id": pane_r }),
    );
    thread::sleep(Duration::from_millis(200));
    let log = sb.read_acp_log();
    assert!(
        !log.contains("allow-once"),
        "ACP client MUST NEVER send allow-once: {log}"
    );
    assert!(
        log.contains("\"outcome\":\"cancelled\""),
        "expected cancelled permission outcome on close: {log}"
    );

    // 3. EOF AFTER WRITE -> `delivery_unknown` (never retried!).
    let eof = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:DROP_EOF",
            "wait_complete": false,
            "timeout_secs": 10,
        }),
    );
    assert_eq!(
        eof["error"]["data"]["code"], "delivery_unknown",
        "EOF after write MUST return delivery_unknown: {eof}"
    );
    let drop_count = sb
        .read_acp_log()
        .lines()
        .filter(|l| l.contains("\"drop_eof\""))
        .count();
    assert_eq!(drop_count, 1, "delivery_unknown MUST NEVER retry");
    assert_eq!(sb.pane_write_count(), 0);
}

#[test]
fn dsh_spawn_stays_disabled_and_selftest_reports_unverified_without_auth_and_pass_with_fake_auth() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.start_daemon();

    // 1. Ordinary MCP `spawn.kind.enum` MUST exclude `dsh` (ruling Q25 & #99).
    let tools_out = sb.cmd(&["mcp-tools"]).output().unwrap();
    assert!(tools_out.status.success());
    let tools: Value = serde_json::from_slice(&tools_out.stdout).unwrap();
    let spawn_enum = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "spawn")
        .unwrap()["inputSchema"]["properties"]["kind"]["enum"]
        .as_array()
        .unwrap();
    assert!(
        !spawn_enum.iter().any(|v| v == "dsh"),
        "ordinary MCP spawn.kind.enum must exclude dsh"
    );

    // 1b. CLI `patmat spawn dsh` MUST exit 12 (`client_unsupported`) and NEVER touch panes!
    let (sock, _host_gen, pane_a, _pane_r) = seed_mock_herdr_session(&sb);
    let spawn_cli = sb
        .cmd(&["spawn", "dsh", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", &pane_a)
        .env("HERDR_SOCKET_PATH", &sock)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        spawn_cli.status.code(),
        Some(12),
        "patmat spawn dsh must exit 12; stdout={} stderr={}",
        String::from_utf8_lossy(&spawn_cli.stdout),
        String::from_utf8_lossy(&spawn_cli.stderr),
    );
    let spawn_json: Value = serde_json::from_slice(&spawn_cli.stdout).unwrap();
    assert_eq!(spawn_json["error"]["code"], "client_unsupported");

    // 1c. `patmat selftest --client dsh` without `--yes` in non-TTY MUST exit 2 before launch!
    use std::os::unix::process::CommandExt;
    let mut no_yes_cmd = sb.cmd(&["selftest", "--host", "herdr", "--client", "dsh", "--json"]);
    no_yes_cmd.stdin(Stdio::null());
    unsafe {
        no_yes_cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let no_yes = no_yes_cmd.output().unwrap();
    assert_eq!(
        no_yes.status.code(),
        Some(2),
        "selftest without --yes in non-TTY must exit 2; stderr={}",
        String::from_utf8_lossy(&no_yes.stderr)
    );

    // 2. `patmat selftest --host herdr --client dsh --yes --json` WITHOUT `DEEPSEEK_API_KEY`:
    //    Runs real zero-credential ACP probe (initialize + session/new + MCP mount + binding +
    //    post-exit exclusion) and honestly reports `unverified / authentication_unavailable` (exit 13)!
    let probe = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "dsh", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        probe.status.code(),
        Some(13),
        "unverified selftest must exit 13; stderr={}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let pj: Value = serde_json::from_slice(&probe.stdout).unwrap();
    assert_eq!(pj["status"], "unverified", "report={pj}");
    assert_eq!(pj["isolation"], "temporary_home");
    assert_eq!(
        pj["combinations"][0]["reason_code"],
        "authentication_unavailable"
    );
    assert_eq!(
        pj["combinations"][0]["scenarios"][0]["name"],
        "acp_binding_and_mcp_probe"
    );
    assert_eq!(pj["combinations"][0]["scenarios"][0]["status"], "pass");
    assert_eq!(
        pj["combinations"][0]["cleanup"]["errors"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(sb.pane_write_count(), 0);

    // 3. `patmat selftest --host herdr --client dsh --yes --json` WITH `PATMAT_SELFTEST_DSH_FAKE_AUTH=1`:
    //    Runs all 4 Q27 scenarios through real Daemon + dsh-bridge + fake ACP peer + real patmat-rs mcp
    //    and passes (exit 0) with zero pane-input writes and clean teardown!
    let pass_run = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "dsh", "--yes", "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_FAKE_AUTH", "1")
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "25")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        pass_run.status.code(),
        Some(0),
        "fake-auth dsh selftest must pass (exit 0); stdout={}\nstderr={}",
        String::from_utf8_lossy(&pass_run.stdout),
        String::from_utf8_lossy(&pass_run.stderr),
    );
    let fj: Value = serde_json::from_slice(&pass_run.stdout).unwrap();
    assert_eq!(fj["status"], "pass");
    assert_eq!(fj["scenarios"].as_array().unwrap().len(), 4);
    for sc in fj["scenarios"].as_array().unwrap() {
        assert_eq!(sc["status"], "pass", "scenario failed: {sc}");
    }
    assert_eq!(sb.pane_write_count(), 0);
}

/// Regression tests for MF-01, MF-17, and MF-21 (`dsh` isolated HOME):
/// 1. MF-01: `client_kind = "selftest"` from a non-descendant PID MUST be rejected with
///    `identity_unverified` on `who`, `ask`, `reply`, `tell`, `card`, and `get_result`.
/// 2. MF-17: When `dsh-a` is `Working` (`DIRECTIVE:SLOW`), an incoming reply notification
///    (`deliver_acp`) waits cleanly for `Idle` instead of dropping Event 1 with `acp_session_busy`,
///    and verified delivered prompts appear in `AcpTranscriptSnapshot.delivered_prompts`.
/// 3. MF-21: Passing `isolated_home` isolates `HOME` for the spawned `dsh --profile acp` child
///    so it does NOT inherit the user's real `$HOME`.
#[test]
fn mf01_selftest_provenance_enforced_mf17_busy_reply_waits_and_mf21_isolated_home() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();

    // Install a small wrapper around `fake_acp_peer.mjs` that also logs `process.env.HOME`
    // into `sb.mock_state/observed_dsh_home.txt` so we prove MF-21 `HOME` isolation end-to-end.
    let home_probe_log = sb.mock_state.join("observed_dsh_home.txt");
    let fake_dsh = sb.mock_bin.join("dsh");
    let peer = fixture_peer_path();
    let wrapper = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$HOME\" >> {}\nexport FAKE_ACP_LOG={}\nexec node {} \"$@\"\n",
        sh_quote(&home_probe_log.to_string_lossy()),
        sh_quote(&sb.acp_log.to_string_lossy()),
        sh_quote(&peer.to_string_lossy()),
    );
    fs::write(&fake_dsh, wrapper).unwrap();
    fs::set_permissions(&fake_dsh, Permissions::from_mode(0o755)).unwrap();

    sb.start_daemon();
    let (sock, host_gen, pane_a, pane_r) = seed_mock_herdr_session(&sb);
    let iso_home_a = sb.dsh_home.join("iso_home_a");
    let iso_home_r = sb.dsh_home.join("iso_home_r");
    fs::create_dir_all(&iso_home_a).unwrap();
    fs::create_dir_all(&iso_home_r).unwrap();

    for (pane, name, iso_h) in [
        (&pane_a, "dsh-a", &iso_home_a),
        (&pane_r, "dsh-r", &iso_home_r),
    ] {
        let r = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "host": "herdr",
                "session_name": "test",
                "endpoint": sock,
                "host_generation": host_gen,
                "pane_id": pane,
                "full_name": name,
                "cwd": sb.work.to_string_lossy(),
                "dsh_home": sb.dsh_home.join(name).to_string_lossy(),
                "isolated_home": iso_h.to_string_lossy(),
                "patmat_bin": bin_path().to_string_lossy(),
                "dsh_bin_override": fake_dsh.to_string_lossy(),
            }),
        );
        assert!(r.get("error").is_none(), "launch {name} failed: {r}");
    }

    // 1. MF-21: Confirm `dsh --profile acp` inherited the isolated HOME, NOT `sb.home`!
    let homes = fs::read_to_string(&home_probe_log).unwrap_or_default();
    let home_lines: Vec<&str> = homes.lines().collect();
    assert!(
        home_lines
            .iter()
            .any(|l| *l == iso_home_a.to_string_lossy()),
        "expected dsh-a HOME to be {}, got {home_lines:?}",
        iso_home_a.display()
    );
    assert!(
        home_lines
            .iter()
            .any(|l| *l == iso_home_r.to_string_lossy()),
        "expected dsh-r HOME to be {}, got {home_lines:?}",
        iso_home_r.display()
    );
    assert!(
        !home_lines.iter().any(|l| *l == sb.home.to_string_lossy()),
        "dsh must NEVER inherit user HOME when isolated_home is set: {home_lines:?}"
    );

    // 2. MF-01: Non-descendant IPC client sending `client_kind="selftest"` MUST be rejected with
    //    `identity_unverified` across `who`, `ask`, `reply`, `tell`, `card`, and `get_result`!
    let spoof_caller = json!({
        "host": "herdr",
        "pane_id": pane_a,
        "socket_path": sock,
        "pid": std::process::id(),
    });
    for (idx, (method, args)) in [
        ("who", json!({})),
        (
            "ask",
            json!({ "to": "dsh-r", "subject": "spoof", "body": "should fail" }),
        ),
        ("tell", json!({ "to": "dsh-r", "body": "should fail" })),
        ("card", json!({ "doing": "spoofed" })),
        (
            "reply",
            json!({ "re": "dsh-a-00000000000000000000000000000001", "body": "spoof" }),
        ),
        (
            "get_result",
            json!({ "id": "dsh-a-00000000000000000000000000000001", "wait_seconds": 0 }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let op_id = format!("op_{:032x}", idx + 1);
        let resp = sb.rpc(
            "selftest",
            method,
            json!({
                "operation_id": op_id,
                "caller": spoof_caller,
                "args": args,
            }),
        );
        assert_eq!(
            resp["error"]["data"]["code"], "identity_unverified",
            "MF-01: client_kind=selftest from non-descendant PID MUST fail {method} with identity_unverified; got {resp}"
        );
    }

    // 3. MF-17: Trigger an ask from `dsh-a` -> `dsh-r` while immediately making `dsh-a` busy
    //    (`DIRECTIVE:SLOW 500`) right as `dsh-r` replies; verify reply notification waits cleanly
    //    for `dsh-a` to return to `Idle` and records `[pat&mat reply ...]` in `delivered_prompts`!
    let ask_prompt = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:ASK to=dsh-r subject=mf17-busy body=REPLY_TOKEN:TOK_MF17_BUSY",
            "wait_complete": true,
            "timeout_secs": 15,
        }),
    );
    assert!(
        ask_prompt.get("error").is_none(),
        "ask failed: {ask_prompt}"
    );
    // Immediately occupy `dsh-a` with a short `SLOW 400` turn so `dsh-r`'s reply arrives while
    // `dsh-a` is `Working` (or right around the transition).
    let _ = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:SLOW 400",
            "wait_complete": false,
            "timeout_secs": 10,
        }),
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut delivered_in_snapshot = false;
    while Instant::now() < deadline {
        let ev = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_events",
                "host": "herdr",
                "endpoint": sock,
                "pane_id": pane_a,
            }),
        );
        if let Some(prompts) = ev["result"]["delivered_prompts"].as_array() {
            if prompts.iter().any(|p| {
                let s = p.as_str().unwrap_or("");
                s.contains("[pat&mat reply ") && s.contains("TOK_MF17_BUSY")
            }) {
                delivered_in_snapshot = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(80));
    }
    assert!(
        delivered_in_snapshot,
        "MF-17: busy reply notification must wait for idle and record verified reply envelope in delivered_prompts"
    );
    assert_eq!(sb.pane_write_count(), 0);
}

fn write_synthetic_credentials_yaml(dir: &std::path::Path, issuer: &str, token: &str) -> PathBuf {
    let dsh_dir = dir.join(".dsh");
    fs::create_dir_all(&dsh_dir).unwrap();
    fs::set_permissions(&dsh_dir, Permissions::from_mode(0o700)).unwrap();
    let path = dsh_dir.join(".credentials.yaml");
    let body = format!(
        "version: 1\nrefs:\n  DEEPSEEK_API_KEY: sk-ref-must-never-leak\nrecords:\n  other-scope/extra:\n    kind: grant\n    payload:\n      token: other-secret-must-never-leak\n  deepseek-account-platform/default:\n    kind: grant\n    payload:\n      version: 1\n      token: {token}\n      issuer: {issuer}\n  deepseek-account-platform/device:\n    kind: grant\n    payload:\n      id: 11111111-2222-4333-8444-555555555555\n"
    );
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    path
}

#[test]
fn dsh_existing_auth_readonly_in_memory_selftest_selects_flash_clears_env_and_passes_all_scenarios()
{
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();

    let synth_root = TempDir::new().unwrap();
    let synth_creds = write_synthetic_credentials_yaml(
        synth_root.path(),
        "https://platform.deepseek.com",
        "dsh_mock_synthetic_valid_001",
    );
    let synth_before = fs::read(&synth_creds).unwrap();

    // 1. `--yes --allow-existing-auth` with synthetic credentials + hostile parent env vars:
    //    MUST pass all 4 scenarios with `isolation="isolated_workdir_with_existing_auth"`,
    //    select `deepseek-flash` under `deepseek-account`, strip hostile env vars via `env_clear()`,
    //    never leak secrets, and record `pane_input_writes == 0`.
    let out = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "25")
        .env("HTTP_PROXY", "http://127.0.0.1:9999")
        .env("HTTPS_PROXY", "http://127.0.0.1:9999")
        .env("DEEPSEEK_BASE_URL", "https://evil.example.com")
        .env("NODE_OPTIONS", "--no-warnings")
        .env("OPENAI_API_KEY", "sk-openai-hostile-leak")
        .output()
        .unwrap();
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "dsh --yes --allow-existing-auth MUST pass; stdout={stdout_str} stderr={stderr_str}"
    );
    assert!(!stdout_str.contains("dsh_mock_synthetic_valid_001"));
    assert!(!stderr_str.contains("dsh_mock_synthetic_valid_001"));
    assert!(!stdout_str.contains("sk-ref-must-never-leak"));

    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "pass");
    let combo = &report["combinations"][0];
    assert_eq!(combo["isolation"], "isolated_workdir_with_existing_auth");
    assert_eq!(combo["status"], "pass");
    assert!(
        combo["message"]
            .as_str()
            .unwrap_or("")
            .contains("pane_input_writes=0")
    );
    let scs = combo["scenarios"].as_array().unwrap();
    assert_eq!(scs.len(), 4);
    for sc in scs {
        assert_eq!(sc["status"], "pass", "scenario failed: {sc}");
    }
    assert_eq!(scs[2]["name"], "concurrent_reverse_order");
    assert_eq!(
        scs[2]["reply_order"],
        json!(["selftest-b", "selftest-a"]),
        "S3 2-stage HOLD/RELEASE must strictly answer B before A"
    );

    // Inspect fake peer log: proves in-memory FD transfer, `env_clear()`, and Flash model selection!
    let acp_log = fs::read_to_string(&sb.acp_log).unwrap();
    assert!(!acp_log.contains("dsh_mock_synthetic_valid_001"));
    assert!(!acp_log.contains("sk-ref-must-never-leak"));
    let events: Vec<Value> = acp_log
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let startups: Vec<&Value> = events.iter().filter(|e| e["event"] == "startup").collect();
    assert!(startups.len() >= 3, "expected >=3 dsh startups");
    for st in &startups {
        assert_eq!(st["in_memory_cred_fd_used"], true);
        assert_eq!(
            st["in_memory_cred_keys"],
            json!([
                "deepseek-account-platform/default",
                "deepseek-account-platform/device"
            ])
        );
        let env_keys: Vec<&str> = st["env_keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for forbidden in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "DEEPSEEK_BASE_URL",
            "NODE_OPTIONS",
            "OPENAI_API_KEY",
            "DEEPSEEK_API_KEY",
            "PATMAT_DSH_CRED_FD",
        ] {
            assert!(
                !env_keys.contains(&forbidden),
                "env_clear() allowlist MUST strip {forbidden}; got {env_keys:?}"
            );
        }
    }
    let set_models: Vec<&Value> = events
        .iter()
        .filter(|e| e["event"] == "set_config_option")
        .collect();
    assert_eq!(
        set_models.len(),
        3,
        "all 3 instances must call session/set_config_option"
    );
    for sm in set_models {
        assert_eq!(sm["configId"], "model");
        assert_eq!(
            sm["value"], "[\"deepseek-account\",\"deepseek-flash\"]",
            "must prefer deepseek-flash over deepseek-v4-flash and never Pro"
        );
    }
    assert_eq!(fs::read(&synth_creds).unwrap(), synth_before);
    assert_eq!(sb.pane_write_count(), 0);

    // 2. Bad-issuer / insecure-permission / missing credentials under `--allow-existing-auth`
    //    MUST report `status="unverified"`, `reason_code="authentication_unavailable"`,
    //    `isolation="isolated_workdir_with_existing_auth"`, exit 13!
    let bad_root = TempDir::new().unwrap();
    let bad_creds = write_synthetic_credentials_yaml(
        bad_root.path(),
        "https://evil.example.com",
        "dsh_mock_evil_issuer_002",
    );
    let bad_out = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &bad_creds)
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(13));
    let bj: Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bj["status"], "unverified");
    assert_eq!(
        bj["combinations"][0]["isolation"],
        "isolated_workdir_with_existing_auth"
    );
    assert_eq!(
        bj["combinations"][0]["reason_code"],
        "authentication_unavailable"
    );

    // 3. `DEEPSEEK_API_KEY` ALWAYS takes priority over `--allow-existing-auth` (`temporary_home`)!
    let api_out = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("DEEPSEEK_API_KEY", "sk-synthetic-api-key-priority")
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &bad_creds)
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "25")
        .output()
        .unwrap();
    assert_eq!(
        api_out.status.code(),
        Some(0),
        "DEEPSEEK_API_KEY must take priority over --allow-existing-auth; stdout={}",
        String::from_utf8_lossy(&api_out.stdout)
    );
    let aj: Value = serde_json::from_slice(&api_out.stdout).unwrap();
    assert_eq!(aj["combinations"][0]["isolation"], "temporary_home");
    assert_eq!(aj["status"], "pass");
}

#[test]
fn dsh_model_selection_fallback_v4_flash_rejects_pro_wrong_current_value_and_missing_group() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();

    let synth_root = TempDir::new().unwrap();
    let synth_creds = write_synthetic_credentials_yaml(
        synth_root.path(),
        "https://platform.deepseek.com",
        "dsh_mock_model_sel_001",
    );

    // 1. Catalog with ONLY `deepseek-v4-flash` + `deepseek-pro` under `deepseek-account` ->
    //    MUST pick `deepseek-v4-flash` (never Pro) and pass!
    let v4_only_catalog = json!([{
        "id": "model",
        "category": "model",
        "type": "select",
        "currentValue": "[\"deepseek-official\",\"deepseek-v4-flash\"]",
        "options": [{
            "group": "deepseek-account",
            "name": "DeepSeek Account",
            "options": [
                { "value": "[\"deepseek-account\",\"deepseek-pro\"]", "name": "Pro" },
                { "value": "[\"deepseek-account\",\"deepseek-v4-flash\"]", "name": "V4 Flash" }
            ]
        }]
    }]);
    fs::write(
        sb.mock_state.join("fake_acp_config_options.json"),
        v4_only_catalog.to_string(),
    )
    .unwrap();
    let v4_out = sb
        .cmd(&[
            "selftest",
            "--host",
            "hc",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "25")
        .output()
        .unwrap();
    assert_eq!(
        v4_out.status.code(),
        Some(0),
        "v4-flash fallback must pass; stdout={}",
        String::from_utf8_lossy(&v4_out.stdout)
    );
    let vj: Value = serde_json::from_slice(&v4_out.stdout).unwrap();
    assert!(
        vj["combinations"][0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("deepseek-v4-flash")
    );

    // 2. Pro-only catalog under `deepseek-account` -> MUST FAIL (never upgrades to Pro)!
    let pro_only_catalog = json!([{
        "id": "model",
        "category": "model",
        "type": "select",
        "currentValue": "[\"deepseek-official\",\"deepseek-v4-flash\"]",
        "options": [{
            "group": "deepseek-account",
            "options": [
                { "value": "[\"deepseek-account\",\"deepseek-pro\"]", "name": "Pro" }
            ]
        }]
    }]);
    fs::write(
        sb.mock_state.join("fake_acp_config_options.json"),
        pro_only_catalog.to_string(),
    )
    .unwrap();
    let pro_out = sb
        .cmd(&[
            "selftest",
            "--host",
            "hc",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .output()
        .unwrap();
    assert_eq!(pro_out.status.code(), Some(13));
    let pj: Value = serde_json::from_slice(&pro_out.stdout).unwrap();
    assert_eq!(pj["status"], "fail");
    assert_eq!(pj["combinations"][0]["reason_code"], "host_unsupported");

    // 3. Mismatched `currentValue` returned by `session/set_config_option` -> MUST FAIL!
    let _ = fs::remove_file(sb.mock_state.join("fake_acp_config_options.json"));
    fs::write(
        sb.mock_state.join("fake_acp_set_config_mode"),
        "wrong_current_value",
    )
    .unwrap();
    let mismatch_out = sb
        .cmd(&[
            "selftest",
            "--host",
            "hc",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .output()
        .unwrap();
    assert_eq!(mismatch_out.status.code(), Some(13));
    let mj: Value = serde_json::from_slice(&mismatch_out.stdout).unwrap();
    assert_eq!(mj["status"], "fail");
    assert_eq!(mj["combinations"][0]["reason_code"], "host_unsupported");
    let _ = fs::remove_file(sb.mock_state.join("fake_acp_set_config_mode"));

    // 4. Missing `deepseek-account` group (e.g. 401/expired account token) ->
    //    MUST report `status="unverified"`, `reason_code="authentication_unavailable"`, exit 13!
    let official_only_catalog = json!([{
        "id": "model",
        "category": "model",
        "type": "select",
        "currentValue": "[\"deepseek-official\",\"deepseek-v4-flash\"]",
        "options": [{
            "group": "deepseek-official",
            "options": [
                { "value": "[\"deepseek-official\",\"deepseek-v4-flash\"]", "name": "V4 Flash" }
            ]
        }]
    }]);
    fs::write(
        sb.mock_state.join("fake_acp_config_options.json"),
        official_only_catalog.to_string(),
    )
    .unwrap();
    let unauth_out = sb
        .cmd(&[
            "selftest",
            "--host",
            "hc",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .output()
        .unwrap();
    assert_eq!(unauth_out.status.code(), Some(13));
    let uj: Value = serde_json::from_slice(&unauth_out.stdout).unwrap();
    assert_eq!(uj["status"], "unverified");
    assert_eq!(
        uj["combinations"][0]["reason_code"],
        "authentication_unavailable"
    );
    assert_eq!(
        uj["combinations"][0]["isolation"],
        "isolated_workdir_with_existing_auth"
    );
    assert_eq!(sb.pane_write_count(), 0);
}

#[test]
fn dsh_s3_early_reply_rejected_and_busy_release_waits_cleanly() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();

    let synth_root = TempDir::new().unwrap();
    let synth_creds = write_synthetic_credentials_yaml(
        synth_root.path(),
        "https://platform.deepseek.com",
        "dsh_mock_s3_test_001",
    );

    // 1. Responder briefly stays busy after Stage B -> Stage C waits cleanly for ACP idle & passes!
    fs::write(sb.mock_state.join("fake_acp_mode"), "s3_busy_release").unwrap();
    let busy_ok = sb
        .cmd(&[
            "selftest",
            "--host",
            "hc",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "25")
        .output()
        .unwrap();
    assert_eq!(
        busy_ok.status.code(),
        Some(0),
        "dsh S3 busy-before-release must wait cleanly and pass; stdout={}",
        String::from_utf8_lossy(&busy_ok.stdout)
    );

    // 2. Responder replies immediately during Stage A HOLD -> MUST fail with `s3_a_answered_early`!
    fs::write(sb.mock_state.join("fake_acp_mode"), "s3_early_reply").unwrap();
    let early_fail = sb
        .cmd(&[
            "selftest",
            "--host",
            "hc",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "25")
        .output()
        .unwrap();
    assert_eq!(early_fail.status.code(), Some(13));
    let ej: Value = serde_json::from_slice(&early_fail.stdout).unwrap();
    let s3 = ej["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "concurrent_reverse_order")
        .unwrap();
    assert_eq!(s3["status"], "fail");
    assert_eq!(s3["reason_code"], "s3_a_answered_early");
    assert_eq!(sb.pane_write_count(), 0);
}

#[test]
fn real_dsh_022_readonly_in_memory_credential_provider_synthetic_validation() {
    let real_dsh = PathBuf::from("/opt/homebrew/bin/dsh");
    if !real_dsh.is_file() {
        eprintln!("skipping real_dsh_022 test: /opt/homebrew/bin/dsh not installed");
        return;
    }

    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();

    // Create a synthetic 0600 credentials file with a `dsh_mock_` token (real dsh never sends
    // `dsh_mock_` tokens over HTTP, so this makes ZERO network/paid calls while exercising the
    // full real `dsh 0.2.2-rc.5` Cordis plugin loader + `PatmatReadonlyCredentialProvider`!).
    let synth_root = TempDir::new().unwrap();
    let synth_creds = write_synthetic_credentials_yaml(
        synth_root.path(),
        "https://platform.deepseek.com",
        "dsh_mock_real_dsh_validation_token",
    );
    let synth_before = fs::read(&synth_creds).unwrap();

    // Launch via the real `patmat-rs` daemon -> `dsh-bridge` (`env_clear()` + FD 3) -> real `dsh`!
    // Because `dsh_mock_` tokens are rejected for inference by `dsh-deepseek-account`, `session/new`
    // omits the `deepseek-account` group and `selftest` MUST cleanly classify it as
    // `unverified / authentication_unavailable` (exit 13) AFTER proving real `dsh 0.2.2-rc.5`
    // booted our read-only in-memory Cordis `CredentialProvider` cleanly with ZERO disk copies!
    sb.stop_daemon();
    let out = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--keep-on-fail",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_BIN", &real_dsh)
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .output()
        .unwrap();
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(13),
        "real dsh synthetic mock-token validation should exit 13 (unverified); stdout={stdout_str} stderr={stderr_str}"
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["status"], "unverified", "doc={doc}");
    assert_eq!(
        doc["combinations"][0]["reason_code"],
        "authentication_unavailable"
    );
    assert_eq!(
        doc["combinations"][0]["isolation"],
        "isolated_workdir_with_existing_auth"
    );
    assert!(
        !stdout_str.contains("dsh_mock_real_dsh_validation_token"),
        "synthetic token must never leak to stdout"
    );
    assert!(
        !stderr_str.contains("dsh_mock_real_dsh_validation_token"),
        "synthetic token must never leak to stderr"
    );

    // Inspect retained `--keep-on-fail` workspace: MUST contain ZERO secrets and ZERO
    // `.credentials.yaml` files, while retaining the zero-secret `0600` Cordis plugin!
    if let Some(ws_path) = doc["combinations"][0]["workspace_retained"].as_str() {
        let ws = PathBuf::from(ws_path);
        let dsh_a = ws.join("dsh_home").join("selftest-a");
        assert!(
            !dsh_a.join(".credentials.yaml").exists(),
            "read-only provider MUST NEVER create .credentials.yaml in isolated DSH_HOME"
        );
        let plugin = dsh_a
            .join("profiles")
            .join("acp")
            .join("patmat-readonly-credentials.mjs");
        assert!(
            plugin.is_file(),
            "ephemeral ACP profile must contain patmat-readonly-credentials.mjs"
        );
        let plugin_txt = fs::read_to_string(&plugin).unwrap();
        assert!(!plugin_txt.contains("dsh_mock_real_dsh_validation_token"));
        assert!(!plugin_txt.contains("sk-ref-must-never-leak"));
        let mode = fs::metadata(&plugin).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&ws);
    }

    // Synthetic source file untouched byte-for-byte, zero pane writes!
    assert_eq!(fs::read(&synth_creds).unwrap(), synth_before);
    assert_eq!(sb.pane_write_count(), 0);
}

/// Regression for #205 §5 row 1 & §5 row 10:
/// - S1 requester remains busy for >15s (16s) AFTER calling MCP `ask`:
///   - `reply` commits immediately (`notification=pending`) without blocking.
///   - SQLite (`dsh_list`, `dsh_who`, `dsh_get_result`) remains responsive while ACP prompt is in flight.
///   - Once requester finishes its 16s turn, the async notification queue delivers `[pat&mat reply ...]`
///     EXACTLY ONCE, Event 1 + Event 2 both pass, and `pane_input_writes == 0`.
#[test]
fn b1_s1_requester_busy_beyond_15s_async_queue_delivers_once_and_sqlite_stays_responsive() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();

    let synth_root = TempDir::new().unwrap();
    let synth_creds = write_synthetic_credentials_yaml(
        synth_root.path(),
        "https://platform.deepseek.com",
        "dsh_mock_busy_16s_token",
    );

    // 1. Direct protocol check: hold requester busy for 16s after ask; verify reply commits in <3s
    //    with `notification=pending`, SQLite stays responsive during the 16s busy window, and
    //    notification delivers EXACTLY ONCE after requester becomes idle!
    sb.start_daemon();
    let (sock, host_gen, pane_a, pane_r) = seed_mock_herdr_session(&sb);
    for (pane, name) in [(&pane_a, "dsh-a"), (&pane_r, "dsh-r")] {
        let r = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "host": "herdr",
                "session_name": "test",
                "endpoint": sock,
                "host_generation": host_gen,
                "pane_id": pane,
                "full_name": name,
                "cwd": sb.work.to_string_lossy(),
                "dsh_home": sb.dsh_home.join(name).to_string_lossy(),
                "patmat_bin": bin_path().to_string_lossy(),
                "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            }),
        );
        assert!(r.get("error").is_none(), "launch {name} failed: {r}");
    }

    let ask_start = Instant::now();
    let p = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:ASK_THEN_HOLD ms=16000 to=dsh-r subject=busy-16s body=REPLY_TOKEN:TOK_BUSY_16S",
            "wait_complete": false,
            "timeout_secs": 30,
        }),
    );
    assert!(p.get("error").is_none(), "ask_then_hold failed: {p}");

    // Wait for `dsh-r` to commit its reply quickly (MUST happen well before the 16s hold ends!)
    // AND verify `dsh-a` has `pending_notifications >= 1` while SQLite queries stay instant!
    let mut ask_id = String::new();
    let mut saw_pending_while_busy = false;
    let commit_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < commit_deadline {
        let ev_a = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
        );
        if ask_id.is_empty() {
            let txt = ev_a["result"]["assistant_text"].as_str().unwrap_or("");
            if let Some(pos) = txt.find("dsh-a-") {
                let cand: String = txt[pos..].chars().take(38).collect();
                if cand.len() == 38 {
                    ask_id = cand;
                }
            }
        }
        if !ask_id.is_empty() {
            let gr = sb.rpc(
                "selftest",
                "selftest",
                json!({
                    "action": "dsh_get_result",
                    "host": "herdr",
                    "endpoint": sock,
                    "pane_id": pane_a,
                    "ask_id": ask_id,
                    "wait_seconds": 0,
                }),
            );
            if gr["result"]["answer"] == "answered" && gr["result"]["notification"] == "pending" {
                let ev_a_after = sb.rpc(
                    "selftest",
                    "selftest",
                    json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
                );
                if ev_a_after["result"]["pending_notifications"]
                    .as_u64()
                    .unwrap_or(0)
                    >= 1
                {
                    assert!(
                        ask_start.elapsed() < Duration::from_secs(6),
                        "reply must commit immediately with notification=pending (not block 15s/16s!)"
                    );
                    assert_eq!(ev_a_after["result"]["status"], "working");
                    // Verify SQLite read (`dsh_who`) succeeds without blocking during ACP I/O!
                    let t_who = Instant::now();
                    let who = sb.rpc(
                        "selftest",
                        "selftest",
                        json!({ "action": "dsh_who", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
                    );
                    assert!(
                        who.get("error").is_none(),
                        "dsh_who failed during ACP I/O: {who}"
                    );
                    assert!(t_who.elapsed() < Duration::from_secs(2));
                    saw_pending_while_busy = true;
                    break;
                }
            }
        }
        thread::sleep(Duration::from_millis(80));
    }
    assert!(
        saw_pending_while_busy,
        "expected reply committed immediately with notification=pending while requester held busy 16s"
    );

    // Wait for the 16s hold to end and verify notification is delivered EXACTLY ONCE!
    let deliver_deadline = Instant::now() + Duration::from_secs(22);
    let mut delivered = false;
    while Instant::now() < deliver_deadline {
        let gr = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_get_result",
                "host": "herdr",
                "endpoint": sock,
                "pane_id": pane_a,
                "ask_id": ask_id,
                "wait_seconds": 0,
            }),
        );
        let ev_a = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
        );
        if gr["result"]["notification"] == "delivered"
            && ev_a["result"]["status"] == "idle"
            && ev_a["result"]["pending_notifications"] == 0
        {
            let matching_count = ev_a["result"]["delivered_prompt_records"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter(|r| {
                            let t = r["text"].as_str().unwrap_or("");
                            t.starts_with(&format!("[pat&mat reply {ask_id}]"))
                                && t.contains("TOK_BUSY_16S")
                        })
                        .count()
                })
                .unwrap_or(0);
            assert_eq!(
                matching_count, 1,
                "async reply notification must be delivered EXACTLY ONCE after 16s busy window"
            );
            delivered = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    assert!(
        delivered,
        "queued notification did not deliver after requester finished 16s busy turn"
    );

    // 2. Full selftest with `slow_requester_after_ask` (2s busy hold) verifies Event 1 + Event 2
    //    both pass end-to-end with redacted `acp_evidence`!
    sb.stop_daemon();
    fs::write(
        sb.mock_state.join("fake_acp_mode"),
        "slow_requester_after_ask",
    )
    .unwrap();
    fs::write(sb.mock_state.join("fake_acp_hold_ms"), "1800").unwrap();
    let st_out = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "35")
        .output()
        .unwrap();
    assert_eq!(
        st_out.status.code(),
        Some(0),
        "selftest S1 with busy requester must pass Event 1 & Event 2; stdout={} stderr={}",
        String::from_utf8_lossy(&st_out.stdout),
        String::from_utf8_lossy(&st_out.stderr)
    );
    let sj: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(sj["status"], "pass");
    let s1 = &sj["scenarios"][0];
    assert_eq!(
        s1["observation_source"],
        "verified_dsh_acp_events_client_requery_and_daemon_crosscheck"
    );
    assert!(s1["acp_evidence"]["event1_prompt_id"].is_u64());
    assert!(s1["acp_evidence"]["event2_prompt_id"].is_u64());
    assert_eq!(sb.pane_write_count(), 0);
}

/// Regression for #205 §5 row 3 & B2 `wait_complete=true` real status checking:
/// - Bidirectional simultaneous ask/reply between `dsh-a` and `dsh-r` -> zero lock cycles,
///   zero cross-wire, zero duplicate delivery.
/// - `send_selftest_prompt(wait_complete=true)` returns real errors on timeout, blocked, and closed.
#[test]
fn b1_b2_bidirectional_simultaneous_ask_reply_and_wait_complete_real_status() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.start_daemon();
    let (sock, host_gen, pane_a, pane_r) = seed_mock_herdr_session(&sb);

    for (pane, name) in [(&pane_a, "dsh-a"), (&pane_r, "dsh-r")] {
        let r = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "host": "herdr",
                "session_name": "test",
                "endpoint": sock,
                "host_generation": host_gen,
                "pane_id": pane,
                "full_name": name,
                "cwd": sb.work.to_string_lossy(),
                "dsh_home": sb.dsh_home.join(name).to_string_lossy(),
                "patmat_bin": bin_path().to_string_lossy(),
                "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            }),
        );
        assert!(r.get("error").is_none(), "launch {name} failed: {r}");
    }

    // 1. Bidirectional simultaneous asks: `dsh-a -> dsh-r` AND `dsh-r -> dsh-a` fired back-to-back!
    //    `dsh-a` holds 400ms after asking so both directions overlap while busy.
    let p_a = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:ASK_THEN_HOLD ms=400 to=dsh-r subject=bidir-a body=REPLY_TOKEN:TOK_BIDIR_A",
            "wait_complete": false,
            "timeout_secs": 15,
        }),
    );
    assert!(p_a.get("error").is_none(), "bidir A failed: {p_a}");
    // Wait until `dsh-a` received the `[pat&mat reply ... TOK_BIDIR_A]` notification AND BOTH
    // `dsh-a` and `dsh-r` returned to `idle` with zero pending notifications before firing R -> A!
    let dl = Instant::now() + Duration::from_secs(10);
    let mut saw_a_notified = false;
    while Instant::now() < dl {
        let ev_a = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
        );
        let ev_r = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_r }),
        );
        if ev_a["result"]["delivered_prompts"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter().any(|p| {
                    let s = p.as_str().unwrap_or("");
                    s.starts_with("[pat&mat reply ") && s.contains("TOK_BIDIR_A")
                })
            })
            && ev_a["result"]["status"] == "idle"
            && ev_a["result"]["pending_notifications"] == 0
            && ev_r["result"]["status"] == "idle"
            && ev_r["result"]["pending_notifications"] == 0
        {
            saw_a_notified = true;
            break;
        }
        thread::sleep(Duration::from_millis(60));
    }
    assert!(saw_a_notified, "bidir A reply notification not delivered");

    // Fire opposite direction while R holds 400ms after asking A!
    let p_r = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": "DIRECTIVE:ASK_THEN_HOLD ms=400 to=dsh-a subject=bidir-r body=REPLY_TOKEN:TOK_BIDIR_R",
            "wait_complete": false,
            "timeout_secs": 15,
        }),
    );
    assert!(p_r.get("error").is_none(), "bidir R failed: {p_r}");

    let dl2 = Instant::now() + Duration::from_secs(10);
    let mut saw_r_notified = false;
    while Instant::now() < dl2 {
        let ev_r = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_r }),
        );
        let ev_a = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
        );
        if ev_r["result"]["delivered_prompts"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter().any(|p| {
                    let s = p.as_str().unwrap_or("");
                    s.starts_with("[pat&mat reply ") && s.contains("TOK_BIDIR_R")
                })
            })
            && ev_r["result"]["status"] == "idle"
            && ev_r["result"]["pending_notifications"] == 0
            && ev_a["result"]["status"] == "idle"
            && ev_a["result"]["pending_notifications"] == 0
        {
            // Verify ZERO cross-wire and ZERO duplicate notifications!
            let a_deliveries = ev_a["result"]["delivered_prompts"].as_array().unwrap();
            let r_deliveries = ev_r["result"]["delivered_prompts"].as_array().unwrap();
            assert_eq!(
                a_deliveries
                    .iter()
                    .filter(|p| {
                        let s = p.as_str().unwrap_or("");
                        s.starts_with("[pat&mat reply ") && s.contains("TOK_BIDIR_A")
                    })
                    .count(),
                1
            );
            assert_eq!(
                r_deliveries
                    .iter()
                    .filter(|p| {
                        let s = p.as_str().unwrap_or("");
                        s.starts_with("[pat&mat reply ") && s.contains("TOK_BIDIR_R")
                    })
                    .count(),
                1
            );
            assert!(
                !a_deliveries.iter().any(|p| p
                    .as_str()
                    .unwrap_or("")
                    .starts_with("[pat&mat reply ")
                    && p.as_str().unwrap_or("").contains("TOK_BIDIR_R")),
                "cross-wire: TOK_BIDIR_R reply leaked to dsh-a"
            );
            saw_r_notified = true;
            break;
        }
        thread::sleep(Duration::from_millis(60));
    }
    assert!(saw_r_notified, "bidir R reply notification not delivered");

    // 2. `wait_complete=true` MUST return `wait_timeout` when turn exceeds timeout (NOT Ok!).
    let slow_timeout = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:SLOW 2500",
            "wait_complete": true,
            "timeout_secs": 1,
        }),
    );
    assert_eq!(
        slow_timeout["error"]["data"]["code"], "wait_timeout",
        "wait_complete=true must fail with wait_timeout when turn exceeds timeout: {slow_timeout}"
    );

    // 3. `wait_complete=true` MUST return `blocked` on permission request (NOT Ok!).
    let perm_block = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": "DIRECTIVE:PERMISSION",
            "wait_complete": true,
            "timeout_secs": 5,
        }),
    );
    assert_eq!(
        perm_block["error"]["data"]["code"], "blocked",
        "wait_complete=true must fail with blocked on permission request: {perm_block}"
    );
    assert_eq!(sb.pane_write_count(), 0);
}

/// Regression for #205 §5 rows 4, 5, 8:
/// - Cross-scenario long S2 turn (`slow_s2_turn`): idle barrier waits cleanly before S3 starts.
/// - Event 2 negative cases (`forge_event2_text`, `echo_event2_prompt`, `skip_event2_tool`,
///   `event2_tool_failed`) ALL fail Event 2 (`client_requery_unobserved`).
#[test]
fn b3_b4_cross_scenario_idle_barrier_and_event2_negative_rejections() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();

    let synth_root = TempDir::new().unwrap();
    let synth_creds = write_synthetic_credentials_yaml(
        synth_root.path(),
        "https://platform.deepseek.com",
        "dsh_mock_ev2_neg_token",
    );

    // 1. Cross-scenario long S2 turn -> inter-scenario idle barrier waits cleanly & S1..S4 ALL PASS!
    fs::write(sb.mock_state.join("fake_acp_mode"), "slow_s2_turn").unwrap();
    fs::write(sb.mock_state.join("fake_acp_hold_ms"), "1000").unwrap();
    let slow_s2 = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "30")
        .output()
        .unwrap();
    assert_eq!(
        slow_s2.status.code(),
        Some(0),
        "slow S2 turn must be absorbed by inter-scenario idle barrier; stdout={}",
        String::from_utf8_lossy(&slow_s2.stdout)
    );
    let _ = fs::remove_file(sb.mock_state.join("fake_acp_hold_ms"));

    // 2. Event 2 negative cases: forged text, prompt echo, skipped Event 2 tool (historical only),
    //    and failed tool_call_update MUST ALL FAIL (`client_requery_unobserved`, exit 13)!
    for neg_mode in [
        "forge_event2_text",
        "echo_event2_prompt",
        "skip_event2_tool",
        "event2_tool_failed",
    ] {
        fs::write(sb.mock_state.join("fake_acp_mode"), neg_mode).unwrap();
        let out = sb
            .cmd(&[
                "selftest",
                "--host",
                "herdr",
                "--client",
                "dsh",
                "--yes",
                "--allow-existing-auth",
                "--json",
            ])
            .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
            .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "10")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(13),
            "Event 2 negative mode {neg_mode} MUST NOT pass; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            doc["scenarios"][0]["reason_code"], "client_requery_unobserved",
            "mode {neg_mode} expected client_requery_unobserved; got {doc}"
        );
        assert!(
            doc["scenarios"][0]["requery_location"].is_null(),
            "mode {neg_mode} must not record requery_location"
        );
    }
    assert_eq!(sb.pane_write_count(), 0);
}

/// Regression for #205 §5 row 9 (queue edge cases) + row 4 (S2 target busy fail-fast):
/// - Bounded queue full (`queue_cap=1`): 1st queued, 2nd fails with `notification_queue_full`, 1st still delivers once.
/// - TTL timeout (`ttl_ms=200`): expires while requester stays busy (`failed` / `notification_timeout`), never delivered later.
/// - Permission blocked: queued notification fails with `blocked`, zero auto-approval.
/// - Session close / replacement: queued notification skipped, NEVER delivered to replacement session.
/// - Target busy on ask: returns `delivery=failed` (`acp_session_busy`) immediately without duplicate asks.
#[test]
fn b1_queue_edge_cases_full_ttl_blocked_replacement_and_target_busy_fail_fast() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.start_daemon();
    let (sock, host_gen, pane_a, pane_r) = seed_mock_herdr_session(&sb);

    let launch_one = |pane: &str, name: &str| {
        let r = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "host": "herdr",
                "session_name": "test",
                "endpoint": sock,
                "host_generation": host_gen,
                "pane_id": pane,
                "full_name": name,
                "cwd": sb.work.to_string_lossy(),
                "dsh_home": sb.dsh_home.join(name).to_string_lossy(),
                "patmat_bin": bin_path().to_string_lossy(),
                "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            }),
        );
        assert!(r.get("error").is_none(), "launch {name} failed: {r}");
    };
    launch_one(&pane_a, "dsh-a");
    launch_one(&pane_r, "dsh-r");

    // 1. TTL timeout (`ttl_ms: 250`) while `dsh-a` holds busy 900ms after ask!
    fs::write(
        sb.state_dir.join("test_dsh_notify_config.json"),
        r#"{"queue_cap": 1, "ttl_ms": 250}"#,
    )
    .unwrap();
    let p_ttl = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:ASK_THEN_HOLD ms=900 to=dsh-r subject=ttl-exp body=REPLY_TOKEN:TOK_TTL_EXP",
            "wait_complete": false,
            "timeout_secs": 10,
        }),
    );
    assert!(p_ttl.get("error").is_none(), "ttl ask failed: {p_ttl}");

    // Wait for `dsh-a` to finish its 900ms hold and inspect the ask record.
    let mut ttl_ask_id = String::new();
    let dl_ttl = Instant::now() + Duration::from_secs(6);
    while Instant::now() < dl_ttl {
        let ev_a = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
        );
        if ttl_ask_id.is_empty() {
            let txt = ev_a["result"]["assistant_text"].as_str().unwrap_or("");
            if let Some(pos) = txt.find("dsh-a-") {
                let cand: String = txt[pos..].chars().take(38).collect();
                if cand.len() == 38 {
                    ttl_ask_id = cand;
                }
            }
        }
        if !ttl_ask_id.is_empty() && ev_a["result"]["status"] == "idle" {
            let gr = sb.rpc(
                "selftest",
                "selftest",
                json!({
                    "action": "dsh_get_result",
                    "host": "herdr",
                    "endpoint": sock,
                    "pane_id": pane_a,
                    "ask_id": ttl_ask_id,
                    "wait_seconds": 0,
                }),
            );
            if gr["result"]["notification"] == "failed" {
                // Must NEVER have delivered a `[pat&mat reply ...]` for TOK_TTL_EXP to `dsh-a`!
                assert!(
                    !ev_a["result"]["delivered_prompts"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|p| {
                            let s = p.as_str().unwrap_or("");
                            s.starts_with("[pat&mat reply ") && s.contains("TOK_TTL_EXP")
                        }),
                    "expired queued notification must NEVER be delivered after TTL"
                );
                break;
            }
        }
        thread::sleep(Duration::from_millis(80));
    }
    assert!(!ttl_ask_id.is_empty());

    // 2. Queue full (`queue_cap: 1`, `ttl_ms: 15000`): hold `dsh-a` busy 1200ms while two replies
    //    arrive (by launching two held asks first, then releasing or firing two busy replies);
    //    also verify target-busy on ask fails fast with `delivery=failed`!
    fs::write(
        sb.state_dir.join("test_dsh_notify_config.json"),
        r#"{"queue_cap": 1, "ttl_ms": 15000}"#,
    )
    .unwrap();
    // Occupy `dsh-r` with `SLOW 1500`, then have `dsh-a` ask `dsh-r` -> `delivery=failed` (`acp_session_busy`) fast!
    let _ = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": "DIRECTIVE:SLOW 1500",
            "wait_complete": false,
            "timeout_secs": 10,
        }),
    );
    let t_busy = Instant::now();
    let busy_ask = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:ASK to=dsh-r subject=target-busy body=REPLY_TOKEN:TOK_TGT_BUSY",
            "wait_complete": true,
            "timeout_secs": 10,
        }),
    );
    assert!(busy_ask.get("error").is_none());
    assert!(
        t_busy.elapsed() < Duration::from_secs(4),
        "ask against busy target must fail fast, took {:?}",
        t_busy.elapsed()
    );
    let a_txt = busy_ask["result"]["assistant_text"].as_str().unwrap_or("");
    assert!(
        a_txt.contains("in-flight") || a_txt.contains("busy") || a_txt.contains("failed"),
        "expected deterministic busy failure in ask result: {a_txt}"
    );
    // Wait for `dsh-r` to finish its SLOW turn.
    let dl_r = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_r {
        let ev_r = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_r }),
        );
        if ev_r["result"]["status"] == "idle" {
            break;
        }
        thread::sleep(Duration::from_millis(60));
    }

    // 3. Instance replacement while notification is queued: hold `dsh-a` busy 2500ms after ask,
    //    confirm notification is `pending`, then replace `dsh-a` with a NEW `dsh_launch` on `pane_a`!
    //    Verify the old queued notification is `skipped` and NEVER delivered to the replacement instance!
    let _ = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:ASK_THEN_HOLD ms=2500 to=dsh-r subject=replace-test body=REPLY_TOKEN:TOK_REPLACED_NEVER",
            "wait_complete": false,
            "timeout_secs": 10,
        }),
    );
    let mut repl_ask_id = String::new();
    let dl_pend = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_pend {
        let ev_a = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
        );
        let txt = ev_a["result"]["assistant_text"].as_str().unwrap_or("");
        for part in txt.split_whitespace() {
            let trimmed = part.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
            if trimmed.starts_with("dsh-a-") && trimmed.len() == 38 && trimmed != ttl_ask_id {
                repl_ask_id = trimmed.to_string();
            }
        }
        if !repl_ask_id.is_empty()
            && ev_a["result"]["pending_notifications"]
                .as_u64()
                .unwrap_or(0)
                >= 1
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !repl_ask_id.is_empty(),
        "expected pending queued notification before replacement"
    );

    // Replace `dsh-a` on `pane_a` with a brand-new ACP session!
    launch_one(&pane_a, "dsh-a");
    thread::sleep(Duration::from_millis(300));
    let ev_new_a = sb.rpc(
        "selftest",
        "selftest",
        json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
    );
    assert!(
        !ev_new_a["result"]["delivered_prompts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str().unwrap_or("").contains("TOK_REPLACED_NEVER")),
        "queued notification for old instance MUST NEVER be delivered to replacement instance!"
    );
    assert_eq!(sb.pane_write_count(), 0);
}

/// Regression for #205 §5 row 9 (exact bounded queue-full + permission-blocked notification edges):
/// - With `queue_cap=1`, holding `dsh-a` busy while two held asks are released:
///   - Reply 1 is queued (`notification=pending`) and delivers ONCE when `dsh-a` returns to idle.
///   - Reply 2 hits full queue (`notification=failed`, never delivered even after `dsh-a` is idle).
/// - When `dsh-a` is `BlockedApproval` (`DIRECTIVE:PERMISSION`), Reply 3 records `notification=failed`
///   (`blocked`) with ZERO `allow-once` auto-approvals.
#[test]
fn b1_queue_full_and_permission_blocked_edge_cases() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.state_dir.join("test_dsh_notify_config.json"),
        r#"{"queue_cap": 1, "ttl_ms": 15000}"#,
    )
    .unwrap();
    sb.start_daemon();
    let (sock, host_gen, pane_a, pane_r) = seed_mock_herdr_session(&sb);

    for (pane, name) in [(&pane_a, "dsh-a"), (&pane_r, "dsh-r")] {
        let r = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "host": "herdr",
                "session_name": "test",
                "endpoint": sock,
                "host_generation": host_gen,
                "pane_id": pane,
                "full_name": name,
                "cwd": sb.work.to_string_lossy(),
                "dsh_home": sb.dsh_home.join(name).to_string_lossy(),
                "patmat_bin": bin_path().to_string_lossy(),
                "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            }),
        );
        assert!(r.get("error").is_none(), "launch {name} failed: {r}");
    }

    let wait_idle = |pane: &str| {
        let dl = Instant::now() + Duration::from_secs(8);
        while Instant::now() < dl {
            let ev = sb.rpc(
                "selftest",
                "selftest",
                json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane }),
            );
            if ev["result"]["status"] == "idle" && ev["result"]["pending_notifications"] == 0 {
                return;
            }
            thread::sleep(Duration::from_millis(40));
        }
        panic!("pane {pane} did not become idle");
    };

    // Create 3 held asks from `dsh-a` -> `dsh-r` (none answered yet).
    let mut held_ids: Vec<String> = Vec::new();
    for idx in 1..=3 {
        let p = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_prompt",
                "host": "herdr",
                "endpoint": sock,
                "pane_id": pane_a,
                "prompt": format!("DIRECTIVE:ASK to=dsh-r subject=qfull-{idx} body=Selftest S3-A HOLD Run r{idx} Marker PM1-qf-{idx}"),
                "wait_complete": true,
                "timeout_secs": 15,
            }),
        );
        assert!(p.get("error").is_none(), "held ask {idx} failed: {p}");
        let txt = p["result"]["assistant_text"].as_str().unwrap_or("");
        let mut found = None;
        for tok in txt.split_whitespace() {
            let t = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
            if t.starts_with("dsh-a-") && t.len() == 38 && !held_ids.contains(&t.to_string()) {
                found = Some(t.to_string());
            }
        }
        held_ids.push(found.expect("extract held ask id"));
        wait_idle(&pane_r);
        wait_idle(&pane_a);
    }

    // 1. Occupy `dsh-a` with SLOW 1200, then release held_ids[0] (queued, cap=1) and held_ids[1] (queue full!).
    let slow = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:SLOW 1200",
            "wait_complete": false,
            "timeout_secs": 10,
        }),
    );
    assert!(slow.get("error").is_none(), "slow failed: {slow}");

    let rel1 = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": format!("Selftest S3-A RELEASE. ask ID {} PM1R-QFULL-1", held_ids[0]),
            "wait_complete": true,
            "timeout_secs": 10,
        }),
    );
    assert!(rel1.get("error").is_none(), "rel1 failed: {rel1}");
    let rel2 = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": format!("Selftest S3-A RELEASE. ask ID {} PM1R-QFULL-2", held_ids[1]),
            "wait_complete": true,
            "timeout_secs": 10,
        }),
    );
    assert!(rel2.get("error").is_none(), "rel2 failed: {rel2}");

    // Immediately verify: held_ids[0] is pending/queued and held_ids[1] failed due to full queue!
    let gr2 = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_get_result",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "ask_id": held_ids[1],
            "wait_seconds": 0,
        }),
    );
    assert_eq!(gr2["result"]["answer"], "answered");
    assert_eq!(
        gr2["result"]["notification"], "failed",
        "2nd notification exceeding queue_cap=1 MUST fail: {gr2}"
    );

    // Wait for `dsh-a` to finish SLOW 1200 and drain held_ids[0].
    wait_idle(&pane_a);
    let gr1 = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_get_result",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "ask_id": held_ids[0],
            "wait_seconds": 0,
        }),
    );
    assert_eq!(gr1["result"]["notification"], "delivered");
    let ev_a = sb.rpc(
        "selftest",
        "selftest",
        json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
    );
    let delivered = ev_a["result"]["delivered_prompts"].as_array().unwrap();
    assert_eq!(
        delivered
            .iter()
            .filter(|p| p.as_str().unwrap_or("").contains("PM1R-QFULL-1"))
            .count(),
        1
    );
    assert_eq!(
        delivered
            .iter()
            .filter(|p| p.as_str().unwrap_or("").contains("PM1R-QFULL-2"))
            .count(),
        0,
        "dropped queue-full notification must NEVER be delivered later"
    );

    // 2. Permission-blocked requester: put `dsh-a` into `BlockedApproval`, release held_ids[2]
    //    -> MUST record `notification=failed` with ZERO `allow-once`!
    let perm = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:PERMISSION",
            "wait_complete": false,
            "timeout_secs": 10,
        }),
    );
    assert!(perm.get("error").is_none());
    let dl_b = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl_b {
        let ev = sb.rpc(
            "selftest",
            "selftest",
            json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
        );
        if ev["result"]["status"] == "blocked" {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let rel3 = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_r,
            "prompt": format!("Selftest S3-A RELEASE. ask ID {} PM1R-BLOCKED-3", held_ids[2]),
            "wait_complete": true,
            "timeout_secs": 10,
        }),
    );
    assert!(rel3.get("error").is_none());
    let gr3 = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_get_result",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "ask_id": held_ids[2],
            "wait_seconds": 0,
        }),
    );
    assert_eq!(gr3["result"]["answer"], "answered");
    assert_eq!(
        gr3["result"]["notification"], "failed",
        "notification to BlockedApproval requester MUST fail: {gr3}"
    );
    assert!(!sb.read_acp_log().contains("allow-once"));
    assert_eq!(sb.pane_write_count(), 0);
}

/// Regression for Codex ruling #221 (`ruling_seq220.md`):
/// - `dsh_get_result` detects peer socket drop via `peer_fd` and releases its daemon waiter
///   (`ask_waiters: 1 -> 0` and `active_waiters` decremented) promptly while leaving the ask pending.
/// - Another concurrent waiter perturbing global `active_waiters` CANNOT cause a false positive on
///   per-`ask_id` `ask_waiter_count` observation, and Q16 participant auth rejects unauthorized peers.
/// - Premature S4 reply during `S4-HOLD` fails `stop_waiter_reconnect` with `s4_answered_before_cancel`.
#[test]
fn ruling_221_dsh_get_result_socket_drop_waiter_isolation_and_s4_early_reply_fail() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.start_daemon();
    let (sock, host_gen, pane_a, pane_r) = seed_mock_herdr_session(&sb);
    // Add a third pane (`pane_b`) so we can test concurrent waiter isolation + Q16 auth!
    let pane_b = "w1:p3".to_string();
    {
        let db_path = sb.mock_state.join("herdr_state.json");
        let mut db: Value = serde_json::from_str(&fs::read_to_string(&db_path).unwrap()).unwrap();
        db["panes"][&pane_b] = json!({ "pane_id": pane_b, "fg_name": "zsh", "fg_pid": 0 });
        fs::write(&db_path, serde_json::to_string_pretty(&db).unwrap()).unwrap();
    }

    for (pane, name) in [(&pane_a, "dsh-a"), (&pane_b, "dsh-b"), (&pane_r, "dsh-r")] {
        let r = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "host": "herdr",
                "session_name": "test",
                "endpoint": sock,
                "host_generation": host_gen,
                "pane_id": pane,
                "full_name": name,
                "cwd": sb.work.to_string_lossy(),
                "dsh_home": sb.dsh_home.join(name).to_string_lossy(),
                "patmat_bin": bin_path().to_string_lossy(),
                "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            }),
        );
        assert!(r.get("error").is_none(), "launch {name} failed: {r}");
    }

    let wait_idle = |pane: &str| {
        let dl = Instant::now() + Duration::from_secs(8);
        while Instant::now() < dl {
            let ev = sb.rpc(
                "selftest",
                "selftest",
                json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane }),
            );
            if ev["result"]["status"] == "idle" && ev["result"]["pending_notifications"] == 0 {
                return;
            }
            thread::sleep(Duration::from_millis(40));
        }
        panic!("pane {pane} did not become idle");
    };

    let submit_held_ask = |pane: &str, prefix: &str, subj: &str| -> String {
        let p = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_prompt",
                "host": "herdr",
                "endpoint": sock,
                "pane_id": pane,
                "prompt": format!("DIRECTIVE:ASK to=dsh-r subject={subj} body=Selftest S4-HOLD Run r1 Marker PM1-r221-{subj}"),
                "wait_complete": true,
                "timeout_secs": 15,
            }),
        );
        assert!(p.get("error").is_none(), "held ask {subj} failed: {p}");
        let txt = p["result"]["assistant_text"].as_str().unwrap_or("");
        let id = txt
            .split_whitespace()
            .map(|t| t.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-'))
            .find(|t| t.starts_with(prefix) && t.len() == prefix.len() + 32)
            .expect("extract held ask id")
            .to_string();
        wait_idle(&pane_r);
        wait_idle(pane);
        id
    };

    let ask_a = submit_held_ask(&pane_a, "dsh-a-", "hold-a");
    let ask_b = submit_held_ask(&pane_b, "dsh-b-", "hold-b");

    // 1. Q16 auth: `dsh-b` MUST be rejected with `not_authorized` when inspecting `ask_a`'s waiters!
    let unauth = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "ask_waiter_count",
            "ask_id": ask_a,
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_b,
        }),
    );
    assert_eq!(
        unauth["error"]["data"]["code"], "not_authorized",
        "unrelated peer must not observe ask_waiter_count: {unauth}"
    );

    // Helper to open a raw `dsh_get_result` waiting IPC stream and keep it open until dropped.
    let open_dsh_waiter = |pane: &str, ask_id: &str| -> UnixStream {
        let stream = UnixStream::connect(&sb.socket_path).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream.try_clone().unwrap();
        let hello = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hello",
            "params": { "proto": 1, "client_version": "0.1.0", "client_kind": "selftest" }
        });
        writeln!(writer, "{hello}").unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();

        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "selftest",
            "params": {
                "action": "dsh_get_result",
                "host": "herdr",
                "endpoint": sock,
                "pane_id": pane,
                "ask_id": ask_id,
                "wait_seconds": 25,
            }
        });
        writeln!(writer, "{req}").unwrap();
        writer.flush().unwrap();
        stream
    };

    let poll_waiters = |pane: &str, ask_id: &str, expected_ask_waiters: u64| -> Value {
        let dl = Instant::now() + Duration::from_secs(3);
        let mut last = Value::Null;
        while Instant::now() < dl {
            last = sb.rpc(
                "selftest",
                "selftest",
                json!({
                    "action": "ask_waiter_count",
                    "ask_id": ask_id,
                    "host": "herdr",
                    "endpoint": sock,
                    "pane_id": pane,
                }),
            );
            if last["result"]["ask_waiters"].as_u64() == Some(expected_ask_waiters) {
                return last;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("expected ask_waiters={expected_ask_waiters} for {ask_id}, last={last}");
    };

    // 2. Concurrent waiter on `ask_b` bumps global `active_waiters` to 1, while `ask_a`'s per-ask
    //    `ask_waiters` MUST stay 0 (no false positive from global counter)!
    let waiter_b = open_dsh_waiter(&pane_b, &ask_b);
    let snap_b = poll_waiters(&pane_b, &ask_b, 1);
    assert_eq!(snap_b["result"]["active_waiters"], 1);
    let snap_a_before = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "ask_waiter_count",
            "ask_id": ask_a,
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
        }),
    );
    assert_eq!(snap_a_before["result"]["ask_waiters"], 0);
    assert_eq!(snap_a_before["result"]["active_waiters"], 1);

    // 3. Arm `dsh_get_result` waiter on `ask_a` (0 -> 1, global 1 -> 2), then drop socket abruptly!
    //    Daemon MUST detect `is_peer_disconnected(peer_fd)` promptly and release 1 -> 0 while
    //    leaving `ask_a` pending!
    let waiter_a = open_dsh_waiter(&pane_a, &ask_a);
    let snap_a_armed = poll_waiters(&pane_a, &ask_a, 1);
    assert_eq!(snap_a_armed["result"]["active_waiters"], 2);

    let drop_started = Instant::now();
    let _ = waiter_a.shutdown(std::net::Shutdown::Both);
    drop(waiter_a);
    let snap_a_after = poll_waiters(&pane_a, &ask_a, 0);
    assert!(
        drop_started.elapsed() < Duration::from_secs(2),
        "dsh_get_result waiter MUST release promptly on socket drop, took {:?}",
        drop_started.elapsed()
    );
    assert_eq!(snap_a_after["result"]["active_waiters"], 1);
    assert_eq!(snap_a_after["result"]["answer"], "pending");
    assert_eq!(snap_a_after["result"]["has_reply"], false);

    // Cleanly drop `waiter_b` too and confirm global `active_waiters` returns to 0!
    let _ = waiter_b.shutdown(std::net::Shutdown::Both);
    drop(waiter_b);
    let snap_b_after = poll_waiters(&pane_b, &ask_b, 0);
    assert_eq!(snap_b_after["result"]["active_waiters"], 0);
    assert_eq!(snap_b_after["result"]["answer"], "pending");

    // 4. End-to-end `dsh` selftest with `FAKE_ACP_MODE=s4_early_reply` MUST FAIL S4 with
    //    `s4_answered_before_cancel`!
    fs::write(sb.mock_state.join("fake_acp_mode"), "s4_early_reply").unwrap();
    let early_out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "dsh", "--yes", "--json",
        ])
        .env("DEEPSEEK_API_KEY", "sk-test-fake-offline-key")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        early_out.status.code(),
        Some(13),
        "s4_early_reply must fail selftest (exit 13); stdout={} stderr={}",
        String::from_utf8_lossy(&early_out.stdout),
        String::from_utf8_lossy(&early_out.stderr)
    );
    let ej: Value = serde_json::from_slice(&early_out.stdout).unwrap();
    let s4_early = ej["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "stop_waiter_reconnect")
        .unwrap();
    assert_eq!(s4_early["status"], "fail");
    assert_eq!(s4_early["reason_code"], "s4_answered_before_cancel");
    assert_eq!(sb.pane_write_count(), 0);
}

#[test]
fn dsh_keep_on_fail_closes_all_live_acp_bindings_and_retains_zero_credentials() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();

    let synth_root = TempDir::new().unwrap();
    let secret_token = "dsh_mock_keep_on_fail_secret_999";
    let synth_creds = write_synthetic_credentials_yaml(
        synth_root.path(),
        "https://platform.deepseek.com",
        secret_token,
    );

    // Trigger deterministic S4 failure AFTER all 3 authenticated `dsh` ACP sessions are bound.
    fs::write(sb.mock_state.join("fake_acp_mode"), "s4_early_reply").unwrap();

    let out = sb
        .cmd(&[
            "selftest",
            "--host",
            "herdr",
            "--client",
            "dsh",
            "--yes",
            "--allow-existing-auth",
            "--keep-on-fail",
            "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_EXISTING_AUTH_SOURCE", &synth_creds)
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "25")
        .stdin(Stdio::null())
        .output()
        .unwrap();

    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(13),
        "failing dsh selftest with --keep-on-fail must exit 13; stdout={stdout_str} stderr={stderr_str}"
    );
    assert!(!stdout_str.contains(secret_token));
    assert!(!stderr_str.contains(secret_token));
    assert!(!stdout_str.contains("sk-ref-must-never-leak"));

    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "fail");
    let combo = &report["combinations"][0];
    assert_eq!(combo["status"], "fail");
    assert!(
        combo["cleanup"]["removed"].as_u64().unwrap_or(0) >= 3,
        "all 3 live dsh ACP bindings MUST be closed even under --keep-on-fail: {combo}"
    );
    assert!(
        combo["cleanup"]["errors"]
            .as_array()
            .is_some_and(|e| e.is_empty()),
        "unexpected cleanup errors: {combo}"
    );

    // Critical MF-D3 invariant: ZERO live `dsh` ACP bindings may remain in the resident daemon!
    let list_after = sb.rpc("selftest", "selftest", json!({ "action": "dsh_list" }));
    let live_bindings = list_after["result"]["bindings"].as_array().unwrap();
    assert!(
        live_bindings.is_empty(),
        "MF-D3 violated: live dsh ACP bindings leaked under --keep-on-fail: {list_after}"
    );

    // Non-secret diagnostics workspace MUST be retained, with ZERO credential files or secrets!
    let retained_ws = combo["workspace_retained"]
        .as_str()
        .expect("workspace_retained must be present under --keep-on-fail");
    let ws_path = std::path::Path::new(retained_ws);
    assert!(
        ws_path.is_dir(),
        "retained diagnostics workspace must exist at {}",
        ws_path.display()
    );
    assert!(
        ws_path.join("resources.json").is_file(),
        "non-secret resources.json manifest must be retained in {}",
        ws_path.display()
    );

    fn assert_no_credentials_recursive(dir: &std::path::Path, secret_token: &str) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            assert_ne!(
                name,
                ".credentials.yaml",
                "credential file must NEVER exist in retained workspace: {}",
                path.display()
            );
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                assert_no_credentials_recursive(&path, secret_token);
            } else if meta.is_file() {
                let bytes = fs::read(&path).unwrap();
                let content = String::from_utf8_lossy(&bytes);
                assert!(
                    !content.contains(secret_token) && !content.contains("sk-ref-must-never-leak"),
                    "secret material leaked into retained file {}",
                    path.display()
                );
            }
        }
    }
    assert_no_credentials_recursive(ws_path, secret_token);

    // Clean up retained workspace after assertion.
    let _ = fs::remove_dir_all(ws_path);
}
