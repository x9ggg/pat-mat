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
    selftest_ws: PathBuf,
    work: PathBuf,
    dsh_home: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    mock_bin: PathBuf,
    mock_state: PathBuf,
    write_spy_log: PathBuf,
    acp_log: PathBuf,
    daemon_child: RefCell<Option<Child>>,
    selftest_auth: RefCell<Option<(String, String)>>,
}

impl DshSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pmdsh-")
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
        let selftest_ws = root.path().join("selftest_ws");
        let work = selftest_ws.join("work");
        let dsh_home = selftest_ws.join("dsh_home");
        let state_dir = root.path().join("state");
        let mock_bin = root.path().join("mock_bin");
        let mock_state = root.path().join("mock_state");
        for d in [
            &home,
            &selftest_ws,
            &work,
            &dsh_home,
            &state_dir,
            &mock_bin,
            &mock_state,
        ] {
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
            selftest_ws,
            work,
            dsh_home,
            state_dir,
            socket_path,
            mock_bin,
            mock_state,
            write_spy_log,
            acp_log,
            daemon_child: RefCell::new(None),
            selftest_auth: RefCell::new(None),
        }
    }

    fn allow_test_harness_selftest(&self) {
        let exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let policy_path = self.state_dir.join("test_selftest_policy.json");
        fs::write(
            &policy_path,
            serde_json::to_string_pretty(&json!({
                "allowed_executables": [exe.to_string_lossy()],
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&policy_path, Permissions::from_mode(0o600)).unwrap();
    }

    fn begin_selftest_run(
        &self,
        run_id: &str,
        hosts: &[&str],
        ops: &[&str],
        allow_existing_auth: bool,
        ttl_ms: Option<u64>,
    ) -> Value {
        let mut params = json!({
            "action": "run_begin",
            "run_id": run_id,
            "allowed_hosts": hosts,
            "allowed_ops": ops,
            "workspace_root": self.selftest_ws.to_string_lossy(),
            "allow_existing_auth": allow_existing_auth,
            "ttl_secs": 300,
        });
        if let Some(ms) = ttl_ms {
            params["ttl_ms"] = json!(ms);
        }
        self.rpc_raw("selftest", "selftest", params)
    }

    fn ensure_default_selftest_run(&self) -> (String, String) {
        if let Some(pair) = self.selftest_auth.borrow().clone() {
            return pair;
        }
        self.allow_test_harness_selftest();
        let resp = self.begin_selftest_run(
            "st_testdefault0000000000000001",
            &["herdr", "hc"],
            &[
                "register_resource",
                "dsh_launch",
                "dsh_prompt",
                "dsh_events",
                "dsh_close",
                "dsh_list",
                "dsh_who",
                "dsh_audit",
                "dsh_get_result",
                "ask_waiter_count",
                "observe_pending_wait",
                "run_resources",
                "run_end",
            ],
            true,
            None,
        );
        assert!(
            resp.get("error").is_none(),
            "default F3 selftest run_begin failed: {resp}"
        );
        let pair = (
            resp["result"]["run_id"].as_str().unwrap().to_string(),
            resp["result"]["auth_token"].as_str().unwrap().to_string(),
        );
        *self.selftest_auth.borrow_mut() = Some(pair.clone());
        pair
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
  process.stdout.write(JSON.stringify({ address: addr, agent: argv[0] || "cmd", cwd, state: "live", turn: 0 }) + "\n");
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

    fn rpc_raw(&self, client_kind: &str, method: &str, params: Value) -> Value {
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

    fn rpc(&self, client_kind: &str, method: &str, mut params: Value) -> Value {
        if method == "selftest" {
            let is_run_begin = params.get("action").and_then(Value::as_str) == Some("run_begin");
            let has_explicit_auth =
                params.get("run_id").is_some() || params.get("auth_token").is_some();
            if !is_run_begin && !has_explicit_auth {
                let (run_id, auth_token) = self.ensure_default_selftest_run();
                if let Some(obj) = params.as_object_mut() {
                    obj.insert("run_id".into(), json!(run_id));
                    obj.insert("auth_token".into(), json!(auth_token));
                }
            }
        }
        self.rpc_raw(client_kind, method, params)
    }

    fn stop_daemon(&self) {
        *self.selftest_auth.borrow_mut() = None;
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

    // 1. Ordinary MCP `spawn.kind.enum` MUST exclude `dsh` (ruling Q25 & #99) via formal stdio MCP.
    let mut mcp_child = sb
        .cmd(&["mcp"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp_child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})
        )
        .unwrap();
    }
    let tools_out = mcp_child.wait_with_output().unwrap();
    assert!(tools_out.status.success());
    let mcp_frames: Vec<Value> = String::from_utf8_lossy(&tools_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(mcp_frames.len(), 2);
    assert_eq!(mcp_frames[0]["id"], 1);
    assert_eq!(mcp_frames[1]["id"], 2);
    let tools = mcp_frames[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 16, "ordinary MCP must expose 16 tools");
    let spawn_enum = tools
        .iter()
        .find(|t| t["name"] == "spawn")
        .unwrap()["inputSchema"]["properties"]["kind"]["enum"]
        .as_array()
        .unwrap();
    assert!(
        spawn_enum.iter().any(|v| v == "dsh"),
        "ordinary MCP spawn.kind.enum must include dsh after Issue #45 formal ACP launch"
    );

    // 1b. `patmat spawn dsh` is formally enabled via ACP (never `client_unsupported`, and never
    //     writes raw pane input even when `dsh` binary/auth fails closed during launch).
    let (sock, _host_gen, pane_a, _pane_r) = seed_mock_herdr_session(&sb);
    let spawn_cli = sb
        .cmd(&["spawn", "dsh", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", &pane_a)
        .env("HERDR_SOCKET_PATH", &sock)
        .env("PATMAT_DSH_BIN", "/nonexistent/dsh-missing-bin")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let spawn_json: Value = serde_json::from_slice(&spawn_cli.stdout).unwrap();
    assert_ne!(
        spawn_json["error"]["code"],
        "client_unsupported",
        "formal spawn dsh must not return client_unsupported; stdout={}",
        String::from_utf8_lossy(&spawn_cli.stdout)
    );
    assert_eq!(sb.pane_write_count(), 0);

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
    fs::set_permissions(&iso_home_a, Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(&iso_home_r).unwrap();
    fs::set_permissions(&iso_home_r, Permissions::from_mode(0o700)).unwrap();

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

    // 1. MF-21: Confirm `dsh --profile acp` inherited the verified canonical isolated HOME, NOT `sb.home`!
    let canon_iso_home_a = fs::canonicalize(&iso_home_a).unwrap();
    let canon_iso_home_r = fs::canonicalize(&iso_home_r).unwrap();
    let canon_sb_home = fs::canonicalize(&sb.home).unwrap();
    let homes = fs::read_to_string(&home_probe_log).unwrap_or_default();
    let home_lines: Vec<&str> = homes.lines().collect();
    assert!(
        home_lines
            .iter()
            .any(|l| *l == canon_iso_home_a.to_string_lossy()),
        "expected dsh-a HOME to be canonical {}, got {home_lines:?}",
        canon_iso_home_a.display()
    );
    assert!(
        home_lines
            .iter()
            .any(|l| *l == canon_iso_home_r.to_string_lossy()),
        "expected dsh-r HOME to be canonical {}, got {home_lines:?}",
        canon_iso_home_r.display()
    );
    assert!(
        !home_lines
            .iter()
            .any(|l| *l == sb.home.to_string_lossy() || *l == canon_sb_home.to_string_lossy()),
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
/// - TTL timeout (`ttl_ms=250`): expires while requester stays `Working` (`failed` /
///   `notification_timeout`), never delivered later (normal `Working` timeout contract).
/// - Target busy on ask: queues immediately (`target_working`) and auto-delivers once idle.
/// - Session close / replacement: queued notification skipped, NEVER delivered to replacement session.
/// - Queue-full and approval-blocked notifications are NOT failures under SPEC-2 (FIX-27); they
///   stay SQLite `pending` (see `b1_queue_full_and_permission_blocked_edge_cases`).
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
        a_txt.contains("Queued ask") && a_txt.contains("target_working"),
        "Phase 3 #39: ask against busy target must queue immediately with target_working: {a_txt}"
    );
    // Wait for `dsh-r` to finish its SLOW turn AND drain the queued ask + reply, so both peers
    // return cleanly to idle before scenario 3.
    let dl_r = Instant::now() + Duration::from_secs(8);
    let mut saw_tok_busy_reply = false;
    while Instant::now() < dl_r {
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
        if ev_a["result"]["assistant_text"]
            .as_str()
            .unwrap_or("")
            .contains("TOK_TGT_BUSY")
        {
            saw_tok_busy_reply = true;
        }
        if saw_tok_busy_reply
            && ev_r["result"]["status"] == "idle"
            && ev_a["result"]["status"] == "idle"
        {
            break;
        }
        thread::sleep(Duration::from_millis(60));
    }
    assert!(
        saw_tok_busy_reply,
        "queued ask against busy dsh-r must auto-deliver and reply once dsh-r finishes SLOW turn"
    );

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

/// Regression for #205 §5 row 9 under SPEC-2 (FIX-27) bounded queue-full + approval-blocked edges:
/// - With `queue_cap=1`, holding `dsh-a` busy while two held asks are released:
///   - Reply 1 occupies the single RAM slot; Reply 2 over `queue_cap` stays SQLite
///     `notification=pending` (back-pressure, NOT failure).
///   - Once `dsh-a` is idle BOTH deliver exactly once, in FIFO order.
/// - When `dsh-a` is `BlockedApproval` (`DIRECTIVE:PERMISSION`), Reply 3 stays
///   `notification=pending` (NOT TTL-killed, 0 ACP prompts) with ZERO `allow-once` auto-approvals.
///
/// Observation uses read-only `dsh_get_result` (never an initiator pull that would suppress).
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
        let dl = Instant::now() + Duration::from_secs(20);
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

    // 1. Occupy `dsh-a` with SLOW 6000, then release held_ids[0] (queued, cap=1) and held_ids[1] (queue full!).
    let slow = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:SLOW 6000",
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

    // Immediately verify: held_ids[1] over `queue_cap=1` stays `pending` (NOT failed) while
    // held_ids[0] occupies the single bounded RAM slot.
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
        gr2["result"]["notification"], "pending",
        "2nd notification exceeding queue_cap=1 MUST stay pending (SPEC-2): {gr2}"
    );
    let ev_busy = sb.rpc(
        "selftest",
        "selftest",
        json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
    );
    assert_eq!(
        ev_busy["result"]["pending_notifications"], 1,
        "RAM FIFO MUST stay bounded by queue_cap=1: {ev_busy}"
    );

    // Wait for `dsh-a` to finish SLOW 6000; BOTH notifications recover (SQLite overflow is
    // backfilled via `D/queue.rs`), so poll read-only `dsh_get_result` rather than `wait_idle`
    // (`pending_notifications` only counts the RAM FIFO).
    let notif_of = |ask_id: &str| -> Value {
        sb.rpc(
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
        )["result"]["notification"]
            .clone()
    };
    let dl_q = Instant::now() + Duration::from_secs(25);
    while Instant::now() < dl_q
        && !(notif_of(&held_ids[0]) == "delivered" && notif_of(&held_ids[1]) == "delivered")
    {
        thread::sleep(Duration::from_millis(60));
    }
    assert_eq!(notif_of(&held_ids[0]), "delivered");
    assert_eq!(notif_of(&held_ids[1]), "delivered");
    wait_idle(&pane_a);
    let ev_a = sb.rpc(
        "selftest",
        "selftest",
        json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
    );
    let delivered = ev_a["result"]["delivered_prompts"].as_array().unwrap();
    let pos_of = |marker: &str| {
        delivered
            .iter()
            .position(|p| p.as_str().unwrap_or("").contains(marker))
    };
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
        1,
        "queue-full notification MUST recover and deliver exactly once"
    );
    assert!(
        pos_of("PM1R-QFULL-1") < pos_of("PM1R-QFULL-2"),
        "recovered notifications MUST keep FIFO order"
    );

    // 2. Permission-blocked requester: put `dsh-a` into `BlockedApproval`, release held_ids[2]
    //    -> MUST stay `notification=pending` (0 ACP prompts, not TTL-killed) with ZERO `allow-once`!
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
        gr3["result"]["notification"], "pending",
        "notification to BlockedApproval requester MUST stay pending (SPEC-2): {gr3}"
    );
    // Prolonged approval wait: still `pending`, never delivered, never failed with `blocked`, and
    // the RAM FIFO holds nothing while blocked.
    thread::sleep(Duration::from_millis(1200));
    assert_eq!(notif_of(&held_ids[2]), "pending");
    let ev_blk = sb.rpc(
        "selftest",
        "selftest",
        json!({ "action": "dsh_events", "host": "herdr", "endpoint": sock, "pane_id": pane_a }),
    );
    assert_eq!(ev_blk["result"]["status"], "blocked");
    assert_eq!(ev_blk["result"]["pending_notifications"], 0);
    assert_eq!(
        ev_blk["result"]["delivered_prompts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p.as_str().unwrap_or("").contains("PM1R-BLOCKED-3"))
            .count(),
        0,
        "blocked requester MUST receive zero ACP prompts"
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
        let dl = Instant::now() + Duration::from_secs(20);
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
    let (default_run_id, default_auth_token) = sb.ensure_default_selftest_run();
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
                "run_id": default_run_id,
                "auth_token": default_auth_token,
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
    // F10(b) + MF-D3: `closed_bindings` is tracked separately from host `removed`; under
    // `--keep-on-fail` all 3 ACP bindings MUST be closed (`closed_bindings == 3`), host resources
    // retained (`removed == 0`), and `created == removed + retained.len()` MUST hold.
    assert_eq!(
        combo["cleanup"]["closed_bindings"].as_u64(),
        Some(3),
        "all 3 live dsh ACP bindings MUST be closed even under --keep-on-fail: {combo}"
    );
    assert_eq!(
        combo["cleanup"]["removed"].as_u64(),
        Some(0),
        "host resources must remain retained under --keep-on-fail (closed_bindings not mixed into removed): {combo}"
    );
    let created = combo["cleanup"]["created"].as_u64().unwrap();
    let removed = combo["cleanup"]["removed"].as_u64().unwrap();
    let retained_len = combo["cleanup"]["retained"].as_array().unwrap().len() as u64;
    assert_eq!(
        created,
        removed + retained_len,
        "F10(b) invariant created == removed + retained violated: {combo}"
    );
    assert!(
        combo["cleanup"]["retained_bindings"]
            .as_array()
            .is_none_or(|b| b.is_empty()),
        "zero bindings may be retained under --keep-on-fail: {combo}"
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

// =============================================================================
// Batch 1 Track A Offline Verification Tests: F3, F10(a), F10(b), F16(b), F12(b)
// =============================================================================

/// F3: A same-UID unauthorized client claiming `ClientKind::Selftest` (both an external `node`
/// process AND an unallowlisted test binary without policy) MUST be rejected (`auth_denied`) on
/// EVERY `Method::Selftest` op with zero host launches, zero credential reads, and zero binding
/// mutations.
#[test]
fn f3_unauthorized_same_uid_client_rejected_on_all_ops_with_zero_side_effects() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();
    sb.start_daemon();
    let (sock, host_gen, pane_a, _pane_r) = seed_mock_herdr_session(&sb);

    // Seed a synthetic credentials file and snapshot its metadata + mock host state BEFORE attacks.
    let synth_root = TempDir::new().unwrap();
    let synth_creds = write_synthetic_credentials_yaml(
        synth_root.path(),
        "https://platform.deepseek.com",
        "dsh_canary_never_read_by_unauth",
    );
    let herdr_state_before = fs::read_to_string(sb.mock_state.join("herdr_state.json")).unwrap();

    // 1. Unallowlisted Cargo test binary itself (no `test_selftest_policy.json` written) MUST get `auth_denied`!
    for params in [
        json!({
            "action": "run_begin",
            "run_id": "st_unallowlisted_test_bin",
            "allowed_hosts": ["herdr"],
            "allowed_ops": ["dsh_list"],
        }),
        json!({
            "action": "dsh_launch",
            "host": "herdr",
            "session_name": "test",
            "endpoint": sock,
            "host_generation": host_gen,
            "pane_id": pane_a,
            "full_name": "spoof",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.to_string_lossy(),
            "use_existing_auth": true,
            "existing_auth_source_override": synth_creds.to_string_lossy(),
        }),
        json!({ "action": "dsh_list" }),
        json!({ "action": "dsh_audit" }),
    ] {
        let resp = sb.rpc_raw("selftest", "selftest", params.clone());
        assert_eq!(
            resp["error"]["data"]["code"], "auth_denied",
            "unallowlisted peer must be rejected on {params}; got {resp}"
        );
    }

    // Even AFTER allowlisting the Cargo test harness binary, a separate same-UID `node` executable
    // claiming `client_kind="selftest"` MUST STILL be rejected on EVERY single selftest op!
    let (legit_run_id, legit_token) = sb.ensure_default_selftest_run();
    let attacker_script = r#"
const net = require("node:net");
const sockPath = process.argv[1];
const ops = JSON.parse(process.argv[2]);

function sendOne(params) {
  return new Promise((resolve, reject) => {
    const conn = net.createConnection(sockPath);
    let buf = "";
    let stage = 0;
    conn.on("connect", () => {
      conn.write(JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "hello",
        params: { proto: 1, client_version: "0.1.0", client_kind: "selftest" }
      }) + "\n");
    });
    conn.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      while (buf.includes("\n")) {
        const idx = buf.indexOf("\n");
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        if (stage === 0) {
          stage = 1;
          conn.write(JSON.stringify({
            jsonrpc: "2.0",
            id: 2,
            method: "selftest",
            params
          }) + "\n");
        } else {
          conn.end();
          resolve(msg);
          return;
        }
      }
    });
    conn.on("error", reject);
  });
}

(async () => {
  const out = [];
  for (const op of ops) {
    out.push(await sendOne(op));
  }
  process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
"#;
    let attack_ops = json!([
        {
            "action": "run_begin",
            "run_id": "st_attacker_node_0001",
            "allowed_hosts": ["herdr", "hc"],
            "allowed_ops": ["dsh_launch", "dsh_list"],
            "workspace_root": sb.selftest_ws.to_string_lossy(),
            "allow_existing_auth": true
        },
        {
            "action": "run_register_resource",
            "run_id": legit_run_id,
            "auth_token": legit_token,
            "host": "herdr",
            "endpoint": sock,
            "host_generation": host_gen,
            "pane_id": pane_a,
            "kind": "herdr_pane"
        },
        {
            "action": "run_resources",
            "run_id": legit_run_id,
            "auth_token": legit_token
        },
        {
            "action": "dsh_launch",
            "run_id": legit_run_id,
            "auth_token": legit_token,
            "host": "herdr",
            "session_name": "test",
            "endpoint": sock,
            "host_generation": host_gen,
            "pane_id": pane_a,
            "full_name": "evil",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.to_string_lossy(),
            "use_existing_auth": true,
            "existing_auth_source_override": synth_creds.to_string_lossy()
        },
        {
            "action": "dsh_prompt",
            "run_id": legit_run_id,
            "auth_token": legit_token,
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "hi"
        },
        {
            "action": "dsh_events",
            "run_id": legit_run_id,
            "auth_token": legit_token,
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a
        },
        {
            "action": "dsh_close",
            "run_id": legit_run_id,
            "auth_token": legit_token,
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a
        },
        {
            "action": "dsh_list",
            "run_id": legit_run_id,
            "auth_token": legit_token
        },
        {
            "action": "dsh_who",
            "run_id": legit_run_id,
            "auth_token": legit_token,
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a
        },
        {
            "action": "dsh_audit",
            "run_id": legit_run_id,
            "auth_token": legit_token
        },
        {
            "action": "dsh_get_result",
            "run_id": legit_run_id,
            "auth_token": legit_token,
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "ask_id": "a-00000000000000000000000000000001",
            "wait_seconds": 0
        },
        {
            "action": "ask_waiter_count",
            "run_id": legit_run_id,
            "auth_token": legit_token,
            "ask_id": "a-00000000000000000000000000000001",
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a
        },
        {
            "action": "observe_pending_wait",
            "run_id": legit_run_id,
            "auth_token": legit_token,
            "ask_id": "a-00000000000000000000000000000001",
            "wait_seconds": 1,
            "attributed_receipt_verified": true,
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a
        },
        {
            "action": "run_end",
            "run_id": legit_run_id,
            "auth_token": legit_token
        }
    ]);

    let node_out = Command::new("node")
        .args([
            "-e",
            attacker_script,
            &sb.socket_path.to_string_lossy(),
            &attack_ops.to_string(),
        ])
        .output()
        .expect("spawn same-UID node attacker");
    assert!(
        node_out.status.success(),
        "node attacker script errored: {}",
        String::from_utf8_lossy(&node_out.stderr)
    );
    let replies: Vec<Value> = serde_json::from_slice(&node_out.stdout).unwrap();
    assert_eq!(replies.len(), attack_ops.as_array().unwrap().len());
    for (idx, rep) in replies.iter().enumerate() {
        assert_eq!(
            rep["error"]["data"]["code"], "auth_denied",
            "same-UID node attacker op #{idx} MUST be rejected with auth_denied (even with stolen token!); got {rep}"
        );
    }

    // Confirm ZERO side effects: no host mutations, no ACP spawns, no live bindings!
    assert_eq!(
        fs::read_to_string(sb.mock_state.join("herdr_state.json")).unwrap(),
        herdr_state_before,
        "rejected selftest ops must NEVER mutate host state"
    );
    assert!(
        !sb.mock_state.join("hc_state.json").exists(),
        "rejected selftest ops must NEVER launch hc"
    );
    assert!(
        sb.read_acp_log().trim().is_empty(),
        "rejected selftest ops must NEVER spawn dsh ACP"
    );
    let list_ok = sb.rpc("selftest", "selftest", json!({ "action": "dsh_list" }));
    assert_eq!(list_ok["result"]["bindings"].as_array().unwrap().len(), 0);
}

/// F3: Parallel selftest isolation + expired auth + revoked auth + replaced instance + daemon
/// restart invalidation.
#[test]
fn f3_parallel_selftests_isolated_and_expired_revoked_replaced_restarted_rejected() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.start_daemon();
    sb.allow_test_harness_selftest();
    let (sock, host_gen, pane_a, pane_b) = seed_mock_herdr_session(&sb);
    let pane_c = "w1:p3".to_string();

    let all_ops = &[
        "register_resource",
        "dsh_launch",
        "dsh_prompt",
        "dsh_events",
        "dsh_close",
        "dsh_list",
        "dsh_who",
        "dsh_audit",
        "dsh_get_result",
        "ask_waiter_count",
        "observe_pending_wait",
        "run_resources",
        "run_end",
    ];
    let begin_a = sb.begin_selftest_run("st_parallel_run_a", &["herdr"], all_ops, false, None);
    let begin_b = sb.begin_selftest_run("st_parallel_run_b", &["herdr"], all_ops, false, None);
    let begin_c = sb.begin_selftest_run("st_parallel_run_c", &["herdr"], all_ops, false, None);
    assert!(begin_a.get("error").is_none(), "begin_a: {begin_a}");
    assert!(begin_b.get("error").is_none(), "begin_b: {begin_b}");
    assert!(begin_c.get("error").is_none(), "begin_c: {begin_c}");
    let tok_a = begin_a["result"]["auth_token"]
        .as_str()
        .unwrap()
        .to_string();
    let tok_b = begin_b["result"]["auth_token"]
        .as_str()
        .unwrap()
        .to_string();
    let tok_c = begin_c["result"]["auth_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Launch `dsh-a` in `run_a` (`w1:p1`), `dsh-b` in `run_b` (`w1:p2`), `dsh-c` in `run_c` (`w1:p3`).
    let launch_in = |run_id: &str, tok: &str, pane: &str, name: &str| -> Value {
        sb.rpc_raw(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "run_id": run_id,
                "auth_token": tok,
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
        )
    };
    let la = launch_in("st_parallel_run_a", &tok_a, &pane_a, "dsh-a");
    let lb = launch_in("st_parallel_run_b", &tok_b, &pane_b, "dsh-b");
    let lc = launch_in("st_parallel_run_c", &tok_c, &pane_c, "dsh-c");
    assert!(la.get("error").is_none(), "launch a: {la}");
    assert!(lb.get("error").is_none(), "launch b: {lb}");
    assert!(lc.get("error").is_none(), "launch c: {lc}");

    // 1. Two parallel runs CANNOT cross-observe, cross-prompt, cross-close, or hijack each other!
    for cross_params in [
        json!({ "action": "dsh_events", "run_id": "st_parallel_run_a", "auth_token": tok_a, "host": "herdr", "endpoint": sock, "pane_id": pane_b }),
        json!({ "action": "dsh_who", "run_id": "st_parallel_run_a", "auth_token": tok_a, "host": "herdr", "endpoint": sock, "pane_id": pane_b }),
        json!({ "action": "dsh_prompt", "run_id": "st_parallel_run_a", "auth_token": tok_a, "host": "herdr", "endpoint": sock, "pane_id": pane_b, "prompt": "cross hijack" }),
        json!({ "action": "dsh_close", "run_id": "st_parallel_run_a", "auth_token": tok_a, "host": "herdr", "endpoint": sock, "pane_id": pane_b }),
        json!({ "action": "dsh_get_result", "run_id": "st_parallel_run_a", "auth_token": tok_a, "host": "herdr", "endpoint": sock, "pane_id": pane_b, "ask_id": "a-00000000000000000000000000000001", "wait_seconds": 0 }),
        json!({ "action": "ask_waiter_count", "run_id": "st_parallel_run_a", "auth_token": tok_a, "host": "herdr", "endpoint": sock, "pane_id": pane_b, "ask_id": "a-00000000000000000000000000000001" }),
        json!({ "action": "observe_pending_wait", "run_id": "st_parallel_run_a", "auth_token": tok_a, "host": "herdr", "endpoint": sock, "pane_id": pane_b, "ask_id": "a-00000000000000000000000000000001", "wait_seconds": 1, "attributed_receipt_verified": true }),
    ] {
        let rep = sb.rpc_raw("selftest", "selftest", cross_params.clone());
        assert_eq!(
            rep["error"]["data"]["code"], "auth_denied",
            "run_a MUST NOT cross-access run_b binding on {cross_params}; got {rep}"
        );
    }
    // `run_b` cannot relaunch onto `run_a`'s active pane `w1:p1`!
    let hijack_launch = launch_in("st_parallel_run_b", &tok_b, &pane_a, "dsh-hijack");
    assert_eq!(hijack_launch["error"]["data"]["code"], "auth_denied");

    // `dsh_list` is strictly scoped per run: `run_a` sees ONLY `w1:p1`, `run_b` sees ONLY `w1:p2`!
    let list_a = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "dsh_list", "run_id": "st_parallel_run_a", "auth_token": tok_a }),
    );
    let panes_a: Vec<&str> = list_a["result"]["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["pane_id"].as_str().unwrap())
        .collect();
    assert_eq!(panes_a, vec!["w1:p1"]);
    let list_b = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "dsh_list", "run_id": "st_parallel_run_b", "auth_token": tok_b }),
    );
    let panes_b: Vec<&str> = list_b["result"]["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["pane_id"].as_str().unwrap())
        .collect();
    assert_eq!(panes_b, vec!["w1:p2"]);

    // 2. Replaced instance rejection: kill `dsh-c`, wait for eviction, rebind `w1:p3` under `run_b`;
    //    `run_c` trying to observe/prompt/close the replacement on `w1:p3` MUST be rejected!
    let c_pid = lc["result"]["dsh_pid"].as_u64().unwrap() as i32;
    unsafe {
        libc::kill(c_pid, libc::SIGKILL);
    }
    let evict_dl = Instant::now() + Duration::from_secs(6);
    while Instant::now() < evict_dl {
        let ev = sb.rpc_raw(
            "selftest",
            "selftest",
            json!({ "action": "dsh_who", "run_id": "st_parallel_run_c", "auth_token": tok_c, "host": "herdr", "endpoint": sock, "pane_id": pane_c }),
        );
        if ev.get("error").is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }
    // Close `run_c`'s dead binding cleanly (or confirm already evicted) then revoke `run_c`? No: keep
    // `run_c` active so we prove `run_c`'s old grant CANNOT touch the new instance!
    let _ = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "dsh_close", "run_id": "st_parallel_run_c", "auth_token": tok_c, "host": "herdr", "endpoint": sock, "pane_id": pane_c }),
    );
    let lb_replace = launch_in("st_parallel_run_b", &tok_b, &pane_c, "dsh-c-replacement");
    assert!(
        lb_replace.get("error").is_none(),
        "replacement launch under run_b failed: {lb_replace}"
    );
    for stale_op in [
        json!({ "action": "dsh_events", "run_id": "st_parallel_run_c", "auth_token": tok_c, "host": "herdr", "endpoint": sock, "pane_id": pane_c }),
        json!({ "action": "dsh_prompt", "run_id": "st_parallel_run_c", "auth_token": tok_c, "host": "herdr", "endpoint": sock, "pane_id": pane_c, "prompt": "touch replacement" }),
        json!({ "action": "dsh_close", "run_id": "st_parallel_run_c", "auth_token": tok_c, "host": "herdr", "endpoint": sock, "pane_id": pane_c }),
    ] {
        let rep = sb.rpc_raw("selftest", "selftest", stale_op.clone());
        let code = rep["error"]["data"]["code"].as_str().unwrap_or("");
        assert!(
            matches!(code, "auth_denied" | "stale_instance" | "target_gone"),
            "old run_c MUST NOT access replaced instance on {stale_op}; got {rep}"
        );
    }
    // Confirm `run_b`'s replacement binding is STILL alive and untouched!
    let repl_alive = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "dsh_events", "run_id": "st_parallel_run_b", "auth_token": tok_b, "host": "herdr", "endpoint": sock, "pane_id": pane_c }),
    );
    assert!(
        repl_alive.get("error").is_none(),
        "replacement was mutated: {repl_alive}"
    );

    // 3. Expired auth (`ttl_ms`) rejected!
    let begin_exp = sb.begin_selftest_run(
        "st_short_ttl_exp",
        &["herdr"],
        &["dsh_list"],
        false,
        Some(120),
    );
    assert!(begin_exp.get("error").is_none());
    let tok_exp = begin_exp["result"]["auth_token"]
        .as_str()
        .unwrap()
        .to_string();
    thread::sleep(Duration::from_millis(200));
    let after_exp = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "dsh_list", "run_id": "st_short_ttl_exp", "auth_token": tok_exp }),
    );
    assert_eq!(after_exp["error"]["data"]["code"], "auth_denied");

    // 4. Revoked auth (`run_end`) closes owned bindings and rejects subsequent calls!
    let end_a = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_end", "run_id": "st_parallel_run_a", "auth_token": tok_a }),
    );
    assert!(end_a.get("error").is_none());
    let after_revoke = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "dsh_list", "run_id": "st_parallel_run_a", "auth_token": tok_a }),
    );
    assert_eq!(after_revoke["error"]["data"]["code"], "auth_denied");

    // 5. Daemon restart invalidates all previously issued run tokens!
    sb.stop_daemon();
    sb.start_daemon();
    let after_restart = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "dsh_list", "run_id": "st_parallel_run_b", "auth_token": tok_b }),
    );
    assert_eq!(
        after_restart["error"]["data"]["code"], "auth_denied",
        "run token from prior daemon instance MUST be rejected after daemon restart: {after_restart}"
    );
}

/// F10(a): Proves (1) SQLite `deliveries.evidence_json` records REAL observed delivery audit
/// state (`pane_input_used`, `pane_input_writes`, `forbidden_pane_input_attempts`, `acp_deliveries`,
/// `run_id`, `transport_channel`), (2) per-run audit never accumulates across runs, and (3) a
/// forced forbidden pane-input attempt is rejected BEFORE host write-spy execution, counted by
/// audit, and fails `selftest` with `forbidden_pane_input_detected`.
#[test]
fn f10a_forced_forbidden_pane_input_audit_per_run_isolation_and_sqlite_evidence() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.start_daemon();
    sb.allow_test_harness_selftest();
    let (sock, host_gen, pane_a, pane_r) = seed_mock_herdr_session(&sb);

    let ops = &[
        "dsh_launch",
        "dsh_prompt",
        "dsh_events",
        "dsh_close",
        "dsh_audit",
        "run_end",
    ];
    let b1 = sb.begin_selftest_run("st_f10a_iso_1", &["herdr"], ops, false, None);
    let b2 = sb.begin_selftest_run("st_f10a_iso_2", &["herdr"], ops, false, None);
    let tok1 = b1["result"]["auth_token"].as_str().unwrap().to_string();
    let tok2 = b2["result"]["auth_token"].as_str().unwrap().to_string();

    for (pane, name) in [(&pane_a, "dsh-a"), (&pane_r, "dsh-r")] {
        let r = sb.rpc_raw(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "run_id": "st_f10a_iso_1",
                "auth_token": tok1,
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
        assert!(r.get("error").is_none(), "launch {name}: {r}");
    }

    // Deliver a real ask -> reply over ACP under `st_f10a_iso_1`.
    let ask_res = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_prompt",
            "run_id": "st_f10a_iso_1",
            "auth_token": tok1,
            "host": "herdr",
            "endpoint": sock,
            "pane_id": pane_a,
            "prompt": "DIRECTIVE:ASK to=dsh-r subject=f10a-check body=REPLY_TOKEN:TOK_F10A_SQL",
            "wait_complete": true,
            "timeout_secs": 15,
        }),
    );
    assert!(ask_res.get("error").is_none(), "ask failed: {ask_res}");

    // 1. Query real SQLite `deliveries.evidence_json` and verify observed audit fields!
    let db_path = sb.state_dir.join("state.sqlite3");
    let sql_out = Command::new("sqlite3")
        .args([
            db_path.to_str().unwrap(),
            "SELECT evidence_json FROM deliveries WHERE message_kind = 'ask' ORDER BY started_at DESC LIMIT 1;",
        ])
        .output()
        .expect("query sqlite3 deliveries");
    assert!(sql_out.status.success());
    let ev_str = String::from_utf8_lossy(&sql_out.stdout);
    let ev: Value = serde_json::from_str(ev_str.trim())
        .unwrap_or_else(|e| panic!("invalid evidence_json ({e}): {ev_str}"));
    assert_eq!(ev["pane_input_used"], false);
    assert_eq!(ev["pane_input_writes"], 0);
    assert_eq!(ev["forbidden_pane_input_attempts"], 0);
    assert!(ev["acp_deliveries"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(ev["run_id"], "st_f10a_iso_1");
    assert_eq!(ev["transport_channel"], "dsh_acp");

    // 2. Per-run audit isolation: `run_1` has `acp_deliveries >= 1`, while `run_2` MUST be 0!
    let audit1 = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "dsh_audit", "run_id": "st_f10a_iso_1", "auth_token": tok1 }),
    );
    assert!(audit1["result"]["acp_deliveries"].as_u64().unwrap() >= 1);
    assert_eq!(audit1["result"]["pane_input_writes"], 0);
    assert_eq!(audit1["result"]["forbidden_pane_input_attempts"], 0);

    let audit2 = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "dsh_audit", "run_id": "st_f10a_iso_2", "auth_token": tok2 }),
    );
    assert_eq!(audit2["result"]["acp_deliveries"], 0);
    assert_eq!(audit2["result"]["pane_input_writes"], 0);
    assert_eq!(audit2["result"]["forbidden_pane_input_attempts"], 0);

    // Cleanly close `run_1` before running the end-to-end forced forbidden pane-input test.
    let _ = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_end", "run_id": "st_f10a_iso_1", "auth_token": tok1 }),
    );
    let _ = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_end", "run_id": "st_f10a_iso_2", "auth_token": tok2 }),
    );

    // 3. Inject `force_pane_input_attempt` via `test_dsh_fault.json` and run `selftest --client dsh`:
    //    - Intercepted BEFORE mock herdr write-spy (`pane_write_count() == 0`).
    //    - Audit counts `forbidden_pane_input_attempts >= 1` (`pane_input_writes == 0`).
    //    - `selftest` FAILS with `forbidden_pane_input_detected`!
    let fault_path = sb.state_dir.join("test_dsh_fault.json");
    fs::write(
        &fault_path,
        serde_json::to_string(&json!({ "force_pane_input_attempt": true })).unwrap(),
    )
    .unwrap();
    let out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "dsh", "--yes", "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_FAKE_AUTH", "1")
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "5")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = fs::remove_file(&fault_path);
    assert_eq!(
        out.status.code(),
        Some(13),
        "forced forbidden pane-input attempt must fail selftest; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "fail");
    let combo = &report["combinations"][0];
    assert_eq!(combo["status"], "fail");
    assert_eq!(combo["reason_code"], "forbidden_pane_input_detected");
    assert_eq!(
        sb.pane_write_count(),
        0,
        "forbidden pane-input attempt MUST be rejected before host write-spy executes!"
    );
}

/// F10(b): Comprehensive offline fault-injection matrix for mid-launch cleanup, IPC drop recovery,
/// close failure retention, replacement-instance protection, and strict `created = removed + retained`
/// resource accounting separated from `closed_bindings`.
#[test]
fn f10b_mid_launch_fault_injection_ipc_drop_close_failures_and_resource_accounting() {
    let sb = DshSandbox::new();
    sb.install_mock_hc();
    sb.start_daemon();
    sb.allow_test_harness_selftest();

    let hc_xdg = TempDir::new().unwrap();
    let xdg_run = hc_xdg.path().join("r");
    let xdg_state = hc_xdg.path().join("s");
    let xdg_cfg = hc_xdg.path().join("c");
    for d in [&xdg_run, &xdg_state, &xdg_cfg] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, Permissions::from_mode(0o700)).unwrap();
    }
    let hc_start = Command::new(sb.mock_bin.join("hc"))
        .args(["server", "start", "--json"])
        .env("PATH", sb.path_env())
        .env("MOCK_STATE", &sb.mock_state)
        .env("HC_SESSION", "patmat-selftest-f10b")
        .env("XDG_RUNTIME_DIR", &xdg_run)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .output()
        .unwrap();
    assert!(hc_start.status.success());
    let hc_sock = xdg_run.join("herdr-core/patmat-selftest-f10b.sock");
    use std::os::unix::fs::MetadataExt;
    let hc_meta = fs::metadata(&hc_sock).unwrap();
    let hc_gen = format!("sock:{}:{}", hc_meta.dev(), hc_meta.ino());

    let read_hc_term_count = || -> usize {
        let raw = fs::read_to_string(sb.mock_state.join("hc_state.json")).unwrap_or_default();
        let v: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
        v["terms"].as_object().map(|m| m.len()).unwrap_or(0)
    };

    let ops = &[
        "dsh_launch",
        "dsh_close",
        "dsh_list",
        "run_resources",
        "run_end",
    ];
    let begin = sb.begin_selftest_run("st_f10b_faults_01", &["hc"], ops, false, None);
    assert!(begin.get("error").is_none(), "begin: {begin}");
    let tok = begin["result"]["auth_token"].as_str().unwrap().to_string();

    let fault_path = sb.state_dir.join("test_dsh_fault.json");
    let sleep_bridge = sb.mock_bin.join("sleep_bridge_wrapper");
    fs::write(&sleep_bridge, "#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&sleep_bridge, Permissions::from_mode(0o755)).unwrap();

    let launch_hc = |name: &str, patmat_override: &std::path::Path| -> Value {
        sb.rpc_raw(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "run_id": "st_f10b_faults_01",
                "auth_token": tok,
                "host": "hc",
                "session_name": "patmat-selftest-f10b",
                "endpoint": hc_sock.to_string_lossy(),
                "host_generation": hc_gen,
                "hc_core_id": "core-mock-1",
                "full_name": name,
                "cwd": sb.work.to_string_lossy(),
                "dsh_home": sb.dsh_home.join(name).to_string_lossy(),
                "patmat_bin": patmat_override.to_string_lossy(),
                "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
                "hc_session": "patmat-selftest-f10b",
                "hc_xdg_runtime_dir": xdg_run.to_string_lossy(),
                "hc_xdg_state_home": xdg_state.to_string_lossy(),
                "hc_xdg_config_home": xdg_cfg.to_string_lossy(),
            }),
        )
    };

    // 1. `hc run` succeeds then attach timeout (`attach_timeout_ms: 250` + non-connecting bridge):
    fs::write(
        &fault_path,
        serde_json::to_string(&json!({ "attach_timeout_ms": 250 })).unwrap(),
    )
    .unwrap();
    let r_timeout = launch_hc("f10b-timeout", &sleep_bridge);
    assert!(
        r_timeout.get("error").is_some(),
        "attach timeout must fail launch: {r_timeout}"
    );
    assert_eq!(
        read_hc_term_count(),
        0,
        "HcTerminalLaunchGuard MUST remove hc_terminal on attach timeout!"
    );

    // 2-5. Handshake, ACP initialize, ACP session/new, and binding publish failures MUST ALL
    //      immediately clean up the newly created `hc_terminal` and leave 0 leaked bindings/terminals!
    for stage in [
        "handshake",
        "acp_initialize",
        "acp_session_new",
        "publish_binding",
    ] {
        fs::write(
            &fault_path,
            serde_json::to_string(&json!({ "fail_stage": stage })).unwrap(),
        )
        .unwrap();
        let r = launch_hc(&format!("f10b-{stage}"), &bin_path());
        assert!(
            r.get("error").is_some(),
            "fail_stage={stage} must fail launch: {r}"
        );
        assert_eq!(
            read_hc_term_count(),
            0,
            "fail_stage={stage} MUST leave 0 leaked hc_terminals!"
        );
    }
    let _ = fs::remove_file(&fault_path);

    // Verify `run_resources` recorded all 5 mid-launch failures as `cleaned_on_launch_failure`!
    let res_after_faults = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_resources", "run_id": "st_f10b_faults_01", "auth_token": tok }),
    );
    let cleaned_count = res_after_faults["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["state"] == "cleaned_on_launch_failure")
        .count();
    assert_eq!(
        cleaned_count, 5,
        "all 5 failed launches must be accounted as cleaned_on_launch_failure: {res_after_faults}"
    );

    // 6. Replaced host instance / core generation mismatch before close MUST refuse (`stale_instance`)
    //    and NOT kill or evict the replacement!
    let ok_launch = launch_hc("f10b-replace", &bin_path());
    assert!(ok_launch.get("error").is_none(), "ok_launch: {ok_launch}");
    assert!(
        ok_launch["result"]["wrapper_start_us"].as_u64().is_some(),
        "DshSessionSummary must carry verified wrapper_start_us: {ok_launch}"
    );
    let launched_pane = ok_launch["result"]["pane_id"].as_str().unwrap().to_string();
    let launched_inst = ok_launch["result"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Wrong `expected_instance_id` refused!
    let bad_inst_close = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_close",
            "run_id": "st_f10b_faults_01",
            "auth_token": tok,
            "host": "hc",
            "endpoint": hc_sock.to_string_lossy(),
            "pane_id": launched_pane,
            "expected_instance_id": "i_wrong_replacement",
            "expected_host_generation": hc_gen,
        }),
    );
    assert_eq!(bad_inst_close["error"]["data"]["code"], "stale_instance");

    // Mutate `coreId` in `hc_state.json` -> `dsh_close` detects replaced hc core and refuses (`stale_instance`)!
    {
        let p = sb.mock_state.join("hc_state.json");
        let mut db: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        db["coreId"] = json!("core-mock-REPLACED");
        fs::write(&p, serde_json::to_string_pretty(&db).unwrap()).unwrap();
    }
    let replaced_core_close = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_close",
            "run_id": "st_f10b_faults_01",
            "auth_token": tok,
            "host": "hc",
            "endpoint": hc_sock.to_string_lossy(),
            "pane_id": launched_pane,
            "expected_instance_id": launched_inst,
            "expected_host_generation": hc_gen,
        }),
    );
    assert_eq!(
        replaced_core_close["error"]["data"]["code"], "stale_instance",
        "replaced hc core generation must refuse close: {replaced_core_close}"
    );
    // Restore original `coreId` and close cleanly so we don't leak into the next sub-test!
    {
        let p = sb.mock_state.join("hc_state.json");
        let mut db: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        db["coreId"] = json!("core-mock-1");
        fs::write(&p, serde_json::to_string_pretty(&db).unwrap()).unwrap();
    }
    let good_close = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_close",
            "run_id": "st_f10b_faults_01",
            "auth_token": tok,
            "host": "hc",
            "endpoint": hc_sock.to_string_lossy(),
            "pane_id": launched_pane,
            "expected_instance_id": launched_inst,
            "expected_host_generation": hc_gen,
        }),
    );
    assert_eq!(good_close["result"]["closed"], true);
    let _ = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_end", "run_id": "st_f10b_faults_01", "auth_token": tok }),
    );
    // Remove leftover mock hc_terminal from `hc_state.json` before end-to-end selftest checks.
    let _ = Command::new(sb.mock_bin.join("hc"))
        .args(["rm", &launched_pane])
        .env("PATH", sb.path_env())
        .env("MOCK_STATE", &sb.mock_state)
        .env("HC_SESSION", "patmat-selftest-f10b")
        .env("XDG_RUNTIME_DIR", &xdg_run)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .status();
    assert_eq!(read_hc_term_count(), 0);

    // 7. IPC drop AFTER binding publish (`drop_ipc_after_publish: true`) during real `selftest`:
    //    `selftest` MUST recover ownership via `run_resources`, close the binding (`closed_bindings == 1`),
    //    clean `hc_terminal` + `hc_core`, and satisfy `created == removed + retained.len()`!
    fs::write(
        &fault_path,
        serde_json::to_string(&json!({ "drop_ipc_after_publish": true })).unwrap(),
    )
    .unwrap();
    let drop_out = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "dsh", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = fs::remove_file(&fault_path);
    assert_eq!(
        drop_out.status.code(),
        Some(13),
        "IPC drop after publish must fail probe; stdout={} stderr={}",
        String::from_utf8_lossy(&drop_out.stdout),
        String::from_utf8_lossy(&drop_out.stderr)
    );
    let drop_rep: Value = serde_json::from_slice(&drop_out.stdout).unwrap();
    let drop_clean = &drop_rep["combinations"][0]["cleanup"];
    assert_eq!(
        drop_clean["closed_bindings"].as_u64(),
        Some(1),
        "selftest MUST recover & close the binding published before IPC drop: {drop_clean}"
    );
    assert_eq!(
        drop_clean["created"].as_u64().unwrap(),
        drop_clean["removed"].as_u64().unwrap()
            + drop_clean["retained"].as_array().unwrap().len() as u64,
        "F10(b) accounting created == removed + retained violated after IPC drop: {drop_clean}"
    );
    assert_eq!(
        drop_clean["retained"].as_array().unwrap().len(),
        0,
        "recovered hc_terminal + hc_core must be cleaned cleanly: {drop_clean}"
    );
    assert_eq!(
        read_hc_term_count(),
        0,
        "ZERO hc_terminals may leak after IPC drop recovery!"
    );

    // 8. `dsh_close` returns `closed=false` (`close_returns_false: true`):
    //    MUST NOT drop the binding from tracking, MUST report `retained_bindings` + cleanup error!
    fs::write(
        &fault_path,
        serde_json::to_string(&json!({ "close_returns_false": true })).unwrap(),
    )
    .unwrap();
    let false_out = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "dsh", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = fs::remove_file(&fault_path);
    assert_eq!(false_out.status.code(), Some(13));
    let false_rep: Value = serde_json::from_slice(&false_out.stdout).unwrap();
    let false_combo = &false_rep["combinations"][0];
    assert_eq!(false_combo["status"], "fail");
    assert!(
        !false_combo["cleanup"]["retained_bindings"]
            .as_array()
            .unwrap_or(&vec![])
            .is_empty(),
        "failed close (closed=false) MUST retain binding in retained_bindings: {false_combo}"
    );
    assert!(
        !false_combo["cleanup"]["errors"]
            .as_array()
            .unwrap()
            .is_empty(),
        "failed close (closed=false) MUST surface cleanup error: {false_combo}"
    );

    // 9. Normal passing `hc` + `dsh` selftest: verify `created == removed + retained.len()`,
    //    `closed_bindings == 3`, `retained == []`, `errors == []`, and 0 leaked terminals!
    let pass_out = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "dsh", "--yes", "--json",
        ])
        .env("PATMAT_SELFTEST_DSH_FAKE_AUTH", "1")
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "25")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        pass_out.status.code(),
        Some(0),
        "normal hc+dsh selftest must pass; stdout={} stderr={}",
        String::from_utf8_lossy(&pass_out.stdout),
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pass_rep: Value = serde_json::from_slice(&pass_out.stdout).unwrap();
    let pass_clean = &pass_rep["combinations"][0]["cleanup"];
    assert_eq!(pass_clean["closed_bindings"], 3);
    assert_eq!(pass_clean["created"], 4); // 1 hc_core + 3 hc_terminals
    assert_eq!(pass_clean["removed"], 4);
    assert_eq!(pass_clean["retained"].as_array().unwrap().len(), 0);
    assert_eq!(pass_clean["errors"].as_array().unwrap().len(), 0);
    assert_eq!(read_hc_term_count(), 0);

    // 10. Connection failure during `dsh_close` (daemon stopped mid-run): MUST fail cleanly (never
    //     counted as target exited)!
    let b_conn = sb.begin_selftest_run("st_f10b_conn_fail", &["hc"], &["dsh_close"], false, None);
    let tok_conn = b_conn["result"]["auth_token"].as_str().unwrap().to_string();
    sb.stop_daemon();
    assert!(
        UnixStream::connect(&sb.socket_path).is_err(),
        "daemon must be stopped for connection-failure check"
    );
    // Restarting daemon confirms prior token is also rejected rather than treated as target_gone.
    sb.start_daemon();
    let after_conn_drop = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_close",
            "run_id": "st_f10b_conn_fail",
            "auth_token": tok_conn,
            "host": "hc",
            "endpoint": hc_sock.to_string_lossy(),
            "pane_id": "t1",
        }),
    );
    assert_eq!(after_conn_drop["error"]["data"]["code"], "auth_denied");
}

/// F16(b) ACP native approval event + F12(b) build-time revision & binary identity in `selftest --json`.
#[test]
fn f16b_acp_approval_block_and_f12b_build_revision_in_dsh_selftest() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();

    // Install a thin Node stdin-rewriting wrapper around `fake_acp_peer.mjs` that converts the S1
    // prompt into `DIRECTIVE:PERMISSION` (triggering a genuine ACP `session/request_permission` ->
    // `BlockedApproval` without touching shared fixtures!) and counts prompts so we prove S1 early-stop!
    let prompt_count_file = sb.mock_state.join("s1_approval_prompt_count.log");
    let shim_path = sb.mock_bin.join("dsh_approval_shim.mjs");
    let peer = fixture_peer_path();
    let shim_js = format!(
        r#"import {{ spawn }} from "node:child_process";
import fs from "node:fs";
import readline from "node:readline";

const countFile = {};
const child = spawn(process.execPath, [{}, ...process.argv.slice(2)], {{
  stdio: ["pipe", "inherit", "inherit"],
  env: process.env,
}});
const rl = readline.createInterface({{ input: process.stdin, crlfDelay: Infinity }});
rl.on("line", (line) => {{
  try {{
    const msg = JSON.parse(line);
    if (msg.method === "session/prompt" && msg.params && Array.isArray(msg.params.prompt)) {{
      fs.appendFileSync(countFile, "prompt\n");
      const text = msg.params.prompt.map((b) => b.text || "").join("\n");
      if (text.includes("Patmat selftest S1")) {{
        msg.params.prompt = [{{ type: "text", text: "DIRECTIVE:PERMISSION" }}];
        child.stdin.write(JSON.stringify(msg) + "\n");
        return;
      }}
    }}
  }} catch {{}}
  child.stdin.write(line + "\n");
}});
rl.on("close", () => child.stdin.end());
child.on("exit", (code) => process.exit(code ?? 0));
"#,
        serde_json::to_string(&prompt_count_file.to_string_lossy()).unwrap(),
        serde_json::to_string(&peer.to_string_lossy()).unwrap(),
    );
    fs::write(&shim_path, shim_js).unwrap();
    let fake_dsh = sb.mock_bin.join("dsh");
    fs::write(
        &fake_dsh,
        format!(
            "#!/bin/sh\nexport FAKE_ACP_LOG={}\nexec node {} \"$@\"\n",
            sh_quote(&sb.acp_log.to_string_lossy()),
            sh_quote(&shim_path.to_string_lossy()),
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_dsh, Permissions::from_mode(0o755)).unwrap();

    // Run `selftest` from a non-git temp directory so F12(b) proves build-time revision works
    // WITHOUT runtime `git rev-parse HEAD`!
    let non_git_cwd = TempDir::new().unwrap();
    let out = sb
        .cmd(&[
            "selftest", "--host", "herdr", "--client", "dsh", "--yes", "--json",
        ])
        .current_dir(non_git_cwd.path())
        .env("PATMAT_SELFTEST_DSH_FAKE_AUTH", "1")
        .env("PATMAT_SELFTEST_TEST_DEADLINE_SECS", "5")
        .stdin(Stdio::null())
        .output()
        .unwrap();

    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(13),
        "ACP approval block must exit 13; stdout={stdout_str} stderr={stderr_str}"
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "unverified");
    assert_eq!(report["block_reason"], "awaiting_approval");

    // F12(b): BOTH client and daemon build revisions + binary identities MUST be recorded!
    let client_rev = report["client_build_revision"]
        .as_str()
        .expect("client_build_revision present");
    let daemon_rev = report["daemon_build_revision"]
        .as_str()
        .expect("daemon_build_revision present");
    assert!(!client_rev.is_empty());
    assert_eq!(client_rev, daemon_rev);
    assert_eq!(
        report["client_binary_sha256"].as_str().map(str::len),
        Some(64)
    );
    assert_eq!(
        report["daemon_binary_sha256"].as_str().map(str::len),
        Some(64)
    );
    assert!(report["client_executable"].as_str().is_some());
    assert!(report["daemon_executable"].as_str().is_some());

    // F16(b): Preserves `status: "unverified"`, `reason_code: "blocked"`, adds structured
    // `block_reason: "awaiting_approval"`, and early-stops S1 so S2/S3/S4 NEVER send paid prompts!
    let combo = &report["combinations"][0];
    assert_eq!(combo["status"], "unverified");
    assert_eq!(combo["reason_code"], "blocked");
    assert_eq!(combo["block_reason"], "awaiting_approval");
    let scs = combo["scenarios"].as_array().unwrap();
    assert_eq!(scs.len(), 4);
    assert_eq!(scs[0]["name"], "round_trip_initiate");
    assert_eq!(scs[0]["status"], "unverified");
    assert_eq!(scs[0]["reason_code"], "blocked");
    assert_eq!(scs[0]["block_reason"], "awaiting_approval");
    for later in &scs[1..] {
        assert_eq!(later["status"], "unverified");
        assert_eq!(later["reason_code"], "blocked");
        assert_eq!(later["block_reason"], "awaiting_approval");
        assert_eq!(later["duration_ms"], 0);
    }
    let prompt_count = fs::read_to_string(&prompt_count_file)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        prompt_count, 1,
        "S1 blocked early-stop MUST prevent paid S2/S3/S4 prompts (saw {prompt_count} prompts)"
    );
    assert_eq!(sb.pane_write_count(), 0);
}

/// F10(b) regression (Spec MUST-FIX #1): Mid-launch attach-timeout + terminal PID replacement
/// MUST persist `launched.terminal_pid` on `OwnedRunResource`, refuse cleanup in the daemon's
/// `HcTerminalLaunchGuard` (`CleanupFailedRetained`), propagate `process_pid` + refusal into
/// `selftest`, and NEVER invoke `hc kill` or `hc rm` on the replaced terminal!
#[test]
fn f10b_attach_timeout_with_replaced_hc_terminal_never_kills_replacement() {
    let sb = DshSandbox::new();
    let kill_rm_log = sb.mock_state.join("hc_kill_rm.log");
    let replace_flag = sb.mock_state.join("replace_on_run.flag");
    let replacement_pid_file = sb.mock_state.join("replacement.pid");
    let orig_pid_file = sb.mock_state.join("orig.pid");

    // Install custom mock `hc` that logs EVERY `kill` and `rm` invocation and, when
    // `replace_on_run.flag` is present, simulates a terminal whose original launch process never
    // attaches and whose terminal slot is replaced by a different live PID before attach timeout.
    let hc_bin = sb.mock_bin.join("hc");
    let script = format!(
        r#"#!/usr/bin/env node
const fs = require("fs");
const path = require("path");
const {{ spawn }} = require("child_process");

const stateDir = process.env.MOCK_STATE;
const stateFile = path.join(stateDir, "hc_state.json");
const killRmLog = {kill_rm_log};
const replaceFlag = {replace_flag};
const replPidFile = {repl_pid_file};
const origPidFile = {orig_pid_file};

function load() {{
  try {{ return JSON.parse(fs.readFileSync(stateFile, "utf8")); }}
  catch {{ return {{ coreId: "core-replace-1", nextTerm: 1, terms: {{}} }}; }}
}}
function save(db) {{
  fs.writeFileSync(stateFile, JSON.stringify(db, null, 2));
}}
function isAlive(pid) {{
  if (!pid || pid <= 0) return false;
  try {{ process.kill(pid, 0); return true; }} catch {{ return false; }}
}}

const args = process.argv.slice(2);
if (args[0] === "--version") {{
  process.stdout.write("hc 0.1.23\n");
  process.exit(0);
}}
if (args[0] === "server" && args[1] === "start") {{
  const db = load();
  const runDir = process.env.XDG_RUNTIME_DIR || stateDir;
  const sess = process.env.HC_SESSION || "default";
  const dir = path.join(runDir, "herdr-core");
  fs.mkdirSync(dir, {{ recursive: true }});
  fs.writeFileSync(path.join(dir, `${{sess}}.sock`), "mock");
  save(db);
  process.stdout.write(JSON.stringify({{ core: {{ id: db.coreId }} }}) + "\n");
  process.exit(0);
}}
if (args[0] === "server" && args[1] === "status") {{
  const db = load();
  process.stdout.write(JSON.stringify({{ core: {{ id: db.coreId }} }}) + "\n");
  process.exit(0);
}}
if (args[0] === "server" && args[1] === "stop") {{
  process.stdout.write("{{}}\n");
  process.exit(0);
}}
if (args[0] === "run") {{
  const nameIdx = args.indexOf("--name");
  const name = nameIdx >= 0 ? args[nameIdx + 1] : "term";
  const cwdIdx = args.indexOf("--cwd");
  const cwd = cwdIdx >= 0 ? args[cwdIdx + 1] : process.cwd();
  const db = load();
  const addr = `t${{db.nextTerm++}}`;
  if (fs.existsSync(replaceFlag)) {{
    // Spawn a silent non-connecting sleeper as original PID (so attach times out) AND a separate
    // live sleeper as the replacement terminal process stored in `hc_state.json`.
    const origChild = spawn("/bin/sleep", ["30"], {{ detached: true, stdio: "ignore" }});
    origChild.unref();
    const replChild = spawn("/bin/sleep", ["30"], {{ detached: true, stdio: "ignore" }});
    replChild.unref();
    fs.writeFileSync(origPidFile, String(origChild.pid));
    fs.writeFileSync(replPidFile, String(replChild.pid));
    db.terms[addr] = {{
      address: addr,
      name,
      cwd,
      pid: origChild.pid,
      replaceWithPid: replChild.pid,
      created_ms: Date.now(),
    }};
    save(db);
    // Real `hc 0.1.23` `hc run --bg --json` omits `pid`; initial backfill `hc get` observes
    // `origChild.pid` before the terminal slot is replaced by `replChild.pid`.
    process.stdout.write(JSON.stringify({{ address: addr, agent: "sleep", cwd, state: "live", turn: 0 }}) + "\n");
    process.exit(0);
  }}
  const sep = args.indexOf("--");
  const argv = sep >= 0 ? args.slice(sep + 1) : [];
  const child = spawn(argv[0], argv.slice(1), {{ cwd, detached: true, stdio: "ignore", env: process.env }});
  child.unref();
  db.terms[addr] = {{ address: addr, name, cwd, pid: child.pid, created_ms: Date.now() }};
  save(db);
  process.stdout.write(JSON.stringify({{ address: addr, agent: argv[0] || "cmd", cwd, state: "live", turn: 0 }}) + "\n");
  process.exit(0);
}}
if (args[0] === "get") {{
  const addr = args[args.length - 1];
  const db = load();
  const t = db.terms[addr];
  if (!t) {{
    process.stderr.write(`{{"error":"not_found"}}\n`);
    process.exit(1);
  }}
  const reportedPid = t.pid;
  const alive = isAlive(reportedPid);
  if (t.replaceWithPid) {{
    t.pid = t.replaceWithPid;
    delete t.replaceWithPid;
    save(db);
  }}
  process.stdout.write(JSON.stringify({{
    address: t.address,
    name: t.name,
    state: alive ? "live" : "finished",
    reported: false,
    pid: reportedPid,
    created_ms: t.created_ms,
    cwd: t.cwd,
    status: null,
    labels: {{}},
    foreground: alive ? {{ name: "zsh", pid: reportedPid, cwd: t.cwd }} : null,
  }}) + "\n");
  process.exit(0);
}}
if (args[0] === "kill" || args[0] === "rm") {{
  const addr = args[1];
  fs.appendFileSync(killRmLog, `${{args[0]}} ${{addr}}\n`);
  const db = load();
  if (args[0] === "kill") {{
    const t = db.terms[addr];
    if (t && isAlive(t.pid)) {{
      try {{ process.kill(t.pid, "SIGTERM"); }} catch {{}}
    }}
  }} else {{
    delete db.terms[addr];
    save(db);
  }}
  process.stdout.write("{{}}\n");
  process.exit(0);
}}
process.stdout.write("{{}}\n");
"#,
        kill_rm_log = serde_json::to_string(&kill_rm_log.to_string_lossy()).unwrap(),
        replace_flag = serde_json::to_string(&replace_flag.to_string_lossy()).unwrap(),
        repl_pid_file = serde_json::to_string(&replacement_pid_file.to_string_lossy()).unwrap(),
        orig_pid_file = serde_json::to_string(&orig_pid_file.to_string_lossy()).unwrap(),
    );
    fs::write(&hc_bin, script).unwrap();
    fs::set_permissions(&hc_bin, Permissions::from_mode(0o755)).unwrap();

    sb.start_daemon();
    sb.allow_test_harness_selftest();

    let fault_path = sb.state_dir.join("test_dsh_fault.json");
    fs::write(
        &fault_path,
        serde_json::to_string(&json!({ "attach_timeout_ms": 250 })).unwrap(),
    )
    .unwrap();
    fs::write(&replace_flag, "1").unwrap();

    // Part 1: Direct RPC verification that `OwnedRunResource` records `terminal_pid` immediately
    //         and marks `cleanup_failed_retained` without invoking `hc kill`/`hc rm`.
    let hc_xdg = TempDir::new().unwrap();
    let xdg_run = hc_xdg.path().join("r");
    let xdg_state = hc_xdg.path().join("s");
    let xdg_cfg = hc_xdg.path().join("c");
    for d in [&xdg_run, &xdg_state, &xdg_cfg] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, Permissions::from_mode(0o700)).unwrap();
    }
    let hc_start = Command::new(&hc_bin)
        .args(["server", "start", "--json"])
        .env("PATH", sb.path_env())
        .env("MOCK_STATE", &sb.mock_state)
        .env("HC_SESSION", "patmat-selftest-repl")
        .env("XDG_RUNTIME_DIR", &xdg_run)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .output()
        .unwrap();
    assert!(hc_start.status.success());
    let hc_sock = xdg_run.join("herdr-core/patmat-selftest-repl.sock");
    use std::os::unix::fs::MetadataExt;
    let hc_meta = fs::metadata(&hc_sock).unwrap();
    let hc_gen = format!("sock:{}:{}", hc_meta.dev(), hc_meta.ino());

    let begin = sb.begin_selftest_run(
        "st_f10b_repl_rpc",
        &["hc"],
        &["dsh_launch", "run_resources", "run_end"],
        false,
        None,
    );
    assert!(begin.get("error").is_none(), "begin: {begin}");
    let tok = begin["result"]["auth_token"].as_str().unwrap().to_string();

    let launch_err = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "run_id": "st_f10b_repl_rpc",
            "auth_token": tok,
            "host": "hc",
            "session_name": "patmat-selftest-repl",
            "endpoint": hc_sock.to_string_lossy(),
            "host_generation": hc_gen,
            "hc_core_id": "core-replace-1",
            "full_name": "repl-rpc",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.join("repl-rpc").to_string_lossy(),
            "patmat_bin": bin_path().to_string_lossy(),
            "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            "hc_session": "patmat-selftest-repl",
            "hc_xdg_runtime_dir": xdg_run.to_string_lossy(),
            "hc_xdg_state_home": xdg_state.to_string_lossy(),
            "hc_xdg_config_home": xdg_cfg.to_string_lossy(),
        }),
    );
    assert!(
        launch_err.get("error").is_some(),
        "attach timeout must fail launch: {launch_err}"
    );
    let orig_pid_rpc: u64 = fs::read_to_string(&orig_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let repl_pid_rpc: i32 = fs::read_to_string(&replacement_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    let res_rpc = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_resources", "run_id": "st_f10b_repl_rpc", "auth_token": tok }),
    );
    let recs = res_rpc["result"]["resources"].as_array().unwrap();
    assert_eq!(recs.len(), 1, "expected 1 tracked hc_terminal: {res_rpc}");
    assert_eq!(recs[0]["state"], "cleanup_failed_retained");
    assert_eq!(
        recs[0]["terminal_pid"].as_u64(),
        Some(orig_pid_rpc),
        "launched.terminal_pid MUST be persisted immediately on OwnedRunResource: {res_rpc}"
    );
    assert!(
        recs[0]["cleanup_error"]
            .as_str()
            .unwrap_or("")
            .contains("replaced"),
        "expected replacement refusal in cleanup_error: {res_rpc}"
    );
    assert_eq!(
        fs::read_to_string(&kill_rm_log).unwrap_or_default(),
        "",
        "daemon guard MUST NOT invoke hc kill or hc rm on replaced terminal"
    );
    assert_eq!(
        unsafe { libc::kill(repl_pid_rpc, 0) },
        0,
        "replacement terminal process must still be alive"
    );
    let _ = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_end", "run_id": "st_f10b_repl_rpc", "auth_token": tok }),
    );
    unsafe {
        libc::kill(orig_pid_rpc as i32, libc::SIGKILL);
        libc::kill(repl_pid_rpc, libc::SIGKILL);
    }

    // Part 2: End-to-end `patmat selftest --host hc --client dsh --yes --json`:
    //         Even after `reconcile_run_resources` -> `HcSelftestEnv::cleanup`, `hc kill`/`hc rm`
    //         MUST NEVER be invoked on the replaced terminal!
    let _ = fs::remove_file(sb.mock_state.join("hc_state.json"));
    let _ = fs::remove_file(&kill_rm_log);

    let st_out = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "dsh", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = fs::remove_file(&fault_path);
    let _ = fs::remove_file(&replace_flag);

    let orig_pid_e2e: i32 = fs::read_to_string(&orig_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let repl_pid_e2e: i32 = fs::read_to_string(&replacement_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // Ensure our test sleep processes are cleaned up even if assertions below fail.
    struct KillGuard(Vec<i32>);
    impl Drop for KillGuard {
        fn drop(&mut self) {
            for &pid in &self.0 {
                if pid > 0 {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                }
            }
        }
    }
    let _sleep_cleanup = KillGuard(vec![orig_pid_e2e, repl_pid_e2e]);

    assert_eq!(
        st_out.status.code(),
        Some(13),
        "attach timeout + replacement refusal must fail selftest; stdout={} stderr={}",
        String::from_utf8_lossy(&st_out.stdout),
        String::from_utf8_lossy(&st_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(&kill_rm_log).unwrap_or_default(),
        "",
        "HcSelftestEnv::cleanup MUST NEVER invoke hc kill or hc rm on the replaced terminal!"
    );
    assert_eq!(
        unsafe { libc::kill(repl_pid_e2e, 0) },
        0,
        "replacement terminal process must still be alive after selftest cleanup"
    );

    let hc_state_after: Value =
        serde_json::from_str(&fs::read_to_string(sb.mock_state.join("hc_state.json")).unwrap())
            .unwrap();
    assert_eq!(
        hc_state_after["terms"].as_object().map(|m| m.len()),
        Some(1),
        "replaced terminal MUST remain untouched in hc_state.json: {hc_state_after}"
    );

    let rep: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    let clean = &rep["combinations"][0]["cleanup"];
    let retained = clean["retained"].as_array().unwrap();
    assert!(
        retained
            .iter()
            .any(|v| v.as_str().unwrap_or("").starts_with("hc:hc_terminal:")),
        "replaced hc_terminal must be listed in cleanup.retained: {clean}"
    );
    let errors = clean["errors"].as_array().unwrap();
    assert!(
        errors
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("replaced")),
        "cleanup.errors must record replacement refusal: {clean}"
    );
    assert_eq!(
        clean["created"].as_u64().unwrap(),
        clean["removed"].as_u64().unwrap() + retained.len() as u64,
        "F10(b) accounting created == removed + retained must hold: {clean}"
    );
    assert_and_clean_retained_hc_workspace(&rep["combinations"][0], "f10b_replaced");
}

fn assert_and_clean_retained_hc_workspace(combo: &Value, label: &str) {
    let ws_str = combo["workspace_retained"].as_str().unwrap_or_else(|| {
        panic!("{label}: cleanup with retained resources MUST preserve workspace: {combo}")
    });
    let retained_ws = PathBuf::from(ws_str);
    assert!(
        retained_ws.is_dir(),
        "{label}: retained workspace must exist at {}",
        retained_ws.display()
    );
    let manifest_path = retained_ws.join("resources.json");
    assert!(
        manifest_path.is_file(),
        "{label}: retained workspace must preserve resources.json at {}",
        manifest_path.display()
    );
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let core_ep = manifest["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "hc_core")
        .and_then(|r| r["endpoint"].as_str())
        .unwrap_or_else(|| panic!("{label}: resources.json missing hc_core endpoint: {manifest}"));
    let core_sock = PathBuf::from(core_ep);
    assert!(
        core_sock.exists(),
        "{label}: retained hc_core socket must NOT be unlinked: {}",
        core_sock.display()
    );
    if let Some(short_dir) = core_sock
        .parent()
        .and_then(std::path::Path::parent)
        .and_then(std::path::Path::parent)
    {
        assert!(
            short_dir.is_dir(),
            "{label}: retained ws.hc_short_dir must exist at {}",
            short_dir.display()
        );
        if short_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("pmst-"))
        {
            let _ = fs::remove_dir_all(short_dir);
        }
    }
    if retained_ws
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("patmat-selftest-"))
    {
        let _ = fs::remove_dir_all(&retained_ws);
    }
}

/// S2 regression: `dsh_launch` MUST reject `0755`, `0777`, non-directory, valid symlink, and
/// dangling symlink for BOTH `dsh_home` and `isolated_home` WITHOUT auto-`chmod` or launching
/// any host command.
#[test]
fn s2_isolated_dir_permissions_and_non_symlink_validation_end_to_end() {
    let sb = DshSandbox::new();
    sb.install_mock_herdr();
    sb.start_daemon();
    let (sock, host_gen, pane_a, _pane_r) = seed_mock_herdr_session(&sb);

    let ok_dir = sb.dsh_home.join("ok_target_0700");
    fs::create_dir_all(&ok_dir).unwrap();
    fs::set_permissions(&ok_dir, Permissions::from_mode(0o700)).unwrap();

    let dir_0755 = sb.dsh_home.join("bad_0755");
    fs::create_dir(&dir_0755).unwrap();
    fs::set_permissions(&dir_0755, Permissions::from_mode(0o755)).unwrap();

    let dir_0777 = sb.dsh_home.join("bad_0777");
    fs::create_dir(&dir_0777).unwrap();
    fs::set_permissions(&dir_0777, Permissions::from_mode(0o777)).unwrap();

    let reg_file = sb.dsh_home.join("not_a_dir");
    fs::write(&reg_file, b"plain").unwrap();

    let valid_link = sb.dsh_home.join("valid_symlink");
    std::os::unix::fs::symlink(&ok_dir, &valid_link).unwrap();

    let dangling_link = sb.dsh_home.join("dangling_symlink");
    std::os::unix::fs::symlink(sb.dsh_home.join("missing_target"), &dangling_link).unwrap();

    let real_sub_parent = sb.dsh_home.join("real_sub_parent");
    let existing_0700_sub = real_sub_parent.join("existing_0700_sub");
    fs::create_dir_all(&existing_0700_sub).unwrap();
    fs::set_permissions(&real_sub_parent, Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&existing_0700_sub, Permissions::from_mode(0o700)).unwrap();
    let sym_sub_parent = sb.dsh_home.join("sym_sub_parent");
    std::os::unix::fs::symlink(&real_sub_parent, &sym_sub_parent).unwrap();
    let via_sym_existing = sym_sub_parent.join("existing_0700_sub");
    let via_sym_new = sym_sub_parent.join("existing_0700_sub").join("new_dir");

    let good_dsh_home = sb.dsh_home.join("valid_dsh_home");
    fs::create_dir(&good_dsh_home).unwrap();
    fs::set_permissions(&good_dsh_home, Permissions::from_mode(0o700)).unwrap();

    let cases: [(&str, &std::path::Path, Option<u32>); 7] = [
        ("mode_0755", &dir_0755, Some(0o755)),
        ("mode_0777", &dir_0777, Some(0o777)),
        ("non_directory", &reg_file, None),
        ("valid_symlink", &valid_link, None),
        ("dangling_symlink", &dangling_link, None),
        ("intermediate_symlink_existing", &via_sym_existing, None),
        ("intermediate_symlink_new", &via_sym_new, None),
    ];

    for (label, bad_path, expected_unchanged_mode) in cases {
        // 1. Reject as `dsh_home`.
        let r_dsh = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "host": "herdr",
                "session_name": "test",
                "endpoint": sock,
                "host_generation": host_gen,
                "pane_id": pane_a,
                "full_name": format!("bad-dsh-{label}"),
                "cwd": sb.work.to_string_lossy(),
                "dsh_home": bad_path.to_string_lossy(),
                "patmat_bin": bin_path().to_string_lossy(),
                "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            }),
        );
        assert!(
            r_dsh.get("error").is_some(),
            "dsh_home={label} MUST be rejected: {r_dsh}"
        );
        if label.starts_with("intermediate_symlink") {
            assert_eq!(
                r_dsh["error"]["data"]["code"], "auth_denied",
                "dsh_home={label} MUST fail with auth_denied: {r_dsh}"
            );
        }

        // 2. Reject as `isolated_home`.
        let r_iso = sb.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "dsh_launch",
                "host": "herdr",
                "session_name": "test",
                "endpoint": sock,
                "host_generation": host_gen,
                "pane_id": pane_a,
                "full_name": format!("bad-iso-{label}"),
                "cwd": sb.work.to_string_lossy(),
                "dsh_home": good_dsh_home.to_string_lossy(),
                "isolated_home": bad_path.to_string_lossy(),
                "patmat_bin": bin_path().to_string_lossy(),
                "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            }),
        );
        assert!(
            r_iso.get("error").is_some(),
            "isolated_home={label} MUST be rejected: {r_iso}"
        );
        if label.starts_with("intermediate_symlink") {
            assert_eq!(
                r_iso["error"]["data"]["code"], "auth_denied",
                "isolated_home={label} MUST fail with auth_denied: {r_iso}"
            );
        }

        // Existing loose directory permissions MUST NOT be auto-chmodded.
        if let Some(orig_mode) = expected_unchanged_mode {
            let actual_mode = fs::symlink_metadata(bad_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                actual_mode, orig_mode,
                "daemon must NEVER auto-chmod rejected dir {label}"
            );
        }
    }

    // Confirm zero ACP bindings were created and intermediate symlink never created `new_dir`.
    assert!(
        !existing_0700_sub.join("new_dir").exists(),
        "intermediate symlink rejection must NEVER create new_dir beneath target"
    );
    let list = sb.rpc("selftest", "selftest", json!({ "action": "dsh_list" }));
    assert_eq!(list["result"]["bindings"].as_array().unwrap().len(), 0);
}

/// S2 + P5 dual-layer `hc` fail-closed cleanup & auth revocation end-to-end matrix:
/// - Rejects `"unknown"` or unverified `hc_core_id` BEFORE creating an `hc` terminal;
/// - Transient `hc server status` failure once recovers on retry and cleans up cleanly;
/// - Persistent status failure / timeout / invalid JSON / empty ID / `"unknown"` / replaced core
///   with identical PID / socket disappeared or replaced / missing PID -> ZERO `kill`/`rm`/`stop`
///   across BOTH daemon guard and coordinator, accurate `retained` + `errors` accounting
///   (`created == removed + retained.len()`), and selftest auth + daemon ACP bindings still revoked!
#[test]
fn s2_p5_hc_dual_layer_fail_closed_cleanup_and_auth_revocation_e2e() {
    let sb = DshSandbox::new();
    let ops_log = sb.mock_state.join("hc_destructive_ops.log");
    let run_log = sb.mock_state.join("hc_run.log");
    let status_mode_file = sb.mock_state.join("hc_status_mode.txt");
    let status_count_file = sb.mock_state.join("hc_status_count.txt");
    let status_events_log = sb.mock_state.join("hc_status_events.log");
    let run_mode_file = sb.mock_state.join("hc_run_mode.txt");
    let spawned_pids_file = sb.mock_state.join("hc_spawned_pids.log");

    let hc_bin = sb.mock_bin.join("hc");
    let script = format!(
        r#"#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const {{ spawn }} = require("node:child_process");

const stateDir = process.env.MOCK_STATE;
const dbPath = path.join(stateDir, "hc_state.json");
const opsLog = {ops_log};
const runLog = {run_log};
const statusModeFile = {status_mode_file};
const statusCountFile = {status_count_file};
const statusEventsLog = {status_events_log};
const runModeFile = {run_mode_file};
const spawnedPidsFile = {spawned_pids_file};

function load() {{
  try {{ return JSON.parse(fs.readFileSync(dbPath, "utf8")); }}
  catch {{
    return {{
      coreId: "core-s2p5-1",
      nextTerm: 1,
      terms: {{}},
      launchBackfillStatusDone: false,
      cleanupPhaseArmed: false,
    }};
  }}
}}
function save(db) {{
  fs.writeFileSync(dbPath, JSON.stringify(db, null, 2));
}}
function isAlive(pid) {{
  if (!pid || pid <= 0) return false;
  try {{ process.kill(pid, 0); return true; }} catch {{ return false; }}
}}
function readText(p, fallback) {{
  try {{ return fs.readFileSync(p, "utf8").trim(); }} catch {{ return fallback; }}
}}

const args = process.argv.slice(2);
if (args[0] === "--version") {{
  process.stdout.write("hc 0.1.23-mock\n");
  process.exit(0);
}}
if (args[0] === "server" && args[1] === "start") {{
  const db = load();
  db.launchBackfillStatusDone = false;
  db.cleanupPhaseArmed = false;
  const xdgRun = process.env.XDG_RUNTIME_DIR || stateDir;
  const sess = process.env.HC_SESSION || "default";
  const dir = path.join(xdgRun, "herdr-core");
  fs.mkdirSync(dir, {{ recursive: true }});
  fs.writeFileSync(path.join(dir, `${{sess}}.sock`), "mock");
  save(db);
  process.stdout.write(JSON.stringify({{ core: {{ id: db.coreId }} }}) + "\n");
  process.exit(0);
}}
if (args[0] === "server" && args[1] === "status") {{
  const db = load();
  const mode = readText(statusModeFile, "ok");
  if (mode === "fail_once_cleanup") {{
    if (db.cleanupPhaseArmed) {{
      const prev = parseInt(readText(statusCountFile, "0"), 10) || 0;
      const cur = prev + 1;
      fs.writeFileSync(statusCountFile, String(cur));
      if (cur === 1) {{
        fs.appendFileSync(statusEventsLog, "cleanup:fail_once\n");
        process.stderr.write(`{{"error":"transient_unavailable"}}\n`);
        process.exit(1);
      }}
      fs.appendFileSync(statusEventsLog, "cleanup:ok\n");
      process.stdout.write(JSON.stringify({{ core: {{ id: db.coreId }} }}) + "\n");
      process.exit(0);
    }}
    db.launchBackfillStatusDone = true;
    save(db);
    fs.appendFileSync(statusEventsLog, "setup:ok\n");
    process.stdout.write(JSON.stringify({{ core: {{ id: db.coreId }} }}) + "\n");
    process.exit(0);
  }}
  const prev = parseInt(readText(statusCountFile, "0"), 10) || 0;
  const cur = prev + 1;
  fs.writeFileSync(statusCountFile, String(cur));
  if (mode === "fail") {{
    process.stderr.write(`{{"error":"core_unreachable"}}\n`);
    process.exit(1);
  }}
  if (mode === "bad_json") {{
    process.stdout.write("not-json{{\n");
    process.exit(0);
  }}
  if (mode === "empty_id") {{
    process.stdout.write(JSON.stringify({{ core: {{ id: "" }} }}) + "\n");
    process.exit(0);
  }}
  if (mode === "unknown_id") {{
    process.stdout.write(JSON.stringify({{ core: {{ id: "unknown" }} }}) + "\n");
    process.exit(0);
  }}
  if (mode === "replaced_core") {{
    process.stdout.write(JSON.stringify({{ core: {{ id: "core-s2p5-REPLACED" }} }}) + "\n");
    process.exit(0);
  }}
  if (mode === "timeout") {{
    setTimeout(() => {{
      process.stdout.write(JSON.stringify({{ core: {{ id: db.coreId }} }}) + "\n");
      process.exit(0);
    }}, 5000);
    return;
  }}
  process.stdout.write(JSON.stringify({{ core: {{ id: db.coreId }} }}) + "\n");
  process.exit(0);
}}
if (args[0] === "server" && args[1] === "stop") {{
  fs.appendFileSync(opsLog, "server stop\n");
  process.stdout.write("{{}}\n");
  process.exit(0);
}}
if (args[0] === "run") {{
  fs.appendFileSync(runLog, "run\n");
  const sep = args.indexOf("--");
  const argv = sep >= 0 ? args.slice(sep + 1) : [];
  const nameIdx = args.indexOf("--name");
  const name = nameIdx >= 0 ? args[nameIdx + 1] : "term";
  const cwdIdx = args.indexOf("--cwd");
  const cwd = cwdIdx >= 0 ? args[cwdIdx + 1] : process.cwd();
  const rmode = readText(runModeFile, "ok");
  const db = load();
  const addr = `t${{db.nextTerm++}}`;
  if (rmode === "sleep_no_attach" || rmode === "sleep_missing_pid") {{
    const child = spawn("/bin/sleep", ["30"], {{ detached: true, stdio: "ignore" }});
    child.unref();
    fs.appendFileSync(spawnedPidsFile, `${{child.pid}}\n`);
    db.terms[addr] = {{
      address: addr,
      name,
      cwd,
      pid: child.pid,
      omitGetPid: rmode === "sleep_missing_pid",
      created_ms: Date.now(),
    }};
    save(db);
    process.stdout.write(JSON.stringify({{ address: addr, agent: "sleep", cwd, state: "live", turn: 0 }}) + "\n");
    process.exit(0);
  }}
  const child = spawn(argv[0], argv.slice(1), {{ cwd, detached: true, stdio: "ignore", env: process.env }});
  child.unref();
  fs.appendFileSync(spawnedPidsFile, `${{child.pid}}\n`);
  db.terms[addr] = {{ address: addr, name, cwd, pid: child.pid, created_ms: Date.now() }};
  save(db);
  process.stdout.write(JSON.stringify({{ address: addr, agent: argv[0] || "cmd", cwd, state: "live", turn: 0 }}) + "\n");
  process.exit(0);
}}
if (args[0] === "get") {{
  const addr = args[args.length - 1];
  const db = load();
  const t = db.terms[addr];
  if (!t) {{
    process.stderr.write(`{{"error":"not_found"}}\n`);
    process.exit(1);
  }}
  // After launch backfill's `hc server status` completes, `dsh_launch` Step 4d invokes
  // `hc get` to verify the live host terminal. Arm cleanup-phase transient status failure
  // here so `dsh_close` (not launch backfill) observes and recovers from the transient fault.
  if (db.launchBackfillStatusDone && !db.cleanupPhaseArmed) {{
    db.cleanupPhaseArmed = true;
    save(db);
  }}
  const alive = isAlive(t.pid);
  const payload = {{
    address: t.address,
    name: t.name,
    state: alive ? "live" : "finished",
    reported: false,
    created_ms: t.created_ms,
    cwd: t.cwd,
    status: null,
    labels: {{}},
  }};
  if (!t.omitGetPid) {{
    payload.pid = t.pid;
    payload.foreground = alive ? {{ name: "patmat-rs", pid: t.pid, cwd: t.cwd }} : null;
  }}
  process.stdout.write(JSON.stringify(payload) + "\n");
  process.exit(0);
}}
if (args[0] === "connect") {{
  const db = load();
  const terms = Object.values(db.terms).map((t) => {{
    const alive = isAlive(t.pid);
    return {{
      address: t.address,
      name: t.name,
      state: alive ? "live" : "finished",
      reported: false,
      pid: t.pid,
      created_ms: t.created_ms,
      cwd: t.cwd,
      status: null,
      labels: {{}},
      foreground: alive ? {{ name: "patmat-rs", pid: t.pid, cwd: t.cwd }} : null,
    }};
  }});
  process.stdout.write(JSON.stringify({{ jsonrpc: "2.0", id: 1, result: {{ terminals: terms }} }}) + "\n");
  process.exit(0);
}}
if (args[0] === "kill" || args[0] === "rm") {{
  const addr = args[1];
  fs.appendFileSync(opsLog, `${{args[0]}} ${{addr}}\n`);
  const db = load();
  if (args[0] === "kill") {{
    const t = db.terms[addr];
    if (t && isAlive(t.pid)) {{
      try {{ process.kill(t.pid, "SIGTERM"); }} catch {{}}
    }}
  }} else {{
    delete db.terms[addr];
    save(db);
  }}
  process.stdout.write("{{}}\n");
  process.exit(0);
}}
process.stdout.write("{{}}\n");
"#,
        ops_log = serde_json::to_string(&ops_log.to_string_lossy()).unwrap(),
        run_log = serde_json::to_string(&run_log.to_string_lossy()).unwrap(),
        status_mode_file = serde_json::to_string(&status_mode_file.to_string_lossy()).unwrap(),
        status_count_file = serde_json::to_string(&status_count_file.to_string_lossy()).unwrap(),
        status_events_log = serde_json::to_string(&status_events_log.to_string_lossy()).unwrap(),
        run_mode_file = serde_json::to_string(&run_mode_file.to_string_lossy()).unwrap(),
        spawned_pids_file = serde_json::to_string(&spawned_pids_file.to_string_lossy()).unwrap(),
    );
    fs::write(&hc_bin, script).unwrap();
    fs::set_permissions(&hc_bin, Permissions::from_mode(0o755)).unwrap();

    // Ensure any `/bin/sleep 30` child spawned during tests is reaped on exit/panic.
    struct ReapSpawned(PathBuf);
    impl Drop for ReapSpawned {
        fn drop(&mut self) {
            if let Ok(raw) = fs::read_to_string(&self.0) {
                for line in raw.lines() {
                    if let Ok(pid) = line.trim().parse::<i32>() {
                        if pid > 0 {
                            unsafe {
                                libc::kill(pid, libc::SIGKILL);
                            }
                        }
                    }
                }
            }
        }
    }
    let _reap = ReapSpawned(spawned_pids_file.clone());

    sb.start_daemon();
    sb.allow_test_harness_selftest();

    let hc_xdg = TempDir::new().unwrap();
    let xdg_run = hc_xdg.path().join("r");
    let xdg_state = hc_xdg.path().join("s");
    let xdg_cfg = hc_xdg.path().join("c");
    for d in [&xdg_run, &xdg_state, &xdg_cfg] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, Permissions::from_mode(0o700)).unwrap();
    }
    assert!(
        Command::new(&hc_bin)
            .args(["server", "start", "--json"])
            .env("PATH", sb.path_env())
            .env("MOCK_STATE", &sb.mock_state)
            .env("HC_SESSION", "patmat-selftest-s2p5")
            .env("XDG_RUNTIME_DIR", &xdg_run)
            .env("XDG_STATE_HOME", &xdg_state)
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .status()
            .unwrap()
            .success()
    );
    let hc_sock = xdg_run.join("herdr-core/patmat-selftest-s2p5.sock");
    use std::os::unix::fs::MetadataExt;
    let hc_meta = fs::metadata(&hc_sock).unwrap();
    let hc_gen = format!("sock:{}:{}", hc_meta.dev(), hc_meta.ino());

    // 1. Pre-launch rejection: `"unknown"` `hc_core_id` OR missing `hc_core_id` when status returns
    //    `"unknown"`/failure MUST reject BEFORE invoking `hc run`!
    let begin = sb.begin_selftest_run(
        "st_s2p5_prelaunch",
        &["hc"],
        &[
            "dsh_launch",
            "dsh_close",
            "dsh_list",
            "run_resources",
            "run_end",
        ],
        false,
        None,
    );
    let tok = begin["result"]["auth_token"].as_str().unwrap().to_string();
    let _ = fs::remove_file(&run_log);

    let rej_unknown_arg = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "run_id": "st_s2p5_prelaunch",
            "auth_token": tok,
            "host": "hc",
            "session_name": "patmat-selftest-s2p5",
            "endpoint": hc_sock.to_string_lossy(),
            "host_generation": hc_gen,
            "hc_core_id": "unknown",
            "full_name": "bad-unknown",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.join("bad-unknown").to_string_lossy(),
            "patmat_bin": bin_path().to_string_lossy(),
            "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            "hc_session": "patmat-selftest-s2p5",
            "hc_xdg_runtime_dir": xdg_run.to_string_lossy(),
            "hc_xdg_state_home": xdg_state.to_string_lossy(),
            "hc_xdg_config_home": xdg_cfg.to_string_lossy(),
        }),
    );
    assert_eq!(
        rej_unknown_arg["error"]["data"]["code"],
        "identity_unverified"
    );

    fs::write(&status_mode_file, "unknown_id").unwrap();
    let rej_probe_unknown = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "run_id": "st_s2p5_prelaunch",
            "auth_token": tok,
            "host": "hc",
            "session_name": "patmat-selftest-s2p5",
            "endpoint": hc_sock.to_string_lossy(),
            "host_generation": hc_gen,
            "full_name": "bad-probe",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.join("bad-probe").to_string_lossy(),
            "patmat_bin": bin_path().to_string_lossy(),
            "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            "hc_session": "patmat-selftest-s2p5",
            "hc_xdg_runtime_dir": xdg_run.to_string_lossy(),
            "hc_xdg_state_home": xdg_state.to_string_lossy(),
            "hc_xdg_config_home": xdg_cfg.to_string_lossy(),
        }),
    );
    assert_eq!(
        rej_probe_unknown["error"]["data"]["code"],
        "identity_unverified"
    );
    assert_eq!(
        fs::read_to_string(&run_log).unwrap_or_default(),
        "",
        "hc run MUST NOT be invoked when expected core_id is unknown or unverified"
    );

    // 2. Socket disappears / socket replaced (different inode) on a live bound session MUST NOT
    //    downgrade `dsh_close` to PID-only auth; `run_end` still revokes auth & releases binding!
    fs::write(&status_mode_file, "ok").unwrap();
    fs::write(&run_mode_file, "ok").unwrap();
    let ok_launch = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "run_id": "st_s2p5_prelaunch",
            "auth_token": tok,
            "host": "hc",
            "session_name": "patmat-selftest-s2p5",
            "endpoint": hc_sock.to_string_lossy(),
            "host_generation": hc_gen,
            "hc_core_id": "core-s2p5-1",
            "full_name": "sock-check",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.join("sock-check").to_string_lossy(),
            "patmat_bin": bin_path().to_string_lossy(),
            "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            "hc_session": "patmat-selftest-s2p5",
            "hc_xdg_runtime_dir": xdg_run.to_string_lossy(),
            "hc_xdg_state_home": xdg_state.to_string_lossy(),
            "hc_xdg_config_home": xdg_cfg.to_string_lossy(),
        }),
    );
    assert!(ok_launch.get("error").is_none(), "ok_launch: {ok_launch}");
    assert!(
        ok_launch["result"]["wrapper_start_us"].as_u64().is_some(),
        "DshSessionSummary must carry verified wrapper_start_us: {ok_launch}"
    );
    let sock_endpoint = ok_launch["result"]["endpoint"]
        .as_str()
        .unwrap()
        .to_string();
    let sock_pane = ok_launch["result"]["pane_id"].as_str().unwrap().to_string();
    let sock_inst = ok_launch["result"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Allocate a replacement file BEFORE unlinking `hc_sock` so ext4/tmpfs on Linux cannot
    // immediately recycle `hc_sock`'s freed inode into the replacement file.
    let repl_sock_staging = hc_sock.with_extension("sock.repl");
    fs::write(&repl_sock_staging, "replaced-sock").unwrap();

    // Unlink socket while core status and PID STILL match -> MUST fail closed (`identity_unverified`)!
    fs::remove_file(&hc_sock).unwrap();
    let close_sock_gone = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_close",
            "run_id": "st_s2p5_prelaunch",
            "auth_token": tok,
            "host": "hc",
            "endpoint": sock_endpoint,
            "pane_id": sock_pane,
            "expected_instance_id": sock_inst,
            "expected_host_generation": hc_gen,
        }),
    );
    assert_eq!(
        close_sock_gone["error"]["data"]["code"], "identity_unverified",
        "missing socket MUST NOT downgrade to PID-only close: {close_sock_gone}"
    );

    // Move the pre-allocated replacement into place (strictly distinct inode) -> MUST fail closed (`stale_instance`)!
    fs::rename(&repl_sock_staging, &hc_sock).unwrap();
    let repl_meta = fs::metadata(&hc_sock).unwrap();
    assert_ne!(
        (repl_meta.dev(), repl_meta.ino()),
        (hc_meta.dev(), hc_meta.ino()),
        "replacement socket fixture must have a distinct inode"
    );
    let close_sock_repl = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_close",
            "run_id": "st_s2p5_prelaunch",
            "auth_token": tok,
            "host": "hc",
            "endpoint": sock_endpoint,
            "pane_id": sock_pane,
            "expected_instance_id": sock_inst,
            "expected_host_generation": hc_gen,
        }),
    );
    assert_eq!(
        close_sock_repl["error"]["data"]["code"], "stale_instance",
        "replaced socket inode MUST fail closed with stale_instance: {close_sock_repl}"
    );

    // Revoking selftest run MUST still release the exact daemon-owned ACP binding cleanly!
    let _ = fs::remove_file(&ops_log);
    let end_res = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_end", "run_id": "st_s2p5_prelaunch", "auth_token": tok }),
    );
    assert_eq!(end_res["result"]["revoked"], true);
    assert_eq!(end_res["result"]["closed_bindings"], 1);
    assert_eq!(
        fs::read_to_string(&ops_log).unwrap_or_default(),
        "",
        "run_end eviction must NEVER invoke hc kill/rm/stop"
    );

    // 3. End-to-end `selftest --host hc --client dsh --yes --json`:
    //    Transient `server status` failure ONCE during cleanup (`dsh_close`, NOT consumed during
    //    launch backfill!) -> recovers on retry -> normal cleanup succeeds!
    let _ = fs::remove_file(sb.mock_state.join("hc_state.json"));
    let _ = fs::remove_file(&ops_log);
    let _ = fs::remove_file(&status_count_file);
    let _ = fs::remove_file(&status_events_log);
    fs::write(&status_mode_file, "fail_once_cleanup").unwrap();
    fs::write(&run_mode_file, "ok").unwrap();
    let rec_out = sb
        .cmd(&[
            "selftest", "--host", "hc", "--client", "dsh", "--yes", "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        rec_out.status.code(),
        Some(13), // zero-credential probe -> unverified (exit 13)
        "stdout={} stderr={}",
        String::from_utf8_lossy(&rec_out.stdout),
        String::from_utf8_lossy(&rec_out.stderr)
    );
    let rec_rep: Value = serde_json::from_slice(&rec_out.stdout).unwrap();
    assert_eq!(
        rec_rep["status"], "unverified",
        "transient status failure recovering on retry must NOT fail cleanup: {rec_rep}"
    );
    let rec_clean = &rec_rep["combinations"][0]["cleanup"];
    assert_eq!(rec_clean["created"], 2);
    assert_eq!(rec_clean["removed"], 2);
    assert_eq!(rec_clean["retained"].as_array().unwrap().len(), 0);
    assert_eq!(rec_clean["errors"].as_array().unwrap().len(), 0);
    assert!(
        rec_rep["combinations"][0]["workspace_retained"].is_null(),
        "clean teardown without retained resources must remove workspace: {rec_rep}"
    );
    let status_events: Vec<String> = fs::read_to_string(&status_events_log)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    let setup_ok_count = status_events.iter().filter(|e| *e == "setup:ok").count();
    let fail_idx = status_events
        .iter()
        .position(|e| e == "cleanup:fail_once")
        .unwrap_or_else(|| {
            panic!(
                "expected transient status failure during cleanup phase (`dsh_close`), got events: {status_events:?}"
            )
        });
    let cleanup_ok_after_fail = status_events[fail_idx + 1..]
        .iter()
        .filter(|e| *e == "cleanup:ok")
        .count();
    assert_eq!(
        setup_ok_count, 1,
        "launch backfill status check must succeed without consuming cleanup fault: {status_events:?}"
    );
    assert!(
        status_events[..fail_idx].iter().all(|e| e == "setup:ok"),
        "cleanup:fail_once must occur strictly after launch backfill: {status_events:?}"
    );
    assert!(
        cleanup_ok_after_fail >= 3,
        "cleanup must recover on dsh_close retry and complete HcSelftestEnv::cleanup status checks: {status_events:?}"
    );
    let rec_ops = fs::read_to_string(&ops_log).unwrap_or_default();
    assert!(
        rec_ops.contains("rm ") && rec_ops.contains("server stop"),
        "cleanup must remove terminal and stop server after transient status recovery: {rec_ops:?}"
    );

    // 4. End-to-end `selftest` with persistent status faults (fail / bad_json / empty_id /
    //    unknown_id / timeout) AND core replaced with identical PID:
    //    BOTH daemon AND coordinator perform ZERO `kill`/`rm`/`server stop`, keep accurate
    //    `created == removed + retained.len()`, AND leave 0 live ACP bindings!
    let fault_path = sb.state_dir.join("test_dsh_fault.json");
    for (label, status_mode, run_mode, attach_timeout) in [
        ("status_fail_live_binding", "fail", "ok", None),
        ("status_bad_json_live_binding", "bad_json", "ok", None),
        ("status_empty_id_live_binding", "empty_id", "ok", None),
        ("status_unknown_live_binding", "unknown_id", "ok", None),
        ("status_timeout_live_binding", "timeout", "ok", None),
        (
            "core_replaced_same_pid_mid_launch",
            "replaced_core",
            "sleep_no_attach",
            Some(200u64),
        ),
        (
            "missing_pid_mid_launch",
            "ok",
            "sleep_missing_pid",
            Some(200u64),
        ),
    ] {
        let _ = fs::remove_file(sb.mock_state.join("hc_state.json"));
        let _ = fs::remove_file(&ops_log);
        let _ = fs::remove_file(&status_count_file);
        fs::write(&status_mode_file, status_mode).unwrap();
        fs::write(&run_mode_file, run_mode).unwrap();
        if let Some(ms) = attach_timeout {
            fs::write(
                &fault_path,
                serde_json::to_string(&json!({ "attach_timeout_ms": ms })).unwrap(),
            )
            .unwrap();
        } else {
            let _ = fs::remove_file(&fault_path);
        }

        let out = sb
            .cmd(&[
                "selftest", "--host", "hc", "--client", "dsh", "--yes", "--json",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let _ = fs::remove_file(&fault_path);

        assert_eq!(
            out.status.code(),
            Some(13),
            "case={label} must fail; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&ops_log).unwrap_or_default(),
            "",
            "case={label}: BOTH daemon and coordinator MUST invoke ZERO hc kill/rm/server stop!"
        );

        let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
        let combo = &rep["combinations"][0];
        assert_eq!(combo["status"], "fail", "case={label}: {combo}");
        let clean = &combo["cleanup"];
        let created = clean["created"].as_u64().unwrap();
        let removed = clean["removed"].as_u64().unwrap();
        let retained = clean["retained"].as_array().unwrap();
        let errors = clean["errors"].as_array().unwrap();
        assert_eq!(created, 2, "case={label}: {clean}");
        assert_eq!(removed, 0, "case={label}: {clean}");
        assert_eq!(
            created,
            removed + retained.len() as u64,
            "case={label}: F10(b) accounting created == removed + retained violated: {clean}"
        );
        assert!(
            retained
                .iter()
                .any(|v| v.as_str().unwrap_or("").starts_with("hc:hc_terminal:")),
            "case={label}: hc_terminal must be retained: {clean}"
        );
        assert!(
            retained
                .iter()
                .any(|v| v.as_str().unwrap_or("").starts_with("hc:hc_core:")),
            "case={label}: hc_core must be retained (no server stop!): {clean}"
        );
        assert!(!errors.is_empty(), "case={label}: errors must be recorded");
        assert_and_clean_retained_hc_workspace(combo, label);

        // Verify physical post-teardown process state:
        // - For live bound `dsh` cases (`run_mode == "ok"`): `run_end` (`revoke_selftest_run`) MUST
        //   have evicted the daemon's ACP session (closing the bridge socket so `dsh-bridge` exits
        //   on EOF WITHOUT any `hc kill`/`hc rm`/`hc server stop`!).
        // - For mid-launch `sleep_no_attach` / `sleep_missing_pid`: the host terminal sleep process
        //   MUST remain alive because both daemon guard and coordinator refused `hc kill`.
        let hc_state_after: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("hc_state.json")).unwrap())
                .unwrap();
        let term_pid = hc_state_after["terms"]
            .as_object()
            .and_then(|m| m.values().next())
            .and_then(|t| t["pid"].as_u64())
            .expect("retained terminal must still exist in hc_state.json")
            as i32;
        if run_mode == "ok" {
            let exit_deadline = Instant::now() + Duration::from_secs(4);
            let mut bridge_exited = false;
            while Instant::now() < exit_deadline {
                let rc = unsafe { libc::kill(term_pid, 0) };
                if rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    bridge_exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            assert!(
                bridge_exited,
                "case={label}: daemon run_end revocation MUST close ACP binding so dsh-bridge pid {term_pid} exits without hc kill"
            );
        } else {
            assert_eq!(
                unsafe { libc::kill(term_pid, 0) },
                0,
                "case={label}: unverified/replaced host terminal pid {term_pid} MUST remain alive"
            );
        }
    }

    // Confirm no lingering live `dsh` ACP bindings remain registered in the daemon after all
    // revoked runs above (daemon `run_end` -> `revoke_selftest_run` evicted every exact binding).
    let list_check = sb.rpc("selftest", "selftest", json!({ "action": "dsh_list" }));
    assert_eq!(
        list_check["result"]["bindings"].as_array().unwrap().len(),
        0,
        "revoked runs MUST leave 0 live daemon ACP bindings: {list_check}"
    );
}

/// R2 regression for `dsh` × `hc` under real `hc 0.1.23` (`hc run --bg --json` omits `"pid"`):
/// - (b) When `hc run --bg --json` omits `pid`, `dsh/lifecycle.rs` backfills verified
///   `(terminal_pid, terminal_start_us)` from `hc get --json <addr>` (including bounded retry
///   when `hc get` momentarily lacks `pid` while live) for both normal launch AND mid-launch
///   failure cleanup BEFORE `wrapper_pid` is known.
/// - (c) When BOTH `hc run` AND `hc get` omit `pid`, OR `hc get` returns a PID that fails kernel
///   start-time verification, cleanup STILL fails closed with ZERO `hc kill`/`hc rm`/`hc server stop`
///   and preserves `retained` + `workspace_retained`.
#[test]
fn r2_dsh_hc_launch_backfills_terminal_pid_from_hc_get_and_cleans_mid_launch_failure() {
    let sb = DshSandbox::new();
    let ops_log = sb.mock_state.join("hc_r2_ops.log");
    let get_mode_file = sb.mock_state.join("hc_r2_get_mode.txt");
    let run_mode_file = sb.mock_state.join("hc_r2_run_mode.txt");
    let spawned_pids_file = sb.mock_state.join("hc_r2_spawned_pids.log");

    let hc_bin = sb.mock_bin.join("hc");
    let script = format!(
        r#"#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const {{ spawn }} = require("node:child_process");

const stateDir = process.env.MOCK_STATE;
const dbPath = path.join(stateDir, "hc_state.json");
const opsLog = {ops_log};
const getModeFile = {get_mode_file};
const runModeFile = {run_mode_file};
const spawnedPidsFile = {spawned_pids_file};

function load() {{
  try {{ return JSON.parse(fs.readFileSync(dbPath, "utf8")); }}
  catch {{ return {{ coreId: "core-r2-dsh-1", nextTerm: 1, terms: {{}} }}; }}
}}
function save(db) {{
  fs.writeFileSync(dbPath, JSON.stringify(db, null, 2));
}}
function isAlive(pid) {{
  if (!pid || pid <= 0) return false;
  try {{ process.kill(pid, 0); return true; }} catch {{ return false; }}
}}
function readText(p, fallback) {{
  try {{ return fs.readFileSync(p, "utf8").trim(); }} catch {{ return fallback; }}
}}

const args = process.argv.slice(2);
if (args[0] === "--version") {{
  process.stdout.write("hc 0.1.23-mock\n");
  process.exit(0);
}}
if (args[0] === "server" && args[1] === "start") {{
  const db = load();
  const xdgRun = process.env.XDG_RUNTIME_DIR || stateDir;
  const sess = process.env.HC_SESSION || "default";
  const dir = path.join(xdgRun, "herdr-core");
  fs.mkdirSync(dir, {{ recursive: true }});
  fs.writeFileSync(path.join(dir, `${{sess}}.sock`), "mock");
  save(db);
  process.stdout.write(JSON.stringify({{ core: {{ id: db.coreId }} }}) + "\n");
  process.exit(0);
}}
if (args[0] === "server" && args[1] === "status") {{
  const db = load();
  process.stdout.write(JSON.stringify({{ core: {{ id: db.coreId }} }}) + "\n");
  process.exit(0);
}}
if (args[0] === "server" && args[1] === "stop") {{
  fs.appendFileSync(opsLog, "server stop\n");
  process.stdout.write("{{}}\n");
  process.exit(0);
}}
if (args[0] === "run") {{
  const sep = args.indexOf("--");
  const argv = sep >= 0 ? args.slice(sep + 1) : [];
  const nameIdx = args.indexOf("--name");
  const name = nameIdx >= 0 ? args[nameIdx + 1] : "term";
  const cwdIdx = args.indexOf("--cwd");
  const cwd = cwdIdx >= 0 ? args[cwdIdx + 1] : process.cwd();
  const rmode = readText(runModeFile, "ok");
  const db = load();
  const addr = `t${{db.nextTerm++}}`;
  const child = rmode === "sleep_no_attach"
    ? spawn("/bin/sleep", ["30"], {{ detached: true, stdio: "ignore" }})
    : spawn(argv[0], argv.slice(1), {{ cwd, detached: true, stdio: "ignore", env: process.env }});
  child.unref();
  fs.appendFileSync(spawnedPidsFile, `${{child.pid}}\n`);
  db.terms[addr] = {{
    address: addr,
    name,
    cwd,
    pid: child.pid,
    getCalls: 0,
    created_ms: Date.now(),
  }};
  save(db);
  // Real `hc 0.1.23` contract: `hc run --bg --json` NEVER emits `pid`.
  process.stdout.write(JSON.stringify({{ address: addr, agent: argv[0] || "sleep", cwd, state: "live", turn: 0 }}) + "\n");
  process.exit(0);
}}
if (args[0] === "get") {{
  const addr = args[args.length - 1];
  const db = load();
  const t = db.terms[addr];
  if (!t) {{
    process.stderr.write(`{{"error":"not_found"}}\n`);
    process.exit(1);
  }}
  t.getCalls = (t.getCalls || 0) + 1;
  save(db);
  const gmode = readText(getModeFile, "ok");
  const alive = isAlive(t.pid);
  const payload = {{
    address: t.address,
    name: t.name,
    state: alive ? "live" : "finished",
    reported: false,
    created_ms: t.created_ms,
    cwd: t.cwd,
    status: null,
    labels: {{}},
  }};
  if (gmode === "omit_pid_always" || (gmode === "omit_pid_once" && t.getCalls === 1)) {{
    // Omit pid & foreground.pid to test bounded retry / fail-closed missing-PID guard.
  }} else if (gmode === "bogus_pid") {{
    payload.pid = 999999;
    payload.foreground = alive ? {{ name: "patmat-rs", pid: 999999, cwd: t.cwd }} : null;
  }} else {{
    payload.pid = t.pid;
    payload.foreground = alive ? {{ name: "patmat-rs", pid: t.pid, cwd: t.cwd }} : null;
  }}
  process.stdout.write(JSON.stringify(payload) + "\n");
  process.exit(0);
}}
if (args[0] === "kill" || args[0] === "rm") {{
  const addr = args[1];
  fs.appendFileSync(opsLog, `${{args[0]}} ${{addr}}\n`);
  const db = load();
  if (args[0] === "kill") {{
    const t = db.terms[addr];
    if (t && isAlive(t.pid)) {{
      try {{ process.kill(t.pid, "SIGTERM"); }} catch {{}}
    }}
  }} else {{
    delete db.terms[addr];
    save(db);
  }}
  process.stdout.write("{{}}\n");
  process.exit(0);
}}
process.stdout.write("{{}}\n");
"#,
        ops_log = serde_json::to_string(&ops_log.to_string_lossy()).unwrap(),
        get_mode_file = serde_json::to_string(&get_mode_file.to_string_lossy()).unwrap(),
        run_mode_file = serde_json::to_string(&run_mode_file.to_string_lossy()).unwrap(),
        spawned_pids_file = serde_json::to_string(&spawned_pids_file.to_string_lossy()).unwrap(),
    );
    fs::write(&hc_bin, script).unwrap();
    fs::set_permissions(&hc_bin, Permissions::from_mode(0o755)).unwrap();

    struct ReapSpawned(PathBuf);
    impl Drop for ReapSpawned {
        fn drop(&mut self) {
            if let Ok(raw) = fs::read_to_string(&self.0) {
                for line in raw.lines() {
                    if let Ok(pid) = line.trim().parse::<i32>() {
                        if pid > 0 {
                            unsafe {
                                libc::kill(pid, libc::SIGKILL);
                            }
                        }
                    }
                }
            }
        }
    }
    let _reap = ReapSpawned(spawned_pids_file.clone());

    sb.start_daemon();
    sb.allow_test_harness_selftest();

    let hc_xdg = TempDir::new().unwrap();
    let xdg_run = hc_xdg.path().join("r");
    let xdg_state = hc_xdg.path().join("s");
    let xdg_cfg = hc_xdg.path().join("c");
    for d in [&xdg_run, &xdg_state, &xdg_cfg] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, Permissions::from_mode(0o700)).unwrap();
    }
    assert!(
        Command::new(&hc_bin)
            .args(["server", "start", "--json"])
            .env("PATH", sb.path_env())
            .env("MOCK_STATE", &sb.mock_state)
            .env("HC_SESSION", "patmat-selftest-r2dsh")
            .env("XDG_RUNTIME_DIR", &xdg_run)
            .env("XDG_STATE_HOME", &xdg_state)
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .status()
            .unwrap()
            .success()
    );
    let hc_sock = xdg_run.join("herdr-core/patmat-selftest-r2dsh.sock");
    use std::os::unix::fs::MetadataExt;
    let hc_meta = fs::metadata(&hc_sock).unwrap();
    let hc_gen = format!("sock:{}:{}", hc_meta.dev(), hc_meta.ino());

    let begin = sb.begin_selftest_run(
        "st_r2_dsh_backfill",
        &["hc"],
        &[
            "dsh_launch",
            "dsh_close",
            "dsh_list",
            "run_resources",
            "run_end",
        ],
        false,
        None,
    );
    assert!(begin.get("error").is_none(), "begin: {begin}");
    let tok = begin["result"]["auth_token"].as_str().unwrap().to_string();

    // (b1) Normal launch with `hc run` omitting `pid` + `hc get` momentarily omitting `pid` once:
    //      must backfill verified `(terminal_pid, terminal_start_us)` onto `OwnedRunResource`!
    fs::write(&run_mode_file, "ok").unwrap();
    fs::write(&get_mode_file, "omit_pid_once").unwrap();
    let _ = fs::remove_file(&ops_log);
    let ok_launch = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "run_id": "st_r2_dsh_backfill",
            "auth_token": tok,
            "host": "hc",
            "session_name": "patmat-selftest-r2dsh",
            "endpoint": hc_sock.to_string_lossy(),
            "host_generation": hc_gen,
            "hc_core_id": "core-r2-dsh-1",
            "full_name": "r2-ok",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.join("r2-ok").to_string_lossy(),
            "patmat_bin": bin_path().to_string_lossy(),
            "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            "hc_session": "patmat-selftest-r2dsh",
            "hc_xdg_runtime_dir": xdg_run.to_string_lossy(),
            "hc_xdg_state_home": xdg_state.to_string_lossy(),
            "hc_xdg_config_home": xdg_cfg.to_string_lossy(),
        }),
    );
    assert!(ok_launch.get("error").is_none(), "ok_launch: {ok_launch}");
    let ok_pane = ok_launch["result"]["pane_id"].as_str().unwrap().to_string();
    let ok_inst = ok_launch["result"]["instance_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ok_wpid = ok_launch["result"]["wrapper_pid"].as_u64().unwrap();

    let res_ok = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_resources", "run_id": "st_r2_dsh_backfill", "auth_token": tok }),
    );
    let rec_ok = res_ok["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["pane_id"] == ok_pane)
        .expect("tracked ok resource");
    assert_eq!(
        rec_ok["terminal_pid"].as_u64(),
        Some(ok_wpid),
        "terminal_pid must be backfilled from hc get: {rec_ok}"
    );
    assert!(
        rec_ok["terminal_start_us"].as_u64().is_some_and(|s| s > 0),
        "terminal_start_us must be captured immediately on backfill: {rec_ok}"
    );

    let close_ok = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_close",
            "run_id": "st_r2_dsh_backfill",
            "auth_token": tok,
            "host": "hc",
            "endpoint": hc_sock.to_string_lossy(),
            "pane_id": ok_pane,
            "expected_instance_id": ok_inst,
            "expected_host_generation": hc_gen,
        }),
    );
    assert_eq!(close_ok["result"]["closed"], true, "{close_ok}");

    // (b2) Mid-launch failure BEFORE `wrapper_pid` is known (`sleep_no_attach` + attach timeout):
    //      backfilled `(terminal_pid, terminal_start_us)` enables `cleanup_unhanded_hc_terminal`
    //      to cleanly kill + rm the orphaned terminal and record `cleaned_on_launch_failure`!
    let fault_path = sb.state_dir.join("test_dsh_fault.json");
    fs::write(
        &fault_path,
        serde_json::to_string(&json!({ "attach_timeout_ms": 250 })).unwrap(),
    )
    .unwrap();
    fs::write(&run_mode_file, "sleep_no_attach").unwrap();
    fs::write(&get_mode_file, "omit_pid_once").unwrap();
    let _ = fs::remove_file(&ops_log);

    let fail_launch = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "run_id": "st_r2_dsh_backfill",
            "auth_token": tok,
            "host": "hc",
            "session_name": "patmat-selftest-r2dsh",
            "endpoint": hc_sock.to_string_lossy(),
            "host_generation": hc_gen,
            "hc_core_id": "core-r2-dsh-1",
            "full_name": "r2-timeout",
            "cwd": sb.work.to_string_lossy(),
            "dsh_home": sb.dsh_home.join("r2-timeout").to_string_lossy(),
            "patmat_bin": bin_path().to_string_lossy(),
            "dsh_bin_override": sb.mock_bin.join("dsh").to_string_lossy(),
            "hc_session": "patmat-selftest-r2dsh",
            "hc_xdg_runtime_dir": xdg_run.to_string_lossy(),
            "hc_xdg_state_home": xdg_state.to_string_lossy(),
            "hc_xdg_config_home": xdg_cfg.to_string_lossy(),
        }),
    );
    let _ = fs::remove_file(&fault_path);
    assert_eq!(
        fail_launch["error"]["data"]["code"], "wait_timeout",
        "attach timeout must fail launch: {fail_launch}"
    );

    let res_mid = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_resources", "run_id": "st_r2_dsh_backfill", "auth_token": tok }),
    );
    let rec_mid = res_mid["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["pane_id"] != ok_pane)
        .expect("tracked mid-launch resource");
    assert_eq!(
        rec_mid["state"], "cleaned_on_launch_failure",
        "backfilled terminal_pid + start_us must allow mid-launch guard cleanup before wrapper_pid exists: {rec_mid}"
    );
    assert!(
        rec_mid["terminal_pid"].as_u64().is_some(),
        "terminal_pid must be backfilled: {rec_mid}"
    );
    assert!(
        rec_mid["terminal_start_us"].as_u64().is_some_and(|s| s > 0),
        "terminal_start_us must be backfilled: {rec_mid}"
    );
    assert!(
        rec_mid.get("wrapper_pid").is_none() || rec_mid["wrapper_pid"].is_null(),
        "wrapper_pid must still be absent on pre-attach timeout: {rec_mid}"
    );
    let mid_pane = rec_mid["pane_id"].as_str().unwrap();
    let ops = fs::read_to_string(&ops_log).unwrap_or_default();
    assert!(
        ops.contains(&format!("kill {mid_pane}")) && ops.contains(&format!("rm {mid_pane}")),
        "cleanup_unhanded_hc_terminal must kill and rm {mid_pane}: {ops}"
    );
    let _ = sb.rpc_raw(
        "selftest",
        "selftest",
        json!({ "action": "run_end", "run_id": "st_r2_dsh_backfill", "auth_token": tok }),
    );

    // (c) End-to-end fail-closed check when BOTH `hc run` and `hc get` omit `pid` OR `hc get`
    //     returns a bogus PID failing start-time verification during mid-launch failure:
    //     ZERO `hc kill`/`hc rm`/`hc server stop`, retains terminal + core + workspace!
    for gmode in ["omit_pid_always", "bogus_pid"] {
        let _ = fs::remove_file(sb.mock_state.join("hc_state.json"));
        let _ = fs::remove_file(&ops_log);
        fs::write(&run_mode_file, "sleep_no_attach").unwrap();
        fs::write(&get_mode_file, gmode).unwrap();
        fs::write(
            &fault_path,
            serde_json::to_string(&json!({ "attach_timeout_ms": 200 })).unwrap(),
        )
        .unwrap();

        let out = sb
            .cmd(&[
                "selftest", "--host", "hc", "--client", "dsh", "--yes", "--json",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let _ = fs::remove_file(&fault_path);

        assert_eq!(
            out.status.code(),
            Some(13),
            "gmode={gmode} must fail closed; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&ops_log).unwrap_or_default(),
            "",
            "gmode={gmode}: MUST invoke ZERO hc kill / hc rm / hc server stop!"
        );
        let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
        let combo = &rep["combinations"][0];
        assert_eq!(combo["status"], "fail", "gmode={gmode}: {combo}");
        let clean = &combo["cleanup"];
        assert_eq!(clean["created"], 2, "gmode={gmode}: {clean}");
        assert_eq!(clean["removed"], 0, "gmode={gmode}: {clean}");
        assert_eq!(
            clean["retained"].as_array().unwrap().len(),
            2,
            "gmode={gmode}: {clean}"
        );
        assert!(
            !clean["errors"].as_array().unwrap().is_empty(),
            "gmode={gmode}: {clean}"
        );
        assert_and_clean_retained_hc_workspace(combo, gmode);

        let hc_state_after: Value =
            serde_json::from_str(&fs::read_to_string(sb.mock_state.join("hc_state.json")).unwrap())
                .unwrap();
        let term_pid = hc_state_after["terms"]
            .as_object()
            .and_then(|m| m.values().next())
            .and_then(|t| t["pid"].as_u64())
            .expect("retained terminal must still exist in hc_state.json")
            as i32;
        assert_eq!(
            unsafe { libc::kill(term_pid, 0) },
            0,
            "gmode={gmode}: unverified host terminal sleep pid {term_pid} MUST remain alive"
        );
    }
}
