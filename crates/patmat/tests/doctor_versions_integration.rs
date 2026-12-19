//! End-to-end integration tests for Batch 2 Track E:
//! - F14: Static Phase 1 tested-version baseline table & version-change warnings in `doctor`
//!   (exact match, newer, older, prerelease `0.2.2-rc.5`, unparseable/uninstalled, blocked/deferred
//!   honesty, `Herdr.app` GUI vs `hc` backend split, `dsh` ACP vs ordinary spawn split, non-blocking
//!   behavior, zero paid model calls, and CLI vs formal stdio MCP parity).
//! - P2 Risk #1: Identity diagnostics separate "pane located" from "trusted `incarnation` verified"
//!   (never reporting full Identity PASS without a verifiable incarnation).
//! - P2 Risk #2: Daemon SQLite query failures return `fail` with diagnostic details (never swallowed
//!   into 0 rows / "no unconfirmed deliveries").

#![cfg(feature = "test-support")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread;

use patmat_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

const POINTER_TEXT: &str = "## pat&mat\n\nInside herdr or the Herdr app (`HERDR_ENV=1` or `HC_TERMINAL_ID` set), post your card on receiving a task: `patmat card --name \"<topic, <=12 cols>\" --role \"<what you own>\" --doing \"<current task>\"` (update `--doing` on task switch; use the user's language, key point in first ~20 cols). For multi-agent work, `patmat`/`pat&mat` requests, or `[pat&mat` messages, use the `pat-mat` skill (or `patmat help`).";

struct VersionSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
}

impl VersionSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pmver-")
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
        for d in [&bin_dir, &home_dir, &mock_state, &state_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let socket_path = sock_dir.path().join("d.sock");
        Self {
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
        let mut dirs = vec![self.bin_dir.display().to_string()];
        if let Some(jq_dir) = Command::new("which")
            .arg("jq")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| {
                Path::new(s.trim())
                    .parent()
                    .map(|p| p.display().to_string())
            })
            .filter(|d| !dirs.contains(d))
        {
            dirs.push(jq_dir);
        }
        for d in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            let s = d.to_string();
            if !dirs.contains(&s) {
                dirs.push(s);
            }
        }
        dirs.join(":")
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

    /// Seed clean install-layer files so `doctor` only reports non-blocking warnings unless
    /// a test intentionally injects a failure.
    fn seed_passing_install_layer(&self, clis: &[&str]) {
        // Put a single `patmat` shim stub on PATH matching binary VERSION.
        write_exec(
            &self.bin_dir.join("patmat"),
            "#!/usr/bin/env bash\nVERSION=\"0.1.0\"\nexit 0\n",
        );

        // herdr sidebar config
        let herdr_cfg_dir = self.home_dir.join(".config/herdr");
        fs::create_dir_all(&herdr_cfg_dir).unwrap();
        fs::write(
            herdr_cfg_dir.join("config.toml"),
            "[ui.sidebar.agents]\nrows = [[\"state_icon\", \"$short\", \"$role\", \"$doing\"]]\n",
        )
        .unwrap();

        // Per-CLI skills, card pointers, agy allow rule, and codex MCP config.
        for &cli in clis {
            let (skills_rel, instr_rel) = match cli {
                "claude" => (".claude/skills", ".claude/CLAUDE.md"),
                "codex" => (".agents/skills", ".codex/AGENTS.md"),
                "grok" => (".grok/skills", ".grok/AGENTS.md"),
                "agy" => (".agents/skills", ".gemini/config/AGENTS.md"),
                _ => continue,
            };
            let skill_dir = self.home_dir.join(skills_rel).join("pat-mat");
            fs::create_dir_all(&skill_dir).unwrap();
            fs::write(skill_dir.join("SKILL.md"), "# pat-mat\n").unwrap();

            let instr_path = self.home_dir.join(instr_rel);
            if let Some(parent) = instr_path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&instr_path, format!("{POINTER_TEXT}\n")).unwrap();

            if cli == "agy" {
                let agy_dir = self.home_dir.join(".gemini/antigravity-cli");
                fs::create_dir_all(&agy_dir).unwrap();
                fs::write(
                    agy_dir.join("settings.json"),
                    r#"{"permissions":{"allow":["command(patmat)"]}}"#,
                )
                .unwrap();
            }
            if cli == "codex" {
                let cx_dir = self.home_dir.join(".codex");
                fs::create_dir_all(&cx_dir).unwrap();
                fs::write(
                    cx_dir.join("config.toml"),
                    "[mcp_servers.patmat]\ncommand = \"/mock/patmat\"\nargs = [\"mcp\"]\nenv_vars = [\"HERDR_ENV\", \"HERDR_PANE_ID\", \"HERDR_SOCKET_PATH\", \"HC_TERMINAL_ID\", \"HC_TERMINAL_SOCKET\", \"HC_SCOPE\"]\n",
                )
                .unwrap();
            }
        }
    }

    fn install_mock_herdr(&self, version_line: &str) {
        let script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
printf '%s\n' "$*" >>"$state/herdr.log"
case "${{1:-}}" in
  --version) printf '%s\n' "{version_line}" ;;
  integration) printf 'claude: current (/mock)\ncodex: current (/mock)\ngrok: current (/mock)\nantigravity-cli: current (/mock)\n' ;;
  session)
    if [ "${{2:-}}" = list ] && [ -f "$state/sessions.json" ]; then
      cat "$state/sessions.json"
    fi
    ;;
  agent)
    if [ "${{2:-}}" = list ]; then
      cat "$state/agents.json"
    fi
    ;;
  pane)
    if [ "${{2:-}}" = get ]; then
      printf '{{"error":{{"code":"not_found","message":"no pane"}}}}\n' >&2
      exit 1
    fi
    ;;
esac
"#
        );
        write_exec(&self.bin_dir.join("herdr"), &script);
    }

    fn install_mock_hc(&self, version_line: &str) {
        let script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
printf '%s\n' "$*" >>"$state/hc.log"
case "${{1:-}}" in
  --version) printf '%s\n' "{version_line}" ;;
  connect)
    cat >/dev/null
    cat "$state/terminals.json"
    ;;
  get)
    addr=$2
    out=$(jq -c --arg a "$addr" '[.result.terminals[] | select(.address == $a)][0] // empty' "$state/terminals.json")
    if [ -z "$out" ]; then
      printf '{{"error":{{"kind":"not_found","message":"no terminal %s"}}}}\n' "$addr" >&2
      exit 1
    fi
    printf '%s\n' "$out"
    ;;
esac
"#
        );
        write_exec(&self.bin_dir.join("hc"), &script);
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

    fn install_failing_version_cli(&self, name: &str) {
        let script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:?}}
printf '%s %s\n' "{name}" "$*" >>"$state/cli.log"
if [ "${{1:-}}" = "--version" ]; then
  echo "version command unsupported" >&2
  exit 2
fi
printf 'PAID_MODEL_INVOKED %s %s\n' "{name}" "$*" >>"$state/paid_model.log"
exit 99
"#
        );
        write_exec(&self.bin_dir.join(name), &script);
    }

    fn create_mock_herdr_app(&self, version: Option<&str>) -> PathBuf {
        let app = self.home_dir.join("Applications/Herdr.app");
        let contents = app.join("Contents");
        fs::create_dir_all(&contents).unwrap();
        let plist = match version {
            Some(v) => format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>dev.herdr.app</string>
  <key>CFBundleShortVersionString</key><string>{v}</string>
</dict></plist>"#
            ),
            None => r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>dev.herdr.app</string></dict></plist>"#
                .to_string(),
        };
        fs::write(contents.join("Info.plist"), plist).unwrap();
        app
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

impl Drop for VersionSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

struct FormalMcpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl FormalMcpClient {
    fn spawn(sb: &VersionSandbox, envs: &[(&str, &str)]) -> Self {
        let mut cmd = sb.cmd(&["mcp"]);
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn patmat-rs mcp");
        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = BufReader::new(child.stdout.take().expect("mcp stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn send(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("mcp stdin open");
        writeln!(stdin, "{}", serde_json::to_string(msg).unwrap()).unwrap();
        stdin.flush().unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read mcp stdout");
        assert!(n > 0, "MCP process closed stdout unexpectedly");
        serde_json::from_str(line.trim()).expect("parse mcp json")
    }

    fn init(&mut self) {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        }));
        let resp = self.recv();
        assert_eq!(resp["result"]["serverInfo"]["name"], "patmat");
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }));
    }

    fn call_doctor(&mut self, id: u64, no_start: Option<bool>) -> Value {
        let args = match no_start {
            Some(ns) => json!({ "no_start": ns }),
            None => json!({}),
        };
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "doctor",
                "arguments": args
            }
        }));
        self.recv()
    }
}

impl Drop for FormalMcpClient {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn find_check<'a>(checks: &'a [Value], layer: &str, component: &str) -> &'a Value {
    checks
        .iter()
        .find(|c| c["layer"] == layer && c["component"] == component)
        .unwrap_or_else(|| panic!("missing check {layer}/{component} in checks: {checks:?}"))
}

#[test]
fn f14_exact_match_and_splits_preserve_q26_and_blocked_deferred_honesty() {
    let sb = VersionSandbox::new();
    sb.seed_passing_install_layer(&["claude", "codex", "grok", "agy"]);
    sb.install_mock_herdr("herdr 0.9.5");
    sb.install_mock_hc("hc 0.1.23");
    let app_path = sb.create_mock_herdr_app(Some("0.1.21"));
    sb.install_guard_cli("codex", "codex-cli 0.177.3");
    sb.install_guard_cli("dsh", "0.2.2-rc.5");
    sb.install_guard_cli("agy", "1.5.30");
    sb.install_guard_cli("claude", "2.1.346 (Claude Code)");
    sb.install_guard_cli("grok", "grok 1.0.112 (87734434fd21)");
    sb.install_guard_cli("kimi", "kimi 0.4.0");

    let out = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATMAT_HERDR_APP_PATH", &app_path)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "exact baseline versions with only non-blocking warnings must exit 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], true);
    let checks = doc["data"]["checks"].as_array().unwrap();

    // 1. Exact matches report version_status=matched while keeping Q26 compatibility=unverified.
    for (comp, ver) in [
        ("herdr", "0.9.5"),
        ("hc", "0.1.23"),
        ("herdr_app", "0.1.21"),
        ("codex", "0.177.3"),
        ("dsh_acp", "0.2.2-rc.5"),
    ] {
        let chk = find_check(checks, "version", comp);
        assert_eq!(chk["status"], "pass", "{comp}: {chk}");
        assert_eq!(chk["code"], "version_matched", "{comp}: {chk}");
        assert_eq!(chk["version_status"], "matched", "{comp}: {chk}");
        assert_eq!(chk["tested_version"], ver, "{comp}: {chk}");
        assert_eq!(chk["version"], ver, "{comp}: {chk}");
        assert_eq!(
            chk["compatibility"], "unverified",
            "Q26: version match alone must not mark {comp} compatibility=verified"
        );
        assert_eq!(chk["evidence"], "historical_live_pass", "{comp}: {chk}");
    }

    // 2. Herdr.app GUI (0.1.21) is separate from hc backend (0.1.23).
    let hc_chk = find_check(checks, "version", "hc");
    let app_chk = find_check(checks, "version", "herdr_app");
    assert_ne!(hc_chk["tested_version"], app_chk["tested_version"]);
    assert_eq!(app_chk["path"], app_path.to_string_lossy().as_ref());

    // 3. Ordinary `spawn dsh` / pane-input (`dsh`) stays `unsupported`, separate from `dsh_acp`.
    let dsh_ord = find_check(checks, "version", "dsh");
    assert_eq!(dsh_ord["status"], "warn");
    assert_eq!(dsh_ord["code"], "client_unsupported");
    assert_eq!(dsh_ord["compatibility"], "unsupported");
    assert_eq!(dsh_ord["version_status"], "unsupported");
    assert_eq!(dsh_ord["evidence"], "forbidden");

    // 4. Blocked/deferred CLIs (`agy`, `claude`, `grok`) are NEVER treated as functionally passed.
    for (comp, ver) in [
        ("agy", "1.5.30"),
        ("claude", "2.1.346"),
        ("grok", "1.0.112"),
    ] {
        let chk = find_check(checks, "version", comp);
        assert_eq!(chk["status"], "warn", "{comp}: {chk}");
        assert_eq!(chk["code"], "version_unverified", "{comp}: {chk}");
        assert_eq!(chk["version_status"], "unverified", "{comp}: {chk}");
        assert_eq!(chk["compatibility"], "unverified", "{comp}: {chk}");
        assert_eq!(chk["evidence"], "observed_not_passed", "{comp}: {chk}");
        assert!(
            chk.get("tested_version").is_none() || chk["tested_version"].is_null(),
            "blocked/deferred {comp} must never carry a tested_version"
        );
        assert_eq!(chk["version"], ver, "{comp}: {chk}");
    }

    // 5. Untested CLI (`kimi`) reports `unverified` with `evidence=untested`.
    let kimi = find_check(checks, "version", "kimi");
    assert_eq!(kimi["status"], "warn");
    assert_eq!(kimi["version_status"], "unverified");
    assert_eq!(kimi["compatibility"], "unverified");
    assert_eq!(kimi["evidence"], "untested");

    // 6. Zero paid model calls.
    assert!(!sb.mock_state.join("paid_model.log").exists());
}

#[test]
fn f14_version_drift_prerelease_unparseable_and_uninstalled_remain_non_blocking() {
    let sb = VersionSandbox::new();
    sb.seed_passing_install_layer(&["codex", "grok", "agy"]);
    sb.install_mock_herdr("herdr 0.9.6"); // newer than 0.9.5
    sb.install_mock_hc("hc 0.1.22"); // older than 0.1.23
    let app_path = sb.create_mock_herdr_app(Some("0.1.21-rc.2")); // prerelease diff vs 0.1.21
    sb.install_guard_cli("codex", "codex-cli 0.176.9"); // older than 0.177.3
    sb.install_guard_cli("dsh", "0.2.2-rc.6"); // prerelease diff (newer) vs 0.2.2-rc.5
    sb.install_guard_cli("agy", "agy dev-snapshot"); // unparseable -> unknown
    sb.install_failing_version_cli("grok"); // read failed -> unknown

    let out = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATMAT_HERDR_APP_PATH", &app_path)
        .output()
        .unwrap();
    // Non-blocking: exit code 0 and ok == true despite version drift & unknown versions!
    assert_eq!(
        out.status.code(),
        Some(0),
        "version drift alone must be non-blocking: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["ok"], true);
    let checks = doc["data"]["checks"].as_array().unwrap();

    // Newer version
    let herdr = find_check(checks, "version", "herdr");
    assert_eq!(herdr["status"], "warn");
    assert_eq!(herdr["code"], "version_changed");
    assert_eq!(herdr["version_status"], "changed");
    assert_eq!(herdr["version_change"], "newer");
    assert_eq!(herdr["tested_version"], "0.9.5");
    assert_eq!(herdr["version"], "0.9.6");
    let herdr_msg = herdr["message"].as_str().unwrap();
    assert!(
        herdr_msg.contains("herdr") && herdr_msg.contains("0.9.5") && herdr_msg.contains("0.9.6")
    );

    // Older versions
    let hc = find_check(checks, "version", "hc");
    assert_eq!(hc["status"], "warn");
    assert_eq!(hc["version_status"], "changed");
    assert_eq!(hc["version_change"], "older");
    assert_eq!(hc["tested_version"], "0.1.23");
    assert_eq!(hc["version"], "0.1.22");

    let codex = find_check(checks, "version", "codex");
    assert_eq!(codex["status"], "warn");
    assert_eq!(codex["version_status"], "changed");
    assert_eq!(codex["version_change"], "older");
    assert_eq!(codex["tested_version"], "0.177.3");
    assert_eq!(codex["version"], "0.176.9");

    // Herdr.app GUI prerelease diff independent of hc
    let app = find_check(checks, "version", "herdr_app");
    assert_eq!(app["status"], "warn");
    assert_eq!(app["version_status"], "changed");
    assert_eq!(app["version_change"], "prerelease_diff");
    assert_eq!(app["tested_version"], "0.1.21");
    assert_eq!(app["version"], "0.1.21-rc.2");

    // dsh ordinary stays unsupported while dsh_acp warns on prerelease diff 0.2.2-rc.6 vs 0.2.2-rc.5
    let dsh_ord = find_check(checks, "version", "dsh");
    assert_eq!(dsh_ord["compatibility"], "unsupported");
    assert_eq!(dsh_ord["version_status"], "unsupported");
    let dsh_acp = find_check(checks, "version", "dsh_acp");
    assert_eq!(dsh_acp["status"], "warn");
    assert_eq!(dsh_acp["code"], "version_changed");
    assert_eq!(dsh_acp["version_status"], "changed");
    assert_eq!(dsh_acp["version_change"], "prerelease_diff");
    assert_eq!(dsh_acp["tested_version"], "0.2.2-rc.5");
    assert_eq!(dsh_acp["version"], "0.2.2-rc.6");
    assert!(dsh_acp["message"].as_str().unwrap().contains("newer"));

    // Also test older prerelease `0.2.2-rc.4` and stable release `0.2.2` against `0.2.2-rc.5`
    sb.install_guard_cli("dsh", "0.2.2-rc.4");
    let out_rc4 = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATMAT_HERDR_APP_PATH", &app_path)
        .output()
        .unwrap();
    assert_eq!(out_rc4.status.code(), Some(0));
    let doc_rc4: Value = serde_json::from_slice(&out_rc4.stdout).unwrap();
    let dsh_rc4 = find_check(
        doc_rc4["data"]["checks"].as_array().unwrap(),
        "version",
        "dsh_acp",
    );
    assert_eq!(dsh_rc4["version_change"], "prerelease_diff");
    assert!(dsh_rc4["message"].as_str().unwrap().contains("older"));

    sb.install_guard_cli("dsh", "0.2.2");
    let out_rel = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATMAT_HERDR_APP_PATH", &app_path)
        .output()
        .unwrap();
    assert_eq!(out_rel.status.code(), Some(0));
    let doc_rel: Value = serde_json::from_slice(&out_rel.stdout).unwrap();
    let dsh_rel = find_check(
        doc_rel["data"]["checks"].as_array().unwrap(),
        "version",
        "dsh_acp",
    );
    assert_eq!(dsh_rel["version_change"], "prerelease_diff");
    assert!(dsh_rel["message"].as_str().unwrap().contains("newer"));

    // Parse failure & read failure -> `unknown` (non-blocking)
    let agy = find_check(checks, "version", "agy");
    assert_eq!(agy["status"], "unknown");
    assert_eq!(agy["code"], "version_unknown");
    assert_eq!(agy["compatibility"], "unknown");
    assert_eq!(agy["version_status"], "unknown");
    assert_eq!(agy["reason"], "version_parse_failed");

    let grok = find_check(checks, "version", "grok");
    assert_eq!(grok["status"], "unknown");
    assert_eq!(grok["code"], "version_unknown");
    assert_eq!(grok["compatibility"], "unknown");
    assert_eq!(grok["version_status"], "unknown");
    assert_eq!(grok["reason"], "version_read_failed");

    // Uninstalled CLI (`gemini`, `claude`) not emitted; absent `Herdr.app` -> `not_applicable`;
    // corrupt `Herdr.app` Info.plist -> `unknown`.
    assert!(
        !checks
            .iter()
            .any(|c| c["layer"] == "version" && c["component"] == "gemini")
    );
    let corrupt_app = sb.create_mock_herdr_app(None);
    let out_corrupt = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATMAT_HERDR_APP_PATH", &corrupt_app)
        .output()
        .unwrap();
    assert_eq!(out_corrupt.status.code(), Some(0));
    let doc_corrupt: Value = serde_json::from_slice(&out_corrupt.stdout).unwrap();
    let app_unk = find_check(
        doc_corrupt["data"]["checks"].as_array().unwrap(),
        "version",
        "herdr_app",
    );
    assert_eq!(app_unk["status"], "unknown");
    assert_eq!(app_unk["version_status"], "unknown");
    assert_eq!(app_unk["tested_version"], "0.1.21");

    // Remove Herdr.app completely -> not_applicable
    fs::remove_dir_all(&corrupt_app).unwrap();
    let out_no_app = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .output()
        .unwrap();
    let doc_no_app: Value = serde_json::from_slice(&out_no_app.stdout).unwrap();
    let app_na = find_check(
        doc_no_app["data"]["checks"].as_array().unwrap(),
        "version",
        "herdr_app",
    );
    assert_eq!(app_na["status"], "not_applicable");

    assert!(!sb.mock_state.join("paid_model.log").exists());
}

/// Normalize only the ticking `uptime=<compact>` token inside the `daemon/daemon`
/// check message so two consecutive active `doctor` calls straddling a 1-second
/// wall-clock boundary (`uptime=0s` vs `uptime=1s`) still assert exact parity on
/// every other field and message token (`id`, `pid`, `proto`, `schema`, `gen`,
/// `mode`, `socket`, etc.).
fn normalize_daemon_check_uptime(check: &Value) -> Value {
    let mut out = check.clone();
    let is_daemon_check = out.get("layer").and_then(Value::as_str) == Some("daemon")
        && out.get("component").and_then(Value::as_str) == Some("daemon");
    if !is_daemon_check {
        return out;
    }
    let Some(msg) = out.get("message").and_then(Value::as_str) else {
        return out;
    };
    let Some(prefix_idx) = msg.find(" uptime=") else {
        return out;
    };
    let after_key = &msg[prefix_idx + " uptime=".len()..];
    let Some(end_rel) = [" gen=", " mode=", " socket="]
        .iter()
        .filter_map(|delim| after_key.find(delim))
        .min()
    else {
        return out;
    };
    let uptime_val = &after_key[..end_rel];
    let valid_uptime = !uptime_val.is_empty()
        && uptime_val.split(' ').all(|part| {
            let mut chars = part.chars();
            match chars.next_back() {
                Some('d' | 'h' | 'm' | 's') => {
                    let digits = chars.as_str();
                    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
                }
                _ => false,
            }
        });
    if !valid_uptime {
        return out;
    }
    let normalized = format!(
        "{} uptime=<normalized>{}",
        &msg[..prefix_idx],
        &after_key[end_rel..]
    );
    if let Some(obj) = out.as_object_mut() {
        obj.insert("message".to_string(), Value::String(normalized));
    }
    out
}

#[test]
fn f14_cli_and_formal_stdio_mcp_doctor_exact_parity() {
    // Sanity-check that uptime normalization handles 1s/1m ticks without masking non-uptime drift.
    let sample_0s = json!({
        "layer": "daemon",
        "component": "daemon",
        "message": "patmat daemon running: id=d_1 pid=42 proto=1 schema=6 uptime=0s gen=1 mode=on_demand socket=/tmp/d.sock"
    });
    let sample_1s = json!({
        "layer": "daemon",
        "component": "daemon",
        "message": "patmat daemon running: id=d_1 pid=42 proto=1 schema=6 uptime=1m 0s gen=1 mode=on_demand socket=/tmp/d.sock"
    });
    let sample_bad = json!({
        "layer": "daemon",
        "component": "daemon",
        "message": "patmat daemon running: id=d_1 pid=42 proto=1 schema=6 uptime=bogus gen=1 mode=on_demand socket=/tmp/d.sock"
    });
    assert_eq!(
        normalize_daemon_check_uptime(&sample_0s),
        normalize_daemon_check_uptime(&sample_1s)
    );
    assert_ne!(
        normalize_daemon_check_uptime(&sample_0s),
        normalize_daemon_check_uptime(&sample_bad)
    );

    let sb = VersionSandbox::new();
    sb.seed_passing_install_layer(&["codex"]);
    sb.install_mock_herdr("herdr 0.9.5");
    sb.install_mock_hc("hc 0.1.22");
    let app_path = sb.create_mock_herdr_app(Some("0.1.21"));
    sb.install_guard_cli("codex", "codex-cli 0.178.0");
    sb.install_guard_cli("dsh", "0.2.2-rc.6");
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[{"pane_id":"w1:p1","name":"web","agent":"codex","agent_status":"idle","cwd":"/tmp/web","agent_session":{"agent":"codex","source":"herdr:codex","kind":"id","value":"00000000-0000-0000-0000-000000000001"},"tokens":{"name":"web"}}]}}"#,
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("terminals.json"),
        r#"{"result":{"terminals":[]}}"#,
    )
    .unwrap();

    let app_str = app_path.to_string_lossy().into_owned();
    let envs = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("PATMAT_HERDR_APP_PATH", app_str.as_str()),
    ];

    // Active CLI `doctor --json`
    let mut cli_cmd = sb.cmd(&["doctor", "--json"]);
    for &(k, v) in &envs {
        cli_cmd.env(k, v);
    }
    let cli_out = cli_cmd.output().unwrap();
    assert_eq!(
        cli_out.status.code(),
        Some(0),
        "non-blocking version drift in active doctor must exit 0: {}",
        String::from_utf8_lossy(&cli_out.stdout)
    );
    let cli_doc: Value = serde_json::from_slice(&cli_out.stdout).unwrap();

    // Formal stdio MCP `patmat-rs mcp` -> `tools/call` `doctor`
    let mut mcp = FormalMcpClient::spawn(&sb, &envs);
    mcp.init();
    let mcp_resp = mcp.call_doctor(2, Some(false));
    assert_eq!(mcp_resp["result"]["isError"], false, "{mcp_resp}");
    let mcp_doc = &mcp_resp["result"]["structuredContent"];

    assert_eq!(mcp_doc["ok"], cli_doc["ok"]);
    assert_eq!(mcp_doc["warnings"], cli_doc["warnings"]);
    assert_eq!(
        mcp_doc["data"]["may_start_daemon"],
        cli_doc["data"]["may_start_daemon"]
    );
    assert_eq!(
        mcp_doc["data"]["may_start_host"],
        cli_doc["data"]["may_start_host"]
    );

    let cli_checks = cli_doc["data"]["checks"].as_array().unwrap();
    let mcp_checks = mcp_doc["data"]["checks"].as_array().unwrap();
    assert_eq!(cli_checks.len(), mcp_checks.len());
    for (c, m) in cli_checks.iter().zip(mcp_checks.iter()) {
        assert_eq!(
            normalize_daemon_check_uptime(c),
            normalize_daemon_check_uptime(m),
            "CLI vs MCP doctor check mismatch"
        );
    }

    // Verify specific F14 fields survived MCP intact.
    let mcp_codex = find_check(mcp_checks, "version", "codex");
    assert_eq!(mcp_codex["version_status"], "changed");
    assert_eq!(mcp_codex["version_change"], "newer");
    assert_eq!(mcp_codex["tested_version"], "0.177.3");
    assert_eq!(mcp_codex["version"], "0.178.0");

    let mcp_dsh_acp = find_check(mcp_checks, "version", "dsh_acp");
    assert_eq!(mcp_dsh_acp["version_status"], "changed");
    assert_eq!(mcp_dsh_acp["tested_version"], "0.2.2-rc.5");
    assert_eq!(mcp_dsh_acp["version"], "0.2.2-rc.6");

    assert!(!sb.mock_state.join("paid_model.log").exists());
}

#[test]
fn p2_identity_separates_pane_located_from_verified_incarnation() {
    let sb = VersionSandbox::new();
    sb.seed_passing_install_layer(&["claude", "codex"]);
    sb.install_mock_herdr("herdr 0.9.5");
    sb.install_mock_hc("hc 0.1.23");
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[
          {"pane_id":"w1:p1","name":"unver","agent":"codex","agent_status":"idle","cwd":"/tmp/a","terminal_id":"bare-tid-only","tokens":{"name":"unver"}},
          {"pane_id":"w1:p2","name":"ver","agent":"claude","agent_status":"idle","cwd":"/tmp/b","agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-ver-1"},"tokens":{"name":"ver"}}
        ]}}"#,
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("terminals.json"),
        r#"{"result":{"terminals":[
          {"address":"t1","name":"t1","state":"live","reported":true,"turn":1,"cwd":"/tmp/c","foreground":{"name":"claude"},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"hc-unver"}},
          {"address":"t2","name":"t2","state":"live","reported":true,"turn":1,"pid":4202,"created_ms":1700000000002,"cwd":"/tmp/d","foreground":{"name":"claude","pid":4202},"status":{"app":"claude","state":"idle"},"labels":{"patmat.name":"hc-ver"}}
        ]}}"#,
    )
    .unwrap();

    // 1. herdr pane located WITHOUT verified incarnation (Codex with bare terminal_id only):
    //    MUST NOT report Identity PASS!
    let herdr_unver_out = sb
        .cmd(&["doctor", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    let herdr_unver_doc: Value = serde_json::from_slice(&herdr_unver_out.stdout).unwrap();
    let herdr_id = find_check(
        herdr_unver_doc["data"]["checks"].as_array().unwrap(),
        "identity",
        "herdr",
    );
    assert_ne!(
        herdr_id["status"], "pass",
        "pane without incarnation MUST NOT report pass: {herdr_id}"
    );
    assert_eq!(herdr_id["status"], "warn");
    assert_eq!(herdr_id["code"], "incarnation_unverified");
    assert_eq!(herdr_id["pane_located"], true);
    assert_eq!(herdr_id["incarnation_verified"], false);
    assert_eq!(herdr_id["target"], "w1:p1");

    // Formal stdio MCP agrees on missing incarnation warning
    let mut mcp_unver =
        FormalMcpClient::spawn(&sb, &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")]);
    mcp_unver.init();
    let mcp_unver_resp = mcp_unver.call_doctor(2, Some(false));
    let mcp_herdr_id = find_check(
        mcp_unver_resp["result"]["structuredContent"]["data"]["checks"]
            .as_array()
            .unwrap(),
        "identity",
        "herdr",
    );
    assert_eq!(mcp_herdr_id, herdr_id);
    drop(mcp_unver);

    // 2. hc terminal located WITHOUT pid/created_ms -> MUST NOT report Identity PASS!
    let hc_unver_out = sb
        .cmd(&["doctor", "--json"])
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    let hc_unver_doc: Value = serde_json::from_slice(&hc_unver_out.stdout).unwrap();
    let hc_id = find_check(
        hc_unver_doc["data"]["checks"].as_array().unwrap(),
        "identity",
        "hc",
    );
    assert_ne!(
        hc_id["status"], "pass",
        "hc terminal without incarnation MUST NOT report pass: {hc_id}"
    );
    assert_eq!(hc_id["status"], "warn");
    assert_eq!(hc_id["code"], "incarnation_unverified");
    assert_eq!(hc_id["pane_located"], true);
    assert_eq!(hc_id["incarnation_verified"], false);
    assert_eq!(hc_id["target"], "t1");

    // 3. Verified incarnation on BOTH herdr (w1:p2) and hc (t2) -> Pass with both booleans true!
    let herdr_ver_out = sb
        .cmd(&["doctor", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p2")
        .output()
        .unwrap();
    let herdr_ver_doc: Value = serde_json::from_slice(&herdr_ver_out.stdout).unwrap();
    let herdr_ver_id = find_check(
        herdr_ver_doc["data"]["checks"].as_array().unwrap(),
        "identity",
        "herdr",
    );
    assert_eq!(herdr_ver_id["status"], "pass");
    assert_eq!(herdr_ver_id["pane_located"], true);
    assert_eq!(herdr_ver_id["incarnation_verified"], true);

    let hc_ver_out = sb
        .cmd(&["doctor", "--json"])
        .env("HC_TERMINAL_ID", "t2")
        .output()
        .unwrap();
    let hc_ver_doc: Value = serde_json::from_slice(&hc_ver_out.stdout).unwrap();
    let hc_ver_id = find_check(
        hc_ver_doc["data"]["checks"].as_array().unwrap(),
        "identity",
        "hc",
    );
    assert_eq!(hc_ver_id["status"], "pass");
    assert_eq!(hc_ver_id["pane_located"], true);
    assert_eq!(hc_ver_id["incarnation_verified"], true);

    // 4. Non-existent pane -> Fail with both booleans false.
    let missing_out = sb
        .cmd(&["doctor", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p99")
        .output()
        .unwrap();
    assert_eq!(missing_out.status.code(), Some(1));
    let missing_doc: Value = serde_json::from_slice(&missing_out.stdout).unwrap();
    let missing_id = find_check(
        missing_doc["data"]["checks"].as_array().unwrap(),
        "identity",
        "herdr",
    );
    assert_eq!(missing_id["status"], "fail");
    assert_eq!(missing_id["pane_located"], false);
    assert_eq!(missing_id["incarnation_verified"], false);
}

#[test]
fn p2_sql_query_failure_returns_fail_never_zero_rows() {
    let sb = VersionSandbox::new();
    sb.seed_passing_install_layer(&["claude"]);
    sb.install_mock_herdr("herdr 0.9.5");
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[{"pane_id":"w1:p1","name":"web","agent":"claude","agent_status":"idle","cwd":"/tmp/web","agent_session":{"agent":"claude","source":"herdr:claude","kind":"id","value":"sess-web-1"},"tokens":{"name":"web"}}]}}"#,
    )
    .unwrap();

    // 1. Start the daemon cleanly and confirm healthy SQLite queries succeed.
    let healthy_out = sb
        .cmd(&["doctor", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_eq!(healthy_out.status.code(), Some(0));
    let healthy_doc: Value = serde_json::from_slice(&healthy_out.stdout).unwrap();
    let healthy_checks = healthy_doc["data"]["checks"].as_array().unwrap();
    assert_eq!(
        find_check(healthy_checks, "daemon", "delivery_state")["status"],
        "pass"
    );
    assert_eq!(
        find_check(healthy_checks, "management", "desktop_clients")["status"],
        "not_applicable"
    );

    // 2. While the daemon holds its open SQLite connection, drop `deliveries` and
    //    `management_clients` on the live DB so `handle_doctor`'s SQL queries fail!
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let store = Store::open(&sb.state_dir, now).unwrap();
        store
            .connection()
            .execute_batch(
                "PRAGMA foreign_keys = OFF;
                 DROP TABLE deliveries;
                 DROP TABLE management_connections;
                 DROP TABLE management_clients;",
            )
            .unwrap();
    }

    // 3. CLI `doctor --json` MUST report Fail (`store_query_failed`) — NEVER 0 unknown deliveries!
    let cli_out = sb
        .cmd(&["doctor", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert_eq!(
        cli_out.status.code(),
        Some(1),
        "SQL query failure must fail doctor: {}",
        String::from_utf8_lossy(&cli_out.stdout)
    );
    let cli_doc: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(cli_doc["ok"], false);
    let cli_checks = cli_doc["data"]["checks"].as_array().unwrap();

    let deliv = find_check(cli_checks, "daemon", "delivery_state");
    assert_eq!(deliv["status"], "fail");
    assert_eq!(deliv["code"], "store_query_failed");
    assert_eq!(deliv["reason"], "sqlite_query_error");
    assert_eq!(deliv["delivery"], "unknown");
    let deliv_msg = deliv["message"].as_str().unwrap();
    assert!(
        deliv_msg.contains("deliveries"),
        "expected SQL diagnostic naming deliveries: {deliv_msg}"
    );
    assert!(
        !deliv_msg.contains("no unconfirmed"),
        "must NEVER claim zero unknown deliveries when SQL failed: {deliv_msg}"
    );

    let mgmt = find_check(cli_checks, "management", "desktop_clients");
    assert_eq!(mgmt["status"], "fail");
    assert_eq!(mgmt["code"], "store_query_failed");
    assert_eq!(mgmt["reason"], "sqlite_query_error");
    let mgmt_msg = mgmt["message"].as_str().unwrap();
    assert!(
        mgmt_msg.contains("management_clients"),
        "expected SQL diagnostic naming management_clients: {mgmt_msg}"
    );
    assert!(
        !mgmt_msg.contains("no paired desktop management clients"),
        "must NEVER claim zero management clients when SQL failed: {mgmt_msg}"
    );

    // 4. Formal stdio MCP `doctor` MUST match CLI SQL-failure diagnostics identically!
    let mut mcp = FormalMcpClient::spawn(&sb, &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")]);
    mcp.init();
    let mcp_resp = mcp.call_doctor(3, Some(false));
    assert_eq!(mcp_resp["result"]["isError"], true);
    let mcp_doc = &mcp_resp["result"]["structuredContent"];
    assert_eq!(mcp_doc["ok"], false);
    assert_eq!(mcp_doc["error"], cli_doc["error"]);
    let mcp_checks = mcp_doc["data"]["checks"].as_array().unwrap();
    assert_eq!(find_check(mcp_checks, "daemon", "delivery_state"), deliv);
    assert_eq!(
        find_check(mcp_checks, "management", "desktop_clients"),
        mgmt
    );
}
