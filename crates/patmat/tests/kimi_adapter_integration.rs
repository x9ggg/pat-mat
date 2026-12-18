//! End-to-end offline contract & integration tests for Phase 2 Issue #25 (Kimi Extension Adapter).
//!
//! NOTE: These are offline contract/mock tests. Real-machine Kimi CLI live acceptance remains
//! honestly `UNVERIFIED` until executed with an actual installed `kimi` CLI and is never replaced
//! by offline tests.
//!
//! Covers:
//! 1. `herdr`: Kimi alias discovery (`kimi`, `kimi-code`, `kimi-cli`), `spawn` via aliases &
//!    presets with ZERO hardcoded paid fallback model or unverified risky flags, `first_prompt_envelope`
//!    context degradation, full `ask` -> `reply` -> `result` -> `dismiss` round-trip, and
//!    `identity_unverified` fail-closed on malformed/mismatched `agent_session`.
//! 2. `hc`: Read-only discovery for unreported Kimi (`kimi`, `kimi-code`, `kimi-cli`, `Kimi Code`,
//!    and program-corroborated truncated titles like `Kimi Cod`), strict rejection of
//!    uncorroborated truncated names / `kimi-1.2` / unlabeled terminals, `capability_unverified`
//!    (exit 12) with ZERO `hc send` calls on `ask`/`tell`, resolved full-path `hc run` launch
//!    preventing short-argv title truncation without hardcoded models, and Kimi caller identity.
//! 3. `presets` & MCP `list_presets` / `tools/list`: `allowed` / `installed` / `verified` tri-state
//!    alignment, alias detection (`kimi-code`/`kimi-cli`), honest `verified = false`, and strict
//!    `PATMAT_TEST_MODE=1` isolation (never probing real or fake `$HOME/.kimi-code/bin`).
//! 4. `doctor` (CLI `--json` & MCP `tools/call doctor` parity): layered diagnostics for Kimi
//!    (install path, honest `version_status = unverified` / `evidence = untested`, non-billable
//!    `login_status = unknown` with zero paid calls, and unreported `hc` identity warning).

#![cfg(feature = "test-support")]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

use serde_json::{Value, json};
use tempfile::TempDir;

struct KimiSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    config_dir: PathBuf,
    socket_path: PathBuf,
}

impl KimiSandbox {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let sock_dir = tempfile::Builder::new()
            .prefix("pm25-")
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
        let config_dir = root.path().join("config");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&mock_state).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // Symlink ONLY `jq` into `bin_dir` so mock host scripts can use `jq` without ever adding
        // `/opt/homebrew/bin` to sandbox `PATH` (guarantees hermetic isolation even on machines
        // where real `kimi` is installed in `/opt/homebrew/bin`).
        if let Ok(out) = Command::new("which").arg("jq").output() {
            if out.status.success() {
                let jq_real = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
                if jq_real.is_file() {
                    let _ = symlink(&jq_real, bin_dir.join("jq"));
                }
            }
        }

        let socket_path = sock_dir.path().join("d.sock");
        KimiSandbox {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            mock_state,
            state_dir,
            config_dir,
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
        c.env("PATMAT_CONFIG_DIR", &self.config_dir);
        c.env("PATMAT_SOCKET", &self.socket_path);
        c
    }

    fn run_with_stdin(
        &self,
        args: &[&str],
        envs: &[(&str, &str)],
        input: &str,
    ) -> std::process::Output {
        let mut cmd = self.cmd(args);
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn install_guard_cli(&self, dir: &Path, name: &str, version_line: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        let script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
state=${{MOCK_STATE:-}}
if [ -n "$state" ]; then
  printf '%s %s\n' "{name}" "$*" >>"$state/cli.log"
fi
if [ "${{1:-}}" = "--version" ]; then
  printf '%s\n' "{version_line}"
  exit 0
fi
if [ -n "$state" ]; then
  printf 'PAID_MODEL_INVOKED %s %s\n' "{name}" "$*" >>"$state/paid_model.log"
fi
exit 99
"#
        );
        write_exec(&path, &script);
        path
    }

    fn write_config(&self, toml: &str) {
        fs::write(self.config_dir.join("config.toml"), toml).unwrap();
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
            thread::sleep(std::time::Duration::from_millis(40));
        }
    }

    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"

case "${1:-}" in
  --version)
    printf 'herdr 0.9.5\n'
    ;;
  integration)
    cat "$state/integration_status" 2>/dev/null || printf 'claude: current (/mock)\ncodex: current (/mock)\nkimi: current (/mock)\n'
    ;;
  session)
    if [ "${2:-}" = list ] && [ -f "$state/sessions.json" ]; then
      cat "$state/sessions.json"
    fi
    ;;
  pane)
    sub=${2:-}; shift 2
    case "$sub" in
      get)
        printf '{"result":{"pane":{"pane_id":"%s","workspace_id":"w1"}}}\n' "$1"
        ;;
      report-metadata)
        pane=$1; shift
        while [ $# -gt 0 ]; do
          if [ "$1" = "--token" ] && [ $# -ge 2 ]; then
            kv=$2; k=${kv%%=*}; v=${kv#*=}
            tmp=$(mktemp)
            jq --arg p "$pane" --arg k "$k" --arg v "$v" \
              '.result.agents |= map(if .pane_id == $p then .tokens = ((.tokens // {}) + {($k): $v}) else . end)' \
              "$state/agents.json" >"$tmp"
            mv "$tmp" "$state/agents.json"
            shift 2
          else
            shift
          fi
        done
        printf '{"result":{"ok":true}}\n'
        ;;
      close)
        pane=$1
        tmp=$(mktemp)
        jq --arg p "$pane" '.result.agents |= map(select(.pane_id != $p))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  tab)
    sub=${2:-}; shift 2
    case "$sub" in
      create)
        n=$(cat "$state/next_pane" 2>/dev/null || echo 9)
        printf '%s\n' "$((n + 1))" >"$state/next_pane"
        printf '{"result":{"tab":{"tab_id":"tab_%s"},"root_pane":{"pane_id":"w1:p%s"}}}\n' "$n" "$n"
        ;;
      get)
        printf '{"result":{"tab":{"tab_id":"%s","pane_count":1}}}\n' "$1"
        ;;
      close)
        tab=$1
        tmp=$(mktemp)
        jq --arg t "$tab" '.result.agents |= map(select(.tab_id != $t))' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
      rename)
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  agent)
    sub=${2:-}; shift 2
    case "$sub" in
      list)
        cat "$state/agents.json"
        ;;
      get)
        target=$1
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$state/agents.json")
        if [ -z "$out" ]; then
          printf '{"error":{"code":"not_found","message":"no agent %s"}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      start)
        name=$1; shift
        kind=""; pane=""
        while [ $# -gt 0 ]; do
          case "$1" in
            --kind) kind=$2; shift 2 ;;
            --pane) pane=$2; shift 2 ;;
            --) shift; break ;;
            *) shift ;;
          esac
        done
        tab_num=${pane#w1:p}
        reported_agent=${kind}
        if [ -f "$state/spawn_reported_agent" ]; then
          reported_agent=$(cat "$state/spawn_reported_agent")
        fi
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$name" --arg a "$reported_agent" --arg tab "tab_${tab_num}" \
          '.result.agents += [{
            pane_id: $p,
            name: $n,
            agent: $a,
            agent_status: "idle",
            cwd: "/tmp",
            tab_id: $tab,
            terminal_id: ("term_" + $n),
            state_change_seq: 1,
            agent_session: {agent: $a, source: "herdr:kimi", kind: "id", value: ("sess-" + $n)},
            tokens: {name: $n}
          }]' "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
      prompt)
        target=$1; text=$2
        printf '%s\n' "$text" >"$state/last_prompt_${target}"
        printf '{"result":{"agent_status":"working"}}\n'
        ;;
      read)
        printf '────────────────────\n› \033[2mAsk Kimi anything...\033[0m\n────────────────────\n'
        ;;
      rename)
        pane=$1; newname=$2
        tmp=$(mktemp)
        jq --arg p "$pane" --arg n "$newname" \
          '.result.agents |= map(if .pane_id == $p then .name = $n else . end)' \
          "$state/agents.json" >"$tmp"
        mv "$tmp" "$state/agents.json"
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("herdr"), script);
    }

    fn install_mock_hc(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/hc.log"

case "${1:-}" in
  --version)
    printf 'hc 0.1.23\n'
    ;;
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
  label)
    addr=$2; shift 2
    tmp=$(mktemp)
    cp "$state/terminals.json" "$tmp"
    for kv in "$@"; do
      k=${kv%%=*}; v=${kv#*=}
      tmp2=$(mktemp)
      jq --arg a "$addr" --arg k "$k" --arg v "$v" \
        '.result.terminals |= map(if .address == $a then .labels = ((.labels // {}) + {($k): $v}) else . end)' \
        "$tmp" >"$tmp2"
      mv "$tmp2" "$tmp"
    done
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
  run)
    shift
    name=""; cwd="/tmp"; prog=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --name) name=$2; shift 2 ;;
        --cwd) cwd=$2; shift 2 ;;
        --label) shift 2 ;;
        --bg|--json) shift ;;
        --) shift; prog=${1:-kimi}; break ;;
        *) shift ;;
      esac
    done
    n=$(cat "$state/next_term" 2>/dev/null || echo 90)
    printf '%s\n' "$((n + 1))" >"$state/next_term"
    addr="t${n}"
    parent=${HC_TERMINAL_ID:-}
    tmp=$(mktemp)
    jq --arg a "$addr" --arg n "$name" --arg p "$parent" --arg cwd "$cwd" --arg prog "$prog" \
      '.result.terminals += [{
        address: $a,
        name: $n,
        state: "live",
        reported: false,
        parent: $p,
        turn: 1,
        pid: 9100,
        created_ms: 1700000000900,
        cwd: $cwd,
        program: {name: $prog, pid: 9100},
        foreground: {name: "Kimi Cod", pid: 9100},
        status: null,
        labels: {"patmat.name": $n}
      }]' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"address":"%s"}\n' "$addr"
    ;;
  wait)
    exit 0
    ;;
  read)
    printf '› Ask Kimi anything...\n'
    ;;
  send)
    addr=$2; text=$3
    printf '%s\n' "$text" >"$state/last_hc_send_${addr}"
    printf '{"started":true}\n'
    ;;
  kill|rm)
    addr=$2
    tmp=$(mktemp)
    jq --arg a "$addr" '.result.terminals |= map(select(.address != $a))' "$state/terminals.json" >"$tmp"
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("hc"), script);
    }

    fn create_mock_herdr_app(&self, version: &str) -> PathBuf {
        let app = self.home_dir.join("Applications/Herdr.app");
        let contents = app.join("Contents");
        fs::create_dir_all(&contents).unwrap();
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>\n"
        );
        fs::write(contents.join("Info.plist"), plist).unwrap();
        app
    }
}

impl Drop for KimiSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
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
        .unwrap_or_else(|| panic!("missing check {layer}/{component} in {checks:?}"))
}

#[test]
fn kimi_herdr_discovery_spawn_aliases_ask_reply_result_and_dismiss() {
    let sb = KimiSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        json!({
            "result": {
                "agents": [
                    {
                        "pane_id": "w1:p1",
                        "name": "alice",
                        "agent": "claude",
                        "agent_status": "idle",
                        "cwd": "/tmp",
                        "terminal_id": "term_alice",
                        "agent_session": {
                            "agent": "claude",
                            "source": "herdr:claude",
                            "kind": "id",
                            "value": "sess-alice-1"
                        },
                        "tokens": {"name": "alice", "short": "统筹", "role": "coordinator"}
                    },
                    {
                        "pane_id": "w1:p2",
                        "name": "kimi-peer",
                        "agent": "kimi-code",
                        "agent_status": "idle",
                        "cwd": "/tmp",
                        "terminal_id": "term_kimi_peer",
                        "agent_session": {
                            "agent": "kimi_code",
                            "source": "herdr:kimi_code",
                            "kind": "id",
                            "value": "sess-kimi-peer-1"
                        },
                        "tokens": {"name": "kimi-peer", "short": "Kimi同伴", "role": "kimi review"}
                    },
                    {
                        "pane_id": "w1:p3",
                        "name": "kimi-bad-sess",
                        "agent": "kimi-cli",
                        "agent_status": "idle",
                        "cwd": "/tmp",
                        "terminal_id": "term_kimi_bad",
                        "agent_session": {
                            "agent": "claude",
                            "source": "herdr:claude",
                            "kind": "id",
                            "value": "wrong-agent-sess"
                        },
                        "tokens": {"name": "kimi-bad-sess"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(sb.mock_state.join("spawn_reported_agent"), "kimi-code").unwrap();

    // 1. Discovery normalizes `kimi-code` / `kimi-cli` aliases to canonical `kimi`.
    let who_out = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(who_out.status.success());
    let roster: Vec<Value> = serde_json::from_slice(&who_out.stdout).unwrap();
    let peer = roster.iter().find(|a| a["name"] == "kimi-peer").unwrap();
    assert_eq!(peer["agent"], "kimi");

    // 2. Target with mismatched `agent_session` MUST fail closed with `identity_unverified` (exit 9).
    let bad_ask = sb.run_with_stdin(
        &["ask", "kimi-bad-sess", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "must not deliver to mismatched session",
    );
    assert_eq!(bad_ask.status.code(), Some(9));
    let bad_doc: Value = serde_json::from_slice(&bad_ask.stdout).unwrap();
    assert_eq!(bad_doc["error"]["code"], "identity_unverified");

    // 3. Spawn via `kimi-code` alias with NO `--model` flag -> canonical `kind == "kimi"`,
    //    `context_injection == first_prompt_envelope`, ZERO hardcoded fallback model or risky flags.
    let spawn_out = sb
        .cmd(&[
            "spawn",
            "kimi-code",
            "--cwd",
            "/tmp",
            "--full-name",
            "kimi-sub",
            "--name",
            "Kimi子",
            "--role",
            "kimi extension",
            "--json",
        ])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(
        spawn_out.status.success(),
        "spawn kimi-code failed: {}",
        String::from_utf8_lossy(&spawn_out.stderr)
    );
    let spawn_doc: Value = serde_json::from_slice(&spawn_out.stdout).unwrap();
    assert_eq!(spawn_doc["ok"], true);
    assert_eq!(spawn_doc["data"]["kind"], "kimi");
    assert_eq!(spawn_doc["data"]["full_name"], "kimi-sub");
    assert!(
        spawn_doc["data"].get("effective_args").is_none()
            || spawn_doc["data"]["effective_args"] == json!([]),
        "expected no effective_args injected for kimi, got: {}",
        spawn_doc["data"]
    );
    assert_eq!(
        spawn_doc["data"]["context_injection"]["strategy"],
        "first_prompt_envelope"
    );
    assert_eq!(
        spawn_doc["data"]["context_injection"]["degraded_reason"],
        "no_stable_native_flag"
    );
    let child_pane = spawn_doc["data"]["pane_id"].as_str().unwrap().to_string();

    let herdr_log = fs::read_to_string(sb.mock_state.join("herdr.log")).unwrap();
    let start_line = herdr_log
        .lines()
        .find(|l| l.starts_with("agent start kimi-sub "))
        .expect("agent start kimi-sub logged");
    assert!(start_line.contains("--kind kimi"));
    assert!(!start_line.contains("--model"));
    assert!(!start_line.contains("-m "));
    assert!(!start_line.contains("--yolo"));
    assert!(!start_line.contains("--auto"));

    // 4. Full `ask` -> `reply` -> `result` round-trip between `alice` and `kimi-sub`.
    let ask_out = sb.run_with_stdin(
        &["ask", "kimi-sub", "-s", "Kimi check", "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        "Please confirm Kimi offline round-trip.",
    );
    assert!(
        ask_out.status.success(),
        "ask kimi-sub failed: {}",
        String::from_utf8_lossy(&ask_out.stderr)
    );
    let ask_doc: Value = serde_json::from_slice(&ask_out.stdout).unwrap();
    let ask_id = ask_doc["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(ask_doc["data"]["delivery"], "delivered");

    // Verify first-prompt context envelope was prepended to Kimi's first ask.
    let delivered_text =
        fs::read_to_string(sb.mock_state.join(format!("last_prompt_{child_pane}"))).unwrap();
    assert!(delivered_text.contains("You are a pat&mat sub-agent"));
    assert!(delivered_text.contains("Please confirm Kimi offline round-trip."));

    // Kimi replies from its pane (`agent` reported as `kimi-code`, normalized to `kimi`).
    let reply_out = sb.run_with_stdin(
        &["reply", &ask_id, "--json"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", &child_pane)],
        "Kimi offline contract reply confirmed.",
    );
    assert!(
        reply_out.status.success(),
        "kimi reply failed: {}",
        String::from_utf8_lossy(&reply_out.stderr)
    );

    let res_out = sb
        .cmd(&["result", &ask_id, "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(res_out.status.success());
    let res_doc: Value = serde_json::from_slice(&res_out.stdout).unwrap();
    assert_eq!(res_doc["data"]["answer"], "answered");
    assert_eq!(
        res_doc["data"]["reply"]["body"],
        "Kimi offline contract reply confirmed."
    );

    // 5. Parent dismisses `kimi-sub` cleanly.
    let dis_out = sb
        .cmd(&["dismiss", "kimi-sub", "--json"])
        .env("HERDR_ENV", "1")
        .env("HERDR_PANE_ID", "w1:p1")
        .output()
        .unwrap();
    assert!(dis_out.status.success());
}

#[test]
fn kimi_hc_dual_host_readonly_boundary_truncated_title_and_resolved_launch() {
    let sb = KimiSandbox::new();
    sb.install_mock_hc();
    let kimi_code_bin = sb.install_guard_cli(&sb.bin_dir, "kimi-code", "kimi-code 1.16.2");

    fs::write(
        sb.mock_state.join("terminals.json"),
        json!({
            "result": {
                "terminals": [
                    {
                        "address": "t1",
                        "name": "alice",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 5101,
                        "created_ms": 1700000000101_i64,
                        "cwd": "/tmp",
                        "foreground": {"name": "claude", "pid": 5101},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "alice", "patmat.short": "主控", "patmat.role": "coordinator"}
                    },
                    {
                        "address": "t2",
                        "name": "t2",
                        "state": "live",
                        "reported": false,
                        "turn": 1,
                        "pid": 5102,
                        "created_ms": 1700000000102_i64,
                        "cwd": "/tmp",
                        "foreground": {"name": "kimi-code", "pid": 5102},
                        "program": {"name": "zsh"},
                        "status": null,
                        "labels": {"patmat.name": "k-alias", "patmat.short": "K别名"}
                    },
                    {
                        "address": "t3",
                        "name": "t3",
                        "state": "live",
                        "reported": false,
                        "turn": 1,
                        "pid": 5103,
                        "created_ms": 1700000000103_i64,
                        "cwd": "/tmp",
                        "foreground": {"name": "Kimi Cod", "pid": 5103},
                        "program": {"name": kimi_code_bin.to_string_lossy(), "pid": 5103},
                        "status": null,
                        "labels": {"patmat.name": "k-trunc", "patmat.short": "K截断", "patmat.role": "kimi"}
                    },
                    {
                        "address": "t4",
                        "name": "t4",
                        "state": "live",
                        "reported": false,
                        "turn": 1,
                        "pid": 5104,
                        "created_ms": 1700000000104_i64,
                        "cwd": "/tmp",
                        "foreground": {"name": "Kimi Cod", "pid": 5104},
                        "program": {"name": "zsh"},
                        "status": null,
                        "labels": {"patmat.name": "spoof-trunc"}
                    },
                    {
                        "address": "t5",
                        "name": "t5",
                        "state": "live",
                        "reported": false,
                        "turn": 1,
                        "pid": 5105,
                        "created_ms": 1700000000105_i64,
                        "cwd": "/tmp",
                        "foreground": {"name": "kimi-1.2", "pid": 5105},
                        "program": {"name": "kimi"},
                        "status": null,
                        "labels": {"patmat.name": "k-versioned"}
                    },
                    {
                        "address": "t6",
                        "name": "t6",
                        "state": "live",
                        "reported": false,
                        "turn": 1,
                        "pid": 5106,
                        "created_ms": 1700000000106_i64,
                        "cwd": "/tmp",
                        "foreground": {"name": "kimi-cli", "pid": 5106},
                        "status": null,
                        "labels": {}
                    },
                    {
                        "address": "t7",
                        "name": "t7",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 5107,
                        "created_ms": 1700000000107_i64,
                        "cwd": "/tmp",
                        "foreground": {"name": "kimi-cli", "pid": 5107},
                        "status": {"app": "claude", "state": "idle"},
                        "labels": {"patmat.name": "k-stale"}
                    },
                    {
                        "address": "t8",
                        "name": "t8",
                        "state": "live",
                        "reported": false,
                        "turn": 1,
                        "pid": 5108,
                        "created_ms": 1700000000108_i64,
                        "cwd": "/tmp",
                        "foreground": {"name": "kimi-", "pid": 5108},
                        "program": {"name": kimi_code_bin.to_string_lossy(), "pid": 5108},
                        "status": null,
                        "labels": {"patmat.name": "k-dash-trunc", "patmat.short": "K五字"}
                    },
                    {
                        "address": "t9",
                        "name": "t9",
                        "state": "live",
                        "reported": true,
                        "turn": 1,
                        "pid": 5109,
                        "created_ms": 1700000000109_i64,
                        "cwd": "/tmp",
                        "foreground": {"name": "Kimi Cod", "pid": 5109},
                        "program": {"name": "zsh", "pid": 5109},
                        "status": {"app": "kimi", "state": "idle"},
                        "labels": {"patmat.name": "k-rep-trunc", "patmat.short": "K上报"}
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. `who --json` lists `alice`, `k-alias`, `k-trunc`, `k-stale`, `k-dash-trunc` (canonical
    //    `kimi` + `unknown`), and `k-rep-trunc` (canonical `kimi` + `idle`), while strictly
    //    excluding uncorroborated `spoof-trunc`, versioned `k-versioned`, and unlabeled `t6`.
    let who_out = sb
        .cmd(&["who", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(who_out.status.success());
    let roster: Vec<Value> = serde_json::from_slice(&who_out.stdout).unwrap();
    let names: Vec<&str> = roster.iter().filter_map(|a| a["name"].as_str()).collect();
    assert!(names.contains(&"alice"));
    assert!(names.contains(&"k-alias"));
    assert!(names.contains(&"k-trunc"));
    assert!(names.contains(&"k-stale"));
    assert!(names.contains(&"k-dash-trunc"));
    assert!(names.contains(&"k-rep-trunc"));
    assert!(!names.contains(&"spoof-trunc"));
    assert!(!names.contains(&"k-versioned"));
    assert_eq!(roster.len(), 6, "unexpected roster entries: {roster:?}");
    for target in ["k-alias", "k-trunc", "k-stale", "k-dash-trunc"] {
        let entry = roster.iter().find(|a| a["name"] == target).unwrap();
        assert_eq!(entry["agent"], "kimi", "{target}: {entry}");
        assert_eq!(entry["agent_status"], "unknown", "{target}: {entry}");
    }
    let rep_entry = roster.iter().find(|a| a["name"] == "k-rep-trunc").unwrap();
    assert_eq!(rep_entry["agent"], "kimi", "k-rep-trunc: {rep_entry}");
    assert_eq!(
        rep_entry["agent_status"], "idle",
        "k-rep-trunc: {rep_entry}"
    );

    // 1b. `me --json` from `t9` (`reported=true`, `status.app="kimi"`, `fg="Kimi Cod"`,
    //     `program="zsh"`) MUST normalize `kind` to canonical `"kimi"`, never `"kimi cod"`.
    let me_out = sb
        .cmd(&["me", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t9")
        .output()
        .unwrap();
    assert!(
        me_out.status.success(),
        "me from t9 failed: {}",
        String::from_utf8_lossy(&me_out.stderr)
    );
    let me_doc: Value = serde_json::from_slice(&me_out.stdout).unwrap();
    assert_eq!(me_doc["data"]["kind"], "kimi");
    assert_eq!(me_doc["data"]["agent"]["agent"], "kimi");
    assert_eq!(me_doc["data"]["identity_verified"], true);
    assert_eq!(me_doc["data"]["delivery_eligible"], true);

    // 2. Delivering via `ask` or `tell` to ANY unreported/stale `hc` Kimi MUST fail with
    //    `capability_unverified` (exit 12) and emit ZERO `hc send` calls!
    for target in ["k-alias", "k-trunc", "k-stale", "k-dash-trunc"] {
        let ask_err = sb.run_with_stdin(
            &["ask", target, "--json"],
            &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
            "must not send to unreported hc kimi",
        );
        assert_eq!(ask_err.status.code(), Some(12), "ask {target}");
        let doc: Value = serde_json::from_slice(&ask_err.stdout).unwrap();
        assert_eq!(doc["error"]["code"], "capability_unverified");

        let tell_err = sb.run_with_stdin(
            &["tell", target, "--json"],
            &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
            "must not tell unreported hc kimi",
        );
        assert_eq!(tell_err.status.code(), Some(12), "tell {target}");
    }
    let hc_log_before_spawn = fs::read_to_string(sb.mock_state.join("hc.log")).unwrap();
    assert!(
        !hc_log_before_spawn.lines().any(|l| l.starts_with("send ")),
        "unreported hc Kimi must trigger ZERO hc send calls: {hc_log_before_spawn}"
    );

    // 3. `spawn kimi-cli` on `hc` resolves `<bin_dir>/kimi-code` full executable path with ZERO
    //    hardcoded `--model`, returns `readiness = "unknown"`, and refuses inbound `ask` (exit 12).
    let spawn_out = sb
        .cmd(&[
            "spawn",
            "kimi-cli",
            "--cwd",
            "/tmp",
            "--full-name",
            "k-child",
            "--json",
        ])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t1")
        .output()
        .unwrap();
    assert!(
        spawn_out.status.success(),
        "hc spawn kimi-cli failed: {}",
        String::from_utf8_lossy(&spawn_out.stderr)
    );
    let spawn_doc: Value = serde_json::from_slice(&spawn_out.stdout).unwrap();
    assert_eq!(spawn_doc["data"]["kind"], "kimi");
    assert_eq!(spawn_doc["data"]["readiness"], "unknown");
    assert!(
        spawn_doc["data"]["message"]
            .as_str()
            .unwrap()
            .contains("It reports no status, so check with hc read")
    );
    let hc_log_after_spawn = fs::read_to_string(sb.mock_state.join("hc.log")).unwrap();
    let run_line = hc_log_after_spawn
        .lines()
        .find(|l| l.starts_with("run "))
        .expect("hc run recorded");
    assert!(
        run_line.ends_with(&format!("-- {}", kimi_code_bin.display())),
        "expected resolved full binary path in hc run: {run_line}"
    );
    assert!(!run_line.contains("--model"));
    assert!(!run_line.contains("-m "));

    let ask_child = sb.run_with_stdin(
        &["ask", "k-child", "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t1")],
        "still cannot deliver to unreported spawned kimi",
    );
    assert_eq!(ask_child.status.code(), Some(12));

    // 4. Verified Kimi caller (`t3`, truncated foreground `Kimi Cod` corroborated by `program.name`)
    //    can inspect `me` and ask a reported peer (`alice`), whereas uncorroborated `t4` fails
    //    closed with `identity_unverified` (exit 9)!
    let me_out = sb
        .cmd(&["me", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t3")
        .output()
        .unwrap();
    assert!(
        me_out.status.success(),
        "me from t3 failed: {}",
        String::from_utf8_lossy(&me_out.stderr)
    );
    let me_doc: Value = serde_json::from_slice(&me_out.stdout).unwrap();
    assert_eq!(me_doc["data"]["kind"], "kimi");
    assert_eq!(me_doc["data"]["full_name"], "k-trunc");

    let ask_alice = sb.run_with_stdin(
        &["ask", "alice", "-s", "from kimi", "--json"],
        &[("HERDR_ENV", "0"), ("HC_TERMINAL_ID", "t3")],
        "Question from hc kimi caller to reported peer.",
    );
    assert!(
        ask_alice.status.success(),
        "ask from t3 to reported t1 failed: {}",
        String::from_utf8_lossy(&ask_alice.stderr)
    );
    assert!(sb.mock_state.join("last_hc_send_t1").exists());

    let spoof_card = sb
        .cmd(&["card", "--doing", "spoof", "--json"])
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t4")
        .output()
        .unwrap();
    assert_eq!(spoof_card.status.code(), Some(9));
    let spoof_doc: Value = serde_json::from_slice(&spoof_card.stdout).unwrap();
    assert_eq!(spoof_doc["error"]["code"], "identity_unverified");
}

#[test]
fn kimi_presets_and_mcp_three_state_alignment_and_test_mode_isolation() {
    let sb = KimiSandbox::new();
    sb.install_mock_herdr();
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[]}}"#,
    )
    .unwrap();

    // Place decoy Kimi executables in `$MOCK_HOME/.kimi-code/bin/kimi` and `$MOCK_HOME/.local/bin/kimi`
    // (NOT on sandbox PATH) to prove `PATMAT_TEST_MODE=1` NEVER leaks into home directories!
    sb.install_guard_cli(&sb.home_dir.join(".kimi-code/bin"), "kimi", "kimi 1.15.0");
    sb.install_guard_cli(&sb.home_dir.join(".local/bin"), "kimi", "kimi 1.15.0");

    sb.write_config(
        r#"
[presets.kimi_sub]
scope = "sub"
kind = "kimi-cli"
role = "kimi extension worker"
"#,
    );

    // 1. Before putting Kimi on sandbox PATH: `installed == false` (strict test-mode isolation!),
    //    `allowed == true`, `verified == false`, and `expanded_args == []` (zero hardcoded model!).
    let out1 = sb.cmd(&["presets", "--json"]).output().unwrap();
    assert!(out1.status.success());
    let doc1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    let clients1 = doc1["data"]["clients"].as_array().unwrap();
    let kimi_c1 = clients1.iter().find(|c| c["kind"] == "kimi").unwrap();
    assert_eq!(kimi_c1["allowed"], true);
    assert_eq!(kimi_c1["installed"], false);
    assert_eq!(kimi_c1["verified"], false);
    assert!(kimi_c1.get("binary_path").is_none() || kimi_c1["binary_path"].is_null());

    let p1 = doc1["data"]["presets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "kimi_sub")
        .unwrap();
    assert_eq!(p1["kind"], "kimi");
    assert_eq!(p1["expanded_args"], json!([]));
    assert_eq!(p1["allowed"], true);
    assert_eq!(p1["installed"], false);
    assert_eq!(p1["verified"], false);

    // 2. Install `kimi-code` alias on sandbox PATH, restart daemon, and verify both CLI `presets`
    //    and MCP `list_presets` / `tools/list`.
    sb.stop_daemon();
    let kimi_alias = sb.install_guard_cli(&sb.bin_dir, "kimi-code", "kimi-code 1.16.2");

    let out2 = sb.cmd(&["presets", "--json"]).output().unwrap();
    assert!(out2.status.success());
    let doc2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    let kimi_c2 = doc2["data"]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "kimi")
        .unwrap();
    assert_eq!(kimi_c2["allowed"], true);
    assert_eq!(kimi_c2["installed"], true);
    assert_eq!(kimi_c2["verified"], false);
    assert_eq!(
        kimi_c2["binary_path"],
        kimi_alias.to_string_lossy().as_ref()
    );
    assert!(kimi_c2.get("verified_version").is_none() || kimi_c2["verified_version"].is_null());

    // MCP `tools/list` exposes `kimi`, `kimi-code`, `kimi-cli`, and formal `dsh` (#45), while
    // excluding shells like `bash`, and `list_presets` matches CLI tri-state.
    let mcp_out = sb.run_with_stdin(
        &["mcp"],
        &[("HERDR_ENV", "1"), ("HERDR_PANE_ID", "w1:p1")],
        concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_presets","arguments":{"scope":"sub","validate":true}}}"#,
            "\n"
        ),
    );
    assert!(mcp_out.status.success());
    let frames: Vec<Value> = String::from_utf8_lossy(&mcp_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    let spawn_tool = frames[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "spawn")
        .unwrap();
    let spawn_enum: Vec<&str> = spawn_tool["inputSchema"]["properties"]["kind"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(spawn_enum.contains(&"kimi"));
    assert!(spawn_enum.contains(&"kimi-code"));
    assert!(spawn_enum.contains(&"kimi-cli"));
    assert!(spawn_enum.contains(&"dsh"));
    assert!(!spawn_enum.contains(&"bash"));

    let mcp_kimi = frames[1]["result"]["structuredContent"]["data"]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "kimi")
        .unwrap();
    assert_eq!(mcp_kimi["allowed"], true);
    assert_eq!(mcp_kimi["installed"], true);
    assert_eq!(mcp_kimi["verified"], false);
    assert_eq!(
        mcp_kimi["binary_path"],
        kimi_alias.to_string_lossy().as_ref()
    );
    assert!(!sb.mock_state.join("paid_model.log").exists());
}

#[test]
fn kimi_doctor_layered_diagnostics_unverified_honesty_and_dual_host_identity() {
    let sb = KimiSandbox::new();
    sb.install_mock_herdr();
    sb.install_mock_hc();
    let app_path = sb.create_mock_herdr_app("0.1.21");
    // Place patmat symlink on PATH + sidebar config so install layer passes cleanly.
    let patmat_shim = sb.bin_dir.join("patmat");
    write_exec(&patmat_shim, "#!/bin/sh\nVERSION=0.1.0\n");
    fs::create_dir_all(sb.home_dir.join(".config/herdr")).unwrap();
    fs::write(
        sb.home_dir.join(".config/herdr/config.toml"),
        "[ui.sidebar.agents]\nrows = [[\"state_icon\", { token = \"$short\", bold = true }], [\"agent\", \"$role\"], [\"$doing\"]]\n",
    )
    .unwrap();

    // Decoy Kimi under `$MOCK_HOME/.kimi-code/bin/kimi` (NOT on PATH) -> MUST be ignored in test mode!
    sb.install_guard_cli(&sb.home_dir.join(".kimi-code/bin"), "kimi", "kimi 1.15.0");

    let doc_absent = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATMAT_HERDR_APP_PATH", &app_path)
        .output()
        .unwrap();
    assert_eq!(doc_absent.status.code(), Some(0));
    let absent_json: Value = serde_json::from_slice(&doc_absent.stdout).unwrap();
    let absent_checks = absent_json["data"]["checks"].as_array().unwrap();
    let login_absent = find_check(absent_checks, "login", "kimi");
    assert_eq!(login_absent["status"], "not_applicable");
    assert_eq!(login_absent["login_status"], "not_installed");
    assert!(
        !absent_checks
            .iter()
            .any(|c| c["layer"] == "version" && c["component"] == "kimi"),
        "isolated test mode must not detect decoy ~/.kimi-code/bin/kimi"
    );

    // Install `kimi-cli` alias on sandbox PATH -> doctor discovers it, reports honest `unverified`
    // + `evidence=untested` + `login_status=unknown`, stays non-blocking (exit 0), zero paid calls!
    let kimi_cli_bin = sb.install_guard_cli(&sb.bin_dir, "kimi-cli", "kimi-cli, version 0.58.0");
    let doc_present = sb
        .cmd(&["doctor", "--no-start", "--json"])
        .env("PATMAT_HERDR_APP_PATH", &app_path)
        .output()
        .unwrap();
    assert_eq!(
        doc_present.status.code(),
        Some(0),
        "unverified kimi must stay non-blocking: {}",
        String::from_utf8_lossy(&doc_present.stdout)
    );
    let present_json: Value = serde_json::from_slice(&doc_present.stdout).unwrap();
    let checks = present_json["data"]["checks"].as_array().unwrap();

    let inst_kimi = find_check(checks, "install", "cli_kimi");
    assert_eq!(inst_kimi["status"], "not_applicable");
    assert_eq!(inst_kimi["path"], kimi_cli_bin.to_string_lossy().as_ref());

    let ver_kimi = find_check(checks, "version", "kimi");
    assert_eq!(ver_kimi["status"], "warn");
    assert_eq!(ver_kimi["code"], "version_unverified");
    assert_eq!(ver_kimi["version"], "0.58.0");
    assert_eq!(ver_kimi["version_status"], "unverified");
    assert_eq!(ver_kimi["compatibility"], "unverified");
    assert_eq!(ver_kimi["evidence"], "untested");
    assert!(ver_kimi.get("tested_version").is_none() || ver_kimi["tested_version"].is_null());
    assert_eq!(ver_kimi["path"], kimi_cli_bin.to_string_lossy().as_ref());

    let login_kimi = find_check(checks, "login", "kimi");
    assert_eq!(login_kimi["status"], "unknown");
    assert_eq!(login_kimi["code"], "login_unknown");
    assert_eq!(login_kimi["login_status"], "unknown");
    assert_eq!(login_kimi["reason"], "no_reliable_local_signal");
    assert_eq!(login_kimi["path"], kimi_cli_bin.to_string_lossy().as_ref());
    assert!(!sb.mock_state.join("paid_model.log").exists());

    // Active `doctor` inside an unreported `hc` Kimi terminal (with truncated title `Kimi Cod`
    // corroborated by `program.name`) surfaces the read-only discovery boundary cleanly, and CLI
    // matches MCP `tools/call doctor` 1-to-1.
    fs::write(
        sb.mock_state.join("agents.json"),
        r#"{"result":{"agents":[]}}"#,
    )
    .unwrap();
    fs::write(
        sb.mock_state.join("terminals.json"),
        json!({
            "result": {
                "terminals": [{
                    "address": "t3",
                    "name": "t3",
                    "state": "live",
                    "reported": false,
                    "turn": 1,
                    "pid": 6103,
                    "created_ms": 1700000000603_i64,
                    "cwd": "/tmp",
                    "foreground": {"name": "Kimi Cod", "pid": 6103},
                    "program": {"name": kimi_cli_bin.to_string_lossy(), "pid": 6103},
                    "status": null,
                    "labels": {"patmat.name": "k-trunc"}
                }]
            }
        })
        .to_string(),
    )
    .unwrap();

    let cli_hc_doc = sb
        .cmd(&["doctor", "--json"])
        .env("PATMAT_HERDR_APP_PATH", &app_path)
        .env("HERDR_ENV", "0")
        .env("HC_TERMINAL_ID", "t3")
        .output()
        .unwrap();
    assert_eq!(
        cli_hc_doc.status.code(),
        Some(0),
        "active doctor in unreported hc kimi must exit 0: {}",
        String::from_utf8_lossy(&cli_hc_doc.stdout)
    );
    let cli_json: Value = serde_json::from_slice(&cli_hc_doc.stdout).unwrap();
    let cli_id = find_check(
        cli_json["data"]["checks"].as_array().unwrap(),
        "identity",
        "hc",
    );
    assert_eq!(cli_id["status"], "warn");
    assert_eq!(cli_id["code"], "capability_unverified");
    assert_eq!(cli_id["reason"], "unreported_hc_agent");
    assert_eq!(cli_id["pane_located"], true);
    assert_eq!(cli_id["incarnation_verified"], true);
    assert_eq!(cli_id["target"], "t3");

    let mcp_out = sb.run_with_stdin(
        &["mcp"],
        &[
            ("PATMAT_HERDR_APP_PATH", app_path.to_str().unwrap()),
            ("HERDR_ENV", "0"),
            ("HC_TERMINAL_ID", "t3"),
        ],
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"doctor","arguments":{"no_start":false}}}"#,
    );
    assert!(mcp_out.status.success());
    let mcp_frame: Value = serde_json::from_slice(&mcp_out.stdout).unwrap();
    let mcp_id = find_check(
        mcp_frame["result"]["structuredContent"]["data"]["checks"]
            .as_array()
            .unwrap(),
        "identity",
        "hc",
    );
    assert_eq!(mcp_id, cli_id);
    assert!(!sb.mock_state.join("paid_model.log").exists());
}

#[test]
fn kimi_mods_main_js_and_rust_identity_parity() {
    use patmat_core::identity::{
        classify_hc_terminal_with_status, is_shell_name, recognize_agent_process,
    };

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let main_js = manifest_dir.join("../../mods/patmat/main.js");
    assert!(
        main_js.is_file(),
        "missing mods/patmat/main.js at {}",
        main_js.display()
    );

    // Exhaustively test every prefix (len 1..full) of all Kimi truncatable titles, whitespace
    // trimming, path prefixes, shells, excluded runtimes, and versioned binaries so Rust and
    // `mods/patmat/main.js` stay mathematically locked together.
    let mut fg_candidates: Vec<String> = vec![
        "".into(),
        "   ".into(),
        "zsh".into(),
        "  zsh  ".into(),
        "/bin/bash ".into(),
        " -zsh ".into(),
        "kimi-1.2".into(),
        "kimi-wrapper".into(),
        "kimi-code-worker".into(),
        "node".into(),
        "dsh".into(),
        "python3".into(),
        "Kimi ".into(),
        "  kimi-  ".into(),
        "/Users/demo/.kimi-code/bin/kimi-code".into(),
        "/Users/demo/.local/bin/kimi-cli ".into(),
    ];
    for full in ["kimi code", "kimi-code", "kimi-cli", "Kimi Code"] {
        for len in 1..=full.len() {
            fg_candidates.push(full[..len].to_string());
        }
    }

    let prog_candidates: &[Option<&str>] = &[
        None,
        Some("   "),
        Some("zsh"),
        Some(" /bin/zsh "),
        Some("/Users/demo/.kimi-code/bin/kimi"),
        Some("/Users/demo/.kimi-code/bin/kimi-code"),
        Some("/opt/homebrew/bin/kimi-cli"),
        Some("Kimi Code"),
    ];

    let mut cases: Vec<Value> = Vec::new();
    for fg in &fg_candidates {
        for &prog in prog_candidates {
            for labeled in [false, true] {
                cases.push(json!({
                    "state": "live",
                    "reported": false,
                    "foreground": { "name": fg },
                    "program": prog.map(|p| json!({ "name": p })),
                    "labels": if labeled { json!({ "patmat.name": "k-case" }) } else { json!({}) },
                }));
            }
        }
    }

    let shell_samples = [
        "zsh",
        "  zsh  ",
        "/bin/bash ",
        " -zsh",
        "FISH",
        "pwsh",
        "kimi",
        "kimi-",
        "Kimi Cod",
        "   ",
        "",
    ];

    let payload = json!({
        "cases": cases,
        "shells": shell_samples,
    });

    let js_driver = r#"
import fs from "node:fs";
const src = fs.readFileSync(process.argv[1], "utf8");
const start = src.indexOf("const SHELL_RE =");
const end = src.indexOf("export default class PatMat");
if (start < 0 || end < 0) throw new Error("failed to locate helper block in mods/patmat/main.js");
const helpers = new Function(
  `${src.slice(start, end)}; return { isShell, isKnownTerminalAgent, isListedTerminal };`
)();
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const shellResults = input.shells.map((s) => Boolean(helpers.isShell(s)));
const caseResults = input.cases.map((k) => ({
  known: Boolean(helpers.isKnownTerminalAgent(k)),
  listed: Boolean(helpers.isListedTerminal(k)),
}));
process.stdout.write(JSON.stringify({ shellResults, caseResults }));
"#;

    let mut child = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(js_driver)
        .arg(&main_js)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("node must be available to verify mods/patmat/main.js parity");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "node parity harness failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let js_out: Value = serde_json::from_slice(&out.stdout).unwrap();
    let js_shells = js_out["shellResults"].as_array().unwrap();
    for (s, js_val) in shell_samples.iter().zip(js_shells.iter()) {
        assert_eq!(
            js_val.as_bool().unwrap(),
            is_shell_name(s),
            "isShell mismatch between mods/patmat/main.js and Rust is_shell_name for {s:?}"
        );
    }

    let js_cases = js_out["caseResults"].as_array().unwrap();
    for (case, js_res) in cases.iter().zip(js_cases.iter()) {
        let fg = case["foreground"]["name"].as_str();
        let prog = case["program"].get("name").and_then(Value::as_str);
        let patmat_name = case["labels"].get("patmat.name").and_then(Value::as_str);

        let rust_known = recognize_agent_process(fg, prog).is_some();
        let rust_listed =
            classify_hc_terminal_with_status("live", false, fg, prog, patmat_name, None, true)
                .listed;

        assert_eq!(
            js_res["known"].as_bool().unwrap(),
            rust_known,
            "isKnownTerminalAgent mismatch for fg={fg:?} prog={prog:?}"
        );
        assert_eq!(
            js_res["listed"].as_bool().unwrap(),
            rust_listed,
            "isListedTerminal mismatch for fg={fg:?} prog={prog:?} label={patmat_name:?}"
        );
    }
}
