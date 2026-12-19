#![cfg(feature = "test-support")]
//! Unified same-version Phase 1 acceptance suite for Issue #20 (`[17] 第一期总验收`).
//!
//! Proves end-to-end on the exact candidate revision (compiled `patmat-rs` binary, isolated
//! daemon, SQLite store, mock `herdr` + `hc` hosts, real `dsh-bridge` + Node fake ACP peer,
//! and zero paid model calls):
//!
//! 1. Concurrent multi-client daemon sharing (ordinary peers via CLI & MCP, explicit
//!    `patmat manage` CLI, paired Desktop MCP with full provenance chain verification, and a
//!    `dsh --profile acp` peer with zero pane-input writes) on ONE single daemon; parallel asks
//!    with out-of-order replies; rename continuity; unknown ID, unlinked legacy ID, wrong
//!    recipient, wrong explicit target, same-name incarnation replacement, and duplicate
//!    concurrent reply rejection; and `--refuse` as a valid final non-accepted answer.
//! 2. Wait timeout without cancelling asks, requester disconnect + late reply recovery,
//!    post-commit notification failure, `delivery_unknown` with zero auto-redispatch and late
//!    reply preservation, daemon restart durability with zero duplicate notifications, and
//!    partial host outage resilience.
//! 3. Layered `doctor --json --no-start` (plain terminal vs inside host + active MCP parity)
//!    and original CLI/MCP compatibility (outside-host & nested-host gating, `who --json`
//!    schema + shell exclusion, Chinese `card` updates/clears, one-way `tell`, and CLI<->MCP
//!    envelope/ID consistency).

#[path = "common/desktop.rs"]
mod desktop_common;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use desktop_common::{mock_helper_launch_chain, mock_process_node_with_role, mock_signed_sig};
use patmat::desktop::claude::{
    CLIENT_ID as CLAUDE_DESKTOP_ID, DISCLAIMER_HELPER_RELATIVE_PATH, DISCLAIMER_HELPER_SIGNING_ID,
    EXPECTED_BUNDLE_ID as CLAUDE_BUNDLE_ID, EXPECTED_TEAM_ID as CLAUDE_TEAM_ID,
};
use patmat::desktop::{ProcessArgvRole, SigningPolicy, VerifiedChain};

fn claude_disclaimer_chain(claude_app: &Path, patmat_bin: &Path) -> VerifiedChain {
    let helper = mock_process_node_with_role(
        0,
        0,
        0,
        claude_app.join(DISCLAIMER_HELPER_RELATIVE_PATH),
        true,
        mock_signed_sig(
            DISCLAIMER_HELPER_SIGNING_ID,
            CLAUDE_TEAM_ID,
            SigningPolicy::AppleGenericDeveloperId,
            false,
        ),
        Some(ProcessArgvRole::ClaudeDisclaimerMcp),
    );
    mock_helper_launch_chain(
        claude_app,
        CLAUDE_BUNDLE_ID,
        CLAUDE_TEAM_ID,
        vec![helper],
        patmat_bin,
    )
}
use serde_json::{Value, json};
use tempfile::TempDir;

struct AcceptanceSandbox {
    _root: TempDir,
    _sock_dir: TempDir,
    bin_dir: PathBuf,
    home_dir: PathBuf,
    selftest_ws: PathBuf,
    work_dir: PathBuf,
    dsh_home: PathBuf,
    mock_state: PathBuf,
    state_dir: PathBuf,
    socket_path: PathBuf,
    apps_dir: PathBuf,
}

impl AcceptanceSandbox {
    fn new() -> Self {
        let root = TempDir::new().expect("create temp root");
        let sock_dir = tempfile::Builder::new()
            .prefix("pmacc-")
            .tempdir_in(if cfg!(target_os = "macos") {
                std::path::PathBuf::from("/private/tmp")
            } else if cfg!(unix) {
                std::path::PathBuf::from("/tmp")
            } else {
                std::env::temp_dir()
            })
            .expect("create short socket dir in /private/tmp");
        fs::set_permissions(sock_dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 sock_dir");

        let bin_dir = root.path().join("bin");
        let home_dir = root.path().join("home");
        let selftest_ws = root.path().join("selftest_ws");
        let work_dir = selftest_ws.join("work");
        let dsh_home = selftest_ws.join("dsh_home");
        let mock_state = root.path().join("mock-state");
        let state_dir = root.path().join("daemon-state");
        let apps_dir = root.path().join("Applications");
        for dir in [
            &bin_dir,
            &home_dir,
            &selftest_ws,
            &work_dir,
            &dsh_home,
            &mock_state,
            &state_dir,
            &apps_dir,
        ] {
            fs::create_dir_all(dir).expect("create sandbox dir");
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 dir");
        }

        let socket_path = sock_dir.path().join("d.sock");
        Self {
            _root: root,
            _sock_dir: sock_dir,
            bin_dir,
            home_dir,
            selftest_ws,
            work_dir,
            dsh_home,
            mock_state,
            state_dir,
            socket_path,
            apps_dir,
        }
    }

    fn allow_test_selftest_harness(&self) {
        let exe = fs::canonicalize(std::env::current_exe().expect("current_exe"))
            .expect("canonicalize test harness exe");
        let policy_path = self.state_dir.join("test_selftest_policy.json");
        fs::write(
            &policy_path,
            serde_json::to_string_pretty(&json!({
                "allowed_executables": [exe.to_string_lossy()],
            }))
            .unwrap(),
        )
        .expect("write test_selftest_policy.json");
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 test_selftest_policy.json");
    }

    fn begin_selftest_run(
        &self,
        run_id: &str,
        host: &str,
        allowed_ops: &[&str],
    ) -> (String, String) {
        self.allow_test_selftest_harness();
        let resp = self.rpc(
            "selftest",
            "selftest",
            json!({
                "action": "run_begin",
                "run_id": run_id,
                "allowed_hosts": [host],
                "allowed_ops": allowed_ops,
                "workspace_root": self.selftest_ws.to_string_lossy(),
                "allow_existing_auth": false,
                "ttl_secs": 300,
            }),
        );
        assert!(
            resp.get("error").is_none(),
            "selftest run_begin failed: {resp}"
        );
        (
            resp["result"]["run_id"].as_str().unwrap().to_string(),
            resp["result"]["auth_token"].as_str().unwrap().to_string(),
        )
    }

    fn patmat_bin(&self) -> PathBuf {
        PathBuf::from(env!("CARGO_BIN_EXE_patmat-rs"))
    }

    fn path_env(&self) -> String {
        let mut dirs = vec![self.bin_dir.display().to_string()];
        for tool in ["jq", "node"] {
            if let Some(dir) = Command::new("which")
                .arg(tool)
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|s| {
                    Path::new(s.trim())
                        .parent()
                        .map(|p| p.display().to_string())
                })
                .filter(|dir| !dirs.contains(dir))
            {
                dirs.push(dir);
            }
        }
        for fallback in [
            "/opt/homebrew/bin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
        ] {
            let s = fallback.to_string();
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

    fn run_cmd(&self, args: &[&str], envs: &[(&str, &str)], stdin: Option<&str>) -> Output {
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

    fn approve_cli_auth(&self) {
        fs::write(
            self.state_dir.join("test_auth_policy.json"),
            serde_json::to_string(&json!({ "mode": "approve" })).unwrap(),
        )
        .unwrap();
    }

    fn set_mock_chain(&self, client_id: &str, chain: &patmat::desktop::VerifiedChain) {
        let mut chains = HashMap::new();
        chains.insert(client_id.to_string(), chain.clone());
        fs::write(
            self.state_dir.join("test_origin_policy.json"),
            serde_json::to_string(&json!({
                "allow_mock_bundles": true,
                "chains": chains,
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn create_mock_app(&self, name: &str, bundle_id: &str, team_id: &str) -> PathBuf {
        let app = self.apps_dir.join(format!("{name}.app"));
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
                "signing_policy": SigningPolicy::AppleGenericDeveloperId,
                "designated_requirement": dr,
                "signature_valid": true,
            }))
            .unwrap(),
        )
        .unwrap();
        let bin = macos.join(name);
        fs::write(&bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::canonicalize(&app).unwrap()
    }

    fn daemon_status(&self) -> Value {
        let out = self.run_cmd(&["daemon", "status", "--json"], &[], None);
        assert!(
            out.status.success(),
            "daemon status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("parse daemon status")
    }

    fn daemon_id(&self) -> String {
        self.daemon_status()["data"]["daemon_id"]
            .as_str()
            .expect("daemon_id")
            .to_string()
    }

    fn active_waiters(&self) -> u64 {
        self.daemon_status()["data"]["active_waiters"]
            .as_u64()
            .unwrap_or(0)
    }

    fn wait_for_waiters(&self, target: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.active_waiters() == target {
                return true;
            }
            thread::sleep(Duration::from_millis(25));
        }
        self.active_waiters() == target
    }

    fn rpc(&self, client_kind: &str, method: &str, params: Value) -> Value {
        let stream = UnixStream::connect(&self.socket_path).expect("connect daemon sock");
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        writeln!(
            writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "hello",
                "params": {
                    "proto": 1,
                    "client_version": "0.1.0",
                    "client_kind": client_kind,
                }
            })
        )
        .unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();

        writeln!(
            writer,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": method,
                "params": params,
            })
        )
        .unwrap();
        writer.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim()).expect("parse daemon rpc response")
    }

    fn deliveries(&self) -> Vec<Value> {
        let Ok(raw) = fs::read_to_string(self.mock_state.join("deliveries")) else {
            return Vec::new();
        };
        raw.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("parse delivery json"))
            .collect()
    }

    fn dsh_pane_write_count(&self) -> usize {
        fs::read_to_string(self.mock_state.join("dsh_pane_writes.log"))
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0)
    }

    fn install_fake_dsh(&self) -> PathBuf {
        let fake_dsh = self.bin_dir.join("dsh");
        let peer = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("dsh")
            .join("fake_acp_peer.mjs");
        let acp_log = self.mock_state.join("acp.log");
        let wrapper = format!(
            "#!/bin/sh\nexport FAKE_ACP_LOG={}\nexec node {} \"$@\"\n",
            sh_quote(&acp_log.to_string_lossy()),
            sh_quote(&peer.to_string_lossy()),
        );
        write_exec(&fake_dsh, &wrapper);
        fake_dsh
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

    /// Unified mock `herdr` supporting multi-session rosters, rename, card metadata,
    /// per-pane blocking, `stalled_advance` (`delivery_unknown`), `pane run` + `pane process-info`
    /// for `dsh-bridge`, and strict pane-input spy on `w1:p4` (`dsh` pane).
    fn install_mock_herdr(&self) {
        let script = r#"#!/usr/bin/env bash
set -euo pipefail
state=${MOCK_STATE:?}
printf '%s\n' "$*" >>"$state/herdr.log"
sock="${HERDR_SOCKET_PATH:-default}"

resolve_agents_file() {
  if [ -f "$state/session_agents.json" ] && jq -e --arg s "$sock" 'has($s)' "$state/session_agents.json" >/dev/null 2>&1; then
    local f="$state/tmp_agents_$$.json"
    jq -c --arg s "$sock" '.[$s]' "$state/session_agents.json" >"$f"
    printf '%s' "$f"
  else
    printf '%s' "$state/agents.json"
  fi
}

update_agents() {
  local expr=$1
  shift
  if [ -f "$state/session_agents.json" ] && jq -e --arg s "$sock" 'has($s)' "$state/session_agents.json" >/dev/null 2>&1; then
    local tmp
    tmp=$(mktemp)
    jq "$@" --arg s "$sock" "(.[\$s].result.agents) |= ($expr)" "$state/session_agents.json" >"$tmp"
    mv "$tmp" "$state/session_agents.json"
  else
    local tmp
    tmp=$(mktemp)
    jq "$@" ".result.agents |= ($expr)" "$state/agents.json" >"$tmp"
    mv "$tmp" "$state/agents.json"
  fi
}

case "${1:-}" in
  --version)
    printf 'herdr 0.9.5-mock\n'
    ;;
  integration)
    printf 'claude: current (/mock)\ncodex: current (/mock)\n'
    ;;
  session)
    if [ "${2:-}" = list ] && [ -f "$state/sessions.json" ]; then
      cat "$state/sessions.json"
    fi
    ;;
  agent)
    sub=${2:-}; shift 2
    case "$sub" in
      list)
        af=$(resolve_agents_file)
        cat "$af"
        case "$af" in "$state/tmp_agents_"*) rm -f "$af" ;; esac
        ;;
      get)
        target=$1
        af=$(resolve_agents_file)
        out=$(jq -c --arg t "$target" '[.result.agents[] | select(.pane_id == $t or .name == $t)][0] // empty | {result:{agent:.}}' "$af")
        case "$af" in "$state/tmp_agents_"*) rm -f "$af" ;; esac
        if [ -z "$out" ]; then
          printf '{"error":{"code":"not_found","message":"no agent %s"}}\n' "$target" >&2
          exit 1
        fi
        printf '%s\n' "$out"
        ;;
      rename)
        pane=$1 newname=$2
        update_agents 'map(if .pane_id == $p then .name = $n else . end)' --arg p "$pane" --arg n "$newname"
        printf '{"result":{"ok":true}}\n'
        ;;
      prompt)
        target=$1 text=$2
        if [ -f "$state/dsh_panes" ] && grep -Fxq "$target" "$state/dsh_panes"; then
          jq -cn --arg p "$target" --arg t "$text" '{host:"herdr", pane:$p, text:$t}' >>"$state/dsh_pane_writes.log"
          printf '{"error":{"code":"forbidden_pane_input","message":"dsh pane input forbidden"}}\n' >&2
          exit 99
        fi
        mode=$(cat "$state/prompt_mode" 2>/dev/null || echo ok)
        if [ -f "$state/blocked_panes" ] && grep -Fxq "$target" "$state/blocked_panes"; then
          mode="blocked"
        fi
        if [ "$mode" != blocked ] && [ "$mode" != rejected ]; then
          jq -cn --arg s "$sock" --arg p "$target" --arg t "$text" '{host:"herdr", socket:$s, pane:$p, text:$t}' >>"$state/deliveries"
        fi
        case "$mode" in
          ok) printf '{"result":{"ok":true}}\n' ;;
          blocked) printf '{"error":{"code":"agent_blocked","message":"blocked"}}\n' >&2; exit 1 ;;
          rejected) printf '{"error":{"code":"pane_closed","message":"pane closed"}}\n' >&2; exit 1 ;;
          stalled_advance)
            update_agents 'map(if (.pane_id == $t or .name == $t) then .state_change_seq = ((.state_change_seq // 0) + 1) else . end)' --arg t "$target"
            printf '{"error":{"code":"agent_prompt_stalled","message":"stalled"}}\n' >&2
            exit 1
            ;;
        esac
        ;;
      read)
        target=$1
        if [ -f "$state/screen_${target}" ]; then
          cat "$state/screen_${target}"
        elif [ -f "$state/screen" ]; then
          cat "$state/screen"
        else
          printf '\033[1m›\033[0m \033[2mAsk to do anything\033[0m\n  ? for shortcuts\n'
        fi
        ;;
      send-keys)
        target=${1:-}
        if [ -f "$state/dsh_panes" ] && grep -Fxq "$target" "$state/dsh_panes"; then
          jq -cn --arg p "$target" '{host:"herdr", cmd:"send-keys", pane:$p}' >>"$state/dsh_pane_writes.log"
          exit 99
        fi
        printf '{"result":{"ok":true}}\n'
        ;;
    esac
    ;;
  pane)
    sub=${2:-}; shift 2
    case "$sub" in
      run)
        pane_id=$1; shift
        cmd_str="$*"
        node -e '
          const fs = require("node:fs");
          const { spawn } = require("node:child_process");
          const [stateDir, paneId, cmdStr] = process.argv.slice(1);
          const child = spawn("/bin/sh", ["-c", cmdStr], { detached: true, stdio: "ignore", env: process.env });
          child.unref();
          const p = `${stateDir}/pane_procs.json`;
          let db = {};
          try { db = JSON.parse(fs.readFileSync(p, "utf8")); } catch {}
          db[paneId] = { fg_name: "patmat-rs", fg_pid: child.pid };
          fs.writeFileSync(p, JSON.stringify(db));
          process.stdout.write(JSON.stringify({ ok: true, pid: child.pid }) + "\n");
        ' "$state" "$pane_id" "$cmd_str"
        ;;
      process-info)
        pane_id=""
        while [ $# -gt 0 ]; do
          if [ "$1" = "--pane" ]; then pane_id=$2; shift 2; else shift; fi
        done
        node -e '
          const fs = require("node:fs");
          const [stateDir, paneId] = process.argv.slice(1);
          const p = `${stateDir}/pane_procs.json`;
          let db = {};
          try { db = JSON.parse(fs.readFileSync(p, "utf8")); } catch {}
          const rec = db[paneId];
          let alive = false;
          if (rec && rec.fg_pid > 0) {
            try { process.kill(rec.fg_pid, 0); alive = true; } catch {}
          }
          const fg = alive ? [{ name: rec.fg_name, pid: rec.fg_pid }] : [{ name: "zsh", pid: process.pid }];
          process.stdout.write(JSON.stringify({
            id: "cli:pane:process_info",
            result: {
              process_info: { pane_id: paneId, foreground_processes: fg, shell_pid: process.pid },
              type: "pane_process_info"
            }
          }) + "\n");
        ' "$state" "$pane_id"
        ;;
      report-metadata)
        pane=$1; shift
        while [ $# -gt 0 ]; do
          case "$1" in
            --token)
              kv=$2; k=${kv%%=*}; v=${kv#*=}
              update_agents 'map(if .pane_id == $p then .tokens[$k] = $v else . end)' --arg p "$pane" --arg k "$k" --arg v "$v"
              shift 2 ;;
            --clear-token)
              k=$2
              update_agents 'map(if .pane_id == $p then del(.tokens[$k]) else . end)' --arg p "$pane" --arg k "$k"
              shift 2 ;;
            --source | --ttl-ms) shift 2 ;;
            *) shift ;;
          esac
        done
        printf '{"result":{"ok":true}}\n'
        ;;
      get)
        printf '{"error":{"code":"not_found","message":"no pane"}}\n' >&2
        exit 1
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
if [ -f "$state/hc_down" ]; then
  printf 'herdr-core is not running\n' >&2
  exit 1
fi
case "${1:-}" in
  --version)
    printf 'hc 0.1.23-mock\n'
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
    while [ $# -gt 0 ]; do
      case "$1" in
        --rm)
          k=$2
          jq --arg a "$addr" --arg k "$k" '.result.terminals |= map(if .address == $a then del(.labels[$k]) else . end)' "$tmp" >"$tmp.2"
          mv "$tmp.2" "$tmp"
          shift 2 ;;
        *=*)
          k=${1%%=*}; v=${1#*=}
          jq --arg a "$addr" --arg k "$k" --arg v "$v" '.result.terminals |= map(if .address == $a then .labels[$k] = $v else . end)' "$tmp" >"$tmp.2"
          mv "$tmp.2" "$tmp"
          shift ;;
        *) shift ;;
      esac
    done
    mv "$tmp" "$state/terminals.json"
    printf '{"ok":true}\n'
    ;;
  send)
    addr=$2; text=$3
    mode=$(cat "$state/send_mode" 2>/dev/null || echo started)
    if [ "$mode" != blocked ]; then
      jq -cn --arg p "$addr" --arg t "$text" '{host:"hc", socket:"default", pane:$p, text:$t}' >>"$state/deliveries"
    fi
    case "$mode" in
      started) printf '{"started":true}\n' ;;
      unstarted) printf '{"started":false}\n' ;;
      blocked) printf '{"error":{"kind":"blocked","message":"blocked"}}\n' >&2; exit 1 ;;
    esac
    ;;
esac
"#;
        write_exec(&self.bin_dir.join("hc"), script);
    }

    fn seed_two_host_world(&self) -> (String, String, String) {
        self.install_mock_herdr();
        self.install_mock_hc();

        let sock_alpha = self.mock_state.join("alpha.sock");
        let sock_beta = self.mock_state.join("beta.sock");
        fs::write(&sock_alpha, "mock").unwrap();
        fs::write(&sock_beta, "mock").unwrap();
        let sock_a = fs::canonicalize(&sock_alpha)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let sock_b = fs::canonicalize(&sock_beta)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let meta_a = fs::metadata(&sock_a).unwrap();
        let host_gen_a = format!("sock:{}:{}", meta_a.dev(), meta_a.ino());

        fs::write(
            self.mock_state.join("sessions.json"),
            serde_json::to_string(&json!({
                "sessions": [
                    { "name": "alpha", "socket_path": sock_a, "running": true, "generation": host_gen_a },
                    { "name": "beta", "socket_path": sock_b, "running": true, "generation": "gen-beta-1" }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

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
                            },
                            {
                                "pane_id": "w1:p3", "name": "qa", "agent": "claude",
                                "agent_status": "idle", "cwd": "/tmp/alpha-qa", "tab_id": "t3",
                                "state_change_seq": 1, "agent_session": { "value": "alpha-qa-1" },
                                "tokens": { "name": "qa", "short": "测试", "role": "Alpha QA", "doing": "verify" }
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
                            }
                        ]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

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
                            "labels": { "patmat.name": "ops", "patmat.short": "运维", "patmat.role": "Infra", "patmat.doing": "monitor" }
                        },
                        {
                            "address": "t2",
                            "state": "live",
                            "reported": true,
                            "cwd": "/tmp/hc-worker",
                            "created_ms": 1797118201000_u64,
                            "terminal_id": "hc-term-worker-1",
                            "foreground": { "name": "codex", "pid": 4002 },
                            "program": { "name": "codex", "pid": 4002 },
                            "status": { "app": "codex", "state": "idle" },
                            "labels": { "patmat.name": "worker", "patmat.short": "工人", "patmat.role": "Worker", "patmat.doing": "idle" }
                        },
                        {
                            "address": "t9",
                            "state": "live",
                            "reported": false,
                            "cwd": "/tmp/hc-shell",
                            "created_ms": 1797118202000_u64,
                            "terminal_id": "hc-term-shell-9",
                            "foreground": { "name": "zsh", "pid": 4099 },
                            "program": { "name": "zsh", "pid": 4099 },
                            "status": null,
                            "labels": { "patmat.name": "ghost-shell" }
                        }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        (sock_a, sock_b, host_gen_a)
    }

    fn stop_daemon(&self) {
        for _ in 0..20 {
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

impl Drop for AcceptanceSandbox {
    fn drop(&mut self) {
        self.stop_daemon();
    }
}

struct AcceptanceMcp {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
}

impl AcceptanceMcp {
    fn spawn(sb: &AcceptanceSandbox, args: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut cmd = sb.cmd(args);
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn mcp");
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

    fn init(&mut self) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        }));
        let resp = self.recv();
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        resp
    }

    fn tools_list(&mut self, id: i64) -> Value {
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list" }));
        self.recv()
    }

    fn call_tool(&mut self, id: i64, name: &str, arguments: Value) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }));
        self.recv()
    }

    fn kill(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for AcceptanceMcp {
    fn drop(&mut self) {
        self.kill();
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, body).expect("write executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// (a) Concurrent multi-client daemon sharing (ordinary CLI + ordinary MCP + explicit
/// `patmat manage` CLI + paired Desktop MCP + `dsh` ACP peer on ONE daemon), parallel asks
/// with out-of-order replies, rename continuity, validation/rejection matrix, and refusal as
/// final non-accepted answer.
#[test]
fn phase1_concurrent_multi_client_daemon_sharing_ordering_and_validation() {
    let sb = AcceptanceSandbox::new();
    let (sock_a, _sock_b, host_gen_a) = sb.seed_two_host_world();
    sb.approve_cli_auth();
    let fake_dsh_bin = sb.install_fake_dsh();
    fs::write(sb.mock_state.join("dsh_panes"), "w1:p4\n").unwrap();

    let web_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("HERDR_SOCKET_PATH", sock_a.as_str()),
    ];
    let db_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p2"),
        ("HERDR_SOCKET_PATH", sock_a.as_str()),
    ];
    let qa_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p3"),
        ("HERDR_SOCKET_PATH", sock_a.as_str()),
    ];
    let ops_env = [("HC_TERMINAL_ID", "t1")];

    // Pair Claude Desktop with a full v2 `Contents/Helpers/disclaimer` VerifiedChain fixture.
    let claude_app = sb.create_mock_app("Claude", CLAUDE_BUNDLE_ID, CLAUDE_TEAM_ID);
    let claude_chain = claude_disclaimer_chain(&claude_app, &sb.patmat_bin());
    sb.set_mock_chain(CLAUDE_DESKTOP_ID, &claude_chain);

    // 1. Concurrent cold-start across ordinary CLI, manage CLI, and pairing — MUST share ONE daemon.
    let pair_out = sb.run_cmd(
        &[
            "manage",
            "pair",
            CLAUDE_DESKTOP_ID,
            "--app",
            claude_app.to_str().unwrap(),
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        pair_out.status.success(),
        "pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );
    let shared_daemon_id = sb.daemon_id();

    // Launch a real `dsh --profile acp` peer (`dsh-acp@w1:p4`) attached to the SAME daemon
    // using an authenticated F3 selftest run context bound to the isolated workspace!
    let (selftest_run_id, selftest_token) = sb.begin_selftest_run(
        "st_phase1acceptance000000000001",
        "herdr",
        &["dsh_launch", "dsh_close", "run_end"],
    );
    let launch_dsh = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_launch",
            "run_id": selftest_run_id,
            "auth_token": selftest_token,
            "host": "herdr",
            "session_name": "alpha",
            "endpoint": sock_a,
            "host_generation": host_gen_a,
            "pane_id": "w1:p4",
            "full_name": "dsh-acp",
            "cwd": sb.work_dir.to_string_lossy(),
            "dsh_home": sb.dsh_home.to_string_lossy(),
            "patmat_bin": sb.patmat_bin().to_string_lossy(),
            "dsh_bin_override": fake_dsh_bin.to_string_lossy(),
        }),
    );
    assert!(
        launch_dsh.get("error").is_none(),
        "dsh_launch on shared daemon failed: {launch_dsh}"
    );
    assert_eq!(launch_dsh["result"]["mcp_mounted"], true);
    assert_eq!(launch_dsh["result"]["mcp_child_verified"], true);

    // Start ordinary MCP (web@w1:p1) and paired Desktop MCP (claude-desktop) concurrently.
    let mut web_mcp = AcceptanceMcp::spawn(&sb, &["mcp"], &web_env);
    web_mcp.init();
    let mut desktop_mcp = AcceptanceMcp::spawn(
        &sb,
        &["mcp", "--manage", "--client", CLAUDE_DESKTOP_ID],
        &[],
    );
    desktop_mcp.init();
    let desk_tools = desktop_mcp.tools_list(2)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert_eq!(desk_tools, vec!["list_agents", "ask_agent", "get_result"]);

    // Verify ALL 4 client classes see the SAME daemon_id and expected roster (including dsh-acp).
    assert_eq!(sb.daemon_id(), shared_daemon_id);
    let who_web = sb.run_cmd(&["who", "--json"], &web_env, None);
    assert!(who_web.status.success());
    let who_web_arr: Vec<Value> = serde_json::from_slice(&who_web.stdout).unwrap();
    assert!(
        who_web_arr.iter().any(|a| a["name"] == "dsh-acp"),
        "ordinary peer on shared daemon must discover dsh-acp peer: {who_web_arr:?}"
    );
    let mgr_who = sb.run_cmd(&["manage", "who", "--json"], &[], None);
    assert!(mgr_who.status.success());
    let mgr_who_doc: Value = serde_json::from_slice(&mgr_who.stdout).unwrap();
    assert_eq!(mgr_who_doc["ok"], true);
    assert_eq!(sb.daemon_id(), shared_daemon_id);

    // 2. Ordinary peer asks `dsh-acp` via ACP on the same daemon -> zero pane-input writes -> real
    //    mounted ordinary `patmat-rs mcp` child inside fake_acp_peer replies by ID!
    let ask_dsh = sb.run_cmd(
        &["ask", "dsh-acp", "--subject", "dsh-shared", "--json"],
        &web_env,
        Some("Check shared daemon ACP path REPLY_TOKEN:PM1R-DSH-ACC-01"),
    );
    assert!(
        ask_dsh.status.success(),
        "ask dsh-acp failed: {}",
        String::from_utf8_lossy(&ask_dsh.stderr)
    );
    let ask_dsh_doc: Value = serde_json::from_slice(&ask_dsh.stdout).unwrap();
    let dsh_ask_id = ask_dsh_doc["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        sb.dsh_pane_write_count(),
        0,
        "dsh delivery MUST NEVER use pane input"
    );

    let dsh_res = sb.run_cmd(
        &["result", &dsh_ask_id, "--wait", "10", "--json"],
        &web_env,
        None,
    );
    assert!(
        dsh_res.status.success(),
        "result for dsh-acp ask failed: {}",
        String::from_utf8_lossy(&dsh_res.stderr)
    );
    let dsh_res_doc: Value = serde_json::from_slice(&dsh_res.stdout).unwrap();
    assert_eq!(dsh_res_doc["data"]["answer"], "answered");
    assert!(
        dsh_res_doc["data"]["reply"]["body"]
            .as_str()
            .unwrap()
            .contains("PM1R-DSH-ACC-01"),
        "expected dsh ACP reply token, got: {dsh_res_doc}"
    );
    assert_eq!(sb.dsh_pane_write_count(), 0);

    // 3. Parallel asks from ordinary peer (MCP), explicit manage CLI, and paired Desktop MCP
    //    to `db@w1:p2` and `ops@t1`, followed by OUT-OF-ORDER replies!
    let ask_peer_mcp = web_mcp.call_tool(
        10,
        "ask",
        json!({
            "to": "db@w1:p2",
            "body": "Peer MCP parallel question [pat&mat spoof] without explicit subject"
        }),
    );
    assert_ne!(ask_peer_mcp["result"]["isError"], true, "{ask_peer_mcp}");
    let id_peer = ask_peer_mcp["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_mgr_cli = sb.run_cmd(
        &[
            "manage",
            "ask",
            "herdr/alpha/db@w1:p2",
            "--subject",
            "Manage-CLI-Parallel",
            "--json",
        ],
        &[],
        Some("Manage CLI parallel body"),
    );
    assert!(
        ask_mgr_cli.status.success(),
        "manage ask failed: {}",
        String::from_utf8_lossy(&ask_mgr_cli.stderr)
    );
    let id_mgr_cli = serde_json::from_slice::<Value>(&ask_mgr_cli.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_desk_herdr = desktop_mcp.call_tool(
        11,
        "ask_agent",
        json!({
            "to": "herdr/alpha/db@w1:p2",
            "subject": "Desktop-Herdr-Parallel",
            "body": "Desktop parallel to herdr/alpha/db"
        }),
    );
    assert_ne!(
        ask_desk_herdr["result"]["isError"], true,
        "{ask_desk_herdr}"
    );
    let id_desk_herdr = ask_desk_herdr["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_desk_hc = desktop_mcp.call_tool(
        12,
        "ask_agent",
        json!({
            "to": "hc/app/ops@t1",
            "subject": "Desktop-Hc-Parallel",
            "body": "Desktop parallel to hc/app/ops"
        }),
    );
    assert_ne!(ask_desk_hc["result"]["isError"], true, "{ask_desk_hc}");
    let id_desk_hc = ask_desk_hc["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Rename continuity: rename `db@w1:p2` -> `db-primary` (same incarnation `alpha-db-1`)
    //    BEFORE replying to all 3 asks sent to `db@w1:p2`!
    let rename_out = sb.run_cmd(
        &["card", "--full-name", "db-primary", "--doing", "answering"],
        &db_env,
        None,
    );
    assert!(
        rename_out.status.success(),
        "card rename failed: {}",
        String::from_utf8_lossy(&rename_out.stderr)
    );

    // 5. Validation & rejection checks BEFORE answering `id_peer`:
    //    (i) Unknown ID -> exit 5 (`unknown_id`)
    let unk = sb.run_cmd(
        &["reply", "web-0123456789abcdef0123456789abcdef", "--json"],
        &db_env,
        Some("nope"),
    );
    assert_eq!(unk.status.code(), Some(5));
    assert_eq!(
        serde_json::from_slice::<Value>(&unk.stdout).unwrap()["error"]["code"],
        "unknown_id"
    );

    //    (ii) Unlinked legacy 6-hex ID -> exit 5 (`legacy_unlinked`), zero delivery
    let before_legacy = sb.deliveries().len();
    let leg = sb.run_cmd(
        &["reply", "web@w1:p1", "--re", "web-a1b2c3", "--json"],
        &db_env,
        Some("legacy"),
    );
    assert_eq!(leg.status.code(), Some(5));
    assert_eq!(
        serde_json::from_slice::<Value>(&leg.stdout).unwrap()["error"]["code"],
        "legacy_unlinked"
    );
    assert_eq!(sb.deliveries().len(), before_legacy);

    //    (iii) Wrong recipient / impersonation (`qa@w1:p3` answering `id_peer`) -> exit 9 (`not_recipient`)
    let imp = sb.run_cmd(
        &["reply", &id_peer, "--json"],
        &qa_env,
        Some("spoofed reply"),
    );
    assert_eq!(imp.status.code(), Some(9));
    let imp_doc: Value = serde_json::from_slice(&imp.stdout).unwrap();
    assert_eq!(imp_doc["error"]["code"], "not_recipient");
    assert!(
        !String::from_utf8_lossy(&imp.stdout).contains("Peer MCP parallel"),
        "not_recipient must not leak ask body"
    );

    //    (iv) Wrong explicit target (`reply qa@w1:p3 --re <id_peer>` where requester was `web`) -> exit 9 (`target_mismatch`)
    let wrong_target = sb.run_cmd(
        &["reply", "qa@w1:p3", "--re", &id_peer, "--json"],
        &db_env,
        Some("wrong target"),
    );
    assert_eq!(wrong_target.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&wrong_target.stdout).unwrap()["error"]["code"],
        "target_mismatch"
    );

    // 6. Reply in REVERSE / OUT-OF-ORDER sequence:
    //    First `id_desk_hc` (from `hc/app/ops`), then `id_desk_herdr` (from renamed `db-primary`),
    //    then `id_mgr_cli` (with CONCURRENT duplicate reply race!), then `id_peer` (after rename!).
    let r_hc = sb.run_cmd(
        &["reply", &id_desk_hc, "--json"],
        &ops_env,
        Some("OUT_OF_ORDER_1_HC_OPS"),
    );
    assert!(
        r_hc.status.success(),
        "{}",
        String::from_utf8_lossy(&r_hc.stderr)
    );

    let r_desk_herdr = sb.run_cmd(
        &["reply", &id_desk_herdr, "--json"],
        &db_env,
        Some("OUT_OF_ORDER_2_DESK_HERDR"),
    );
    assert!(
        r_desk_herdr.status.success(),
        "renamed recipient must reply cleanly: {}",
        String::from_utf8_lossy(&r_desk_herdr.stderr)
    );

    // Concurrent duplicate reply race on `id_mgr_cli` (4 simultaneous threads -> strictly 1 winner!).
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for i in 0..4 {
        let b = Arc::clone(&barrier);
        let bin = sb.patmat_bin();
        let path_env = sb.path_env();
        let home = sb.home_dir.clone();
        let mock_state = sb.mock_state.clone();
        let state_dir = sb.state_dir.clone();
        let sock = sb.socket_path.clone();
        let sock_a_clone = sock_a.clone();
        let id_clone = id_mgr_cli.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            let mut cmd = Command::new(bin);
            cmd.args(["reply", &id_clone, "--json"])
                .env_clear()
                .env("PATH", path_env)
                .env("HOME", home)
                .env("MOCK_STATE", mock_state)
                .env("PATMAT_TEST_MODE", "1")
                .env("PATMAT_STATE_DIR", state_dir)
                .env("PATMAT_SOCKET", sock)
                .env("HERDR_ENV", "1")
                .env("HERDR_PANE_ID", "w1:p2")
                .env("HERDR_SOCKET_PATH", sock_a_clone)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(format!("CONCURRENT_WINNER_{i}").as_bytes())
                .unwrap();
            child.wait_with_output().unwrap()
        }));
    }
    let mut winners = 0usize;
    let mut already_answered = 0usize;
    for h in handles {
        let out = h.join().unwrap();
        match out.status.code() {
            Some(0) => winners += 1,
            Some(11) => {
                let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(doc["error"]["code"], "already_answered");
                already_answered += 1;
            }
            other => panic!(
                "unexpected duplicate-reply exit {other:?}: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        }
    }
    assert_eq!(winners, 1, "strictly one concurrent reply may win");
    assert_eq!(
        already_answered, 3,
        "other 3 concurrent replies must get already_answered"
    );

    // Finally reply to `id_peer` (still valid after rename!).
    let r_peer = sb.run_cmd(
        &["reply", &id_peer, "--json"],
        &db_env,
        Some("OUT_OF_ORDER_4_PEER_AFTER_RENAME"),
    );
    assert!(
        r_peer.status.success(),
        "{}",
        String::from_utf8_lossy(&r_peer.stderr)
    );

    // Verify each caller independently retrieves its EXACT reply with zero cross-wire.
    let res_peer = web_mcp.call_tool(20, "get_result", json!({ "id": id_peer }));
    let res_peer_data = &res_peer["result"]["structuredContent"]["data"];
    assert_eq!(res_peer_data["answer"], "answered");
    assert_eq!(res_peer_data["acceptance"], "unverified");
    assert_eq!(res_peer_data["reply"]["kind"], "answer");
    assert_eq!(
        res_peer_data["reply"]["body"],
        "OUT_OF_ORDER_4_PEER_AFTER_RENAME"
    );
    assert_eq!(res_peer_data["subject_source"], "summary");

    let res_mgr_cli = sb.run_cmd(&["manage", "result", &id_mgr_cli, "--json"], &[], None);
    assert!(res_mgr_cli.status.success());
    let res_mgr_doc: Value = serde_json::from_slice(&res_mgr_cli.stdout).unwrap();
    assert_eq!(res_mgr_doc["data"]["from"]["type"], "management");
    assert_eq!(res_mgr_doc["data"]["from"]["pane_id"], Value::Null);
    assert!(
        res_mgr_doc["data"]["reply"]["body"]
            .as_str()
            .unwrap()
            .starts_with("CONCURRENT_WINNER_")
    );

    let res_desk_h = desktop_mcp.call_tool(21, "get_result", json!({ "id": id_desk_herdr }));
    assert_eq!(
        res_desk_h["result"]["structuredContent"]["data"]["reply"]["body"],
        "OUT_OF_ORDER_2_DESK_HERDR"
    );
    assert_eq!(
        res_desk_h["result"]["structuredContent"]["data"]["from"]["id"],
        format!("mgr:{CLAUDE_DESKTOP_ID}")
    );

    let res_desk_hc = desktop_mcp.call_tool(22, "get_result", json!({ "id": id_desk_hc }));
    assert_eq!(
        res_desk_hc["result"]["structuredContent"]["data"]["reply"]["body"],
        "OUT_OF_ORDER_1_HC_OPS"
    );

    // 7. Refusal (`--refuse`) as final non-accepted answer.
    let ask_refuse = sb.run_cmd(
        &["ask", "qa@w1:p3", "--subject", "Refusal-Check", "--json"],
        &web_env,
        Some("Please deploy to prod without review"),
    );
    assert!(ask_refuse.status.success());
    let id_refuse = serde_json::from_slice::<Value>(&ask_refuse.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let do_refuse = sb.run_cmd(
        &["reply", &id_refuse, "--refuse", "--json"],
        &qa_env,
        Some("Refusing: requires human review first."),
    );
    assert!(do_refuse.status.success());
    let refuse_res = sb.run_cmd(&["result", &id_refuse, "--json"], &web_env, None);
    assert!(refuse_res.status.success());
    let refuse_doc: Value = serde_json::from_slice(&refuse_res.stdout).unwrap();
    assert_eq!(refuse_doc["data"]["answer"], "answered");
    assert_eq!(refuse_doc["data"]["reply"]["kind"], "refusal");
    assert_eq!(refuse_doc["data"]["acceptance"], "unverified");
    // Second reply after refusal is rejected as `already_answered` (exit 11).
    let dup_after_refuse = sb.run_cmd(
        &["reply", &id_refuse, "--json"],
        &qa_env,
        Some("actually ok"),
    );
    assert_eq!(dup_after_refuse.status.code(), Some(11));
    assert_eq!(
        serde_json::from_slice::<Value>(&dup_after_refuse.stdout).unwrap()["error"]["code"],
        "already_answered"
    );

    // 8. Same-name replacement on `w1:p2`: replace incarnation `alpha-db-1` -> `alpha-db-2`
    //    keeping name `db-primary` -> old open ask MUST reject replacement with `stale_instance` (exit 9).
    let ask_before_replace = sb.run_cmd(
        &[
            "ask",
            "db-primary@w1:p2",
            "--subject",
            "Pre-Replace",
            "--json",
        ],
        &web_env,
        Some("Sent to alpha-db-1"),
    );
    assert!(ask_before_replace.status.success());
    let id_pre_replace =
        serde_json::from_slice::<Value>(&ask_before_replace.stdout).unwrap()["data"]["id"]
            .as_str()
            .unwrap()
            .to_string();

    // Mutate session_agents.json so w1:p2 now runs a brand-new incarnation with the same name.
    let sa_path = sb.mock_state.join("session_agents.json");
    let mut sa: Value = serde_json::from_str(&fs::read_to_string(&sa_path).unwrap()).unwrap();
    for agent in sa[&sock_a]["result"]["agents"].as_array_mut().unwrap() {
        if agent["pane_id"] == "w1:p2" {
            agent["agent_session"]["value"] = json!("alpha-db-2-replacement");
        }
    }
    fs::write(&sa_path, serde_json::to_string(&sa).unwrap()).unwrap();

    let stale_reply = sb.run_cmd(
        &["reply", &id_pre_replace, "--json"],
        &db_env,
        Some("impersonating old db-primary"),
    );
    assert_eq!(stale_reply.status.code(), Some(9));
    assert_eq!(
        serde_json::from_slice::<Value>(&stale_reply.stdout).unwrap()["error"]["code"],
        "stale_instance"
    );

    // Cleanly close `dsh-acp` before teardown and verify SAME daemon served everything.
    let close_dsh = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "dsh_close",
            "run_id": selftest_run_id,
            "auth_token": selftest_token,
            "host": "herdr",
            "endpoint": sock_a,
            "pane_id": "w1:p4",
        }),
    );
    assert!(close_dsh.get("error").is_none());
    let _ = sb.rpc(
        "selftest",
        "selftest",
        json!({
            "action": "run_end",
            "run_id": selftest_run_id,
            "auth_token": selftest_token,
        }),
    );
    assert_eq!(sb.daemon_id(), shared_daemon_id);
    assert_eq!(sb.dsh_pane_write_count(), 0);
}

/// (b) Timeout + requester disconnect + notification failure + `delivery_unknown` (zero
/// auto-redispatch) + daemon restart durability (saved answers readable after restart with zero
/// duplicate notifications) + partial host outage resilience.
#[test]
fn phase1_timeout_disconnect_notification_failure_unknown_restart_and_partial_outage() {
    let sb = AcceptanceSandbox::new();
    let (sock_a, _sock_b, _host_gen_a) = sb.seed_two_host_world();
    sb.approve_cli_auth();

    let web_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("HERDR_SOCKET_PATH", sock_a.as_str()),
    ];
    let db_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p2"),
        ("HERDR_SOCKET_PATH", sock_a.as_str()),
    ];
    let ops_env = [("HC_TERMINAL_ID", "t1")];

    // Pair Claude Desktop (v2 1-hop `Contents/Helpers/disclaimer`) for disconnect/reconnect checks.
    let claude_app = sb.create_mock_app("Claude", CLAUDE_BUNDLE_ID, CLAUDE_TEAM_ID);
    let claude_chain = claude_disclaimer_chain(&claude_app, &sb.patmat_bin());
    sb.set_mock_chain(CLAUDE_DESKTOP_ID, &claude_chain);
    assert!(
        sb.run_cmd(
            &[
                "manage",
                "pair",
                CLAUDE_DESKTOP_ID,
                "--app",
                claude_app.to_str().unwrap(),
                "--json",
            ],
            &[],
            None,
        )
        .status
        .success()
    );
    let daemon_id_before = sb.daemon_id();

    // 1. Wait timeout (exit 8) does NOT cancel ask; late reply is still readable.
    let ask_to = sb.run_cmd(
        &[
            "ask",
            "db@w1:p2",
            "--subject",
            "Timeout-Case",
            "--wait",
            "1",
            "--json",
        ],
        &web_env,
        Some("Will reply after timeout"),
    );
    assert_eq!(
        ask_to.status.code(),
        Some(8),
        "expected wait_timeout exit 8"
    );
    let to_doc: Value = serde_json::from_slice(&ask_to.stdout).unwrap();
    assert_eq!(to_doc["error"]["code"], "wait_timeout");
    let id_timeout = to_doc["error"]["request_id"].as_str().unwrap().to_string();
    assert!(sb.wait_for_waiters(0, Duration::from_secs(3)));

    assert!(
        sb.run_cmd(
            &["reply", &id_timeout, "--json"],
            &db_env,
            Some("LATE_AFTER_TIMEOUT")
        )
        .status
        .success()
    );
    let res_to = sb.run_cmd(&["result", &id_timeout, "--json"], &web_env, None);
    assert!(res_to.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&res_to.stdout).unwrap()["data"]["reply"]["body"],
        "LATE_AFTER_TIMEOUT"
    );

    // 2. Requester disconnect during active Desktop MCP wait + late reply + reconnect recovery.
    let mut desk = AcceptanceMcp::spawn(
        &sb,
        &["mcp", "--manage", "--client", CLAUDE_DESKTOP_ID],
        &[],
    );
    desk.init();
    let desk_ask = desk.call_tool(
        10,
        "ask_agent",
        json!({ "to": "hc/app/ops@t1", "subject": "Disconnect-Case", "body": "Reply while offline" }),
    );
    assert_ne!(desk_ask["result"]["isError"], true, "{desk_ask}");
    let id_disc = desk_ask["result"]["structuredContent"]["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let op_disc = desk_ask["result"]["structuredContent"]["data"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Start long wait on Desktop MCP, confirm active_waiters == 1, then kill client abruptly.
    desk.send(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": { "name": "get_result", "arguments": { "id": id_disc, "wait_seconds": 30 } }
    }));
    assert!(
        sb.wait_for_waiters(1, Duration::from_secs(5)),
        "expected active_waiters == 1"
    );
    desk.kill();
    assert!(
        sb.wait_for_waiters(0, Duration::from_secs(5)),
        "disconnect must release waiter cleanly"
    );

    // Target replies while Desktop MCP is completely offline.
    assert!(
        sb.run_cmd(
            &["reply", &id_disc, "--json"],
            &ops_env,
            Some("LATE_WHILE_OFFLINE")
        )
        .status
        .success()
    );
    // Reconnect a brand-new Desktop MCP process and query by BOTH original ID and operation ID.
    let mut desk2 = AcceptanceMcp::spawn(
        &sb,
        &["mcp", "--manage", "--client", CLAUDE_DESKTOP_ID],
        &[],
    );
    desk2.init();
    let rec = desk2.call_tool(12, "get_result", json!({ "id": id_disc }));
    assert_eq!(
        rec["result"]["structuredContent"]["data"]["reply"]["body"],
        "LATE_WHILE_OFFLINE"
    );
    let rec_op = desk2.call_tool(13, "get_result", json!({ "operation_id": op_disc }));
    assert_ne!(rec_op["result"]["isError"], true, "{rec_op}");
    assert_eq!(rec_op["result"]["structuredContent"]["data"]["id"], id_disc);

    // 3. Notification failure: block ONLY requester `w1:p1` before `db@w1:p2` replies ->
    //    reply commits with exit 0 + `notification == "failed"`, and answer stays readable.
    let ask_notif = sb.run_cmd(
        &["ask", "db@w1:p2", "--subject", "Notif-Fail", "--json"],
        &web_env,
        Some("Requester will be blocked on reply"),
    );
    assert!(ask_notif.status.success());
    let id_notif = serde_json::from_slice::<Value>(&ask_notif.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(sb.mock_state.join("blocked_panes"), "w1:p1\n").unwrap();
    let r_notif = sb.run_cmd(
        &["reply", &id_notif, "--json"],
        &db_env,
        Some("SAVED_DESPITE_NOTIF_FAILURE"),
    );
    assert!(
        r_notif.status.success(),
        "reply must still succeed when notification fails: {}",
        String::from_utf8_lossy(&r_notif.stderr)
    );
    let r_notif_doc: Value = serde_json::from_slice(&r_notif.stdout).unwrap();
    assert_eq!(r_notif_doc["data"]["notification"], "failed");
    assert!(
        !r_notif_doc["warnings"].as_array().unwrap().is_empty(),
        "expected explicit warning on notification failure"
    );
    let _ = fs::remove_file(sb.mock_state.join("blocked_panes"));

    // 4. `delivery_unknown` (stalled prompt): exit 7, STRICTLY 1 delivery attempt (zero
    //    auto-redispatch!), and late reply succeeds while keeping `delivery == "unknown"`.
    let deliveries_before_unk = sb.deliveries().len();
    fs::write(sb.mock_state.join("prompt_mode"), "stalled_advance").unwrap();
    let ask_unk = sb.run_cmd(
        &["ask", "db@w1:p2", "--subject", "Unknown-Delivery", "--json"],
        &web_env,
        Some("Stalled prompt test"),
    );
    fs::write(sb.mock_state.join("prompt_mode"), "ok").unwrap();
    assert_eq!(
        ask_unk.status.code(),
        Some(7),
        "expected delivery_unknown exit 7"
    );
    let unk_doc: Value = serde_json::from_slice(&ask_unk.stdout).unwrap();
    assert_eq!(unk_doc["error"]["code"], "delivery_unknown");
    assert_eq!(unk_doc["error"]["delivery"], "unknown");
    let id_unk = unk_doc["error"]["request_id"].as_str().unwrap().to_string();
    assert_eq!(
        sb.deliveries().len(),
        deliveries_before_unk + 1,
        "delivery_unknown must NEVER auto-redispatch"
    );
    // Recipient submits late reply anyway.
    assert!(
        sb.run_cmd(
            &["reply", &id_unk, "--json"],
            &db_env,
            Some("LATE_AFTER_UNKNOWN")
        )
        .status
        .success()
    );

    // 5. Daemon restart durability: record delivery count, stop daemon, auto-start fresh daemon,
    //    verify NEW daemon_id, ALL saved answers intact, and ZERO duplicate notifications!
    let deliveries_before_restart = sb.deliveries().len();
    desk2.kill();
    sb.stop_daemon();
    assert!(!sb.socket_path.exists());

    // Querying triggers fresh daemon startup.
    let after_to = sb.run_cmd(&["result", &id_timeout, "--json"], &web_env, None);
    assert!(after_to.status.success());
    let daemon_id_after = sb.daemon_id();
    assert_ne!(
        daemon_id_after, daemon_id_before,
        "fresh daemon after restart must have a new daemon_id"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&after_to.stdout).unwrap()["data"]["reply"]["body"],
        "LATE_AFTER_TIMEOUT"
    );

    let after_notif = sb.run_cmd(&["result", &id_notif, "--json"], &web_env, None);
    assert!(after_notif.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&after_notif.stdout).unwrap()["data"]["reply"]["body"],
        "SAVED_DESPITE_NOTIF_FAILURE"
    );

    let after_unk = sb.run_cmd(&["result", &id_unk, "--json"], &web_env, None);
    assert!(after_unk.status.success());
    let after_unk_doc: Value = serde_json::from_slice(&after_unk.stdout).unwrap();
    assert_eq!(after_unk_doc["data"]["delivery"], "unknown");
    assert_eq!(after_unk_doc["data"]["answer"], "answered");
    assert_eq!(after_unk_doc["data"]["acceptance"], "unverified");
    assert_eq!(after_unk_doc["data"]["reply"]["body"], "LATE_AFTER_UNKNOWN");

    let after_disc = sb.run_cmd(&["manage", "result", &id_disc, "--json"], &[], None);
    assert!(after_disc.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&after_disc.stdout).unwrap()["data"]["reply"]["body"],
        "LATE_WHILE_OFFLINE"
    );

    assert_eq!(
        sb.deliveries().len(),
        deliveries_before_restart,
        "daemon restart MUST NOT emit duplicate notifications or auto-redispatches"
    );

    // 6. Partial host outage resilience: bring `hc` DOWN while `herdr` stays UP ->
    //    management discovery still returns live `herdr` agents + explicit warning, and
    //    `herdr` collaboration continues working!
    fs::write(sb.mock_state.join("hc_down"), "1").unwrap();
    let partial_who = sb.run_cmd(&["manage", "who", "--json"], &[], None);
    assert!(
        partial_who.status.success(),
        "partial host outage must not fail healthy hosts: {}",
        String::from_utf8_lossy(&partial_who.stderr)
    );
    let partial_doc: Value = serde_json::from_slice(&partial_who.stdout).unwrap();
    let agents = partial_doc["data"]["agents"].as_array().unwrap();
    assert!(
        agents
            .iter()
            .any(|a| a["host"] == "herdr" && a["name"] == "db"),
        "healthy herdr agents must remain visible during hc outage: {partial_doc}"
    );
    let unavailable = partial_doc["data"]["unavailable_sessions"]
        .as_array()
        .unwrap();
    assert!(
        unavailable.iter().any(|u| u["host"] == "hc"),
        "hc outage must be surfaced in unavailable_sessions: {partial_doc}"
    );

    let ask_during_outage = sb.run_cmd(
        &[
            "manage",
            "ask",
            "herdr/alpha/db@w1:p2",
            "--subject",
            "During-Outage",
            "--json",
        ],
        &[],
        Some("herdr works while hc is down"),
    );
    assert!(ask_during_outage.status.success());
}

/// (c) Layered `doctor --json --no-start` (plain terminal vs inside host + active MCP parity)
/// and original CLI/MCP compatibility.
#[test]
fn phase1_layered_doctor_and_original_cli_mcp_compatibility() {
    let sb = AcceptanceSandbox::new();
    let (sock_a, _sock_b, _host_gen_a) = sb.seed_two_host_world();
    sb.install_guard_cli("codex", "codex-cli 0.177.3");
    sb.install_guard_cli("claude", "2.1.346 (Claude Code)");
    sb.install_guard_cli("grok", "grok 1.0.112");
    sb.install_guard_cli("agy", "1.5.30");
    sb.install_guard_cli("dsh", "0.2.2-rc.5");

    // 1. Plain terminal `doctor --json --no-start`: passive, zero daemon start, zero paid calls.
    let doc_plain_out = sb.run_cmd(&["doctor", "--json", "--no-start"], &[], None);
    let doc_plain: Value = serde_json::from_slice(&doc_plain_out.stdout).unwrap();
    assert_eq!(doc_plain["data"]["may_start_daemon"], false);
    assert_eq!(doc_plain["data"]["may_start_host"], false);
    assert!(
        !sb.socket_path.exists(),
        "doctor --no-start must never start daemon"
    );
    let checks = doc_plain["data"]["checks"].as_array().unwrap();
    assert_eq!(
        checks
            .iter()
            .find(|c| c["layer"] == "daemon" && c["component"] == "daemon")
            .unwrap()["code"],
        "daemon_stopped"
    );
    assert_eq!(
        checks.iter().find(|c| c["layer"] == "identity").unwrap()["status"],
        "not_applicable"
    );
    assert_eq!(
        checks
            .iter()
            .find(|c| c["layer"] == "version" && c["component"] == "dsh")
            .unwrap()["compatibility"],
        "unsupported"
    );
    assert_eq!(
        checks
            .iter()
            .find(|c| c["layer"] == "login" && c["component"] == "codex")
            .unwrap()["login_status"],
        "unknown"
    );
    assert!(
        !sb.mock_state.join("paid_model.log").exists(),
        "doctor must never invoke paid models"
    );

    // 2. Inside-host `doctor --json --no-start`: detects host, skips live identity probe (`would_start_service`).
    let web_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p1"),
        ("HERDR_SOCKET_PATH", sock_a.as_str()),
    ];
    let db_env = [
        ("HERDR_ENV", "1"),
        ("HERDR_PANE_ID", "w1:p2"),
        ("HERDR_SOCKET_PATH", sock_a.as_str()),
    ];
    let ops_env = [("HC_TERMINAL_ID", "t1")];

    let doc_host_passive_out = sb.run_cmd(&["doctor", "--json", "--no-start"], &web_env, None);
    let doc_host_passive: Value = serde_json::from_slice(&doc_host_passive_out.stdout).unwrap();
    let host_id_chk = doc_host_passive["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["layer"] == "identity")
        .unwrap();
    assert_eq!(host_id_chk["status"], "unknown");
    assert_eq!(host_id_chk["reason"], "would_start_service");
    assert!(!sb.socket_path.exists());

    // 3. Original MCP outside-host and nested-host gating (even with `PATMAT_MANAGE=1` spoof).
    let mut outside_mcp = AcceptanceMcp::spawn(&sb, &["mcp"], &[("PATMAT_MANAGE", "1")]);
    outside_mcp.init();
    assert_eq!(outside_mcp.tools_list(2)["result"]["tools"], json!([]));
    let outside_call = outside_mcp.call_tool(3, "who", json!({}));
    assert_eq!(outside_call["result"]["isError"], true);
    assert_eq!(
        outside_call["result"]["structuredContent"]["error"]["code"],
        "not_in_host"
    );
    outside_mcp.kill();

    let mut nested_missing_pane = AcceptanceMcp::spawn(
        &sb,
        &["mcp"],
        &[("HERDR_ENV", "1"), ("HC_TERMINAL_ID", "t1")],
    );
    nested_missing_pane.init();
    assert_eq!(
        nested_missing_pane.tools_list(2)["result"]["tools"],
        json!([]),
        "nested HERDR_ENV=1 without HERDR_PANE_ID must NOT fall back to hc"
    );
    nested_missing_pane.kill();

    // 4. Original CLI & MCP compatibility across both `herdr` and `hc`:
    //    - `who --json` preserves legacy array schema, Chinese card fields, and excludes plain shell `ghost-shell@t9`
    let hc_who = sb.run_cmd(&["who", "--json"], &ops_env, None);
    assert!(hc_who.status.success());
    let hc_roster: Vec<Value> = serde_json::from_slice(&hc_who.stdout).unwrap();
    assert!(
        hc_roster
            .iter()
            .any(|a| a["name"] == "ops" && a["tokens"]["short"] == "运维"),
        "expected ops with Chinese short label in hc roster: {hc_roster:?}"
    );
    assert!(
        !hc_roster
            .iter()
            .any(|a| a["name"] == "ghost-shell" || a["pane_id"] == "t9"),
        "plain shell with patmat.name label must be excluded: {hc_roster:?}"
    );

    //    - Chinese `card` update & clear on `hc`
    assert!(
        sb.run_cmd(
            &[
                "card", "--short", "监控", "--role", "SRE", "--doing", "巡检"
            ],
            &ops_env,
            None,
        )
        .status
        .success()
    );
    let hc_who2: Vec<Value> =
        serde_json::from_slice(&sb.run_cmd(&["who", "--json"], &ops_env, None).stdout).unwrap();
    let ops_card = hc_who2.iter().find(|a| a["pane_id"] == "t1").unwrap();
    assert_eq!(ops_card["tokens"]["short"], "监控");
    assert_eq!(ops_card["tokens"]["doing"], "巡检");
    assert!(
        sb.run_cmd(&["card", "--doing", ""], &ops_env, None)
            .status
            .success()
    );
    let hc_who3: Vec<Value> =
        serde_json::from_slice(&sb.run_cmd(&["who", "--json"], &ops_env, None).stdout).unwrap();
    let ops_cleared = hc_who3.iter().find(|a| a["pane_id"] == "t1").unwrap();
    assert!(
        ops_cleared["tokens"].get("doing").is_none() || ops_cleared["tokens"]["doing"].is_null(),
        "card --doing \"\" must clear doing field: {ops_cleared}"
    );

    //    - One-way `tell` delivers `[pat&mat tell ...]` without creating a pending ask
    let tell_out = sb.run_cmd(
        &["tell", "db@w1:p2", "--json"],
        &web_env,
        Some("FYI notice"),
    );
    assert!(tell_out.status.success());
    let tell_doc: Value = serde_json::from_slice(&tell_out.stdout).unwrap();
    let tell_id = tell_doc["data"]["id"].as_str().unwrap();
    let tell_result = sb.run_cmd(&["result", tell_id, "--json"], &web_env, None);
    assert_eq!(
        tell_result.status.code(),
        Some(5),
        "tell must not create a queryable ask record"
    );

    //    - CLI -> MCP ask/reply envelope & ID consistency + active CLI/MCP `doctor` parity
    let mut db_mcp = AcceptanceMcp::spawn(&sb, &["mcp"], &db_env);
    db_mcp.init();
    let ask_cli = sb.run_cmd(
        &["ask", "db@w1:p2", "--subject", "Compat-Check", "--json"],
        &web_env,
        Some("CLI ask to MCP peer"),
    );
    assert!(ask_cli.status.success());
    let compat_id = serde_json::from_slice::<Value>(&ask_cli.stdout).unwrap()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let delivered_ask = sb
        .deliveries()
        .into_iter()
        .find(|d| d["pane"] == "w1:p2" && d["text"].as_str().unwrap_or("").contains(&compat_id))
        .expect("ask envelope delivered to w1:p2");
    assert!(
        delivered_ask["text"]
            .as_str()
            .unwrap()
            .contains(&format!("[pat&mat ask {compat_id}]"))
    );

    let mcp_reply = db_mcp.call_tool(
        30,
        "reply",
        json!({ "to": "web@w1:p1", "re": compat_id, "body": "MCP reply to CLI ask" }),
    );
    assert_ne!(mcp_reply["result"]["isError"], true, "{mcp_reply}");
    let delivered_reply = sb
        .deliveries()
        .into_iter()
        .find(|d| d["pane"] == "w1:p1" && d["text"].as_str().unwrap_or("").contains(&compat_id))
        .expect("reply envelope delivered back to w1:p1");
    assert!(
        delivered_reply["text"]
            .as_str()
            .unwrap()
            .contains(&format!("[pat&mat reply {compat_id}]"))
    );

    // Active `doctor` CLI vs MCP parity inside `herdr`
    let cli_doc_active: Value =
        serde_json::from_slice(&sb.run_cmd(&["doctor", "--json"], &db_env, None).stdout).unwrap();
    let mcp_doc_active = db_mcp.call_tool(31, "doctor", json!({}));
    let cli_id_layer = cli_doc_active["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["layer"] == "identity")
        .unwrap();
    let mcp_id_layer = mcp_doc_active["result"]["structuredContent"]["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["layer"] == "identity")
        .unwrap();
    assert_eq!(cli_id_layer["status"], "pass");
    assert_eq!(mcp_id_layer["status"], "pass");
    assert_eq!(cli_id_layer["target"], mcp_id_layer["target"]);
    assert!(!sb.mock_state.join("paid_model.log").exists());
}
